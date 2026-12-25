use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nanocell_engine::{
    EngineOptions, ExecOptions, HostCommandHandler, HostCommandResponse, NanocellEngine,
    RegisterWasmOptions, SharedVfs, align_utf8_boundary,
};
use nanocell_vfs::{
    DefaultDevicesOptions, FsAccessLevel, FsPolicyRule, PolicyVfs, PolicyVfsOptions, SqliteVfs,
    Vfs, VfsErrorCode, WriteFileOptions, create_default_device_registry,
};

fn wasm_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dist/toolbox-wasm/base")
}

fn make_engine() -> NanocellEngine {
    NanocellEngine::new(EngineOptions {
        wasm_dir: Some(wasm_dir()),
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-engine-test-aot")),
        ..Default::default()
    })
    .expect("create NanocellEngine with default toolbox")
}

fn make_vfs() -> SharedVfs {
    Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())))
}

#[tokio::test]
async fn multi_stage_pipeline_and_20x_latency_bench() {
    let engine = make_engine();
    let vfs = make_vfs();
    vfs.lock()
        .unwrap()
        .write_file(
            "/work/input.txt",
            b"banana\napple\ncherry\nbanana\napple\nbanana\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();

    // Warmup + VFS write check
    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"cat /work/input.txt | sort | uniq -c | awk '{print $2 ":" $1}' > /work/out.txt && cat /work/out.txt"#,
            ExecOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stderr: {}", r.stderr);
    assert_eq!(r.stdout, "apple:2\nbanana:3\ncherry:1\n");
    assert_eq!(r.stats.leaked_handles_after_teardown, 0);
    assert_eq!(
        vfs.lock().unwrap().read_text_file("/work/out.txt").unwrap(),
        "apple:2\nbanana:3\ncherry:1\n"
    );

    // 20-iteration 4-stage pipeline benchmark
    let mut times = Vec::with_capacity(20);
    for _ in 0..20 {
        let r = engine
            .exec_bash(
                Arc::clone(&vfs),
                r#"cat /work/input.txt | sort | uniq -c | awk '{print $2 ":" $1}'"#,
                ExecOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(r.exit_code, 0);
        assert_eq!(r.stdout, "apple:2\nbanana:3\ncherry:1\n");
        assert_eq!(r.stats.leaked_handles_after_teardown, 0);
        times.push(r.stats.duration_ms);
    }
    let avg = times.iter().sum::<f64>() / times.len() as f64;
    eprintln!("[Bench 20x 4-stage pipeline in nanocell-engine] avg={avg:.2}ms runs={times:.2?}");
    let max_avg_ms = if cfg!(debug_assertions) {
        150.0
    } else if std::env::var_os("CI").is_some() {
        50.0
    } else {
        20.0
    };
    assert!(
        avg < max_avg_ms,
        "expected avg < {max_avg_ms}ms, got {avg:.2}ms"
    );
}

#[tokio::test]
async fn all_toolbox_commands_and_gnu_grep_adapter() {
    let engine = make_engine();
    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.write_file(
            "/work/a.txt",
            b"alpha 1\nbeta 2\nalpha 3\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file("/work/b.txt", b"gamma 4\ndelta 5\n", WriteFileOptions::default())
            .unwrap();
        g.write_file(
            "/work/data.json",
            br#"{"items":[3,1,2]}"#,
            WriteFileOptions::default(),
        )
        .unwrap();
    }

    // grep -c, -l, -L, -q, stdin label, sed, diff, jq, find, tar, strings
    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
set -e
echo "COUNT=$(grep -c alpha /work/a.txt)"
echo "MATCH=$(grep -l alpha /work/a.txt /work/b.txt)"
echo "NOMATCH=$(grep -L alpha /work/a.txt /work/b.txt)"
printf "hello\nworld\n" | grep -l world
echo "SED=$(sed 's/alpha/OMEGA/g' /work/a.txt | head -n 1)"
echo "JQ=$(jq -c '.items | sort' /work/data.json)"
echo "FIND=$(find /work -name '*.txt' | sort | tr '\n' ',')"
tar -cf /work/arch.tar -C /work a.txt && tar -tf /work/arch.tar
echo "STRINGS=$(strings /work/b.txt | head -n 1)"
"#,
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stdout={} stderr={}", r.stdout, r.stderr);
    assert!(r.stdout.contains("COUNT=2"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("MATCH=/work/a.txt"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("NOMATCH=/work/b.txt"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("(standard input)"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("SED=OMEGA 1"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("JQ=[1,2,3]"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("FIND=/work/a.txt,/work/b.txt,"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("a.txt"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("STRINGS=gamma 4"), "stdout={}", r.stdout);
}

#[tokio::test]
async fn process_substitution_and_devfs_semantics() {
    let engine = make_engine();
    let vfs = make_vfs();

    // Process substitution `<(...)` using `/dev/fd/<n>` pipes across components!
    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"diff -u <(printf "a\nb\n") <(printf "a\nc\n"); echo "DIFF_RC=$?""#,
            ExecOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stderr={}", r.stderr);
    assert!(r.stdout.contains("-b\n+c"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("DIFF_RC=1"), "stdout={}", r.stdout);

    // /dev/null, /dev/zero, /dev/full (ENOSPC), /dev/urandom (deterministic seed)
    let devfs = Arc::new(create_default_device_registry(DefaultDevicesOptions {
        random_seed: Some(42),
    }));
    let r_dev = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
echo "NULL=$(cat /dev/null | wc -c)"
echo "ZERO=$(head -c 16 /dev/zero | wc -c)"
echo "URAND1=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
echo hi > /dev/full 2>/dev/null
echo "FULL_RC=$?"
"#,
            ExecOptions {
                devices: Some(devfs),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r_dev.exit_code, 0, "stderr={}", r_dev.stderr);
    assert!(r_dev.stdout.contains("NULL=0"), "stdout={}", r_dev.stdout);
    assert!(r_dev.stdout.contains("ZERO=16"), "stdout={}", r_dev.stdout);
    assert!(r_dev.stdout.contains("FULL_RC=1"), "stdout={}", r_dev.stdout);
}

#[tokio::test]
async fn epoch_timeout_and_atomic_rollback() {
    let engine = make_engine();
    let vfs = make_vfs();
    vfs.lock()
        .unwrap()
        .write_file(
            "/work/state.txt",
            b"clean",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();

    // Mutate file then enter infinite loop -> 100ms timeout must abort AND rollback!
    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"echo dirty > /work/state.txt; while true; do :; done"#,
            ExecOptions {
                timeout_ms: Some(100),
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(r.timed_out);
    assert_eq!(r.exit_code, 124);
    assert!(r.stats.duration_ms < 300.0, "took {}ms", r.stats.duration_ms);
    assert_eq!(r.stats.leaked_handles_after_teardown, 0);
    assert_eq!(
        vfs.lock().unwrap().read_text_file("/work/state.txt").unwrap(),
        "clean"
    );
}

#[tokio::test]
async fn policy_vfs_and_explicit_dev_rules_and_touch_times() {
    let engine = make_engine();
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.write_file(
        "/work/ok.txt",
        b"ok",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file(
        "/work/ro/cfg.txt",
        b"readonly",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file(
        "/work/secret/key.txt",
        b"SECRET",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();

    let policy = PolicyVfs::new(
        raw,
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
                    prefix: "/dev/urandom".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            on_audit: None,
        },
    )
    .unwrap();
    let shared: SharedVfs = Arc::new(Mutex::new(Box::new(policy)));

    let device_policy = Arc::new(|path: &str, _write: bool| {
        if path == "/dev/urandom" {
            Err(VfsErrorCode::Eacces)
        } else {
            Ok(())
        }
    });

    let r = engine
        .exec_bash(
            Arc::clone(&shared),
            r#"
cat /work/secret/key.txt 2>/dev/null; echo "SECRET_RC=$?"
echo hack > /work/ro/cfg.txt 2>/dev/null; echo "RO_RC=$?"
head -c 4 /dev/urandom >/dev/null 2>&1; echo "URAND_RC=$?"
echo ok > /dev/null; echo "NULL_RC=$?"
touch -d "2020-01-01 00:00:00 UTC" /work/ok.txt && echo "TOUCH_OK=1"
"#,
            ExecOptions {
                device_policy: Some(device_policy),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stderr={}", r.stderr);
    assert!(r.stdout.contains("SECRET_RC=1"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("RO_RC=1"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("URAND_RC=1"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("NULL_RC=0"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("TOUCH_OK=1"), "stdout={}", r.stdout);
    let mtime_ms = shared.lock().unwrap().stat("/work/ok.txt").unwrap().mtime_ms;
    assert_eq!(mtime_ms, 1_577_836_800_000);
}

#[tokio::test]
async fn dynamic_register_wasm_and_host_command_callback() {
    let engine = make_engine();
    let vfs = make_vfs();
    vfs.lock()
        .unwrap()
        .write_file(
            "/work/sample.bin",
            b"\x00\x01hello-dynamic-wasm\x00\x02",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();

    // Register a `.wasm` dynamically at runtime under a brand new command name!
    let (dyn_wasm, dyn_opts) = if wasm_dir().join("strings.wasm").exists() {
        (wasm_dir().join("strings.wasm"), RegisterWasmOptions::default())
    } else {
        (
            wasm_dir().join("utils.wasm"),
            RegisterWasmOptions {
                argv_prefix: Some(vec!["strings".to_string()]),
                ..RegisterWasmOptions::default()
            },
        )
    };
    engine
        .register_wasm_file("my-strings", &dyn_wasm, dyn_opts)
        .unwrap();

    // Also attach a host command callback (equivalent to JS HostCommandBus)
    let host_cb: HostCommandHandler = Arc::new(|req| {
        Box::pin(async move {
            if req.command == "sign" {
                let sig = format!("SIG:{}\n", req.args.join("-"));
                Some(HostCommandResponse {
                    exit_code: 0,
                    stdout: sig.into_bytes(),
                    stderr: Vec::new(),
                })
            } else {
                None
            }
        })
    });

    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"echo "DYN=$(my-strings /work/sample.bin)" && echo "HOST=$(sign v1 v2)""#,
            ExecOptions {
                host_handler: Some(host_cb),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stderr={}", r.stderr);
    assert!(r.stdout.contains("DYN=hello-dynamic-wasm"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("HOST=SIG:v1-v2"), "stdout={}", r.stdout);

    // UTF-8 boundary truncation check
    let sample = "你好世界🚀".as_bytes();
    assert_eq!(align_utf8_boundary(sample, 7), 6);
    assert_eq!(align_utf8_boundary(sample, 14), 12);
}

#[tokio::test]
async fn pooling_allocator_bench_and_4mb_zero_copy_stream() {
    let pool_engine = NanocellEngine::new(EngineOptions {
        wasm_dir: Some(wasm_dir()),
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-engine-test-aot")),
        pooling_allocator: true,
        ..Default::default()
    })
    .unwrap();

    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.write_file(
            "/work/words.txt",
            b"banana\napple\ncherry\napple\nbanana\napple\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let big = vec![b'A'; 4 * 1024 * 1024];
        g.write_file("/work/big.bin", &big, WriteFileOptions::default())
            .unwrap();
    }

    let script = "cat /work/words.txt | sort | uniq -c | awk '{print $2 \":\" $1}'";
    // Warmup
    let r0 = pool_engine
        .exec_bash(Arc::clone(&vfs), script, ExecOptions::default())
        .await
        .unwrap();
    assert_eq!(r0.exit_code, 0, "stderr={}", r0.stderr);
    assert_eq!(r0.stdout, "apple:3\nbanana:2\ncherry:1\n");

    let mut runs = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = std::time::Instant::now();
        let r = pool_engine
            .exec_bash(Arc::clone(&vfs), script, ExecOptions::default())
            .await
            .unwrap();
        runs.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(r.exit_code, 0);
        assert_eq!(r.stats.leaked_handles_after_teardown, 0);
    }
    let avg = runs.iter().sum::<f64>() / runs.len() as f64;
    println!(
        "[Bench 20x 4-stage pipeline (PoolingAllocator)] avg={avg:.2}ms runs={:?}",
        runs.iter()
            .map(|v| (v * 100.0).round() / 100.0)
            .collect::<Vec<_>>()
    );

    // 4 MiB direct SQLite -> guest linear memory stream -> native wc -c
    let t0 = std::time::Instant::now();
    let big_res = pool_engine
        .exec_bash(
            Arc::clone(&vfs),
            "cat /work/big.bin | wc -c",
            ExecOptions::default(),
        )
        .await
        .unwrap();
    let big_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(big_res.exit_code, 0, "stderr={}", big_res.stderr);
    assert_eq!(big_res.stdout.trim(), "4194304");
    let mb_s = 4.0 / (big_ms / 1000.0);
    println!("[Bench 4 MiB SqliteVfs -> Wasm cat -> native wc -c] {big_ms:.2}ms ({mb_s:.1} MB/s)");
}

#[tokio::test]
async fn native_command_override_in_pipelines_and_masking() {
    let engine = make_engine();
    assert!(!engine.registry().has("monty-removed"), "sanity");

    let handler: nanocell_engine::NativeCommandHandler = Arc::new(|inv| {
        Box::pin(async move {
            let stdin = inv.stdin.drain_all_async().await;
            let msg = format!(
                "NATIVE:{}:{}:{}\n",
                inv.command,
                inv.args.join(","),
                String::from_utf8_lossy(&stdin).trim()
            );
            let _ = inv.stdout.write_all_async(msg.as_bytes()).await;
            0
        })
    });
    engine
        .registry()
        .register_native_command("custom-native", "test-native", Arc::clone(&handler));
    assert!(engine.registry().has("custom-native"));

    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
    vfs.lock()
        .unwrap()
        .mkdir("/work", nanocell_vfs::MkdirOptions { recursive: true, mode: None })
        .unwrap();

    // 1. Registry NativeCommand works in pipelines, `which`, and `env`
    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            which custom-native
            printf "hello" | custom-native a b
            env FOO=1 custom-native x
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stdout={} stderr={}", r.stdout, r.stderr);
    assert!(r.stdout.contains("/usr/bin/custom-native\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("NATIVE:custom-native:a,b:hello\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("NATIVE:custom-native:x:\n"), "stdout={}", r.stdout);

    // 2. Per-exec `native_commands` masking (`None`) hides the registry command
    let mut masked = std::collections::HashMap::new();
    masked.insert("custom-native".to_string(), None);
    let masked_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            "custom-native a",
            ExecOptions {
                cwd: "/work".to_string(),
                native_commands: masked,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(masked_res.exit_code, 127);
}

#[tokio::test]
async fn advanced_pipes_coproc_exec_psub_sigpipe_xargs_and_gzip() {
    let engine = make_engine();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
    vfs.lock()
        .unwrap()
        .mkdir(
            "/work",
            nanocell_vfs::MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();

    // Register a host command to verify `xargs -P` can invoke HostCommandHandler tools too.
    let handler: nanocell_engine::HostCommandHandler = Arc::new(|req| {
        Box::pin(async move {
            if req.command == "host-tag" {
                Some(nanocell_engine::HostCommandResponse {
                    exit_code: 0,
                    stdout: format!("HOST({})\n", req.args.join(",")).into_bytes(),
                    stderr: Vec::new(),
                })
            } else {
                None
            }
        })
    });

    // Warm up Cranelift AOT compilation of `brush.wasm` and `coreutils.wasm` before
    // enforcing tight per-command timeouts (avoids cold-AOT flakes on parallel CI runners).
    let warmup = engine
        .exec_bash(Arc::clone(&vfs), "true | head -n 1", ExecOptions::default())
        .await
        .unwrap();
    assert_eq!(warmup.exit_code, 0, "stderr={}", warmup.stderr);

    // 1. Concurrent builtin infinite loops -> SIGPIPE (141) without deadlock or timeout
    let sigpipe_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            while true; do echo loop-w; done | head -n 3
            echo "W_PS=${PIPESTATUS[*]}"
            for ((i=0; ; i++)); do echo "f$i"; done | head -n 3
            echo "F_PS=${PIPESTATUS[*]}"
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sigpipe_res.exit_code, 0, "stderr={}", sigpipe_res.stderr);
    assert!(
        sigpipe_res
            .stdout
            .contains("loop-w\nloop-w\nloop-w\nW_PS=141 0\n"),
        "stdout={}",
        sigpipe_res.stdout
    );
    assert!(
        sigpipe_res.stdout.contains("f0\nf1\nf2\nF_PS=141 0\n"),
        "stdout={}",
        sigpipe_res.stdout
    );

    // 2. Default & named `coproc`, plus `exec 3> >(cmd)` followed immediately by
    //    `cat`, `echo x | cat`, and `printf "" | xargs -r` (regression test for
    //    LocalTaskGuard vs `wait_progress` single-threaded scheduler deadlock).
    let coproc_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            coproc { tr a-z A-Z; }
            echo default-coproc >&"${COPROC[1]}"
            eval "exec ${COPROC[1]}>&-"
            cat <&"${COPROC[0]}"

            coproc UPPER { tr a-z A-Z; }
            echo named-coproc >&"${UPPER[1]}"
            eval "exec ${UPPER[1]}>&-"
            cat <&"${UPPER[0]}"

            exec 3> >(tr a-z A-Z > /work/psub3.txt)
            echo exec-psub-ok >&3
            exec 3>&-
            sleep 0.05
            cat /work/psub3.txt
            echo post-exec-pipe | cat
            printf "" | xargs -r echo NEVER_PRINTED
            echo AFTER_EMPTY_XARGS
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(coproc_res.exit_code, 0, "stderr={}", coproc_res.stderr);
    assert!(coproc_res.stdout.contains("DEFAULT-COPROC\n"), "stdout={}", coproc_res.stdout);
    assert!(coproc_res.stdout.contains("NAMED-COPROC\n"), "stdout={}", coproc_res.stdout);
    assert!(coproc_res.stdout.contains("EXEC-PSUB-OK\n"), "stdout={}", coproc_res.stdout);
    assert!(coproc_res.stdout.contains("post-exec-pipe\n"), "stdout={}", coproc_res.stdout);
    assert!(coproc_res.stdout.contains("AFTER_EMPTY_XARGS\n"), "stdout={}", coproc_res.stdout);
    assert!(!coproc_res.stdout.contains("NEVER_PRINTED"), "stdout={}", coproc_res.stdout);

    // 3. `xargs` flags: -0, -d, -I{}, -n, -L, -P (parallel + HostCommandHandler), -r, -E, quotes
    let xargs_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            mkdir -p /work/xdir
            touch "/work/xdir/space name.txt" /work/xdir/plain.txt
            find /work/xdir -type f -print0 | xargs -0 -n 1 basename | sort
            printf "a,b,c," | xargs -d , -n 2 echo delim:
            printf "one\ntwo\nSTOP\nthree\n" | xargs -E STOP echo eof:
            printf "1 2\n3 4\n5\n" | xargs -L 2 echo lines:
            printf "'hello world' foo\n" | xargs -n 1 echo tok:
            printf "alpha\nbeta\ngamma\n" | xargs -P 3 -I{} host-tag {} | sort
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                host_handler: Some(handler),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(xargs_res.exit_code, 0, "stderr={}", xargs_res.stderr);
    assert!(xargs_res.stdout.contains("plain.txt\nspace name.txt\n"), "stdout={}", xargs_res.stdout);
    assert!(xargs_res.stdout.contains("delim: a b\ndelim: c\n"), "stdout={}", xargs_res.stdout);
    assert!(xargs_res.stdout.contains("eof: one two\n"), "stdout={}", xargs_res.stdout);
    assert!(!xargs_res.stdout.contains("three"), "stdout={}", xargs_res.stdout);
    assert!(xargs_res.stdout.contains("lines: 1 2 3 4\nlines: 5\n"), "stdout={}", xargs_res.stdout);
    assert!(xargs_res.stdout.contains("tok: hello world\ntok: foo\n"), "stdout={}", xargs_res.stdout);
    assert!(
        xargs_res
            .stdout
            .contains("HOST(alpha)\nHOST(beta)\nHOST(gamma)\n"),
        "stdout={}",
        xargs_res.stdout
    );

    // 4. `gzip` / `gunzip` / `zcat`: pipes, concatenated gzip streams, -t, -k, -c, VFS file roundtrip
    let gzip_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            echo pipe-gzip-ok | gzip -9 | gunzip
            (echo part1 | gzip; echo part2 | gzip) | zcat
            echo file-payload > /work/sample.txt
            gzip -k /work/sample.txt
            gzip -t /work/sample.txt.gz && echo TEST_OK
            zcat /work/sample.txt.gz
            rm /work/sample.txt
            gunzip /work/sample.txt.gz
            cat /work/sample.txt
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(gzip_res.exit_code, 0, "stderr={}", gzip_res.stderr);
    assert!(gzip_res.stdout.contains("pipe-gzip-ok\n"), "stdout={}", gzip_res.stdout);
    assert!(gzip_res.stdout.contains("part1\npart2\n"), "stdout={}", gzip_res.stdout);
    assert!(gzip_res.stdout.contains("TEST_OK\n"), "stdout={}", gzip_res.stdout);
    assert!(gzip_res.stdout.contains("file-payload\nfile-payload\n"), "stdout={}", gzip_res.stdout);
}

#[tokio::test]
async fn new_builtins_du_df_chmod_tree_file_xxd_zip_unzip_which_and_shell_aliases() {
    let engine = make_engine();
    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.mkdir(
            "/work/proj/sub",
            nanocell_vfs::MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file("/work/proj/a.txt", b"hello world\n", WriteFileOptions::default())
            .unwrap();
        g.write_file(
            "/work/proj/data.json",
            br#"{"name":"nanocell","ok":true}"#,
            WriteFileOptions::default(),
        )
        .unwrap();
        g.write_file(
            "/work/proj/script.py",
            b"#!/usr/bin/env python3\nprint('hi')\n",
            WriteFileOptions::default(),
        )
        .unwrap();
        g.write_file(
            "/work/proj/img.png",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
            WriteFileOptions::default(),
        )
        .unwrap();
        g.write_file(
            "/work/proj/sub/nested.txt",
            b"nested-content-12345\n",
            WriteFileOptions::default(),
        )
        .unwrap();
        g.write_file(
            "/work/proj/run.sh",
            b"#!/bin/sh\necho \"SCRIPT:$1:$2\"\n",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o644),
            },
        )
        .unwrap();
    }

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            set -e
            echo "===DU==="
            du -sb /work/proj/a.txt
            du -sh /work/proj
            du -d 1 /work/proj

            echo "===DF==="
            df -h /work
            df -T /work

            echo "===CHMOD==="
            chmod +x /work/proj/run.sh
            stat -c '%a' /work/proj/run.sh
            chmod 640 /work/proj/a.txt
            stat -c '%a' /work/proj/a.txt

            echo "===TREE==="
            tree -L 2 --noreport /work/proj
            tree -J --noreport /work/proj | jq -r '.[0].type'

            echo "===FILE==="
            file -b /work/proj/img.png
            file -b --mime-type /work/proj/data.json
            file -b /work/proj/script.py
            file -b /work/proj/sub

            echo "===XXD==="
            printf 'ABC' | xxd -p
            printf '414243' | xxd -r -p
            echo ""
            printf 'hello' | xxd | xxd -r
            echo ""

            echo "===ZIP==="
            cd /work/proj
            zip -rq /work/bundle.zip a.txt sub
            unzip -l /work/bundle.zip
            unzip -t /work/bundle.zip
            unzip -p /work/bundle.zip a.txt
            unzip -q /work/bundle.zip -d /work/extracted
            cat /work/extracted/sub/nested.txt

            echo "===WHICH==="
            which jq
            which unzip
            which sh bash
            which ./run.sh
            if which definitely_missing_cmd_xyz; then echo "BAD"; else echo "MISSING_OK"; fi

            echo "===SHELL==="
            bash -c 'echo "BASH_C:$1:$2"' _ foo bar
            sh /work/proj/run.sh alpha beta
            echo 'echo STDIN_SH_OK' | sh
            printf 'one\ntwo\n' | xargs -I{} sh -c 'echo "XARGS:{}"'
            env FOO=bar bash -c 'echo "ENV_SH:$FOO"'
            bash -c "sh -c 'echo NESTED_SH_OK'"
            if sh -e -c 'false; echo SHOULD_NOT_PRINT'; then echo "BAD_E"; else echo "ERREXIT_OK"; fi
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("12\t/work/proj/a.txt\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("nanocell-vfs"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("sqlitevfs"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===CHMOD===\n755\n640\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("├── a.txt\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("directory\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("PNG image data\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("application/json\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("Python script"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("414243\nABC\nhello\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("sub/nested.txt"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("No errors detected"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("nested-content-12345\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("/usr/bin/jq\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("/usr/bin/unzip\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("/usr/bin/sh\n/usr/bin/bash\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("./run.sh\nMISSING_OK\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("BASH_C:foo:bar\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("SCRIPT:alpha:beta\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("STDIN_SH_OK\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("XARGS:one\nXARGS:two\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("ENV_SH:bar\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("NESTED_SH_OK\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("ERREXIT_OK\n"), "stdout={}", res.stdout);
    assert!(!res.stdout.contains("SHOULD_NOT_PRINT"), "stdout={}", res.stdout);
}

#[tokio::test]
async fn executes_shebang_scripts_directly() {
    let engine = make_engine();
    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.mkdir(
            "/work",
            nanocell_vfs::MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file(
            "/work/sh-script.sh",
            b"#!/bin/sh\necho \"SH:$1:$2\"\n",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
        g.write_file(
            "/work/bash-script.sh",
            b"#!/usr/bin/env bash\nprintf 'BASH:%s:%s\\n' \"$1\" \"$2\"\n",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
        g.write_file(
            "/work/err-script.sh",
            b"#!/bin/sh -e\necho \"E:$1\"\n",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
    }

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            set -e
            ./sh-script.sh alpha beta
            ./bash-script.sh gamma delta
            ./err-script.sh err
            cd /work && ./sh-script.sh rel one
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("SH:alpha:beta\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("BASH:gamma:delta\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("E:err\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("SH:rel:one\n"), "stdout={}", res.stdout);
}

#[tokio::test]
async fn toolbox_command_beats_usr_bin_shim_shebang() {
    let engine = make_engine();
    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.write_file(
            "/work/hello.txt",
            b"hello from toolbox\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        // Nanocell's virtual /usr/bin entries are discovery shims, not real scripts.
        // Their `#!/usr/bin/env nanocell` line must not shadow the toolbox command.
        g.write_file(
            "/usr/bin/cat",
            b"#!/usr/bin/env nanocell\n# command: cat\n# runtime: core\n",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
    }

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            "cat /work/hello.txt",
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert_eq!(res.stdout, "hello from toolbox\n");
}

#[tokio::test]
async fn curl_wasm_http_and_network_policy_and_fallback_diagnostics() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let engine = make_engine();
    assert!(engine.registry().has("curl"), "curl.wasm must register curl");

    // Start a lightweight local HTTP/1.1 echo server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("");
                let has_hdr = req.to_ascii_lowercase().contains("x-test: nano");
                let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let resp_body = format!("OK|{first_line}|hdr={has_hdr}|body={body_part}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let vfs = make_vfs();
    vfs.lock()
        .unwrap()
        .mkdir("/work", nanocell_vfs::MkdirOptions { recursive: true, mode: None })
        .unwrap();

    // 1. GET, POST + custom header, and -o file write into VFS
    let script = format!(
        r#"
        set -e
        curl -s http://{addr}/hello
        curl -s -X POST -H 'X-Test: nano' -d 'k=v' http://{addr}/submit
        curl -s -o /work/saved.txt http://{addr}/file
        cat /work/saved.txt
        "#
    );
    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            &script,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("OK|GET /hello HTTP/1.1|hdr=false|body="), "stdout={}", res.stdout);
    assert!(res.stdout.contains("OK|POST /submit HTTP/1.1|hdr=true|body=k=v"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("OK|GET /file HTTP/1.1|hdr=false|body="), "stdout={}", res.stdout);

    // 2. Network disabled (`allow_network: false`) rejects outbound HTTP cleanly
    let offline_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            &format!("curl -sS http://{addr}/blocked"),
            ExecOptions {
                cwd: "/work".to_string(),
                allow_network: false,
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(offline_res.exit_code, 0, "offline curl must fail");

    // 3. Unsupported option / protocol produces diagnostic recognized by OS Sandbox escalation
    let unsup_flag = engine
        .exec_bash(
            Arc::clone(&vfs),
            &format!("curl --proxy http://127.0.0.1:9999 http://{addr}/"),
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(unsup_flag.exit_code, 0);
    assert!(
        unsup_flag.stderr.contains("is not supported"),
        "stderr={}",
        unsup_flag.stderr
    );

    let unsup_proto = engine
        .exec_bash(
            Arc::clone(&vfs),
            "curl ftp://example.com/file.txt",
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(unsup_proto.exit_code, 0);
    assert!(
        unsup_proto.stderr.contains("not supported"),
        "stderr={}",
        unsup_proto.stderr
    );

    server.abort();
}

#[tokio::test]
async fn git_wasm_gitoxide_readonly_and_os_fallback_sentinel() {
    let engine = make_engine();
    assert!(engine.registry().has("git"), "git.wasm must register git");

    // Prepare a real temporary git repo on disk using host git
    let tmp_dir = std::env::temp_dir().join(format!(
        "nanocell-git-core-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let run_host_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&tmp_dir)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("host git must be installed for fixture setup");
        assert!(
            out.status.success(),
            "host git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_host_git(&["init", "-b", "main"]);
    std::fs::write(tmp_dir.join("README.md"), "line1\nline2\n").unwrap();
    run_host_git(&["add", "README.md"]);
    run_host_git(&["commit", "-m", "initial commit"]);
    std::fs::write(tmp_dir.join("README.md"), "line1\nline2\nline3\n").unwrap();
    std::fs::write(tmp_dir.join("app.txt"), "hello\n").unwrap();
    run_host_git(&["add", "README.md", "app.txt"]);
    run_host_git(&["commit", "-m", "second commit"]);
    // Working-tree modification + untracked file
    std::fs::write(tmp_dir.join("README.md"), "line1\nline2-edited\nline3\n").unwrap();
    std::fs::write(tmp_dir.join("untracked.txt"), "new\n").unwrap();

    let overlay = nanocell_vfs::OverlayVfs::new(nanocell_vfs::OverlayVfsOptions::new(&tmp_dir))
        .unwrap();
    let mut mount_vfs = nanocell_vfs::MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mount_vfs)));

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            set -e
            echo "===VER==="
            git --version
            echo "===REVPARSE==="
            git rev-parse --is-inside-work-tree
            git rev-parse --abbrev-ref HEAD
            echo "===STATUS==="
            git status -s
            echo "===LOG==="
            git log --oneline -n 2
            echo "===DIFF==="
            git diff
            echo "===BRANCH==="
            git branch
            echo "===LSFILES==="
            git ls-files
            echo "===CATFILE==="
            git cat-file -t HEAD
            git cat-file -p HEAD:app.txt
            echo "===BLAME==="
            git blame README.md
            echo "===COUNT==="
            git rev-list --count HEAD
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("nanocell-gitoxide"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===REVPARSE===\ntrue\nmain\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("README.md"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("?? untracked.txt"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("second commit"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("initial commit"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("-line2\n+line2-edited\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("* main"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("app.txt\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===CATFILE===\ncommit\nhello\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("Tester"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===COUNT===\n2\n"), "stdout={}", res.stdout);

    // Write/network subcommands emit the OS Sandbox fallback sentinel
    let write_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            "git commit -m 'nope'",
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(write_res.exit_code, 0);
    assert!(
        write_res
            .stderr
            .contains("nanocell-git: unsupported in read-only mode (requires OS Sandbox):"),
        "stderr={}",
        write_res.stderr
    );
    assert_eq!(
        write_res.escalation_hint,
        Some(nanocell_engine::EscalationHint::ToolUnsupported)
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn git_wasm_gitoxide_reads_sha256_repositories() {
    let engine = make_engine();
    assert!(engine.registry().has("git"), "git.wasm must register git");

    let tmp_dir = std::env::temp_dir().join(format!(
        "nanocell-git-sha256-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let run_host_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&tmp_dir)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("host git must be installed for fixture setup");
        assert!(
            out.status.success(),
            "host git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    run_host_git(&["init", "--object-format=sha256", "-b", "main"]);
    let format = run_host_git(&["rev-parse", "--show-object-format"]);
    assert_eq!(
        String::from_utf8_lossy(&format.stdout).trim(),
        "sha256",
        "fixture must use a sha256 object format"
    );

    std::fs::write(tmp_dir.join("README.md"), "sha256 line1\nsha256 line2\n").unwrap();
    std::fs::write(tmp_dir.join("app.txt"), "hello sha256\n").unwrap();
    run_host_git(&["add", "README.md", "app.txt"]);
    run_host_git(&["commit", "-m", "sha256 initial commit"]);
    std::fs::write(tmp_dir.join("README.md"), "sha256 line1\nsha256 line2-edited\n").unwrap();
    std::fs::write(tmp_dir.join("untracked.txt"), "new\n").unwrap();

    let overlay = nanocell_vfs::OverlayVfs::new(nanocell_vfs::OverlayVfsOptions::new(&tmp_dir))
        .unwrap();
    let mut mount_vfs = nanocell_vfs::MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mount_vfs)));

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            set -e
            echo "===VERSION==="
            git --version
            echo "===REVPARSE==="
            git rev-parse --is-inside-work-tree
            git rev-parse --abbrev-ref HEAD
            echo "===HEAD==="
            git rev-parse HEAD
            echo "===STATUS==="
            git status -s
            echo "===LOG==="
            git log --oneline -n 1
            echo "===DIFF==="
            git diff
            echo "===LSFILES==="
            git ls-files
            echo "===CATFILE==="
            git cat-file -t HEAD
            git cat-file -p HEAD:app.txt
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("nanocell-gitoxide"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===REVPARSE===\ntrue\nmain\n"), "stdout={}", res.stdout);
    let head = res
        .stdout
        .split("===HEAD===\n")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .expect("rev-parse HEAD must print an object id");
    assert_eq!(head.len(), 64, "sha256 object id must be 64 hex chars: {head:?}");
    assert!(head.chars().all(|c| c.is_ascii_hexdigit()), "head={head:?}");
    assert!(res.stdout.contains("?? untracked.txt"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("sha256 initial commit"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("-sha256 line2\n+sha256 line2-edited\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("README.md\napp.txt\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===CATFILE===\ncommit\nhello sha256\n"), "stdout={}", res.stdout);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn git_wasm_readonly_extended_subcommands() {
    let engine = make_engine();
    assert!(engine.registry().has("git"), "git.wasm must register git");

    let tmp_dir = std::env::temp_dir().join(format!(
        "nanocell-git-ext-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(tmp_dir.join("src")).unwrap();

    let run_host_git_as = |args: &[&str], name: &str, email: &str, ts: &str| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&tmp_dir)
            .env("GIT_AUTHOR_NAME", name)
            .env("GIT_AUTHOR_EMAIL", email)
            .env("GIT_COMMITTER_NAME", name)
            .env("GIT_COMMITTER_EMAIL", email)
            .env("GIT_AUTHOR_DATE", ts)
            .env("GIT_COMMITTER_DATE", ts)
            .output()
            .expect("host git must be installed for fixture setup");
        assert!(
            out.status.success(),
            "host git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Commit 1 (base) by Alice, annotated tag v1.0
    run_host_git_as(&["init", "-b", "main"], "Alice", "alice@example.com", "1700000000 +0000");
    std::fs::write(tmp_dir.join("README.md"), "alpha\nbeta\ngamma\n").unwrap();
    std::fs::write(tmp_dir.join("src/lib.rs"), "pub fn greet() -> &'static str { \"hello\" }\n").unwrap();
    run_host_git_as(&["add", "."], "Alice", "alice@example.com", "1700000000 +0000");
    run_host_git_as(&["commit", "-m", "initial base"], "Alice", "alice@example.com", "1700000000 +0000");
    run_host_git_as(&["tag", "-a", "v1.0", "-m", "release 1.0"], "Alice", "alice@example.com", "1700000005 +0000");

    // Branch feat from base: Commit 2 by Bob
    run_host_git_as(&["checkout", "-b", "feat"], "Bob", "bob@example.com", "1700000100 +0000");
    std::fs::write(tmp_dir.join("src/feat.rs"), "pub fn feature() -> usize { 42 }\n").unwrap();
    run_host_git_as(&["add", "src/feat.rs"], "Bob", "bob@example.com", "1700000100 +0000");
    run_host_git_as(&["commit", "-m", "add feature"], "Bob", "bob@example.com", "1700000100 +0000");

    // Back to main: Commit 3 by Alice, Commit 4 by Bob, lightweight tag v1.10
    run_host_git_as(&["checkout", "main"], "Alice", "alice@example.com", "1700000200 +0000");
    std::fs::write(tmp_dir.join("src/lib.rs"), "pub fn greet() -> &'static str { \"hello world\" }\npub fn goodbye() {}\n").unwrap();
    run_host_git_as(&["add", "src/lib.rs"], "Alice", "alice@example.com", "1700000200 +0000");
    run_host_git_as(&["commit", "-m", "expand greet"], "Alice", "alice@example.com", "1700000200 +0000");
    run_host_git_as(&["tag", "v1.2"], "Alice", "alice@example.com", "1700000205 +0000");

    std::fs::write(tmp_dir.join("README.md"), "alpha\nbeta-updated\ngamma\nneedle_word here\n").unwrap();
    run_host_git_as(&["add", "README.md"], "Bob", "bob@example.com", "1700000300 +0000");
    run_host_git_as(&["commit", "-m", "update readme"], "Bob", "bob@example.com", "1700000300 +0000");
    run_host_git_as(&["tag", "v1.10"], "Bob", "bob@example.com", "1700000305 +0000");

    let base_sha = String::from_utf8(
        std::process::Command::new("git")
            .args(["rev-parse", "v1.0^{commit}"])
            .current_dir(&tmp_dir)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let overlay = nanocell_vfs::OverlayVfs::new(nanocell_vfs::OverlayVfsOptions::new(&tmp_dir))
        .unwrap();
    let mut mount_vfs = nanocell_vfs::MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mount_vfs)));

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            set -e
            echo "===GREP_WT==="
            git grep -n "needle_word"
            echo "===GREP_CI_REV==="
            git grep -in "HELLO" v1.0 -- src/
            echo "===GREP_FILES==="
            git grep -l "pub fn"
            echo "===GREP_COUNT==="
            git grep -c "pub fn"
            echo "===GREP_MISS==="
            git grep "definitely_missing_xyz" && echo "UNEXPECTED" || echo "MISS_OK:$?"
            echo "===SHOW_REF==="
            git show-ref --heads --tags -d
            echo "===SHOW_REF_VERIFY==="
            git show-ref --verify -s refs/heads/main
            git show-ref --exists refs/tags/v1.0 && echo "EXISTS_OK"
            echo "===FOR_EACH_REF==="
            git for-each-ref --sort=-v:refname --format="%(refname:short)|%(objecttype)|%(subject)" refs/tags
            echo "===FOR_EACH_HEADS==="
            git for-each-ref --format="%(HEAD)%(refname:short)" refs/heads
            echo "===SYMB_REF==="
            git symbolic-ref HEAD
            git symbolic-ref --short HEAD
            echo "===DESCRIBE_ANN==="
            git describe
            echo "===DESCRIBE_TAGS==="
            git describe --tags --exact-match
            echo "===DESCRIBE_LONG==="
            git describe --tags --long
            echo "===DESCRIBE_ABBREV0==="
            git describe --abbrev=0
            echo "===DESCRIBE_MATCH==="
            git describe --tags --match "v1.2"
            echo "===SHORTLOG_SN==="
            git shortlog -sn HEAD
            echo "===SHORTLOG_SNE==="
            git shortlog -sne v1.0..HEAD
            echo "===DIFF_TREE_HEAD==="
            git diff-tree --no-commit-id --name-status -r HEAD
            echo "===DIFF_TREE_ROOT==="
            git diff-tree --root --no-commit-id --name-only -r v1.0
            echo "===DIFF_TREE_2==="
            git diff-tree --name-only -r v1.0 HEAD
            echo "===MERGE_BASE==="
            git merge-base main feat
            echo "===IS_ANCESTOR==="
            git merge-base --is-ancestor v1.0 main && echo "ANC_TRUE"
            git merge-base --is-ancestor feat main && echo "UNEXPECTED" || echo "ANC_FALSE:$?"
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr={}\nstdout={}", res.stderr, res.stdout);
    assert!(res.stdout.contains("README.md:4:needle_word here"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("v1.0:src/lib.rs:1:pub fn greet()"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===GREP_FILES===\nsrc/lib.rs\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===GREP_COUNT===\nsrc/lib.rs:2\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===GREP_MISS===\nMISS_OK:1\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("refs/heads/main"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("refs/tags/v1.0^{}"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("EXISTS_OK"), "stdout={}", res.stdout);
    // Natural version sort descending: v1.10 before v1.2 before v1.0
    let fer_section = res.stdout.split("===FOR_EACH_REF===\n").nth(1).unwrap().split("===FOR_EACH_HEADS===").next().unwrap();
    let fer_lines: Vec<&str> = fer_section.lines().collect();
    assert_eq!(fer_lines.len(), 3, "fer_section={fer_section}");
    assert!(fer_lines[0].starts_with("v1.10|commit|update readme"), "line0={}", fer_lines[0]);
    assert!(fer_lines[1].starts_with("v1.2|commit|expand greet"), "line1={}", fer_lines[1]);
    assert!(fer_lines[2].starts_with("v1.0|tag|release 1.0"), "line2={}", fer_lines[2]);
    assert!(res.stdout.contains("*main"), "stdout={}", res.stdout);
    assert!(res.stdout.contains(" feat"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===SYMB_REF===\nrefs/heads/main\nmain\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DESCRIBE_ANN===\nv1.0-2-g"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DESCRIBE_TAGS===\nv1.10\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DESCRIBE_LONG===\nv1.10-0-g"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DESCRIBE_ABBREV0===\nv1.0\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DESCRIBE_MATCH===\nv1.2-1-g"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("     2\tAlice\n     1\tBob\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("Alice <alice@example.com>"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("Bob <bob@example.com>"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DIFF_TREE_HEAD===\nM\tREADME.md\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DIFF_TREE_ROOT===\nREADME.md\nsrc/lib.rs\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===DIFF_TREE_2===\nREADME.md\nsrc/lib.rs\n"), "stdout={}", res.stdout);
    assert!(res.stdout.contains(&format!("===MERGE_BASE===\n{base_sha}\n")), "stdout={}", res.stdout);
    assert!(res.stdout.contains("===IS_ANCESTOR===\nANC_TRUE\nANC_FALSE:1\n"), "stdout={}", res.stdout);

    // symbolic-ref write must escalate cleanly to OS Sandbox sentinel
    let sym_write = engine
        .exec_bash(
            Arc::clone(&vfs),
            "git symbolic-ref HEAD refs/heads/feat",
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(sym_write.exit_code, 0);
    assert!(
        sym_write
            .stderr
            .contains("nanocell-git: unsupported in read-only mode (requires OS Sandbox):"),
        "stderr={}",
        sym_write.stderr
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn register_wasip3_supports_wasi_http_aliases_and_rejects_core_modules() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let engine = make_engine();

    // 1. Core Wasm module (layer 0) must be rejected with a clear WASI 0.3 diagnostic
    let core_empty = b"\x00asm\x01\x00\x00\x00";
    let err = engine
        .register_wasip3_bytes("bad-core", core_empty, RegisterWasmOptions::default())
        .unwrap_err();
    assert!(
        err.to_string().contains("WASI 0.3 (wasm32-wasip3) Component"),
        "unexpected error: {err}"
    );

    // 2. Dynamically register a WASI 0.3 HTTP component (`curl.wasm`) under custom command + alias
    let curl_path = wasm_dir().join("curl.wasm");
    engine
        .register_wasip3_file(
            "my-fetch",
            &curl_path,
            RegisterWasmOptions {
                argv_prefix: None,
                component_name: Some("custom-http-cli".to_string()),
                aliases: vec!["my-fetch-alias".to_string()],
            },
        )
        .unwrap();
    assert!(engine.registry().has("my-fetch"));
    assert!(engine.registry().has("my-fetch-alias"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nwasip3-ok\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
    let ok = engine
        .exec_bash(
            Arc::clone(&vfs),
            &format!("my-fetch -s http://{addr}/a && my-fetch-alias -s http://{addr}/b"),
            ExecOptions {
                allow_network: true,
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok.exit_code, 0, "stderr={}", ok.stderr);
    assert_eq!(ok.stdout, "wasip3-ok\nwasip3-ok\n");

    // 3. NetworkPolicy blocks the dynamically registered WASI 0.3 HTTP plugin and records telemetry
    let blocked = engine
        .exec_bash(
            Arc::clone(&vfs),
            &format!("my-fetch -s http://{addr}/denied"),
            ExecOptions {
                allow_network: false,
                timeout_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(blocked.exit_code, 0);
    assert!(blocked.network_blocked_count >= 1);

    server.abort();
}

#[tokio::test]
async fn native_grep_builtin_and_patched_rg_stdin_parity() {
    let engine = make_engine();
    let vfs = make_vfs();
    {
        let mut g = vfs.lock().unwrap();
        g.write_file(
            "/work/src/main.rs",
            b"fn alpha() {}\nfn beta() {}\nfn alpha_two() {}\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file(
            "/work/src/util.txt",
            b"alpha literal (x+y)\nBETA upper\n",
            WriteFileOptions::default(),
        )
        .unwrap();
        g.write_file(
            "/work/ignored/skip.rs",
            b"fn alpha() {}\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }

    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
set -e
# 1. Native GNU grep: BRE (`\|`, literal `+`/`()`), ERE (`-E`), fixed (`-F`), `-w`, `-o`, `-i`, `-n`, `-v`, `-m`
echo "BRE=$(printf 'foo\nbar\nbaz\n' | grep 'foo\|baz' | tr '\n' ',')"
echo "BRE_LIT=$(grep '(x+y)' /work/src/util.txt)"
echo "ERE=$(grep -E 'alpha|BETA' /work/src/util.txt | wc -l | tr -d ' ')"
echo "WORD=$(grep -w -o alpha /work/src/main.rs)"
echo "FIXED=$(printf 'a.b\naxb\n' | grep -F 'a.b')"
echo "MAX=$(grep -m 1 alpha /work/src/main.rs)"
# 2. Recursive filtering: `--include`, `--exclude`, `--exclude-dir`
echo "REC=$(grep -r --include='*.rs' --exclude-dir=ignored -l alpha /work)"
# 3. `-f -` reading patterns from stdin + process substitution `<(...)`
echo "FSTDIN=$(printf 'beta\n' | grep -f - /work/src/main.rs)"
echo "PROCSUB=$(grep -i beta <(printf 'one\nBETA\ntwo\n'))"
# 4. `-q` exits 0 immediately even if a later file is missing; missing file alone exits 2
grep -q alpha /work/src/main.rs /work/nonexistent && echo "Q_OK=0"
set +e
grep alpha /work/nonexistent 2>/dev/null
echo "MISS_RC=$?"
set -e
# 5. Patched rg.wasm native stdin detection (pipe, empty pipe, no stdin -> ./, `-f -`)
echo "RG_PIPE=$(printf 'rg_hit\nrg_miss\n' | rg rg_hit)"
set +e
true | rg alpha
echo "RG_EMPTY_RC=$?"
set -e
echo "RG_CWD=$(rg -l 'fn beta' | tr '\n' ',')"
echo "RG_FSTDIN=$(printf 'alpha_two\n' | rg -f - -l)"
"#,
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(r.exit_code, 0, "stdout={} stderr={}", r.stdout, r.stderr);
    assert!(r.stdout.contains("BRE=foo,baz,"), "stdout={}", r.stdout);
    assert!(
        r.stdout.contains("BRE_LIT=alpha literal (x+y)"),
        "stdout={}",
        r.stdout
    );
    assert!(r.stdout.contains("ERE=2"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("WORD=alpha"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("FIXED=a.b"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("MAX=fn alpha() {}"), "stdout={}", r.stdout);
    assert!(
        r.stdout.contains("REC=/work/src/main.rs"),
        "stdout={}",
        r.stdout
    );
    assert!(!r.stdout.contains("skip.rs"), "stdout={}", r.stdout);
    assert!(
        r.stdout.contains("FSTDIN=fn beta() {}"),
        "stdout={}",
        r.stdout
    );
    assert!(r.stdout.contains("PROCSUB=BETA"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("Q_OK=0"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("MISS_RC=2"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("RG_PIPE=rg_hit"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("RG_EMPTY_RC=1"), "stdout={}", r.stdout);
    assert!(
        r.stdout.contains("RG_CWD=src/main.rs,"),
        "stdout={}",
        r.stdout
    );
    assert!(
        r.stdout.contains("RG_FSTDIN=src/main.rs"),
        "stdout={}",
        r.stdout
    );

    // 6. Rebuilt coreutils.wasm embeds real en-US locales (native `sort -c` on file & stdin, real `--help`)
    {
        let mut g = vfs.lock().unwrap();
        g.write_file("/work/unsorted.txt", b"b\na\n", WriteFileOptions::default())
            .unwrap();
    }
    let sort_file = engine
        .exec_bash(
            Arc::clone(&vfs),
            "sort -c /work/unsorted.txt",
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sort_file.exit_code, 1);
    assert!(
        sort_file.stderr.contains("disorder: a"),
        "expected native disorder diagnostic, got stderr={}",
        sort_file.stderr
    );
    assert!(
        !sort_file.stderr.contains("sort-error-disorder"),
        "got untranslated Fluent key: {}",
        sort_file.stderr
    );

    let sort_stdin = engine
        .exec_bash(
            Arc::clone(&vfs),
            "printf '2\n1\n' | sort -c",
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sort_stdin.exit_code, 1);
    assert!(
        sort_stdin.stderr.contains("disorder: 1"),
        "expected native stdin disorder diagnostic, got stderr={}",
        sort_stdin.stderr
    );

    let ls_help = engine
        .exec_bash(
            Arc::clone(&vfs),
            "ls --help",
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ls_help.exit_code, 0, "stderr={}", ls_help.stderr);
    assert!(
        !ls_help.stdout.contains("ls-help-all"),
        "ls --help still contains raw Fluent key: {}",
        ls_help.stdout
    );
}

#[tokio::test]
async fn manifest_autodiscovery_runs_real_toolbox_components() {
    let dir = wasm_dir();
    if !dir.join("brush.wasm").exists()
        || nanocell_engine::discover_toolbox_manifest(&dir).is_none()
    {
        return;
    }

    let meta = nanocell_engine::discover_toolbox_metadata(Some(&dir));
    assert!(meta.wasm_files.contains(&"utils.wasm".to_string()));
    assert!(meta.wasm_files.contains(&"xml.wasm".to_string()));
    assert!(meta.wasm_files.contains(&"curl.wasm".to_string()));

    let engine = NanocellEngine::new(EngineOptions {
        wasm_dir: Some(dir),
        aot_cache: false,
        ..Default::default()
    })
    .unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(nanocell_vfs::MemoryVfs::new())));
    vfs.lock()
        .unwrap()
        .mkdir(
            "/work",
            nanocell_vfs::MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();

    let has_cmd = |cmd: &str| meta.wasm_toolbox_commands.iter().any(|c| c == cmd);

    let mut script = String::from(
        r#"
set -e
printf '\x00hello-auto\x00' | strings
printf 'abcd\n' | rev
jo greeting=nanocell
printf '<root><item>xml-ok</item></root>\n' | xmllint --xpath 'string(/root/item)' -
echo
wget --version | head -n 1
xh --version | head -n 1
"#,
    );

    // Extended commands introduced in consolidated toolbox manifests (v0.3.14+).
    let has_extended_utils = has_cmd("envsubst")
        && has_cmd("uuidgen")
        && has_cmd("ulid")
        && has_cmd("urlencode")
        && has_cmd("urldecode")
        && has_cmd("semver");
    if has_extended_utils {
        script.push_str(
            r#"
NAME=nanocell envsubst <<< 'hello $NAME'
uuidgen | wc -c
ulid | wc -c
urlencode 'a b&c=1'
urldecode 'a%20b%26c%3D1'
semver compare 1.2.0 1.3.0
"#,
        );
    }

    let has_extended_xml = has_cmd("htmlq") && has_cmd("html2md");
    if has_extended_xml {
        script.push_str(
            r#"
printf '<div><h1>Title</h1><p>Body</p></div>' | htmlq -t h1
printf '<h1>Title</h1><p>Hello <b>World</b></p>' | html2md
"#,
        );
    }

    let res = engine
        .exec_bash(
            Arc::clone(&vfs),
            &script,
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(res.exit_code, 0, "stdout={} stderr={}", res.stdout, res.stderr);
    assert!(res.stdout.contains("hello-auto"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("dcba"), "stdout={}", res.stdout);
    assert!(res.stdout.contains(r#"{"greeting":"nanocell"}"#), "stdout={}", res.stdout);
    assert!(res.stdout.contains("xml-ok"), "stdout={}", res.stdout);
    if has_extended_utils {
        assert!(res.stdout.contains("hello nanocell"), "stdout={}", res.stdout);
        assert!(res.stdout.contains("a%20b%26c%3D1"), "stdout={}", res.stdout);
        assert!(res.stdout.contains("a b&c=1"), "stdout={}", res.stdout);
    }
    if has_extended_xml {
        assert!(res.stdout.contains("Title"), "stdout={}", res.stdout);
        assert!(res.stdout.contains("**World**"), "stdout={}", res.stdout);
    }
}
