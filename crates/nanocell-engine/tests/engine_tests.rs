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
        .join("packages/runtime-brush/wasm")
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
    let max_avg_ms = if cfg!(debug_assertions) { 100.0 } else { 15.0 };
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
    engine
        .register_wasm_file(
            "my-strings",
            &wasm_dir().join("strings.wasm"),
            RegisterWasmOptions::default(),
        )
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
async fn monty_wasm_python3_in_l2_pipelines_and_policy() {
    let engine = make_engine();
    assert!(engine.registry().has("python3"), "monty.wasm must register python3");
    assert!(engine.registry().has("python"), "monty.wasm must register python");

    let inner = SqliteVfs::in_memory().unwrap();
    let policy = PolicyVfs::new(
        inner,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/work/secrets".into(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/work/ro".into(),
                    access: FsAccessLevel::Ro,
                },
            ],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(policy)));
    {
        let mut g = vfs.lock().unwrap();
        g.mkdir("/work", nanocell_vfs::MkdirOptions { recursive: true, mode: None }).unwrap();
        g.write_file("/work/nums.json", b"[10, 20, 30]\n", WriteFileOptions::default()).unwrap();
        g.write_file(
            "/work/sum.py",
            b"import json\nfrom pathlib import Path\nnums = json.loads(Path('/work/nums.json').read_text())\nPath('/work/out.txt').write_text(str(sum(nums)))\nprint(f'sum={sum(nums)}')\n",
            WriteFileOptions::default(),
        ).unwrap();
    }

    let r = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"
            python3 -V
            python3 -c "import json; print(json.dumps({'ok': True}))" | jq -r .ok
            python3 /work/sum.py
            printf "1,2,3,4" | python3 -c 'print(sum(int(x) for x in stdin_text.split(",")))'
            printf "print(6*7)\n" | python
            python3 -c 'from pathlib import Path; Path("/work/secrets/k.txt").read_text()' 2>/dev/null || echo "DENY_OK"
            python3 -c 'from pathlib import Path; Path("/work/ro/x.txt").write_text("no")' 2>/dev/null || echo "RO_OK"
            "#,
            ExecOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(r.exit_code, 0, "stdout={} stderr={}", r.stdout, r.stderr);
    assert!(r.stdout.contains("Python 3.12.0 (nanocell-monty)"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("true\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("sum=60\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("10\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("42\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("DENY_OK\n"), "stdout={}", r.stdout);
    assert!(r.stdout.contains("RO_OK\n"), "stdout={}", r.stdout);
    assert_eq!(vfs.lock().unwrap().read_text_file("/work/out.txt").unwrap(), "60");

    // Epoch hard timeout + atomic rollback on infinite Python loop
    let t0 = std::time::Instant::now();
    let timeout_res = engine
        .exec_bash(
            Arc::clone(&vfs),
            r#"python3 -c 'from pathlib import Path; Path("/work/out.txt").write_text("dirty");
while True:
    pass'"#,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(80),
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(timeout_res.timed_out);
    assert_eq!(timeout_res.exit_code, 124);
    assert!(t0.elapsed().as_millis() < 1500);
    assert_eq!(vfs.lock().unwrap().read_text_file("/work/out.txt").unwrap(), "60");
    println!("[monty.wasm L2 python3] all checks + epoch timeout rollback passed in {:.2}ms!", t0.elapsed().as_secs_f64() * 1000.0);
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
