//! Rust-side memory usage & growth regression tests for `nanocell-core`.
//!
//! Guards against unbounded memory leaks across sustained Core Sandbox execution
//! (Bash/WASI pipelines, QuickJS TS, Monty Python, large stdin pipes), session
//! lifecycle create/drop churn, multi-session scaling, and SQLite VFS snapshot/GC churn.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// All tests in this file measure process-wide physical memory (`proc_pid_rusage` /
/// `/proc/self/smaps_rollup`), so serialize them to prevent concurrent Wasmtime AOT
/// compilations in sibling tests from contaminating each other's RSS/PSS deltas.
static PROCESS_MEM_TEST_LOCK: Mutex<()> = Mutex::new(());

use nanocell_core::{
    ExecRuntime, NanocellRuntime, PtcToolResponse, PtcToolSpec, RuntimeConfig, SessionConfig,
    SessionExecRequest,
};

fn toolbox_wasm_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist/toolbox-wasm/base");
    dir.join("brush.wasm").exists().then_some(dir)
}

#[cfg(target_os = "macos")]
fn current_physical_bytes() -> Option<u64> {
    unsafe {
        let mut info: libc::rusage_info_v4 = std::mem::zeroed();
        let ret = libc::proc_pid_rusage(
            std::process::id() as libc::c_int,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        );
        if ret == 0 {
            Some(info.ri_phys_footprint)
        } else {
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn current_physical_bytes() -> Option<u64> {
    if let Ok(text) = std::fs::read_to_string("/proc/self/smaps_rollup") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Pss:")
                && let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
            {
                return Some(kb * 1024);
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
            {
                return Some(kb * 1024);
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn current_physical_bytes() -> Option<u64> {
    None
}

fn delta_mib(before: Option<u64>, after: Option<u64>) -> Option<f64> {
    match (before, after) {
        (Some(b), Some(a)) => Some((a as f64 - b as f64) / (1024.0 * 1024.0)),
        _ => None,
    }
}

fn make_test_runtime() -> Option<NanocellRuntime> {
    let wasm_dir = toolbox_wasm_dir()?;
    Some(
        NanocellRuntime::new(RuntimeConfig {
            wasm_dir: Some(wasm_dir),
            aot_cache: true,
            ..RuntimeConfig::default()
        })
        .expect("NanocellRuntime::new"),
    )
}

#[test]
fn sustained_core_exec_memory_stays_bounded() {
    let _guard = PROCESS_MEM_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(rt) = make_test_runtime() else {
        return;
    };
    let session = rt
        .create_session(SessionConfig::default())
        .expect("create_session");
    session
        .vfs_write_file("/work/words.txt", b"banana\napple\ncherry\napple\n", true)
        .expect("write words.txt");
    session.register_ptc_tools(vec![PtcToolSpec {
        name: "echo_tag".to_string(),
        description: "Echo a tag".to_string(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": { "tag": { "type": "string" } },
            "required": ["tag"]
        }),
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|req| {
        Box::pin(async move {
            let tag = req.args["tag"].as_str().unwrap_or("");
            Some(PtcToolResponse::ok_json(serde_json::json!({ "echo": tag })))
        })
    })));

    let big_stdin = vec![b'x'; 512 * 1024];

    // Warmup all runtimes & WASI components so one-time initialization is excluded
    for _ in 0..5 {
        let r1 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "cat /work/words.txt | sort | uniq -c".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r1.exit_code, 0);

        let r2 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "const r = await ptc.echo_tag({ tag: 'ts' }); return r.data.echo;"
                        .to_string(),
                    runtime: ExecRuntime::Ts,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r2.exit_code, 0);

        let r3 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "r = await ptc.echo_tag(tag='py')\nr['data']['echo']".to_string(),
                    runtime: ExecRuntime::Py,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r3.exit_code, 0);

        let r4 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "wc -c".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                big_stdin.clone(),
                None,
            ))
            .unwrap();
        assert_eq!(r4.exit_code, 0);
    }

    let before = current_physical_bytes();

    for i in 0..30 {
        let r1 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "cat /work/words.txt | sort | uniq -c".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r1.exit_code, 0);

        let r2 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: format!(
                        "const r = await ptc.echo_tag({{ tag: 'ts-{i}' }}); fs.writeFile('/work/t.txt', r.data.echo); return r.data.echo;"
                    ),
                    runtime: ExecRuntime::Ts,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r2.exit_code, 0);

        let r3 = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: format!(
                        "r = await ptc.echo_tag(tag='py-{i}')\nlen(r['data']['echo'])"
                    ),
                    runtime: ExecRuntime::Py,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r3.exit_code, 0);

        if i % 3 == 0 {
            let r4 = rt
                .block_on(session.exec(
                    SessionExecRequest {
                        code: "wc -c".to_string(),
                        runtime: ExecRuntime::Bash,
                        ..SessionExecRequest::default()
                    },
                    big_stdin.clone(),
                    None,
                ))
                .unwrap();
            assert_eq!(r4.exit_code, 0);
        }
    }

    let after = current_physical_bytes();
    if let Some(growth_mib) = delta_mib(before, after) {
        assert!(
            growth_mib < 48.0,
            "sustained mixed Core exec grew physical memory by {growth_mib:.2} MiB (expected < 48 MiB)"
        );
    }
}

#[test]
fn session_lifecycle_churn_memory_stays_bounded() {
    let _guard = PROCESS_MEM_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(rt) = make_test_runtime() else {
        return;
    };

    // Warmup
    for _ in 0..3 {
        let s = rt.create_session(SessionConfig::default()).unwrap();
        s.vfs_write_file("/work/hello.txt", b"hello\n", true).unwrap();
        let r = rt
            .block_on(s.exec(
                SessionExecRequest {
                    code: "cat /work/hello.txt".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r.exit_code, 0);
    }

    let before = current_physical_bytes();

    for i in 0..25 {
        let s = rt.create_session(SessionConfig::default()).unwrap();
        s.vfs_write_file("/work/data.txt", format!("cycle-{i}\n").as_bytes(), true)
            .unwrap();
        let snap = s.snapshot_create(Some("s")).unwrap();
        let r1 = rt
            .block_on(s.exec(
                SessionExecRequest {
                    code: "cat /work/data.txt".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r1.exit_code, 0);
        let r2 = rt
            .block_on(s.exec(
                SessionExecRequest {
                    code: "return fs.readFile('/work/data.txt').length;".to_string(),
                    runtime: ExecRuntime::Ts,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r2.exit_code, 0);
        let r3 = rt
            .block_on(s.exec(
                SessionExecRequest {
                    code: "sum(range(20))".to_string(),
                    runtime: ExecRuntime::Py,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r3.exit_code, 0);
        s.snapshot_rollback(&snap.id).unwrap();
        s.snapshot_delete(&snap.id).unwrap();
        let _ = s.vfs_gc().unwrap();
        drop(s);
    }

    let after = current_physical_bytes();
    if let Some(growth_mib) = delta_mib(before, after) {
        assert!(
            growth_mib < 48.0,
            "25 session create/exec/drop cycles grew physical memory by {growth_mib:.2} MiB (expected < 48 MiB)"
        );
    }
}

#[test]
fn multi_session_scaling_stays_lightweight() {
    let _guard = PROCESS_MEM_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(rt) = make_test_runtime() else {
        return;
    };

    // Warm shared runtime once (including `coreutils.wasm` via `cat` so cold AOT compile
    // happens before the baseline measurement).
    {
        let warm = rt.create_session(SessionConfig::default()).unwrap();
        warm.vfs_write_file("/work/warm.txt", b"warm\n", true)
            .unwrap();
        let _ = rt
            .block_on(warm.exec(
                SessionExecRequest {
                    code: "cat /work/warm.txt".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
    }

    let before = current_physical_bytes();
    let count = 20usize;
    let mut sessions = Vec::with_capacity(count);
    for idx in 0..count {
        let s = rt.create_session(SessionConfig::default()).unwrap();
        s.vfs_write_file("/work/id.txt", format!("id-{idx}").as_bytes(), true)
            .unwrap();
        let r = rt
            .block_on(s.exec(
                SessionExecRequest {
                    code: "cat /work/id.txt".to_string(),
                    runtime: ExecRuntime::Bash,
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(r.exit_code, 0);
        sessions.push(s);
    }

    let at_peak = current_physical_bytes();
    if let Some(growth_mib) = delta_mib(before, at_peak) {
        let per_session = growth_mib / count as f64;
        assert!(
            per_session < 6.0,
            "20 concurrent sessions used {growth_mib:.2} MiB ({per_session:.2} MiB/session, expected < 6.0 MiB/session)"
        );
    }
    drop(sessions);
}

#[test]
fn vfs_snapshot_rollback_gc_churn_stays_bounded() {
    let _guard = PROCESS_MEM_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(rt) = make_test_runtime() else {
        return;
    };
    let session = rt.create_session(SessionConfig::default()).unwrap();
    let payload = "const line = 'nanocell-vfs-memory-check';\n".repeat(25).into_bytes();

    for f in 0..40 {
        session
            .vfs_write_file(&format!("/work/file-{f}.ts"), &payload, true)
            .unwrap();
    }

    let before = current_physical_bytes();
    for cycle in 0..60 {
        let snap = session.snapshot_create(Some("snap")).unwrap();
        let mut mutated = format!("// {cycle}\n").into_bytes();
        mutated.extend_from_slice(&payload);
        for f in 0..20 {
            session
                .vfs_write_file(&format!("/work/file-{f}.ts"), &mutated, true)
                .unwrap();
        }
        session.snapshot_rollback(&snap.id).unwrap();
        session.snapshot_delete(&snap.id).unwrap();
        if cycle % 10 == 0 {
            let _ = session.vfs_gc().unwrap();
        }
    }
    let _ = session.vfs_gc().unwrap();

    let after = current_physical_bytes();
    if let Some(growth_mib) = delta_mib(before, after) {
        assert!(
            growth_mib < 32.0,
            "60 VFS snapshot/rollback/gc cycles grew physical memory by {growth_mib:.2} MiB (expected < 32 MiB)"
        );
    }
}
