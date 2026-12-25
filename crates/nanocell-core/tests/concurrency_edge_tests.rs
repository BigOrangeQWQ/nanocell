use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nanocell_core::{
    ExecRuntime, NanocellRuntime, RuntimeConfig, SessionConfig, SessionExecRequest,
};

fn toolbox_wasm_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist/toolbox-wasm/base");
    dir.join("brush.wasm").exists().then_some(dir)
}

#[tokio::test]
async fn concurrent_mixed_runtime_sessions_share_runtime_with_full_isolation() {
    let Some(wasm_dir) = toolbox_wasm_dir() else {
        return;
    };
    let rt = Arc::new(
        NanocellRuntime::new(RuntimeConfig {
            wasm_dir: Some(wasm_dir),
            aot_cache: false,
            ..RuntimeConfig::default()
        })
        .expect("NanocellRuntime::new"),
    );

    let mut handles = Vec::new();
    for idx in 0..6usize {
        let rt_clone = Arc::clone(&rt);
        handles.push(tokio::spawn(async move {
            let session = Arc::new(
                rt_clone
                    .create_session(SessionConfig::default())
                    .expect("create_session"),
            );

            let s1 = Arc::clone(&session);
            let s2 = Arc::clone(&session);
            let s3 = Arc::clone(&session);

            let (r_bash, r_js, r_py) = tokio::join!(
                s1.exec(
                    SessionExecRequest {
                        code: format!(
                            "echo 'bash-{idx}' > /work/b.txt && cat /work/b.txt"
                        ),
                        runtime: ExecRuntime::Bash,
                        ..SessionExecRequest::default()
                    },
                    Vec::new(),
                    None,
                ),
                s2.exec(
                    SessionExecRequest {
                        code: format!(
                            "fs.writeFile('/work/j.txt', 'js-{idx}'); return fs.readFile('/work/j.txt');"
                        ),
                        runtime: ExecRuntime::Ts,
                        ..SessionExecRequest::default()
                    },
                    Vec::new(),
                    None,
                ),
                s3.exec(
                    SessionExecRequest {
                        code: format!(
                            "from pathlib import Path\nPath('/work/p.txt').write_text('py-{idx}')\nPath('/work/p.txt').read_text()"
                        ),
                        runtime: ExecRuntime::Py,
                        ..SessionExecRequest::default()
                    },
                    Vec::new(),
                    None,
                ),
            );

            let r_bash = r_bash.expect("bash exec");
            let r_js = r_js.expect("js exec");
            let r_py = r_py.expect("py exec");
            assert_eq!(r_bash.exit_code, 0);
            assert_eq!(r_bash.stdout.trim(), format!("bash-{idx}"));
            assert_eq!(r_js.exit_code, 0);
            assert_eq!(r_js.value_json.as_deref(), Some(format!("\"js-{idx}\"").as_str()));
            assert_eq!(r_py.exit_code, 0);
            assert_eq!(r_py.value_json.as_deref(), Some(format!("\"py-{idx}\"").as_str()));
        }));
    }

    for h in handles {
        h.await.expect("session task join");
    }
}

#[tokio::test]
async fn inline_crlf_shebang_preserves_stdin_args_and_creates_real_tmp() {
    let Some(wasm_dir) = toolbox_wasm_dir() else {
        return;
    };
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .expect("NanocellRuntime::new");
    let session = rt
        .create_session(SessionConfig::default())
        .expect("create_session");

    let res = session
        .exec(
            SessionExecRequest {
                code: "#!/usr/bin/env python3\r\nimport json\r\nprint(json.dumps({'in': stdin_text.strip(), 'args': argv[1:]}))\r\n".to_string(),
                args: vec!["one".to_string(), "two three".to_string(), "it's".to_string()],
                runtime: ExecRuntime::Bash,
                ..SessionExecRequest::default()
            },
            b"piped-body\n".to_vec(),
            None,
        )
        .await
        .expect("shebang exec");

    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    let parsed: serde_json::Value = serde_json::from_str(res.stdout.trim()).expect("json");
    assert_eq!(parsed["in"], "piped-body");
    assert_eq!(
        parsed["args"],
        serde_json::json!(["one", "two three", "it's"])
    );

    // `/tmp` created at root, NOT `/work/tmp`, and no leftover temp script files
    let vfs = session.shared_vfs();
    let mut g = vfs.lock().unwrap();
    assert!(g.exists("/tmp"));
    assert!(!g.exists("/work/tmp"));
    let leftovers: Vec<_> = g
        .readdir("/tmp")
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.name.starts_with("nanocell-sb-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover shebang temp files: {leftovers:?}");
}

#[tokio::test]
async fn abort_handle_cancels_only_target_execution_and_emits_interpreter_escalation_hint() {
    let Some(wasm_dir) = toolbox_wasm_dir() else {
        return;
    };
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .expect("NanocellRuntime::new");
    let session = Arc::new(
        rt.create_session(SessionConfig::default())
            .expect("create_session"),
    );

    let abort_target = rt.create_abort_handle();
    let abort_trigger = abort_target.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        abort_trigger.abort();
    });

    let (aborted_res, sibling_res) = tokio::join!(
        session.exec(
            SessionExecRequest {
                code: "while (true) {}".to_string(),
                runtime: ExecRuntime::Js,
                env: BTreeMap::new(),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            Some(abort_target),
        ),
        session.exec(
            SessionExecRequest {
                code: "python3 -c 'import sqlite3'".to_string(),
                runtime: ExecRuntime::Bash,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ),
    );

    let aborted_res = aborted_res.expect("aborted exec returned result");
    assert!(aborted_res.aborted, "expected target exec to be aborted");

    let sibling_res = sibling_res.expect("sibling exec");
    assert_ne!(sibling_res.exit_code, 0);
    assert!(!sibling_res.aborted);
    assert_eq!(
        sibling_res.escalation_hint.as_deref(),
        Some("interpreter-unsupported")
    );
}
