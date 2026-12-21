use super::*;
use crate::mount::HostMountMode;
use crate::ptc::{PtcPayload, PtcToolResponse};
use crate::staging::{StagedInvocation, StagedPathField, StagedPathRole, StagingLimits};

#[test]
fn quickjs_ptc_preserves_binary_payload_without_utf8_corruption() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();
    session.register_ptc_tools(vec![PtcToolSpec {
        name: "get_png_header".to_string(),
        description: "Return PNG magic bytes".to_string(),
        parameters_schema: serde_json::json!({ "type": "object" }),
        returns_binary: true,
        max_binary_input_bytes: None,
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|_req| {
        Box::pin(async {
            Some(PtcToolResponse::ok_binary(
                "image/png",
                vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
            ))
        })
    })));

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
                    const r = await ptc.get_png_header({});
                    if (!r.ok) throw new Error(r.error);
                    const bytes: Uint8Array = r.binary;
                    fs.writeFile('/work/magic.bin', bytes);
                    return [bytes[0], bytes[1], bytes.length];
                "#
                .to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert_eq!(res.value_json.as_deref(), Some("[137,80,8]"));
    let saved = session.vfs_read_file("/work/magic.bin").unwrap();
    assert_eq!(saved, vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
}

#[test]
fn monty_ptc_supports_direct_async_kwargs_and_binary_bytes() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();
    session.register_ptc_tools(vec![PtcToolSpec {
        name: "echo_bytes".to_string(),
        description: "Echo raw bytes".to_string(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": { "tag": { "type": "string" } }
        }),
        returns_binary: true,
        max_binary_input_bytes: None,
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|req| {
        Box::pin(async move {
            let tag = req.args["tag"].as_str().unwrap_or("");
            let mut out = vec![0xFF, 0x00];
            out.extend_from_slice(tag.as_bytes());
            Some(PtcToolResponse::ok_binary("application/octet-stream", out))
        })
    })));

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
import asyncio

async def main():
    r = await echo_bytes(tag="ok")
    data = r["binary"]
    return [len(data), data[0], data[1]]

await main()
"#
                .to_string(),
                tier: ExecTier::Py,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert_eq!(res.value_json.as_deref(), Some("[4,255,0]"));
}

#[test]
fn quickjs_invokes_staged_external_tool_transparently() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();
    session
        .vfs_write_file("/work/a.svg", b"<svg/>", true)
        .unwrap();

    session.register_staged_tools(vec![StagedToolSpec {
        name: "render_svg".to_string(),
        namespace: None,
        description: "Render SVG to GIF".to_string(),
        parameters_schema: serde_json::json!({ "type": "object" }),
        path_fields: vec![
            StagedPathField {
                field: "svgPath".to_string(),
                role: StagedPathRole::InputFile,
                required: true,
            },
            StagedPathField {
                field: "outPath".to_string(),
                role: StagedPathRole::OutputFile,
                required: true,
            },
        ],
        limits: StagingLimits::default(),
    }]);
    session.set_staged_handler(Some(Arc::new(|inv: StagedInvocation| {
        Box::pin(async move {
            let in_path = inv.staged_args["svgPath"].as_str().unwrap().to_string();
            let out_path = inv.staged_args["outPath"].as_str().unwrap().to_string();
            let svg = std::fs::read(&in_path).unwrap();
            let mut gif = b"GIF89a".to_vec();
            gif.extend_from_slice(&svg);
            std::fs::write(&out_path, &gif).unwrap();
            PtcToolResponse {
                ok: true,
                payload: PtcPayload::Json(serde_json::json!({ "size": gif.len() })),
                error: None,
            }
        })
    })));

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
                    const r = await ptc.render_svg({ svgPath: '/work/a.svg', outPath: '/work/out.gif' });
                    if (!r.ok) throw new Error(r.error);
                    const gif = fs.readBytes('/work/out.gif');
                    return { size: r.data.size, header: String.fromCharCode(...gif.slice(0, 6)) };
                "#
                .to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();

    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert_eq!(
        res.value_json.as_deref(),
        Some(r#"{"size":12,"header":"GIF89a"}"#)
    );
}

#[test]
fn l2_bash_isolates_ptc_to_l1_mounts_virtual_stubs_and_enforces_network_policy() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("toolbox")
        .join("wasm");
    if !wasm_dir.join("brush.wasm").exists() || !wasm_dir.join("curl.wasm").exists() {
        return;
    }

    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();

    session.register_ptc_tools(vec![PtcToolSpec {
        name: "greet_tool".to_string(),
        description: "Return greeting".to_string(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }),
        returns_binary: false,
        max_binary_input_bytes: None,
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|req: PtcToolRequest| {
        Box::pin(async move {
            let name = req.args["name"].as_str().unwrap_or("world");
            Some(PtcToolResponse::ok_json(
                serde_json::json!({ "msg": format!("hi {name}") }),
            ))
        })
    })));

    let bash_ptc = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"greet_tool '{"name":"shinano"}' 2>/dev/null; echo "EXIT:$?"; ls ~/nanocell/tools | sort"#
                    .to_string(),
                tier: ExecTier::Bash,
                timeout_ms: Some(30_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(bash_ptc.exit_code, 0, "stderr: {}", bash_ptc.stderr);
    assert!(
        bash_ptc.stdout.contains("EXIT:127"),
        "PTC tool must not leak into L2 Bash CLI: {}",
        bash_ptc.stdout
    );
    assert!(
        bash_ptc
            .stdout
            .contains("__init__.pyi\ndefault.d.ts\ndefault.pyi\nindex.d.ts"),
        "virtual ~/nanocell/tools files must be visible: {}",
        bash_ptc.stdout
    );
    assert!(
        session
            .vfs_write_file("/root/nanocell/tools/evil.txt", b"x", false)
            .is_err(),
        "~/nanocell/tools must be strictly read-only"
    );

    let py_ptc = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
import os
import ptc
r = await ptc.default.greet_tool(name="shinano")
{"msg": r["data"]["msg"], "all": ptc.all(), "list": ptc.list("default"), "has_stub": os.path.exists(os.getenv("HOME") + "/nanocell/tools/default.pyi")}
"#
                .to_string(),
                tier: ExecTier::Py,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(py_ptc.exit_code, 0, "stderr: {}", py_ptc.stderr);
    let py_json: serde_json::Value =
        serde_json::from_str(py_ptc.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(py_json["msg"], "hi shinano");
    assert_eq!(py_json["has_stub"], true);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    let url = format!("http://127.0.0.1:{port}/ping");

    let blocked = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: format!("curl -sS {url}"),
                tier: ExecTier::Bash,
                timeout_ms: Some(15_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_ne!(blocked.exit_code, 0, "default NetworkPolicy must block loopback");
    assert!(blocked.network_blocked_count >= 1);
    assert!(
        blocked
            .network_blocked_targets
            .iter()
            .any(|t| t.contains("127.0.0.1"))
    );

    let mut allow_loopback = NetworkPolicy {
        block_private_networks: false,
        ..NetworkPolicy::default()
    };
    allow_loopback
        .allow_cidrs
        .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
    session.set_network_policy(allow_loopback);

    let allowed = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: format!("curl -sS {url}"),
                tier: ExecTier::Bash,
                timeout_ms: Some(15_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(allowed.exit_code, 0, "stderr: {}", allowed.stderr);
    assert_eq!(allowed.stdout.trim(), "pong");
    assert_eq!(allowed.network_blocked_count, 0);

    let mut deny_loopback = NetworkPolicy {
        block_private_networks: false,
        ..NetworkPolicy::default()
    };
    deny_loopback
        .allow_cidrs
        .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
    deny_loopback
        .deny_cidrs
        .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
    session.set_network_policy(deny_loopback);

    let denied = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: format!("curl -sS {url}"),
                tier: ExecTier::Bash,
                timeout_ms: Some(15_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_ne!(denied.exit_code, 0, "deny_cidrs must override allow_cidrs");
    assert!(denied.network_blocked_count >= 1);

    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server_handle.join();
}

#[tokio::test]
async fn runtime_drop_inside_async_context_and_session_policy_and_cli_fallback() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("toolbox")
        .join("wasm");
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: wasm_dir.join("brush.wasm").exists().then_some(wasm_dir.clone()),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .unwrap();

    let session = rt
        .create_session(SessionConfig {
            policy_rules: vec![FsPolicyRule {
                prefix: "/dev/urandom".to_string(),
                access: FsAccessLevel::Deny,
            }],
            ..SessionConfig::default()
        })
        .unwrap();
    session.vfs_write_file("/work/keep.txt", b"ok", true).unwrap();

    assert!(session.vfs_rm("", true, true).is_err());
    assert!(session.vfs_rm("bad\0name", true, true).is_err());
    assert_eq!(session.vfs_read_file("/work/keep.txt").unwrap(), b"ok");

    let rb = session
        .exec(
            SessionExecRequest {
                code: "fs.writeFile('/work/keep.txt', 'dirty'); throw new Error('boom');"
                    .to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                atomic: true,
                rollback_on_non_zero_exit: true,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(rb.exit_code, 1);
    assert_eq!(session.vfs_read_file("/work/keep.txt").unwrap(), b"ok");

    if wasm_dir.join("brush.wasm").exists() {
        session.set_cli_handler(Some(Arc::new(|req| {
            Box::pin(async move {
                if req.command == "my_cli" {
                    Some(nanocell_engine::HostCommandResponse {
                        exit_code: 0,
                        stdout: b"cli-ok\n".to_vec(),
                        stderr: Vec::new(),
                    })
                } else {
                    None
                }
            })
        })));

        let bash_res = session
            .exec(
                SessionExecRequest {
                    code: "my_cli; no_such_cmd_xyz 2>/dev/null; echo NOTFOUND:$?; head -c 4 /dev/urandom 2>/dev/null; echo DEV:$?"
                        .to_string(),
                    tier: ExecTier::Bash,
                    timeout_ms: Some(30_000),
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert!(bash_res.stdout.contains("cli-ok"), "stdout: {}", bash_res.stdout);
        assert!(bash_res.stdout.contains("NOTFOUND:127"));
        assert!(!bash_res.stdout.contains("DEV:0"));
    }
    drop(session);
    drop(rt);
}

#[tokio::test]
async fn ptc_concurrency_limit_and_session_abort_all_propagate_cancellation() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = Arc::new(
        rt.create_session(SessionConfig {
            max_concurrent_ptc: Some(2),
            ..SessionConfig::default()
        })
        .unwrap(),
    );
    session.register_ptc_tools(vec![
        PtcToolSpec {
            name: "slow_bounded".to_string(),
            description: "Bounded concurrency tool".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "wait_cancel".to_string(),
            description: "Waits for cancel token".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            ..PtcToolSpec::default()
        },
    ]);

    let active = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let cancel_observed = Arc::new(AtomicBool::new(false));
    let active_c = Arc::clone(&active);
    let max_c = Arc::clone(&max_seen);
    let cancel_c = Arc::clone(&cancel_observed);

    session.set_ptc_handler(Some(Arc::new(move |req: PtcToolRequest| {
        let active = Arc::clone(&active_c);
        let max_seen = Arc::clone(&max_c);
        let cancel_obs = Arc::clone(&cancel_c);
        Box::pin(async move {
            if req.tool == "slow_bounded" {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                return Some(PtcToolResponse::ok_json(req.args));
            }
            tokio::task::spawn_blocking(move || {
                for _ in 0..200 {
                    if req.cancel_token.is_cancelled() {
                        cancel_obs.store(true, Ordering::SeqCst);
                        return Some(PtcToolResponse::err("cancelled"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Some(PtcToolResponse::ok_json(serde_json::json!({ "ok": true })))
            })
            .await
            .unwrap_or(None)
        })
    })));

    let res = session
        .exec(
            SessionExecRequest {
                code: r#"
                    const xs = await Promise.all(
                        Array.from({ length: 10 }, (_, i) => ptc.slow_bounded({ i }))
                    );
                    return xs.length;
                "#
                .to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert_eq!(res.value_json.as_deref(), Some("10"));
    assert!(max_seen.load(Ordering::SeqCst) <= 2);

    let sess_abort = Arc::clone(&session);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        sess_abort.abort_all();
    });
    let aborted = session
        .exec(
            SessionExecRequest {
                code: "return await ptc.wait_cancel({});".to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert!(aborted.aborted);
    for _ in 0..30 {
        if cancel_observed.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(cancel_observed.load(Ordering::SeqCst));

    let next = session
        .exec(
            SessionExecRequest {
                code: "return 42;".to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(5_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(next.exit_code, 0);
    assert_eq!(next.value_json.as_deref(), Some("42"));
}

#[test]
fn replace_tools_and_vfs_read_range_and_startup_staging_clean() {
    let root = tempfile::tempdir().unwrap();
    let stale = root.path().join("nanocell-stage-stale");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("x"), b"1").unwrap();

    let rt = NanocellRuntime::new(RuntimeConfig {
        staging_root: Some(root.path().to_path_buf()),
        clean_staging_root_on_start: true,
        ..RuntimeConfig::default()
    })
    .unwrap();
    assert!(!stale.exists());

    let session = rt.create_session(SessionConfig::default()).unwrap();

    session.register_ptc_tools(vec![
        PtcToolSpec {
            name: "tool_a".to_string(),
            description: "A".to_string(),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "tool_b".to_string(),
            description: "B".to_string(),
            ..PtcToolSpec::default()
        },
    ]);
    assert!(session.generate_stubs("ts").contains("tool_a"));
    assert!(session.generate_stubs("ts").contains("tool_b"));

    session.replace_ptc_tools(vec![PtcToolSpec {
        name: "tool_c".to_string(),
        description: "C".to_string(),
        ..PtcToolSpec::default()
    }]);
    let stubs_after = session.generate_stubs("ts");
    assert!(!stubs_after.contains("tool_a"));
    assert!(!stubs_after.contains("tool_b"));
    assert!(stubs_after.contains("tool_c"));

    session.replace_ptc_tools(Vec::new());
    assert!(session.all_tool_specs().is_empty());

    session
        .vfs_write_file("/work/range.bin", b"0123456789abcdef", true)
        .unwrap();
    assert_eq!(session.vfs_read_range("/work/range.bin", 0, 4).unwrap(), b"0123");
    assert_eq!(
        session.vfs_read_range("/work/range.bin", 10, 100).unwrap(),
        b"abcdef"
    );
    assert!(
        session
            .vfs_read_range("/work/range.bin", 999, 10)
            .unwrap()
            .is_empty()
    );
    assert!(
        session
            .vfs_read_range("/work/range.bin", 0, 0)
            .unwrap()
            .is_empty()
    );

    let handler_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_c = Arc::clone(&handler_called);
    session.replace_ptc_tools(vec![
        PtcToolSpec {
            name: "no_bin".to_string(),
            description: "Rejects binary input".to_string(),
            max_binary_input_bytes: Some(0),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "small_bin".to_string(),
            description: "Allows up to 4 bytes".to_string(),
            max_binary_input_bytes: Some(4),
            ..PtcToolSpec::default()
        },
    ]);
    session.set_ptc_handler(Some(Arc::new(move |req| {
        let called = Arc::clone(&called_c);
        Box::pin(async move {
            called.store(true, Ordering::SeqCst);
            Some(PtcToolResponse::ok_json(serde_json::json!({
                "len": req.binary_input.map_or(0, |b| b.len())
            })))
        })
    })));

    let bin_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
                    const r0 = await ptc.no_bin({}, new Uint8Array([1, 2]));
                    const r_big = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4, 5]));
                    const r_ok = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4]));
                    return { r0_ok: r0.ok, r0_err: r0.error, big_ok: r_big.ok, ok_len: r_ok.data.len };
                "#
                .to_string(),
                tier: ExecTier::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(bin_res.exit_code, 0, "stderr: {}", bin_res.stderr);
    let parsed: serde_json::Value =
        serde_json::from_str(bin_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(parsed["r0_ok"], false);
    assert!(
        parsed["r0_err"]
            .as_str()
            .unwrap_or_default()
            .contains("does not accept binary input")
    );
    assert_eq!(parsed["big_ok"], false);
    assert_eq!(parsed["ok_len"], 4);
    assert!(handler_called.load(Ordering::SeqCst));
}

#[test]
fn l2_bash_routes_python_and_quickjs_directly_to_l1_with_ptc_policy_and_timeout() {
    let wasm_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/toolbox/wasm");
    if !wasm_dir.join("brush.wasm").exists() {
        return;
    }
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        ..RuntimeConfig::default()
    })
    .unwrap();

    let session = rt
        .create_session(SessionConfig {
            policy_rules: vec![
                FsPolicyRule {
                    prefix: "/work/secrets".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
            ],
            network_policy: NetworkPolicy::default(),
            ..SessionConfig::default()
        })
        .unwrap();

    session
        .vfs_write_file("/work/data.yaml", b"items:\n  - 10\n  - 20\n  - 12\n", true)
        .unwrap();

    session.register_ptc_tools(vec![PtcToolSpec {
        name: "double_num".to_string(),
        description: "Double a number".to_string(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": { "n": { "type": "number" } },
            "required": ["n"]
        }),
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|req| {
        Box::pin(async move {
            let n = req.args["n"].as_i64().unwrap_or(0);
            Some(PtcToolResponse::ok_json(
                serde_json::json!({ "doubled": n * 2 }),
            ))
        })
    })));

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
set -e
which python3
which node
which ts
python3 -c '
import yaml, json, ptc
from pathlib import Path
doc = yaml.safe_load(Path("/work/data.yaml").read_text())
total = sum(doc["items"])
res = await ptc.double_num(n=total)
print(json.dumps({"py_total": total, "py_ptc": res["data"]["doubled"]}))
' | ts -e '
import { z } from "zod";
import dayjs from "dayjs";
const parsed = z.object({ py_total: z.number(), py_ptc: z.number() }).parse(JSON.parse(stdin.trim()));
const doubledAgain = await ptc.double_num({ n: parsed.py_ptc });
const day = dayjs("2026-06-15T00:00:00Z").add(1, "day").format("YYYY-MM-DD");
console.log(JSON.stringify({ ...parsed, js_ptc: doubledAgain.data.doubled, day }));
'
python3 -c 'from pathlib import Path; Path("/work/secrets/x.txt").read_text()' 2>/dev/null || echo "PY_DENY_OK"
node -e 'import fs from "node:fs"; fs.writeFileSync("/work/ro/x.txt", "no");' 2>/dev/null || echo "JS_RO_OK"
"#
                .to_string(),
                tier: ExecTier::Bash,
                timeout_ms: Some(15_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(res.exit_code, 0, "stdout={} stderr={}", res.stdout, res.stderr);
    assert!(res.stdout.contains("/usr/bin/python3"));
    assert!(res.stdout.contains("/usr/bin/node"));
    assert!(res.stdout.contains("/usr/bin/ts"));
    assert!(
        res.stdout
            .contains(r#"{"py_total":42,"py_ptc":84,"js_ptc":168,"day":"2026-06-16"}"#)
    );
    assert!(res.stdout.contains("PY_DENY_OK"));
    assert!(res.stdout.contains("JS_RO_OK"));

    let net_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
python3 -c 'import requests
try:
    requests.get("http://127.0.0.1:9/py")
except Exception:
    print("PY_NET_BLOCKED")'
node -e 'try { await fetch("http://127.0.0.1:9/js"); } catch { console.log("JS_NET_BLOCKED"); }'
"#
                .to_string(),
                tier: ExecTier::Bash,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(net_res.exit_code, 0, "stderr={}", net_res.stderr);
    assert!(net_res.stdout.contains("PY_NET_BLOCKED"));
    assert!(net_res.stdout.contains("JS_NET_BLOCKED"));
    assert!(net_res.network_blocked_count >= 2);

    session
        .vfs_write_file("/work/guard.txt", b"clean", true)
        .unwrap();
    let py_to = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"python3 -c 'from pathlib import Path; Path("/work/guard.txt").write_text("dirty")
while True:
    pass'"#
                    .to_string(),
                tier: ExecTier::Bash,
                timeout_ms: Some(150),
                atomic: true,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert!(py_to.timed_out);
    assert_eq!(py_to.exit_code, 124);
    assert_eq!(session.vfs_read_file("/work/guard.txt").unwrap(), b"clean");

    let js_to = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"node -e 'import fs from "node:fs"; fs.writeFileSync("/work/guard.txt", "dirty"); while (true) {}'"#
                    .to_string(),
                tier: ExecTier::Bash,
                timeout_ms: Some(150),
                atomic: true,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert!(js_to.timed_out);
    assert_eq!(js_to.exit_code, 124);
    assert_eq!(session.vfs_read_file("/work/guard.txt").unwrap(), b"clean");
}

#[test]
fn mounts_overlays_snapshots_policy_override_audit_and_privileged_vfs() {
    let host_cow = tempfile::tempdir().unwrap();
    std::fs::write(host_cow.path().join("orig.txt"), "v1\n").unwrap();
    let host_ro = tempfile::tempdir().unwrap();
    std::fs::write(host_ro.path().join("doc.txt"), "readonly\n").unwrap();

    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt
        .create_session(SessionConfig {
            mounts: vec![
                MountSpec::Host {
                    host_dir: host_cow.path().to_path_buf(),
                    guest_path: "/work".to_string(),
                    mode: HostMountMode::Cow,
                    upper_db_filename: None,
                    quota: None,
                    validate_windows_filenames: Some(true),
                },
                MountSpec::Host {
                    host_dir: host_ro.path().to_path_buf(),
                    guest_path: "/docs".to_string(),
                    mode: HostMountMode::Ro,
                    upper_db_filename: None,
                    quota: None,
                    validate_windows_filenames: None,
                },
                MountSpec::Memory {
                    guest_path: "/tmp".to_string(),
                    quota: Some(VfsQuota {
                        max_file_size: None,
                        max_total_size: Some(4096),
                        max_nodes: Some(32),
                    }),
                },
            ],
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work/locked".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                default_access: FsAccessLevel::Rw,
            }),
            ..SessionConfig::default()
        })
        .unwrap();

    let audit_events = Arc::new(Mutex::new(Vec::<SessionAuditEvent>::new()));
    let audit_c = Arc::clone(&audit_events);
    session.set_audit_handler(Some(Arc::new(move |ev| {
        if let Ok(mut g) = audit_c.lock() {
            g.push(ev);
        }
    })));

    // Privileged write bypasses PolicyVfs; policy-enforced write fails with Policy kind
    let denied = session.vfs_write_file_ex("/work/locked/cfg.txt", b"no", None, true, false, false);
    assert!(matches!(
        denied.as_ref().map_err(CoreError::kind),
        Err(crate::CoreErrorKind::Policy)
    ));
    session
        .vfs_write_file_ex("/work/locked/cfg.txt", b"ok", Some(0o644), true, false, true)
        .unwrap();
    assert_eq!(
        session
            .vfs_read_file_ex("/work/locked/cfg.txt", false)
            .unwrap(),
        b"ok"
    );

    // Overlay diff / discard / commit on cow mount, and rejection on ro mount
    session
        .vfs_write_file_ex("/work/orig.txt", b"v2\n", None, false, false, false)
        .unwrap();
    assert!(!session.overlay_diff("/work").unwrap().is_empty());
    assert!(matches!(
        session.overlay_commit("/docs", OverlayCommitOptions::default()).map_err(|e| e.kind()),
        Err(crate::CoreErrorKind::NotSupported)
    ));
    session.overlay_discard("/work").unwrap();
    assert!(session.overlay_diff("/work").unwrap().is_empty());
    assert_eq!(
        session.vfs_read_file_ex("/work/orig.txt", false).unwrap(),
        b"v1\n"
    );

    session
        .vfs_write_file_ex("/work/added.txt", b"hello", None, false, false, false)
        .unwrap();
    let commit = session
        .overlay_commit("/work", OverlayCommitOptions::default())
        .unwrap();
    assert_eq!(commit.added, 1);
    assert_eq!(
        std::fs::read_to_string(host_cow.path().join("added.txt")).unwrap(),
        "hello"
    );

    // Alias mount shares live CoW upper
    session
        .mount(MountSpec::Alias {
            guest_path: "/alias-work".to_string(),
            target_guest_path: "/work".to_string(),
        })
        .unwrap();
    session
        .vfs_write_file_ex("/alias-work/shared.txt", b"both", None, false, false, false)
        .unwrap();
    assert_eq!(
        session.vfs_read_file_ex("/work/shared.txt", false).unwrap(),
        b"both"
    );

    // Composite snapshot + rollback + diff + rev + gc
    let rev0 = session.vfs_rev().unwrap();
    let snap = session.snapshot_create(Some("before")).unwrap();
    session
        .vfs_write_file_ex("/work/temp.txt", b"tmp", None, false, false, false)
        .unwrap();
    assert!(session.vfs_rev().unwrap() > rev0);
    assert!(!session.snapshot_diff(&snap.id, None).unwrap().is_empty());
    session.snapshot_rollback(&snap.id).unwrap();
    assert!(!session.vfs_exists_ex("/work/temp.txt", false).unwrap());
    session.snapshot_delete(&snap.id).unwrap();
    let _ = session.vfs_gc().unwrap();

    // Per-exec fsPolicyOverride restricts writes without mutating session policy
    let ro_exec = rt
        .block_on(session.exec_raw(
            SessionExecRequest {
                code: "fs.writeFile('/work/denied_by_override.txt', 'x');".to_string(),
                tier: ExecTier::Ts,
                fs_policy_override: Some(FsPolicyConfig {
                    rules: Vec::new(),
                    default_access: FsAccessLevel::Ro,
                }),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
            None,
            None,
        ))
        .unwrap();
    assert_ne!(ro_exec.meta.exit_code, 0);
    // Session's own policy still allows writing `/work`
    session
        .vfs_write_file_ex("/work/still_rw.txt", b"yes", None, false, false, false)
        .unwrap();

    assert!(
        audit_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SessionAuditEvent::FsDenied { .. }))
    );
}
