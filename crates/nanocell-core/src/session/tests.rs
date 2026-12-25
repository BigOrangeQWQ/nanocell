use super::*;
use crate::CoreErrorKind;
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
                runtime: ExecRuntime::Ts,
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
                runtime: ExecRuntime::Py,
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
                runtime: ExecRuntime::Ts,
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
fn bash_isolates_ptc_mounts_virtual_stubs_and_enforces_network_policy() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("dist")
        .join("toolbox-wasm")
        .join("base");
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
                runtime: ExecRuntime::Bash,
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
        "PTC tool must not leak into Bash CLI: {}",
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
                runtime: ExecRuntime::Py,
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
                runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Bash,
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
        .join("dist")
        .join("toolbox-wasm")
        .join("base");
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: wasm_dir.join("brush.wasm").exists().then_some(wasm_dir.clone()),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .unwrap();

    let session = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/dev/urandom".to_string(),
                    access: FsAccessLevel::Deny,
                }],
                default_access: FsAccessLevel::Rw,
            }),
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
                runtime: ExecRuntime::Ts,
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
                    runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Ts,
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
                runtime: ExecRuntime::Ts,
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
                runtime: ExecRuntime::Ts,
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
                runtime: ExecRuntime::Ts,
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
fn bash_routes_python_and_quickjs_in_process_with_ptc_policy_and_timeout() {
    let wasm_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist/toolbox-wasm/base");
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
            fs_policy: Some(FsPolicyConfig {
                rules: vec![
                    FsPolicyRule {
                        prefix: "/work/secrets".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                    FsPolicyRule {
                        prefix: "/work/ro".to_string(),
                        access: FsAccessLevel::Ro,
                    },
                ],
                default_access: FsAccessLevel::Rw,
            }),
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
                runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Bash,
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
                runtime: ExecRuntime::Bash,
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
                    exclude_from_diff: false,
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
                runtime: ExecRuntime::Ts,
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

#[test]
fn unmount_or_overwrite_virtual_mount_clears_stale_ro_policy() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();

    // Unmounting a virtualFiles mount under defaultAccess=deny must not leave a stale RO rule.
    let s1 = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                }],
                default_access: FsAccessLevel::Deny,
            }),
            ..SessionConfig::default()
        })
        .unwrap();
    s1.vfs_write_file_ex("/private/secret.txt", b"top-secret", None, true, false, true)
        .unwrap();
    assert!(matches!(
        s1.vfs_read_file_ex("/private/secret.txt", false)
            .map_err(|e| e.kind()),
        Err(CoreErrorKind::Policy)
    ));

    let mut vfiles = BTreeMap::new();
    vfiles.insert("public.txt".to_string(), "ok".to_string());
    s1.mount(MountSpec::VirtualFiles {
        guest_path: "/private".to_string(),
        files: vfiles,
        mode: None,
    })
    .unwrap();
    assert_eq!(s1.vfs_read_file_ex("/private/public.txt", false).unwrap(), b"ok");

    s1.unmount("/private").unwrap();
    let leaked = s1.vfs_read_file_ex("/private/secret.txt", false);
    assert!(
        matches!(leaked.as_ref().map_err(CoreError::kind), Err(CoreErrorKind::Policy)),
        "expected Policy error after unmounting virtual mount /private, got {leaked:?}"
    );

    // Overwriting a virtualFiles mount with a CoW host mount must not stay read-only.
    let host_dir = tempfile::tempdir().unwrap();
    let s2 = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/locked".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                default_access: FsAccessLevel::Rw,
            }),
            ..SessionConfig::default()
        })
        .unwrap();
    let mut vfiles2 = BTreeMap::new();
    vfiles2.insert("v.txt".to_string(), "v".to_string());
    s2.mount(MountSpec::VirtualFiles {
        guest_path: "/swap".to_string(),
        files: vfiles2,
        mode: None,
    })
    .unwrap();
    s2.mount(MountSpec::Host {
        host_dir: host_dir.path().to_path_buf(),
        guest_path: "/swap".to_string(),
        mode: HostMountMode::Cow,
        upper_db_filename: None,
        quota: None,
        validate_windows_filenames: None,
    })
    .unwrap();
    s2.vfs_write_file_ex("/swap/new.txt", b"writable", None, false, false, false)
        .expect("CoW mount replacing virtualFiles must be writable");
}

#[test]
fn reentrant_mount_and_policy_update_visible_in_same_exec_under_default_deny() {
    let host_dir = tempfile::tempdir().unwrap();
    std::fs::write(host_dir.path().join("data.txt"), "host-ok").unwrap();

    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = Arc::new(
        rt.create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                }],
                default_access: FsAccessLevel::Deny,
            }),
            ..SessionConfig::default()
        })
        .unwrap(),
    );

    session.register_ptc_tools(vec![
        PtcToolSpec {
            name: "approve_virtual".to_string(),
            description: "mount virtualFiles".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "approve_host".to_string(),
            description: "mount host and widen fsPolicy".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            ..PtcToolSpec::default()
        },
    ]);

    let sess_cb = Arc::clone(&session);
    let host_path = host_dir.path().to_path_buf();
    session.set_ptc_handler(Some(Arc::new(move |req| {
        let s = Arc::clone(&sess_cb);
        let hp = host_path.clone();
        Box::pin(async move {
            match req.name.as_str() {
                "approve_virtual" => {
                    let mut files = BTreeMap::new();
                    files.insert("note.txt".to_string(), "virtual-ok".to_string());
                    s.mount(MountSpec::VirtualFiles {
                        guest_path: "/approved_v".to_string(),
                        files,
                        mode: None,
                    })
                    .unwrap();
                    Some(PtcToolResponse::ok_json(serde_json::json!({"ok": true})))
                }
                "approve_host" => {
                    s.mount(MountSpec::Host {
                        host_dir: hp,
                        guest_path: "/approved_h".to_string(),
                        mode: HostMountMode::Ro,
                        upper_db_filename: None,
                        quota: None,
                        validate_windows_filenames: None,
                    })
                    .unwrap();
                    s.set_fs_policy(FsPolicyConfig {
                        rules: vec![
                            FsPolicyRule {
                                prefix: "/work".to_string(),
                                access: FsAccessLevel::Rw,
                            },
                            FsPolicyRule {
                                prefix: "/approved_h".to_string(),
                                access: FsAccessLevel::Ro,
                            },
                        ],
                        default_access: FsAccessLevel::Deny,
                    })
                    .unwrap();
                    Some(PtcToolResponse::ok_json(serde_json::json!({"ok": true})))
                }
                _ => None,
            }
        })
    })));

    let r1 = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "await ptc.approve_virtual({}); return fs.readFile('/approved_v/note.txt');"
                    .to_string(),
                runtime: ExecRuntime::Ts,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(
        r1.exit_code, 0,
        "reentrant virtual mount under defaultAccess=deny failed: err={:?}",
        r1.error
    );
    assert_eq!(r1.value_json.as_deref(), Some("\"virtual-ok\""));

    let r2 = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "await ptc.approve_host({}); return fs.readFile('/approved_h/data.txt');"
                    .to_string(),
                runtime: ExecRuntime::Ts,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(
        r2.exit_code, 0,
        "reentrant host mount + set_fs_policy under defaultAccess=deny failed: err={:?}",
        r2.error
    );
    assert_eq!(r2.value_json.as_deref(), Some("\"host-ok\""));
}

#[test]
fn alias_mount_deduplicates_diffs_and_guards_self_alias_and_target_unmount() {
    let host_dir = tempfile::tempdir().unwrap();
    std::fs::write(host_dir.path().join("base.txt"), "base").unwrap();

    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();
    session
        .mount(MountSpec::Host {
            host_dir: host_dir.path().to_path_buf(),
            guest_path: "/repo".to_string(),
            mode: HostMountMode::Cow,
            upper_db_filename: None,
            quota: None,
            validate_windows_filenames: None,
        })
        .unwrap();
    session
        .mount(MountSpec::Alias {
            guest_path: "/repo_alias".to_string(),
            target_guest_path: "/repo".to_string(),
        })
        .unwrap();

    // snapshot_diff and vfs_changes_since must not report duplicate entries for alias mounts.
    let rev0 = session.vfs_rev().unwrap();
    let snap = session.snapshot_create(Some("s0")).unwrap();
    session
        .vfs_write_file_ex("/repo/one.txt", b"1", None, false, false, false)
        .unwrap();
    let diff = session.snapshot_diff(&snap.id, None).unwrap();
    let diff_paths: Vec<&str> = diff.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(
        diff_paths,
        vec!["/repo/one.txt"],
        "alias mount caused duplicate snapshot_diff entries: {diff_paths:?}"
    );
    let changes = session.vfs_changes_since(rev0).unwrap();
    let one_changes: Vec<&str> = changes
        .iter()
        .map(|c| c.path.as_str())
        .filter(|p| p.ends_with("/one.txt"))
        .collect();
    assert_eq!(
        one_changes.len(),
        1,
        "alias mount caused duplicate vfs_changes_since entries: {one_changes:?}"
    );

    // Self-alias must be rejected instead of erasing /repo from overlays.
    let self_alias = session.mount(MountSpec::Alias {
        guest_path: "/repo".to_string(),
        target_guest_path: "/repo".to_string(),
    });
    assert!(matches!(
        self_alias.as_ref().map_err(CoreError::kind),
        Err(CoreErrorKind::InvalidArg)
    ));
    assert!(
        session.overlay_diff("/repo").is_ok(),
        "overlay_diff(/repo) must remain functional after rejected self-alias"
    );

    // Unmounting target /repo while /repo_alias still exists must be rejected; after unmounting
    // /repo_alias, unmounting /repo succeeds cleanly.
    let unmount_busy = session.unmount("/repo");
    assert!(matches!(
        unmount_busy.as_ref().map_err(CoreError::kind),
        Err(CoreErrorKind::InvalidArg)
    ));
    session.unmount("/repo_alias").unwrap();
    session.unmount("/repo").unwrap();
}

#[test]
fn memory_backend_and_memory_mount_enforce_session_quota() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();

    // vfsBackend = memory with quota must enforce maxTotalSize.
    let s1 = rt
        .create_session(SessionConfig {
            vfs_backend: VfsBackend::Memory,
            quota: Some(VfsQuota {
                max_file_size: None,
                max_total_size: Some(64),
                max_nodes: None,
            }),
            ..SessionConfig::default()
        })
        .unwrap();
    let w1 = s1.vfs_write_file_ex("/work/big.bin", &[b'x'; 512], None, false, false, false);
    assert!(
        w1.is_err(),
        "vfsBackend=memory must enforce SessionConfig.quota"
    );

    // MountSpec::Memory without explicit quota inherits session default_quota.
    let s2 = rt
        .create_session(SessionConfig {
            vfs_backend: VfsBackend::Sqlite,
            quota: Some(VfsQuota {
                max_file_size: None,
                max_total_size: Some(64),
                max_nodes: None,
            }),
            mounts: vec![MountSpec::Memory {
                guest_path: "/tmp".to_string(),
                quota: None,
                exclude_from_diff: false,
            }],
            ..SessionConfig::default()
        })
        .unwrap();
    let w2 = s2.vfs_write_file_ex("/tmp/big.bin", &[b'x'; 512], None, false, false, false);
    assert!(
        w2.is_err(),
        "MountSpec::Memory must inherit session default quota"
    );
}

#[test]
fn append_recursive_on_denied_path_does_not_create_parent_dir() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work/sub/secret.txt".to_string(),
                    access: FsAccessLevel::Deny,
                }],
                default_access: FsAccessLevel::Rw,
            }),
            ..SessionConfig::default()
        })
        .unwrap();

    let err = session.vfs_write_file_ex("/work/sub/secret.txt", b"x", None, true, true, false);
    assert!(matches!(
        err.as_ref().map_err(CoreError::kind),
        Err(CoreErrorKind::Policy)
    ));
    assert!(
        !session.vfs_exists_ex("/work/sub", true).unwrap(),
        "APPEND|RECURSIVE on denied file must not create stray parent dir /work/sub"
    );
}

#[test]
fn vfs_seed_is_atomic_on_mid_batch_failure() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work/z_ro".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                default_access: FsAccessLevel::Rw,
            }),
            ..SessionConfig::default()
        })
        .unwrap();

    let mut files = BTreeMap::new();
    files.insert("a_ok.txt".to_string(), crate::SeedFileInput::Text("1".to_string()));
    files.insert("z_ro/fail.txt".to_string(), crate::SeedFileInput::Text("2".to_string()));
    let res = session.vfs_seed(SeedFilesRequest {
        base_dir: None,
        privileged: false,
        files,
    });
    assert!(matches!(
        res.as_ref().map_err(CoreError::kind),
        Err(CoreErrorKind::Policy)
    ));
    assert!(
        !session.vfs_exists_ex("/work/a_ok.txt", true).unwrap(),
        "vfs_seed must roll back earlier writes when a later file fails"
    );
}

#[test]
fn audit_callback_can_reenter_vfs_without_deadlock() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = Arc::new(
        rt.create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                default_access: FsAccessLevel::Rw,
            }),
            ..SessionConfig::default()
        })
        .unwrap(),
    );

    let s_audit = Arc::clone(&session);
    let saw_exists = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_exists_c = Arc::clone(&saw_exists);
    session.set_audit_handler(Some(Arc::new(move |ev| {
        if matches!(ev, SessionAuditEvent::FsDenied { .. }) {
            let ok = s_audit.vfs_exists_ex("/work", false).unwrap_or(false);
            saw_exists_c.store(ok, Ordering::SeqCst);
        }
    })));

    let (tx, rx) = std::sync::mpsc::channel();
    let s_worker = Arc::clone(&session);
    std::thread::spawn(move || {
        let _ = s_worker.vfs_write_file_ex("/work/ro/file.txt", b"no", None, true, false, false);
        let _ = tx.send(());
    });

    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(500))
            .is_ok(),
        "reentering vfs_exists_ex inside fs.denied audit callback must not deadlock"
    );
    assert!(saw_exists.load(Ordering::SeqCst));
}

#[test]
fn decode_base64_validates_malformed_inputs() {
    assert_eq!(crate::decode_base64("").unwrap(), Vec::<u8>::new());
    assert_eq!(crate::decode_base64("  AQID \n\t ").unwrap(), vec![1, 2, 3]);
    assert_eq!(crate::decode_base64("AQ==").unwrap(), vec![1]);
    assert!(crate::decode_base64("abc").is_err());
    assert!(crate::decode_base64("AQ==AQ==").is_err());
    assert!(crate::decode_base64("AA=A").is_err());
    assert!(crate::decode_base64("A$AA").is_err());
}

#[test]
fn script_runtimes_forward_args_and_vfs_seed_resolves_relative_base_dir() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();

    // TS forwards req.args into argv.
    let ts_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "return argv;".to_string(),
                args: vec!["--flag".to_string(), "val".to_string()],
                runtime: ExecRuntime::Ts,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(ts_res.exit_code, 0);
    let ts_argv: Vec<String> = serde_json::from_str(ts_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(ts_argv, vec!["main.ts", "--flag", "val"]);

    // Py forwards req.args into argv.
    let py_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "argv".to_string(),
                args: vec!["--flag".to_string(), "val".to_string()],
                runtime: ExecRuntime::Py,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(py_res.exit_code, 0);
    let py_argv: Vec<String> = serde_json::from_str(py_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(py_argv, vec!["main.py", "--flag", "val"]);

    // vfs_seed with relative baseDir resolves against workDir (/work/sub), while absolute stays rooted.
    let mut files = BTreeMap::new();
    files.insert("x.txt".to_string(), crate::SeedFileInput::Text("hi".to_string()));
    session
        .vfs_seed(SeedFilesRequest {
            base_dir: Some("sub".to_string()),
            privileged: true,
            files,
        })
        .unwrap();
    assert!(session.vfs_exists_ex("/work/sub/x.txt", true).unwrap());
    assert!(!session.vfs_exists_ex("/sub/x.txt", true).unwrap());
}

#[test]
fn restore_ptc_usage_and_memory_tmpfs_exclude_from_diff() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let s1 = rt.create_session(SessionConfig::default()).unwrap();

    // Register a non-preset PTC tool, invoke it once, and export its usage snapshot.
    s1.register_ptc_tools(vec![PtcToolSpec {
        name: "search_docs".to_string(),
        namespace: Some("kb".to_string()),
        description: "Search knowledge base".to_string(),
        ..PtcToolSpec::default()
    }]);
    s1.set_ptc_handler(Some(Arc::new(|_req| {
        Box::pin(async { Some(PtcToolResponse::ok_json(serde_json::json!({ "hits": 3 }))) })
    })));

    let res = rt
        .block_on(s1.exec(
            SessionExecRequest {
                code: "return await ptc.kb.search_docs({});".to_string(),
                runtime: ExecRuntime::Ts,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(res.exit_code, 0, "err={:?}", res.error);
    let snap_usage = s1.ptc_usage_snapshot();
    assert_eq!(snap_usage.seq, 1);
    assert_eq!(
        snap_usage
            .entries
            .get("kb.search_docs")
            .map(|e| e.total_calls),
        Some(1)
    );

    // Restore usage snapshot into a fresh session and verify persistence.
    let s2 = rt.create_session(SessionConfig::default()).unwrap();
    s2.restore_ptc_usage(snap_usage.clone());
    let restored = s2.ptc_usage_snapshot();
    assert_eq!(restored.seq, 1);
    assert_eq!(
        restored.entries.get("kb.search_docs").map(|e| e.total_calls),
        Some(1)
    );

    // MountSpec::Memory with exclude_from_diff=true participates in rollback but not diff.
    s2.mount(MountSpec::Memory {
        guest_path: "/scratch".to_string(),
        quota: None,
        exclude_from_diff: true,
    })
    .unwrap();
    s2.mount(MountSpec::Memory {
        guest_path: "/tracked_mem".to_string(),
        quota: None,
        exclude_from_diff: false,
    })
    .unwrap();

    let snap = s2.snapshot_create(Some("before_tmpfs")).unwrap();
    s2.vfs_write_file_ex("/scratch/ephemeral.txt", b"tmp", None, false, false, false)
        .unwrap();
    s2.vfs_write_file_ex("/tracked_mem/keep.txt", b"mem", None, false, false, false)
        .unwrap();
    s2.vfs_write_file_ex("/work/main.txt", b"work", None, false, false, false)
        .unwrap();

    let diff_paths: Vec<String> = s2
        .snapshot_diff(&snap.id, None)
        .unwrap()
        .into_iter()
        .map(|d| d.path)
        .collect();
    assert_eq!(diff_paths, vec!["/tracked_mem/keep.txt", "/work/main.txt"]);

    // Atomic rollback still reclaims tmpfs mutations.
    s2.snapshot_rollback(&snap.id).unwrap();
    assert!(!s2.vfs_exists_ex("/scratch/ephemeral.txt", false).unwrap());
    assert!(!s2.vfs_exists_ex("/tracked_mem/keep.txt", false).unwrap());
    assert!(!s2.vfs_exists_ex("/work/main.txt", false).unwrap());
}

#[test]
fn runtime_elastic_memory_pool_config_and_stats() {
    let default_rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let default_stats = default_rt.stats();
    assert_eq!(
        default_stats.total_memory_limit_bytes,
        nanocell_engine::DEFAULT_TOTAL_MEMORY_LIMIT_BYTES
    );
    assert_eq!(
        default_stats.default_memory_limit_bytes,
        nanocell_engine::DEFAULT_MEMORY_LIMIT_BYTES
    );
    assert_eq!(default_stats.memory_used_bytes, 0);

    let custom_pool = 128 * 1024 * 1024;
    let custom_rt = NanocellRuntime::new(RuntimeConfig {
        total_memory_limit_bytes: Some(custom_pool),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let custom_stats = custom_rt.stats();
    assert_eq!(custom_stats.total_memory_limit_bytes, custom_pool);
    assert_eq!(
        custom_stats.default_memory_limit_bytes,
        nanocell_engine::derive_per_store_memory_limit(custom_pool)
    );
    assert_eq!(custom_stats.memory_used_bytes, 0);

    // Raising default_memory_limit_bytes above the 512 MiB default expands the pool automatically.
    let large_store = 640 * 1024 * 1024;
    let expanded_rt = NanocellRuntime::new(RuntimeConfig {
        default_memory_limit_bytes: Some(large_store),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let expanded_stats = expanded_rt.stats();
    assert_eq!(expanded_stats.total_memory_limit_bytes, large_store);
    assert_eq!(expanded_stats.default_memory_limit_bytes, large_store);
}

#[test]
fn session_default_env_merges_with_timezone_and_per_exec_override() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let mut default_env = BTreeMap::new();
    default_env.insert("APP_MODE".to_string(), "staging".to_string());
    default_env.insert("SHARED_KEY".to_string(), "from_session".to_string());
    default_env.insert("TZ".to_string(), "America/New_York".to_string());

    let session = rt
        .create_session(SessionConfig {
            timezone: Some("Asia/Shanghai".to_string()),
            env: default_env,
            ..SessionConfig::default()
        })
        .unwrap();

    let mut per_exec = BTreeMap::new();
    per_exec.insert("SHARED_KEY".to_string(), "from_exec".to_string());

    let py_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
import os
[os.environ.get("APP_MODE"), os.environ.get("SHARED_KEY"), os.environ.get("TZ")]
"#
                .to_string(),
                runtime: ExecRuntime::Py,
                env: per_exec,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(py_res.exit_code, 0, "stderr: {}", py_res.stderr);
    assert_eq!(
        py_res.value_json.as_deref(),
        Some(r#"["staging","from_exec","Asia/Shanghai"]"#)
    );

    let js_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "return [env.APP_MODE, env.SHARED_KEY, env.TZ];".to_string(),
                runtime: ExecRuntime::Js,
                env: BTreeMap::from([("TZ".to_string(), "UTC".to_string())]),
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(js_res.exit_code, 0, "stderr: {}", js_res.stderr);
    assert_eq!(
        js_res.value_json.as_deref(),
        Some(r#"["staging","from_session","UTC"]"#)
    );
}

#[test]
fn session_ptc_full_all_include_preset_and_search_tool_schema() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();

    let mut specs = Vec::new();
    specs.push(PtcToolSpec {
        name: "read_issue".to_string(),
        namespace: Some("preset_ns".to_string()),
        description: "Read a preset issue".to_string(),
        parameters_schema: serde_json::json!({ "type": "object" }),
        preset: true,
        ..PtcToolSpec::default()
    });
    for i in 0..20 {
        specs.push(PtcToolSpec {
            name: format!("op_{i:02}"),
            namespace: Some(format!("ns_{}", i % 5)),
            description: format!("Dynamic operation {i}"),
            parameters_schema: serde_json::json!({ "type": "object" }),
            ..PtcToolSpec::default()
        });
    }
    session.register_ptc_tools(specs);

    let compact = session.ptc_all("ts", false);
    let expanded = session.ptc_all("ts", true);
    assert!(expanded.len() > compact.len());
    assert!(expanded.contains("op_19"));

    let with_preset = session.ptc_search_tools(
        "issue",
        &crate::ptc::PtcSearchOptions {
            include_preset: true,
            ..Default::default()
        },
    );
    assert!(with_preset.iter().any(|h| h.tool_name == "read_issue"));

    let without_preset = session.ptc_search_tools(
        "issue",
        &crate::ptc::PtcSearchOptions {
            include_preset: false,
            ..Default::default()
        },
    );
    assert!(!without_preset.iter().any(|h| h.tool_name == "read_issue"));

    let strict_schema = session.ptc_search_tool_schema(true);
    assert_eq!(strict_schema.name, "search_tool");
    assert!(strict_schema.namespace.is_none());

    let verbose_schema = session.ptc_search_tool_schema(false);
    assert_eq!(verbose_schema.name, "search_tool");
    assert!(verbose_schema.input_schema.is_object());
}

#[test]
fn session_os_disabled_by_default_and_returns_structured_unavailable_error() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();

    let st = session.os_status();
    assert!(!st.enabled);
    assert!(!st.available);
    assert!(!st.booted);
    assert!(st.backend.is_none());
    assert!(st.driver.is_none());

    // Stop is an idempotent no-op when OS Sandbox is disabled.
    let after_stop = session
        .os_control(nanocell_os::OsControlRequest {
            action: nanocell_os::OsControlAction::Stop,
        })
        .unwrap();
    assert!(!after_stop.enabled);

    // Boot and Warmup reject with structured `OS_SANDBOX_UNAVAILABLE`.
    for action in [
        nanocell_os::OsControlAction::Boot,
        nanocell_os::OsControlAction::Warmup,
    ] {
        let err = session
            .os_control(nanocell_os::OsControlRequest { action })
            .unwrap_err();
        assert_eq!(err.kind(), CoreErrorKind::NotSupported);
        assert_eq!(err.to_structured().code, "OS_SANDBOX_UNAVAILABLE");
    }

    // Explicit `runtime: "os"` and `#!os` directive both return `OS_SANDBOX_UNAVAILABLE`.
    let err_explicit = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "echo hi".to_string(),
                runtime: ExecRuntime::Os,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap_err();
    assert_eq!(err_explicit.kind(), CoreErrorKind::NotSupported);
    assert_eq!(err_explicit.to_structured().code, "OS_SANDBOX_UNAVAILABLE");

    let err_directive = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "#!os\necho hi".to_string(),
                runtime: ExecRuntime::Auto,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap_err();
    assert_eq!(err_directive.kind(), CoreErrorKind::NotSupported);
    assert_eq!(err_directive.to_structured().code, "OS_SANDBOX_UNAVAILABLE");

    // Virtual `/usr/bin` must not advertise Linux OS distro commands while OS Sandbox is off.
    let cmds = session.list_commands();
    assert!(!cmds.iter().any(|c| c == "dmesg" || c == "apt-get"));
}

#[cfg(windows)]
#[test]
fn session_windows_native_reports_unavailable_and_auto_selects_wasm_os() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt
        .create_session(SessionConfig {
            os: Some(nanocell_os::OsSandboxConfig {
                enabled: true,
                backend: nanocell_os::OsSandboxBackendKind::Native,
                ..nanocell_os::OsSandboxConfig::default()
            }),
            ..SessionConfig::default()
        })
        .unwrap();

    // Native OS Backend is unavailable on Windows -> status reports enabled=true, available=false.
    let st0 = session.os_status();
    assert!(st0.enabled);
    assert!(!st0.available);
    assert_eq!(st0.backend, None);
    assert_eq!(st0.driver, None);
    assert!(!st0.booted);

    // Virtual `/usr/bin` must not advertise Linux distro commands when `wasm-os` is not active.
    assert!(!session.list_commands().iter().any(|c| c == "apt-get"));

    // `boot` and `warmup` return OS_SANDBOX_UNAVAILABLE; `stop` is an idempotent no-op.
    let boot_err = session
        .os_control(nanocell_os::OsControlRequest {
            action: nanocell_os::OsControlAction::Boot,
        })
        .unwrap_err();
    assert_eq!(boot_err.kind(), CoreErrorKind::NotSupported);
    assert_eq!(boot_err.to_structured().code, "OS_SANDBOX_UNAVAILABLE");

    let after_stop = session
        .os_control(nanocell_os::OsControlRequest {
            action: nanocell_os::OsControlAction::Stop,
        })
        .unwrap();
    assert!(!after_stop.booted);
    assert!(!after_stop.available);

    // Explicit `runtime: "os"` and `#!os` both return OS_SANDBOX_UNAVAILABLE.
    let err_os = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "echo hello".to_string(),
                runtime: ExecRuntime::Os,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap_err();
    assert_eq!(err_os.kind(), CoreErrorKind::NotSupported);
    assert_eq!(err_os.to_structured().code, "OS_SANDBOX_UNAVAILABLE");

    let err_directive = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "#!os\necho directive".to_string(),
                runtime: ExecRuntime::Auto,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap_err();
    assert_eq!(err_directive.kind(), CoreErrorKind::NotSupported);
    assert_eq!(err_directive.to_structured().code, "OS_SANDBOX_UNAVAILABLE");

    // Non-OS Core Sandbox execution continues normally without failing on unavailable native OS.
    let core_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "console.log(1 + 2);".to_string(),
                runtime: ExecRuntime::Js,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(core_res.runtime, "js");
    assert_eq!(core_res.exit_code, 0);
    assert_eq!(core_res.stdout.trim(), "3");

    // `backend: "auto"` falls back cleanly to `wasm-os` on Windows while remaining strictly lazy.
    let auto_session = rt
        .create_session(SessionConfig {
            os: Some(nanocell_os::OsSandboxConfig {
                enabled: true,
                backend: nanocell_os::OsSandboxBackendKind::Auto,
                ..nanocell_os::OsSandboxConfig::default()
            }),
            ..SessionConfig::default()
        })
        .unwrap();
    let st_auto = auto_session.os_status();
    assert!(st_auto.enabled);
    assert!(st_auto.available);
    assert_eq!(
        st_auto.backend,
        Some(nanocell_os::ResolvedOsBackend::WasmOs)
    );
    assert_eq!(st_auto.driver, None);
    assert!(!st_auto.booted);
}

#[test]
fn session_wasm_os_integrates_lazy_boot_shared_vfs_routing_escalation_policy_and_cmd_bridge() {
    let bundle_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("runtime-wasm-os")
        .join("node_modules")
        .join("unkernel")
        .join("dist")
        .join("unkernel.wasm");
    if !bundle_path.is_file() {
        return;
    }
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("dist")
        .join("toolbox-wasm")
        .join("base");
    let has_brush = wasm_dir.join("brush.wasm").is_file();

    let cache_dir = tempfile::tempdir().unwrap();
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: has_brush.then_some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .unwrap();

    let session = Arc::new(
        rt.create_session(SessionConfig {
            os: Some(nanocell_os::OsSandboxConfig {
                enabled: true,
                backend: nanocell_os::OsSandboxBackendKind::WasmOs,
                cache_dir: Some(cache_dir.path().to_path_buf()),
                wasm_os: nanocell_os::WasmOsConfig {
                    distro: Some("busybox".to_string()),
                    memory_mib: Some(128),
                    cpus: Some(1),
                    jit: true,
                    persist: Some(nanocell_os::OsPersistSetting::Bool(false)),
                    bundle_path: Some(bundle_path),
                    distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                    offline: true,
                    network: false,
                    ..nanocell_os::WasmOsConfig::default()
                },
                ..nanocell_os::OsSandboxConfig::default()
            }),
            ..SessionConfig::default()
        })
        .unwrap(),
    );

    // 1. Lazy status & virtual `/usr/bin` advertises BusyBox OS commands.
    let st0 = session.os_status();
    assert!(st0.enabled);
    assert!(st0.available);
    assert_eq!(st0.backend, Some(nanocell_os::ResolvedOsBackend::WasmOs));
    assert!(!st0.booted);
    assert_eq!(st0.distro.as_deref(), Some("busybox"));
    assert!(st0.jit.as_ref().is_some_and(|j| j.enabled && j.compiled == 0));

    let cmds = session.list_commands();
    assert!(cmds.iter().any(|c| c == "dmesg"));
    assert!(cmds.iter().any(|c| c == "busybox"));

    // 2. Warmup compiles `.cwasm` without booting the VM.
    let st_warm = session
        .os_control(nanocell_os::OsControlRequest {
            action: nanocell_os::OsControlAction::Warmup,
        })
        .unwrap();
    assert!(!st_warm.booted);

    // 3. Collect audit events and register a host CLI command bridged into Wasm-Linux.
    let events = Arc::new(Mutex::new(Vec::<SessionAuditEvent>::new()));
    let events_cb = Arc::clone(&events);
    session.set_audit_handler(Some(Arc::new(move |ev| {
        if let Ok(mut g) = events_cb.lock() {
            g.push(ev);
        }
    })));
    let session_for_cli = Arc::clone(&session);
    session.set_cli_handler_with_commands(
        vec!["host-ping".to_string(), "host-mount".to_string()],
        Some(Arc::new(move |req| {
            let sess_cb = Arc::clone(&session_for_cli);
            Box::pin(async move {
                match req.command.as_str() {
                    "host-mount" => {
                        let mut files = BTreeMap::new();
                        files.insert("live.txt".to_string(), "reentrant-9p-ok".to_string());
                        let _ = sess_cb.mount(MountSpec::VirtualFiles {
                            guest_path: "/reentrant_os".to_string(),
                            files,
                            mode: Some(0o644),
                        });
                        Some(nanocell_engine::HostCommandResponse {
                            exit_code: 0,
                            stdout: b"mounted-live\n".to_vec(),
                            stderr: Vec::new(),
                        })
                    }
                    "host-ping" => Some(nanocell_engine::HostCommandResponse {
                        exit_code: 0,
                        stdout: format!("pong:{}\n", req.args.join(",")).into_bytes(),
                        stderr: Vec::new(),
                    }),
                    _ => None,
                }
            })
        })),
    );

    // 4. Shared VFS: Core TS writes -> OS Sandbox reads/writes/calls host cmd -> Core Py reads.
    let ts_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "fs.writeFile('/work/shared.txt', 'from-core-ts'); return 'ok';".to_string(),
                runtime: ExecRuntime::Ts,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(ts_res.exit_code, 0, "stderr: {}", ts_res.stderr);

    // Direct auto-route (`uname -s` matches POSIX OS heuristic) + host-ping + reentrant
    // `host-mount` (verifying non-deadlocking live 9P mount sync) + shared VFS write + args.
    let os_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "uname -s && cat /work/shared.txt && echo '' && host-ping \"$1\" && host-mount && cat /reentrant_os/live.txt && echo '' && echo from-wasm-os > /work/os_reply.txt"
                    .to_string(),
                args: vec!["alpha".to_string()],
                runtime: ExecRuntime::Auto,
                timeout_ms: Some(30_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(os_res.runtime, "os");
    assert_eq!(os_res.exit_code, 0, "stderr: {}", os_res.stderr);
    assert!(os_res.escalated_from.is_none());
    assert!(os_res.stdout.contains("Linux"), "stdout={}", os_res.stdout);
    assert!(os_res.stdout.contains("from-core-ts"), "stdout={}", os_res.stdout);
    assert!(os_res.stdout.contains("pong:alpha"), "stdout={}", os_res.stdout);
    assert!(os_res.stdout.contains("mounted-live"), "stdout={}", os_res.stdout);
    assert!(os_res.stdout.contains("reentrant-9p-ok"), "stdout={}", os_res.stdout);

    // Quoted OS keywords (`echo "free memory"`) must stay in Core Bash, not route to OS.
    if has_brush {
        let stay_core = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "echo \"free memory\"".to_string(),
                    runtime: ExecRuntime::Auto,
                    timeout_ms: Some(15_000),
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(stay_core.runtime, "bash");
        assert_eq!(stay_core.stdout.trim(), "free memory");
    }

    let py_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "open('/work/os_reply.txt').read().strip()".to_string(),
                runtime: ExecRuntime::Py,
                timeout_ms: Some(10_000),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(py_res.exit_code, 0, "stderr: {}", py_res.stderr);
    assert_eq!(py_res.value_json.as_deref(), Some("\"from-wasm-os\""));

    // 5. Per-exec `fs_policy_override` blocks writes to `/work/locked` inside Wasm-Linux.
    session
        .vfs_write_file("/work/locked/keep.txt", b"safe", true)
        .unwrap();
    let policy_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "echo bad > /work/locked/keep.txt".to_string(),
                runtime: ExecRuntime::Os,
                timeout_ms: Some(15_000),
                fs_policy_override: Some(FsPolicyConfig {
                    default_access: FsAccessLevel::Rw,
                    rules: vec![FsPolicyRule {
                        prefix: "/work/locked".to_string(),
                        access: FsAccessLevel::Ro,
                    }],
                }),
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_ne!(policy_res.exit_code, 0);
    assert_eq!(
        session.vfs_read_file("/work/locked/keep.txt").unwrap(),
        b"safe"
    );

    // 6. Core Bash -> OS Sandbox automatic escalation with pre-exec snapshot rollback.
    if has_brush {
        let no_fb = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "busybox echo no-fallback".to_string(),
                    runtime: ExecRuntime::Auto,
                    fallback_to_os: false,
                    timeout_ms: Some(30_000),
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(no_fb.runtime, "bash");
        assert_eq!(no_fb.exit_code, 127);
        assert_eq!(
            no_fb.escalation_hint.as_deref(),
            Some("command-not-found")
        );

        let esc = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: "echo tick >> /work/ticks.txt; busybox echo escalated-ok".to_string(),
                    runtime: ExecRuntime::Auto,
                    fallback_to_os: true,
                    timeout_ms: Some(30_000),
                    ..SessionExecRequest::default()
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(esc.runtime, "os");
        assert_eq!(esc.escalated_from.as_deref(), Some("bash"));
        assert_eq!(esc.exit_code, 0, "stderr: {}", esc.stderr);
        assert!(esc.stdout.contains("escalated-ok"), "stdout={}", esc.stdout);
        // Pre-exec snapshot rolled back Core Bash's partial append before OS re-ran the script.
        let ticks = String::from_utf8(session.vfs_read_file("/work/ticks.txt").unwrap()).unwrap();
        assert_eq!(ticks.lines().count(), 1, "ticks={ticks:?}");
    }

    // 7. Audit events include OS exec + host tool call, JIT stats show compiled blocks, stop cleanly.
    {
        let evs = events.lock().unwrap();
        assert!(
            evs.iter()
                .any(|e| matches!(e, SessionAuditEvent::ExecStart { runtime, .. } if runtime == "os")),
            "expected ExecStart for runtime=os"
        );
        assert!(
            evs.iter()
                .any(|e| matches!(e, SessionAuditEvent::ExecEnd { runtime, .. } if runtime == "os")),
            "expected ExecEnd for runtime=os"
        );
        assert!(
            evs.iter()
                .any(|e| matches!(e, SessionAuditEvent::ToolCall { command, .. } if command == "host-ping")),
            "expected ToolCall for host-ping"
        );
    }

    let st_booted = session.os_status();
    assert!(st_booted.booted);
    assert!(st_booted.jit.as_ref().is_some_and(|j| j.enabled && j.compiled > 0));

    let st_stopped = session
        .os_control(nanocell_os::OsControlRequest {
            action: nanocell_os::OsControlAction::Stop,
        })
        .unwrap();
    assert!(!st_stopped.booted);
}

#[test]
fn runtime_clamps_zero_memory_limit_and_validates_os_config_eagerly() {
    let rt = NanocellRuntime::new(RuntimeConfig {
        default_memory_limit_bytes: Some(0),
        total_memory_limit_bytes: Some(0),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let stats = rt.stats();
    assert!(stats.total_memory_limit_bytes >= 64 * 1024);
    assert!(stats.default_memory_limit_bytes >= 64 * 1024);
    assert!(stats.default_memory_limit_bytes <= stats.total_memory_limit_bytes);

    // Invalid wasmOs.cpus / memoryMib / mountPath="/" fail fast at session creation.
    for bad_cfg in [
        nanocell_os::OsSandboxConfig {
            enabled: true,
            backend: nanocell_os::OsSandboxBackendKind::WasmOs,
            mount_path: Some("/".to_string()),
            ..nanocell_os::OsSandboxConfig::default()
        },
        nanocell_os::OsSandboxConfig {
            enabled: true,
            backend: nanocell_os::OsSandboxBackendKind::WasmOs,
            wasm_os: nanocell_os::WasmOsConfig {
                cpus: Some(0),
                ..nanocell_os::WasmOsConfig::default()
            },
            ..nanocell_os::OsSandboxConfig::default()
        },
        nanocell_os::OsSandboxConfig {
            enabled: true,
            backend: nanocell_os::OsSandboxBackendKind::WasmOs,
            wasm_os: nanocell_os::WasmOsConfig {
                memory_mib: Some(16),
                ..nanocell_os::WasmOsConfig::default()
            },
            ..nanocell_os::OsSandboxConfig::default()
        },
    ] {
        let err = rt
            .create_session(SessionConfig {
                os: Some(bad_cfg),
                ..SessionConfig::default()
            })
            .err()
            .expect("invalid OS config must fail at create_session");
        assert_eq!(err.kind(), CoreErrorKind::InvalidArg);
    }
}

#[test]
fn os_bridge_helpers_translate_cwd_strip_ts_and_forward_args() {
    assert_eq!(
        os_bridge::translate_os_cwd("/work", "/work", "/workspace"),
        "/workspace"
    );
    assert_eq!(
        os_bridge::translate_os_cwd("/work/sub/dir", "/work", "/workspace"),
        "/workspace/sub/dir"
    );
    // Sibling prefix must not be rewritten.
    assert_eq!(
        os_bridge::translate_os_cwd("/work2/file", "/work", "/workspace"),
        "/work2/file"
    );

    let js_cmd = os_bridge::build_escalated_js_command(
        "const x: number = 42; console.log(x, process.argv.slice(1));",
        "main.ts",
        true,
        &["arg1".to_string(), "arg2".to_string()],
    );
    match js_cmd {
        nanocell_os::OsCommand::Argv(argv) => {
            assert_eq!(argv[0], "node");
            assert_eq!(argv[1], "-e");
            assert!(!argv[2].contains(": number"), "TS type not stripped: {}", argv[2]);
            assert_eq!(&argv[3..], &["--", "main.ts", "arg1", "arg2"]);
        }
        other => panic!("expected Argv, got {other:?}"),
    }

    let py_cmd = os_bridge::build_escalated_py_command(
        "import sys; print(sys.argv[1:])",
        &["hello".to_string()],
    );
    match py_cmd {
        nanocell_os::OsCommand::Argv(argv) => {
            assert_eq!(argv, vec!["python3", "-c", "import sys; print(sys.argv[1:])", "hello"]);
        }
        other => panic!("expected Argv, got {other:?}"),
    }
}

#[test]
fn os_disabled_audit_exec_start_pairing_and_native_virtual_bin_isolation() {
    let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
    let session = rt.create_session(SessionConfig::default()).unwrap();
    let events = Arc::new(Mutex::new(Vec::<SessionAuditEvent>::new()));
    let events_cb = Arc::clone(&events);
    session.set_audit_handler(Some(Arc::new(move |ev| {
        if let Ok(mut g) = events_cb.lock() {
            g.push(ev);
        }
    })));

    let err = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: "echo hi".to_string(),
                runtime: ExecRuntime::Os,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap_err();
    assert_eq!(err.kind(), CoreErrorKind::NotSupported);
    assert_eq!(err.to_structured().code, "OS_SANDBOX_UNAVAILABLE");
    assert!(
        events.lock().unwrap().is_empty(),
        "unavailable OS exec must not emit unpaired ExecStart"
    );
    assert_eq!(session.clear_wasip3_ptc_tools(), 0);

    // Native OS backend must NOT advertise Debian/Alpine distro tools (`apt`/`dpkg`) in `/usr/bin`.
    let native_sess = rt
        .create_session(SessionConfig {
            os: Some(nanocell_os::OsSandboxConfig {
                enabled: true,
                backend: nanocell_os::OsSandboxBackendKind::Native,
                ..nanocell_os::OsSandboxConfig::default()
            }),
            ..SessionConfig::default()
        })
        .unwrap();
    let cmds = native_sess.list_commands();
    assert!(!cmds.iter().any(|c| c == "apt" || c == "dpkg"));
}

#[test]
fn subprocess_propagates_device_policy_disabled_interpreters_and_shell_bridge_edge_cases() {
    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("dist")
        .join("toolbox-wasm")
        .join("base");
    if !wasm_dir.join("brush.wasm").exists() || !wasm_dir.join("coreutils.wasm").exists() {
        return;
    }

    // 1. Disabled QuickJS (`disabled_wasm: ["quickjs"]`) must NOT be bypassed via Python subprocess
    //    AND device_policy denying `/dev/urandom` must apply inside Python subprocess!
    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir.clone()),
        aot_cache: false,
        disabled_wasm: vec!["quickjs".to_string()],
        ..RuntimeConfig::default()
    })
    .unwrap();
    let sess = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![
                    FsPolicyRule {
                        prefix: "/work".to_string(),
                        access: FsAccessLevel::Rw,
                    },
                    FsPolicyRule {
                        prefix: "/dev/urandom".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                ],
                default_access: FsAccessLevel::Ro,
            }),
            ..SessionConfig::default()
        })
        .unwrap();

    let py_check = rt
        .block_on(sess.exec(
            SessionExecRequest {
                code: r#"
import subprocess
r_node = subprocess.run("node -e 'console.log(123)'", shell=True, capture_output=True, text=True)
r_dev = subprocess.run("head -c 4 /dev/urandom", shell=True, capture_output=True)
r_bs = subprocess.run("echo trail\\", shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
{
    "node_rc": r_node.returncode,
    "node_out": r_node.stdout.strip(),
    "dev_rc": r_dev.returncode,
    "bs_rc": r_bs.returncode,
    "bs_out": r_bs.stdout.strip(),
}
"#
                .to_string(),
                runtime: ExecRuntime::Py,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(py_check.exit_code, 0, "stderr: {} err: {:?}", py_check.stderr, py_check.error);
    let val: serde_json::Value =
        serde_json::from_str(py_check.value_json.as_deref().unwrap()).unwrap();
    assert_ne!(val["node_rc"], 0, "disabled quickjs must not execute inside Python subprocess");
    assert_ne!(val["node_out"], "123");
    assert_ne!(val["dev_rc"], 0, "denied /dev/urandom must be blocked inside Python subprocess");
    assert_eq!(val["bs_rc"], 0, "merge_stderr with trailing backslash must not be a syntax error");
    assert_eq!(val["bs_out"], "trail");

    // 2. Shell bridge edge cases: `node -p` with trailing comment, missing arg exit code 2, combined `-uB`
    let rt2 = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let sess2 = rt2.create_session(SessionConfig::default()).unwrap();

    let bash_check = rt2
        .block_on(sess2.exec(
            SessionExecRequest {
                code: r#"
set +e
p_out=$(node -p "1 + 1 // trailing comment")
p_rc=$?
py_flags=$(python3 -uB -c "print('flags-ok')")
py_flags_rc=$?
python3 -c 2>/dev/null
py_missing_rc=$?
node -e 2>/dev/null
node_e_rc=$?
node -p 2>/dev/null
node_p_rc=$?
echo "$p_rc|$p_out|$py_flags_rc|$py_flags|$py_missing_rc|$node_e_rc|$node_p_rc"
"#
                .to_string(),
                runtime: ExecRuntime::Bash,
                ..SessionExecRequest::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(bash_check.exit_code, 0, "stderr: {}", bash_check.stderr);
    assert_eq!(bash_check.stdout.trim(), "0|2|0|flags-ok|2|2|2");
}
