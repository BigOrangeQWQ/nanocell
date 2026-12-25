use std::borrow::Cow;

use monty_types::FileMode;
use ruff_python_parser::parse_module;

use super::convert::VfsScanSource;
use super::polyfill::inject_monty_builtin_polyfills;
use super::*;
use crate::in_process::SharedVfsInProcessAdapter;
use nanocell_engine::{SharedVfs, new_shared_vfs};
use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs, WriteFileOptions};

type TestVfs = SharedVfs;

fn make_script_vfs() -> (TestVfs, Arc<dyn InProcessVfsOps>) {
    let mut sqlite = SqliteVfs::in_memory().unwrap();
    sqlite
        .mkdir(
            "/work/sub",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    sqlite
        .write_file("/work/outside.txt", b"outer", WriteFileOptions::default())
        .unwrap();
    sqlite
        .symlink("/work/missing_target", "/work/dangling_link")
        .unwrap();
    let shared: SharedVfs = new_shared_vfs(Box::new(sqlite));
    let ops: Arc<dyn InProcessVfsOps> = Arc::new(SharedVfsInProcessAdapter(Arc::clone(&shared)));
    (shared, ops)
}

#[tokio::test]
async fn monty_abort_interrupts_cpu_loop_and_preserves_user_timeout_error() {
    let (_, vfs) = make_script_vfs();

    // 1. `abort_handle.abort()` stops pure CPU loop cleanly
    let abort = ScriptAbortHandle::new();
    let abort_trigger = abort.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        abort_trigger.abort();
    });
    let res = exec_monty(
        "while True:\n    pass".to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            timeout_ms: Some(5_000),
            abort_handle: Some(abort),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(res.aborted, "pure CPU loop must stop on abort()");
    assert!(res.duration_ms < 2_000.0);

    // 2. User-raised `TimeoutError` is reported as normal error, not sandbox timeout
    let user_err = exec_monty(
        "raise TimeoutError('upstream api timeout')".to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            timeout_ms: Some(5_000),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(user_err.exit_code, 1);
    assert!(!user_err.timed_out);
    assert!(
        user_err
            .error
            .unwrap_or_default()
            .contains("upstream api timeout")
    );
}

#[tokio::test]
async fn monty_bounds_dag_json_and_validates_ptc_args_and_fs_edges() {
    let (_, vfs) = make_script_vfs();

    // 1. Exponential DAG return value hits JSON node budget cleanly instead of OOM
    let dag = exec_monty(
        "x = [1]\nfor _ in range(25):\n    x = [x, x]\nx".to_string(),
        Arc::clone(&vfs),
        MontyExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(dag.exit_code, 1);
    assert!(
        dag.error
            .unwrap_or_default()
            .contains("max JSON conversion node limit")
    );

    // 2. `ptc_call` treats explicit `None` as None (not `b"None"`), supports kwargs,
    // and direct tool call rejects unexpected positional args with TypeError.
    let observed = Arc::new(Mutex::new(Vec::<(String, Option<usize>)>::new()));
    let obs_clone = Arc::clone(&observed);
    let handler: PtcToolHandler = Arc::new(move |req: PtcToolRequest| {
        let obs = Arc::clone(&obs_clone);
        Box::pin(async move {
            obs.lock()
                .unwrap()
                .push((req.tool.clone(), req.binary_input.as_ref().map(Vec::len)));
            Some(PtcToolResponse::ok_json(req.args))
        })
    });
    let ptc_res = exec_monty(
        r#"
r1 = await ptc_call("echo", {"a": 1}, None)
r2 = await ptc_call(name="echo", args={"b": 2})
bad_pos = False
try:
    await echo(42)
except TypeError:
    bad_pos = True
{"r1": r1["data"], "r2": r2["data"], "bad_pos": bad_pos}
"#
        .to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            ptc_tool_names: vec!["echo".to_string()],
            ptc_handler: Some(handler),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ptc_res.exit_code, 0, "stderr: {}", ptc_res.stderr);
    let parsed: serde_json::Value =
        serde_json::from_str(ptc_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(parsed["r1"]["a"], 1);
    assert_eq!(parsed["r2"]["b"], 2);
    assert_eq!(parsed["bad_pos"], true);
    {
        let calls = observed.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            &[("echo".to_string(), None), ("echo".to_string(), None)]
        );
    }

    // 3. `CreateExclusive` rejects dangling symlink under O_CREAT|O_EXCL semantics
    let abort_flag = Arc::new(AtomicBool::new(false));
    let aborted_hit = Arc::new(AtomicBool::new(false));
    let timed_out_hit = Arc::new(AtomicBool::new(false));
    let empty_env = BTreeMap::new();
    let excl_call = OsFunctionCall::CreateExclusive(monty_types::CreateExclusiveCallArgs {
        path: monty_types::MontyPath::from("/work/dangling_link"),
        mode: FileMode::Write(false),
        permissions: 0o644,
    });
    match handle_os_call(
        excl_call,
        vfs.as_ref(),
        "/work",
        &empty_env,
        None,
        &abort_flag,
        &aborted_hit,
        &timed_out_hit,
    ) {
        ExtFunctionResult::Error(exc) => assert_eq!(exc.exc_type(), ExcType::FileExistsError),
        other => panic!("expected FileExistsError on dangling symlink, got {other:?}"),
    }

    // 4. `VfsScanSource::full_path` cannot escape `root` via `..`
    let scan_src = VfsScanSource {
        vfs: vfs.as_ref(),
        root: "/work/sub".to_string(),
        visits: 0,
        budget_bytes: 0,
        deadline: None,
        abort_flag: &abort_flag,
        aborted_hit: &aborted_hit,
        timed_out_hit: &timed_out_hit,
    };
    assert_eq!(scan_src.full_path("../outside.txt"), None);
    assert_eq!(scan_src.full_path("a/../../outside.txt"), None);
    assert_eq!(
        scan_src.full_path("a/../inner.txt").as_deref(),
        Some("/work/sub/inner.txt")
    );

    // 5. `os.urandom(>4MiB)` rejects with ValueError
    let fs_res = exec_monty(
        r#"
import os
urandom_rejected = False
try:
    os.urandom(5 * 1024 * 1024)
except ValueError:
    urandom_rejected = True
{"urandom_rejected": urandom_rejected}
"#
        .to_string(),
        Arc::clone(&vfs),
        MontyExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        fs_res.exit_code, 0,
        "stderr: {} error: {:?}",
        fs_res.stderr, fs_res.error
    );
    let fs_val: serde_json::Value =
        serde_json::from_str(fs_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(fs_val["urandom_rejected"], true);
}

async fn spawn_test_http_server() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let target = parts.next().unwrap_or("/");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let mut auth_hdr = "";
                let mut cookie_hdr = "";
                let mut custom_hdr = "";
                for line in req.lines().skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim();
                        } else if k.eq_ignore_ascii_case("cookie") {
                            cookie_hdr = v.trim();
                        } else if k.eq_ignore_ascii_case("x-agent") {
                            custom_hdr = v.trim();
                        }
                    }
                }

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if target.starts_with("/redirect") {
                        ("302 Found", vec![("Location", "/after-redir")], b"".to_vec())
                    } else if target.starts_with("/set-cookie") {
                        (
                            "200 OK",
                            vec![
                                ("Content-Type", "application/json"),
                                ("Set-Cookie", "sid=abc123; Path=/"),
                            ],
                            br#"{"cookie_set":true}"#.to_vec(),
                        )
                    } else if target.starts_with("/fail") {
                        (
                            "500 Internal Server Error",
                            vec![("Content-Type", "text/plain")],
                            b"boom".to_vec(),
                        )
                    } else {
                        let payload = serde_json::json!({
                            "method": method,
                            "target": target,
                            "body": body_str,
                            "auth": auth_hdr,
                            "cookie": cookie_hdr,
                            "agent": custom_hdr,
                        })
                        .to_string();
                        (
                            "200 OK",
                            vec![("Content-Type", "application/json")],
                            payload.into_bytes(),
                        )
                    };

                let mut resp = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn monty_supports_urllib_urllib3_requests_and_enforces_network_policy() {
    let (_, vfs) = make_script_vfs();
    let (base_url, server_handle) = spawn_test_http_server().await;

    let code = format!(
        r#"
import json
import urllib.parse
import urllib.request
import urllib.error
import urllib3
import requests

# 1. urllib.parse + urllib.request
qs = urllib.parse.urlencode({{"a": "hello world", "b": 2}})
parsed = urllib.parse.urlparse("{base_url}/u?" + qs)
req = urllib.request.Request(parsed.geturl(), headers={{"X-Agent": "urllib-std"}})
with urllib.request.urlopen(req) as resp:
    u_data = json.loads(resp.read().decode("utf-8"))

u_http_err = False
try:
    urllib.request.urlopen("{base_url}/fail")
except urllib.error.HTTPError as e:
    u_http_err = "HTTP Error 500" in str(e)

# 2. urllib3 PoolManager + JSON POST + redirect
http = urllib3.PoolManager(headers={{"X-Agent": "urllib3-pool"}})
r3 = http.request("POST", "{base_url}/u3", json={{"k": "v"}})
u3_data = r3.json()
r3_redir = http.request("GET", "{base_url}/redirect")
u3_redir_target = r3_redir.json()["target"]

# 3. requests Session + cookies + auth + params + raise_for_status
with requests.Session() as sess:
    sess.headers["X-Agent"] = "requests-sess"
    c1 = sess.get("{base_url}/set-cookie")
    c2 = sess.get("{base_url}/check", params={{"q": "rust"}}, auth=("alice", "secret"))
    c2_json = c2.json()
    p = sess.post("{base_url}/post", json={{"n": 42}})
    p_json = p.json()

req_http_err = False
try:
    bad = requests.get("{base_url}/fail")
    bad.raise_for_status()
except requests.HTTPError as e:
    req_http_err = "500 Server Error" in str(e)

{{
    "u_target": u_data["target"],
    "u_agent": u_data["agent"],
    "u_http_err": u_http_err,
    "u3_status": r3.status,
    "u3_agent": u3_data["agent"],
    "u3_body": json.loads(u3_data["body"]),
    "u3_redir_target": u3_redir_target,
    "cookie_set": c1.json()["cookie_set"],
    "sess_cookie": c2_json["cookie"],
    "sess_auth": c2_json["auth"],
    "sess_target": c2_json["target"],
    "post_body": json.loads(p_json["body"]),
    "req_http_err": req_http_err,
}}
"#
    );

    let res = exec_monty(
        code,
        Arc::clone(&vfs),
        MontyExecOptions {
            allow_network: true,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["u_target"], "/u?a=hello+world&b=2");
    assert_eq!(val["u_agent"], "urllib-std");
    assert_eq!(val["u_http_err"], true);
    assert_eq!(val["u3_status"], 200);
    assert_eq!(val["u3_agent"], "urllib3-pool");
    assert_eq!(val["u3_body"]["k"], "v");
    assert_eq!(val["u3_redir_target"], "/after-redir");
    assert_eq!(val["cookie_set"], true);
    assert_eq!(val["sess_cookie"], "sid=abc123");
    assert_eq!(val["sess_auth"], "Basic YWxpY2U6c2VjcmV0");
    assert_eq!(val["sess_target"], "/check?q=rust");
    assert_eq!(val["post_body"]["n"], 42);
    assert_eq!(val["req_http_err"], true);

    // 4. Default NetworkPolicy blocks loopback across requests / urllib3 / urllib.request
    let blocked = exec_monty(
        format!(
            r#"
import urllib.request
import urllib.error
import urllib3
import requests

b_req = False
b_u3 = False
b_std = False
try:
    requests.get("{base_url}/x")
except requests.ConnectionError:
    b_req = True
try:
    urllib3.request("GET", "{base_url}/x")
except urllib3.exceptions.MaxRetryError:
    b_u3 = True
try:
    urllib.request.urlopen("{base_url}/x")
except urllib.error.URLError:
    b_std = True
{{"b_req": b_req, "b_u3": b_u3, "b_std": b_std}}
"#
        ),
        Arc::clone(&vfs),
        MontyExecOptions {
            network_policy: Some(Arc::new(NetworkPolicy::default())),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(blocked.exit_code, 0, "stderr: {} err: {:?}", blocked.stderr, blocked.error);
    let bval: serde_json::Value =
        serde_json::from_str(blocked.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(bval["b_req"], true);
    assert_eq!(bval["b_u3"], true);
    assert_eq!(bval["b_std"], true);
    assert_eq!(blocked.network_blocked_count, 3);
    assert!(!blocked.network_blocked_targets.is_empty());

    server_handle.abort();
}

#[tokio::test]
async fn monty_supports_all_p0_stdlib_modules_and_native_yaml() {
    let (shared, vfs) = make_script_vfs();
    {
        let mut v = shared.lock().unwrap();
        v.write_file(
            "/work/.env",
            b"APP_ENV=\"prod\"\nexport PORT=9090 # comment\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }

    let res = exec_monty(
        r#"
import yaml
import toml
import dotenv
import uuid
import dateutil.parser
import difflib
import textwrap
import shlex
import pprint
import configparser
import heapq
import io
import operator
import string

# 1. yaml (Rust serde_yaml_ng bridge)
y_doc = yaml.safe_load("name: nanocell\ncount: 3\ntags:\n  - ai\n  - sandbox\n")
y_docs = list(yaml.safe_load_all("a: 1\n---\nb: 2\n"))
y_out = yaml.safe_dump({"ok": True, "n": 2})

# 2. toml
t_doc = toml.loads('[pkg]\nname = "nanocell"\nports = [80, 443]\n')
t_out = toml.dumps({"pkg": {"name": "nanocell", "active": True}})

# 3. dotenv (reading from VFS /work/.env)
env_vals = dotenv.dotenv_values("/work/.env")

# 4. uuid (Rust getrandom urandom-backed uuid4 + deterministic uuid5)
u4 = uuid.uuid4()
u5 = uuid.uuid5(uuid.NAMESPACE_DNS, "nanocell.dev")

# 5. dateutil.parser
dt = dateutil.parser.parse("2026-06-15T10:30:00Z")

# 6. difflib, textwrap, shlex, pprint
diff_lines = list(difflib.unified_diff(["a\n", "b\n"], ["a\n", "c\n"], fromfile="old", tofile="new"))
dedented = textwrap.dedent("    hello\n    world\n")
tokens = shlex.split('cmd --msg "hello world" \'a b\'')
pretty = pprint.pformat({"k": [1, 2]})

# 7. configparser, heapq, io, operator, string
cp = configparser.ConfigParser()
cp.read_string("[srv]\nhost = 127.0.0.1\nport = 8080\n")
heap = [5, 1, 3, 2]
heapq.heapify(heap)
smallest = heapq.heappop(heap)
buf = io.StringIO()
buf.write("abc")
buf.seek(0)
buf_read = buf.read()
tmpl = string.Template("hi $name").substitute(name="monty")

{
    "y_doc": y_doc,
    "y_docs_len": len(y_docs),
    "y_out_has_ok": "ok: true" in y_out,
    "t_pkg": t_doc["pkg"],
    "t_out_has_name": 'name = "nanocell"' in t_out,
    "env_vals": env_vals,
    "u4_ver": u4.version,
    "u4_len": len(str(u4)),
    "u5_ver": u5.version,
    "dt_year": dt.year,
    "dt_month": dt.month,
    "diff_has_change": any(line.startswith("+c") for line in diff_lines),
    "dedented": dedented,
    "tokens": tokens,
    "pretty_has_k": "'k'" in pretty,
    "cp_port": cp.getint("srv", "port"),
    "smallest": smallest,
    "buf_read": buf_read,
    "add_op": operator.add(20, 22),
    "tmpl": tmpl,
}
"#
        .to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            cwd: "/work".to_string(),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["y_doc"]["name"], "nanocell");
    assert_eq!(val["y_doc"]["count"], 3);
    assert_eq!(val["y_doc"]["tags"], serde_json::json!(["ai", "sandbox"]));
    assert_eq!(val["y_docs_len"], 2);
    assert_eq!(val["y_out_has_ok"], true);
    assert_eq!(
        val["t_pkg"],
        serde_json::json!({"name": "nanocell", "ports": [80, 443]})
    );
    assert_eq!(val["t_out_has_name"], true);
    assert_eq!(val["env_vals"]["APP_ENV"], "prod");
    assert_eq!(val["env_vals"]["PORT"], "9090");
    assert_eq!(val["u4_ver"], 4);
    assert_eq!(val["u4_len"], 36);
    assert_eq!(val["u5_ver"], 5);
    assert_eq!(val["dt_year"], 2026);
    assert_eq!(val["dt_month"], 6);
    assert_eq!(val["diff_has_change"], true);
    assert_eq!(val["dedented"], "hello\nworld\n");
    assert_eq!(
        val["tokens"],
        serde_json::json!(["cmd", "--msg", "hello world", "a b"])
    );
    assert_eq!(val["pretty_has_k"], true);
    assert_eq!(val["cp_port"], 8080);
    assert_eq!(val["smallest"], 1);
    assert_eq!(val["buf_read"], "abc");
    assert_eq!(val["add_op"], 42);
    assert_eq!(val["tmpl"], "hi monty");
}

#[test]
fn polyfill_injection_ast_skips_non_references_and_shadowing() {
    // Not mentioned, or only in comments/strings/attributes/substrings -> borrowed unchanged.
    for src in [
        "x = 1 + 2\n",
        "# bytearray is great\nx = 1\n",
        "\"\"\"uses bytearray\"\"\"\nx = 1\n",
        "s = 'bytearray'\n",
        "x = obj.bytearray\n",
        "my_bytearray = [1, 2]\n",
        "class bytearray:\n    pass\nx = bytearray()\n",
        "def bytearray(x):\n    return x\ny = bytearray(1)\n",
        "from bytearray import bytearray\nx = bytearray()\n",
        "import bytearray\nx = bytearray.bytearray()\n",
        "from custom import MyBA as bytearray\nx = bytearray()\n",
        // Syntax errors must pass through untouched so Monty reports accurate diagnostics.
        "def broken(:\n    bytearray()\n",
    ] {
        let res = inject_monty_builtin_polyfills(src, None);
        assert!(
            matches!(res, Cow::Borrowed(_)),
            "expected no injection for:\n{src}\ngot:\n{res}"
        );
    }

    // Own module is always skipped.
    let own = inject_monty_builtin_polyfills("x = bytearray()\n", Some("bytearray"));
    assert!(matches!(own, Cow::Borrowed(_)));
}

#[test]
fn polyfill_injection_ast_prelude_edge_cases() {
    let cases: &[(&str, &str)] = &[
        // Plain script
        (
            "ba = bytearray(b'a')\n",
            "from bytearray import bytearray\nba = bytearray(b'a')\n",
        ),
        // UTF-8 BOM preserved at byte 0
        (
            "\u{feff}ba = bytearray()\n",
            "\u{feff}from bytearray import bytearray\nba = bytearray()\n",
        ),
        // Shebang + encoding cookie + comments preserved before import
        (
            "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n\n# comment\nba = bytearray()\n",
            "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n\n# comment\nfrom bytearray import bytearray\nba = bytearray()\n",
        ),
        // Unicode docstring (multi-byte UTF-8, escaped quotes) + future import with unmatched `(` in comment
        (
            "\"\"\"中文文档 — \\\"bytearray\\\" 示例\"\"\"\nfrom __future__ import annotations  # Python < 3.10 (PEP 563\nba = bytearray()\n",
            "\"\"\"中文文档 — \\\"bytearray\\\" 示例\"\"\"\nfrom __future__ import annotations  # Python < 3.10 (PEP 563\nfrom bytearray import bytearray\nba = bytearray()\n",
        ),
        // Implicitly concatenated docstring + parenthesized multi-line future import
        (
            "\"part 1 \" \\\n\"part 2\"\nfrom __future__ import (\n    annotations,\n)\nba = bytearray()\n",
            "\"part 1 \" \\\n\"part 2\"\nfrom __future__ import (\n    annotations,\n)\nfrom bytearray import bytearray\nba = bytearray()\n",
        ),
        // CRLF backslash continuation in future import
        (
            "from __future__ import \\\r\n    annotations\r\nba = bytearray()\r\n",
            "from __future__ import \\\r\n    annotations\r\nfrom bytearray import bytearray\nba = bytearray()\r\n",
        ),
        // Same-line semicolon after docstring / future import
        (
            "\"doc\"; ba = bytearray()\n",
            "\"doc\"; from bytearray import bytearray; ba = bytearray()\n",
        ),
        (
            "from __future__ import annotations; ba = bytearray()\n",
            "from __future__ import annotations; from bytearray import bytearray; ba = bytearray()\n",
        ),
        (
            "\"doc\"; from __future__ import annotations; ba = bytearray()\n",
            "\"doc\"; from __future__ import annotations; from bytearray import bytearray; ba = bytearray()\n",
        ),
        // Trailing semicolon followed by newline
        (
            "\"doc\";\nba = bytearray()\n",
            "\"doc\";\nfrom bytearray import bytearray\nba = bytearray()\n",
        ),
        // Parenthesized leading expression & decorated function
        (
            "(\n    bytearray(b'x')\n)\n",
            "from bytearray import bytearray\n(\n    bytearray(b'x')\n)\n",
        ),
        (
            "\"\"\"doc\"\"\"\n@dec\ndef f():\n    return bytearray()\n",
            "\"\"\"doc\"\"\"\nfrom bytearray import bytearray\n@dec\ndef f():\n    return bytearray()\n",
        ),
        // Parenthesized module docstring
        (
            "(\"中文 doc\")\nba = bytearray()\n",
            "(\"中文 doc\")\nfrom bytearray import bytearray\nba = bytearray()\n",
        ),
    ];

    for (input, expected) in cases {
        let actual = inject_monty_builtin_polyfills(input, None);
        assert_eq!(actual.as_ref(), *expected, "mismatch for input:\n{input}");
        // Re-parsing the rewritten output must always produce valid Python AST.
        assert!(
            parse_module(actual.as_ref()).is_ok(),
            "rewritten output is invalid Python:\n{actual}"
        );
    }
}

#[tokio::test]
async fn monty_exec_bytearray_with_unicode_docstring_and_future_import() {
    let (_, vfs) = make_script_vfs();

    let res = exec_monty(
        r#""""中文模块文档 — 支持 bytearray"""
from __future__ import annotations  # comment with unmatched (
ba = bytearray("你好", "utf-8")
ba.decode("utf-8")
"#
        .to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            cwd: "/work".to_string(),
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"你好\""));
}

#[tokio::test]
async fn monty_supports_zoneinfo_and_tz_env_policy() {
    let (_, vfs) = make_script_vfs();
    let mut env = BTreeMap::new();
    env.insert("TZ".to_string(), "Asia/Tokyo".to_string());

    let res = exec_monty(
        r#"
import time
from datetime import datetime, date, time as dt_time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

# 1. Session TZ=Asia/Tokyo wired into Monty OsPolicy
local_dt = datetime.fromtimestamp(1766392200)  # 2025-12-22T08:30:00Z -> 17:30:00 JST
assert (local_dt.year, local_dt.month, local_dt.day, local_dt.hour, local_dt.minute) == (2025, 12, 22, 17, 30)
assert time.tzname[0] == "JST"

# 2. ZoneInfo caching, key, repr, str, available_timezones
ny = ZoneInfo("America/New_York")
assert ny is ZoneInfo("America/New_York")
assert ZoneInfo.no_cache("America/New_York") is not ny
assert ny.key == "America/New_York"
assert str(ny) == "America/New_York"
assert repr(ny) == "zoneinfo.ZoneInfo(key='America/New_York')"
avail = available_timezones()
assert "Asia/Shanghai" in avail and "America/New_York" in avail and "UTC" in avail

# 3. DST transitions (winter EST -5h vs summer EDT -4h)
winter = datetime(2026, 1, 15, 12, 0, tzinfo=ny)
summer = datetime(2026, 7, 15, 12, 0, tzinfo=ny)
assert isinstance(winter, datetime)
assert winter.isoformat() == "2026-01-15T12:00:00-05:00"
assert summer.isoformat() == "2026-07-15T12:00:00-04:00"
assert winter.tzname() == "EST"
assert summer.tzname() == "EDT"
assert ny.dst(datetime(2026, 1, 15, 12, 0)) == timedelta(0)
assert ny.dst(datetime(2026, 7, 15, 12, 0)) == timedelta(hours=1)
assert ny.utcoffset(datetime(2026, 7, 15, 12, 0)) == timedelta(hours=-4)

# 4. astimezone, fromtimestamp, combine, replace, now
tokyo_from_summer = summer.astimezone(ZoneInfo("Asia/Tokyo"))
assert tokyo_from_summer.isoformat() == "2026-07-16T01:00:00+09:00"
ts_ny = datetime.fromtimestamp(1766392200, tz=ny)
assert ts_ny.isoformat() == "2025-12-22T03:30:00-05:00"
comb = datetime.combine(date(2026, 7, 15), dt_time(12, 0), tzinfo=ny)
assert comb.isoformat() == "2026-07-15T12:00:00-04:00"
rep = datetime(2026, 7, 15, 12, 0).replace(tzinfo=ZoneInfo("Asia/Shanghai"))
assert rep.isoformat() == "2026-07-15T12:00:00+08:00"
now_sh = datetime.now(ZoneInfo("Asia/Shanghai"))
assert now_sh.utcoffset() == timedelta(hours=8)

# 5. Errors: missing key -> ZoneInfoNotFoundError, path traversal -> ValueError
missing_err = False
try:
    ZoneInfo("Mars/Olympus_Mons")
except ZoneInfoNotFoundError:
    missing_err = True
assert missing_err

traversal_err = False
try:
    ZoneInfo("../UTC")
except ValueError:
    traversal_err = True
assert traversal_err

"ok"
"#
        .to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            env,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"ok\""));
}

#[tokio::test]
async fn monty_supports_enum_argparse_logging_tempfile_email_and_http_client() {
    let (_, vfs) = make_script_vfs();
    let (base_url, server_handle) = spawn_test_http_server().await;
    let port: u16 = base_url
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let code = format!(
        r#"
import argparse
import email
import email.header
import email.message
import email.mime.application
import email.mime.multipart
import email.mime.text
import email.policy
import email.utils
import http
import http.client
import io
import json
import logging
import logging.handlers
import os
import tempfile
from enum import Enum, Flag, IntEnum, IntFlag, StrEnum, auto, unique

# 1. enum: Enum, IntEnum, StrEnum, Flag, IntFlag, auto, aliases, unique, functional API
class Color(Enum):
    RED = 1
    GREEN = 2
    BLUE = 3
    CRIMSON = 1

    def label(self):
        return f"{{self.name}}={{self.value}}"

assert Color.RED.name == "RED" and Color.RED.value == 1
assert Color.CRIMSON is Color.RED
assert Color(2) is Color.GREEN
assert Color["BLUE"] is Color.BLUE
assert list(Color) == [Color.RED, Color.GREEN, Color.BLUE]
assert Color.RED in Color
assert isinstance(Color.RED, Color) and isinstance(Color.RED, Enum)
assert issubclass(Color, Enum)
assert Color.RED.label() == "RED=1"
assert len(Color.__members__) == 4

class Code(IntEnum):
    OK = 200
    NOT_FOUND = 404

assert Code.OK == 200 and Code.OK + 1 == 201 and int(Code.OK) < int(Code.NOT_FOUND)

class Mode(StrEnum):
    READ = auto()
    WRITE = auto()

assert Mode.READ == "read" and Mode.WRITE.upper() == "WRITE"

class Perm(IntFlag):
    R = auto()
    W = auto()
    X = auto()

rw = Perm.R | Perm.W
assert rw == 3 and Perm.R in rw and Perm.X not in rw
assert list(rw) == [Perm.R, Perm.W]

dup_err = False
try:
    @unique
    class Bad(Enum):
        A = 1
        B = 1
except ValueError:
    dup_err = True
assert dup_err

Animal = Enum("Animal", ["ANT", "BEE", "CAT"])
assert Animal.BEE.value == 2 and list(Animal) == [Animal.ANT, Animal.BEE, Animal.CAT]

# 2. argparse: flags, short bundles, subparsers, choices, mutex groups, BooleanOptionalAction, default argv
parser = argparse.ArgumentParser(prog="tool", exit_on_error=False)
parser.add_argument("-v", "--verbose", action="count", default=0)
parser.add_argument("--color", action=argparse.BooleanOptionalAction, default=True)
parser.add_argument("-n", "--num", type=int, default=1)
parser.add_argument("--tag", action="append", default=[])
sub = parser.add_subparsers(dest="cmd", required=True)
run_p = sub.add_parser("run", aliases=["r"])
run_p.add_argument("target")
run_p.add_argument("--mode", choices=["fast", "safe"], default="safe")

ns = parser.parse_args(["-vv", "--no-color", "-n42", "--tag", "a", "--tag=b", "run", "app.py", "--mode", "fast"])
assert ns.verbose == 2 and ns.color is False and ns.num == 42
assert ns.tag == ["a", "b"] and ns.cmd == "run" and ns.target == "app.py" and ns.mode == "fast"

# Default argv from host opts.argv
p_argv = argparse.ArgumentParser(exit_on_error=False)
p_argv.add_argument("--who")
p_argv.add_argument("item")
ns_argv = p_argv.parse_args()
assert ns_argv.who == "nanocell" and ns_argv.item == "hello"

# 3. logging: hierarchy, levels, format styles (%, {{}}, $), StreamHandler, FileHandler, MemoryHandler, LoggerAdapter
log_buf = io.StringIO()
logger = logging.getLogger("app.worker")
logger.setLevel(logging.DEBUG)
logger.propagate = False
sh = logging.StreamHandler(log_buf)
sh.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
logger.addHandler(sh)
logger.info("hello %s %d", "world", 7)
assert log_buf.getvalue() == "INFO:app.worker:hello world 7\n"

brace_buf = io.StringIO()
bh = logging.StreamHandler(brace_buf)
bh.setFormatter(logging.Formatter("{{levelname}} [{{req_id}}] {{message}}", style="{{"))
adapter_logger = logging.getLogger("app.api")
adapter_logger.setLevel(logging.INFO)
adapter_logger.propagate = False
adapter_logger.addHandler(bh)
adapter = logging.LoggerAdapter(adapter_logger, {{"req_id": "r-99"}})
adapter.warning("slow query")
assert brace_buf.getvalue() == "WARNING [r-99] slow query\n"

# 4. tempfile: NamedTemporaryFile, TemporaryDirectory, SpooledTemporaryFile, mkdtemp
with tempfile.NamedTemporaryFile(mode="w+", prefix="nc_", suffix=".txt", delete=True) as tf:
    tf_path = tf.name
    assert os.path.exists(tf_path)
    tf.write("temp-data")
    tf.seek(0)
    assert tf.read() == "temp-data"
assert not os.path.exists(tf_path)

with tempfile.TemporaryDirectory(prefix="ncdir_") as td:
    assert os.path.isdir(td)
    nested = os.path.join(td, "sub", "f.txt")
    os.makedirs(os.path.dirname(nested))
    with open(nested, "w") as f:
        f.write("nested")
    assert os.path.isfile(nested)
assert not os.path.exists(td)

with tempfile.SpooledTemporaryFile(max_size=4, mode="w+") as sf:
    sf.write("abcdefgh")
    assert sf._rolled is True
    sf.seek(0)
    assert sf.read() == "abcdefgh"

# 5. email: EmailMessage, multipart/alternative + attachment, round-trip parsing, RFC 2047 header, RFC 2822 utils
msg = email.message.EmailMessage()
msg["From"] = email.utils.formataddr(("Alice", "alice@example.com"))
msg["To"] = "bob@example.com"
msg["Subject"] = email.header.Header("测试邮件 Subject", "utf-8").encode()
msg.set_content("Hello plain text")
msg.add_alternative("<b>Hello HTML</b>", subtype="html")
msg.add_attachment(b"\x01\x02\x03\x04", maintype="application", subtype="octet-stream", filename="data.bin")

raw_eml = msg.as_string()
parsed = email.message_from_string(raw_eml, policy=email.policy.default)
assert parsed.is_multipart()
assert email.utils.parseaddr(parsed["From"]) == ("Alice", "alice@example.com")
decoded_subj = str(email.header.make_header(email.header.decode_header(parsed["Subject"])))
assert decoded_subj == "测试邮件 Subject"
body_html = parsed.get_body(preferencelist=("html", "plain"))
assert body_html.get_content().strip() == "<b>Hello HTML</b>"
attachments = list(parsed.iter_attachments())
assert len(attachments) == 1
assert attachments[0].get_filename() == "data.bin"
assert attachments[0].get_payload(decode=True) == b"\x01\x02\x03\x04"

rfc_dt = email.utils.parsedate_to_datetime("Mon, 22 Dec 2025 08:30:00 +0000")
assert (rfc_dt.year, rfc_dt.month, rfc_dt.day, rfc_dt.hour, rfc_dt.minute) == (2025, 12, 22, 8, 30)

# 6. http & http.client: HTTPStatus, HTTPConnection GET/POST/302 (no auto-redirect!)
assert http.HTTPStatus.OK == 200 and http.HTTPStatus.OK.phrase == "OK"
assert http.HTTPStatus.NOT_FOUND.is_client_error is True
assert http.client.OK == 200 and http.client.responses[404] == "Not Found"

conn = http.client.HTTPConnection("127.0.0.1", {port})
conn.request("POST", "/echo", body=b'{{"hi": 1}}', headers={{"X-Agent": "http-client"}})
r = conn.getresponse()
assert r.status == 200
data = json.loads(r.read().decode("utf-8"))
assert data["method"] == "POST" and data["agent"] == "http-client" and json.loads(data["body"]) == {{"hi": 1}}

conn.request("GET", "/redirect")
r_redir = conn.getresponse()
assert r_redir.status == 302
assert r_redir.getheader("Location") == "/after-redir"
conn.close()

"ok"
"#
    );

    let res = exec_monty(
        code,
        Arc::clone(&vfs),
        MontyExecOptions {
            argv: vec![
                "cli.py".to_string(),
                "--who".to_string(),
                "nanocell".to_string(),
                "hello".to_string(),
            ],
            allow_network: true,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"ok\""));

    // 7. SystemExit(0) & SystemExit(2) via argparse --help and error()
    let help_res = exec_monty(
        "import argparse\np = argparse.ArgumentParser(prog='demo')\np.add_argument('--foo', help='foo opt')\np.parse_args(['--help'])".to_string(),
        Arc::clone(&vfs),
        MontyExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(help_res.exit_code, 0, "stderr: {}", help_res.stderr);
    assert!(help_res.stdout.contains("usage: demo"));
    assert!(help_res.stdout.contains("--foo"));
    assert!(help_res.error.is_none());

    let err_res = exec_monty(
        "import argparse\np = argparse.ArgumentParser(prog='demo')\np.add_argument('--req', required=True)\np.parse_args([])".to_string(),
        Arc::clone(&vfs),
        MontyExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(err_res.exit_code, 2);
    assert!(err_res.stderr.contains("--req"));
    assert!(err_res.error.is_none());

    server_handle.abort();
}

#[test]
fn monty_supports_sandboxed_subprocess_via_session() {
    use std::path::PathBuf;

    use crate::session::NanocellRuntime;
    use crate::session::types::{ExecRuntime, RuntimeConfig, SessionConfig, SessionExecRequest};

    let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("dist")
        .join("toolbox-wasm")
        .join("base");
    if !wasm_dir.join("brush.wasm").exists() {
        return;
    }

    let rt = NanocellRuntime::new(RuntimeConfig {
        wasm_dir: Some(wasm_dir),
        aot_cache: false,
        ..RuntimeConfig::default()
    })
    .expect("NanocellRuntime::new");
    let sess = rt
        .create_session(SessionConfig::default())
        .expect("create_session");

    let res = rt
        .block_on(sess.exec(SessionExecRequest {
            code: r#"
import subprocess, os

# 1. subprocess.run with list args + capture_output + text=True + env + cwd
os.makedirs("/work/sub_dir", exist_ok=True)
r1 = subprocess.run(
    ["sh", "-c", "printf '%s:%s' \"$PWD\" \"$MY_VAR\""],
    cwd="/work/sub_dir",
    env={"MY_VAR": "nanocell"},
    capture_output=True,
    text=True,
    check=True,
)
assert r1.returncode == 0
assert r1.stdout == "/work/sub_dir:nanocell"

# 2. stdin input pipe + shell=True + stderr=STDOUT
r2 = subprocess.run(
    "cat; echo err-line >&2",
    input="from-stdin\n",
    shell=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
assert r2.returncode == 0
assert "from-stdin" in r2.stdout and "err-line" in r2.stdout

# 3. check_output + check=True raising CalledProcessError + getstatusoutput
out = subprocess.check_output(["echo", "hello world"], text=True)
assert out.strip() == "hello world"
rc, text = subprocess.getstatusoutput("echo ok && exit 0")
assert rc == 0 and text == "ok"

failed = False
try:
    subprocess.run(["sh", "-c", "exit 7"], check=True)
except subprocess.CalledProcessError:
    failed = True
assert failed

# 4. Popen + communicate with binary stdin/stdout
with subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
    b_out, _ = p.communicate(b"\x00\x01hello\xff")
    assert p.returncode == 0
    assert b_out == b"\x00\x01hello\xff"

# 5. Missing command with shell=False raises FileNotFoundError
not_found = False
try:
    subprocess.run(["definitely_nonexistent_cmd_xyz_123"])
except FileNotFoundError:
    not_found = True
assert not_found

# 6. Nested python3 inside subprocess shares the same VFS
r_py = subprocess.run(
    ["python3", "-c", "import os; open('/work/from_child.txt', 'w').write('nested-ok'); print('py-child')"],
    capture_output=True,
    text=True,
    check=True,
)
assert r_py.stdout.strip() == "py-child"
assert open("/work/from_child.txt").read() == "nested-ok"

# 7. TimeoutExpired on slow command
timed_out = False
try:
    subprocess.run(["sleep", "5"], timeout=0.1)
except subprocess.TimeoutExpired:
    timed_out = True
assert timed_out

# 8. Classic Popen pipe streaming (stdin.write -> stdin.close -> stdout.read)
p_stream = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p_stream.stdin.write("streamed-line\n")
p_stream.stdin.close()
assert p_stream.stdout.read() == "streamed-line\n"
assert p_stream.wait() == 0

# 9. Native open() file handle passed as stdin=
open("/work/sub_in.txt", "w").write("from-file-handle")
with open("/work/sub_in.txt", "r") as fh_in:
    r_fh = subprocess.run(["cat"], stdin=fh_in, capture_output=True, text=True, check=True)
assert r_fh.stdout == "from-file-handle"

# 10. shell=True with list args forwards positional parameters ($0, $1, $2)
r_pos = subprocess.run(
    ["printf '%s|%s' \"$1\" \"$2\"", "arg0", "first", "second"],
    shell=True,
    capture_output=True,
    text=True,
    check=True,
)
assert r_pos.stdout == "first|second"

# 11. Embedded NUL byte in args/cwd/env raises ValueError
nul_err = False
try:
    subprocess.run(["echo", "bad\x00arg"])
except ValueError:
    nul_err = True
assert nul_err

"ok"
"#
            .to_string(),
            runtime: ExecRuntime::Py,
            ..SessionExecRequest::default()
        }, Vec::new(), None))
        .expect("session exec py subprocess");

    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"ok\""));
}

#[tokio::test]
async fn monty_stdlib_optimization_edge_cases() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_handle = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let body = req_text.split("\r\n\r\n").nth(1).unwrap_or("");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    // Verify polyfill skips unnecessary zoneinfo injection when only timezone.utc is used
    let non_zi = inject_monty_builtin_polyfills(
        "from datetime import datetime, timezone\nx = datetime(2026, 1, 1, tzinfo=timezone.utc)\n",
        Some("main.py"),
    );
    assert!(!non_zi.contains("_nc_zi_call"));

    // Verify polyfill handles single-line inline `if True: class X(Enum):` cleanly without syntax error
    let inline_enum = inject_monty_builtin_polyfills(
        "from enum import Enum\nif True: class Inline(Enum): pass\n",
        Some("main.py"),
    );
    assert!(!inline_enum.contains("@_nc_enum_class"));

    let (_, vfs) = make_script_vfs();
    let code = format!(
        r#"
import argparse
import email
import email.header
import email.message
import email.policy
import http.client
import io
import logging
import logging.handlers
import os
import tempfile
from datetime import datetime as DT
from enum import Enum, StrEnum, auto
from zoneinfo import ZoneInfo

# 1. Aliased datetime import + ZoneInfo subclass cache isolation + oversized TZif cap
ny = ZoneInfo("America/New_York")
d_alias = DT(2026, 7, 1, 12, 0, tzinfo=ny)
assert d_alias.isoformat() == "2026-07-01T12:00:00-04:00"

class CustomZI(ZoneInfo):
    pass

z_base = ZoneInfo("UTC")
z_sub = CustomZI("UTC")
assert isinstance(z_sub, CustomZI) and z_sub is not z_base
assert CustomZI("UTC") is z_sub
ZoneInfo.clear_cache(["UTC"])
assert ZoneInfo("UTC") is not z_base

oversized_rejected = False
try:
    ZoneInfo.from_file(io.BytesIO(b"TZif2" + b"\x00" * (300 * 1024)))
except ValueError:
    oversized_rejected = True
assert oversized_rejected

# 2. Enum: bool/int non-aliasing, cannot extend populated Enum, expanded StrEnum methods
class Mixed(Enum):
    A = 1
    B = True

assert Mixed(1) is Mixed.A and Mixed(True) is Mixed.B and Mixed.A is not Mixed.B

extend_failed = False
try:
    class BadSub(Mixed):
        C = 2
except TypeError:
    extend_failed = True
assert extend_failed

class Tag(StrEnum):
    ALPHA_ONE = auto()

assert Tag.ALPHA_ONE[0] == "a"
assert Tag.ALPHA_ONE.title() == "Alpha_One"
assert Tag.ALPHA_ONE.removeprefix("alpha_") == "one"
assert Tag.ALPHA_ONE.find("_") == 5

# 3. argparse: greedy nargs='+'/'*' before required positional, str default type conversion, subparser set_defaults precedence, custom prefix_chars
p_cp = argparse.ArgumentParser(prog="cp")
p_cp.add_argument("sources", nargs="+")
p_cp.add_argument("dest")
ns_cp = p_cp.parse_args(["a.txt", "b.txt", "out/"])
assert ns_cp.sources == ["a.txt", "b.txt"] and ns_cp.dest == "out/"

p_star = argparse.ArgumentParser(prog="star")
p_star.add_argument("sources", nargs="*")
p_star.add_argument("dest")
ns_star = p_star.parse_args(["only_dest"])
assert ns_star.sources == [] and ns_star.dest == "only_dest"

p_def = argparse.ArgumentParser(prog="def")
p_def.add_argument("--port", type=int, default="8080")
assert p_def.parse_args([]).port == 8080

p_sub = argparse.ArgumentParser(prog="app")
p_sub.set_defaults(handler="parent")
sp = p_sub.add_subparsers(dest="cmd")
s_run = sp.add_parser("run")
s_run.set_defaults(handler="sub_run")
ns_sub = p_sub.parse_args(["run"])
assert ns_sub.cmd == "run" and ns_sub.handler == "sub_run"

p_plus = argparse.ArgumentParser(prog="plus", prefix_chars="+")
p_plus.add_argument("+v", action="store_true")
p_plus.add_argument("item")
ns_plus = p_plus.parse_args(["+v", "++", "+literal"])
assert ns_plus.v is True and ns_plus.item == "+literal"

# 4. logging: exception() must NOT append 'True', native FileHandler flush/close, TimedRotatingFileHandler
buf = io.StringIO()
lg = logging.getLogger("opt.test")
lg.setLevel(logging.DEBUG)
lg.propagate = False
sh = logging.StreamHandler(buf)
sh.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
lg.addHandler(sh)
lg.exception("boom")
lg.error("with_exc", exc_info=ValueError("bad"))
assert buf.getvalue() == "ERROR:boom\nERROR:with_exc\nValueError: bad\n"

os.makedirs("/work/rot", exist_ok=True)
trh = logging.handlers.TimedRotatingFileHandler("/work/rot/t.log", when="S", interval=1, backupCount=1)
trh.setFormatter(logging.Formatter("%(message)s"))
tlg = logging.getLogger("opt.timed")
tlg.setLevel(logging.INFO)
tlg.propagate = False
tlg.addHandler(trh)
tlg.info("first")
trh.rolloverAt = 0
tlg.info("second")
trh.close()
assert trh.stream is None
assert open("/work/rot/t.log").read() == "second\n"
rot_files = [f for f in os.listdir("/work/rot") if f.startswith("t.log.")]
assert len(rot_files) == 1

# 5. tempfile: delete_on_close=False, writelines + flush, native write-only flush
with tempfile.NamedTemporaryFile(mode="w+", delete=True, delete_on_close=False) as tf:
    tf_path = tf.name
    tf.writelines(["line1\n", "line2\n"])
    tf.flush()
    tf.close()
    assert os.path.exists(tf_path)
    assert open(tf_path).read() == "line1\nline2\n"
assert not os.path.exists(tf_path)

with tempfile.NamedTemporaryFile(mode="w", delete=True) as tf2:
    tf2.write("native-ok")
    tf2.flush()

# 6. email: 8bit Unicode get_payload(decode=True), multipart/mixed -> multipart/alternative nesting,
#    set_content idempotency, iso-8859-1 RFC 2047 header, trailing LWSP boundary
u_msg = email.message.Message()
u_msg["Content-Type"] = 'text/plain; charset="utf-8"'
u_msg["Content-Transfer-Encoding"] = "8bit"
u_msg.set_payload("你好世界")
assert u_msg.get_payload(decode=True) == "你好世界".encode("utf-8")

em = email.message.EmailMessage()
em.set_content("initial")
em.set_content("plain v2")
assert len(em.get_all("Content-Type")) == 1
em.add_alternative("<p>html v2</p>", subtype="html")
assert em.get_content_type() == "multipart/alternative"
em.add_attachment(b"PDF", maintype="application", subtype="pdf", filename="a.pdf")
assert em.get_content_type() == "multipart/mixed"
top_parts = list(em.iter_parts())
assert len(top_parts) == 2
assert top_parts[0].get_content_type() == "multipart/alternative"
assert top_parts[1].get_content_type() == "application/pdf"

assert str(email.header.make_header(email.header.decode_header("=?iso-8859-1?Q?caf=E9?="))) == "café"

raw_lwsp = 'Content-Type: multipart/mixed; boundary="B"\n\n--B   \nContent-Type: text/plain\n\nhi\n--B--  \n'
parsed_lwsp = email.message_from_string(raw_lwsp, policy=email.policy.default)
assert parsed_lwsp.is_multipart() and len(list(parsed_lwsp.iter_parts())) == 1

# 7. http.client: native open() file handle as request body
with open("/work/http_body.bin", "wb") as bf:
    bf.write(b"file-body-payload")
conn = http.client.HTTPConnection("127.0.0.1", {port})
with open("/work/http_body.bin", "rb") as rf:
    conn.request("POST", "/upload", body=rf)
resp = conn.getresponse()
assert resp.status == 200 and resp.read() == b"file-body-payload"
conn.close()

"ok"
"#
    );

    let res = exec_monty(
        code,
        Arc::clone(&vfs),
        MontyExecOptions {
            allow_network: true,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code, 0,
        "stderr: {} error: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"ok\""));

    server_handle.abort();
}

#[tokio::test]
async fn monty_yaml_enforces_node_budget_on_alias_bomb_and_dag() {
    let (_, vfs) = make_script_vfs();
    // 1. YAML alias bomb (exponential expansion) must fail cleanly instead of OOMing
    let bomb_code = r#"
import yaml
doc = """
a: &a [x, x, x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
"""
try:
    yaml.safe_load(doc)
    res = "unexpected_ok"
except Exception as e:
    res = type(e).__name__ + ":" + str(e)
res
"#;
    let res = exec_monty(bomb_code.to_string(), Arc::clone(&vfs), MontyExecOptions::default())
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    let val = res.value_json.unwrap_or_default();
    assert!(
        val.contains("YAMLError") || val.contains("ValueError"),
        "expected YAMLError/ValueError on alias bomb, got {val}"
    );

    // 2. Shared-reference Python DAG must fail cleanly in yaml.safe_dump instead of OOMing
    let dag_code = r#"
import yaml
x = [1, 2]
for _ in range(20):
    x = [x, x]
try:
    yaml.safe_dump(x)
    res = "unexpected_ok"
except Exception as e:
    res = type(e).__name__ + ":" + str(e)
res
"#;
    let res2 = exec_monty(dag_code.to_string(), Arc::clone(&vfs), MontyExecOptions::default())
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0, "stderr: {}", res2.stderr);
    let val2 = res2.value_json.unwrap_or_default();
    assert!(
        val2.contains("node count") || val2.contains("YAMLError") || val2.contains("ValueError"),
        "expected node budget error on Python DAG dump, got {val2}"
    );
}

#[tokio::test]
async fn monty_zoneinfo_rejects_out_of_range_time_fields_and_extreme_timestamps() {
    let (_, vfs) = make_script_vfs();
    let code = r#"
import _nanocell_zoneinfo as zi

bad_fields = [
    ("hh_high", (2024, 1, 1, 25, 0, 0, 0)),
    ("hh_neg", (2024, 1, 1, -1, 0, 0, 0)),
    ("mm_high", (2024, 1, 1, 0, 60, 0, 0)),
    ("ss_high", (2024, 1, 1, 0, 0, 60, 0)),
    ("us_high", (2024, 1, 1, 0, 0, 0, 1_000_000)),
    ("us_neg", (2024, 1, 1, 0, 0, 0, -1)),
]
results = {}
for label, args in bad_fields:
    try:
        zi.info_local("UTC", *args, 0)
        results[label] = "ok"
    except ValueError:
        results[label] = "ValueError"

for label, ts in [("pos_huge", 1e25), ("neg_huge", -1e25)]:
    try:
        zi.info_ts("UTC", ts)
        results[label] = "ok"
    except OverflowError:
        results[label] = "OverflowError"

results
"#;
    let res = exec_monty(code.to_string(), Arc::clone(&vfs), MontyExecOptions::default())
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {} err: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    for k in ["hh_high", "hh_neg", "mm_high", "ss_high", "us_high", "us_neg"] {
        assert_eq!(val[k], "ValueError", "expected ValueError for {k}");
    }
    assert_eq!(val["pos_huge"], "OverflowError");
    assert_eq!(val["neg_huge"], "OverflowError");
}

#[tokio::test]
async fn monty_path_resolve_follows_symlinks_and_ptc_search_limit_zero_and_no_dup_call_line() {
    let (raw, vfs) = make_script_vfs();
    {
        let mut g = raw.lock().unwrap();
        g.write_file(
            "/work/real_dir/target.txt",
            b"hello",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.symlink("/work/real_dir", "/work/link_dir").unwrap();
    }

    let specs = vec![
        PtcToolSpec {
            name: "alpha".to_string(),
            namespace: Some("tools".to_string()),
            description: "Common search term alpha".to_string(),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "beta".to_string(),
            namespace: Some("tools".to_string()),
            description: "Common search term beta".to_string(),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "gamma".to_string(),
            namespace: Some("tools".to_string()),
            description: "Common search term gamma".to_string(),
            ..PtcToolSpec::default()
        },
    ];

    let code = r##"
from pathlib import Path
import ptc

resolved_existing = str(Path("/work/link_dir/target.txt").resolve())
resolved_missing = str(Path("/work/link_dir/not_yet.txt").resolve())
search_zero = ptc.search("Common search term", 0)
call_lines = [l for l in search_zero.splitlines() if l.lower().startswith("# call:")]
{
    "existing": resolved_existing,
    "missing": resolved_missing,
    "match_header": search_zero.splitlines()[0],
    "call_line_count": len(call_lines),
}
"##;
    let res = exec_monty(
        code.to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            ptc_specs: specs,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {} err: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["existing"], "/work/real_dir/target.txt");
    assert_eq!(val["missing"], "/work/real_dir/not_yet.txt");
    assert!(
        val["match_header"].as_str().unwrap().contains("1 match(es)"),
        "limit=0 should clamp to 1 match, got: {}",
        val["match_header"]
    );
    assert_eq!(
        val["call_line_count"], 1,
        "Python search output must not emit duplicate # call: lines"
    );
}

#[tokio::test]
async fn monty_vfs_writes_do_not_charge_python_memory_limit() {
    let (_, vfs) = make_script_vfs();
    // Write 16 files x 256 KiB = 4 MiB into MemoryVfs under a 2 MiB Python memory limit.
    let code = r#"
from pathlib import Path
chunk = b"a" * (256 * 1024)
for i in range(16):
    Path(f"/work/f_{i}.bin").write_bytes(chunk)
"ok"
"#;
    let res = exec_monty(
        code.to_string(),
        Arc::clone(&vfs),
        MontyExecOptions {
            memory_limit_bytes: 2 * 1024 * 1024,
            ..MontyExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        res.exit_code, 0,
        "VFS writes should not trigger Python MemoryError; stderr: {} err: {:?}",
        res.stderr, res.error
    );
    assert_eq!(res.value_json.as_deref(), Some("\"ok\""));
}
