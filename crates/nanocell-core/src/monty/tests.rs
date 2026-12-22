use std::borrow::Cow;

use monty_types::FileMode;
use ruff_python_parser::parse_module;

use super::convert::VfsScanSource;
use super::polyfill::inject_monty_builtin_polyfills;
use super::*;
use crate::in_process::SharedVfsInProcessAdapter;
use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs, WriteFileOptions};

type TestVfs = Arc<Mutex<Box<dyn Vfs>>>;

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
    let shared: Arc<Mutex<Box<dyn Vfs>>> = Arc::new(Mutex::new(Box::new(sqlite)));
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
