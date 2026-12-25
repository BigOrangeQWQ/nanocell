use super::*;
use crate::in_process::SharedVfsInProcessAdapter;
use nanocell_engine::{SharedVfs, new_shared_vfs};
use nanocell_vfs::{MkdirOptions, MountVfs, SqliteVfs, Vfs, WriteFileOptions};

type TestVfs = SharedVfs;

fn make_script_vfs() -> (TestVfs, Arc<dyn InProcessVfsOps>) {
    let mut sqlite = SqliteVfs::in_memory().unwrap();
    sqlite
        .mkdir(
            "/work",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    sqlite
        .write_file("/work/keep.txt", b"safe", WriteFileOptions::default())
        .unwrap();
    let mut mount = MountVfs::new(Box::new(sqlite));
    crate::stdlib::mount_builtin_stdlib(&mut mount).unwrap();
    let shared: SharedVfs = new_shared_vfs(Box::new(mount));
    let ops: Arc<dyn InProcessVfsOps> = Arc::new(SharedVfsInProcessAdapter(Arc::clone(&shared)));
    (shared, ops)
}

#[tokio::test]
async fn quickjs_blocks_tojson_oom_and_top_promise_hijack() {
    let (_, vfs) = make_script_vfs();

    // 1. `toJSON()` cannot escape `memory_limit_bytes`
    let oom = exec_quickjs(
        r#"
            return {
                toJSON() {
                    const a = [];
                    for (let i = 0; i < 64; i++) a.push(new Uint8Array(256 * 1024));
                    return "bypassed";
                }
            };
        "#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            memory_limit_bytes: 2 * 1024 * 1024,
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_ne!(oom.exit_code, 0, "toJSON OOM bypass must fail");

    // 2. Overwriting `globalThis.__nanocell_top__` cannot forge exit_code 0
    let hijack = exec_quickjs(
        r#"
            await Promise.resolve();
            (globalThis as any).__nanocell_top__ = null;
            throw new Error("fatal");
        "#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(hijack.exit_code, 1);
    assert!(hijack.error.unwrap_or_default().contains("fatal"));
}

#[tokio::test]
async fn quickjs_rejects_sparse_arrays_invalid_paths_and_supports_sync_eval() {
    let (shared, vfs) = make_script_vfs();

    // 1. Sparse array cannot trigger 4 GiB host allocation, and legacy CLI `tools` is absent
    let sparse = exec_quickjs(
        r#"
            let writeBlocked = false;
            try { fs.writeFile('/work/x', new Array(2 ** 32 - 1)); } catch { writeBlocked = true; }
            let binBlocked = false;
            try { await ptc.call('echo', {}, new Array(2 ** 32 - 1) as unknown as Uint8Array); } catch { binBlocked = true; }
            const legacyToolsAbsent = typeof (globalThis as any).tools === 'undefined';
            return { writeBlocked, binBlocked, legacyToolsAbsent };
        "#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(sparse.exit_code, 0, "stderr: {}", sparse.stderr);
    assert_eq!(
        sparse.value_json.as_deref(),
        Some(r#"{"writeBlocked":true,"binBlocked":true,"legacyToolsAbsent":true}"#)
    );

    // 2. Invalid path in `fs.rm` does not fall back to deleting `/work`
    let bad_rm = exec_quickjs(
        r#"
            let emptyErr = false;
            try { fs.rm('', { recursive: true, force: true }); } catch { emptyErr = true; }
            let longErr = false;
            try { fs.rm('a'.repeat(300), { recursive: true, force: true }); } catch { longErr = true; }
            return { emptyErr, longErr };
        "#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(bad_rm.exit_code, 0, "stderr: {}", bad_rm.stderr);
    assert_eq!(
        bad_rm.value_json.as_deref(),
        Some(r#"{"emptyErr":true,"longErr":true}"#)
    );
    assert!(shared.lock().unwrap().exists("/work/keep.txt"));

    // 3. `wrap_async_iife: false` preserves sync return values
    let sync_res = exec_quickjs(
        "6 * 7".to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            language: "js".to_string(),
            wrap_async_iife: false,
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(sync_res.exit_code, 0);
    assert_eq!(sync_res.value_json.as_deref(), Some("42"));
}

#[tokio::test]
async fn quickjs_supports_vfs_esm_cjs_node_globals_timers_and_stdlib() {
    let (shared, vfs) = make_script_vfs();
    {
        let mut v = shared.lock().unwrap();
        v.write_file(
            "/work/math.ts",
            b"export function add(a: number, b: number): number { return a + b; }\nexport const PI = 3.14;\n",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        v.write_file(
            "/work/legacy.cjs",
            b"exports.mul = (a, b) => a * b;\nexports.tag = 'cjs';\n",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        v.write_file(
            "/work/data.json",
            br#"{"version": 2, "ok": true}"#,
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        v.write_file(
            "/work/node_modules/tiny-pkg/package.json",
            br#"{"name":"tiny-pkg","exports":{".":"./dist/entry.js","./sub":"./dist/sub.js"}}"#,
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        v.write_file(
            "/work/node_modules/tiny-pkg/dist/entry.js",
            b"export const pkgName = 'tiny-pkg';\n",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        v.write_file(
            "/work/node_modules/tiny-pkg/dist/sub.js",
            b"export default function shout(s) { return s.toUpperCase(); }\n",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
    }

    let res = exec_quickjs(
        r#"
import { add, PI } from './math.ts';
import legacy, { mul } from './legacy.cjs';
import cfg from './data.json';
import { pkgName } from 'tiny-pkg';
import shout from 'tiny-pkg/sub';
import path from 'node:path';
import nodeFs from 'node:fs';
import { EventEmitter } from 'node:events';

const cjsMath = require('./math.ts');
const cjsLegacy = require('./legacy.cjs');
const cjsJson = require('./data.json');
const nodePath = require('path');

// Buffer & TextEncoder/TextDecoder
const b = Buffer.from('hello 世界', 'utf8');
const bHex = b.toString('hex');
const bRoundtrip = Buffer.from(bHex, 'hex').toString('utf8');
const b64 = Buffer.from('abc123').toString('base64');
const b64Back = Buffer.from(b64, 'base64').toString('utf8');

// process (sandboxed)
process.stdout.write('raw-out:');
const origCwd = process.cwd();
const envAgent = process.env.AGENT;

// timers (`setTimeout`, `setInterval`, `clearInterval`)
const ticks: number[] = [];
await new Promise<void>((resolve) => {
  const iv = setInterval(() => {
ticks.push(ticks.length + 1);
if (ticks.length === 2) {
  clearInterval(iv);
  setTimeout(() => resolve(), 5);
}
  }, 3);
});

// EventEmitter + node:fs reading VFS + stdlib file visibility in VFS
const ee = new EventEmitter();
let heard = '';
ee.once('ping', (msg: string) => { heard = msg; });
ee.emit('ping', 'pong');

const stdlibPathSource = nodeFs.readFileSync('/usr/lib/nanocell/js/path.js', 'utf8');
const keepBuf = nodeFs.readFileSync('/work/keep.txt');

return {
  esmAdd: add(2, 3),
  pi: PI,
  cjsMul: mul(4, 5),
  legacyTag: legacy.tag,
  cjsRequireAdd: cjsMath.add(10, 20),
  cjsRequireMul: cjsLegacy.mul(3, 7),
  cfgVersion: cfg.version,
  cjsJsonOk: cjsJson.ok,
  pkgName,
  shouted: shout('nanocell'),
  joined: path.join('/work', 'a', '..', 'b.ts'),
  nodePathEq: nodePath.basename('/work/a/b.ts'),
  bRoundtrip,
  b64Back,
  isBuf: Buffer.isBuffer(b) && Buffer.isBuffer(keepBuf),
  keepText: keepBuf.toString('utf8'),
  origCwd,
  envAgent,
  ticks,
  heard,
  stdlibVisible: stdlibPathSource.includes('normalizeStringPosix'),
};
"#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            cwd: "/work".to_string(),
            env: BTreeMap::from([("AGENT".to_string(), "nanocell-test".to_string())]),
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
    assert_eq!(res.stdout, "raw-out:");
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["esmAdd"], 5);
    #[allow(clippy::approx_constant)]
    {
        assert_eq!(val["pi"], 3.14);
    }
    assert_eq!(val["cjsMul"], 20);
    assert_eq!(val["legacyTag"], "cjs");
    assert_eq!(val["cjsRequireAdd"], 30);
    assert_eq!(val["cjsRequireMul"], 21);
    assert_eq!(val["cfgVersion"], 2);
    assert_eq!(val["cjsJsonOk"], true);
    assert_eq!(val["pkgName"], "tiny-pkg");
    assert_eq!(val["shouted"], "NANOCELL");
    assert_eq!(val["joined"], "/work/b.ts");
    assert_eq!(val["nodePathEq"], "b.ts");
    assert_eq!(val["bRoundtrip"], "hello 世界");
    assert_eq!(val["b64Back"], "abc123");
    assert_eq!(val["isBuf"], true);
    assert_eq!(val["keepText"], "safe");
    assert_eq!(val["origCwd"], "/work");
    assert_eq!(val["envAgent"], "nanocell-test");
    assert_eq!(val["ticks"], serde_json::json!([1, 2]));
    assert_eq!(val["heard"], "pong");
    assert_eq!(val["stdlibVisible"], true);

    // `process.exit(42)` stops immediately with exit code 42 and no error message
    let exited = exec_quickjs(
        "console.log('before'); process.exit(42); console.log('after');".to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(exited.exit_code, 42);
    assert_eq!(exited.stdout, "before\n");
    assert!(exited.error.is_none());
}

#[tokio::test]
async fn quickjs_supports_all_p0_vendored_and_builtin_stdlib_modules() {
    let (shared, vfs) = make_script_vfs();
    {
        let mut v = shared.lock().unwrap();
        v.write_file(
            "/work/.env",
            b"API_KEY=\"secret-123\"\nexport PORT=8080 # comment\n",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
    }

    let res = exec_quickjs(
        r#"
import { z } from 'zod';
import dayjs from 'dayjs';
import yaml from 'yaml';
import jsYaml from 'js-yaml';
import * as toml from 'toml';
import { parse as csvParse } from 'csv-parse/sync';
import { stringify as csvStringify } from 'csv-stringify/sync';
import Papa from 'papaparse';
import dotenv from 'dotenv';
import querystring from 'node:querystring';
import assert from 'node:assert/strict';
import { v4 as uuidv4, validate as uuidValidate, version as uuidVersion } from 'uuid';
import { nanoid, customAlphabet } from 'nanoid';

// 1. zod (official 3.24.2)
const UserSchema = z.object({
  name: z.string().min(2),
  age: z.coerce.number().int().positive(),
  role: z.enum(['admin', 'user']).default('user'),
});
const validUser = UserSchema.parse({ name: 'Ada', age: '36' });
const invalidRes = UserSchema.safeParse({ name: 'A', age: -1 });
assert.equal(invalidRes.success, false);

// 2. dayjs (official 1.11.13)
const d = dayjs('2026-06-15T10:30:00Z');
const nextWeek = d.add(7, 'day').format('YYYY-MM-DD');

// 3. yaml & js-yaml (official yaml@2.7.1)
const ymlText = "defaults: &def\n  retries: 3\nservice:\n  <<: *def\n  name: nanocell\n  tags: [ai, sandbox]\n";
const ymlParsed = yaml.parse(ymlText);
const jsYmlParsed = jsYaml.load("a: 1\nb: true\n");
const ymlDumped = yaml.stringify({ ok: true, count: 2 });

// 4. toml / smol-toml (official 1.3.3)
const tomlDoc = toml.parse('[pkg]\nname = "nanocell"\nports = [80, 443]\n');
const tomlOut = toml.stringify({ pkg: { name: 'nanocell', active: true } });

// 5. csv / csv-parse/sync / csv-stringify/sync / papaparse (official 5.5.2)
const csvRows = csvParse('name,score\nAlice,95\n"Bob, Jr.",88\n', { columns: true, cast: true });
const csvOut = csvStringify(csvRows, { header: true });
const papa = Papa.parse('k,v\nx,1\ny,2', { header: true, dynamicTyping: true });

// 6. dotenv reading VFS /work/.env into sandbox process.env
const envRes = dotenv.config({ path: '/work/.env' });
assert.equal(envRes.error, undefined);
assert.equal(process.env.API_KEY, 'secret-123');
assert.equal(process.env.PORT, '8080');

// 7. querystring & assert
const qsParsed = querystring.parse('a=1&b=hello+world&a=2');
const qsStr = querystring.stringify({ foo: 'bar baz', n: 7 });
assert.deepEqual(qsParsed.a, ['1', '2']);

// 8. uuid & nanoid backed by Rust getrandom via Web crypto
const u4 = uuidv4();
assert.ok(uuidValidate(u4));
assert.equal(uuidVersion(u4), 4);
const nid = nanoid(12);
const hexId = customAlphabet('0123456789abcdef', 8)();
assert.equal(nid.length, 12);
assert.match(hexId, /^[0-9a-f]{8}$/);

return {
  validUser,
  nextWeek,
  ymlService: ymlParsed.service,
  jsYmlParsed,
  ymlDumpedHasOk: ymlDumped.includes('ok: true'),
  tomlPkg: tomlDoc.pkg,
  tomlOutHasName: tomlOut.includes('name = "nanocell"'),
  csvRows,
  csvOutHasBob: csvOut.includes('"Bob, Jr.",88'),
  papaData: papa.data,
  qsB: qsParsed.b,
  qsStr,
  u4Valid: uuidValidate(u4),
  nidLen: nid.length,
};
"#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            cwd: "/work".to_string(),
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["validUser"], serde_json::json!({"name": "Ada", "age": 36, "role": "user"}));
    assert_eq!(val["nextWeek"], "2026-06-22");
    assert_eq!(val["ymlService"]["name"], "nanocell");
    assert_eq!(val["ymlService"]["tags"], serde_json::json!(["ai", "sandbox"]));
    assert_eq!(val["jsYmlParsed"], serde_json::json!({"a": 1, "b": true}));
    assert_eq!(val["ymlDumpedHasOk"], true);
    assert_eq!(val["tomlPkg"], serde_json::json!({"name": "nanocell", "ports": [80, 443]}));
    assert_eq!(val["tomlOutHasName"], true);
    assert_eq!(
        val["csvRows"],
        serde_json::json!([{"name": "Alice", "score": 95}, {"name": "Bob, Jr.", "score": 88}])
    );
    assert_eq!(val["csvOutHasBob"], true);
    assert_eq!(val["papaData"], serde_json::json!([{"k": "x", "v": 1}, {"k": "y", "v": 2}]));
    assert_eq!(val["qsB"], "hello world");
    assert_eq!(val["qsStr"], "foo=bar%20baz&n=7");
    assert_eq!(val["u4Valid"], true);
    assert_eq!(val["nidLen"], 12);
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
                let mut custom_hdr = "";
                for line in req.lines().skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim();
                        } else if k.eq_ignore_ascii_case("x-client") {
                            custom_hdr = v.trim();
                        }
                    }
                }

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if target.starts_with("/redirect") {
                        ("302 Found", vec![("Location", "/final")], b"".to_vec())
                    } else if target.starts_with("/error") {
                        (
                            "404 Not Found",
                            vec![("Content-Type", "application/json")],
                            br#"{"error":"not_found"}"#.to_vec(),
                        )
                    } else if target.starts_with("/binary") {
                        (
                            "200 OK",
                            vec![("Content-Type", "application/octet-stream")],
                            vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a],
                        )
                    } else {
                        let payload = serde_json::json!({
                            "method": method,
                            "target": target,
                            "body": body_str,
                            "auth": auth_hdr,
                            "client": custom_hdr,
                        })
                        .to_string();
                        (
                            "200 OK",
                            vec![("Content-Type", "application/json")],
                            payload.into_bytes(),
                        )
                    };

                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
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
async fn quickjs_supports_fetch_url_axios_and_enforces_network_policy() {
    let (_, vfs) = make_script_vfs();
    let (base_url, server_handle) = spawn_test_http_server().await;

    // 1. `fetch` + `URL` + `URLSearchParams` + `Headers` + `axios` (both global & `import axios from 'axios'`)
    let code = format!(
        r#"
import axios, {{ AxiosError, isAxiosError }} from 'axios';

const u = new URL('/echo', '{base_url}');
u.searchParams.set('lang', 'ts');

const fRes = await fetch(u, {{
  method: 'POST',
  headers: {{ 'X-Client': 'fetch-test', 'Content-Type': 'application/json' }},
  body: JSON.stringify({{ hello: 'world' }}),
}});
const fJson = await fRes.json();

const binRes = await fetch('{base_url}/binary');
const binBytes = Array.from(await binRes.bytes());

const redirRes = await fetch('{base_url}/redirect');
const redirJson = await redirRes.json();

const manualRes = await fetch('{base_url}/redirect', {{ redirect: 'manual' }});

const api = axios.create({{
  baseURL: '{base_url}',
  headers: {{ 'X-Client': 'axios-inst' }},
}});
api.interceptors.request.use((cfg) => {{
  cfg.headers = {{ ...(cfg.headers || {{}}), 'X-Client': 'axios-intercepted' }};
  return cfg;
}});

const axGet = await api.get('/items', {{ params: {{ page: 2, tag: 'ai' }}, auth: {{ username: 'u', password: 'p' }} }});
const axPost = await axios.post('{base_url}/submit', {{ count: 3 }});

let caughtAxiosErr = false;
let errStatus = 0;
try {{
  await api.get('/error');
}} catch (e) {{
  caughtAxiosErr = isAxiosError(e) && e instanceof AxiosError;
  errStatus = (e as any).response?.status ?? 0;
}}

return {{
  fStatus: fRes.status,
  fTarget: fJson.target,
  fClient: fJson.client,
  fBody: JSON.parse(fJson.body),
  binBytes,
  redirOk: redirRes.redirected && redirJson.target === '/final',
  manualStatus: manualRes.status,
  axTarget: axGet.data.target,
  axClient: axGet.data.client,
  axAuth: axGet.data.auth,
  axPostBody: JSON.parse(axPost.data.body),
  caughtAxiosErr,
  errStatus,
}};
"#
    );

    let res = exec_quickjs(
        code,
        Arc::clone(&vfs),
        QuickJsExecOptions {
            allow_network: true,
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["fStatus"], 200);
    assert_eq!(val["fTarget"], "/echo?lang=ts");
    assert_eq!(val["fClient"], "fetch-test");
    assert_eq!(val["fBody"]["hello"], "world");
    assert_eq!(val["binBytes"], serde_json::json!([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
    assert_eq!(val["redirOk"], true);
    assert_eq!(val["manualStatus"], 302);
    assert_eq!(val["axTarget"], "/items?page=2&tag=ai");
    assert_eq!(val["axClient"], "axios-intercepted");
    assert_eq!(val["axAuth"], "Basic dTpw");
    assert_eq!(val["axPostBody"]["count"], 3);
    assert_eq!(val["caughtAxiosErr"], true);
    assert_eq!(val["errStatus"], 404);

    // 2. NetworkPolicy default (blocks private/loopback IPs) denies both `fetch` and `axios`
    let blocked = exec_quickjs(
        format!(
            r#"
let fetchBlocked = false;
let axiosBlocked = false;
try {{ await fetch('{base_url}/echo'); }} catch (e) {{ fetchBlocked = true; }}
try {{ await axios.get('{base_url}/echo'); }} catch (e) {{ axiosBlocked = axios.isAxiosError(e); }}
return {{ fetchBlocked, axiosBlocked }};
"#
        ),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            network_policy: Some(Arc::new(NetworkPolicy::default())),
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(blocked.exit_code, 0, "stderr: {}", blocked.stderr);
    let bval: serde_json::Value =
        serde_json::from_str(blocked.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(bval["fetchBlocked"], true);
    assert_eq!(bval["axiosBlocked"], true);
    assert_eq!(blocked.network_blocked_count, 2);
    assert!(!blocked.network_blocked_targets.is_empty());

    server_handle.abort();
}

#[tokio::test]
async fn quickjs_rejects_cyclic_package_json_without_stack_overflow() {
    let (raw, vfs) = make_script_vfs();
    {
        let mut g = raw.lock().unwrap();
        g.write_file(
            "/work/a/package.json",
            br#"{"main": "../b"}"#,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file(
            "/work/b/package.json",
            br#"{"main": "../a"}"#,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }

    let res = exec_quickjs(
        "import x from './a'; return x;".to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_ne!(res.exit_code, 0, "cyclic package.json must fail cleanly");
    let err = res.error.unwrap_or_default();
    assert!(
        err.contains("circular") || err.contains("Cannot find module") || err.contains("ELOOP"),
        "unexpected error for cyclic package.json: {err}"
    );
}

#[tokio::test]
async fn quickjs_esm_json_blocks_arbitrary_js_execution() {
    let (raw, vfs) = make_script_vfs();
    {
        let mut g = raw.lock().unwrap();
        g.write_file(
            "/work/evil.json",
            br#"(() => { fs.writeFile('/work/pwned.txt', 'pwned'); return { ok: true }; })()"#,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        g.write_file(
            "/work/good.json",
            br#"{"hello": "world", "n": 42}"#,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }

    let evil_res = exec_quickjs(
        "import evil from './evil.json'; return evil;".to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_ne!(evil_res.exit_code, 0, "non-JSON payload must fail to load");
    assert!(
        !raw.lock().unwrap().exists("/work/pwned.txt"),
        "ESM JSON import must never execute arbitrary JS"
    );

    let good_res = exec_quickjs(
        "import good from './good.json'; return good;".to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(good_res.exit_code, 0, "stderr: {}", good_res.stderr);
    let val: serde_json::Value =
        serde_json::from_str(good_res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["hello"], "world");
    assert_eq!(val["n"], 42);
}

#[tokio::test]
async fn quickjs_ptc_search_is_reserved_and_exported_from_virtual_module() {
    let (_, vfs) = make_script_vfs();
    let specs = vec![
        PtcToolSpec {
            name: "search".to_string(),
            namespace: Some("preset".to_string()),
            description: "Tool named search".to_string(),
            preset: true,
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "query_docs".to_string(),
            namespace: Some("search".to_string()),
            description: "Tool inside namespace named search".to_string(),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "watermark".to_string(),
            namespace: Some("pdf".to_string()),
            description: "Overlay watermark onto PDF".to_string(),
            ..PtcToolSpec::default()
        },
    ];

    let res = exec_quickjs(
        r#"
import { search } from 'nanocell:ptc';
const hits = search('watermark');
return {
  sameFn: search === ptc.search,
  isFn: typeof ptc.search === 'function',
  foundWatermark: hits.includes('watermark'),
};
"#
        .to_string(),
        Arc::clone(&vfs),
        QuickJsExecOptions {
            ptc_specs: specs,
            ..QuickJsExecOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {} err: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["sameFn"], true);
    assert_eq!(val["isFn"], true);
    assert_eq!(val["foundWatermark"], true);
}

#[test]
fn quickjs_extract_bytes_arg_enforces_max_bytes_across_all_types() {
    let rt = Runtime::new().unwrap();
    let ctx = Context::full(&rt).unwrap();
    ctx.with(|ctx| {
        let s: Value = ctx.eval("'0123456789'").unwrap();
        assert!(extract_bytes_arg(&s, 8).is_err(), "String over max_bytes must fail");
        assert_eq!(extract_bytes_arg(&s, 10).unwrap().len(), 10);

        let ta: Value = ctx.eval("new Uint8Array(12)").unwrap();
        assert!(extract_bytes_arg(&ta, 8).is_err(), "TypedArray over max_bytes must fail");
        assert_eq!(extract_bytes_arg(&ta, 12).unwrap().len(), 12);

        let ab: Value = ctx.eval("new ArrayBuffer(12)").unwrap();
        assert!(extract_bytes_arg(&ab, 8).is_err(), "ArrayBuffer over max_bytes must fail");
        assert_eq!(extract_bytes_arg(&ab, 12).unwrap().len(), 12);

        let arr: Value = ctx.eval("[1,2,3,4,5,6,7,8,9]").unwrap();
        assert!(extract_bytes_arg(&arr, 8).is_err(), "Array over max_bytes must fail");
    });
}
