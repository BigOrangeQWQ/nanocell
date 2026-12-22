//! HTTPie-style CLI (`xh` / `http` / `https`) on top of `nanocell-curl`'s
//! transport layer. The same code runs on the host (`StdTransport`) and as a
//! WASI 0.3 component (`WasiTransport`, `wasi:http/client`).
//!
//! Unsupported (rejected with a clear error): sessions, proxies, client
//! certificates, `--verify=no`, nested JSON keys (`a[b]=c` is a literal key),
//! colored output, `--continue`, chunked uploads, HTTP/2 selection.

use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use lexopt::prelude::*;
use nanocell_curl::error::CurlError;
use nanocell_curl::options::HttpVersion;
use nanocell_curl::transport::{HttpRequest, HttpResponse, Transport};
use nanocell_curl::url::Url;
use nanocell_curl::util::{
    base64_encode, decode_gzip_deflate, encode_multipart, follow_redirect, guess_mime,
    parse_seconds, percent_encode, remote_name_or, unique_path, HeaderMap, MultipartPart,
};
use serde_json::{Map, Value};

const VERSION: &str = "0.1.0";

/// Process environment injected by the frontend binary.
pub struct Env<'a> {
    /// argv[0]: selects the default scheme (`https` => https://).
    pub prog: String,
    pub stdin: &'a mut dyn Read,
    pub stdin_tty: bool,
    pub stdout_tty: bool,
}

#[derive(Debug)]
struct Fail {
    code: i32,
    msg: String,
}

impl Fail {
    fn new(msg: impl Into<String>) -> Self {
        Fail { code: 1, msg: msg.into() }
    }
}

impl From<CurlError> for Fail {
    fn from(e: CurlError) -> Self {
        let code = match e {
            CurlError::Timeout(_) => 2,
            CurlError::TooManyRedirects(_) => 6,
            _ => 1,
        };
        Fail { code, msg: e.to_string() }
    }
}

type Res<T> = Result<T, Fail>;

#[derive(Debug, Clone, PartialEq)]
enum Item {
    Header(String, Option<String>),
    Query(String, String),
    Data(String, String),
    DataFile(String, String),
    Raw(String, String),
    RawFile(String, String),
    File(String, String),
}

#[derive(Default)]
struct Opts {
    method: Option<String>,
    url: String,
    items: Vec<Item>,
    form: bool,
    json: bool,
    multipart: bool,
    body_only: bool,
    headers_only: bool,
    verbose: bool,
    quiet: bool,
    print: Option<String>,
    auth: Option<String>,
    auth_type: Option<String>,
    bearer: Option<String>,
    follow: bool,
    max_redirects: Option<u32>,
    timeout: Option<Duration>,
    ignore_stdin: bool,
    check_status: bool,
    download: bool,
    output: Option<String>,
    offline: bool,
    pretty: Option<String>,
    raw: Option<String>,
    default_scheme: Option<String>,
}

const UNSUPPORTED: &[&str] = &[
    "session", "session-read-only", "proxy", "cert", "cert-key", "cert-key-pass", "ssl", "chunked",
    "compress", "path-as-is", "unix-socket", "resolve", "interface", "http-version", "style",
    "continue", "all", "response-charset", "response-mime", "format-options", "sorted",
    "unsorted", "ipv4", "ipv6", "native-tls", "https", "http", "pretty-colors", "ca-bundle",
    "no-check-status", "debug", "traceback", "headers-file",
];

fn next_opt_str(parser: &mut lexopt::Parser, flag: &str) -> Res<String> {
    parser
        .value()
        .map_err(|_| Fail::new(format!("option '{flag}' requires a value")))?
        .into_string()
        .map_err(|_| Fail::new(format!("option '{flag}' value must be valid UTF-8")))
}

fn parse_args(args: &[String]) -> Res<Opts> {
    let mut o = Opts::default();
    let mut positional: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next().map_err(|e| Fail::new(e.to_string()))? {
        match arg {
            Short('f') | Long("form") => o.form = true,
            Short('j') | Long("json") => o.json = true,
            Long("multipart") => o.multipart = true,
            Short('b') | Long("body") => o.body_only = true,
            Short('h') | Long("headers") => o.headers_only = true,
            Short('v') | Long("verbose") => o.verbose = true,
            Short('q') | Long("quiet") => o.quiet = true,
            Short('F') | Long("follow") => o.follow = true,
            Short('I') | Long("ignore-stdin") => o.ignore_stdin = true,
            Long("check-status") => o.check_status = true,
            Short('d') | Long("download") => o.download = true,
            Long("offline") => o.offline = true,
            Short('S') | Long("stream") => {}
            Short('p') | Long("print") => o.print = Some(next_opt_str(&mut parser, "--print")?),
            Short('a') | Long("auth") => o.auth = Some(next_opt_str(&mut parser, "--auth")?),
            Short('A') | Long("auth-type") => {
                o.auth_type = Some(next_opt_str(&mut parser, "--auth-type")?)
            }
            Long("bearer") => o.bearer = Some(next_opt_str(&mut parser, "--bearer")?),
            Short('o') | Long("output") => o.output = Some(next_opt_str(&mut parser, "--output")?),
            Long("raw") => o.raw = Some(next_opt_str(&mut parser, "--raw")?),
            Long("pretty") => o.pretty = Some(next_opt_str(&mut parser, "--pretty")?),
            Long("default-scheme") => {
                o.default_scheme = Some(next_opt_str(&mut parser, "--default-scheme")?)
            }
            Long("max-redirects") => {
                let v = next_opt_str(&mut parser, "--max-redirects")?;
                o.max_redirects = Some(
                    v.parse()
                        .map_err(|_| Fail::new(format!("invalid --max-redirects '{v}'")))?,
                );
            }
            Long("timeout") => {
                let v = next_opt_str(&mut parser, "--timeout")?;
                o.timeout = Some(
                    parse_seconds(&v)
                        .ok_or_else(|| Fail::new(format!("invalid --timeout '{v}'")))?,
                );
            }
            Long("verify") => {
                let v = next_opt_str(&mut parser, "--verify")?;
                if matches!(v.to_ascii_lowercase().as_str(), "no" | "false") {
                    return Err(Fail::new(
                        "--verify=no is not supported (TLS verification cannot be disabled)",
                    ));
                }
            }
            Long("help") => return Err(Fail { code: 0, msg: String::new() }),
            Long("version") => return Err(Fail { code: -1, msg: String::new() }),
            Long(other) if UNSUPPORTED.contains(&other) => {
                return Err(Fail::new(format!(
                    "option '--{other}' is not supported by nanocell xh"
                )));
            }
            Long(other) => {
                return Err(Fail::new(format!("unknown option '--{other}' (see --help)")));
            }
            Short(ch) => {
                return Err(Fail::new(format!("unknown option '-{ch}' (see --help)")));
            }
            Value(val) => {
                let s = val
                    .into_string()
                    .map_err(|_| Fail::new("argument must be valid UTF-8"))?;
                positional.push(s);
            }
        }
    }
    let mut pos = positional.into_iter();
    let first = pos.next().ok_or_else(|| Fail::new("missing URL (usage: xh [METHOD] URL [ITEM...])"))?;
    let rest: Vec<String> = pos.collect();
    let is_method = !first.is_empty() && first.chars().all(|c| c.is_ascii_alphabetic());
    let rest = if is_method && !rest.is_empty() {
        o.method = Some(first.to_ascii_uppercase());
        let mut r = rest.into_iter();
        o.url = r.next().unwrap();
        r.collect()
    } else {
        o.url = first;
        rest
    };
    for r in rest {
        o.items.push(parse_item(&r)?);
    }
    Ok(o)
}

/// Splits `key<sep>value`, honoring backslash escapes in the key.
fn split_item(s: &str) -> Option<(String, &'static str, String)> {
    const SEPS: [&str; 8] = [":=@", "=@", ":=", "==", "=", "@", ":", ";"];
    let mut key = String::with_capacity(s.len());
    let mut iter = s.char_indices().peekable();
    while let Some((i, ch)) = iter.next() {
        if ch == '\\' {
            if let Some(&(_, next)) = iter.peek() {
                if "\\=:@;".contains(next) {
                    key.push(next);
                    iter.next();
                    continue;
                }
            }
        }
        let tail = &s[i..];
        if let Some(sep) = SEPS.iter().find(|sep| tail.starts_with(**sep)) {
            return Some((key, sep, tail[sep.len()..].to_string()));
        }
        key.push(ch);
    }
    None
}

fn parse_item(s: &str) -> Res<Item> {
    let (k, sep, v) = split_item(s)
        .ok_or_else(|| Fail::new(format!("invalid request item '{s}' (expected Header:Value, name=value, name==value, name:=json, name@file)")))?;
    Ok(match sep {
        ":" if v.is_empty() => Item::Header(k, None),
        ":" => Item::Header(k, Some(v.trim_start().to_string())),
        ";" if v.is_empty() => Item::Header(k, Some(String::new())),
        ";" => return Err(Fail::new(format!("invalid request item '{s}'"))),
        "==" => Item::Query(k, v),
        "=" => Item::Data(k, v),
        "=@" => Item::DataFile(k, v),
        ":=" => Item::Raw(k, v),
        ":=@" => Item::RawFile(k, v),
        _ => Item::File(k, v),
    })
}

fn read_file(path: &str) -> Res<Vec<u8>> {
    std::fs::read(path).map_err(|e| Fail::new(format!("cannot read '{path}': {e}")))
}

fn read_text(path: &str) -> Res<String> {
    String::from_utf8(read_file(path)?).map_err(|_| Fail::new(format!("'{path}' is not valid UTF-8")))
}

fn normalize_url(input: &str, prog: &str, default_scheme: Option<&str>) -> String {
    let scheme = match default_scheme {
        Some(s) => s.trim_end_matches("://").to_string(),
        None if prog == "https" => "https".into(),
        None => "http".into(),
    };
    if input.contains("://") {
        return input.to_string();
    }
    if let Some(rest) = input.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    if input.starts_with(':') {
        let rest = &input[1..];
        // `:3000/path`, `:/path`, `:` => localhost shorthand
        return if rest.starts_with(|c: char| c.is_ascii_digit()) {
            format!("{scheme}://localhost:{rest}")
        } else {
            format!("{scheme}://localhost{rest}")
        };
    }
    if input.starts_with('/') {
        return format!("{scheme}://localhost{input}");
    }
    format!("{scheme}://{input}")
}

fn prog_name(prog: &str) -> &str {
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    base.strip_suffix(".wasm").or_else(|| base.strip_suffix(".exe")).unwrap_or(base)
}

struct Body {
    bytes: Vec<u8>,
    content_type: Option<String>,
}

fn build_body(o: &Opts, env: &mut Env, has_data: bool) -> Res<(Option<Body>, bool)> {
    let has_file = o.items.iter().any(|i| matches!(i, Item::File(..)));
    let multipart = o.multipart || has_file;
    let form = o.form || multipart;
    let mut raw: Option<Vec<u8>> = o.raw.as_ref().map(|r| r.clone().into_bytes());
    if raw.is_none() && !has_data && !o.ignore_stdin && !env.stdin_tty {
        let mut buf = Vec::new();
        env.stdin.read_to_end(&mut buf).map_err(|e| Fail::new(format!("cannot read stdin: {e}")))?;
        if !buf.is_empty() {
            raw = Some(buf);
        }
    }
    if let Some(bytes) = raw {
        if has_data {
            return Err(Fail::new("request body (--raw/stdin) cannot be mixed with data items"));
        }
        let ct = if form { None } else { Some("application/json".to_string()) };
        return Ok((Some(Body { bytes, content_type: ct }), form));
    }
    if !has_data {
        return Ok((None, form));
    }
    if form {
        let mut parts: Vec<(String, Result<String, (String, Vec<u8>)>)> = Vec::new();
        for item in &o.items {
            match item {
                Item::Data(k, v) => parts.push((k.clone(), Ok(v.clone()))),
                Item::DataFile(k, p) => parts.push((k.clone(), Ok(read_text(p)?))),
                Item::File(k, p) => {
                    let name = p.rsplit('/').next().unwrap_or(p).to_string();
                    parts.push((k.clone(), Err((name, read_file(p)?))));
                }
                Item::Raw(..) | Item::RawFile(..) => {
                    return Err(Fail::new("raw JSON fields (:=) are not allowed in --form mode"))
                }
                _ => {}
            }
        }
        if multipart {
            let owned: Vec<(String, Option<String>, Option<String>, Vec<u8>)> = parts
                .into_iter()
                .map(|(k, v)| match v {
                    Ok(text) => (k, None, None, text.into_bytes()),
                    Err((fname, data)) => {
                        let mime = guess_mime(&fname);
                        (k, Some(fname), Some(mime), data)
                    }
                })
                .collect();
            let mp: Vec<MultipartPart<'_>> = owned
                .iter()
                .map(|(name, filename, ct, data)| MultipartPart {
                    name,
                    filename: filename.as_deref(),
                    content_type: ct.as_deref(),
                    data,
                })
                .collect();
            let (bytes, boundary) = encode_multipart(&mp);
            return Ok((
                Some(Body {
                    bytes,
                    content_type: Some(format!("multipart/form-data; boundary={boundary}")),
                }),
                true,
            ));
        }
        let encoded: Vec<String> = parts.into_iter().map(|(k, v)| {
            format!("{}={}", percent_encode(k.as_bytes(), true), percent_encode(v.unwrap_or_default().as_bytes(), true))
        }).collect();
        return Ok((
            Some(Body {
                bytes: encoded.join("&").into_bytes(),
                content_type: Some("application/x-www-form-urlencoded; charset=utf-8".into()),
            }),
            true,
        ));
    }
    let mut map = Map::new();
    for item in &o.items {
        let (k, v) = match item {
            Item::Data(k, v) => (k, Value::String(v.clone())),
            Item::DataFile(k, p) => (k, Value::String(read_text(p)?)),
            Item::Raw(k, v) => (k, serde_json::from_str(v).map_err(|e| Fail::new(format!("invalid JSON for field '{k}': {e}")))?),
            Item::RawFile(k, p) => (k, serde_json::from_str(&read_text(p)?).map_err(|e| Fail::new(format!("invalid JSON in '{p}': {e}")))?),
            _ => continue,
        };
        map.insert(k.clone(), v);
    }
    Ok((Some(Body { bytes: Value::Object(map).to_string().into_bytes(), content_type: Some("application/json".into()) }), false))
}

fn sort_value(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.sort_keys();
            for val in m.values_mut() {
                sort_value(val);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(sort_value),
        _ => {}
    }
}

fn is_json(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|c| {
        let c = c.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        c == "application/json" || c.ends_with("+json") || c.ends_with("/json") || c == "text/json"
    })
}

/// Pretty-prints JSON (4-space indent, sorted keys). Returns `None` if invalid.
fn pretty_json(body: &[u8]) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    sort_value(&mut v);
    let mut out = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut out, fmt);
    serde::Serialize::serialize(&v, &mut ser).ok()?;
    Some(out)
}

fn decode_body(resp: &HttpResponse) -> Vec<u8> {
    resp.headers
        .get("content-encoding")
        .and_then(|enc| decode_gzip_deflate(&resp.body, enc))
        .and_then(Result::ok)
        .unwrap_or_else(|| resp.body.clone())
}

fn request_head(req: &HttpRequest) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = req.write_head(&mut out, "", "\n", false);
    if out.ends_with(b"\n") {
        out.pop();
    }
    out
}

fn response_head(resp: &HttpResponse) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = resp.write_head(&mut out, "", "\n");
    if out.ends_with(b"\n") {
        out.pop();
    }
    out
}

fn finish(mut v: Vec<u8>) -> Vec<u8> {
    if !v.ends_with(b"\n") {
        v.push(b'\n');
    }
    v
}

fn render_part(head: Option<Vec<u8>>, body: Option<Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = head.unwrap_or_default();
    if let Some(b) = body.filter(|b| !b.is_empty()) {
        if !out.is_empty() {
            out.extend_from_slice(b"\n\n");
        }
        out.extend_from_slice(&b);
    }
    (!out.is_empty()).then_some(out)
}

fn download_name(url: &Url, resp: &HttpResponse) -> String {
    if let Some(cd) = resp.headers.get("content-disposition") {
        if let Some(i) = cd.find("filename=") {
            let n = cd[i + 9..].split(';').next().unwrap_or("").trim().trim_matches('"');
            let n = n.rsplit('/').next().unwrap_or(n);
            if !n.is_empty() && n != ".." {
                return n.to_string();
            }
        }
    }
    remote_name_or(url, "index.html")
}

const USAGE: &str = "\
Usage: xh [OPTIONS] [METHOD] URL [ITEM...]   (also: http, https)

Items:  Header:Value  Header:  Header;  name==query  name=string  name:=json
        name=@file  name:=@file  name@file (multipart upload)
Options: -j/--json -f/--form --multipart -b/--body -h/--headers -v/--verbose
        -p/--print=HBhbm -a/--auth user:pass -A/--auth-type basic|bearer --bearer TOKEN
        -F/--follow --max-redirects N --timeout SECS -I/--ignore-stdin
        --check-status -d/--download -o/--output FILE --offline --pretty all|format|none
        --raw BODY -q/--quiet --default-scheme S --verify yes
";

/// Shared CLI entrypoint for host (`xh`) and WASI (`xh-wasi`) binaries.
pub fn cli_main(transport: &dyn Transport) -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let mut stdin = io::stdin();
    let mut env = Env {
        prog: args.first().cloned().unwrap_or_default(),
        stdin_tty: io::stdin().is_terminal(),
        stdout_tty: io::stdout().is_terminal(),
        stdin: &mut stdin,
    };
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    run(&args[1..], &mut env, transport, &mut out, &mut err)
}

/// Runs the CLI and returns the process exit code.
pub fn run(
    args: &[String],
    env: &mut Env,
    transport: &dyn Transport,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let name = prog_name(&env.prog).to_string();
    let name = if name.is_empty() { "xh".to_string() } else { name };
    match run_inner(args, env, transport, out, err) {
        Ok(code) => code,
        Err(Fail { code: 0, .. }) => {
            let _ = out.write_all(USAGE.as_bytes());
            0
        }
        Err(Fail { code: -1, .. }) => {
            let _ = writeln!(out, "xh {VERSION} (nanocell)");
            0
        }
        Err(f) => {
            let _ = writeln!(err, "{name}: error: {}", f.msg);
            f.code
        }
    }
}

fn run_inner(
    args: &[String],
    env: &mut Env,
    transport: &dyn Transport,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Res<i32> {
    let start = Instant::now();
    let o = parse_args(args)?;
    let prog = prog_name(&env.prog).to_string();

    let url_text = normalize_url(&o.url, &prog, o.default_scheme.as_deref());
    let mut url = Url::parse(&url_text)?;
    let query: Vec<(String, String)> = o.items.iter().filter_map(|i| match i {
        Item::Query(k, v) => Some((k.clone(), v.clone())),
        _ => None,
    }).collect();
    url.append_query_pairs(&query);

    let has_data = o.items.iter().any(|i| matches!(i, Item::Data(..) | Item::DataFile(..) | Item::Raw(..) | Item::RawFile(..) | Item::File(..)));
    let (body, form_mode) = build_body(&o, env, has_data)?;
    let json_mode = !form_mode && (o.json || body.as_ref().is_some_and(|b| b.content_type.as_deref() == Some("application/json")));

    let method = o.method.clone().unwrap_or_else(|| if body.is_some() { "POST".into() } else { "GET".into() });

    let mut headers = HeaderMap::new();
    headers.set("User-Agent", format!("xh/{VERSION}"));
    headers.set("Accept-Encoding", "gzip, deflate");
    headers.set("Accept", if json_mode { "application/json, */*;q=0.5" } else { "*/*" });
    if let Some(ct) = body.as_ref().and_then(|b| b.content_type.clone()) {
        headers.set("Content-Type", ct);
    } else if o.json && body.is_none() {
        headers.set("Content-Type", "application/json");
    }
    for item in &o.items {
        if let Item::Header(k, v) = item {
            match v {
                Some(v) => headers.set(k.clone(), v.clone()),
                None => headers.remove(k),
            }
        }
    }
    // Authentication
    let auth_type = o.auth_type.as_deref().unwrap_or(if o.bearer.is_some() { "bearer" } else { "basic" });
    match (auth_type, &o.auth, &o.bearer) {
        ("bearer", _, Some(t)) | ("bearer", Some(t), None) => {
            headers.set("Authorization", format!("Bearer {t}"));
        }
        ("basic", Some(a), _) => {
            if !a.contains(':') {
                return Err(Fail::new("--auth requires 'user:password' (interactive prompt is not available)"));
            }
            headers.set("Authorization", format!("Basic {}", base64_encode(a.as_bytes())));
        }
        ("basic", None, _) => {
            if let Some(u) = url.user() {
                let cred = format!("{u}:{}", url.password().unwrap_or_default());
                headers.set("Authorization", format!("Basic {}", base64_encode(cred.as_bytes())));
            }
        }
        ("bearer", None, None) => {}
        (other, _, _) => return Err(Fail::new(format!("unsupported --auth-type '{other}' (use basic or bearer)"))),
    }

    let mut req = HttpRequest {
        method,
        url,
        headers,
        body: body.map(|b| b.bytes).unwrap_or_default(),
        request_target: None,
        allow_http09: false,
        suppress_host: false,
        version: HttpVersion::Http11,
        connect_timeout: o.timeout,
        max_time: o.timeout,
    };

    // Output selection
    let print = match (&o.print, o.verbose, o.headers_only, o.body_only) {
        (Some(p), ..) => p.clone(),
        (None, true, ..) => "HBhb".into(),
        (None, _, true, _) => "h".into(),
        (None, _, _, true) => "b".into(),
        _ if o.offline => "HB".into(),
        _ if o.download => "h".into(),
        _ if env.stdout_tty => "hb".into(),
        _ => "b".into(),
    };
    if let Some(bad) = print.chars().find(|c| !"HBhbm".contains(*c)) {
        return Err(Fail::new(format!("invalid --print flag '{bad}' (use H, B, h, b, m)")));
    }
    let pretty = match o.pretty.as_deref() {
        None | Some("all") | Some("format") | Some("colors") => true,
        Some("none") => false,
        Some(p) => return Err(Fail::new(format!("invalid --pretty '{p}' (all, format, none)"))),
    };
    let render_body = |b: &[u8], ct: Option<&str>| -> Vec<u8> {
        if pretty && is_json(ct) {
            if let Some(mut p) = pretty_json(b) {
                p.push(b'\n');
                return p;
            }
        }
        b.to_vec()
    };

    let mut parts: Vec<Vec<u8>> = Vec::new();
    if print.contains('H') || print.contains('B') {
        let head = print.contains('H').then(|| request_head(&req));
        let b = print.contains('B').then(|| render_body(&req.body, req.headers.get("content-type")));
        parts.extend(render_part(head, b));
    }
    let emit = |parts: &[Vec<u8>], sink: &mut dyn Write| -> Res<()> {
        let only_body = print == "b";
        let mut buf = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                buf.push(b'\n');
            }
            buf.extend(if only_body { p.clone() } else { finish(p.clone()) });
        }
        sink.write_all(&buf).and_then(|_| sink.flush()).map_err(|e| Fail::new(format!("write failed: {e}")))
    };

    if o.offline {
        if !o.quiet {
            emit(&parts, out)?;
        }
        return Ok(0);
    }

    // Send, following redirects when asked.
    let max = o.max_redirects.unwrap_or(10);
    let mut hops = 0u32;
    let resp = loop {
        let resp = transport.send(req.clone())?;
        let downgrade =
            resp.status == 303 || matches!(resp.status, 301 | 302) && req.method == "POST";
        if o.follow
            && matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && follow_redirect(
                &mut req.url,
                &mut req.method,
                &mut req.headers,
                &mut req.body,
                &resp,
                hops,
                max,
                downgrade,
                false,
                false,
            )?
        {
            hops += 1;
            continue;
        }
        break resp;
    };

    let body = decode_body(&resp);
    let ct = resp.headers.get("content-type").map(str::to_string);
    let mut resp_parts = Vec::new();
    let head = print.contains('h').then(|| response_head(&resp));
    let shown_body = (print.contains('b') && !o.download).then(|| render_body(&body, ct.as_deref()));
    resp_parts.extend(render_part(head, shown_body));
    if print.contains('m') {
        resp_parts.push(format!("Elapsed time: {:.9}s", start.elapsed().as_secs_f64()).into_bytes());
    }
    parts.extend(resp_parts);

    if !o.quiet {
        if o.download {
            emit(&parts, err)?;
            let base = o.output.clone().unwrap_or_else(|| download_name(&req.url, &resp));
            let path = unique_path(Path::new(&base), '-');
            std::fs::write(&path, &body)
                .map_err(|e| Fail::new(format!("cannot write '{}': {e}", path.display())))?;
            writeln!(
                err,
                "Downloading to \"{}\"\nDone. {} bytes in {:.5}s",
                path.display(),
                body.len(),
                start.elapsed().as_secs_f64()
            )
            .ok();
        } else if let Some(path) = &o.output {
            let mut buf = Vec::new();
            emit(&parts, &mut buf)?;
            std::fs::write(path, buf).map_err(|e| Fail::new(format!("cannot write '{path}': {e}")))?;
        } else {
            emit(&parts, out)?;
        }
    }

    if o.check_status {
        let code = match resp.status {
            300..=399 if !o.follow => 3,
            400..=499 => 4,
            500..=599 => 5,
            _ => 0,
        };
        if code != 0 {
            writeln!(err, "{prog}: warning: HTTP {} {}", resp.status, resp.reason).ok();
        }
        return Ok(code);
    }
    Ok(0)
}

#[cfg(test)]
mod tests;
