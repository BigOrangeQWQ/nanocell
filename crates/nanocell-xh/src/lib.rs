//! HTTPie-style CLI (`xh` / `http` / `https`) on top of `nanocell-curl`'s
//! transport layer. The same code runs on the host (`StdTransport`) and as a
//! WASI 0.3 component (`WasiTransport`, `wasi:http/client`).
//!
//! Unsupported (rejected with a clear error): sessions, proxies, client
//! certificates, `--verify=no`, nested JSON keys (`a[b]=c` is a literal key),
//! colored output, `--continue`, chunked uploads, HTTP/2 selection.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use nanocell_curl::error::CurlError;
use nanocell_curl::options::HttpVersion;
use nanocell_curl::transport::{HttpRequest, HttpResponse, Transport};
use nanocell_curl::url::Url;
use nanocell_curl::util::{base64_encode, percent_encode, HeaderMap};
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
    "no-check-status", "stream", "debug", "traceback", "headers-file",
];

fn take<'a>(
    name: &str,
    inline: Option<String>,
    it: &mut std::slice::Iter<'a, String>,
) -> Res<String> {
    match inline {
        Some(v) => Ok(v),
        None => it
            .next()
            .cloned()
            .ok_or_else(|| Fail::new(format!("option '{name}' requires a value"))),
    }
}

fn parse_args(args: &[String]) -> Res<Opts> {
    let mut o = Opts::default();
    let mut positional: Vec<String> = Vec::new();
    let mut rest_positional = false;
    // Expand combined short boolean flags (`-vf` => `-v -f`).
    let mut expanded: Vec<String> = Vec::new();
    for a in args {
        if !rest_positional
            && a.len() > 2
            && a.starts_with('-')
            && !a.starts_with("--")
            && a[1..].chars().all(|c| "jfbhvFdSIqx".contains(c))
        {
            expanded.extend(a[1..].chars().map(|c| format!("-{c}")));
        } else {
            if a == "--" {
                rest_positional = true;
            }
            expanded.push(a.clone());
        }
    }
    let mut it = expanded.iter();
    let mut only_pos = false;
    while let Some(arg) = it.next() {
        if only_pos || !arg.starts_with('-') || arg == "-" {
            positional.push(arg.clone());
            continue;
        }
        if arg == "--" {
            only_pos = true;
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        match name.as_str() {
            "--form" | "-f" => o.form = true,
            "--json" | "-j" => o.json = true,
            "--multipart" => o.multipart = true,
            "--body" | "-b" => o.body_only = true,
            "--headers" | "-h" => o.headers_only = true,
            "--verbose" | "-v" => o.verbose = true,
            "--quiet" | "-q" => o.quiet = true,
            "--follow" | "-F" => o.follow = true,
            "--ignore-stdin" | "-I" => o.ignore_stdin = true,
            "--check-status" => o.check_status = true,
            "--download" | "-d" => o.download = true,
            "--offline" => o.offline = true,
            "--stream" | "-S" => {}
            "--print" | "-p" => o.print = Some(take(&name, inline, &mut it)?),
            "--auth" | "-a" => o.auth = Some(take(&name, inline, &mut it)?),
            "--auth-type" | "-A" => o.auth_type = Some(take(&name, inline, &mut it)?),
            "--bearer" => o.bearer = Some(take(&name, inline, &mut it)?),
            "--output" | "-o" => o.output = Some(take(&name, inline, &mut it)?),
            "--raw" => o.raw = Some(take(&name, inline, &mut it)?),
            "--pretty" => o.pretty = Some(take(&name, inline, &mut it)?),
            "--default-scheme" => o.default_scheme = Some(take(&name, inline, &mut it)?),
            "--max-redirects" => {
                let v = take(&name, inline, &mut it)?;
                o.max_redirects = Some(v.parse().map_err(|_| Fail::new(format!("invalid --max-redirects '{v}'")))?);
            }
            "--timeout" => {
                let v = take(&name, inline, &mut it)?;
                let secs: f64 = v.parse().ok().filter(|s: &f64| s.is_finite() && *s >= 0.0)
                    .ok_or_else(|| Fail::new(format!("invalid --timeout '{v}'")))?;
                o.timeout = Some(Duration::from_secs_f64(secs));
            }
            "--verify" => {
                let v = take(&name, inline, &mut it)?;
                if matches!(v.to_ascii_lowercase().as_str(), "no" | "false") {
                    return Err(Fail::new("--verify=no is not supported (TLS verification cannot be disabled)"));
                }
            }
            "--help" => return Err(Fail { code: 0, msg: String::new() }),
            "--version" => {
                return Err(Fail { code: -1, msg: String::new() });
            }
            other => {
                let bare = other.trim_start_matches('-');
                if other.starts_with("--") && UNSUPPORTED.contains(&bare) {
                    return Err(Fail::new(format!("option '{other}' is not supported by nanocell xh")));
                }
                return Err(Fail::new(format!("unknown option '{other}' (see --help)")));
            }
        }
    }
    let mut pos = positional.into_iter();
    let first = pos.next().ok_or_else(|| Fail::new("missing URL (usage: xh [METHOD] URL [ITEM...])"))?;
    let rest: Vec<String> = pos.collect();
    let is_method = !first.is_empty() && first.chars().all(|c| c.is_ascii_alphabetic());
    let mut rest_iter = rest.into_iter();
    if is_method && let Some(next_url) = rest_iter.next() {
        o.method = Some(first.to_ascii_uppercase());
        o.url = next_url;
    } else {
        o.url = first;
    }
    for r in rest_iter {
        o.items.push(parse_item(&r)?);
    }
    Ok(o)
}

/// Splits `key<sep>value`, honoring backslash escapes in the key.
fn split_item(s: &str) -> Option<(String, &'static str, String)> {
    const SEPS: [&str; 8] = [":=@", "=@", ":=", "==", "=", "@", ":", ";"];
    let chars: Vec<char> = s.chars().collect();
    let mut key = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && "\\=:@;".contains(chars[i + 1]) {
            key.push(chars[i + 1]);
            i += 2;
            continue;
        }
        let tail: String = chars[i..].iter().collect();
        if let Some(sep) = SEPS.iter().find(|sep| tail.starts_with(**sep)) {
            return Some((key, sep, tail[sep.len()..].to_string()));
        }
        key.push(chars[i]);
        i += 1;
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
            let boundary = format!("xh-boundary-{:x}", std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
            let mut b = Vec::new();
            for (k, v) in parts {
                b.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                match v {
                    Ok(text) => b.extend_from_slice(
                        format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{text}\r\n").as_bytes()),
                    Err((fname, data)) => {
                        let mime = mime_guess::from_path(&fname).first_or_octet_stream();
                        b.extend_from_slice(format!(
                            "Content-Disposition: form-data; name=\"{k}\"; filename=\"{fname}\"\r\nContent-Type: {mime}\r\n\r\n").as_bytes());
                        b.extend_from_slice(&data);
                        b.extend_from_slice(b"\r\n");
                    }
                }
            }
            b.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            return Ok((Some(Body { bytes: b, content_type: Some(format!("multipart/form-data; boundary={boundary}")) }), true));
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

fn sort_value(v: Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(String, Value)> = m.into_iter().map(|(k, v)| (k, sort_value(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().collect())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sort_value).collect()),
        other => other,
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
    let v: Value = serde_json::from_slice(body).ok()?;
    let mut out = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut out, fmt);
    serde::Serialize::serialize(&sort_value(v), &mut ser).ok()?;
    Some(out)
}

fn decode_body(resp: &HttpResponse) -> Vec<u8> {
    let enc = resp.headers.get("content-encoding").map(|s| s.trim().to_ascii_lowercase());
    let mut out = Vec::new();
    let ok = match enc.as_deref() {
        Some("gzip") | Some("x-gzip") => flate2::read::GzDecoder::new(&resp.body[..]).read_to_end(&mut out).is_ok(),
        Some("deflate") => {
            flate2::read::ZlibDecoder::new(&resp.body[..]).read_to_end(&mut out).is_ok() || {
                out.clear();
                flate2::read::DeflateDecoder::new(&resp.body[..]).read_to_end(&mut out).is_ok()
            }
        }
        _ => return resp.body.clone(),
    };
    if ok { out } else { resp.body.clone() }
}

fn request_head(req: &HttpRequest) -> String {
    let mut s = format!("{} {} HTTP/1.1\n", req.method, req.url.wire_target());
    if !req.headers.contains("host") {
        s += &format!("Host: {}\n", req.url.host_header());
    }
    for (k, v) in req.headers.iter() {
        s += &format!("{k}: {v}\n");
    }
    if !req.body.is_empty() && !req.headers.contains("content-length") {
        s += &format!("Content-Length: {}\n", req.body.len());
    }
    s.pop();
    s
}

fn response_head(resp: &HttpResponse) -> String {
    let mut s = format!("{} {} {}\n", if resp.http_version.starts_with("HTTP/") { resp.http_version.clone() } else { format!("HTTP/{}", resp.http_version) }, resp.status, resp.reason);
    for (k, v) in resp.headers.iter() {
        s += &format!("{k}: {v}\n");
    }
    s.pop();
    s
}

fn finish(mut v: Vec<u8>) -> Vec<u8> {
    if !v.ends_with(b"\n") {
        v.push(b'\n');
    }
    v
}

fn render_part(head: Option<String>, body: Option<Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(h) = head {
        out.extend_from_slice(h.as_bytes());
    }
    if let Some(b) = body.filter(|b| !b.is_empty()) {
        if !out.is_empty() {
            out.extend_from_slice(b"\n\n");
        }
        out.extend_from_slice(&b);
    }
    if out.is_empty() { None } else { Some(out) }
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
    let last = url.path().rsplit('/').next().unwrap_or("");
    if last.is_empty() { "index.html".into() } else { last.to_string() }
}

fn unique_path(base: &str) -> String {
    if !std::path::Path::new(base).exists() {
        return base.to_string();
    }
    for n in 1u64.. {
        let candidate = format!("{base}-{n}");
        if !std::path::Path::new(&candidate).exists() {
            return candidate;
        }
    }
    format!("{base}-overflow")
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
        let redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
        let location = resp.headers.get("location").map(str::to_string);
        match (o.follow && redirect, location) {
            (true, Some(loc)) => {
                hops += 1;
                if hops > max {
                    return Err(CurlError::TooManyRedirects(max).into());
                }
                let next = req.url.resolve(&loc)?;
                if next.host() != req.url.host() || next.port() != req.url.port() {
                    req.headers.remove("authorization");
                }
                let to_get = resp.status == 303 && req.method != "HEAD"
                    || matches!(resp.status, 301 | 302) && req.method == "POST";
                if to_get {
                    req.method = "GET".into();
                    req.body.clear();
                    req.headers.remove("content-type");
                    req.headers.remove("content-length");
                }
                req.url = next;
            }
            _ => break resp,
        }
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
            let path = unique_path(&o.output.clone().unwrap_or_else(|| download_name(&req.url, &resp)));
            std::fs::write(&path, &body).map_err(|e| Fail::new(format!("cannot write '{path}': {e}")))?;
            writeln!(err, "Downloading to \"{path}\"\nDone. {} bytes in {:.5}s", body.len(), start.elapsed().as_secs_f64()).ok();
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
