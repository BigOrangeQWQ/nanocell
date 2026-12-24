//! HTTPie-style CLI (`xh` / `http` / `https`) on top of `nanocell-curl`'s
//! transport layer. The same code runs on the host (`StdTransport`) and as a
//! WASI 0.3 component (`WasiTransport`, `wasi:http/client`).
//!
//! Unsupported (rejected with a clear error): sessions, proxies, client
//! certificates, `--verify=no`, nested JSON keys (`a[b]=c` is a literal key),
//! colored output, `--continue`, chunked uploads, HTTP/2 selection.

use std::borrow::Cow;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lexopt::prelude::*;
use nanocell_curl::error::CurlError;
use nanocell_curl::options::HttpVersion;
use nanocell_curl::transport::{HttpRequest, HttpResponse, Transport};
use nanocell_curl::url::Url;
use nanocell_curl::util::{
    basic_auth_header, decode_gzip_deflate, follow_redirect, guess_mime, has_crlf,
    is_safe_filename, lexopt_next_string, parse_seconds, percent_encode, remote_name_or,
    unique_path, HeaderMap, MultipartBuilder,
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

fn next_opt_str(parser: &mut lexopt::Parser) -> Res<String> {
    lexopt_next_string(parser).map_err(Fail::new)
}

fn reject_crlf(value: &str, label: &str) -> Res<()> {
    if has_crlf(value) {
        return Err(Fail::new(format!(
            "invalid {label}: CR/LF characters are not allowed"
        )));
    }
    Ok(())
}

macro_rules! match_xh_args {
    (
        $arg:expr, $parser:expr, $o:expr;
        bool: [ $( $bp:pat => $bf:ident ),* $(,)? ];
        str:  [ $( $sp:pat => $sf:ident ),* $(,)? ];
        rest: { $( $rest:tt )* }
    ) => {
        match $arg {
            $( $bp => $o.$bf = true, )*
            $( $sp => $o.$sf = Some(next_opt_str(&mut $parser)?), )*
            $( $rest )*
        }
    };
}

fn is_standard_http_method(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH"
    )
}

fn is_port_authority(s: &str) -> bool {
    let Some((_, after_colon)) = s.split_once(':') else {
        return false;
    };
    let port_part = after_colon
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    !port_part.is_empty() && port_part.parse::<u16>().is_ok()
}

fn is_method_token(first: &str, next: &str) -> bool {
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if next.contains("://") || next.starts_with([':', '/']) {
        return is_standard_http_method(first) || first.chars().all(|c| c.is_ascii_uppercase());
    }
    let next_is_item = match split_item(next) {
        None => false,
        Some((_, ":", _)) => !(is_standard_http_method(first) && is_port_authority(next)),
        Some(_) => true,
    };
    if next_is_item {
        return false;
    }
    is_standard_http_method(first) || first.chars().all(|c| c.is_ascii_uppercase())
}

fn parse_args(args: &[String]) -> Res<Opts> {
    let mut o = Opts::default();
    let mut positional: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next().map_err(|e| Fail::new(e.to_string()))? {
        match_xh_args! {
            arg, parser, o;
            bool: [
                Short('f') | Long("form") => form,
                Short('j') | Long("json") => json,
                Long("multipart") => multipart,
                Short('b') | Long("body") => body_only,
                Short('h') | Long("headers") => headers_only,
                Short('v') | Long("verbose") => verbose,
                Short('q') | Long("quiet") => quiet,
                Short('F') | Long("follow") => follow,
                Short('I') | Long("ignore-stdin") => ignore_stdin,
                Long("check-status") => check_status,
                Short('d') | Long("download") => download,
                Long("offline") => offline,
            ];
            str: [
                Short('p') | Long("print") => print,
                Short('a') | Long("auth") => auth,
                Short('A') | Long("auth-type") => auth_type,
                Long("bearer") => bearer,
                Short('o') | Long("output") => output,
                Long("raw") => raw,
                Long("pretty") => pretty,
                Long("default-scheme") => default_scheme,
            ];
            rest: {
                Short('S') | Long("stream") => {}
                Long("max-redirects") => {
                    let v = next_opt_str(&mut parser)?;
                    o.max_redirects = Some(v.parse().map_err(|_| Fail::new(format!("invalid --max-redirects '{v}'")))?);
                }
                Long("timeout") => {
                    let v = next_opt_str(&mut parser)?;
                    o.timeout = Some(parse_seconds(&v).ok_or_else(|| Fail::new(format!("invalid --timeout '{v}'")))?);
                }
                Long("verify") => {
                    let v = next_opt_str(&mut parser)?;
                    if matches!(v.to_ascii_lowercase().as_str(), "no" | "false") {
                        return Err(Fail::new("--verify=no is not supported (TLS verification cannot be disabled)"));
                    }
                }
                Long("help") => return Err(Fail { code: 0, msg: String::new() }),
                Long("version") => return Err(Fail { code: -1, msg: String::new() }),
                Long(other) if UNSUPPORTED.contains(&other) => {
                    return Err(Fail::new(format!("option '--{other}' is not supported by nanocell xh")));
                }
                Long(other) => return Err(Fail::new(format!("unknown option '--{other}' (see --help)"))),
                Short(ch) => return Err(Fail::new(format!("unknown option '-{ch}' (see --help)"))),
                Value(val) => positional.push(val.into_string().map_err(|_| Fail::new("argument must be valid UTF-8"))?),
            }
        }
    }
    if let Some(a) = &o.auth {
        reject_crlf(a, "--auth")?;
    }
    if let Some(b) = &o.bearer {
        reject_crlf(b, "--bearer")?;
    }
    let mut pos = positional.into_iter();
    let first = pos.next().ok_or_else(|| Fail::new("missing URL (usage: xh [METHOD] URL [ITEM...])"))?;
    let mut rest: Vec<String> = pos.collect();
    if let Some(next) = rest.first() && is_method_token(&first, next) {
        o.method = Some(first.to_ascii_uppercase());
        o.url = rest.remove(0);
    } else {
        o.url = first;
    }
    o.items = rest.iter().map(|r| parse_item(r)).collect::<Res<_>>()?;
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
        ":" if v.is_empty() => {
            reject_crlf(&k, "header name")?;
            Item::Header(k, None)
        }
        ":" => {
            reject_crlf(&k, "header name")?;
            reject_crlf(&v, "header value")?;
            Item::Header(k, Some(v.trim_start().to_string()))
        }
        ";" if v.is_empty() => {
            reject_crlf(&k, "header name")?;
            Item::Header(k, Some(String::new()))
        }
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
        if o.items.iter().any(|i| matches!(i, Item::Raw(..) | Item::RawFile(..))) {
            return Err(Fail::new("raw JSON fields (:=) are not allowed in --form mode"));
        }
        if multipart {
            let mut builder = MultipartBuilder::new();
            for item in &o.items {
                match item {
                    Item::Data(k, v) => builder.push_bytes(k.as_str(), None, None, v.as_bytes()),
                    Item::DataFile(k, p) => {
                        let text = read_text(p)?;
                        builder.push_bytes(k.as_str(), None, None, text.as_bytes());
                    }
                    Item::File(k, p) => {
                        let fname = p.rsplit('/').next().unwrap_or(p);
                        let mime = guess_mime(fname);
                        let mut file = std::fs::File::open(p)
                            .map_err(|e| Fail::new(format!("cannot read '{p}': {e}")))?;
                        builder
                            .push_reader(k.as_str(), Some(fname), Some(&mime), &mut file)
                            .map_err(|e| Fail::new(format!("cannot read '{p}': {e}")))?;
                    }
                    _ => {}
                }
            }
            let (bytes, boundary) = builder.finish();
            return Ok((
                Some(Body { bytes, content_type: Some(format!("multipart/form-data; boundary={boundary}")) }),
                true,
            ));
        }
        let mut encoded = Vec::new();
        for item in &o.items {
            let (k, v) = match item {
                Item::Data(k, v) => (k, Cow::Borrowed(v.as_str())),
                Item::DataFile(k, p) => (k, Cow::Owned(read_text(p)?)),
                _ => continue,
            };
            encoded.push(format!(
                "{}={}",
                percent_encode(k.as_bytes(), true),
                percent_encode(v.as_bytes(), true)
            ));
        }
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

fn decode_body(headers: &HeaderMap, body: Vec<u8>) -> Res<Vec<u8>> {
    if let Some(enc) = headers.get("content-encoding") {
        if let Some(res) = decode_gzip_deflate(&body, enc) {
            return res.map_err(|e| Fail::new(format!("failed to decode {enc} response body: {e}")));
        }
    }
    Ok(body)
}

fn render_body<'a>(b: &'a [u8], ct: Option<&str>, pretty: bool) -> Cow<'a, [u8]> {
    if pretty && is_json(ct) {
        if let Some(mut p) = pretty_json(b) {
            p.push(b'\n');
            return Cow::Owned(p);
        }
    }
    Cow::Borrowed(b)
}

struct SectionWriter<'a, 'b, W: Write + ?Sized> {
    sink: &'a mut W,
    has_written: bool,
    last_byte_nl: bool,
    broken_pipe: bool,
    ignore_broken_pipe: bool,
    err_prefix: Option<&'b str>,
}

impl<'a, 'b, W: Write + ?Sized> SectionWriter<'a, 'b, W> {
    fn new(sink: &'a mut W, ignore_broken_pipe: bool, err_prefix: Option<&'b str>) -> Self {
        Self {
            sink,
            has_written: false,
            last_byte_nl: false,
            broken_pipe: false,
            ignore_broken_pipe,
            err_prefix,
        }
    }

    fn format_err(&self, e: io::Error) -> Fail {
        match self.err_prefix {
            Some(path) => Fail::new(format!("cannot write '{path}': {e}")),
            None => Fail::new(format!("write failed: {e}")),
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Res<()> {
        if self.broken_pipe || bytes.is_empty() {
            return Ok(());
        }
        match self.sink.write_all(bytes) {
            Ok(()) => {
                self.has_written = true;
                self.last_byte_nl = bytes.last() == Some(&b'\n');
                Ok(())
            }
            Err(e) if self.ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Ok(())
            }
            Err(e) => Err(self.format_err(e)),
        }
    }

    fn write_section(
        &mut self,
        only_body: bool,
        head: Option<&[u8]>,
        body: Option<&[u8]>,
    ) -> Res<()> {
        let body = body.filter(|b| !b.is_empty());
        if head.is_none() && body.is_none() {
            return Ok(());
        }
        if self.has_written {
            self.write_bytes(b"\n")?;
        }
        if let Some(h) = head {
            self.write_bytes(h)?;
        }
        if let Some(b) = body {
            if head.is_some() {
                self.write_bytes(b"\n")?;
            }
            self.write_bytes(b)?;
        }
        if !only_body && !self.last_byte_nl {
            self.write_bytes(b"\n")?;
        }
        Ok(())
    }

    fn finish(self) -> Res<()> {
        if self.broken_pipe {
            return Ok(());
        }
        match self.sink.flush() {
            Ok(()) => Ok(()),
            Err(e) if self.ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(self.format_err(e)),
        }
    }
}

fn write_all_sections<W: Write + ?Sized>(
    sw: &mut SectionWriter<'_, '_, W>,
    only_body: bool,
    req_head: Option<&[u8]>,
    req_body: Option<&[u8]>,
    resp_head: Option<&[u8]>,
    resp_body: Option<&[u8]>,
    elapsed_line: Option<&str>,
) -> Res<()> {
    sw.write_section(only_body, req_head, req_body)?;
    sw.write_section(only_body, resp_head, resp_body)?;
    if let Some(line) = elapsed_line {
        if sw.has_written {
            sw.write_bytes(b"\n")?;
        }
        sw.write_bytes(line.as_bytes())?;
    }
    Ok(())
}

fn parse_cd_filename(cd: &str) -> Option<&str> {
    let mut rest = cd;
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t', ';']);
        if rest.is_empty() {
            break;
        }
        let semi = rest.find(';');
        let seg_end = semi.unwrap_or(rest.len());
        let Some(eq) = rest[..seg_end].find('=') else {
            if let Some(s) = semi {
                rest = &rest[s + 1..];
                continue;
            }
            break;
        };
        let key = rest[..eq].trim();
        let after_eq = rest[eq + 1..].trim_start();
        let (val, next_rest) = if let Some(quoted) = after_eq.strip_prefix('"') {
            if let Some(end_q) = quoted.find('"') {
                (&quoted[..end_q], &quoted[end_q + 1..])
            } else {
                (quoted, "")
            }
        } else if let Some(s) = after_eq.find(';') {
            (after_eq[..s].trim_end(), &after_eq[s + 1..])
        } else {
            (after_eq.trim_end(), "")
        };
        if key.eq_ignore_ascii_case("filename") {
            return Some(val);
        }
        rest = next_rest;
    }
    None
}

fn download_name(url: &Url, resp: &HttpResponse) -> String {
    if let Some(cd) = resp.headers.get("content-disposition") {
        if let Some(raw) = parse_cd_filename(cd) {
            let n = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
            if is_safe_filename(n) {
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
            headers.set("Authorization", basic_auth_header(a));
        }
        ("basic", None, _) => {
            if let Some(u) = url.user() {
                headers.set("Authorization", basic_auth_header(&format!("{u}:{}", url.password().unwrap_or_default())));
            }
        }
        ("bearer", None, None) => {}
        (other, _, _) => return Err(Fail::new(format!("unsupported --auth-type '{other}' (use basic or bearer)"))),
    }

    let mut req = HttpRequest {
        method,
        url,
        headers,
        body: body
            .map(|b| std::sync::Arc::from(b.bytes))
            .unwrap_or_else(|| std::sync::Arc::from([])),
        allow_http09: false,
        suppress_host: false,
        version: HttpVersion::Http11,
        connect_timeout: o.timeout,
        max_time: o.timeout,
        max_filesize: None,
    };

    // Output selection
    let print = match (&o.print, o.verbose, o.headers_only, o.body_only) {
        (Some(p), ..) => p.as_str(),
        (None, true, ..) => "HBhb",
        (None, _, true, _) => "h",
        (None, _, _, true) => "b",
        _ if o.offline => "HB",
        _ if o.download => "h",
        _ if env.stdout_tty => "hb",
        _ => "b",
    };
    if let Some(bad) = print.chars().find(|c| !"HBhbm".contains(*c)) {
        return Err(Fail::new(format!("invalid --print flag '{bad}' (use H, B, h, b, m)")));
    }
    let pretty = match o.pretty.as_deref() {
        None | Some("all" | "format" | "colors") => true,
        Some("none") => false,
        Some(p) => return Err(Fail::new(format!("invalid --pretty '{p}' (all, format, none)"))),
    };
    let only_body = print == "b";
    let req_head = print.contains('H').then(|| {
        let mut h = Vec::new();
        let _ = req.write_head(&mut h, "", "\n", false);
        h
    });

    if o.offline {
        if !o.quiet {
            let req_body = print
                .contains('B')
                .then(|| render_body(&req.body, req.headers.get("content-type"), pretty));
            let mut sw = SectionWriter::new(out, true, None);
            sw.write_section(only_body, req_head.as_deref(), req_body.as_deref())?;
            sw.finish()?;
        }
        return Ok(0);
    }

    let need_sections = !o.quiet || (o.output.is_some() && !o.download);

    // Capture rendered request body before `req` is moved into `transport.send` (only when `B` is requested).
    let req_body_owned = (need_sections && print.contains('B'))
        .then(|| render_body(&req.body, req.headers.get("content-type"), pretty).into_owned());

    // Send, following redirects when asked. Stream directly to disk on `--download` for
    // uncompressed responses so large downloads stay O(1) in RAM.
    let final_url;
    let mut streamed_dl_path: Option<PathBuf> = None;
    let mut streamed_dl_bytes: Option<u64> = None;
    let mut resp = if !o.follow {
        final_url = o.download.then(|| req.url.clone());
        if let Some(dl_url) = final_url.as_ref() {
            let mut open_dl = |head: &HttpResponse| -> nanocell_curl::error::Result<Option<Box<dyn Write>>> {
                if head.headers.get("content-encoding").is_some_and(|e| !e.trim().is_empty() && !e.trim().eq_ignore_ascii_case("identity")) {
                    return Ok(None);
                }
                let base = o.output.clone().unwrap_or_else(|| download_name(dl_url, head));
                let path = unique_path(Path::new(&base), '-');
                let file = std::fs::File::create(&path)
                    .map_err(|e| nanocell_curl::error::CurlError::Write(format!("cannot write '{}': {e}", path.display())))?;
                streamed_dl_path = Some(path);
                Ok(Some(Box::new(io::BufWriter::with_capacity(64 * 1024, file))))
            };
            let (r, streamed) = transport.send_streaming(req, &mut open_dl)?;
            streamed_dl_bytes = streamed;
            r
        } else {
            transport.send(req)?
        }
    } else {
        let max = o.max_redirects.unwrap_or(10);
        let mut hops = 0u32;
        let r = loop {
            let (resp, streamed) = if o.download {
                let hop_url = req.url.clone();
                let mut open_dl = |head: &HttpResponse| -> nanocell_curl::error::Result<Option<Box<dyn Write>>> {
                    if matches!(head.status, 301 | 302 | 303 | 307 | 308)
                        && head.headers.get("location").is_some_and(|l| !l.trim().is_empty())
                    {
                        return Ok(None);
                    }
                    if head.headers.get("content-encoding").is_some_and(|e| !e.trim().is_empty() && !e.trim().eq_ignore_ascii_case("identity")) {
                        return Ok(None);
                    }
                    let base = o.output.clone().unwrap_or_else(|| download_name(&hop_url, head));
                    let path = unique_path(Path::new(&base), '-');
                    let file = std::fs::File::create(&path)
                        .map_err(|e| nanocell_curl::error::CurlError::Write(format!("cannot write '{}': {e}", path.display())))?;
                    streamed_dl_path = Some(path);
                    Ok(Some(Box::new(io::BufWriter::with_capacity(64 * 1024, file))))
                };
                transport.send_streaming(req.clone(), &mut open_dl)?
            } else {
                (transport.send(req.clone())?, None)
            };
            let downgrade =
                resp.status == 303 || matches!(resp.status, 301 | 302) && req.method == "POST";
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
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
                streamed_dl_path = None;
                hops += 1;
                continue;
            }
            streamed_dl_bytes = streamed;
            break resp;
        };
        final_url = o.download.then_some(req.url);
        r
    };

    let body = if streamed_dl_bytes.is_some() {
        Vec::new()
    } else {
        decode_body(&resp.headers, std::mem::take(&mut resp.body))?
    };
    let (shown_body, dl_body): (Option<Vec<u8>>, Option<Vec<u8>>) = if o.download {
        let dl = if streamed_dl_bytes.is_none() {
            Some(body)
        } else {
            None
        };
        (None, dl)
    } else if need_sections && print.contains('b') {
        let ct = resp.headers.get("content-type");
        if pretty && is_json(ct) {
            // Drop raw `body` as soon as JSON is parsed/formatted (avoids retaining both raw + pretty).
            if let Some(mut formatted) = pretty_json(&body) {
                drop(body);
                formatted.push(b'\n');
                (Some(formatted), None)
            } else {
                (Some(body), None)
            }
        } else {
            (Some(body), None)
        }
    } else {
        (None, None)
    };
    let resp_head = (need_sections && print.contains('h')).then(|| {
        let mut h = Vec::new();
        let _ = resp.write_head(&mut h, "", "\n");
        h
    });
    let elapsed_line = (need_sections && print.contains('m'))
        .then(|| format!("Elapsed time: {:.9}s\n", start.elapsed().as_secs_f64()));

    let emit_sections =
        |sink: &mut dyn Write, ignore_broken_pipe: bool, err_prefix: Option<&str>| -> Res<()> {
            let mut sw = SectionWriter::new(sink, ignore_broken_pipe, err_prefix);
            write_all_sections(
                &mut sw,
                only_body,
                req_head.as_deref(),
                req_body_owned.as_deref(),
                resp_head.as_deref(),
                shown_body.as_deref(),
                elapsed_line.as_deref(),
            )?;
            sw.finish()
        };

    if o.download {
        if !o.quiet {
            emit_sections(err, true, None)?;
        }
        let (path, total_bytes) = if let (Some(p), Some(n)) = (streamed_dl_path, streamed_dl_bytes)
        {
            (p, n as usize)
        } else {
            let dl_url = final_url.as_ref().expect("download URL captured");
            let base = o.output.clone().unwrap_or_else(|| download_name(dl_url, &resp));
            let path = unique_path(Path::new(&base), '-');
            let bytes = dl_body.as_deref().unwrap_or(&[]);
            std::fs::write(&path, bytes)
                .map_err(|e| Fail::new(format!("cannot write '{}': {e}", path.display())))?;
            (path, bytes.len())
        };
        if !o.quiet {
            let _ = writeln!(
                err,
                "Downloading to \"{}\"\nDone. {} bytes in {:.5}s",
                path.display(),
                total_bytes,
                start.elapsed().as_secs_f64()
            );
        }
    } else if let Some(path) = &o.output {
        let file = std::fs::File::create(path)
            .map_err(|e| Fail::new(format!("cannot write '{path}': {e}")))?;
        let mut bw = io::BufWriter::with_capacity(64 * 1024, file);
        emit_sections(&mut bw, false, Some(path.as_str()))?;
    } else if !o.quiet {
        emit_sections(out, true, None)?;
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
