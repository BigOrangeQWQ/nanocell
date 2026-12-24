use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{CurlError, Result};
use crate::util::{has_crlf, lexopt_next_string, parse_seconds};

/// A single `-H` instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderAction {
    /// `-H "Name: value"`, including `Name;` for an empty value.
    Set(String, String),
    /// `-H "Name:"`.
    Remove(String),
}

/// Where the response body should go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputTarget {
    Stdout,
    File(PathBuf),
    /// `-O`
    RemoteName,
    /// `--out-null`
    Null,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FailMode {
    #[default]
    None,
    /// `-f`: no body, exit 22 on HTTP >= 400.
    Fail,
    /// `--fail-with-body`: body is written, exit 22 still applies.
    FailWithBody,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    #[default]
    Http11,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormPart {
    pub name: String,
    pub text: Option<String>,
    pub file: Option<PathBuf>,
    pub content_type: Option<String>,
    pub filename: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPart {
    pub value: String,
    /// Interpret a leading `@` as a file.
    pub at_file: bool,
    /// `--data-urlencode`
    pub urlencode: bool,
    /// `--data-binary`: preserve CR/LF in files.
    pub binary: bool,
}

impl DataPart {
    pub fn new(value: String, at_file: bool, urlencode: bool, binary: bool) -> Self {
        Self { value, at_file, urlencode, binary }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub urls: Vec<String>,
    pub method: Option<String>,
    pub headers: Vec<HeaderAction>,
    pub data: Vec<DataPart>,
    pub forms: Vec<FormPart>,
    pub get: bool,
    pub head: bool,
    pub include: bool,
    pub show_headers: bool,
    pub outputs: Vec<OutputTarget>,
    pub output_dir: Option<PathBuf>,
    pub remote_name: bool,
    pub remote_name_all: bool,
    pub location: bool,
    pub location_trusted: bool,
    /// Maximum redirects to follow (`None` defaults to 50).
    pub max_redirs: Option<u32>,
    pub post301: bool,
    pub post302: bool,
    pub post303: bool,
    pub user: Option<String>,
    /// `None` means the default user agent; `Some("")` removes it.
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub cookie_header: Option<String>,
    pub cookie_files: Vec<PathBuf>,
    pub cookie_jar: Option<PathBuf>,
    pub fail: FailMode,
    pub fail_early: bool,
    pub write_out: Option<String>,
    pub verbose: bool,
    pub silent: bool,
    pub show_error: bool,
    pub dump_headers: Option<PathBuf>,
    pub connect_timeout: Option<Duration>,
    pub max_time: Option<Duration>,
    pub max_filesize: Option<u64>,
    pub range: Option<String>,
    pub time_cond: Option<String>,
    pub continue_at: Option<String>,
    pub allow_http09: bool,
    pub http_version: HttpVersion,
    pub compressed: bool,
    pub insecure: bool,
    pub trace: Option<PathBuf>,
    pub stderr_file: Option<PathBuf>,
    pub json: bool,
    pub url_query: Vec<(String, String)>,
    pub url_query_raw: Vec<String>,
    pub globoff: bool,
    pub path_as_is: bool,
    pub no_basic: bool,
    pub no_clobber: bool,
    pub create_dirs: bool,
    pub netrc: bool,
    pub netrc_optional: bool,
    pub netrc_file: Option<PathBuf>,
    pub suppress_host: bool,
    pub upload_files: Vec<PathBuf>,
    pub upload_glob: bool,
    pub help: bool,
    pub version: bool,
    pub warnings: Vec<String>,
}

impl Config {
    /// Parses command-line arguments, excluding `argv[0]`.
    pub fn parse<I, S>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        parse_args(args)
    }

    pub fn effective_method(&self) -> &str {
        if let Some(method) = &self.method {
            return method;
        }
        if self.head {
            "HEAD"
        } else if !self.upload_files.is_empty() {
            "PUT"
        } else if (!self.data.is_empty() || !self.forms.is_empty()) && !self.get {
            "POST"
        } else {
            "GET"
        }
    }
}

const UNSUPPORTED_LONG: &[&str] = &[
    "rate", "retry", "retry-all-errors", "hsts", "etag-save", "proxy-header",
    "digest", "negotiate", "ntlm", "anyauth", "proxy", "proxytunnel",
    "resolve", "connect-to", "ipfs-gateway", "xattr-save",
];

macro_rules! match_curl_args {
    (
        $arg:expr, $parser:expr, $cfg:expr;
        bool: [ $( $bp:pat => $bf:ident = $bv:expr ),* $(,)? ];
        str:  [ $( $sp:pat => $sf:ident ),* $(,)? ];
        path: [ $( $pp:pat => $pf:ident ),* $(,)? ];
        rest: { $( $rest:tt )* }
    ) => {
        match $arg {
            $( $bp => $cfg.$bf = $bv, )*
            $( $sp => $cfg.$sf = Some(take_value(&mut $parser)?), )*
            $( $pp => $cfg.$pf = Some(PathBuf::from(take_value(&mut $parser)?)), )*
            $( $rest )*
        }
    };
}

pub fn parse_args<I, S>(args: I) -> Result<Config>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    use lexopt::prelude::*;

    let args = expand_config_args(args.into_iter().map(Into::into).collect(), 0)?;
    let mut parser = lexopt::Parser::from_args(args);
    let mut cfg = Config::default();

    while let Some(arg) = parser.next().map_err(usage)? {
        match_curl_args! {
            arg, parser, cfg;
            bool: [
                Short('G') | Long("get") => get = true,
                Short('O') | Long("remote-name") => remote_name = true,
                Long("remote-name-all") => remote_name_all = true,
                Long("no-remote-name") => remote_name = false,
                Short('i') | Long("include") => include = true,
                Long("no-include") => include = false,
                Long("show-headers") => show_headers = true,
                Short('L') | Long("location") => location = true,
                Long("post301") => post301 = true,
                Long("post302") => post302 = true,
                Long("post303") => post303 = true,
                Long("fail-early") => fail_early = true,
                Short('s') | Long("silent") => silent = true,
                Short('S') | Long("show-error") => show_error = true,
                Short('v') | Long("verbose") => verbose = true,
                Short('n') | Long("netrc") => netrc = true,
                Long("http0.9") => allow_http09 = true,
                Long("compressed") => compressed = true,
                Short('k') | Long("insecure") => insecure = true,
                Long("path-as-is") => path_as_is = true,
                Short('g') | Long("globoff") => globoff = true,
                Long("create-dirs") => create_dirs = true,
                Long("no-clobber") => no_clobber = true,
                Long("basic") => no_basic = false,
                Long("no-basic") => no_basic = true,
                Long("help") => help = true,
                Long("version") => version = true,
            ];
            str: [
                Short('X') | Long("request") => method,
                Short('u') | Long("user") => user,
                Short('A') | Long("user-agent") => user_agent,
                Short('e') | Long("referer") => referer,
                Short('w') | Long("write-out") => write_out,
                Short('r') | Long("range") => range,
                Short('z') | Long("time-cond") => time_cond,
                Short('C') | Long("continue-at") => continue_at,
            ];
            path: [
                Short('c') | Long("cookie-jar") => cookie_jar,
                Long("output-dir") => output_dir,
                Short('D') | Long("dump-header") => dump_headers,
                Long("trace" | "trace-ascii") => trace,
                Long("stderr") => stderr_file,
            ];
            rest: {
                Long(name) if UNSUPPORTED_LONG.contains(&name) => {
                    return Err(CurlError::UnsupportedFeature(format!(
                        "option --{name} is not supported by nanocell-curl"
                    )));
                }
                Long("url") => {
                    let value = take_value(&mut parser)?;
                    if let Some(path) = value.strip_prefix('@') {
                        for line in read_text_file(path)?.lines().map(str::trim).filter(|l| !l.is_empty()) {
                            push_url(&mut cfg, line);
                        }
                    } else {
                        push_url(&mut cfg, &value);
                    }
                }
                Short('H') | Long("header") => parse_header(&mut cfg, &take_value(&mut parser)?)?,
                Short('d') | Long("data" | "data-ascii") => {
                    cfg.data.push(DataPart::new(take_value(&mut parser)?, true, false, false));
                }
                Long("data-raw") => {
                    cfg.data.push(DataPart::new(take_value(&mut parser)?, false, false, false));
                }
                Long("data-binary") => {
                    cfg.data.push(DataPart::new(take_value(&mut parser)?, true, false, true));
                }
                Long("data-urlencode") => {
                    cfg.data.push(DataPart::new(take_value(&mut parser)?, true, true, true));
                }
                Long("json") => {
                    cfg.data.push(DataPart::new(take_value(&mut parser)?, true, false, true));
                    cfg.json = true;
                }
                Short('F') | Long("form") => push_form(&mut cfg, &take_value(&mut parser)?, false)?,
                Long("form-string") => push_form(&mut cfg, &take_value(&mut parser)?, true)?,
                Short('b') | Long("cookie") => {
                    let v = take_value(&mut parser)?;
                    if v.contains('=') {
                        reject_crlf(&v, "cookie")?;
                        push_cookie(&mut cfg, &v);
                    } else {
                        cfg.cookie_files.push(PathBuf::from(v));
                    }
                }
                Short('o') | Long("output") => {
                    let v = take_value(&mut parser)?;
                    cfg.outputs.push(if v == "-" { OutputTarget::Stdout } else { OutputTarget::File(PathBuf::from(v)) });
                }
                Long("out-null") => cfg.outputs.push(OutputTarget::Null),
                Short('I') | Long("head") => { cfg.head = true; cfg.show_headers = true; }
                Long("location-trusted") => { cfg.location = true; cfg.location_trusted = true; }
                Long("max-redirs") => {
                    cfg.max_redirs = Some(parse_opt(&mut parser, |s| s.parse().ok(), "invalid --max-redirs value:")?);
                }
                Long("connect-timeout") => {
                    cfg.connect_timeout = Some(parse_opt(&mut parser, parse_seconds, "invalid --connect-timeout value:")?);
                }
                Short('m') | Long("max-time") => {
                    cfg.max_time = Some(parse_opt(&mut parser, parse_seconds, "invalid --max-time value:")?);
                }
                Long("max-filesize") => {
                    cfg.max_filesize = Some(parse_opt(&mut parser, |s| s.parse().ok(), "invalid --max-filesize:")?);
                }
                Short('f') | Long("fail") => {
                    if cfg.fail == FailMode::FailWithBody {
                        cfg.warnings.push("Warning: --fail deselects --fail-with-body here".into());
                    }
                    cfg.fail = FailMode::Fail;
                }
                Long("fail-with-body") => {
                    if cfg.fail == FailMode::Fail {
                        cfg.warnings.push("Warning: --fail-with-body deselects --fail here".into());
                    }
                    cfg.fail = FailMode::FailWithBody;
                }
                Short('T') | Long("upload-file") => {
                    let raw = take_value(&mut parser)?;
                    let paths = if !cfg.globoff && (raw.contains('{') || raw.contains('[')) {
                        crate::client::expand_urls(&[raw])
                    } else {
                        vec![raw]
                    };
                    if paths.len() > 1 { cfg.upload_glob = true; }
                    cfg.upload_files.extend(paths.into_iter().map(PathBuf::from));
                }
                Long("netrc-optional") => { cfg.netrc = true; cfg.netrc_optional = true; }
                Long("netrc-file") => { cfg.netrc = true; cfg.netrc_file = Some(PathBuf::from(take_value(&mut parser)?)); }
                Short('0') | Long("http1.0") => cfg.http_version = HttpVersion::Http10,
                Long("http1.1" | "http2" | "http2-prior-knowledge") => cfg.http_version = HttpVersion::Http11,
                Long("url-query") => parse_url_query(&mut cfg, take_value(&mut parser)?)?,
                Long("expect100-timeout" | "proto-default") => { let _ = take_value(&mut parser)?; }
                Short('q' | 'N' | '#' | '4' | '6' | 'j')
                | Long(
                    "disable" | "no-buffer" | "no-styled-output" | "xattr" | "remove-on-error"
                    | "no-keepalive" | "tcp-nodelay" | "no-progress-meter" | "progress-bar"
                    | "ipv4" | "ipv6" | "junk-session-cookies" | "trace-time",
                ) => {}
                Long("next") => return Err(CurlError::UnsupportedFeature("--next (multiple request groups) is not supported".into())),
                Short('x') => return Err(CurlError::UnsupportedFeature("option -x/--proxy is not supported by nanocell-curl".into())),
                Short(ch @ ('E' | 'Q' | 't' | 'Y' | 'y' | 'U' | 'Z' | 'J' | 'R' | 'B' | 'a' | 'P')) => {
                    return Err(CurlError::UnsupportedFeature(format!("option -{ch} is not supported by nanocell-curl")));
                }
                Long(name) => return Err(CurlError::Usage(format!("option --{name}: is unknown"))),
                Short(ch) => return Err(CurlError::Usage(format!("option -{ch}: is unknown"))),
                Value(value) => {
                    let v = value.into_string().map_err(|_| CurlError::Usage("non-Unicode argument".into()))?;
                    push_url(&mut cfg, &v);
                }
            }
        }
    }

    if cfg.head && (!cfg.data.is_empty() || !cfg.forms.is_empty()) {
        return Err(CurlError::Usage(
            "cannot combine -I/--head with request body options".to_string(),
        ));
    }

    for (val, label) in [
        (cfg.method.as_deref(), "HTTP method"),
        (cfg.user_agent.as_deref(), "User-Agent"),
        (cfg.referer.as_deref(), "Referer"),
        (cfg.range.as_deref(), "Range"),
        (cfg.time_cond.as_deref(), "time condition"),
    ] {
        if let Some(v) = val {
            reject_crlf(v, label)?;
        }
    }

    // `-G` with data means "move data into the query string", not a body.
    if cfg.get && !cfg.data.is_empty() {
        cfg.method = Some("GET".to_string());
    }
    Ok(cfg)
}

fn reject_crlf(value: &str, label: &str) -> Result<()> {
    if has_crlf(value) {
        return Err(CurlError::Usage(format!(
            "invalid {label}: CR/LF characters are not allowed"
        )));
    }
    Ok(())
}

fn usage(error: impl std::fmt::Display) -> CurlError {
    CurlError::Usage(error.to_string())
}

fn take_value(parser: &mut lexopt::Parser) -> Result<String> {
    lexopt_next_string(parser).map_err(CurlError::Usage)
}

fn parse_opt<T>(
    parser: &mut lexopt::Parser,
    parse: impl FnOnce(&str) -> Option<T>,
    err_prefix: &str,
) -> Result<T> {
    let value = take_value(parser)?;
    parse(&value).ok_or_else(|| CurlError::Usage(format!("{err_prefix} {value}")))
}

fn read_text_file(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    std::fs::read_to_string(path)
        .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))
}

fn parse_url_query(cfg: &mut Config, value: String) -> Result<()> {
    if let Some(raw) = value.strip_prefix('+') {
        cfg.url_query_raw.push(raw.to_string());
    } else if let Some(path) = value.strip_prefix('@') {
        cfg.url_query.push((String::new(), read_text_file(path)?));
    } else if let Some((name, path)) = value.split_once('@') {
        cfg.url_query.push((name.to_string(), read_text_file(path)?));
    } else {
        let pair = value
            .split_once('=')
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .unwrap_or((String::new(), value));
        cfg.url_query.push(pair);
    }
    Ok(())
}

fn short_takes_value(ch: char) -> bool {
    matches!(
        ch,
        'X' | 'u' | 'A' | 'e' | 'w' | 'r' | 'z' | 'C' | 'c' | 'D' | 'H' | 'd' | 'F' | 'b' | 'o'
            | 'm' | 'T' | 'K' | 'x'
    )
}

fn long_takes_value(name: &str) -> bool {
    matches!(
        name,
        "request"
            | "user"
            | "user-agent"
            | "referer"
            | "write-out"
            | "range"
            | "time-cond"
            | "continue-at"
            | "cookie-jar"
            | "output-dir"
            | "dump-header"
            | "trace"
            | "trace-ascii"
            | "stderr"
            | "url"
            | "header"
            | "data"
            | "data-ascii"
            | "data-raw"
            | "data-binary"
            | "data-urlencode"
            | "json"
            | "form"
            | "form-string"
            | "cookie"
            | "output"
            | "max-redirs"
            | "connect-timeout"
            | "max-time"
            | "max-filesize"
            | "upload-file"
            | "netrc-file"
            | "url-query"
            | "expect100-timeout"
            | "proto-default"
            | "config"
    )
}

fn expand_config_file(path: &str, depth: usize, out: &mut Vec<String>) -> Result<()> {
    if path == "-" {
        return Err(CurlError::UnsupportedFeature(
            "config file from stdin is not supported".into(),
        ));
    }
    out.extend(expand_config_args(
        config_file_tokens(Path::new(path))?,
        depth + 1,
    )?);
    Ok(())
}

fn expand_config_args(args: Vec<String>, depth: usize) -> Result<Vec<String>> {
    if depth > 8 {
        return Err(CurlError::Usage("config file nesting too deep".into()));
    }
    let mut expanded = Vec::with_capacity(args.len());
    let mut disable = false;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        if after_dd {
            expanded.push(arg.clone());
            continue;
        }
        if arg == "--" {
            after_dd = true;
            expanded.push(arg.clone());
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline_val) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            if name == "disable" {
                disable = true;
                expanded.push(arg.clone());
                continue;
            }
            if name == "config" {
                let path = match inline_val {
                    Some(v) => v.to_string(),
                    None => {
                        let Some(v) = args.get(i) else {
                            return Err(CurlError::Usage("option --config requires a value".into()));
                        };
                        i += 1;
                        v.clone()
                    }
                };
                expand_config_file(&path, depth, &mut expanded)?;
                continue;
            }
            expanded.push(arg.clone());
            if inline_val.is_none() && long_takes_value(name) {
                if let Some(val) = args.get(i) {
                    expanded.push(val.clone());
                    i += 1;
                }
            }
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let rest = &arg[1..];
            let mut handled = false;
            for (pos, ch) in rest.char_indices() {
                if ch == 'q' {
                    disable = true;
                } else if ch == 'K' {
                    if pos > 0 {
                        expanded.push(format!("-{}", &rest[..pos]));
                    }
                    let after_k = &rest[pos + ch.len_utf8()..];
                    let path = if !after_k.is_empty() {
                        after_k.to_string()
                    } else {
                        let Some(v) = args.get(i) else {
                            return Err(CurlError::Usage("option -K requires a value".into()));
                        };
                        i += 1;
                        v.clone()
                    };
                    expand_config_file(&path, depth, &mut expanded)?;
                    handled = true;
                    break;
                } else if short_takes_value(ch) {
                    expanded.push(arg.clone());
                    if pos + ch.len_utf8() == rest.len() {
                        if let Some(val) = args.get(i) {
                            expanded.push(val.clone());
                            i += 1;
                        }
                    }
                    handled = true;
                    break;
                }
            }
            if !handled {
                expanded.push(arg.clone());
            }
            continue;
        }
        expanded.push(arg.clone());
    }
    if depth == 0 && !disable {
        if let Some(path) = default_config_file() {
            let mut out = expand_config_args(config_file_tokens(&path)?, depth + 1)?;
            out.extend(expanded);
            return Ok(out);
        }
    }
    Ok(expanded)
}

fn default_config_file() -> Option<PathBuf> {
    [("CURL_HOME", ".curlrc"), ("XDG_CONFIG_HOME", "curlrc"), ("HOME", ".curlrc")]
        .into_iter()
        .find_map(|(var, file)| {
            let path = PathBuf::from(std::env::var_os(var)?).join(file);
            path.is_file().then_some(path)
        })
}

fn config_file_tokens(path: &Path) -> Result<Vec<String>> {
    let text = read_text_file(path)?;
    let mut tokens = Vec::new();
    let mut joined = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        let continued = line.ends_with('\\');
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(line.trim_end_matches('\\'));
        if continued {
            continue;
        }
        let line = std::mem::take(&mut joined);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line
            .split_once('=')
            .filter(|(k, _)| !k.trim().is_empty() && !k.trim().contains(char::is_whitespace))
        {
            tokens.push(normalize_config_option(key.trim()));
            let value = value.trim();
            tokens.extend(shlex::split(value).unwrap_or_else(|| vec![value.to_string()]));
            continue;
        }
        let mut parts = shlex::split(line).unwrap_or_else(|| vec![line.to_string()]);
        if let Some(first) = parts.first_mut() {
            *first = normalize_config_option(first);
        }
        tokens.extend(parts);
    }
    if !joined.trim().is_empty() {
        tokens.push(joined.trim().to_string());
    }
    Ok(tokens)
}

fn normalize_config_option(option: &str) -> String {
    if option.starts_with('-') || option.contains(' ') {
        option.to_string()
    } else {
        format!("--{option}")
    }
}

fn push_form(cfg: &mut Config, value: &str, form_string: bool) -> Result<()> {
    let (name, raw) = value
        .split_once('=')
        .ok_or_else(|| CurlError::Usage(format!("invalid form field: {value:?}")))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(CurlError::Usage("empty form field name".into()));
    }
    reject_crlf(name, "form field name")?;
    let mut part = FormPart { name: name.to_string(), ..Default::default() };
    let val = if form_string {
        raw
    } else {
        let mut pieces = raw.split(';');
        let first = pieces.next().unwrap_or("");
        for piece in pieces.map(str::trim) {
            if let Some(v) = piece.strip_prefix("type=") {
                reject_crlf(v, "form Content-Type")?;
                part.content_type = Some(v.to_string());
            } else if let Some(v) = piece.strip_prefix("filename=") {
                reject_crlf(v, "form filename")?;
                part.filename = Some(v.to_string());
            } else if let Some(v) = piece.strip_prefix("charset=") {
                reject_crlf(v, "form charset")?;
                part.content_type = Some(format!("{};charset={v}", part.content_type.unwrap_or_default()));
            }
        }
        first
    };
    if !form_string && let Some(path) = val.strip_prefix('@') {
        if path == "-" {
            return Err(CurlError::UnsupportedFeature(
                "multipart upload from stdin is not supported".into(),
            ));
        }
        part.file = Some(PathBuf::from(path));
    } else if !form_string && let Some(path) = val.strip_prefix('<') {
        part.text = Some(read_text_file(path)?);
    } else {
        part.text = Some(val.strip_prefix(' ').unwrap_or(val).to_string());
    }
    cfg.forms.push(part);
    Ok(())
}

pub(crate) fn push_cookie(cfg: &mut Config, value: &str) {
    match &mut cfg.cookie_header {
        Some(existing) if !existing.is_empty() => {
            existing.push_str("; ");
            existing.push_str(value);
        }
        Some(existing) => existing.push_str(value),
        None => cfg.cookie_header = Some(value.to_string()),
    }
}

fn push_url(cfg: &mut Config, value: &str) {
    if !value.is_empty() {
        cfg.urls.push(value.to_string());
    }
}

pub(crate) fn parse_header(cfg: &mut Config, value: &str) -> Result<()> {
    if let Some(path) = value.strip_prefix('@') {
        for line in read_text_file(path)?.lines().map(|l| l.trim_end_matches('\r')) {
            if !line.trim().is_empty() && line.contains(':') {
                parse_header_value(cfg, line, true)?;
            }
        }
        return Ok(());
    }
    parse_header_value(cfg, value, false)
}

fn parse_header_value(cfg: &mut Config, value: &str, preserve_name: bool) -> Result<()> {
    reject_crlf(value, "header")?;
    if let Some((name, raw)) = value.split_once(';').filter(|(n, _)| !n.contains(':')) {
        let name = name.trim();
        if name.is_empty() {
            return Err(CurlError::Usage("empty header name".into()));
        }
        // `Name;` sends an empty header value; `Name;anything` is ignored.
        if raw.is_empty() {
            cfg.headers.push(HeaderAction::Set(name.to_string(), String::new()));
        }
        return Ok(());
    }

    let (name, raw_value) = value.split_once(':').ok_or_else(|| {
        CurlError::Usage(format!("invalid header: expected 'Name: value', got {value:?}"))
    })?;
    let name = if preserve_name { name } else { name.trim() };
    if name.trim().is_empty() {
        return Err(CurlError::Usage("empty header name".into()));
    }
    let val = raw_value.strip_prefix(' ').unwrap_or(raw_value);
    if val.trim().is_empty() {
        if name.eq_ignore_ascii_case("host") {
            cfg.suppress_host = true;
        }
        cfg.headers.push(HeaderAction::Remove(name.to_string()));
    } else if !(name.eq_ignore_ascii_case("host")
        && cfg.headers.iter().any(|a| matches!(a, HeaderAction::Set(k, _) if k.eq_ignore_ascii_case("host"))))
    {
        // curl keeps the first explicit Host header.
        cfg.headers.push(HeaderAction::Set(name.to_string(), val.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Config {
        parse_args(args.iter().copied()).unwrap()
    }

    #[test]
    fn parses_urls_and_methods() {
        let cfg = parse(&["http://a", "-X", "PUT", "http://b"]);
        assert_eq!(cfg.urls, vec!["http://a", "http://b"]);
        assert_eq!(cfg.effective_method(), "PUT");
        assert_eq!(parse(&["-I", "http://a"]).effective_method(), "HEAD");
        assert_eq!(parse(&["-d", "a=b", "http://a"]).effective_method(), "POST");
        assert_eq!(
            parse(&["-G", "-d", "a=b", "http://a"]).effective_method(),
            "GET"
        );
    }

    #[test]
    fn parses_short_option_bundles() {
        let cfg = parse(&["-sSL", "http://a"]);
        assert!(cfg.silent && cfg.show_error && cfg.location);
        let cfg = parse(&["-oout.txt", "http://a"]);
        assert_eq!(cfg.outputs, vec![OutputTarget::File("out.txt".into())]);
        let cfg = parse(&["-w%{http_code}", "http://a"]);
        assert_eq!(cfg.write_out.as_deref(), Some("%{http_code}"));
        let cfg = parse(&["-H", "X-Test: yes", "http://a"]);
        assert_eq!(
            cfg.headers,
            vec![HeaderAction::Set("X-Test".into(), "yes".into())]
        );
    }

    #[test]
    fn parses_long_options_with_equals() {
        let cfg = parse(&["--max-redirs=3", "--connect-timeout=0.5", "http://a"]);
        assert_eq!(cfg.max_redirs, Some(3));
        assert_eq!(cfg.connect_timeout, Some(Duration::from_millis(500)));
        let cfg = parse(&["--output=-", "http://a"]);
        assert_eq!(cfg.outputs, vec![OutputTarget::Stdout]);
    }

    #[test]
    fn parses_header_actions() {
        let cfg = parse(&[
            "-H",
            "X-Test: one",
            "-H",
            "X-Test: two",
            "-H",
            "X-Empty;",
            "-H",
            "X-Remove:",
            "http://a",
        ]);
        assert_eq!(
            cfg.headers,
            vec![
                HeaderAction::Set("X-Test".into(), "one".into()),
                HeaderAction::Set("X-Test".into(), "two".into()),
                HeaderAction::Set("X-Empty".into(), "".into()),
                HeaderAction::Remove("X-Remove".into()),
            ]
        );
    }

    #[test]
    fn parses_data_modes() {
        let cfg = parse(&["--data-raw", "@not-a-file", "http://a"]);
        assert!(!cfg.data[0].at_file);
        let cfg = parse(&["--data-binary", "@file", "http://a"]);
        assert!(cfg.data[0].at_file && cfg.data[0].binary);
        let cfg = parse(&["--data-urlencode", "a b", "http://a"]);
        assert!(cfg.data[0].urlencode);
        let cfg = parse(&["--json", "{}", "http://a"]);
        assert!(cfg.json && cfg.data[0].binary);
    }

    #[test]
    fn rejects_known_unsupported_and_unknown_options() {
        assert!(matches!(
            parse_args(["--proxy", "http://x"]),
            Err(CurlError::UnsupportedFeature(_))
        ));
        assert!(matches!(
            parse_args(["--no-such-option"]),
            Err(CurlError::Usage(_))
        ));
        assert!(parse_args(["-F", "a=b"]).is_ok());
        assert!(matches!(
            parse_args(["-d"]),
            Err(CurlError::Usage(_))
        ));
    }

    #[test]
    fn help_and_version_flags() {
        let cfg = parse(&["--help"]);
        assert!(cfg.help);
        let cfg = parse(&["--version"]);
        assert!(cfg.version);
    }

    #[test]
    fn double_dash_stops_option_parsing() {
        let cfg = parse(&["--", "-not-an-option"]);
        assert_eq!(cfg.urls, vec!["-not-an-option"]);
    }

    #[test]
    fn expand_config_args_respects_double_dash_and_flag_values() {
        // `-d -K/nonexistent` must treat `-K/nonexistent` as data, not a config file.
        let cfg = parse(&["-d", "-K/nonexistent", "http://a"]);
        assert_eq!(cfg.data[0].value, "-K/nonexistent");
        // `-d -q` must treat `-q` as data, not disable flag.
        let cfg = parse(&["-d", "-q", "http://a"]);
        assert_eq!(cfg.data[0].value, "-q");
        // `-oq` must treat `q` as output filename, not `-q`.
        let cfg = parse(&["-oq", "http://a"]);
        assert_eq!(cfg.outputs, vec![OutputTarget::File("q".into())]);
        // `--` stops `-K` expansion.
        let cfg = parse(&["--", "-K", "/nonexistent"]);
        assert_eq!(cfg.urls, vec!["-K", "/nonexistent"]);
    }

    #[test]
    fn rejects_crlf_in_header_and_metadata_options() {
        assert!(parse_args(["-H", "X-Test: a\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-X", "GET\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-A", "ua\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-e", "http://r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-b", "a=1\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-r", "0-1\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-z", "2020-01-01\r\nEvil: 1", "http://a"]).is_err());
        assert!(parse_args(["-F", "a=1;filename=x\r\nEvil: 1", "http://a"]).is_err());
    }
}
