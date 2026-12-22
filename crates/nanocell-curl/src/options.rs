use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{CurlError, Result};
use crate::util::parse_seconds;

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

#[derive(Debug, Clone, Default)]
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

#[derive(Debug, Clone, Default)]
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
    pub request_target: Option<String>,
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

pub fn parse_args<I, S>(args: I) -> Result<Config>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    use lexopt::prelude::*;

    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    let args = expand_config_args(args, 0)?;
    let mut parser = lexopt::Parser::from_args(args);
    let mut cfg = Config::default();

    while let Some(arg) = parser.next().map_err(usage)? {
        match arg {
            Long(name) if UNSUPPORTED_LONG.contains(&name) => {
                return Err(CurlError::UnsupportedFeature(format!(
                    "option --{name} is not supported by nanocell-curl"
                )));
            }
            Long("url") => {
                let value = take_value(&mut parser)?;
                if let Some(path) = value.strip_prefix('@') {
                    let text = std::fs::read_to_string(path)
                        .map_err(|err| CurlError::Read(format!("{path}: {err}")))?;
                    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        push_url(&mut cfg, line);
                    }
                } else {
                    push_url(&mut cfg, &value);
                }
            }
            Short('X') | Long("request") => cfg.method = Some(take_value(&mut parser)?),
            Short('H') | Long("header") => {
                let value = take_value(&mut parser)?;
                parse_header(&mut cfg, &value)?;
            }
            Short('d') | Long("data" | "data-ascii") => cfg.data.push(DataPart {
                value: take_value(&mut parser)?,
                at_file: true,
                urlencode: false,
                binary: false,
            }),
            Long("data-raw") => cfg.data.push(DataPart {
                value: take_value(&mut parser)?,
                at_file: false,
                urlencode: false,
                binary: false,
            }),
            Long("data-binary") => cfg.data.push(DataPart {
                value: take_value(&mut parser)?,
                at_file: true,
                urlencode: false,
                binary: true,
            }),
            Long("data-urlencode") => cfg.data.push(DataPart {
                value: take_value(&mut parser)?,
                at_file: true,
                urlencode: true,
                binary: true,
            }),
            Long("json") => {
                cfg.data.push(DataPart {
                    value: take_value(&mut parser)?,
                    at_file: true,
                    urlencode: false,
                    binary: true,
                });
                cfg.json = true;
            }
            Short('F') | Long("form") => push_form(&mut cfg, &take_value(&mut parser)?, false)?,
            Long("form-string") => push_form(&mut cfg, &take_value(&mut parser)?, true)?,
            Short('G') | Long("get") => cfg.get = true,
            Short('u') | Long("user") => cfg.user = Some(take_value(&mut parser)?),
            Short('A') | Long("user-agent") => cfg.user_agent = Some(take_value(&mut parser)?),
            Short('e') | Long("referer") => cfg.referer = Some(take_value(&mut parser)?),
            Short('b') | Long("cookie") => {
                let value = take_value(&mut parser)?;
                if value.contains('=') {
                    push_cookie(&mut cfg, &value);
                } else {
                    cfg.cookie_files.push(PathBuf::from(value));
                }
            }
            Short('c') | Long("cookie-jar") => {
                cfg.cookie_jar = Some(PathBuf::from(take_value(&mut parser)?));
            }
            Short('o') | Long("output") => {
                let value = take_value(&mut parser)?;
                cfg.outputs.push(if value == "-" {
                    OutputTarget::Stdout
                } else {
                    OutputTarget::File(PathBuf::from(value))
                });
            }
            Long("out-null") => cfg.outputs.push(OutputTarget::Null),
            Long("output-dir") => cfg.output_dir = Some(PathBuf::from(take_value(&mut parser)?)),
            Short('O') | Long("remote-name") => cfg.remote_name = true,
            Long("remote-name-all") => cfg.remote_name_all = true,
            Long("no-remote-name") => cfg.remote_name = false,
            Short('I') | Long("head") => {
                cfg.head = true;
                cfg.show_headers = true;
            }
            Short('i') | Long("include") => cfg.include = true,
            Long("no-include") => cfg.include = false,
            Long("show-headers") => cfg.show_headers = true,
            Short('L') | Long("location") => cfg.location = true,
            Long("location-trusted") => {
                cfg.location = true;
                cfg.location_trusted = true;
            }
            Long("max-redirs") => {
                let value = take_value(&mut parser)?;
                cfg.max_redirs = Some(
                    value
                        .parse()
                        .map_err(|_| CurlError::Usage(format!("invalid --max-redirs value: {value}")))?,
                );
            }
            Long("post301") => cfg.post301 = true,
            Long("post302") => cfg.post302 = true,
            Long("post303") => cfg.post303 = true,
            Short('f') | Long("fail") => {
                if cfg.fail == FailMode::FailWithBody {
                    cfg.warnings
                        .push("Warning: --fail deselects --fail-with-body here".to_string());
                }
                cfg.fail = FailMode::Fail;
            }
            Long("fail-with-body") => {
                if cfg.fail == FailMode::Fail {
                    cfg.warnings
                        .push("Warning: --fail-with-body deselects --fail here".to_string());
                }
                cfg.fail = FailMode::FailWithBody;
            }
            Long("fail-early") => cfg.fail_early = true,
            Short('w') | Long("write-out") => cfg.write_out = Some(take_value(&mut parser)?),
            Short('s') | Long("silent") => cfg.silent = true,
            Short('S') | Long("show-error") => cfg.show_error = true,
            Short('v') | Long("verbose") => cfg.verbose = true,
            Short('D') | Long("dump-header") => {
                cfg.dump_headers = Some(PathBuf::from(take_value(&mut parser)?));
            }
            Long("connect-timeout") => {
                let value = take_value(&mut parser)?;
                cfg.connect_timeout = Some(parse_seconds(&value).ok_or_else(|| {
                    CurlError::Usage(format!("invalid --connect-timeout value: {value}"))
                })?);
            }
            Short('m') | Long("max-time") => {
                let value = take_value(&mut parser)?;
                cfg.max_time = Some(parse_seconds(&value).ok_or_else(|| {
                    CurlError::Usage(format!("invalid --max-time value: {value}"))
                })?);
            }
            Long("max-filesize") => {
                let value = take_value(&mut parser)?;
                cfg.max_filesize = Some(
                    value
                        .parse()
                        .map_err(|_| CurlError::Usage(format!("invalid --max-filesize: {value}")))?,
                );
            }
            Short('r') | Long("range") => cfg.range = Some(take_value(&mut parser)?),
            Short('z') | Long("time-cond") => cfg.time_cond = Some(take_value(&mut parser)?),
            Short('C') | Long("continue-at") => cfg.continue_at = Some(take_value(&mut parser)?),
            Short('T') | Long("upload-file") => {
                let raw = take_value(&mut parser)?;
                let paths = if !cfg.globoff && (raw.contains('{') || raw.contains('[')) {
                    crate::client::expand_urls(&[raw])
                } else {
                    vec![raw]
                };
                if paths.len() > 1 {
                    cfg.upload_glob = true;
                }
                cfg.upload_files.extend(paths.into_iter().map(PathBuf::from));
            }
            Short('n') | Long("netrc") => cfg.netrc = true,
            Long("netrc-optional") => {
                cfg.netrc = true;
                cfg.netrc_optional = true;
            }
            Long("netrc-file") => {
                cfg.netrc = true;
                cfg.netrc_file = Some(PathBuf::from(take_value(&mut parser)?));
            }
            Short('0') | Long("http1.0") => cfg.http_version = HttpVersion::Http10,
            Long("http1.1" | "http2" | "http2-prior-knowledge") => {
                cfg.http_version = HttpVersion::Http11;
            }
            Long("http0.9") => cfg.allow_http09 = true,
            Long("compressed") => cfg.compressed = true,
            Short('k') | Long("insecure") => cfg.insecure = true,
            Long("trace" | "trace-ascii") => {
                cfg.trace = Some(PathBuf::from(take_value(&mut parser)?));
            }
            Long("stderr") => cfg.stderr_file = Some(PathBuf::from(take_value(&mut parser)?)),
            Long("url-query") => {
                let value = take_value(&mut parser)?;
                if let Some(raw) = value.strip_prefix('+') {
                    cfg.url_query_raw.push(raw.to_string());
                } else if let Some(path) = value.strip_prefix('@') {
                    let text = std::fs::read_to_string(path)
                        .map_err(|err| CurlError::Read(format!("{path}: {err}")))?;
                    cfg.url_query.push((String::new(), text));
                } else if let Some((name, path)) = value.split_once('@') {
                    let text = std::fs::read_to_string(path)
                        .map_err(|err| CurlError::Read(format!("{path}: {err}")))?;
                    cfg.url_query.push((name.to_string(), text));
                } else {
                    let (name, value) = value
                        .split_once('=')
                        .map(|(n, v)| (n.to_string(), v.to_string()))
                        .unwrap_or((String::new(), value));
                    cfg.url_query.push((name, value));
                }
            }
            Long("path-as-is") => cfg.path_as_is = true,
            Short('g') | Long("globoff") => cfg.globoff = true,
            Long("create-dirs") => cfg.create_dirs = true,
            Long("no-clobber") => cfg.no_clobber = true,
            Long("basic") => cfg.no_basic = false,
            Long("no-basic") => cfg.no_basic = true,
            Long("help") => cfg.help = true,
            Long("version") => cfg.version = true,
            Long("expect100-timeout" | "proto-default") => {
                let _ = take_value(&mut parser)?;
            }
            Short('q' | 'N' | '#' | '4' | '6' | 'j')
            | Long(
                "disable" | "no-buffer" | "no-styled-output" | "xattr" | "remove-on-error"
                | "no-keepalive" | "tcp-nodelay" | "no-progress-meter" | "progress-bar"
                | "ipv4" | "ipv6" | "junk-session-cookies" | "trace-time",
            ) => {}
            Long("next") => {
                return Err(CurlError::UnsupportedFeature(
                    "--next (multiple request groups) is not supported".to_string(),
                ));
            }
            Short('x') => {
                return Err(CurlError::UnsupportedFeature(
                    "option -x/--proxy is not supported by nanocell-curl".to_string(),
                ));
            }
            Short(ch @ ('E' | 'Q' | 't' | 'Y' | 'y' | 'U' | 'Z' | 'J' | 'R' | 'B' | 'a' | 'P')) => {
                return Err(CurlError::UnsupportedFeature(format!(
                    "option -{ch} is not supported by nanocell-curl"
                )));
            }
            Long(name) => {
                return Err(CurlError::Usage(format!("option --{name}: is unknown")));
            }
            Short(ch) => {
                return Err(CurlError::Usage(format!("option -{ch}: is unknown")));
            }
            Value(value) => {
                let value = value
                    .into_string()
                    .map_err(|_| CurlError::Usage("non-Unicode argument".to_string()))?;
                push_url(&mut cfg, &value);
            }
        }
    }

    if cfg.head && (!cfg.data.is_empty() || !cfg.forms.is_empty()) {
        return Err(CurlError::Usage(
            "cannot combine -I/--head with request body options".to_string(),
        ));
    }

    // `-G` with data means "move data into the query string", not a body.
    if cfg.get && !cfg.data.is_empty() {
        cfg.method = Some("GET".to_string());
    }
    Ok(cfg)
}

fn usage(error: impl std::fmt::Display) -> CurlError {
    CurlError::Usage(error.to_string())
}

fn take_value(parser: &mut lexopt::Parser) -> Result<String> {
    parser
        .value()
        .map_err(usage)?
        .into_string()
        .map_err(|_| CurlError::Usage("non-Unicode argument".to_string()))
}

fn expand_config_args(args: Vec<String>, depth: usize) -> Result<Vec<String>> {
    if depth > 8 {
        return Err(CurlError::Usage("config file nesting too deep".to_string()));
    }
    let mut out = Vec::new();
    let disable = args.iter().any(|arg| {
        arg == "-q"
            || arg == "--disable"
            || (arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.chars().skip(1).any(|ch| ch == 'q'))
    });
    if !disable {
        if let Some(path) = default_config_file() {
            let tokens = config_file_tokens(&path)?;
            out.extend(expand_config_args(tokens, depth + 1)?);
        }
    }
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let config_path = if arg == "-K" || arg == "--config" {
            index += 1;
            args.get(index).cloned()
        } else if let Some(rest) = arg.strip_prefix("--config=") {
            Some(rest.to_string())
        } else if let Some(rest) = arg.strip_prefix("-K") {
            (!rest.is_empty()).then(|| rest.to_string())
        } else {
            None
        };
        if let Some(path) = config_path {
            if path == "-" {
                return Err(CurlError::UnsupportedFeature(
                    "config file from stdin is not supported".to_string(),
                ));
            }
            let tokens = config_file_tokens(Path::new(&path))?;
            out.extend(expand_config_args(tokens, depth + 1)?);
        } else {
            out.push(arg.clone());
        }
        index += 1;
    }
    Ok(out)
}

fn default_config_file() -> Option<PathBuf> {
    [
        ("CURL_HOME", ".curlrc"),
        ("XDG_CONFIG_HOME", "curlrc"),
        ("HOME", ".curlrc"),
    ]
    .into_iter()
    .find_map(|(var, file)| {
        let path = PathBuf::from(std::env::var_os(var)?).join(file);
        path.is_file().then_some(path)
    })
}

fn config_file_tokens(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))?;
    let mut tokens = Vec::new();
    let mut joined = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        let continued = line.ends_with('\\');
        let piece = line.trim_end_matches('\\');
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(piece);
        if continued {
            continue;
        }
        let line = std::mem::take(&mut joined);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                tokens.push(normalize_config_option(key));
                let value = value.trim();
                let values = shlex::split(value).unwrap_or_else(|| vec![value.to_string()]);
                tokens.extend(values);
                continue;
            }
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
        return Err(CurlError::Usage("empty form field name".to_string()));
    }
    let mut raw = raw.to_string();
    let mut content_type = None;
    let mut filename = None;
    if !form_string {
        let mut pieces = raw.split(';');
        let first = pieces.next().unwrap_or("").to_string();
        for piece in pieces {
            let piece = piece.trim();
            if let Some(value) = piece.strip_prefix("type=") {
                content_type = Some(value.to_string());
            } else if let Some(value) = piece.strip_prefix("filename=") {
                filename = Some(value.to_string());
            } else if let Some(value) = piece.strip_prefix("charset=") {
                content_type = Some(format!(
                    "{};charset={value}",
                    content_type.unwrap_or_default()
                ));
            }
        }
        raw = first;
    }
    let mut part = FormPart {
        name: name.to_string(),
        content_type,
        filename,
        ..Default::default()
    };
    if !form_string && raw.starts_with('@') {
        let path = &raw[1..];
        if path == "-" {
            return Err(CurlError::UnsupportedFeature(
                "multipart upload from stdin is not supported".to_string(),
            ));
        }
        part.file = Some(PathBuf::from(path));
    } else if !form_string && raw.starts_with('<') {
        let path = &raw[1..];
        let text = std::fs::read_to_string(path)
            .map_err(|err| CurlError::Read(format!("{path}: {err}")))?;
        part.text = Some(text);
    } else {
        part.text = Some(raw.strip_prefix(' ').unwrap_or(&raw).to_string());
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
        let text = std::fs::read_to_string(path)
            .map_err(|err| CurlError::Read(format!("{path}: {err}")))?;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.trim().is_empty() || !line.contains(':') {
                continue;
            }
            parse_header_value(cfg, line, true)?;
        }
        return Ok(());
    }
    parse_header_value(cfg, value, false)
}

fn parse_header_value(cfg: &mut Config, value: &str, preserve_name: bool) -> Result<()> {
    if let Some((name, raw)) = value.split_once(';') {
        if !name.contains(':') {
            let name = name.trim();
            if name.is_empty() {
                return Err(CurlError::Usage("empty header name".to_string()));
            }
            // `Name;` means an empty header value. Anything after the
            // semicolon is curl's "ignored" syntax and is not sent.
            if raw.is_empty() {
                cfg.headers
                    .push(HeaderAction::Set(name.to_string(), String::new()));
            }
            return Ok(());
        }
    }

    let Some((name, raw_value)) = value.split_once(':') else {
        return Err(CurlError::Usage(format!(
            "invalid header: expected 'Name: value', got {value:?}"
        )));
    };
    let name = if preserve_name { name } else { name.trim() };
    if name.trim().is_empty() {
        return Err(CurlError::Usage("empty header name".to_string()));
    }
    let value = raw_value.strip_prefix(' ').unwrap_or(raw_value);
    if value.is_empty() || value.trim().is_empty() {
        if name.eq_ignore_ascii_case("host") {
            cfg.suppress_host = true;
        }
        cfg.headers.push(HeaderAction::Remove(name.to_string()));
    } else if name.eq_ignore_ascii_case("host")
        && cfg.headers.iter().any(|action| matches!(
            action,
            HeaderAction::Set(existing, _) if existing.eq_ignore_ascii_case("host")
        ))
    {
        // curl keeps the first explicit Host header.
    } else {
        cfg.headers
            .push(HeaderAction::Set(name.to_string(), value.to_string()));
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
}
