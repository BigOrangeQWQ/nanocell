use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{CurlError, Result};
use crate::util::parse_seconds;

/// A single `-H` instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderAction {
    /// `-H "Name: value"`, including `Name;` for an empty value.
    Set(String, String),
    /// `-H "Name: value"` repeated for an already present header.
    Append(String, String),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    None,
    /// `-f`: no body, exit 22 on HTTP >= 400.
    Fail,
    /// `--fail-with-body`: body is written, exit 22 still applies.
    FailWithBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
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

#[derive(Debug, Clone)]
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
    pub max_redirs: u32,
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
    pub trace_ascii: bool,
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
    pub upload_file: Option<PathBuf>,
    pub upload_files: Vec<PathBuf>,
    pub upload_glob: bool,
    pub request_target: Option<String>,
    pub raw: bool,
    pub progress: bool,
    pub disable: bool,
    pub help: bool,
    pub version: bool,
    pub max_redirs_given: bool,
    pub warnings: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            urls: Vec::new(),
            method: None,
            headers: Vec::new(),
            data: Vec::new(),
            forms: Vec::new(),
            get: false,
            head: false,
            include: false,
            show_headers: false,
            outputs: Vec::new(),
            output_dir: None,
            remote_name: false,
            remote_name_all: false,
            location: false,
            location_trusted: false,
            max_redirs: 50,
            post301: false,
            post302: false,
            post303: false,
            user: None,
            user_agent: None,
            referer: None,
            cookie_header: None,
            cookie_files: Vec::new(),
            cookie_jar: None,
            fail: FailMode::None,
            fail_early: false,
            write_out: None,
            verbose: false,
            silent: false,
            show_error: false,
            dump_headers: None,
            connect_timeout: None,
            max_time: None,
            max_filesize: None,
            range: None,
            time_cond: None,
            continue_at: None,
            allow_http09: false,
            http_version: HttpVersion::Http11,
            compressed: false,
            insecure: false,
            trace: None,
            trace_ascii: false,
            stderr_file: None,
            json: false,
            url_query: Vec::new(),
            url_query_raw: Vec::new(),
            globoff: false,
            path_as_is: false,
            no_basic: false,
            no_clobber: false,
            create_dirs: false,
            netrc: false,
            netrc_optional: false,
            netrc_file: None,
            suppress_host: false,
            upload_file: None,
            upload_files: Vec::new(),
            upload_glob: false,
            request_target: None,
            raw: false,
            progress: true,
            disable: false,
            help: false,
            version: false,
            max_redirs_given: false,
            warnings: Vec::new(),
        }
    }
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
        } else if self.upload_file.is_some() {
            "PUT"
        } else if (!self.data.is_empty() || !self.forms.is_empty()) && !self.get {
            "POST"
        } else {
            "GET"
        }
    }
}

pub fn parse_args<I, S>(args: I) -> Result<Config>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    use lexopt::prelude::*;

    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    let args = expand_config_args(args, 0)?;
    let args: Vec<std::ffi::OsString> = args
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    let mut parser = lexopt::Parser::from_args(args);
    let mut cfg = Config::default();

    while let Some(arg) = parser.next().map_err(usage)? {
        match arg {
            Short(ch) => parse_short(&mut cfg, ch, &mut parser)?,
            Long(name) => {
                let name = name.to_string();
                parse_long(&mut cfg, &name, &mut parser)?;
            }
            Value(value) => {
                let value = value.into_string().map_err(|_| {
                    CurlError::Usage("non-Unicode argument".to_string())
                })?;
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
        arg == "-q" || arg == "--disable" || {
            arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.chars().skip(1).any(|ch| ch == 'q')
        }
    });
    if !disable {
        if let Some(path) = default_config_file() {
            if path.is_file() {
                let tokens = config_file_tokens(&path)?;
                out.extend(expand_config_args(tokens, depth + 1)?);
            }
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
            if rest.is_empty() { None } else { Some(rest.to_string()) }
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
    if let Ok(home) = std::env::var("CURL_HOME") {
        let path = PathBuf::from(home).join(".curlrc");
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(home) = std::env::var("XDG_CONFIG_HOME") {
        let path = PathBuf::from(home).join("curlrc");
        if path.is_file() {
            return Some(path);
        }
    }
    std::env::var("HOME")
        .ok()
        .map(|home| PathBuf::from(home).join(".curlrc"))
        .filter(|path| path.is_file())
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

const UNSUPPORTED_LONG: &[&str] = &[
    "rate", "retry", "retry-all-errors", "hsts", "etag-save", "proxy-header",
    "digest", "negotiate", "ntlm", "anyauth", "proxy",
    "proxytunnel", "resolve", "connect-to", "ipfs-gateway", "xattr-save",
];

fn parse_long(
    cfg: &mut Config,
    name: &str,
    parser: &mut lexopt::Parser,
) -> Result<()> {
    if UNSUPPORTED_LONG.contains(&name) {
        return Err(CurlError::UnsupportedFeature(format!(
            "option --{name} is not supported by nanocell-curl"
        )));
    }
    match name {
        "url" => {
            let value = take_value(parser)?;
            if let Some(path) = value.strip_prefix('@') {
                let text = std::fs::read_to_string(path).map_err(|err| {
                    CurlError::Read(format!("{path}: {err}"))
                })?;
                for line in text.lines() {
                    let line = line.trim();
                    if !line.is_empty() {
                        push_url(cfg, line);
                    }
                }
            } else {
                push_url(cfg, &value);
            }
        }
        "request" => cfg.method = Some(take_value(parser)?),
        "header" => {
            let value = take_value(parser)?;
            parse_header(cfg, &value)?;
        }
        "data" | "data-ascii" => cfg.data.push(DataPart {
            value: take_value(parser)?,
            at_file: true,
            urlencode: false,
            binary: false,
        }),
        "data-raw" => cfg.data.push(DataPart {
            value: take_value(parser)?,
            at_file: false,
            urlencode: false,
            binary: false,
        }),
        "data-binary" => cfg.data.push(DataPart {
            value: take_value(parser)?,
            at_file: true,
            urlencode: false,
            binary: true,
        }),
        "form" => push_form(cfg, &take_value(parser)?, false)?,
        "form-string" => push_form(cfg, &take_value(parser)?, true)?,
        "data-urlencode" => cfg.data.push(DataPart {
            value: take_value(parser)?,
            at_file: true,
            urlencode: true,
            binary: true,
        }),
        "json" => {
            cfg.data.push(DataPart {
                value: take_value(parser)?,
                at_file: true,
                urlencode: false,
                binary: true,
            });
            cfg.json = true;
        }
        "get" => cfg.get = true,
        "user" => cfg.user = Some(take_value(parser)?),
        "user-agent" => cfg.user_agent = Some(take_value(parser)?),
        "referer" => cfg.referer = Some(take_value(parser)?),
        "cookie" => {
            let value = take_value(parser)?;
            if value.contains('=') {
                push_cookie(cfg, &value);
            } else {
                cfg.cookie_files.push(PathBuf::from(value));
            }
        }
        "cookie-jar" => cfg.cookie_jar = Some(PathBuf::from(take_value(parser)?)),
        "output" => {
            let value = take_value(parser)?;
            cfg.outputs.push(if value == "-" {
                OutputTarget::Stdout
            } else {
                OutputTarget::File(PathBuf::from(value))
            });
        }
        "out-null" => cfg.outputs.push(OutputTarget::Null),
        "output-dir" => cfg.output_dir = Some(PathBuf::from(take_value(parser)?)),
        "remote-name" => cfg.remote_name = true,
        "remote-name-all" => cfg.remote_name_all = true,
        "no-remote-name" => cfg.remote_name = false,
        "head" => {
            cfg.head = true;
            cfg.show_headers = true;
        }
        "include" => cfg.include = true,
        "no-include" => cfg.include = false,
        "show-headers" => cfg.show_headers = true,
        "location" => cfg.location = true,
        "location-trusted" => {
            cfg.location = true;
            cfg.location_trusted = true;
        }
        "max-redirs" => {
            let value = take_value(parser)?;
            cfg.max_redirs = value
                .parse()
                .map_err(|_| CurlError::Usage(format!("invalid --max-redirs value: {value}")))?;
            cfg.max_redirs_given = true;
        }
        "post301" => cfg.post301 = true,
        "post302" => cfg.post302 = true,
        "post303" => cfg.post303 = true,
        "fail" => {
            if cfg.fail == FailMode::FailWithBody {
                cfg.warnings
                    .push("Warning: --fail deselects --fail-with-body here".to_string());
            }
            cfg.fail = FailMode::Fail;
        }
        "fail-with-body" => {
            if cfg.fail == FailMode::Fail {
                cfg.warnings
                    .push("Warning: --fail-with-body deselects --fail here".to_string());
            }
            cfg.fail = FailMode::FailWithBody;
        }
        "fail-early" => cfg.fail_early = true,
        "write-out" => cfg.write_out = Some(take_value(parser)?),
        "silent" => cfg.silent = true,
        "show-error" => cfg.show_error = true,
        "verbose" => cfg.verbose = true,
        "dump-header" => cfg.dump_headers = Some(PathBuf::from(take_value(parser)?)),
        "connect-timeout" => {
            let value = take_value(parser)?;
            cfg.connect_timeout = Some(parse_seconds(&value).ok_or_else(|| {
                CurlError::Usage(format!("invalid --connect-timeout value: {value}"))
            })?);
        }
        "max-time" => {
            let value = take_value(parser)?;
            cfg.max_time = Some(parse_seconds(&value).ok_or_else(|| {
                CurlError::Usage(format!("invalid --max-time value: {value}"))
            })?);
        }
        "max-filesize" => {
            let value = take_value(parser)?;
            cfg.max_filesize = Some(
                value
                    .parse()
                    .map_err(|_| CurlError::Usage(format!("invalid --max-filesize: {value}")))?,
            );
        }
        "range" => cfg.range = Some(take_value(parser)?),
        "time-cond" => cfg.time_cond = Some(take_value(parser)?),
        "continue-at" => cfg.continue_at = Some(take_value(parser)?),
        "junk-session-cookies" => {}
        "netrc" => cfg.netrc = true,
        "netrc-optional" => {
            cfg.netrc = true;
            cfg.netrc_optional = true;
        }
        "netrc-file" => {
            cfg.netrc = true;
            cfg.netrc_file = Some(PathBuf::from(take_value(parser)?));
        }
        "http1.0" => cfg.http_version = HttpVersion::Http10,
        "http1.1" | "http2" | "http2-prior-knowledge" => {
            cfg.http_version = HttpVersion::Http11;
        }
        "compressed" => cfg.compressed = true,
        "insecure" => cfg.insecure = true,
        "trace" => {
            cfg.trace = Some(PathBuf::from(take_value(parser)?));
            cfg.trace_ascii = false;
        }
        "trace-ascii" => {
            cfg.trace = Some(PathBuf::from(take_value(parser)?));
            cfg.trace_ascii = true;
        }
        "trace-time" => {}
        "stderr" => cfg.stderr_file = Some(PathBuf::from(take_value(parser)?)),
        "url-query" => {
            let value = take_value(parser)?;
            if let Some(raw) = value.strip_prefix('+') {
                cfg.url_query_raw.push(raw.to_string());
            } else if let Some(path) = value.strip_prefix('@') {
                let text = std::fs::read_to_string(path).map_err(|err| {
                    CurlError::Read(format!("{path}: {err}"))
                })?;
                cfg.url_query.push((String::new(), text));
            } else if let Some((name, path)) = value.split_once('@') {
                let text = std::fs::read_to_string(path).map_err(|err| {
                    CurlError::Read(format!("{path}: {err}"))
                })?;
                cfg.url_query.push((name.to_string(), text));
            } else {
                let (name, value) = value
                    .split_once('=')
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .unwrap_or((String::new(), value));
                cfg.url_query.push((name, value));
            }
        }
        "path-as-is" => cfg.path_as_is = true,
        "globoff" => cfg.globoff = true,
        "no-buffer" | "no-styled-output" | "xattr" | "remove-on-error" | "no-keepalive"
        | "tcp-nodelay" => {}
        "create-dirs" => cfg.create_dirs = true,
        "no-clobber" => cfg.no_clobber = true,
        "expect100-timeout" | "proto-default" => {
            let _ = take_value(parser)?;
        }
        "no-progress-meter" => cfg.progress = false,
        "progress-bar" => cfg.progress = true,
        "basic" => cfg.no_basic = false,
        "no-basic" => cfg.no_basic = true,
        "disable" => cfg.disable = true,
        "help" => cfg.help = true,
        "version" => cfg.version = true,
        "ipv4" | "ipv6" => {}
        "http0.9" => cfg.allow_http09 = true,
        "next" => {
            return Err(CurlError::UnsupportedFeature(
                "--next (multiple request groups) is not supported".to_string(),
            ));
        }
        _ => {
            return Err(CurlError::Usage(format!(
                "option --{name}: is unknown"
            )));
        }
    }
    Ok(())
}

fn parse_short(
    cfg: &mut Config,
    ch: char,
    parser: &mut lexopt::Parser,
) -> Result<()> {
    match ch {
        'q' => cfg.disable = true,
        's' => cfg.silent = true,
        'S' => cfg.show_error = true,
        'v' => cfg.verbose = true,
        'i' => cfg.include = true,
        'I' => {
            cfg.head = true;
            cfg.show_headers = true;
        }
        'L' => cfg.location = true,
        'O' => cfg.remote_name = true,
        'G' => cfg.get = true,
        'f' => cfg.fail = FailMode::Fail,
        'k' => cfg.insecure = true,
        'g' => cfg.globoff = true,
        'N' => {}
        '#' => cfg.progress = true,
        '4' | '6' => {}
        'j' => {}
        'n' => cfg.netrc = true,
        '0' => cfg.http_version = HttpVersion::Http10,
        'o' => {
            let value = take_value(parser)?;
            cfg.outputs.push(if value == "-" {
                OutputTarget::Stdout
            } else {
                OutputTarget::File(PathBuf::from(value))
            });
        }
        'H' => {
            let value = take_value(parser)?;
            parse_header(cfg, &value)?;
        }
        'd' => cfg.data.push(DataPart {
            value: take_value(parser)?,
            at_file: true,
            urlencode: false,
            binary: false,
        }),
        'X' => cfg.method = Some(take_value(parser)?),
        'u' => cfg.user = Some(take_value(parser)?),
        'A' => cfg.user_agent = Some(take_value(parser)?),
        'e' => cfg.referer = Some(take_value(parser)?),
        'b' => {
            let value = take_value(parser)?;
            if value.contains('=') {
                push_cookie(cfg, &value);
            } else {
                cfg.cookie_files.push(PathBuf::from(value));
            }
        }
        'c' => cfg.cookie_jar = Some(PathBuf::from(take_value(parser)?)),
        'w' => cfg.write_out = Some(take_value(parser)?),
        'D' => cfg.dump_headers = Some(PathBuf::from(take_value(parser)?)),
        'm' => {
            let value = take_value(parser)?;
            cfg.max_time = Some(parse_seconds(&value).ok_or_else(|| {
                CurlError::Usage(format!("invalid -m value: {value}"))
            })?);
        }
        'r' => cfg.range = Some(take_value(parser)?),
        'z' => cfg.time_cond = Some(take_value(parser)?),
        'T' => {
            let raw = take_value(parser)?;
            let paths = if !cfg.globoff && (raw.contains('{') || raw.contains('[')) {
                crate::client::expand_urls(&[raw])
            } else {
                vec![raw]
            };
            if paths.len() > 1 {
                cfg.upload_glob = true;
            }
            for path in paths {
                let path = PathBuf::from(path);
                cfg.upload_file = Some(path.clone());
                cfg.upload_files.push(path);
            }
        }
        'x' => {
            return Err(CurlError::UnsupportedFeature(
                "option -x/--proxy is not supported by nanocell-curl".to_string(),
            ));
        }
        'F' => {
            let value = take_value(parser)?;
            push_form(cfg, &value, false)?;
        }
        'K' => {
            return Err(CurlError::UnsupportedFeature(
                "config files (-K) are not supported".to_string(),
            ));
        }
        'C' => cfg.continue_at = Some(take_value(parser)?),
        'E' | 'Q' | 't' | 'Y' | 'y' | 'U' | 'Z' | 'J' | 'R'
        | 'B' | 'a' | 'P' => {
            return Err(CurlError::UnsupportedFeature(format!(
                "option -{ch} is not supported by nanocell-curl"
            )));
        }
        _ => {
            return Err(CurlError::Usage(format!("option -{ch}: is unknown")));
        }
    }
    Ok(())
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

fn push_cookie(cfg: &mut Config, value: &str) {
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

fn parse_header(cfg: &mut Config, value: &str) -> Result<()> {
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
            HeaderAction::Set(existing, _) | HeaderAction::Append(existing, _)
                if existing.eq_ignore_ascii_case("host")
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
        assert_eq!(cfg.max_redirs, 3);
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
