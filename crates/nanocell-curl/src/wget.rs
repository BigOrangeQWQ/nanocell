//! A small GNU-wget-compatible frontend built on top of the curl client loop.
//!
//! `wget` argv is parsed into [`Opts`] via `lexopt`, then each URL is turned
//! directly into a [`crate::options::Config`] and executed through
//! [`crate::client::run_with_io`], sharing the transport with `curl`.
//!
//! Supported: `-O/-P/-c/-nc/-q/-nv/-S/-i/-T/-t/-U`, `--header`, `--post-data`,
//! `--post-file`, `--body-data`, `--method`, `--user/--password`, `--spider`,
//! `--max-redirect`, `--no-check-certificate`, `--compression`, cookies.
//! Recursive/mirroring modes are rejected with a diagnostic.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::client::run_with_io_and_headers;
use crate::options::{parse_header, push_cookie, Config, DataPart, FailMode, OutputTarget};
use crate::transport::Transport;
use crate::url::Url;
use crate::util::{
    has_crlf, lexopt_next_string, parse_seconds, remote_name_or, status_reason, unique_path,
};

pub const WGET_VERSION: &str = "1.21.4";
const DEFAULT_TRIES: u32 = 1;

/// Parsed wget command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opts {
    pub config: Config,
    pub urls: Vec<String>,
    pub output_document: Option<String>,
    pub prefix: Option<String>,
    pub quiet: bool,
    pub no_clobber: bool,
    pub continue_download: bool,
    pub server_response: bool,
    pub tries: Option<u32>,
    pub password: Option<String>,
    pub input_file: Option<String>,
}

impl Opts {
    fn new() -> Self {
        Self {
            config: Config {
                silent: true,
                show_error: true,
                location: true,
                fail: FailMode::Fail,
                max_redirs: Some(20),
                user_agent: Some(format!("Wget/{WGET_VERSION}")),
                ..Config::default()
            },
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Run(Opts),
    Help,
    Version,
}

const IGNORED_LONG_FLAGS: &[&str] = &[
    "no-verbose", "verbose", "no-cookies", "no-cache", "no-hsts", "no-proxy",
    "inet4-only", "inet6-only", "content-disposition", "trust-server-names",
    "no-host-directories", "no-directories", "show-progress", "no-http-keep-alive",
    "keep-session-cookies", "adjust-extension", "restrict-file-names",
    "timestamping", "no-dns-cache",
];

const IGNORED_LONG_VALUES: &[&str] = &[
    "output-file", "execute", "wait", "waitretry", "limit-rate",
    "bind-address", "progress", "retry-connrefused",
];

const UNSUPPORTED_LONG_FLAGS: &[&str] = &[
    "recursive", "mirror", "page-requisites", "convert-links",
    "span-hosts", "no-parent", "background", "random-wait",
];

fn reject_crlf(val: &str, label: &str) -> Result<(), String> {
    if has_crlf(val) {
        return Err(format!("invalid {label}: CR/LF characters are not allowed"));
    }
    Ok(())
}

/// Parse `wget` arguments (without argv[0]).
pub fn parse_wget_args<I, S>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    use lexopt::prelude::*;

    // Normalize wget's 5 two-letter single-dash flags before passing to lexopt.
    let mut normalized = Vec::new();
    let mut after_dd = false;
    for arg in args.into_iter().map(Into::into) {
        if !after_dd {
            match arg.as_str() {
                "--" => after_dd = true,
                "-nc" => {
                    normalized.push("--no-clobber".to_string());
                    continue;
                }
                "-nv" | "-nH" | "-nd" | "-np" => continue,
                _ => {}
            }
        }
        normalized.push(arg);
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    let mut opts = Opts::new();
    let (mut post_data, mut post_file, mut method) = (None, None, None);
    let mut has_connect_timeout = false;

    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Short('V') | Long("version") => return Ok(Parsed::Version),
            Short('O') | Long("output-document") => opts.output_document = Some(lexopt_next_string(&mut parser)?),
            Short('P') | Long("directory-prefix") => opts.prefix = Some(lexopt_next_string(&mut parser)?),
            Short('i') | Long("input-file") => opts.input_file = Some(lexopt_next_string(&mut parser)?),
            Long("password" | "http-password") => opts.password = Some(lexopt_next_string(&mut parser)?),
            Short('U') | Long("user-agent") => {
                let v = lexopt_next_string(&mut parser)?;
                reject_crlf(&v, "User-Agent")?;
                opts.config.user_agent = Some(v);
            }
            Long("referer") => {
                let v = lexopt_next_string(&mut parser)?;
                reject_crlf(&v, "Referer")?;
                opts.config.referer = Some(v);
            }
            Long("user" | "http-user") => opts.config.user = Some(lexopt_next_string(&mut parser)?),
            Long("save-cookies") => opts.config.cookie_jar = Some(PathBuf::from(lexopt_next_string(&mut parser)?)),
            Long("post-data" | "body-data") => post_data = Some(lexopt_next_string(&mut parser)?),
            Long("post-file" | "body-file") => post_file = Some(lexopt_next_string(&mut parser)?),
            Long("method") => {
                let v = lexopt_next_string(&mut parser)?;
                reject_crlf(&v, "HTTP method")?;
                method = Some(v);
            }
            Short('T') | Long("timeout" | "read-timeout" | "dns-timeout") => {
                let v = lexopt_next_string(&mut parser)?;
                let t = parse_seconds(&v).ok_or_else(|| format!("invalid timeout value: {v}"))?;
                if !has_connect_timeout { opts.config.connect_timeout = Some(t); }
            }
            Long("connect-timeout") => {
                let v = lexopt_next_string(&mut parser)?;
                opts.config.connect_timeout = Some(parse_seconds(&v).ok_or_else(|| format!("invalid timeout value: {v}"))?);
                has_connect_timeout = true;
            }
            Short('t') | Long("tries") => {
                let v = lexopt_next_string(&mut parser)?;
                let n: u32 = v.parse().map_err(|_| format!("invalid number '{v}' for --tries"))?;
                opts.tries = Some(if n == 0 { 20 } else { n });
            }
            Long("max-redirect") => {
                let v = lexopt_next_string(&mut parser)?;
                opts.config.max_redirs = Some(v.parse().map_err(|_| format!("invalid --max-redirect value: {v}"))?);
            }
            Long("header") => parse_header(&mut opts.config, &lexopt_next_string(&mut parser)?).map_err(|e| e.to_string())?,
            Long("load-cookies") => {
                let c = lexopt_next_string(&mut parser)?;
                if c.contains('=') {
                    reject_crlf(&c, "cookie")?;
                    push_cookie(&mut opts.config, &c);
                } else {
                    opts.config.cookie_files.push(PathBuf::from(c));
                }
            }
            Long("compression") => opts.config.compressed = matches!(lexopt_next_string(&mut parser)?.as_str(), "auto" | "gzip"),
            Short('q') | Long("quiet") => opts.quiet = true,
            Long("no-clobber") => opts.no_clobber = true,
            Short('c') | Long("continue") => opts.continue_download = true,
            Long("spider") => { opts.config.head = true; opts.config.show_headers = true; }
            Short('S') | Long("server-response") => opts.server_response = true,
            Long("no-check-certificate") => opts.config.insecure = true,
            Short('o' | 'e' | 'w' | 'Q' | 'B') => { let _ = lexopt_next_string(&mut parser)?; }
            Long(n) if IGNORED_LONG_VALUES.contains(&n) => { let _ = lexopt_next_string(&mut parser)?; }
            Short('v' | 'N' | 'E' | 'F' | 'd' | 'L' | 'x') => {}
            Long(n) if IGNORED_LONG_FLAGS.contains(&n) => {}
            Short(c @ ('r' | 'm' | 'p' | 'K' | 'H' | 'l' | 'k' | 'b')) => {
                return Err(format!("-{c}: recursive/mirroring modes are not supported by nanocell wget"));
            }
            Long(n) if UNSUPPORTED_LONG_FLAGS.contains(&n) => {
                return Err(format!("--{n}: recursive/mirroring modes are not supported by nanocell wget"));
            }
            Long(other) => return Err(format!("unrecognized option '--{other}'")),
            Short(other) => return Err(format!("invalid option -- '{other}'")),
            Value(v) => opts.urls.push(v.into_string().map_err(|_| "non-UTF-8 argument".to_string())?),
        }
    }
    if !opts.config.head {
        if let Some(file) = post_file {
            opts.config.data.push(DataPart::new(format!("@{file}"), true, false, true));
        } else if let Some(data) = post_data {
            opts.config.data.push(DataPart::new(data, false, false, true));
        }
        opts.config.method = method;
    }
    Ok(Parsed::Run(opts))
}

pub fn help_text() -> String {
    "GNU Wget-compatible downloader (nanocell)\n\
Usage: wget [OPTION]... [URL]...\n\n\
  -O, --output-document=FILE   write to FILE ('-' for stdout)\n\
  -P, --directory-prefix=DIR   save files under DIR\n\
  -c, --continue               resume a partial download\n\
  -nc, --no-clobber            do not overwrite existing files\n\
  -q, --quiet                  suppress progress messages\n\
  -S, --server-response        print server response headers to stderr\n\
  -i, --input-file=FILE        read URLs from FILE\n\
  -T, --timeout=SECONDS        connect timeout\n\
  -t, --tries=N                retry transient failures N times\n\
  -U, --user-agent=AGENT       set User-Agent\n\
      --header=STRING          add a request header\n\
      --post-data=STRING       POST this data\n\
      --post-file=FILE         POST the contents of FILE\n\
      --method=HTTPMETHOD      use this HTTP method\n\
      --user=USER --password=PASS\n\
      --spider                 HEAD request only\n\
      --max-redirect=NUM       maximum redirections\n\
      --no-check-certificate   skip TLS verification\n\
      --compression=auto|gzip  request compressed responses\n"
        .to_string()
}

pub fn version_text() -> String {
    format!("GNU Wget {WGET_VERSION} compatible (nanocell-wget)\n")
}

/// Normalize a user-supplied URL (`example.com/x` -> `http://example.com/x`).
pub fn normalize_url(raw: &str) -> Result<String, String> {
    Url::parse(raw)
        .map(|u| u.effective())
        .map_err(|e| e.to_string())
}

/// Derive the local file name wget would use for `url`.
pub fn file_name_for_url(url: &str) -> String {
    Url::parse(url)
        .map(|u| remote_name_or(&u, "index.html"))
        .unwrap_or_else(|_| "index.html".to_string())
}

/// Build a curl [`Config`] directly for one URL without serializing/re-parsing argv.
pub fn to_curl_config(opts: &Opts, url: &str, out: Option<&Path>) -> Result<Config, String> {
    let mut cfg = opts.config.clone();
    cfg.urls = vec![url.to_string()];
    if let (Some(u), Some(p)) = (&cfg.user, &opts.password) {
        cfg.user = Some(format!("{u}:{p}"));
    }
    if opts.continue_download && out.is_some() {
        cfg.continue_at = Some("-".to_string());
    }
    if let Some(path) = out {
        cfg.create_dirs = true;
        cfg.outputs.push(if path == Path::new("-") {
            OutputTarget::Stdout
        } else {
            OutputTarget::File(path.to_path_buf())
        });
    }
    if cfg.head {
        cfg.outputs.push(OutputTarget::Null);
    }
    Ok(cfg)
}

/// Map a curl exit code to a wget exit code.
pub fn map_exit_code(curl: i32) -> i32 {
    match curl {
        0 => 0,
        22 | 47 => 8,
        6 | 7 | 8 | 28 | 52 | 55 | 56 => 4,
        23 | 26 => 3,
        60 => 5,
        _ => 1,
    }
}

/// Rewrite curl's diagnostic into wget's wording.
fn rewrite_error(raw: &str, url: &str) -> String {
    let line = raw.lines().next().unwrap_or("").trim();
    let msg = match line.strip_prefix("curl: (") {
        Some(rest) => rest.split_once(") ").map(|x| x.1).unwrap_or(rest),
        None => line,
    };
    if let Some(code) = msg.split("returned error: ").nth(1) {
        let code = code.trim();
        let reason = code.parse::<u16>().ok().map(status_reason).unwrap_or("");
        return if reason.is_empty() {
            format!("{url}:\nERROR {code}.")
        } else {
            format!("{url}:\nERROR {code}: {reason}.")
        };
    }
    format!("{url}: {msg}")
}

/// Shared CLI entrypoint for host (`wget`) and WASI (`wget-wasi`) binaries.
pub fn cli_main<T: Transport, F: Fn() -> T>(mk_transport: F) -> i32 {
    match parse_wget_args(std::env::args().skip(1)) {
        Ok(Parsed::Help) => {
            let _ = write!(io::stdout(), "{}", help_text());
            0
        }
        Ok(Parsed::Version) => {
            let _ = write!(io::stdout(), "{}", version_text());
            0
        }
        Ok(Parsed::Run(opts)) => {
            let mut out = io::stdout().lock();
            let mut err = io::stderr().lock();
            run_wget(opts, mk_transport, &mut out, &mut err)
        }
        Err(msg) => {
            eprintln!("wget: {msg}");
            2
        }
    }
}

/// Run wget with `mk_transport` producing one transport per attempt.
pub fn run_wget<T, F>(
    opts: Opts,
    mk_transport: F,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32
where
    T: Transport,
    F: Fn() -> T,
{
    let mut urls = opts.urls.clone();
    if let Some(list) = &opts.input_file {
        let text = if list == "-" {
            let mut s = String::new();
            let _ = io::Read::read_to_string(&mut io::stdin(), &mut s);
            s
        } else {
            match std::fs::read_to_string(list) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(stderr, "wget: {list}: {e}");
                    return 3;
                }
            }
        };
        urls.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string),
        );
    }
    if urls.is_empty() {
        let _ = writeln!(stderr, "wget: missing URL\nUsage: wget [OPTION]... [URL]...");
        return 1;
    }
    let to_stdout = opts.output_document.as_deref() == Some("-");
    if let Some(doc) = &opts.output_document {
        if doc != "-" && urls.len() > 1 {
            let _ = writeln!(
                stderr,
                "wget: -O FILE with multiple URLs is not supported (use -O -)"
            );
            return 1;
        }
    }
    let tries = opts.tries.unwrap_or(DEFAULT_TRIES).max(1);
    let mut exit = 0;

    for raw in &urls {
        let url = match normalize_url(raw) {
            Ok(u) => u,
            Err(e) => {
                let _ = writeln!(stderr, "{raw}: {e}");
                exit = 1;
                continue;
            }
        };

        let target: Option<PathBuf> = if to_stdout || opts.config.head {
            None
        } else if let Some(doc) = &opts.output_document {
            Some(PathBuf::from(doc))
        } else {
            let mut p = PathBuf::new();
            if let Some(prefix) = &opts.prefix {
                p.push(prefix);
            }
            p.push(file_name_for_url(&url));
            if p.exists() && !opts.continue_download {
                if opts.no_clobber {
                    if !opts.quiet {
                        let _ = writeln!(
                            stderr,
                            "File '{}' already there; not retrieving.",
                            p.display()
                        );
                    }
                    continue;
                }
                p = unique_path(&p, '.');
            }
            Some(p)
        };

        if !opts.quiet {
            let _ = writeln!(stderr, "--  {url}");
            if let Some(p) = &target {
                let _ = writeln!(stderr, "Saving to: '{}'", p.display());
            }
        }

        let base_config = match to_curl_config(&opts, &url, target.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(stderr, "wget: {e}");
                return 1;
            }
        };
        let existed_before = target.as_ref().is_some_and(|p| p.exists());
        let mut code = 1;
        let mut err_text = String::new();
        let mut server_headers = Vec::new();
        for attempt in 1..=tries {
            let mut errbuf: Vec<u8> = Vec::new();
            server_headers.clear();
            code = run_with_io_and_headers(
                base_config.clone(),
                mk_transport(),
                stdout,
                &mut errbuf,
                if opts.server_response {
                    Some(&mut server_headers)
                } else {
                    None
                },
            );
            err_text = String::from_utf8_lossy(&errbuf).into_owned();
            if code == 0 || !matches!(code, 28 | 52 | 56) || attempt == tries {
                break;
            }
        }
        if opts.server_response && !server_headers.is_empty() {
            let _ = stderr.write_all(&server_headers);
        }

        if code == 0 {
            if !opts.quiet {
                if let Some(p) = &target {
                    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                    let _ = writeln!(stderr, "'{}' saved [{size}]", p.display());
                }
            }
        } else {
            let _ = writeln!(stderr, "{}", rewrite_error(&err_text, &url));
            if let Some(p) = &target {
                if !existed_before && std::fs::metadata(p).is_ok_and(|m| m.len() == 0) {
                    let _ = std::fs::remove_file(p);
                }
            }
            exit = map_exit_code(code);
        }
    }
    exit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_opts(args: &[&str]) -> Opts {
        match parse_wget_args(args.iter().map(|s| s.to_string())).unwrap() {
            Parsed::Run(o) => o,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bundled_short_options_with_values() {
        let o = run_opts(&["-qO-", "-P", "dl", "-T5", "http://x/y"]);
        assert!(o.quiet);
        assert_eq!(o.output_document.as_deref(), Some("-"));
        assert_eq!(o.prefix.as_deref(), Some("dl"));
        assert_eq!(
            o.config.connect_timeout,
            Some(std::time::Duration::from_secs(5))
        );
        assert_eq!(o.urls, vec!["http://x/y"]);
    }

    #[test]
    fn long_options_with_equals_and_space() {
        let o = run_opts(&[
            "--header=A: b",
            "--header",
            "C: d",
            "--post-data=x=1",
            "--no-clobber",
            "u",
        ]);
        assert_eq!(
            o.config.headers,
            vec![
                crate::options::HeaderAction::Set("A".into(), "b".into()),
                crate::options::HeaderAction::Set("C".into(), "d".into()),
            ]
        );
        assert_eq!(o.config.data, vec![DataPart::new("x=1".into(), false, false, true)]);
        assert!(o.no_clobber);
    }

    #[test]
    fn rejects_recursive_and_unknown() {
        assert!(parse_wget_args(["-r", "u"]).is_err());
        assert!(parse_wget_args(["--mirror", "u"]).is_err());
        assert!(parse_wget_args(["--frobnicate", "u"]).is_err());
        assert!(parse_wget_args(["-O"]).is_err());
    }

    #[test]
    fn file_names() {
        assert_eq!(file_name_for_url("http://h/a/b.tar.gz?x=1#f"), "b.tar.gz");
        assert_eq!(file_name_for_url("http://h/"), "index.html");
        assert_eq!(file_name_for_url("http://h"), "index.html");
        assert_eq!(file_name_for_url("http://h/a%20b.txt"), "a b.txt");
        assert_eq!(file_name_for_url("http://h/a/.."), "index.html");
    }

    #[test]
    fn url_normalization() {
        assert_eq!(
            normalize_url("example.com/x").unwrap(),
            "http://example.com/x"
        );
        assert!(normalize_url("ftp://example.com/x").is_err());
    }

    #[test]
    fn curl_args_mapping() {
        let o = run_opts(&[
            "--user=u",
            "--password=p",
            "--post-data=a=b",
            "-c",
            "--spider",
            "x",
        ]);
        let cfg = to_curl_config(&o, "http://x", Some(Path::new("out"))).unwrap();
        assert_eq!(cfg.user.as_deref(), Some("u:p"));
        assert!(cfg.head);
        assert_eq!(cfg.continue_at.as_deref(), Some("-"));
        assert_eq!(cfg.urls, vec!["http://x"]);
        assert!(cfg.outputs.contains(&OutputTarget::Null));
        assert!(cfg.outputs.contains(&OutputTarget::File(PathBuf::from("out"))));
    }

    #[test]
    fn exit_code_mapping() {
        assert_eq!(map_exit_code(22), 8);
        assert_eq!(map_exit_code(7), 4);
        assert_eq!(map_exit_code(23), 3);
        assert_eq!(map_exit_code(60), 5);
        assert_eq!(map_exit_code(3), 1);
    }

    #[test]
    fn post_data_does_not_read_files_and_server_response_writes_to_stderr() {
        use crate::transport::{HttpRequest, HttpResponse};
        use crate::util::HeaderMap;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Mock(Arc<Mutex<Vec<HttpRequest>>>, Arc<Mutex<Vec<HttpResponse>>>);
        impl Transport for Mock {
            fn send(&self, request: HttpRequest) -> crate::error::Result<HttpResponse> {
                self.0.lock().unwrap().push(request);
                Ok(self.1.lock().unwrap().remove(0))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "TOP_SECRET").unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.append("X-Server", "nanocell-test");
        let resp = HttpResponse {
            http_version: "HTTP/1.1".into(),
            status: 200,
            reason: "OK".into(),
            headers: hdrs,
            body: b"ok".to_vec(),
            remote_ip: None,
            local_ip: None,
            local_port: None,
            informational: Vec::new(),
            newline: "\r\n",
        };
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let resps = Arc::new(Mutex::new(vec![resp]));
        let mock = Mock(reqs.clone(), resps);

        let post_arg = format!("--post-data=@{}", secret.display());
        let opts = run_opts(&["-q", "-S", "-O-", &post_arg, "http://example.com/a"]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_wget(opts, || mock.clone(), &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8(out).unwrap(), "ok");
        let err_str = String::from_utf8(err).unwrap();
        assert!(err_str.contains("X-Server: nanocell-test"), "stderr was: {err_str}");
        let sent_body = String::from_utf8(reqs.lock().unwrap()[0].body.to_vec()).unwrap();
        assert_eq!(sent_body, format!("@{}", secret.display()));
    }
}
