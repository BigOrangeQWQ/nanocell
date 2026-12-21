//! A small GNU-wget-compatible frontend built on top of the curl client loop.
//!
//! `wget` argv is parsed into [`Opts`], then every URL is turned into a curl
//! argument list that is run through [`crate::client::run_with_io`], so the
//! transport (host `std::net` or WASI `wasi:http`) is shared with `curl`.
//!
//! Supported: `-O/-P/-c/-nc/-q/-nv/-S/-i/-T/-t/-U`, `--header`, `--post-data`,
//! `--post-file`, `--body-data`, `--method`, `--user/--password`, `--spider`,
//! `--max-redirect`, `--no-check-certificate`, `--compression`, cookies.
//! Recursive/mirroring modes are rejected with a diagnostic.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::client::run_with_io;
use crate::options::parse_args;
use crate::transport::Transport;

pub const WGET_VERSION: &str = "1.21.4";
const DEFAULT_TRIES: u32 = 1;

/// Parsed wget command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opts {
    pub urls: Vec<String>,
    pub output_document: Option<String>,
    pub prefix: Option<String>,
    pub quiet: bool,
    pub no_clobber: bool,
    pub continue_download: bool,
    pub spider: bool,
    pub server_response: bool,
    pub tries: Option<u32>,
    pub headers: Vec<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub post_data: Option<String>,
    pub post_file: Option<String>,
    pub method: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub timeout: Option<String>,
    pub connect_timeout: Option<String>,
    pub max_redirect: Option<String>,
    pub insecure: bool,
    pub compressed: bool,
    pub load_cookies: Option<String>,
    pub save_cookies: Option<String>,
    pub input_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Run(Opts),
    Help,
    Version,
}

/// Option takes a value (long form).
fn long_takes_value(name: &str) -> bool {
    matches!(
        name,
        "output-document"
            | "output-file"
            | "directory-prefix"
            | "timeout"
            | "connect-timeout"
            | "read-timeout"
            | "dns-timeout"
            | "tries"
            | "header"
            | "user-agent"
            | "referer"
            | "post-data"
            | "post-file"
            | "body-data"
            | "body-file"
            | "method"
            | "user"
            | "password"
            | "http-user"
            | "http-password"
            | "max-redirect"
            | "input-file"
            | "load-cookies"
            | "save-cookies"
            | "compression"
            | "execute"
            | "wait"
            | "waitretry"
            | "limit-rate"
            | "bind-address"
            | "progress"
            | "retry-connrefused"
    )
}

const IGNORED_LONG_FLAGS: &[&str] = &[
    "no-verbose",
    "verbose",
    "no-cookies",
    "no-cache",
    "no-hsts",
    "no-proxy",
    "inet4-only",
    "inet6-only",
    "content-disposition",
    "trust-server-names",
    "no-host-directories",
    "no-directories",
    "show-progress",
    "no-http-keep-alive",
    "keep-session-cookies",
    "adjust-extension",
    "restrict-file-names",
    "timestamping",
    "no-dns-cache",
];

const UNSUPPORTED_LONG_FLAGS: &[&str] = &[
    "recursive",
    "mirror",
    "page-requisites",
    "convert-links",
    "span-hosts",
    "no-parent",
    "background",
    "random-wait",
];

fn err_usage(msg: impl Into<String>) -> String {
    msg.into()
}

fn apply_long(opts: &mut Opts, name: &str, value: Option<String>) -> Result<(), String> {
    let val = || value.clone().unwrap_or_default();
    match name {
        "output-document" => opts.output_document = Some(val()),
        "output-file" => {} // log file: progress is not logged to files.
        "directory-prefix" => opts.prefix = Some(val()),
        "timeout" | "read-timeout" | "dns-timeout" => opts.timeout = Some(val()),
        "connect-timeout" => opts.connect_timeout = Some(val()),
        "tries" => {
            let n: u32 = val()
                .parse()
                .map_err(|_| err_usage(format!("invalid number '{}' for --tries", val())))?;
            opts.tries = Some(if n == 0 { 20 } else { n });
        }
        "header" => opts.headers.push(val()),
        "user-agent" => opts.user_agent = Some(val()),
        "referer" => opts.referer = Some(val()),
        "post-data" | "body-data" => opts.post_data = Some(val()),
        "post-file" | "body-file" => opts.post_file = Some(val()),
        "method" => opts.method = Some(val()),
        "user" | "http-user" => opts.user = Some(val()),
        "password" | "http-password" => opts.password = Some(val()),
        "max-redirect" => opts.max_redirect = Some(val()),
        "input-file" => opts.input_file = Some(val()),
        "load-cookies" => opts.load_cookies = Some(val()),
        "save-cookies" => opts.save_cookies = Some(val()),
        "compression" => opts.compressed = matches!(val().as_str(), "auto" | "gzip"),
        "quiet" => opts.quiet = true,
        "no-clobber" => opts.no_clobber = true,
        "continue" => opts.continue_download = true,
        "spider" => opts.spider = true,
        "server-response" => opts.server_response = true,
        "no-check-certificate" => opts.insecure = true,
        n if IGNORED_LONG_FLAGS.contains(&n) => {}
        n if long_takes_value(n) => {}
        n if UNSUPPORTED_LONG_FLAGS.contains(&n) => {
            return Err(err_usage(format!(
                "--{n}: recursive/mirroring modes are not supported by nanocell wget"
            )));
        }
        other => return Err(err_usage(format!("unrecognized option '--{other}'"))),
    }
    Ok(())
}

/// Parse `wget` arguments (without argv[0]).
pub fn parse_wget_args<I, S>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut opts = Opts::default();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if only_positional || a == "-" || !a.starts_with('-') {
            opts.urls.push(a.clone());
            continue;
        }
        if a == "--" {
            only_positional = true;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            };
            match name.as_str() {
                "help" => return Ok(Parsed::Help),
                "version" => return Ok(Parsed::Version),
                _ => {}
            }
            let mut value = inline;
            if long_takes_value(&name) && value.is_none() {
                value = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| err_usage(format!("option '--{name}' requires an argument")))?,
                );
                i += 1;
            }
            apply_long(&mut opts, &name, value)?;
            continue;
        }
        // Two-letter negations.
        match a.as_str() {
            "-nc" => {
                opts.no_clobber = true;
                continue;
            }
            "-nv" | "-nH" | "-nd" | "-np" => continue,
            _ => {}
        }
        // Bundled short options.
        let chars: Vec<char> = a[1..].chars().collect();
        let mut ci = 0;
        while ci < chars.len() {
            let c = chars[ci];
            ci += 1;
            let takes_value = matches!(c, 'O' | 'o' | 'P' | 'T' | 't' | 'U' | 'i' | 'e' | 'w' | 'Q' | 'B');
            let mut value = None;
            if takes_value {
                let rest: String = chars[ci..].iter().collect();
                if rest.is_empty() {
                    value = Some(
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| err_usage(format!("option requires an argument -- '{c}'")))?,
                    );
                    i += 1;
                } else {
                    value = Some(rest);
                }
                ci = chars.len();
            }
            match c {
                'h' => return Ok(Parsed::Help),
                'V' => return Ok(Parsed::Version),
                'q' => opts.quiet = true,
                'S' => opts.server_response = true,
                'v' | 'N' | 'E' | 'F' | 'd' | 'L' | 'x' => {}
                'c' => opts.continue_download = true,
                'O' => apply_long(&mut opts, "output-document", value)?,
                'o' => apply_long(&mut opts, "output-file", value)?,
                'P' => apply_long(&mut opts, "directory-prefix", value)?,
                'T' => apply_long(&mut opts, "timeout", value)?,
                't' => apply_long(&mut opts, "tries", value)?,
                'U' => apply_long(&mut opts, "user-agent", value)?,
                'i' => apply_long(&mut opts, "input-file", value)?,
                'e' | 'w' | 'Q' | 'B' => {}
                'r' | 'm' | 'p' | 'K' | 'H' | 'l' | 'k' | 'b' => {
                    return Err(err_usage(format!(
                        "-{c}: recursive/mirroring modes are not supported by nanocell wget"
                    )))
                }
                other => return Err(err_usage(format!("invalid option -- '{other}'"))),
            }
        }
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
    if let Some((scheme, _)) = raw.split_once("://") {
        return match scheme.to_ascii_lowercase().as_str() {
            "http" | "https" => Ok(raw.to_string()),
            other => Err(format!("Unsupported scheme '{other}'.")),
        };
    }
    Ok(format!("http://{raw}"))
}

/// Derive the local file name wget would use for `url`.
pub fn file_name_for_url(url: &str) -> String {
    let no_frag = url.split('#').next().unwrap_or(url);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let after_scheme = no_query.split_once("://").map(|x| x.1).unwrap_or(no_query);
    let path = after_scheme.split_once('/').map(|x| x.1).unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    let decoded = percent_decode(last);
    if decoded.is_empty() || decoded == "." || decoded == ".." || decoded.contains('/') {
        "index.html".to_string()
    } else {
        decoded
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Build the curl argument list for one URL.
pub fn curl_args(opts: &Opts, url: &str, out: Option<&Path>) -> Vec<String> {
    let mut a: Vec<String> = vec!["-q".into(), "-sS".into(), "-L".into(), "--fail".into()];
    a.push("--max-redirs".into());
    a.push(opts.max_redirect.clone().unwrap_or_else(|| "20".into()));
    a.push("-A".into());
    a.push(
        opts.user_agent
            .clone()
            .unwrap_or_else(|| format!("Wget/{WGET_VERSION}")),
    );
    if let Some(r) = &opts.referer {
        a.push("-e".into());
        a.push(r.clone());
    }
    for h in &opts.headers {
        a.push("-H".into());
        a.push(h.clone());
    }
    if let Some(user) = &opts.user {
        a.push("-u".into());
        a.push(match &opts.password {
            Some(p) => format!("{user}:{p}"),
            None => user.clone(),
        });
    }
    if opts.spider {
        a.push("-I".into());
    } else if let Some(file) = &opts.post_file {
        a.push("--data-binary".into());
        a.push(format!("@{file}"));
    } else if let Some(data) = &opts.post_data {
        a.push("--data-binary".into());
        a.push(data.clone());
    }
    if let Some(m) = &opts.method {
        if !opts.spider {
            a.push("-X".into());
            a.push(m.clone());
        }
    }
    if let Some(t) = opts.connect_timeout.as_ref().or(opts.timeout.as_ref()) {
        a.push("--connect-timeout".into());
        a.push(t.clone());
    }
    if opts.insecure {
        a.push("-k".into());
    }
    if opts.compressed {
        a.push("--compressed".into());
    }
    if let Some(c) = &opts.load_cookies {
        a.push("-b".into());
        a.push(c.clone());
    }
    if let Some(c) = &opts.save_cookies {
        a.push("-c".into());
        a.push(c.clone());
    }
    if opts.continue_download && out.is_some() {
        a.push("-C".into());
        a.push("-".into());
    }
    if opts.server_response {
        a.push("-D".into());
        a.push("/dev/stderr".into());
    }
    if let Some(path) = out {
        a.push("--create-dirs".into());
        a.push("-o".into());
        a.push(path.to_string_lossy().into_owned());
    }
    if opts.spider {
        a.push("--out-null".into());
    }
    a.push(url.to_string());
    a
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
        return format!("{url}:\nERROR {}.", with_reason(code));
    }
    format!("{url}: {msg}")
}

fn with_reason(code: &str) -> String {
    let reason = match code {
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "Not Found",
        "405" => "Method Not Allowed",
        "408" => "Request Timeout",
        "410" => "Gone",
        "429" => "Too Many Requests",
        "500" => "Internal Server Error",
        "502" => "Bad Gateway",
        "503" => "Service Unavailable",
        "504" => "Gateway Timeout",
        _ => "",
    };
    if reason.is_empty() {
        code.to_string()
    } else {
        format!("{code}: {reason}")
    }
}

fn unique_name(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    for n in 1..10_000u32 {
        let candidate = PathBuf::from(format!("{}.{n}", path.display()));
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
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
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut s);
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
            let _ = writeln!(stderr, "wget: -O FILE with multiple URLs is not supported (use -O -)");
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

        let target: Option<PathBuf> = if to_stdout || opts.spider {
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
                p = unique_name(&p);
            }
            Some(p)
        };

        if !opts.quiet {
            let _ = writeln!(stderr, "--  {url}");
            if let Some(p) = &target {
                let _ = writeln!(stderr, "Saving to: '{}'", p.display());
            }
        }

        let existed_before = target.as_ref().map(|p| p.exists()).unwrap_or(false);
        let mut code = 1;
        let mut err_text = String::new();
        for attempt in 1..=tries {
            let args = curl_args(&opts, &url, target.as_deref());
            let config = match parse_args(args) {
                Ok(c) => c,
                Err(e) => {
                    let _ = writeln!(stderr, "wget: {e}");
                    return 1;
                }
            };
            let mut errbuf: Vec<u8> = Vec::new();
            code = run_with_io(config, mk_transport(), stdout, &mut errbuf);
            err_text = String::from_utf8_lossy(&errbuf).into_owned();
            if code == 0 || !matches!(code, 28 | 52 | 56) || attempt == tries {
                break;
            }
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
                if !existed_before && std::fs::metadata(p).map(|m| m.len() == 0).unwrap_or(false) {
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
        assert_eq!(o.timeout.as_deref(), Some("5"));
        assert_eq!(o.urls, vec!["http://x/y"]);
    }

    #[test]
    fn long_options_with_equals_and_space() {
        let o = run_opts(&["--header=A: b", "--header", "C: d", "--post-data=x=1", "--no-clobber", "u"]);
        assert_eq!(o.headers, vec!["A: b", "C: d"]);
        assert_eq!(o.post_data.as_deref(), Some("x=1"));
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
        assert_eq!(normalize_url("example.com/x").unwrap(), "http://example.com/x");
        assert!(normalize_url("ftp://example.com/x").is_err());
    }

    #[test]
    fn curl_args_mapping() {
        let o = run_opts(&["--user=u", "--password=p", "--post-data=a=b", "-c", "--spider", "x"]);
        let a = curl_args(&o, "http://x", Some(Path::new("out")));
        let joined = a.join(" ");
        assert!(joined.contains("-u u:p"));
        assert!(joined.contains("-I"));
        assert!(joined.contains("-C -"));
        assert!(joined.ends_with("--out-null http://x") || joined.contains("-o out"));
    }

    #[test]
    fn exit_code_mapping() {
        assert_eq!(map_exit_code(22), 8);
        assert_eq!(map_exit_code(7), 4);
        assert_eq!(map_exit_code(23), 3);
        assert_eq!(map_exit_code(60), 5);
        assert_eq!(map_exit_code(3), 1);
    }
}
