//! Extra unit tests that exercise public surfaces and error paths without
//! starting a real socket. The curl test-suite harness lives in `tests/`.

use std::sync::{Arc, Mutex};

use crate::client::Client;
use crate::error::{format_error, CurlError};
use crate::options::{parse_args, FailMode, HeaderAction, HttpVersion, OutputTarget};
use crate::transport::{HttpRequest, HttpResponse, Transport};
use crate::util::HeaderMap;
use crate::writeout::{render, WriteOutContext};

#[derive(Clone, Default)]
struct MockTransport {
    responses: Arc<Mutex<Vec<Result<HttpResponse, CurlError>>>>,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl MockTransport {
    fn new(responses: Vec<Result<HttpResponse, CurlError>>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses)),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Transport for MockTransport {
    fn send(&self, request: HttpRequest) -> crate::error::Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            return Err(CurlError::EmptyReply);
        }
        responses.remove(0)
    }
}

fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(*name, *value);
    }
    HttpResponse {
        http_version: "HTTP/1.1".to_string(),
        status,
        reason: if status == 200 { "OK" } else { "Error" }.to_string(),
        headers: map,
        body: body.as_bytes().to_vec(),
        remote_ip: Some("127.0.0.1".to_string()),
        local_ip: None,
        local_port: None,
        informational: Vec::new(),
        newline: "\r\n",
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
    transport: MockTransport,
}

fn run(args: &[&str], responses: Vec<Result<HttpResponse, CurlError>>) -> Run {
    let config = parse_args(args.iter().copied()).unwrap();
    let transport = MockTransport::new(responses);
    let mut client = Client::new(config, transport.clone());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = match client.run(&mut out, &mut err) {
        Ok(()) => 0,
        Err(e) => e.exit_code(),
    };
    Run {
        code,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
        transport,
    }
}

#[test]
fn every_error_has_an_exit_code_and_message() {
    let errors = vec![
        CurlError::UnsupportedProtocol("ftp".into()),
        CurlError::Usage("bad".into()),
        CurlError::MalformedUrl("bad".into()),
        CurlError::Resolve("host".into()),
        CurlError::Connect("refused".into()),
        CurlError::WeirdReply("weird".into()),
        CurlError::HttpError(404),
        CurlError::Write("disk".into()),
        CurlError::Read("disk".into()),
        CurlError::Timeout("slow".into()),
        CurlError::Tls("cert".into()),
        CurlError::TooManyRedirects(50),
        CurlError::EmptyReply,
        CurlError::Send("broken".into()),
        CurlError::Recv("broken".into()),
        CurlError::BadEncoding("gzip".into()),
        CurlError::FileSize(10),
        CurlError::UnsupportedFeature("nope".into()),
    ];
    let codes: Vec<i32> = errors.iter().map(CurlError::exit_code).collect();
    assert_eq!(
        codes,
        vec![1, 2, 3, 6, 7, 8, 22, 23, 26, 28, 60, 47, 52, 55, 56, 61, 63, 2]
    );
    for error in &errors {
        let rendered = format_error(error);
        assert!(rendered.starts_with("curl: ("));
        assert!(rendered.ends_with('\n'));
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn writeout_covers_every_known_variable() {
    let ctx = WriteOutContext {
        http_code: 200,
        url_effective: "http://x/y".into(),
        url: "http://x/y".into(),
        method: "GET".into(),
        scheme: "http".into(),
        size_download: 10,
        size_upload: 2,
        size_header: 20,
        time_total: std::time::Duration::from_millis(1),
        num_redirects: 1,
        num_connects: 2,
        num_headers: 3,
        remote_ip: "127.0.0.1".into(),
        remote_port: 80,
        local_ip: "127.0.0.1".into(),
        local_port: 1234,
        content_type: "text/plain".into(),
        filename_effective: "out".into(),
        redirect_url: "http://x/z".into(),
        http_version: "1.1".into(),
        exitcode: 0,
        errormsg: String::new(),
        urlnum: 0,
        referer: "http://ref".into(),
        header_json: "[]".into(),
    };
    let template = concat!(
        "%{http_code} %{response_code} %{url_effective} %{url} %{method} %{scheme} ",
        "%{size_download} %{size_upload} %{size_header} %{size_delivered} ",
        "%{time_total} %{time_connect} %{time_pretransfer} %{time_starttransfer} ",
        "%{time_posttransfer} %{num_redirects} %{num_connects} %{num_headers} ",
        "%{remote_ip} %{remote_port} %{local_ip} %{local_port} ",
        "%{content_type} %{filename_effective} %{redirect_url} %{http_version} ",
        "%{exitcode} %{errormsg} %{urlnum} %{referer} ",
        "%{header_json}"
    );
    let out = render(template, &ctx).unwrap();
    assert!(out.starts_with("200 200 http://x/y http://x/y GET http"));
    assert!(out.contains("10 2 20 10"));
    assert!(out.contains("127.0.0.1 80 127.0.0.1 1234"));
    assert!(out.contains("text/plain out http://x/z 1.1 0"));
    assert!(out.contains("http://ref []"));
}

#[test]
fn parses_remaining_valid_long_options() {
    let cfg = parse_args([
        "--url",
        "http://a",
        "--request=POST",
        "--header",
        "X-A: 1",
        "--user",
        "u:p",
        "--user-agent",
        "ua",
        "--referer",
        "ref",
        "--cookie",
        "a=1",
        "--cookie-jar",
        "jar",
        "--output",
        "out",
        "--out-null",
        "--output-dir",
        "dir",
        "--remote-name-all",
        "--head",
        "--include",
        "--show-headers",
        "--location-trusted",
        "--max-redirs",
        "3",
        "--post301",
        "--post302",
        "--post303",
        "--fail-with-body",
        "--fail-early",
        "--write-out",
        "%{http_code}",
        "--verbose",
        "--silent",
        "--show-error",
        "--dump-header",
        "h",
        "--connect-timeout",
        "1",
        "--max-time=2",
        "--max-filesize",
        "3",
        "--range",
        "0-1",
        "--http1.0",
        "--http2",
        "--compressed",
        "--insecure",
        "--trace",
        "t",
        "--trace-ascii",
        "ta",
        "--trace-time",
        "--stderr",
        "e",
        "--url-query",
        "x=1",
        "--path-as-is",
        "--globoff",
        "--no-buffer",
        "--no-clobber",
        "--no-styled-output",
        "--xattr",
        "--expect100-timeout",
        "1",
        "--remove-on-error",
        "--proto-default",
        "http",
        "--no-progress-meter",
        "--no-keepalive",
        "--tcp-nodelay",
        "--progress-bar",
        "--basic",
        "--no-basic",
        "--disable",
        "--ipv4",
        "--ipv6",
        "--http0.9",
        "--url",
        "http://b",
    ])
    .unwrap();
    assert_eq!(cfg.urls, vec!["http://a", "http://b"]);
    assert_eq!(cfg.method.as_deref(), Some("POST"));
    assert!(cfg.head && cfg.include && cfg.show_headers);
    assert!(cfg.location && cfg.location_trusted);
    assert_eq!(cfg.max_redirs, Some(3));
    assert!(cfg.post301 && cfg.post302 && cfg.post303);
    assert_eq!(cfg.fail, FailMode::FailWithBody);
    assert!(cfg.fail_early);
    assert!(cfg.verbose && cfg.silent && cfg.show_error);
    assert_eq!(cfg.http_version, HttpVersion::Http11);
    assert!(cfg.compressed && cfg.insecure);
    assert!(cfg.json == false);
    assert!(cfg.no_basic);
    assert!(cfg.outputs.contains(&OutputTarget::File("out".into())));
    assert!(cfg.outputs.contains(&OutputTarget::Null));
    assert_eq!(cfg.headers, vec![HeaderAction::Set("X-A".into(), "1".into())]);
}

#[test]
fn rejects_bad_option_values() {
    assert!(parse_args(["--max-redirs", "x"]).is_err());
    assert!(parse_args(["--connect-timeout", "x"]).is_err());
    assert!(parse_args(["--max-time", "x"]).is_err());
    assert!(parse_args(["--max-filesize", "x"]).is_err());
    assert!(parse_args(["-H", ": x"]).is_err());
    assert!(parse_args(["-H", "X:" ]).is_ok());
    assert!(parse_args(["--unknown"]).is_err());
    assert!(parse_args(["-Z"]).is_err());
    assert!(parse_args(["-K", "file"]).is_err());
    assert!(parse_args(["-x", "proxy"]).is_err());
}

#[test]
fn output_files_remote_names_and_dump_headers() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("body.txt");
    let headers = dir.path().join("headers.txt");
    let args = [
        "-o",
        out.to_str().unwrap(),
        "-D",
        headers.to_str().unwrap(),
        "http://example.com/file",
    ];
    let result = run(&args, vec![Ok(resp(200, &[("X-Test", "yes")], "body"))]);
    assert_eq!(result.code, 0);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "body");
    assert!(std::fs::read_to_string(&headers)
        .unwrap()
        .contains("X-Test: yes"));

    let result = run(
        &[
            "-O",
            "--output-dir",
            dir.path().to_str().unwrap(),
            "http://example.com/remote.txt",
        ],
        vec![Ok(resp(200, &[], "remote"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("remote.txt")).unwrap(),
        "remote"
    );

    let result = run(
        &["--out-null", "http://example.com/x"],
        vec![Ok(resp(200, &[], "discarded"))],
    );
    assert_eq!(result.code, 0);
    assert!(result.stdout.is_empty());
}

#[test]
fn cookie_jar_and_verbose_and_trace_files() {
    let dir = tempfile::tempdir().unwrap();
    let jar = dir.path().join("jar.txt");
    let trace = dir.path().join("trace.txt");
    let args = [
        "-c",
        jar.to_str().unwrap(),
        "--trace-ascii",
        trace.to_str().unwrap(),
        "-v",
        "http://example.com/x",
    ];
    let result = run(
        &args,
        vec![Ok(resp(200, &[("Set-Cookie", "sid=abc; Path=/")], "ok"))],
    );
    assert_eq!(result.code, 0);
    assert!(result.stderr.contains("> GET /x HTTP/1.1"));
    assert!(result.stderr.contains("< HTTP/1.1 200 OK"));
    let trace = std::fs::read_to_string(&trace).unwrap();
    assert!(trace.contains("Send header"));
    assert!(trace.contains("Recv header"));
    let jar = std::fs::read_to_string(&jar).unwrap();
    assert!(jar.contains("sid\tabc"));
}

#[test]
fn urlencoded_and_json_bodies() {
    let result = run(
        &[
            "--data-urlencode",
            "name=hello world",
            "http://example.com/x",
        ],
        vec![Ok(resp(200, &[], ""))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(result.transport.requests()[0].body.as_ref(), b"name=hello+world");

    let result = run(
        &["--json", "{\"a\":1}", "http://example.com/x"],
        vec![Ok(resp(200, &[], ""))],
    );
    let req = result.transport.requests()[0].clone();
    assert_eq!(req.body.as_ref(), b"{\"a\":1}");
    assert_eq!(req.headers.get("content-type"), Some("application/json"));
    assert_eq!(req.headers.get("accept"), Some("application/json"));
}

#[test]
fn userinfo_auth_and_custom_header_removal() {
    let result = run(
        &[
            "-H",
            "Accept:",
            "-H",
            "X-Empty;",
            "http://user:pass@example.com/x",
        ],
        vec![Ok(resp(200, &[], ""))],
    );
    let req = result.transport.requests()[0].clone();
    assert_eq!(
        req.headers.get("authorization"),
        Some("Basic dXNlcjpwYXNz")
    );
    assert_eq!(req.headers.get("accept"), None);
    assert_eq!(req.headers.get("x-empty"), Some(""));
}

#[test]
fn redirects_307_and_cross_host_auth() {
    let result = run(
        &[
            "-L",
            "-u",
            "user:pass",
            "http://example.com/start",
        ],
        vec![
            Ok(resp(307, &[("Location", "http://other.example/next")], "")),
            Ok(resp(200, &[], "done")),
        ],
    );
    assert_eq!(result.code, 0);
    assert_eq!(result.stdout, "done");
    let requests = result.transport.requests();
    assert_eq!(requests[0].headers.get("authorization"), Some("Basic dXNlcjpwYXNz"));
    assert_eq!(requests[1].headers.get("authorization"), None);
}

#[test]
fn transport_errors_are_returned_without_a_response() {
    let result = run(
        &["-sS", "http://example.com/x"],
        vec![Err(CurlError::Connect("refused".to_string()))],
    );
    assert_eq!(result.code, 7);
    assert!(result.stderr.contains("Failed to connect"));
}

#[test]
fn multiple_urls_concatenate_stdout() {
    let result = run(
        &["http://example.com/a", "http://example.com/b"],
        vec![Ok(resp(200, &[], "a")), Ok(resp(200, &[], "b"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(result.stdout, "ab");
}

#[test]
fn fail_early_stops_after_first_error() {
    let result = run(
        &[
            "--fail-early",
            "http://example.com/a",
            "http://example.com/b",
        ],
        vec![Err(CurlError::EmptyReply)],
    );
    assert_eq!(result.code, 52);
    assert_eq!(result.transport.requests().len(), 1);
}

#[test]
fn deflate_body_is_decoded() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"deflated").unwrap();
    let compressed = encoder.finish().unwrap();
    let mut response = resp(200, &[("Content-Encoding", "deflate")], "");
    response.body = compressed;
    let result = run(
        &["--compressed", "http://example.com/x"],
        vec![Ok(response)],
    );
    assert_eq!(result.code, 0);
    assert_eq!(result.stdout, "deflated");
}

#[test]
fn bad_gzip_is_a_bad_encoding_error() {
    let result = run(
        &["--compressed", "http://example.com/x"],
        vec![Ok(resp(200, &[("Content-Encoding", "gzip")], "not gzip"))],
    );
    assert_eq!(result.code, 61);
}

#[test]
fn output_write_errors_are_reported() {
    let result = run(
        &["-o", "/definitely/not/writable/out", "http://example.com/x"],
        vec![Ok(resp(200, &[], "body"))],
    );
    assert_eq!(result.code, 23);
}

#[test]
fn http_error_with_verbose_still_reports() {
    let result = run(
        &["-f", "-v", "http://example.com/x"],
        vec![Ok(resp(404, &[], "missing"))],
    );
    assert_eq!(result.code, 22);
    assert!(result.stderr.contains("404"));
}

#[test]
fn write_out_is_emitted_for_transport_errors() {
    let result = run(
        &[
            "-sS",
            "-w",
            "%{exitcode} %{errormsg}",
            "http://example.com/x",
        ],
        vec![Err(CurlError::Timeout("slow".to_string()))],
    );
    assert_eq!(result.code, 28);
    assert!(result.stdout.starts_with("28 "));
    assert!(result.stdout.contains("timed out"));
}

#[test]
fn max_filesize_exits_63() {
    let result = run(
        &["--max-filesize", "2", "http://example.com/x"],
        vec![Ok(resp(200, &[], "too large"))],
    );
    assert_eq!(result.code, 63);
}

#[test]
fn explicit_method_survives_a_302() {
    let result = run(
        &["-L", "-X", "POST", "http://example.com/x"],
        vec![
            Ok(resp(302, &[("Location", "/next")], "")),
            Ok(resp(200, &[], "ok")),
        ],
    );
    assert_eq!(result.code, 0);
    let requests = result.transport.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[1].method, "POST");
}

#[test]
fn output_number_placeholder_is_expanded() {
    let dir = tempfile::tempdir().unwrap();
    let pattern = dir.path().join("out-#1.txt");
    let result = run(
        &[
            "-o",
            pattern.to_str().unwrap(),
            "http://example.com/a",
            "http://example.com/b",
        ],
        vec![Ok(resp(200, &[], "a")), Ok(resp(200, &[], "b"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("out-1.txt")).unwrap(),
        "a"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("out-2.txt")).unwrap(),
        "b"
    );
}

#[test]
fn dump_headers_includes_redirect_hops() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("headers.txt");
    let result = run(
        &[
            "-L",
            "-D",
            path.to_str().unwrap(),
            "http://example.com/x",
        ],
        vec![
            Ok(resp(302, &[("Location", "/next"), ("X-Hop", "one")], "")),
            Ok(resp(200, &[("X-Hop", "two")], "done")),
        ],
    );
    assert_eq!(result.code, 0);
    let headers = std::fs::read_to_string(&path).unwrap();
    assert!(headers.contains("X-Hop: one"));
    assert!(headers.contains("X-Hop: two"));
}

#[test]
fn status_without_reason_has_no_trailing_space() {
    let result = run(
        &["-i", "http://example.com/x"],
        vec![Ok(HttpResponse {
            http_version: "HTTP/1.1".into(),
            status: 200,
            reason: String::new(),
            headers: HeaderMap::new(),
            body: b"body".to_vec(),
            remote_ip: None,
            local_ip: None,
            local_port: None,
            informational: Vec::new(),
            newline: "\r\n",
        })],
    );
    assert_eq!(result.code, 0);
    assert!(result.stdout.starts_with("HTTP/1.1 200\r\n\r\nbody"));
}

#[test]
fn remote_name_rejects_traversal_and_stays_in_output_dir() {
    let dir = tempfile::tempdir().unwrap();
    let result = run(
        &[
            "-O",
            "--output-dir",
            dir.path().to_str().unwrap(),
            "http://example.com/%2e%2e%2fescaped.txt",
        ],
        vec![Ok(resp(200, &[], "safe"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("curl_response")).unwrap(),
        "safe"
    );
    assert!(!dir.path().parent().unwrap().join("escaped.txt").exists());
}

#[test]
fn resume_download_appends_on_206_and_allows_200_for_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.bin");

    // Nonexistent file: -C - sends no Range header and accepts 200 OK.
    let result = run(
        &["-C", "-", "-o", path.to_str().unwrap(), "http://example.com/f"],
        vec![Ok(resp(200, &[], "hello"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(result.transport.requests()[0].headers.get("range"), None);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello");

    // Existing file: -C - sends Range: bytes=5- and appends 206 body without truncating.
    let result = run(
        &["-C", "-", "-o", path.to_str().unwrap(), "http://example.com/f"],
        vec![Ok(resp(206, &[], " world"))],
    );
    assert_eq!(result.code, 0);
    assert_eq!(
        result.transport.requests()[0].headers.get("range"),
        Some("bytes=5-")
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello world");
}
