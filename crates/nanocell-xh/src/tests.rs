use std::cell::RefCell;

use super::*;

struct Mock {
    seen: RefCell<Vec<HttpRequest>>,
    responses: RefCell<Vec<HttpResponse>>,
}

impl Transport for Mock {
    fn send(&self, request: HttpRequest) -> nanocell_curl::Result<HttpResponse> {
        self.seen.borrow_mut().push(request);
        Ok(self.responses.borrow_mut().remove(0))
    }
}

fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
    let mut h = HeaderMap::new();
    for (k, v) in headers {
        h.append(*k, *v);
    }
    HttpResponse {
        http_version: "HTTP/1.1".into(),
        status,
        reason: if status == 200 { "OK".into() } else { "Other".into() },
        headers: h,
        body: body.as_bytes().to_vec(),
        remote_ip: None,
        local_ip: None,
        local_port: None,
        informational: vec![],
        newline: "\r\n",
    }
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
    seen: Vec<HttpRequest>,
}

fn go(prog: &str, argv: &[&str], stdin: &str, tty: bool, responses: Vec<HttpResponse>) -> Out {
    let mock = Mock { seen: RefCell::new(vec![]), responses: RefCell::new(responses) };
    let args: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut input = stdin.as_bytes();
    let mut env = Env { prog: prog.into(), stdin: &mut input, stdin_tty: false, stdout_tty: tty };
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = run(&args, &mut env, &mock, &mut o, &mut e);
    Out {
        code,
        stdout: String::from_utf8_lossy(&o).into(),
        stderr: String::from_utf8_lossy(&e).into(),
        seen: mock.seen.into_inner(),
    }
}

fn ok(body: &str) -> Vec<HttpResponse> {
    vec![resp(200, &[("Content-Type", "text/plain")], body)]
}

#[test]
fn get_with_query_and_header() {
    let r = go("http", &["GET", ":3000/path", "a==b", "X-Foo:bar"], "", false, ok("hi"));
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "hi");
    let q = &r.seen[0];
    assert_eq!(q.method, "GET");
    assert_eq!(q.url.effective(), "http://localhost:3000/path?a=b");
    assert_eq!(q.headers.get("x-foo"), Some("bar"));
    assert!(q.body.is_empty());
}

#[test]
fn post_json_default_with_data_items() {
    let r = go("xh", &["http://h/x", "name=Alice", "age:=30", "tags:=[1,2]"], "", false, ok(""));
    let q = &r.seen[0];
    assert_eq!(q.method, "POST");
    assert_eq!(String::from_utf8_lossy(&q.body), r#"{"name":"Alice","age":30,"tags":[1,2]}"#);
    assert_eq!(q.headers.get("content-type"), Some("application/json"));
    assert!(q.headers.get("accept").unwrap().starts_with("application/json"));
}

#[test]
fn explicit_method_and_form() {
    let r = go("xh", &["--form", "PUT", "h/x", "a=b c", "d=e&f"], "", false, ok(""));
    let q = &r.seen[0];
    assert_eq!(q.method, "PUT");
    assert_eq!(String::from_utf8_lossy(&q.body), "a=b+c&d=e%26f");
    assert!(q.headers.get("content-type").unwrap().starts_with("application/x-www-form-urlencoded"));
}

#[test]
fn https_prog_default_scheme_and_header_removal() {
    let r = go("/usr/bin/https", &["example.com/a", "Accept:", "User-Agent:me"], "", false, ok(""));
    let q = &r.seen[0];
    assert_eq!(q.url.scheme(), "https");
    assert!(!q.headers.contains("accept"));
    assert_eq!(q.headers.get("user-agent"), Some("me"));
}

#[test]
fn single_alpha_positional_is_url() {
    let r = go("http", &["localhost"], "", false, ok(""));
    assert_eq!(r.seen[0].url.host(), "localhost");
    assert_eq!(r.seen[0].method, "GET");
}

#[test]
fn pretty_prints_and_sorts_json() {
    let r = go("http", &["h/x"], "", false, vec![resp(200, &[("Content-Type", "application/json")], r#"{"b":1,"a":{"z":[1],"y":2}}"#)]);
    assert_eq!(r.stdout, "{\n    \"a\": {\n        \"y\": 2,\n        \"z\": [\n            1\n        ]\n    },\n    \"b\": 1\n}\n");
}

#[test]
fn verbose_prints_request_and_response() {
    let r = go("http", &["-v", "POST", "h/x", "k=v"], "", false, ok("done"));
    assert!(r.stdout.starts_with("POST /x HTTP/1.1\nHost: h\n"), "{}", r.stdout);
    assert!(r.stdout.contains("Content-Length: 9\n"));
    assert!(r.stdout.contains("\n\n{\n    \"k\": \"v\"\n}\n\nHTTP/1.1 200 OK\nContent-Type: text/plain\n\ndone"), "{}", r.stdout);
}

#[test]
fn headers_only_and_print() {
    let r = go("http", &["-h", "h/x"], "", false, ok("body"));
    assert_eq!(r.stdout, "HTTP/1.1 200 OK\nContent-Type: text/plain\n");
    let r = go("http", &["-p", "H", "h/x"], "", false, ok("body"));
    assert!(r.stdout.starts_with("GET /x HTTP/1.1\n"));
}

#[test]
fn follows_redirects_and_downgrades_post() {
    let rs = vec![resp(302, &[("Location", "/next")], ""), ok("final").remove(0)];
    let r = go("http", &["-F", "POST", "h/start", "a=b"], "", false, rs);
    assert_eq!(r.stdout, "final");
    assert_eq!(r.seen[1].method, "GET");
    assert_eq!(r.seen[1].url.path(), "/next");
    assert!(r.seen[1].body.is_empty());
}

#[test]
fn too_many_redirects() {
    let rs = vec![resp(302, &[("Location", "/a")], ""), resp(302, &[("Location", "/a")], "")];
    let r = go("http", &["-F", "--max-redirects", "1", "h/"], "", false, rs);
    assert_eq!(r.code, 6);
    assert!(r.stderr.contains("error"));
}

#[test]
fn check_status_codes() {
    let r = go("http", &["--check-status", "h/"], "", false, vec![resp(404, &[], "")]);
    assert_eq!(r.code, 4);
    let r = go("http", &["--check-status", "h/"], "", false, vec![resp(503, &[], "")]);
    assert_eq!(r.code, 5);
}

#[test]
fn basic_and_bearer_auth() {
    let r = go("http", &["-a", "u:p", "h/"], "", false, ok(""));
    assert_eq!(r.seen[0].headers.get("authorization"), Some("Basic dTpw"));
    let r = go("http", &["--bearer", "tok", "h/"], "", false, ok(""));
    assert_eq!(r.seen[0].headers.get("authorization"), Some("Bearer tok"));
}

#[test]
fn stdin_body_and_ignore_stdin() {
    let r = go("http", &["h/"], "{\"x\":1}", false, ok(""));
    assert_eq!(r.seen[0].method, "POST");
    assert_eq!(r.seen[0].body.as_ref(), b"{\"x\":1}");
    let r = go("http", &["--ignore-stdin", "h/"], "{\"x\":1}", false, ok(""));
    assert_eq!(r.seen[0].method, "GET");
}

#[test]
fn file_items_and_escapes() {
    let dir = std::env::temp_dir().join(format!("xh-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("v.txt");
    std::fs::write(&p, "from file").unwrap();
    let arg = format!("note=@{}", p.display());
    let r = go("http", &["h/", &arg, r"a\=b=c"], "", false, ok(""));
    assert_eq!(String::from_utf8_lossy(&r.seen[0].body), r#"{"note":"from file","a=b":"c"}"#);
    let up = format!("f@{}", p.display());
    let r = go("http", &["h/", &up, "x=y"], "", false, ok(""));
    let body = String::from_utf8_lossy(&r.seen[0].body).to_string();
    assert!(body.contains("filename=\"v.txt\"") && body.contains("from file") && body.contains("name=\"x\""));
    assert!(r.seen[0].headers.get("content-type").unwrap().starts_with("multipart/form-data; boundary="));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn unsupported_and_bad_input_error_clearly() {
    let r = go("http", &["--session=x", "h/"], "", false, vec![]);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("not supported"), "{}", r.stderr);
    let r = go("http", &["--bogus", "h/"], "", false, vec![]);
    assert!(r.stderr.contains("unknown option"));
    let r = go("http", &["h/", "nonsense"], "", false, vec![]);
    assert!(r.stderr.contains("invalid request item"));
    let r = go("http", &["--form", "h/", "a:=1"], "", false, vec![]);
    assert!(r.stderr.contains("--form"));
}

#[test]
fn offline_does_not_send() {
    let r = go("http", &["--offline", "h/x", "a=1"], "", false, vec![]);
    assert!(r.seen.is_empty());
    assert!(r.stdout.starts_with("POST /x HTTP/1.1"));
}

#[test]
fn gzip_response_is_decoded() {
    use std::io::Write as _;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"zipped").unwrap();
    let mut rsp = resp(200, &[("Content-Encoding", "gzip")], "");
    rsp.body = enc.finish().unwrap();
    let r = go("http", &["h/"], "", false, vec![rsp]);
    assert_eq!(r.stdout, "zipped");
}

#[test]
fn item_splitting() {
    assert_eq!(parse_item("a:=@f").unwrap(), Item::RawFile("a".into(), "f".into()));
    assert_eq!(parse_item("A:").unwrap(), Item::Header("A".into(), None));
    assert_eq!(parse_item("A;").unwrap(), Item::Header("A".into(), Some(String::new())));
    assert_eq!(parse_item("u==v=w").unwrap(), Item::Query("u".into(), "v=w".into()));
    assert_eq!(parse_item("H:http://x").unwrap(), Item::Header("H".into(), Some("http://x".into())));
}

#[test]
fn download_name_sanitizes_and_parses_content_disposition_safely() {
    let u = Url::parse("http://example.com/fallback.bin").unwrap();
    let r = resp(200, &[("Content-Disposition", r#"attachment; otherfilename="evil.txt"; FILENAME="good.txt""#)], "");
    assert_eq!(download_name(&u, &r), "good.txt");

    let r = resp(200, &[("Content-Disposition", r#"attachment; filename="..\..\win.exe""#)], "");
    assert_eq!(download_name(&u, &r), "win.exe");

    let r = resp(200, &[("Content-Disposition", r#"attachment; filename="..""#)], "");
    assert_eq!(download_name(&u, &r), "fallback.bin");

    let r = resp(200, &[("Content-Disposition", r#"attachment; filename=".""#)], "");
    assert_eq!(download_name(&u, &r), "fallback.bin");
}

#[test]
fn rejects_crlf_in_headers_and_auth() {
    let r = go("xh", &["http://h/", "X-Test:ok\r\nEvil:1"], "", false, vec![]);
    assert_ne!(r.code, 0);
    let r = go("xh", &["--bearer", "tok\r\nEvil:1", "http://h/"], "", false, vec![]);
    assert_ne!(r.code, 0);
    let r = go("xh", &["-A", "bearer", "-a", "tok\nEvil:1", "http://h/"], "", false, vec![]);
    assert_ne!(r.code, 0);
}

#[test]
fn single_label_hostname_with_items_is_not_misclassified_as_method() {
    let r = go("xh", &["localhost", "foo=bar"], "", false, ok("ok"));
    assert_eq!(r.code, 0);
    assert_eq!(r.seen[0].method, "POST");
    assert_eq!(r.seen[0].url.host(), "localhost");
    assert_eq!(String::from_utf8_lossy(&r.seen[0].body), r#"{"foo":"bar"}"#);

    let r = go("xh", &["localhost", "X-Tok:1"], "", false, ok("ok"));
    assert_eq!(r.code, 0);
    assert_eq!(r.seen[0].method, "GET");
    assert_eq!(r.seen[0].url.host(), "localhost");
    assert_eq!(r.seen[0].headers.get("x-tok"), Some("1"));
}

#[test]
fn quiet_still_writes_output_and_download_files() {
    let dir = std::env::temp_dir().join(format!("xh-quiet-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let out_path = dir.join("out.txt");
    let r = go("xh", &["-q", "-o", out_path.to_str().unwrap(), "http://h/x"], "", false, ok("saved-out"));
    assert_eq!(r.code, 0);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.is_empty());
    assert_eq!(std::fs::read_to_string(&out_path).unwrap(), "saved-out");

    let dl_path = dir.join("dl.bin");
    let r = go("xh", &["-q", "-d", "-o", dl_path.to_str().unwrap(), "http://h/x"], "", false, ok("saved-dl"));
    assert_eq!(r.code, 0);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.is_empty());
    assert_eq!(std::fs::read_to_string(&dl_path).unwrap(), "saved-dl");

    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn corrupt_gzip_propagates_error() {
    let rsp = resp(200, &[("Content-Encoding", "gzip")], "not valid gzip");
    let r = go("xh", &["http://h/"], "", false, vec![rsp]);
    assert_ne!(r.code, 0);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.contains("failed to decode"));
}
