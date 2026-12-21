//! Built-in Python HTTP libraries (`urllib`, `urllib3`, `requests`) for L2 `monty.wasm`,
//! backed by WASI 0.3 `wasi:http/client` (enforcing the host engine's `NetworkPolicy`).

use std::collections::HashSet;
use std::io::Read;
use std::pin::pin;
use std::task::Poll;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use monty_types::{ExtFunctionResult, ModuleFile, MontyObject, MontyUuid};
use serde::Deserialize;

mod bindings {
    wit_bindgen::generate!({
        path: "../../../crates/nanocell-curl/wit",
        world: "curl",
        generate_all,
    });
}

use bindings::wasi::http::client;
use bindings::wasi::http::types::{
    ErrorCode, Fields, Method, Request, RequestOptions, Response, Scheme,
};

const HTTP_BRIDGE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_48545450_4d4f4402);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_REDIRECTS: u32 = 20;

/// Resolve a built-in Python HTTP module (reusing the exact shared `.py` files from `nanocell-core`).
pub fn resolve_builtin_py_http_module(module: &str) -> Option<ExtFunctionResult> {
    if module == "_nanocell_http" {
        let m = MontyObject::module(
            "_nanocell_http",
            HTTP_BRIDGE_UUID,
            [(
                MontyObject::string("request"),
                MontyObject::function("_nanocell_http_request", None),
            )],
        );
        return Some(m.into());
    }
    let (path, source) = match module {
        "urllib" => (
            "/__nanocell_stdlib__/urllib/__init__.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib/__init__.py"),
        ),
        "urllib.parse" => (
            "/__nanocell_stdlib__/urllib/parse.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib/parse.py"),
        ),
        "urllib.error" => (
            "/__nanocell_stdlib__/urllib/error.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib/error.py"),
        ),
        "urllib.request" => (
            "/__nanocell_stdlib__/urllib/request.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib/request.py"),
        ),
        "urllib3" => (
            "/__nanocell_stdlib__/urllib3/__init__.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib3/__init__.py"),
        ),
        "urllib3.exceptions" => (
            "/__nanocell_stdlib__/urllib3/exceptions.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib3/exceptions.py"),
        ),
        "urllib3.response" => (
            "/__nanocell_stdlib__/urllib3/response.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib3/response.py"),
        ),
        "urllib3.poolmanager" => (
            "/__nanocell_stdlib__/urllib3/poolmanager.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/urllib3/poolmanager.py"),
        ),
        "requests" => (
            "/__nanocell_stdlib__/requests/__init__.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/requests/__init__.py"),
        ),
        "requests.exceptions" => (
            "/__nanocell_stdlib__/requests/exceptions.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/requests/exceptions.py"),
        ),
        "requests.auth" => (
            "/__nanocell_stdlib__/requests/auth.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/requests/auth.py"),
        ),
        "requests.models" => (
            "/__nanocell_stdlib__/requests/models.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/requests/models.py"),
        ),
        "requests.sessions" => (
            "/__nanocell_stdlib__/requests/sessions.py",
            include_str!("../../../../crates/nanocell-core/src/py_http/requests/sessions.py"),
        ),
        _ => return None,
    };
    Some(ExtFunctionResult::ModuleFile(ModuleFile {
        path: path.to_string(),
        source: source.to_string(),
    }))
}

#[derive(Deserialize)]
struct PyHttpRequestMeta {
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    timeout_ms: Option<u64>,
    follow_redirects: Option<bool>,
    max_redirects: Option<u32>,
    decompress: Option<bool>,
}

struct ParsedUrl {
    scheme: String,
    authority: String,
    path_and_query: String,
    origin: (String, String, u16),
}

fn strip_fragment(raw: &str) -> &str {
    match raw.find('#') {
        Some(idx) => &raw[..idx],
        None => raw,
    }
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, (&'static str, String)> {
    let cleaned = strip_fragment(raw.trim());
    let (scheme, rest) = if let Some(r) = cleaned.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = cleaned.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err((
            "invalid_url",
            format!("Unsupported or invalid URL: '{cleaned}'"),
        ));
    };

    let (authority, path_and_query) = match rest.find(|c| c == '/' || c == '?') {
        Some(idx) => {
            let auth = &rest[..idx];
            let pq = &rest[idx..];
            let normalized_pq = if pq.starts_with('?') {
                format!("/{pq}")
            } else {
                pq.to_string()
            };
            (auth.to_string(), normalized_pq)
        }
        None => (rest.to_string(), "/".to_string()),
    };
    if authority.is_empty() {
        return Err(("invalid_url", format!("URL missing host: '{cleaned}'")));
    }

    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(&authority);
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let h = host_port[..=end].to_ascii_lowercase();
            let p = host_port[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h, p)
        } else {
            (host_port.to_ascii_lowercase(), default_port)
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        (
            h.to_ascii_lowercase(),
            p_str.parse::<u16>().unwrap_or(default_port),
        )
    } else {
        (host_port.to_ascii_lowercase(), default_port)
    };

    Ok(ParsedUrl {
        origin: (scheme.clone(), host, port),
        scheme,
        authority,
        path_and_query,
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, (&'static str, String)> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(("protocol", "Empty redirect Location header".to_string()));
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(strip_fragment(loc).to_string());
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return Ok(format!("{}://{}", base.scheme, strip_fragment(rest)));
    }
    if loc.starts_with('/') {
        return Ok(format!(
            "{}://{}{}",
            base.scheme,
            base.authority,
            strip_fragment(loc)
        ));
    }
    let base_path = base
        .path_and_query
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(&base.path_and_query);
    if loc.starts_with('?') {
        return Ok(format!(
            "{}://{}{}{}",
            base.scheme,
            base.authority,
            base_path,
            strip_fragment(loc)
        ));
    }
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let clean_loc = strip_fragment(loc);
    let (rel_path, query) = match clean_loc.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (clean_loc, None),
    };
    let combined = format!("{dir}{rel_path}");
    let mut segs: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut joined = format!("/{}", segs.join("/"));
    if (rel_path.ends_with('/') || rel_path.ends_with("/.") || rel_path.ends_with("/.."))
        && joined != "/"
    {
        joined.push('/');
    }
    if let Some(q) = query {
        Ok(format!("{}://{}{}?{}", base.scheme, base.authority, joined, q))
    } else {
        Ok(format!("{}://{}{}", base.scheme, base.authority, joined))
    }
}

fn is_forbidden(name: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        "host",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "trailer",
        "te",
    ];
    FORBIDDEN.iter().any(|c| name.eq_ignore_ascii_case(c))
}

fn method_of(method: &str) -> Method {
    match method {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "DELETE" => Method::Delete,
        "CONNECT" => Method::Connect,
        "OPTIONS" => Method::Options,
        "TRACE" => Method::Trace,
        "PATCH" => Method::Patch,
        other => Method::Other(other.to_string()),
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn map_wasi_error(err: ErrorCode, url: &str) -> (&'static str, String) {
    use ErrorCode::*;
    match &err {
        HttpRequestDenied | DestinationIpProhibited => (
            "policy_denied",
            format!("Network request to '{url}' blocked by network policy ({err:?})"),
        ),
        DnsTimeout | ConnectionTimeout | ConnectionReadTimeout | ConnectionWriteTimeout
        | HttpResponseTimeout => (
            "timeout",
            format!("Request to '{url}' timed out ({err:?})"),
        ),
        HttpRequestUriInvalid | HttpRequestUriTooLong => {
            ("invalid_url", format!("Invalid URL '{url}' ({err:?})"))
        }
        DnsError(_) | DestinationNotFound | ConnectionRefused | DestinationUnavailable
        | DestinationIpUnroutable | TlsProtocolError | TlsCertificateError
        | TlsAlertReceived(_) => (
            "connection",
            format!("Connection error for '{url}': {err:?}"),
        ),
        _ => ("protocol", format!("HTTP error for '{url}': {err:?}")),
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, (&'static str, String)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| ("protocol", format!("Failed to decompress response body: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err((
                "body_too_large",
                format!("Decompressed HTTP response exceeded {limit} bytes"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn decompress_if_needed(
    encoding: Option<&str>,
    raw: Vec<u8>,
) -> Result<(Vec<u8>, bool), (&'static str, String)> {
    let Some(enc_raw) = encoding else {
        return Ok((raw, false));
    };
    let enc = enc_raw.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" || raw.is_empty() {
        return Ok((raw, false));
    }
    if enc == "gzip" || enc == "x-gzip" {
        return Ok((read_bounded(GzDecoder::new(&raw[..]), MAX_RESPONSE_BYTES)?, true));
    }
    if enc == "deflate" {
        if let Ok(d) = read_bounded(ZlibDecoder::new(&raw[..]), MAX_RESPONSE_BYTES) {
            return Ok((d, true));
        }
        return Ok((
            read_bounded(DeflateDecoder::new(&raw[..]), MAX_RESPONSE_BYTES)?,
            true,
        ));
    }
    Ok((raw, false))
}

async fn join2<A, B>(a: A, b: B) -> (A::Output, B::Output)
where
    A: std::future::Future,
    B: std::future::Future,
{
    let mut a = pin!(a);
    let mut b = pin!(b);
    let mut a_out = None;
    let mut b_out = None;
    std::future::poll_fn(|cx| {
        if a_out.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            a_out = Some(v);
        }
        if b_out.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            b_out = Some(v);
        }
        if a_out.is_some() && b_out.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (a_out.unwrap(), b_out.unwrap())
}

async fn send_single_hop(
    method: &str,
    url: &ParsedUrl,
    raw_url: &str,
    headers_in: &[(String, String)],
    body_in: &[u8],
    timeout_ms: Option<u64>,
    decompress: bool,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), (&'static str, String)> {
    let fields = Fields::new();
    let mut seen = HashSet::new();
    let mut has_ua = false;
    let mut has_accept = false;
    let mut has_accept_encoding = false;

    for (name, val) in headers_in {
        if is_forbidden(name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "user-agent" {
            has_ua = true;
        } else if lower == "accept" {
            has_accept = true;
        } else if lower == "accept-encoding" {
            has_accept_encoding = true;
        }
        if seen.insert(lower) {
            let _ = fields.set(name, &[val.as_bytes().to_vec()]);
        } else {
            let _ = fields.append(name, &val.as_bytes().to_vec());
        }
    }
    if !has_ua {
        let _ = fields.set("user-agent", &[b"nanocell-monty-http/0.3".to_vec()]);
    }
    if !has_accept {
        let _ = fields.set("accept", &[b"*/*".to_vec()]);
    }
    if decompress && !has_accept_encoding {
        let _ = fields.set("accept-encoding", &[b"gzip, deflate".to_vec()]);
    }
    if !body_in.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        let _ = fields.set("content-length", &[body_in.len().to_string().into_bytes()]);
    }

    let (body_writer, body_reader) = bindings::wit_stream::new::<u8>();
    let (body_opt, body_future) = if !body_in.is_empty() {
        (Some(body_reader), Some((body_writer, body_in.to_vec())))
    } else {
        drop(body_writer);
        drop(body_reader);
        (None, None)
    };
    let (trailer_writer, trailers) = bindings::wit_future::new(|| Ok(None));
    drop(trailer_writer);

    let options = timeout_ms.map(|ms| {
        let opts = RequestOptions::new();
        let nanos = ms.saturating_mul(1_000_000);
        let _ = opts.set_connect_timeout(Some(nanos));
        let _ = opts.set_first_byte_timeout(Some(nanos));
        opts
    });

    let (outgoing, transmission) = Request::new(fields, body_opt, trailers, options);
    outgoing
        .set_method(&method_of(method))
        .map_err(|_| ("protocol", format!("Invalid HTTP method '{method}'")))?;
    let scheme = if url.scheme == "https" {
        Scheme::Https
    } else {
        Scheme::Http
    };
    outgoing
        .set_scheme(Some(&scheme))
        .map_err(|_| ("invalid_url", format!("Invalid URL scheme for '{raw_url}'")))?;
    outgoing
        .set_authority(Some(&url.authority))
        .map_err(|_| ("invalid_url", format!("Invalid URL authority for '{raw_url}'")))?;
    outgoing
        .set_path_with_query(Some(&url.path_and_query))
        .map_err(|_| ("invalid_url", format!("Invalid URL path for '{raw_url}'")))?;
    drop(transmission);

    let write_body = async move {
        if let Some((mut writer, data)) = body_future {
            let _ = writer.write_all(data).await;
        }
    };
    let (response, ()) = join2(client::send(outgoing), write_body).await;
    let response = response.map_err(|e| map_wasi_error(e, raw_url))?;

    let status = response.get_status_code();
    let resp_headers: Vec<(String, String)> = response
        .get_headers()
        .copy_all()
        .into_iter()
        .map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
        .collect();

    let (body_result_writer, body_result) = bindings::wit_future::new(|| Ok(()));
    drop(body_result_writer);
    let (body_reader, trailers_reader) = Response::consume_body(response, body_result);
    let body = body_reader.collect().await;
    let _ = trailers_reader.await;

    if body.len() > MAX_RESPONSE_BYTES {
        return Err((
            "body_too_large",
            format!("HTTP response body from '{raw_url}' exceeded {MAX_RESPONSE_BYTES} bytes"),
        ));
    }

    Ok((status, resp_headers, body))
}

fn error_dict(kind: &str, message: String) -> MontyObject {
    MontyObject::dict([
        (MontyObject::string("ok"), MontyObject::bool(false)),
        (MontyObject::string("kind"), MontyObject::string(kind)),
        (MontyObject::string("message"), MontyObject::string(message)),
    ])
}

/// Execute `_nanocell_http_request(meta_json, body_bytes)` over WASI 0.3 `wasi:http/client`.
pub fn execute_py_http_request(meta_json: &str, body_bytes: Vec<u8>) -> MontyObject {
    let meta: PyHttpRequestMeta = match serde_json::from_str(meta_json) {
        Ok(m) => m,
        Err(e) => return error_dict("protocol", format!("Invalid HTTP request metadata: {e}")),
    };

    let mut current_method = meta
        .method
        .unwrap_or_else(|| "GET".to_string())
        .trim()
        .to_ascii_uppercase();
    let mut current_url = strip_fragment(meta.url.trim()).to_string();
    let mut current_headers = meta.headers;
    let mut current_body = body_bytes;
    let follow_redirects = meta.follow_redirects.unwrap_or(true);
    let max_redirects = meta.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS).min(50);
    let decompress = meta.decompress.unwrap_or(true);
    let mut redirects_followed: u32 = 0;

    loop {
        let parsed = match parse_http_url(&current_url) {
            Ok(p) => p,
            Err((k, m)) => return error_dict(k, m),
        };

        let (status, mut resp_headers, raw_body) = match wit_bindgen::block_on(send_single_hop(
            &current_method,
            &parsed,
            &current_url,
            &current_headers,
            &current_body,
            meta.timeout_ms,
            decompress,
        )) {
            Ok(v) => v,
            Err((k, m)) => return error_dict(k, m),
        };

        let location = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone());

        if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                if redirects_followed >= max_redirects {
                    return error_dict(
                        "too_many_redirects",
                        format!("Exceeded maximum redirects ({max_redirects})"),
                    );
                }
                let next_url = match resolve_redirect(&parsed, &loc) {
                    Ok(u) => u,
                    Err((k, m)) => return error_dict(k, m),
                };
                if let Ok(next_parsed) = parse_http_url(&next_url)
                    && next_parsed.origin != parsed.origin
                {
                    current_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("proxy-authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                    });
                }
                current_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("host"));
                if (status == 303 && current_method != "HEAD")
                    || (matches!(status, 301 | 302) && current_method == "POST")
                {
                    current_method = "GET".to_string();
                    current_body.clear();
                    current_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("content-length")
                            && !k.eq_ignore_ascii_case("content-type")
                    });
                }
                current_url = next_url;
                redirects_followed += 1;
                continue;
            }
        }

        let content_encoding = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| v.clone());

        let (final_body, was_decompressed) = if decompress && current_method != "HEAD" {
            match decompress_if_needed(content_encoding.as_deref(), raw_body) {
                Ok(v) => v,
                Err((k, m)) => return error_dict(k, m),
            }
        } else {
            (raw_body, false)
        };
        if was_decompressed {
            resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
        }

        let hdrs = MontyObject::list(resp_headers.into_iter().map(|(k, v)| {
            MontyObject::list([MontyObject::string(k), MontyObject::string(v)])
        }));
        return MontyObject::dict([
            (MontyObject::string("ok"), MontyObject::bool(true)),
            (MontyObject::string("status"), MontyObject::int(i64::from(status))),
            (
                MontyObject::string("status_text"),
                MontyObject::string(status_reason(status)),
            ),
            (MontyObject::string("url"), MontyObject::string(current_url)),
            (
                MontyObject::string("redirected"),
                MontyObject::bool(redirects_followed > 0),
            ),
            (MontyObject::string("headers"), hdrs),
            (MontyObject::string("body"), MontyObject::bytes(final_body)),
        ]);
    }
}
