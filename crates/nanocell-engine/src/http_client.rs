//! Shared policy-enforced HTTP/HTTPS client for Nanocell in-process runtimes (QuickJS & Monty).
//!
//! Reuses [`crate::net_policy::send_request_with_policy_tracked`] so every outbound hop
//! (including redirects) is subject to the exact same `NetworkPolicy`, DNS pinning,
//! IPv6 SSRF protection, proxy tunneling, and [`NetworkBlockTracker`] telemetry as WASI HTTP.

use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use wasmtime_wasi_http::{Error as HttpError, RequestOptions};

use crate::net_policy::{NetworkBlockTracker, NetworkPolicy, send_request_with_policy_tracked};

pub const DEFAULT_HTTP_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HTTP_RESPONSE_BYTES_CAP: usize = 64 * 1024 * 1024;
pub const DEFAULT_HTTP_MAX_REDIRECTS: u32 = 20;
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;

/// Outbound HTTP request descriptor passed from in-process JS/Python runtimes.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout_ms: Option<u64>,
    pub follow_redirects: bool,
    pub max_redirects: u32,
    pub max_response_bytes: usize,
    pub decompress: bool,
}

impl Default for HttpRequest {
    fn default() -> Self {
        Self {
            method: "GET".to_string(),
            url: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: Some(DEFAULT_HTTP_TIMEOUT_MS),
            follow_redirects: true,
            max_redirects: DEFAULT_HTTP_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            decompress: true,
        }
    }
}

/// Completed HTTP response returned to in-process runtimes.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub redirected: bool,
}

/// Structured HTTP client error kind so JS (`fetch`/`axios`) and Python (`requests`/`urllib3`/`urllib`)
/// can throw idiomatic exception types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpErrorKind {
    PolicyDenied,
    InvalidUrl,
    Timeout,
    Aborted,
    TooManyRedirects,
    BodyTooLarge,
    Connection,
    Protocol,
}

#[derive(Debug, Clone)]
pub struct HttpClientError {
    pub kind: HttpErrorKind,
    pub message: String,
}

impl HttpClientError {
    pub fn new(kind: HttpErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpClientError {}

fn map_wasi_http_error(err: HttpError, url: &str) -> HttpClientError {
    match err {
        HttpError::HttpRequestDenied => HttpClientError::new(
            HttpErrorKind::PolicyDenied,
            format!("Network request to '{url}' blocked by network policy"),
        ),
        HttpError::DestinationIpProhibited => HttpClientError::new(
            HttpErrorKind::PolicyDenied,
            format!("Destination IP for '{url}' is prohibited by network policy"),
        ),
        HttpError::ConnectionTimeout
        | HttpError::ConnectionReadTimeout
        | HttpError::ConnectionWriteTimeout
        | HttpError::HttpResponseTimeout => HttpClientError::new(
            HttpErrorKind::Timeout,
            format!("Request to '{url}' timed out"),
        ),
        HttpError::HttpRequestUriInvalid | HttpError::InvalidDnsNameError(_) => {
            HttpClientError::new(HttpErrorKind::InvalidUrl, format!("Invalid URL: '{url}'"))
        }
        HttpError::DnsError { rcode, info_code } => HttpClientError::new(
            HttpErrorKind::Connection,
            format!("DNS lookup failed for '{url}': rcode={rcode:?} info_code={info_code:?}"),
        ),
        HttpError::Connect(e) => HttpClientError::new(
            HttpErrorKind::Connection,
            format!("Failed to connect to '{url}': {e}"),
        ),
        HttpError::Tls(e) => HttpClientError::new(
            HttpErrorKind::Connection,
            format!("TLS handshake failed for '{url}': {e}"),
        ),
        other => HttpClientError::new(
            HttpErrorKind::Protocol,
            format!("HTTP error for '{url}': {other:?}"),
        ),
    }
}

fn origin_tuple(uri: &Uri) -> (String, String, u16) {
    let scheme = uri
        .scheme_str()
        .unwrap_or("http")
        .to_ascii_lowercase();
    let host = uri.host().unwrap_or("").to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    (scheme, host, port)
}

fn resolve_redirect_url(base: &Uri, location: &str) -> Result<String, HttpClientError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(HttpClientError::new(
            HttpErrorKind::Protocol,
            "Empty redirect Location header",
        ));
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    let scheme = base.scheme_str().unwrap_or("http");
    if let Some(rest) = loc.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    let authority = base
        .authority()
        .map(|a| a.as_str())
        .ok_or_else(|| HttpClientError::new(HttpErrorKind::InvalidUrl, "Base URI missing host"))?;
    if loc.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{loc}"));
    }
    if loc.starts_with('?') {
        let base_path = base.path();
        return Ok(format!("{scheme}://{authority}{base_path}{loc}"));
    }
    if loc.starts_with('#') {
        let pq = base.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Ok(format!("{scheme}://{authority}{pq}{loc}"));
    }
    let base_path = base.path();
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let (rel_path, query) = match loc.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (loc, None),
    };
    let combined = format!("{dir}{rel_path}");
    let mut segments: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let trailing_slash = rel_path.ends_with('/') || rel_path.ends_with("/.") || rel_path.ends_with("/..");
    let mut joined = format!("/{}", segments.join("/"));
    if trailing_slash && joined != "/" {
        joined.push('/');
    }
    if let Some(q) = query {
        Ok(format!("{scheme}://{authority}{joined}?{q}"))
    } else {
        Ok(format!("{scheme}://{authority}{joined}"))
    }
}

fn strip_fragment(raw: &str) -> &str {
    match raw.find('#') {
        Some(idx) => &raw[..idx],
        None => raw,
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, HttpClientError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            HttpClientError::new(
                HttpErrorKind::Protocol,
                format!("Failed to decompress HTTP response body: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(HttpClientError::new(
                HttpErrorKind::BodyTooLarge,
                format!("Decompressed HTTP response body exceeded limit of {limit} bytes"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn decompress_body_if_needed(
    encoding: Option<&str>,
    raw: Vec<u8>,
    limit: usize,
) -> Result<(Vec<u8>, bool), HttpClientError> {
    let Some(enc_raw) = encoding else {
        return Ok((raw, false));
    };
    let enc = enc_raw.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" || raw.is_empty() {
        return Ok((raw, false));
    }
    if enc == "gzip" || enc == "x-gzip" {
        let decoded = read_bounded(GzDecoder::new(&raw[..]), limit)?;
        return Ok((decoded, true));
    }
    if enc == "deflate" {
        if let Ok(decoded) = read_bounded(ZlibDecoder::new(&raw[..]), limit) {
            return Ok((decoded, true));
        }
        let decoded = read_bounded(DeflateDecoder::new(&raw[..]), limit)?;
        return Ok((decoded, true));
    }
    Ok((raw, false))
}

fn check_abort_and_deadline(
    abort_flag: Option<&AtomicBool>,
    deadline: Option<Instant>,
    url: &str,
) -> Result<Option<Duration>, HttpClientError> {
    if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(HttpClientError::new(
            HttpErrorKind::Aborted,
            "HTTP request aborted",
        ));
    }
    if let Some(dl) = deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(HttpClientError::new(
                HttpErrorKind::Timeout,
                format!("Request to '{url}' timed out"),
            ));
        }
        return Ok(Some(dl - now));
    }
    Ok(None)
}

/// Execute an outbound HTTP/HTTPS request enforcing `policy` on every hop.
pub async fn execute_http_request(
    policy: Arc<NetworkPolicy>,
    tracker: Option<Arc<NetworkBlockTracker>>,
    req: HttpRequest,
    abort_flag: Option<Arc<AtomicBool>>,
    outer_deadline: Option<Instant>,
) -> Result<HttpResponse, HttpClientError> {
    let mut current_url = strip_fragment(req.url.trim()).to_string();
    if current_url.is_empty() {
        return Err(HttpClientError::new(
            HttpErrorKind::InvalidUrl,
            "URL must not be empty",
        ));
    }

    let mut current_method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|e| HttpClientError::new(HttpErrorKind::Protocol, format!("Invalid HTTP method: {e}")))?;

    let mut current_headers = req.headers;
    let mut current_body = req.body;
    let max_body = req.max_response_bytes.clamp(1024, MAX_HTTP_RESPONSE_BYTES_CAP);
    let max_redirects = req.max_redirects.min(50);

    let req_deadline = req
        .timeout_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    let effective_deadline = match (req_deadline, outer_deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let mut redirects_followed: u32 = 0;

    loop {
        let remaining =
            check_abort_and_deadline(abort_flag.as_deref(), effective_deadline, &current_url)?;

        let uri: Uri = current_url.parse().map_err(|_| {
            HttpClientError::new(
                HttpErrorKind::InvalidUrl,
                format!("Invalid URL: '{current_url}'"),
            )
        })?;
        let scheme = uri.scheme_str().unwrap_or("");
        if scheme != "http" && scheme != "https" {
            return Err(HttpClientError::new(
                HttpErrorKind::InvalidUrl,
                format!("Unsupported URL scheme '{scheme}' (only http and https are supported)"),
            ));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| {
                HttpClientError::new(
                    HttpErrorKind::InvalidUrl,
                    format!("URL missing host: '{current_url}'"),
                )
            })?
            .as_str()
            .to_string();

        let mut builder = Request::builder()
            .method(current_method.clone())
            .uri(uri.clone());

        let mut has_host = false;
        let mut has_user_agent = false;
        let mut has_accept = false;
        let mut has_accept_encoding = false;
        let mut has_content_length = false;

        for (k, v) in &current_headers {
            let Ok(name) = HeaderName::from_bytes(k.trim().as_bytes()) else {
                continue;
            };
            let Ok(val) = HeaderValue::from_str(v.trim()) else {
                continue;
            };
            let lower = name.as_str();
            if lower == "host" {
                has_host = true;
            } else if lower == "user-agent" {
                has_user_agent = true;
            } else if lower == "accept" {
                has_accept = true;
            } else if lower == "accept-encoding" {
                has_accept_encoding = true;
            } else if lower == "content-length" {
                has_content_length = true;
            }
            builder = builder.header(name, val);
        }

        if !has_host {
            builder = builder.header(http::header::HOST, authority);
        }
        if !has_user_agent {
            builder = builder.header(http::header::USER_AGENT, "nanocell-http/0.3");
        }
        if !has_accept {
            builder = builder.header(http::header::ACCEPT, "*/*");
        }
        if req.decompress && !has_accept_encoding {
            builder = builder.header(http::header::ACCEPT_ENCODING, "gzip, deflate");
        }
        if !has_content_length
            && (!current_body.is_empty()
                || matches!(current_method, Method::POST | Method::PUT | Method::PATCH))
        {
            builder = builder.header(
                http::header::CONTENT_LENGTH,
                current_body.len().to_string(),
            );
        }

        let body = Full::new(Bytes::from(current_body.clone()))
            .map_err(|infallible| match infallible {})
            .boxed_unsync();
        let http_req = builder.body(body).map_err(|e| {
            HttpClientError::new(
                HttpErrorKind::Protocol,
                format!("Failed to build HTTP request: {e}"),
            )
        })?;

        let hop_timeout = remaining.unwrap_or(Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS));
        let req_opts = RequestOptions {
            connect_timeout: Some(hop_timeout),
            first_byte_timeout: Some(hop_timeout),
            between_bytes_timeout: Some(hop_timeout),
        };

        let send_fut = send_request_with_policy_tracked(
            Arc::clone(&policy),
            tracker.clone(),
            http_req,
            Some(req_opts),
        );

        let (res, io_fut) = match remaining {
            Some(dur) => tokio::time::timeout(dur, send_fut)
                .await
                .map_err(|_| {
                    HttpClientError::new(
                        HttpErrorKind::Timeout,
                        format!("Request to '{current_url}' timed out"),
                    )
                })?
                .map_err(|e| map_wasi_http_error(e, &current_url))?,
            None => send_fut
                .await
                .map_err(|e| map_wasi_http_error(e, &current_url))?,
        };

        let io_task = tokio::spawn(std::pin::Pin::from(io_fut));

        let status = res.status().as_u16();
        let status_text = res
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string();

        let mut resp_headers: Vec<(String, String)> = Vec::with_capacity(res.headers().len());
        let mut location_header: Option<String> = None;
        let mut content_encoding: Option<String> = None;

        for (k, v) in res.headers().iter() {
            let key = k.as_str().to_string();
            let val = v.to_str().unwrap_or("").to_string();
            if key.eq_ignore_ascii_case("location") && location_header.is_none() {
                location_header = Some(val.clone());
            }
            if key.eq_ignore_ascii_case("content-encoding") && content_encoding.is_none() {
                content_encoding = Some(val.clone());
            }
            resp_headers.push((key, val));
        }

        let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
        if is_redirect && req.follow_redirects {
            if let Some(loc) = location_header {
                io_task.abort();
                if redirects_followed >= max_redirects {
                    return Err(HttpClientError::new(
                        HttpErrorKind::TooManyRedirects,
                        format!("Exceeded maximum redirects ({max_redirects})"),
                    ));
                }
                let next_url = strip_fragment(&resolve_redirect_url(&uri, &loc)?).to_string();
                let next_uri: Uri = next_url.parse().map_err(|_| {
                    HttpClientError::new(
                        HttpErrorKind::InvalidUrl,
                        format!("Invalid redirect target URL: '{next_url}'"),
                    )
                })?;

                // Strip sensitive headers on cross-origin redirect.
                if origin_tuple(&uri) != origin_tuple(&next_uri) {
                    current_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("proxy-authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                    });
                }
                // Always clear explicit Host so next hop sets the right Host.
                current_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("host"));

                // Standard RFC / Fetch / requests method downgrade rules.
                let downgrade_to_get = status == 303
                    && current_method != Method::HEAD
                    || (matches!(status, 301 | 302) && current_method == Method::POST);
                if downgrade_to_get {
                    current_method = Method::GET;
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

        // Read bounded response body while monitoring abort & deadline.
        let mut resp_body = res.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = {
            let rem = check_abort_and_deadline(
                abort_flag.as_deref(),
                effective_deadline,
                &current_url,
            )?;
            let next_fut = resp_body.frame();
            match rem {
                Some(dur) => tokio::time::timeout(dur, next_fut).await.map_err(|_| {
                    io_task.abort();
                    HttpClientError::new(
                        HttpErrorKind::Timeout,
                        format!("Timed out reading response body from '{current_url}'"),
                    )
                })?,
                None => next_fut.await,
            }
        } {
            let frame = frame_res.map_err(|e| {
                io_task.abort();
                map_wasi_http_error(e, &current_url)
            })?;
            if let Ok(chunk) = frame.into_data() {
                if collected.len().saturating_add(chunk.len()) > max_body {
                    io_task.abort();
                    return Err(HttpClientError::new(
                        HttpErrorKind::BodyTooLarge,
                        format!(
                            "HTTP response body from '{current_url}' exceeded limit of {max_body} bytes"
                        ),
                    ));
                }
                collected.extend_from_slice(&chunk);
            }
        }

        io_task.abort();

        let (final_body, was_decompressed) = if req.decompress && current_method != Method::HEAD {
            decompress_body_if_needed(content_encoding.as_deref(), collected, max_body)?
        } else {
            (collected, false)
        };
        if was_decompressed {
            resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
        }

        return Ok(HttpResponse {
            status,
            status_text,
            url: current_url,
            headers: resp_headers,
            body: final_body,
            redirected: redirects_followed > 0,
        });
    }
}
