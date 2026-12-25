//! Shared policy-enforced HTTP/HTTPS client for Nanocell in-process runtimes (QuickJS & Monty).
//!
//! Reuses [`super::policy::send_request_with_policy_tracked`] so every outbound hop
//! (including redirects) is subject to the exact same `NetworkPolicy`, DNS pinning,
//! IPv6 SSRF protection, proxy tunneling, and [`NetworkBlockTracker`] telemetry as WASI HTTP.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use url::Url;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions};

use super::policy::{NetworkBlockTracker, NetworkPolicy, send_request_with_policy_tracked};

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

fn parse_http_url(raw: &str) -> Result<Url, HttpClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HttpClientError::new(
            HttpErrorKind::InvalidUrl,
            "URL must not be empty",
        ));
    }
    let mut url = Url::parse(trimmed).map_err(|_| {
        HttpClientError::new(HttpErrorKind::InvalidUrl, format!("Invalid URL: '{trimmed}'"))
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpClientError::new(
            HttpErrorKind::InvalidUrl,
            format!(
                "Unsupported URL scheme '{}' (only http and https are supported)",
                url.scheme()
            ),
        ));
    }
    if url.host_str().is_none() {
        return Err(HttpClientError::new(
            HttpErrorKind::InvalidUrl,
            format!("URL missing host: '{trimmed}'"),
        ));
    }
    url.set_fragment(None);
    Ok(url)
}

/// Bounded `io::Write` sink used by streaming HTTP decompressors so decompression bombs
/// abort mid-download on the exact frame that exceeds `max_body` with 1x peak RAM.
struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("decompressed body exceeded limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum StreamingBodyCollector {
    Raw {
        buf: Vec<u8>,
        limit: usize,
    },
    Gzip {
        decoder: flate2::write::GzDecoder<BoundedVecWriter>,
        limit: usize,
        saw_any: bool,
    },
    /// For `Content-Encoding: deflate`, peek the first bytes to choose zlib vs raw deflate.
    DeflateInit {
        probe: Vec<u8>,
        limit: usize,
    },
    Zlib {
        decoder: flate2::write::ZlibDecoder<BoundedVecWriter>,
        limit: usize,
    },
    RawDeflate {
        decoder: flate2::write::DeflateDecoder<BoundedVecWriter>,
        limit: usize,
    },
}

impl StreamingBodyCollector {
    fn new(encoding: Option<&str>, decompress: bool, limit: usize) -> Self {
        if !decompress {
            return Self::Raw {
                buf: Vec::new(),
                limit,
            };
        }
        let enc = encoding
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if enc == "gzip" || enc == "x-gzip" {
            Self::Gzip {
                decoder: flate2::write::GzDecoder::new(BoundedVecWriter::new(limit)),
                limit,
                saw_any: false,
            }
        } else if enc == "deflate" {
            Self::DeflateInit {
                probe: Vec::new(),
                limit,
            }
        } else {
            Self::Raw {
                buf: Vec::new(),
                limit,
            }
        }
    }

    fn map_io_err(exceeded: bool, limit: usize, err: std::io::Error) -> HttpClientError {
        if exceeded {
            HttpClientError::new(
                HttpErrorKind::BodyTooLarge,
                format!("Decompressed HTTP response body exceeded limit of {limit} bytes"),
            )
        } else {
            HttpClientError::new(
                HttpErrorKind::Protocol,
                format!("Failed to decompress HTTP response body: {err}"),
            )
        }
    }

    fn write_chunk(&mut self, chunk: &[u8], url_str: &str) -> Result<(), HttpClientError> {
        use std::io::Write as _;
        if chunk.is_empty() {
            return Ok(());
        }
        match self {
            Self::Raw { buf, limit } => {
                if buf.len().saturating_add(chunk.len()) > *limit {
                    return Err(HttpClientError::new(
                        HttpErrorKind::BodyTooLarge,
                        format!(
                            "HTTP response body from '{url_str}' exceeded limit of {limit} bytes"
                        ),
                    ));
                }
                buf.extend_from_slice(chunk);
                Ok(())
            }
            Self::Gzip {
                decoder,
                limit,
                saw_any,
            } => {
                *saw_any = true;
                decoder
                    .write_all(chunk)
                    .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, *limit, e))
            }
            Self::DeflateInit { probe, limit } => {
                let lim = *limit;
                probe.extend_from_slice(chunk);
                if probe.len() < 2 {
                    return Ok(());
                }
                // RFC 1950 zlib header check: CM == 8 (deflate) and (CMF*256 + FLG) % 31 == 0.
                let is_zlib = (probe[0] & 0x0F) == 8
                    && (u16::from(probe[0]) * 256 + u16::from(probe[1])) % 31 == 0;
                let data = std::mem::take(probe);
                if is_zlib {
                    let mut dec = flate2::write::ZlibDecoder::new(BoundedVecWriter::new(lim));
                    match dec.write_all(&data) {
                        Ok(()) => {
                            *self = Self::Zlib {
                                decoder: dec,
                                limit: lim,
                            };
                            Ok(())
                        }
                        Err(e) if dec.get_ref().exceeded => {
                            Err(Self::map_io_err(true, lim, e))
                        }
                        Err(_) => {
                            let mut raw =
                                flate2::write::DeflateDecoder::new(BoundedVecWriter::new(lim));
                            raw.write_all(&data)
                                .map_err(|e| Self::map_io_err(raw.get_ref().exceeded, lim, e))?;
                            *self = Self::RawDeflate {
                                decoder: raw,
                                limit: lim,
                            };
                            Ok(())
                        }
                    }
                } else {
                    let mut raw = flate2::write::DeflateDecoder::new(BoundedVecWriter::new(lim));
                    raw.write_all(&data)
                        .map_err(|e| Self::map_io_err(raw.get_ref().exceeded, lim, e))?;
                    *self = Self::RawDeflate {
                        decoder: raw,
                        limit: lim,
                    };
                    Ok(())
                }
            }
            Self::Zlib { decoder, limit } => decoder
                .write_all(chunk)
                .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, *limit, e)),
            Self::RawDeflate { decoder, limit } => decoder
                .write_all(chunk)
                .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, *limit, e)),
        }
    }

    fn finish(self) -> Result<(Vec<u8>, bool), HttpClientError> {
        use std::io::Write as _;
        match self {
            Self::Raw { buf, .. } => Ok((buf, false)),
            Self::Gzip {
                mut decoder,
                limit,
                saw_any,
            } => {
                if !saw_any {
                    return Ok((Vec::new(), false));
                }
                decoder
                    .try_finish()
                    .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, limit, e))?;
                let writer = decoder.finish().map_err(|e| {
                    HttpClientError::new(
                        HttpErrorKind::Protocol,
                        format!("Failed to decompress HTTP response body: {e}"),
                    )
                })?;
                if writer.exceeded {
                    return Err(HttpClientError::new(
                        HttpErrorKind::BodyTooLarge,
                        format!("Decompressed HTTP response body exceeded limit of {limit} bytes"),
                    ));
                }
                Ok((writer.buf, true))
            }
            Self::DeflateInit { probe, limit } => {
                if probe.is_empty() {
                    return Ok((Vec::new(), false));
                }
                let mut raw = flate2::write::DeflateDecoder::new(BoundedVecWriter::new(limit));
                raw.write_all(&probe)
                    .map_err(|e| Self::map_io_err(raw.get_ref().exceeded, limit, e))?;
                raw.try_finish()
                    .map_err(|e| Self::map_io_err(raw.get_ref().exceeded, limit, e))?;
                let writer = raw.finish().map_err(|e| {
                    HttpClientError::new(
                        HttpErrorKind::Protocol,
                        format!("Failed to decompress HTTP response body: {e}"),
                    )
                })?;
                Ok((writer.buf, true))
            }
            Self::Zlib { mut decoder, limit } => {
                decoder
                    .try_finish()
                    .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, limit, e))?;
                let writer = decoder.finish().map_err(|e| {
                    HttpClientError::new(
                        HttpErrorKind::Protocol,
                        format!("Failed to decompress HTTP response body: {e}"),
                    )
                })?;
                if writer.exceeded {
                    return Err(HttpClientError::new(
                        HttpErrorKind::BodyTooLarge,
                        format!("Decompressed HTTP response body exceeded limit of {limit} bytes"),
                    ));
                }
                Ok((writer.buf, true))
            }
            Self::RawDeflate { mut decoder, limit } => {
                decoder
                    .try_finish()
                    .map_err(|e| Self::map_io_err(decoder.get_ref().exceeded, limit, e))?;
                let writer = decoder.finish().map_err(|e| {
                    HttpClientError::new(
                        HttpErrorKind::Protocol,
                        format!("Failed to decompress HTTP response body: {e}"),
                    )
                })?;
                if writer.exceeded {
                    return Err(HttpClientError::new(
                        HttpErrorKind::BodyTooLarge,
                        format!("Decompressed HTTP response body exceeded limit of {limit} bytes"),
                    ));
                }
                Ok((writer.buf, true))
            }
        }
    }
}

#[cfg(test)]
fn decompress_body_if_needed(
    encoding: Option<&str>,
    raw: Vec<u8>,
    limit: usize,
) -> Result<(Vec<u8>, bool), HttpClientError> {
    let mut collector = StreamingBodyCollector::new(encoding, true, limit);
    collector.write_chunk(&raw, "<test>")?;
    collector.finish()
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

async fn wait_for_abort(flag: &AtomicBool) {
    if flag.load(Ordering::Relaxed) {
        return;
    }
    let mut interval = tokio::time::interval(Duration::from_millis(10));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        interval.tick().await;
        if flag.load(Ordering::Relaxed) {
            return;
        }
    }
}

async fn hop_timeout<T>(
    fut: impl std::future::Future<Output = T>,
    remaining: Option<Duration>,
    abort_flag: Option<&AtomicBool>,
    timeout_msg: impl FnOnce() -> String,
) -> Result<T, HttpClientError> {
    if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(HttpClientError::new(
            HttpErrorKind::Aborted,
            "HTTP request aborted",
        ));
    }
    let raced = async {
        match abort_flag {
            Some(flag) => {
                tokio::select! {
                    biased;
                    res = fut => Ok(res),
                    _ = wait_for_abort(flag) => Err(HttpClientError::new(
                        HttpErrorKind::Aborted,
                        "HTTP request aborted",
                    )),
                }
            }
            None => Ok(fut.await),
        }
    };
    match remaining {
        Some(dur) => tokio::time::timeout(dur, raced)
            .await
            .map_err(|_| HttpClientError::new(HttpErrorKind::Timeout, timeout_msg()))?,
        None => raced.await,
    }
}

fn build_host_header(uri: &Uri) -> Option<String> {
    let host = uri.host()?;
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match uri.port_u16() {
        Some(port) => Some(format!("{formatted_host}:{port}")),
        None => Some(formatted_host),
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Execute an outbound HTTP/HTTPS request enforcing `policy` on every hop.
pub async fn execute_http_request(
    policy: Arc<NetworkPolicy>,
    tracker: Option<Arc<NetworkBlockTracker>>,
    req: HttpRequest,
    abort_flag: Option<Arc<AtomicBool>>,
    outer_deadline: Option<Instant>,
) -> Result<HttpResponse, HttpClientError> {
    let mut current_url = parse_http_url(&req.url)?;

    let mut current_method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|e| {
            HttpClientError::new(HttpErrorKind::Protocol, format!("Invalid HTTP method: {e}"))
        })?;

    let mut current_headers = req.headers;
    let mut current_body = Bytes::from(req.body);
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
        let url_str = current_url.as_str();
        let remaining =
            check_abort_and_deadline(abort_flag.as_deref(), effective_deadline, url_str)?;

        let uri: Uri = url_str.parse().map_err(|_| {
            HttpClientError::new(HttpErrorKind::InvalidUrl, format!("Invalid URL: '{url_str}'"))
        })?;
        let host_header = build_host_header(&uri).ok_or_else(|| {
            HttpClientError::new(
                HttpErrorKind::InvalidUrl,
                format!("URL missing host: '{url_str}'"),
            )
        })?;

        let mut headers = HeaderMap::new();
        for (k, v) in &current_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_str(v.trim()),
            ) {
                headers.append(name, val);
            }
        }
        if let Ok(hv) = HeaderValue::from_str(&host_header) {
            headers.entry(http::header::HOST).or_insert(hv);
        }
        headers
            .entry(http::header::USER_AGENT)
            .or_insert(HeaderValue::from_static("nanocell-http/0.3"));
        headers
            .entry(http::header::ACCEPT)
            .or_insert(HeaderValue::from_static("*/*"));
        if req.decompress {
            headers
                .entry(http::header::ACCEPT_ENCODING)
                .or_insert(HeaderValue::from_static("gzip, deflate"));
        }
        if !current_body.is_empty()
            || matches!(current_method, Method::POST | Method::PUT | Method::PATCH)
        {
            headers
                .entry(http::header::CONTENT_LENGTH)
                .or_insert_with(|| HeaderValue::from(current_body.len()));
        }

        let body = Full::new(current_body.clone())
            .map_err(|infallible| match infallible {})
            .boxed_unsync();
        let mut http_req = Request::builder()
            .method(current_method.clone())
            .uri(uri)
            .body(body)
            .map_err(|e| {
                HttpClientError::new(
                    HttpErrorKind::Protocol,
                    format!("Failed to build HTTP request: {e}"),
                )
            })?;
        *http_req.headers_mut() = headers;

        let per_hop = remaining.unwrap_or(Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS));
        let req_opts = RequestOptions {
            connect_timeout: Some(per_hop),
            first_byte_timeout: Some(per_hop),
            between_bytes_timeout: Some(per_hop),
        };

        let send_fut = send_request_with_policy_tracked(
            Arc::clone(&policy),
            tracker.clone(),
            http_req,
            Some(req_opts),
        );
        let (res, io_fut) = hop_timeout(send_fut, remaining, abort_flag.as_deref(), || {
            format!("Request to '{url_str}' timed out")
        })
        .await?
        .map_err(|e| map_wasi_http_error(e, url_str))?;

        let _io_guard = AbortOnDrop(tokio::spawn(std::pin::Pin::from(io_fut)));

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
        if is_redirect
            && req.follow_redirects
            && let Some(loc) = location_header
        {
            if redirects_followed >= max_redirects {
                return Err(HttpClientError::new(
                    HttpErrorKind::TooManyRedirects,
                    format!("Exceeded maximum redirects ({max_redirects})"),
                ));
            }
            let loc = loc.trim();
            if loc.is_empty() {
                return Err(HttpClientError::new(
                    HttpErrorKind::Protocol,
                    "Empty redirect Location header",
                ));
            }
            let mut next_url = current_url.join(loc).map_err(|_| {
                HttpClientError::new(
                    HttpErrorKind::InvalidUrl,
                    format!("Invalid redirect target URL: '{loc}'"),
                )
            })?;
            next_url.set_fragment(None);
            if !matches!(next_url.scheme(), "http" | "https") {
                return Err(HttpClientError::new(
                    HttpErrorKind::InvalidUrl,
                    format!(
                        "Unsupported URL scheme '{}' (only http and https are supported)",
                        next_url.scheme()
                    ),
                ));
            }

            // Strip sensitive headers on cross-origin redirect.
            if current_url.origin() != next_url.origin() {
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
                current_body = Bytes::new();
                current_headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("content-length")
                        && !k.eq_ignore_ascii_case("content-type")
                });
            }

            current_url = next_url;
            redirects_followed += 1;
            continue;
        }

        // Read & incrementally decompress bounded response body while monitoring abort & deadline.
        let mut resp_body = res.into_body();
        let mut collector = StreamingBodyCollector::new(
            content_encoding.as_deref(),
            req.decompress && current_method != Method::HEAD,
            max_body,
        );
        while let Some(frame_res) = {
            let rem =
                check_abort_and_deadline(abort_flag.as_deref(), effective_deadline, url_str)?;
            hop_timeout(resp_body.frame(), rem, abort_flag.as_deref(), || {
                format!("Timed out reading response body from '{url_str}'")
            })
            .await?
        } {
            let frame = frame_res.map_err(|e| map_wasi_http_error(e, url_str))?;
            if let Ok(chunk) = frame.into_data() {
                collector.write_chunk(&chunk, url_str)?;
            }
        }

        let (final_body, was_decompressed) = collector.finish()?;
        if was_decompressed {
            resp_headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("content-encoding")
                    && !k.eq_ignore_ascii_case("content-length")
            });
        }

        return Ok(HttpResponse {
            status,
            status_text,
            url: current_url.into(),
            headers: resp_headers,
            body: final_body,
            redirected: redirects_followed > 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write as _;

    #[test]
    fn build_host_header_strips_userinfo_and_brackets_ipv6() {
        let u1: Uri = "https://alice:secret@example.com/path".parse().unwrap();
        assert_eq!(build_host_header(&u1).as_deref(), Some("example.com"));

        let u2: Uri = "https://alice:secret@example.com:8443/path".parse().unwrap();
        assert_eq!(build_host_header(&u2).as_deref(), Some("example.com:8443"));

        let u3: Uri = "http://user:pass@[::1]:8080/api".parse().unwrap();
        assert_eq!(build_host_header(&u3).as_deref(), Some("[::1]:8080"));
    }

    #[test]
    fn deflate_decompression_propagates_body_too_large_immediately() {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&vec![b'A'; 4096]).unwrap();
        let compressed = enc.finish().unwrap();

        let err = decompress_body_if_needed(Some("deflate"), compressed, 512).unwrap_err();
        assert_eq!(err.kind, HttpErrorKind::BodyTooLarge);
    }

    #[tokio::test]
    async fn hop_timeout_honors_abort_flag_promptly() {
        let flag = Arc::new(AtomicBool::new(false));
        let f2 = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            f2.store(true, Ordering::Relaxed);
        });

        let started = Instant::now();
        let err = hop_timeout(
            std::future::pending::<()>(),
            Some(Duration::from_secs(10)),
            Some(flag.as_ref()),
            || "timed out".to_string(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind, HttpErrorKind::Aborted);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
