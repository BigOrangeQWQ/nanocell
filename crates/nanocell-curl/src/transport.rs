use std::borrow::Cow;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use crate::error::Result;
use crate::options::HttpVersion;
use crate::url::Url;
use crate::util::{has_crlf, HeaderMap};

/// A transport-neutral outgoing request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Arc<[u8]>,
    pub allow_http09: bool,
    pub suppress_host: bool,
    pub version: HttpVersion,
    pub connect_timeout: Option<Duration>,
    pub max_time: Option<Duration>,
    pub max_filesize: Option<u64>,
}

impl HttpRequest {
    /// Writes the HTTP request line and headers to `out`, prefixing every line
    /// with `prefix` and ending every line with `newline`.
    ///
    /// When `wire` is `true`, `Content-Length` and `Transfer-Encoding` headers
    /// from `self.headers` are skipped and `Content-Length` is synthesized for
    /// non-empty bodies or body-bearing methods (`POST`/`PUT`/`PATCH`/`DELETE`).
    pub fn write_head(
        &self,
        out: &mut (impl Write + ?Sized),
        prefix: &str,
        newline: &str,
        wire: bool,
    ) -> std::io::Result<()> {
        let crlf_err = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CR/LF characters are not allowed in HTTP request head",
            )
        };
        let version = match self.version {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
        };
        let target = self.url.wire_target();
        if has_crlf(&self.method) || has_crlf(&target) {
            return Err(crlf_err());
        }
        write!(out, "{prefix}{} {} {version}{newline}", self.method, target)?;
        if !self.suppress_host && !self.headers.contains("host") {
            let host = self.url.host_header();
            if has_crlf(&host) {
                return Err(crlf_err());
            }
            write!(out, "{prefix}Host: {host}{newline}")?;
        }
        for (name, value) in self.headers.iter() {
            if wire
                && (name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("transfer-encoding"))
            {
                continue;
            }
            if has_crlf(name) || has_crlf(value) {
                return Err(crlf_err());
            }
            write!(out, "{prefix}{name}: {value}{newline}")?;
        }
        let need_cl = if wire {
            !self.body.is_empty()
                || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        } else {
            !self.body.is_empty() && !self.headers.contains("content-length")
        };
        if need_cl {
            write!(out, "{prefix}Content-Length: {}{newline}", self.body.len())?;
        }
        Ok(())
    }
}

/// A transport-neutral response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub http_version: String,
    pub status: u16,
    pub reason: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub remote_ip: Option<String>,
    pub local_ip: Option<String>,
    pub local_port: Option<u16>,
    /// Raw 1xx header blocks received before the final response.
    pub informational: Vec<Vec<u8>>,
    /// Wire newline style of the response header block (`\r\n` or `\n`).
    ///
    /// curl's test suite intentionally exercises LF-only servers, and `curl -i`
    /// echoes the bytes it received, so preserve the observed style.
    pub newline: &'static str,
}

impl HttpResponse {
    pub fn content_type(&self) -> Option<&str> {
        self.headers.get("content-type").map(str::trim)
    }

    /// Writes the HTTP status line and headers to `out`, prefixing every line
    /// with `prefix` and ending every line with `newline`.
    pub fn write_head(
        &self,
        out: &mut (impl Write + ?Sized),
        prefix: &str,
        newline: &str,
    ) -> std::io::Result<()> {
        let ver = if self.http_version.starts_with("HTTP/") {
            Cow::Borrowed(self.http_version.as_str())
        } else {
            Cow::Owned(format!("HTTP/{}", self.http_version))
        };
        if self.reason.is_empty() {
            write!(out, "{prefix}{ver} {}{newline}", self.status)?;
        } else {
            write!(out, "{prefix}{ver} {} {}{newline}", self.status, self.reason)?;
        }
        for (name, value) in self.headers.iter() {
            write!(out, "{prefix}{name}: {value}{newline}")?;
        }
        Ok(())
    }
}

/// Synchronous HTTP transport used by the shared client loop.
pub trait Transport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse>;

    /// Streaming variant of [`Transport::send`]. After parsing the final response head,
    /// invokes `on_head(&head_response)`. If `on_head` returns `Ok(Some(mut sink))`, body bytes
    /// are streamed directly into `sink` (returning `Ok((head_response_with_empty_body, bytes_written))`)
    /// so large downloads use O(1) memory instead of buffering the entire payload.
    fn send_streaming(
        &self,
        request: HttpRequest,
        on_head: &mut dyn FnMut(&HttpResponse) -> Result<Option<Box<dyn Write>>>,
    ) -> Result<(HttpResponse, Option<u64>)> {
        let mut resp = self.send(request)?;
        if let Some(mut sink) = on_head(&resp)? {
            let body = std::mem::take(&mut resp.body);
            let n = body.len() as u64;
            if !body.is_empty() {
                sink.write_all(&body)
                    .map_err(|e| crate::error::CurlError::Write(e.to_string()))?;
            }
            let _ = sink.flush();
            Ok((resp, Some(n)))
        } else {
            Ok((resp, None))
        }
    }
}

#[cfg(not(target_os = "wasi"))]
pub use std_transport::StdTransport;

#[cfg(not(target_os = "wasi"))]
mod std_transport {
    use std::borrow::Cow;
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    use super::{HttpRequest, HttpResponse, Transport};
    use crate::error::{CurlError, Result};
    use crate::util::HeaderMap;

    /// Plain HTTP/1.1 transport over `std::net` for host builds and tests.
    ///
    /// HTTPS is intentionally unsupported here: the host binary is a test/parity
    /// harness, while production nanocell traffic goes through the WASI component
    /// where Wasmtime provides TLS.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct StdTransport;

    impl Transport for StdTransport {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
            if request.url.is_https() {
                return Err(CurlError::UnsupportedProtocol("https".to_string()));
            }
            let timeout = request.max_time.or(request.connect_timeout);
            let addrs = (request.url.host(), request.url.port())
                .to_socket_addrs()
                .map_err(|e| CurlError::Resolve(format!("{}: {e}", request.url.host())))?;
            let mut stream = None;
            let mut last_error = None;
            for addr in addrs {
                let res = match request.connect_timeout {
                    Some(t) => TcpStream::connect_timeout(&addr, t),
                    None => TcpStream::connect(addr),
                };
                match res {
                    Ok(s) => {
                        stream = Some(s);
                        break;
                    }
                    Err(e) => last_error = Some(e),
                }
            }
            let mut stream = stream.ok_or_else(|| {
                let detail = last_error
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "no addresses".to_string());
                match last_error.as_ref().map(std::io::Error::kind) {
                    Some(std::io::ErrorKind::TimedOut) => CurlError::Timeout(detail),
                    _ => CurlError::Connect(format!(
                        "{} port {}: {detail}",
                        request.url.host(),
                        request.url.port()
                    )),
                }
            })?;
            if let Some(t) = timeout {
                let _ = stream.set_read_timeout(Some(t));
                let _ = stream.set_write_timeout(Some(t));
            }
            let remote_ip = stream.peer_addr().ok().map(|a| a.ip().to_string());
            let local = stream.local_addr().ok();

            let mut head = Vec::with_capacity(256);
            request
                .write_head(&mut head, "", "\r\n", true)
                .map_err(|e| CurlError::Send(e.to_string()))?;
            head.extend_from_slice(b"\r\n");
            write_all_vectored(&mut stream, &head, &request.body)
                .and_then(|()| stream.flush())
                .map_err(|e| map_io_error(e, CurlError::Send))?;

            let mut response = read_response(
                &mut stream,
                request.method == "HEAD",
                request.allow_http09,
                request.max_filesize,
            )?;
            response.remote_ip = remote_ip;
            response.local_ip = local.map(|a| a.ip().to_string());
            response.local_port = local.map(|a| a.port());
            Ok(response)
        }
    }

    const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

    fn write_all_vectored(
        stream: &mut TcpStream,
        mut a: &[u8],
        mut b: &[u8],
    ) -> std::io::Result<()> {
        while !a.is_empty() || !b.is_empty() {
            let slices = [std::io::IoSlice::new(a), std::io::IoSlice::new(b)];
            let n = match stream.write_vectored(&slices) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n >= a.len() {
                b = &b[n - a.len()..];
                a = &[];
            } else {
                a = &a[n..];
            }
        }
        Ok(())
    }

    fn map_io_error(error: std::io::Error, fallback: fn(String) -> CurlError) -> CurlError {
        if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            CurlError::Timeout(error.to_string())
        } else {
            fallback(error.to_string())
        }
    }

    struct ParsedHead {
        http_version: String,
        status: u16,
        reason: String,
        headers: HeaderMap,
        content_length: Option<u64>,
        chunked: bool,
        newline: &'static str,
    }

    impl ParsedHead {
        fn is_bodyless(&self, is_head: bool) -> bool {
            is_head || matches!(self.status, 204 | 304)
        }

        fn into_response(self, body: Vec<u8>, informational: Vec<Vec<u8>>) -> HttpResponse {
            HttpResponse {
                http_version: self.http_version,
                status: self.status,
                reason: self.reason,
                headers: self.headers,
                body,
                remote_ip: None,
                local_ip: None,
                local_port: None,
                informational,
                newline: self.newline,
            }
        }
    }

    fn http09_response(body: Vec<u8>, informational: Vec<Vec<u8>>) -> HttpResponse {
        HttpResponse {
            http_version: "HTTP/0.9".to_string(),
            status: 200,
            reason: "OK".to_string(),
            headers: HeaderMap::new(),
            body,
            remote_ip: None,
            local_ip: None,
            local_port: None,
            informational,
            newline: "\r\n",
        }
    }

    fn read_response(
        stream: &mut TcpStream,
        is_head: bool,
        allow_http09: bool,
        max_filesize: Option<u64>,
    ) -> Result<HttpResponse> {
        let mut informational = Vec::new();
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 8192];
        let mut parsed_head: Option<(ParsedHead, Option<u64>)> = None;
        let mut header_scan_from = 0usize;
        let mut chunk_pos = 0usize;
        let mut trailer_scan_from = 0usize;
        let mut chunk_decoded = Vec::new();
        let mut is_http09 = false;
        loop {
            let n = stream
                .read(&mut tmp)
                .map_err(|e| map_io_error(e, CurlError::Recv))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            while parsed_head.is_none() && !is_http09 {
                if buf.len() >= 5 && !buf.starts_with(b"HTTP/") {
                    if allow_http09 {
                        is_http09 = true;
                        break;
                    }
                    return Err(CurlError::WeirdReply(
                        "response does not start with an HTTP status line".to_string(),
                    ));
                }
                let Some(end) = header_end_from(&buf, header_scan_from) else {
                    header_scan_from = buf.len();
                    break;
                };
                if !buf.starts_with(b"HTTP/") {
                    if allow_http09 {
                        is_http09 = true;
                        break;
                    }
                    return Err(CurlError::WeirdReply(
                        "response does not start with an HTTP status line".to_string(),
                    ));
                }
                let head = parse_head(&buf[..end])?;
                if (100..200).contains(&head.status) {
                    informational.push(buf[..end].to_vec());
                    buf.drain(..end);
                    header_scan_from = 0;
                    continue;
                }
                if head.is_bodyless(is_head) {
                    return Ok(head.into_response(Vec::new(), informational));
                }
                let is_redirect = (300..400).contains(&head.status)
                    && head
                        .headers
                        .get("location")
                        .is_some_and(|loc| !loc.trim().is_empty());
                let stream_limit = if is_redirect { None } else { max_filesize };
                if let Some(length) = head.content_length {
                    if let Some(limit) = stream_limit {
                        if length > limit {
                            return Err(CurlError::FileSize(limit));
                        }
                    }
                    if length > MAX_RESPONSE_BYTES as u64 {
                        return Err(CurlError::Recv("response too large".to_string()));
                    }
                }
                buf.drain(..end);
                header_scan_from = 0;
                parsed_head = Some((head, stream_limit));
            }
            if let Some((ref head, stream_limit)) = parsed_head {
                if head.chunked {
                    if decode_chunked_incremental(
                        &buf,
                        &mut chunk_pos,
                        &mut trailer_scan_from,
                        &mut chunk_decoded,
                        stream_limit,
                        false,
                    )? {
                        let (head, _) = parsed_head
                            .take()
                            .expect("parsed_head is Some inside the parsed_head branch");
                        return Ok(head.into_response(chunk_decoded, informational));
                    }
                    if chunk_pos >= 64 * 1024 {
                        buf.drain(..chunk_pos);
                        trailer_scan_from = trailer_scan_from.saturating_sub(chunk_pos);
                        chunk_pos = 0;
                    }
                    if chunk_decoded.len().saturating_add(buf.len() - chunk_pos)
                        > MAX_RESPONSE_BYTES
                    {
                        return Err(CurlError::Recv("response too large".to_string()));
                    }
                } else if let Some(length) = head.content_length {
                    let length = usize::try_from(length)
                        .map_err(|_| CurlError::Recv("Content-Length overflow".to_string()))?;
                    if buf.len() >= length {
                        let (head, _) = parsed_head
                            .take()
                            .expect("parsed_head is Some inside the parsed_head branch");
                        buf.truncate(length);
                        return Ok(head.into_response(buf, informational));
                    }
                } else {
                    if let Some(limit) = stream_limit {
                        if buf.len() as u64 > limit {
                            return Err(CurlError::FileSize(limit));
                        }
                    }
                    if buf.len() > MAX_RESPONSE_BYTES {
                        return Err(CurlError::Recv("response too large".to_string()));
                    }
                }
            } else {
                if is_http09 {
                    if let Some(limit) = max_filesize {
                        if buf.len() as u64 > limit {
                            return Err(CurlError::FileSize(limit));
                        }
                    }
                }
                if buf.len() > MAX_RESPONSE_BYTES {
                    return Err(CurlError::Recv("response too large".to_string()));
                }
            }
        }
        if let Some((head, stream_limit)) = parsed_head {
            let body = if head.chunked {
                decode_chunked_incremental(
                    &buf,
                    &mut chunk_pos,
                    &mut trailer_scan_from,
                    &mut chunk_decoded,
                    stream_limit,
                    true,
                )?;
                chunk_decoded
            } else {
                finish_body(buf, &head, is_head, stream_limit)?
            };
            return Ok(head.into_response(body, informational));
        }
        if buf.is_empty() {
            return Err(CurlError::EmptyReply);
        }
        if !allow_http09 {
            return Err(CurlError::WeirdReply(
                if !buf.starts_with(b"HTTP/") {
                    "response does not start with an HTTP status line"
                } else {
                    "connection closed before response headers"
                }
                .to_string(),
            ));
        }
        Ok(http09_response(buf, informational))
    }

    fn finish_body(
        mut raw_body: Vec<u8>,
        head: &ParsedHead,
        is_head: bool,
        max_bytes: Option<u64>,
    ) -> Result<Vec<u8>> {
        if head.is_bodyless(is_head) {
            Ok(Vec::new())
        } else if head.chunked {
            let mut pos = 0;
            let mut trailer_scan = 0;
            let mut out = Vec::new();
            decode_chunked_incremental(&raw_body, &mut pos, &mut trailer_scan, &mut out, max_bytes, true)?;
            Ok(out)
        } else if let Some(length) = head.content_length {
            if let Some(limit) = max_bytes {
                if length > limit {
                    return Err(CurlError::FileSize(limit));
                }
            }
            let length = usize::try_from(length)
                .map_err(|_| CurlError::Recv("Content-Length overflow".to_string()))?;
            if raw_body.len() < length {
                return Err(CurlError::Recv(format!(
                    "response body truncated (wanted {length} bytes)"
                )));
            }
            raw_body.truncate(length);
            Ok(raw_body)
        } else {
            if let Some(limit) = max_bytes {
                if raw_body.len() as u64 > limit {
                    return Err(CurlError::FileSize(limit));
                }
            }
            Ok(raw_body)
        }
    }

    /// Single-pass incremental header terminator finder (`\r\n\r\n` or `\n\n`),
    /// resuming from `scan_from.saturating_sub(3)` so repeated reads stay O(N) total.
    fn header_end_from(buf: &[u8], scan_from: usize) -> Option<usize> {
        let start = scan_from.saturating_sub(3);
        let len = buf.len();
        let mut i = start;
        while i + 1 < len {
            if buf[i] == b'\n' && buf[i + 1] == b'\n' {
                return Some(i + 2);
            }
            if i + 3 < len
                && buf[i] == b'\r'
                && buf[i + 1] == b'\n'
                && buf[i + 2] == b'\r'
                && buf[i + 3] == b'\n'
            {
                return Some(i + 4);
            }
            i += 1;
        }
        None
    }

    #[cfg(test)]
    fn header_end(buf: &[u8]) -> Option<usize> {
        header_end_from(buf, 0)
    }

    fn parse_head(head: &[u8]) -> Result<ParsedHead> {
        let mut raw_headers = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut raw_headers);
        match httparse::ParserConfig::default()
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_spaces_after_header_name_in_responses(true)
            .allow_space_before_first_header_name(true)
            .parse_response(&mut resp, head)
        {
            Ok(httparse::Status::Complete(_)) => {}
            Ok(httparse::Status::Partial) => {
                return Err(CurlError::WeirdReply("incomplete response headers".into()));
            }
            Err(e) => return Err(CurlError::WeirdReply(format!("malformed response: {e}"))),
        }
        let version = match resp.version {
            Some(0) => "HTTP/1.0",
            Some(1) => "HTTP/1.1",
            _ => return Err(CurlError::WeirdReply("unsupported HTTP version".into())),
        };
        let status = resp
            .code
            .filter(|s| (100..=999).contains(s))
            .ok_or_else(|| CurlError::WeirdReply("bad status code".into()))?;
        let reason = resp.reason.unwrap_or("").to_string();

        let mut headers = HeaderMap::new();
        let mut content_length: Option<u64> = None;
        let mut location: Option<String> = None;
        let mut chunked = false;
        let base_ptr = head.as_ptr() as usize;
        for h in resp.headers.iter() {
            let value: Cow<'_, str> = if h.value.contains(&b'\n') {
                let raw_val = std::str::from_utf8(h.value)
                    .map_err(|_| CurlError::WeirdReply("non-UTF-8 response headers".into()))?;
                Cow::Owned(
                    raw_val
                        .split('\n')
                        .map(|line| line.trim_end_matches('\r').trim())
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            } else {
                // Preserve exact leading/trailing spaces after the single post-colon space
                // so `curl -i` echoes wire headers verbatim (curl tests 28, 40, 42, 769).
                let name_end = (h.name.as_ptr() as usize - base_ptr) + h.name.len();
                let after_colon = name_end
                    + head[name_end..]
                        .iter()
                        .position(|&b| b == b':')
                        .unwrap_or(0)
                    + 1;
                let line_end = after_colon
                    + head[after_colon..]
                        .iter()
                        .position(|&b| b == b'\r' || b == b'\n')
                        .unwrap_or(head.len() - after_colon);
                let raw_val = std::str::from_utf8(&head[after_colon..line_end])
                    .map_err(|_| CurlError::WeirdReply("non-UTF-8 response headers".into()))?;
                Cow::Borrowed(raw_val.strip_prefix(' ').unwrap_or(raw_val))
            };
            if h.name.eq_ignore_ascii_case("content-length") {
                for piece in value.split(',') {
                    let piece = piece.trim();
                    if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(CurlError::WeirdReply(format!(
                            "invalid Content-Length: {piece:?}"
                        )));
                    }
                    if let Ok(parsed) = piece.parse::<u64>() {
                        if let Some(first) = content_length {
                            if first != parsed {
                                return Err(CurlError::WeirdReply(
                                    "conflicting Content-Length headers".into(),
                                ));
                            }
                        } else {
                            content_length = Some(parsed);
                        }
                    }
                    // Out-of-range values are ignored and the body is read until
                    // the connection closes, matching curl test 395.
                }
            } else if h.name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if h.name.eq_ignore_ascii_case("location") {
                if let Some(first) = &location {
                    if first != value.as_ref() {
                        return Err(CurlError::WeirdReply("conflicting Location headers".into()));
                    }
                } else {
                    location = Some(value.clone().into_owned());
                }
            }
            headers.append(h.name, value);
        }
        let newline = if head.windows(2).any(|w| w == b"\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        Ok(ParsedHead {
            http_version: version.to_string(),
            status,
            reason,
            headers,
            content_length,
            chunked,
            newline,
        })
    }

    /// Incrementally decodes chunked transfer-encoding from `body[*pos..]` into `out`,
    /// advancing `*pos` past every complete chunk consumed. Returns `Ok(true)` once
    /// the terminating `0`-size chunk and its trailing CRLF/trailers have been consumed,
    /// or `Ok(false)` when more bytes are needed (returning `Err` if `eof` is true).
    fn decode_chunked_incremental(
        body: &[u8],
        pos: &mut usize,
        trailer_scan_from: &mut usize,
        out: &mut Vec<u8>,
        max_bytes: Option<u64>,
        eof: bool,
    ) -> Result<bool> {
        loop {
            let rest = &body[*pos..];
            if rest.is_empty() {
                return if eof {
                    Err(CurlError::Recv("truncated chunk size".into()))
                } else {
                    Ok(false)
                };
            }
            if !rest[0].is_ascii_hexdigit() {
                return Err(CurlError::Recv("invalid chunk size".into()));
            }
            let (consumed, size) = match httparse::parse_chunk_size(rest) {
                Ok(httparse::Status::Complete((n, sz))) => (
                    n,
                    usize::try_from(sz)
                        .map_err(|_| CurlError::Recv("chunk size overflow".into()))?,
                ),
                Ok(httparse::Status::Partial) => {
                    return if eof {
                        Err(CurlError::Recv("truncated chunk size".into()))
                    } else {
                        Ok(false)
                    };
                }
                Err(_) => return Err(CurlError::Recv("invalid chunk size".into())),
            };
            let data_start = pos
                .checked_add(consumed)
                .ok_or_else(|| CurlError::Recv("chunk size overflow".into()))?;
            if size == 0 {
                let tail = &body[data_start..];
                if tail.starts_with(b"\r\n") {
                    *pos = data_start + 2;
                    *trailer_scan_from = *pos;
                    return Ok(true);
                }
                let scan_abs = (*trailer_scan_from).max(data_start).saturating_sub(3).max(data_start);
                if let Some(off) = body[scan_abs..].windows(4).position(|w| w == b"\r\n\r\n") {
                    *pos = scan_abs + off + 4;
                    *trailer_scan_from = *pos;
                    return Ok(true);
                }
                *trailer_scan_from = body.len();
                if eof {
                    *pos = data_start;
                    return Ok(true);
                }
                return Ok(false);
            }
            if let Some(limit) = max_bytes {
                if (out.len() as u64).saturating_add(size as u64) > limit {
                    return Err(CurlError::FileSize(limit));
                }
            }
            if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
                return Err(CurlError::Recv("response too large".into()));
            }
            let data_end = data_start
                .checked_add(size)
                .ok_or_else(|| CurlError::Recv("chunk size overflow".into()))?;
            let chunk_end = data_end
                .checked_add(2)
                .ok_or_else(|| CurlError::Recv("chunk size overflow".into()))?;
            if chunk_end > body.len() {
                return if eof {
                    Err(CurlError::Recv("truncated chunk".into()))
                } else {
                    Ok(false)
                };
            }
            if &body[data_end..chunk_end] != b"\r\n" {
                return Err(CurlError::Recv("malformed chunk terminator".into()));
            }
            out.extend_from_slice(&body[data_start..data_end]);
            *pos = chunk_end;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::options::HttpVersion;
        use crate::url::Url;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        fn serve(response: &'static [u8]) -> (u16, thread::JoinHandle<Vec<u8>>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).unwrap();
                socket.write_all(response).unwrap();
                buf[..n].to_vec()
            });
            (port, handle)
        }

        fn req(url: &str, method: &str) -> HttpRequest {
            HttpRequest {
                method: method.into(),
                url: Url::parse(url).unwrap(),
                headers: HeaderMap::new(),
                body: Arc::from([]),
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
                max_filesize: None,
            }
        }

        fn port_req(port: u16, method: &str) -> HttpRequest {
            req(&format!("http://127.0.0.1:{port}/x"), method)
        }

        fn parse_response(raw: &[u8], is_head: bool) -> Result<HttpResponse> {
            if !raw.starts_with(b"HTTP/") {
                return Ok(http09_response(raw.to_vec(), Vec::new()));
            }
            let end = header_end(raw).ok_or_else(|| {
                CurlError::WeirdReply("missing end of response headers".to_string())
            })?;
            let head = parse_head(&raw[..end])?;
            let body = finish_body(raw[end..].to_vec(), &head, is_head, None)?;
            Ok(head.into_response(body, Vec::new()))
        }

        #[test]
        fn sends_request_and_reads_content_length() {
            let (port, handle) = serve(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
            );
            let mut r = port_req(port, "GET");
            r.headers.set("User-Agent", "curl/test");
            let resp = StdTransport.send(r).unwrap();
            let request = String::from_utf8(handle.join().unwrap()).unwrap();
            assert!(request.starts_with("GET /x HTTP/1.1\r\n"));
            assert!(request.contains("Host: 127.0.0.1"));
            assert!(request.contains("User-Agent: curl/test"));
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"hello");
            assert_eq!(resp.content_type(), Some("text/plain"));
        }

        #[test]
        fn decodes_chunked_response() {
            let (port, handle) = serve(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            );
            let resp = StdTransport.send(port_req(port, "GET")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.body, b"hello world");
        }

        #[test]
        fn sends_post_body_with_content_length() {
            let (port, handle) = serve(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
            let mut r = port_req(port, "POST");
            r.body = Arc::from(b"a=1".as_slice());
            let resp = StdTransport.send(r).unwrap();
            let request = String::from_utf8(handle.join().unwrap()).unwrap();
            assert!(request.contains("Content-Length: 3\r\n"));
            assert!(request.ends_with("a=1"));
            assert_eq!(resp.status, 201);
        }

        #[test]
        fn empty_reply_is_reported() {
            let (port, handle) = serve(b"");
            let err = StdTransport.send(port_req(port, "GET")).unwrap_err();
            handle.join().unwrap();
            assert_eq!(err.exit_code(), 52);
        }

        #[test]
        fn parses_status_and_headers() {
            let raw = b"HTTP/1.0 404 Not Found\r\nX-A: one\r\nX-A: two\r\n\r\nbody";
            let resp = parse_response(raw, false).unwrap();
            assert_eq!(resp.http_version, "HTTP/1.0");
            assert_eq!(resp.status, 404);
            assert_eq!(resp.reason, "Not Found");
            assert_eq!(resp.headers.get_all("x-a").collect::<Vec<_>>(), vec!["one", "two"]);
            assert_eq!(resp.body, b"body");
        }

        #[test]
        fn truncated_chunked_body_errors() {
            let mut out = Vec::new();
            let mut pos = 0;
            let mut trailer_scan = 0;
            assert!(
                decode_chunked_incremental(
                    b"5\r\nhi",
                    &mut pos,
                    &mut trailer_scan,
                    &mut out,
                    None,
                    true,
                )
                .is_err()
            );
            pos = 0;
            trailer_scan = 0;
            out.clear();
            assert!(
                decode_chunked_incremental(
                    b"zz\r\n",
                    &mut pos,
                    &mut trailer_scan,
                    &mut out,
                    None,
                    true,
                )
                .is_err()
            );
        }

        #[test]
        fn skips_100_continue_response() {
            let (port, handle) = serve(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            );
            let resp = StdTransport.send(port_req(port, "GET")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"ok");
        }

        #[test]
        fn head_returns_only_headers() {
            let (port, handle) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            let resp = StdTransport.send(port_req(port, "HEAD")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.status, 200);
            assert!(resp.body.is_empty());
        }

        #[test]
        fn response_without_length_reads_to_eof() {
            let (port, handle) = serve(b"HTTP/1.1 200 OK\r\n\r\nbody until close");
            let resp = StdTransport.send(port_req(port, "GET")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.body, b"body until close");
        }

        #[test]
        fn malformed_status_is_rejected() {
            let (port, handle) = serve(b"NOT HTTP\r\n\r\n");
            let err = StdTransport.send(port_req(port, "GET")).unwrap_err();
            handle.join().unwrap();
            assert!(matches!(err, CurlError::WeirdReply(_)));
        }

        #[test]
        fn chunked_with_trailers_is_decoded() {
            let (port, handle) = serve(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
            );
            let resp = StdTransport.send(port_req(port, "GET")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.body, b"abc");
        }

        #[test]
        fn connects_to_all_resolved_addresses_failure() {
            let mut r = req("http://127.0.0.1:1/", "GET");
            r.connect_timeout = Some(Duration::from_millis(50));
            assert!(matches!(StdTransport.send(r).unwrap_err(), CurlError::Connect(_)));
        }

        #[test]
        fn https_is_rejected_by_std_transport() {
            let err = StdTransport.send(req("https://example.com/", "GET")).unwrap_err();
            assert_eq!(err.exit_code(), 1);
        }

        #[test]
        fn write_head_rejects_crlf_injection() {
            let mut r = req("http://example.com/", "GET");
            r.headers.set("X-Bad", "ok\r\nInjected: yes");
            let mut out = Vec::new();
            assert!(r.write_head(&mut out, "", "\r\n", true).is_err());

            let mut r2 = req("http://example.com/", "GET\r\nEvil: 1");
            r2.headers = HeaderMap::new();
            assert!(r2.write_head(&mut out, "", "\r\n", true).is_err());
        }

        #[test]
        fn crafted_overflow_content_length_and_chunk_size_do_not_panic() {
            let (port, handle) = serve(
                b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nhi",
            );
            let err = StdTransport.send(port_req(port, "GET")).unwrap_err();
            handle.join().unwrap();
            assert!(matches!(err, CurlError::Recv(_)));

            let mut out = Vec::new();
            let mut pos = 0;
            let mut trailer_scan = 0;
            let err = decode_chunked_incremental(
                b"ffffffffffffffff\r\nabc\r\n",
                &mut pos,
                &mut trailer_scan,
                &mut out,
                None,
                false,
            )
            .unwrap_err();
            assert!(matches!(err, CurlError::Recv(_)));
        }

        #[test]
        fn bodyless_204_and_304_return_immediately_on_keepalive() {
            for raw in [
                &b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"[..],
                &b"HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n"[..],
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
                let handle = thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf);
                    socket.write_all(raw).unwrap();
                    socket.flush().unwrap();
                    // Hold connection open until the client finishes reading!
                    let _ = done_rx.recv_timeout(Duration::from_secs(2));
                });
                let mut r = port_req(port, "GET");
                r.max_time = Some(Duration::from_millis(500));
                let resp = StdTransport.send(r).unwrap();
                let _ = done_tx.send(());
                handle.join().unwrap();
                assert!(resp.body.is_empty());
                assert!(matches!(resp.status, 204 | 304));
            }
        }

        #[test]
        fn streaming_max_filesize_aborts_early() {
            let (port, handle) =
                serve(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabcdefghij");
            let mut r = port_req(port, "GET");
            r.max_filesize = Some(10);
            let err = StdTransport.send(r).unwrap_err();
            handle.join().unwrap();
            assert_eq!(err, CurlError::FileSize(10));

            let (port, handle) = serve(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            );
            let mut r = port_req(port, "GET");
            r.max_filesize = Some(8);
            let err = StdTransport.send(r).unwrap_err();
            handle.join().unwrap();
            assert_eq!(err, CurlError::FileSize(8));
        }

        #[test]
        fn incremental_chunked_decodes_many_chunks_across_compaction() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .unwrap();
                // Send 200 chunks of 512 bytes each (100 KiB total > 64 KiB compaction threshold).
                let payload = vec![b'x'; 512];
                for _ in 0..200 {
                    socket.write_all(b"200\r\n").unwrap();
                    socket.write_all(&payload).unwrap();
                    socket.write_all(b"\r\n").unwrap();
                }
                socket.write_all(b"0\r\n\r\n").unwrap();
            });
            let resp = StdTransport.send(port_req(port, "GET")).unwrap();
            handle.join().unwrap();
            assert_eq!(resp.body.len(), 200 * 512);
            assert!(resp.body.iter().all(|&b| b == b'x'));
        }
    }
}
