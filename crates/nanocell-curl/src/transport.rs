use std::borrow::Cow;
use std::io::Write;
use std::time::Duration;

use crate::error::Result;
use crate::options::HttpVersion;
use crate::url::Url;
use crate::util::HeaderMap;

/// A transport-neutral outgoing request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub request_target: Option<String>,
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
        let version = match self.version {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
        };
        let target = self
            .request_target
            .as_deref()
            .map(Cow::Borrowed)
            .unwrap_or_else(|| Cow::Owned(self.url.wire_target()));
        write!(out, "{prefix}{} {} {version}{newline}", self.method, target)?;
        if !self.suppress_host && !self.headers.contains("host") {
            write!(out, "{prefix}Host: {}{newline}", self.url.host_header())?;
        }
        for (name, value) in self.headers.iter() {
            if wire
                && (name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("transfer-encoding"))
            {
                continue;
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

            let mut wire = Vec::with_capacity(256 + request.body.len());
            let _ = request.write_head(&mut wire, "", "\r\n", true);
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(&request.body);
            stream
                .write_all(&wire)
                .and_then(|()| stream.flush())
                .map_err(|e| map_io_error(e, CurlError::Send))?;

            let mut response =
                read_response(&mut stream, request.method == "HEAD", request.allow_http09)?;
            response.remote_ip = remote_ip;
            response.local_ip = local.map(|a| a.ip().to_string());
            response.local_port = local.map(|a| a.port());
            Ok(response)
        }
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
        content_length: Option<usize>,
        chunked: bool,
        newline: &'static str,
    }

    impl ParsedHead {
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
    ) -> Result<HttpResponse> {
        let mut informational = Vec::new();
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 8192];
        let mut parsed_head: Option<(usize, ParsedHead)> = None;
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
                let Some(end) = header_end(&buf) else {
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
                    continue;
                }
                parsed_head = Some((end, head));
            }
            if let Some((end, ref head)) = parsed_head {
                if is_head {
                    if let Some((_, head)) = parsed_head.take() {
                        return Ok(head.into_response(Vec::new(), informational));
                    }
                } else if head.chunked {
                    let mut decoded = Vec::new();
                    if parse_chunked(&buf[end..], Some(&mut decoded), false)?.is_some()
                        && let Some((_, head)) = parsed_head.take()
                    {
                        return Ok(head.into_response(decoded, informational));
                    }
                } else if let Some(length) = head.content_length
                    && buf.len() >= end + length
                    && let Some((_, head)) = parsed_head.take()
                {
                    return Ok(head.into_response(buf[end..end + length].to_vec(), informational));
                }
            }
            if buf.len() > 64 * 1024 * 1024 {
                return Err(CurlError::Recv("response too large".to_string()));
            }
        }
        if buf.is_empty() {
            return Err(CurlError::EmptyReply);
        }
        let Some((end, head)) = parsed_head else {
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
            return Ok(http09_response(buf, informational));
        };
        let body = finish_body(&buf[end..], &head, is_head)?;
        Ok(head.into_response(body, informational))
    }

    fn finish_body(raw_body: &[u8], head: &ParsedHead, is_head: bool) -> Result<Vec<u8>> {
        if is_head {
            Ok(Vec::new())
        } else if head.chunked {
            let mut out = Vec::new();
            parse_chunked(raw_body, Some(&mut out), true)?;
            Ok(out)
        } else if let Some(length) = head.content_length {
            if raw_body.len() < length {
                return Err(CurlError::Recv(format!(
                    "response body truncated (wanted {length} bytes)"
                )));
            }
            Ok(raw_body[..length].to_vec())
        } else {
            Ok(raw_body.to_vec())
        }
    }

    fn header_end(buf: &[u8]) -> Option<usize> {
        let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        // curl's test suite frequently sends LF-only header blocks unless the test
        // file asks for `crlf="headers"`. Pick the earliest terminator so a
        // chunked body's CRLF framing cannot make us swallow the headers.
        let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2);
        match (crlf, lf) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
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
            content_length: content_length.and_then(|n| usize::try_from(n).ok()),
            chunked,
            newline,
        })
    }

    /// Shared chunked transfer-encoding parser. When `out` is `Some`, decoded bytes
    /// are appended in the same pass. When `eof` is `false`, incomplete framing
    /// returns `Ok(None)` so the caller can read more bytes from the stream.
    fn parse_chunked(body: &[u8], mut out: Option<&mut Vec<u8>>, eof: bool) -> Result<Option<usize>> {
        let mut pos = 0;
        loop {
            let rest = &body[pos..];
            if rest.first().is_some_and(|b| !b.is_ascii_hexdigit()) {
                return Err(CurlError::Recv("invalid chunk size".into()));
            }
            let (consumed, size) = match httparse::parse_chunk_size(rest) {
                Ok(httparse::Status::Complete((n, sz))) => (
                    n,
                    usize::try_from(sz)
                        .map_err(|_| CurlError::Recv("invalid chunk size".into()))?,
                ),
                Ok(httparse::Status::Partial) => {
                    return if eof {
                        Err(CurlError::Recv("truncated chunk size".into()))
                    } else {
                        Ok(None)
                    };
                }
                Err(_) => return Err(CurlError::Recv("invalid chunk size".into())),
            };
            pos += consumed;
            if size == 0 {
                if body[pos..].starts_with(b"\r\n") {
                    return Ok(Some(pos + 2));
                }
                if let Some(off) = body[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(Some(pos + off + 4));
                }
                return Ok(eof.then_some(pos));
            }
            if pos + size + 2 > body.len() {
                return if eof {
                    Err(CurlError::Recv("truncated chunk".into()))
                } else {
                    Ok(None)
                };
            }
            if let Some(buf) = out.as_deref_mut() {
                buf.extend_from_slice(&body[pos..pos + size]);
            }
            pos += size;
            if body.get(pos..pos + 2) != Some(b"\r\n") {
                return Err(CurlError::Recv("malformed chunk terminator".into()));
            }
            pos += 2;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::options::HttpVersion;
        use crate::url::Url;
        use std::net::TcpListener;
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
                body: vec![],
                request_target: None,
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
            let body = finish_body(&raw[end..], &head, is_head)?;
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
            r.body = b"a=1".to_vec();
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
            assert!(parse_chunked(b"5\r\nhi", Some(&mut out), true).is_err());
            assert!(parse_chunked(b"zz\r\n", Some(&mut out), true).is_err());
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
    }
}
