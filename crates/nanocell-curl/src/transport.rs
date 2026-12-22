use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::error::{CurlError, Result};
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
            let result = match request.connect_timeout {
                Some(t) => TcpStream::connect_timeout(&addr, t),
                None => TcpStream::connect(addr),
            };
            match result {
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
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses".to_string());
            match last_error.as_ref().map(|e| e.kind()) {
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

        let wire = encode_request(&request);
        stream
            .write_all(&wire)
            .map_err(|e| map_io_error(e, CurlError::Send))?;
        stream
            .flush()
            .map_err(|e| map_io_error(e, CurlError::Send))?;

        let mut response = read_response(&mut stream, request.method == "HEAD", request.allow_http09)?;
        response.remote_ip = remote_ip;
        response.local_ip = local.map(|addr| addr.ip().to_string());
        response.local_port = local.map(|addr| addr.port());
        Ok(response)
    }
}

fn encode_request(request: &HttpRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + request.body.len());
    let _ = request.write_head(&mut out, "", "\r\n", true);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&request.body);
    out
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
                let (_, head) = parsed_head.unwrap();
                return Ok(head.into_response(Vec::new(), informational));
            }
            if head.chunked {
                let mut decoded = Vec::new();
                if parse_chunked(&buf[end..], Some(&mut decoded), false)?.is_some() {
                    let (_, head) = parsed_head.unwrap();
                    return Ok(head.into_response(decoded, informational));
                }
            } else if let Some(length) = head.content_length {
                if buf.len() >= end + length {
                    let (_, head) = parsed_head.unwrap();
                    return Ok(head.into_response(buf[end..end + length].to_vec(), informational));
                }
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
        decode_chunked(raw_body)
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
    let text = std::str::from_utf8(head)
        .map_err(|_| CurlError::WeirdReply("non-UTF-8 response headers".to_string()))?;
    let mut lines = text.split('\n');
    let status_line = lines
        .next()
        .map(|line| line.trim_end_matches('\r'))
        .ok_or_else(|| CurlError::WeirdReply("empty response".to_string()))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("HTTP/1.1");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|status| (100..=999).contains(status))
        .ok_or_else(|| CurlError::WeirdReply(format!("bad status line: {status_line}")))?;
    let reason = parts.next().unwrap_or("").to_string();
    let mut headers = HeaderMap::new();
    let mut content_length: Option<u64> = None;
    let mut location: Option<String> = None;
    let mut chunked = false;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Obsolete line folding: append to the previous value.
            if let Some(last) = headers.entries().last().cloned() {
                headers.remove(&last.0);
                headers.append(last.0, format!("{} {}", last.1, line.trim()));
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(CurlError::WeirdReply(format!(
                "malformed response header: {line}"
            )));
        };
        let name = name.trim();
        if !valid_header_name(name) {
            return Err(CurlError::WeirdReply(format!(
                "invalid response header name: {name:?}"
            )));
        }
        let value = value.strip_prefix(' ').unwrap_or(value);
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(CurlError::WeirdReply(format!(
                "invalid response header value for {name}"
            )));
        }
        if name.eq_ignore_ascii_case("content-length") {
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
                                "conflicting Content-Length headers".to_string(),
                            ));
                        }
                    } else {
                        content_length = Some(parsed);
                    }
                }
                // Out-of-range values are ignored and the body is read until
                // the connection closes, matching curl test 395.
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("location") {
            if let Some(first) = &location {
                if first != value {
                    return Err(CurlError::WeirdReply(
                        "conflicting Location headers".to_string(),
                    ));
                }
            } else {
                location = Some(value.to_string());
            }
        }
        headers.append(name, value);
    }
    let newline = if head.windows(2).any(|window| window == b"\r\n") {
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

#[cfg(test)]
fn parse_response(raw: &[u8], is_head: bool) -> Result<HttpResponse> {
    if !raw.starts_with(b"HTTP/") {
        return Ok(http09_response(raw.to_vec(), Vec::new()));
    }
    let end = header_end(raw)
        .ok_or_else(|| CurlError::WeirdReply("missing end of response headers".to_string()))?;
    let head = parse_head(&raw[..end])?;
    let body = finish_body(&raw[end..], &head, is_head)?;
    Ok(head.into_response(body, Vec::new()))
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                        | b'^' | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// Shared chunked transfer-encoding parser. When `out` is `Some`, decoded bytes
/// are appended in the same pass. When `eof` is `false`, incomplete framing
/// returns `Ok(None)` so the caller can read more bytes from the stream.
fn parse_chunked(body: &[u8], mut out: Option<&mut Vec<u8>>, eof: bool) -> Result<Option<usize>> {
    let mut pos = 0;
    loop {
        let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return if eof {
                Err(CurlError::Recv("truncated chunk size".to_string()))
            } else {
                Ok(None)
            };
        };
        let line = &body[pos..pos + rel_end];
        let size_part = line.split(|b| *b == b';').next().unwrap_or(line);
        let size = std::str::from_utf8(size_part)
            .ok()
            .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
            .ok_or_else(|| CurlError::Recv("invalid chunk size".to_string()))?;
        pos += rel_end + 2;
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
                Err(CurlError::Recv("truncated chunk".to_string()))
            } else {
                Ok(None)
            };
        }
        if let Some(buf) = out.as_deref_mut() {
            buf.extend_from_slice(&body[pos..pos + size]);
        }
        pos += size;
        if body.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(CurlError::Recv("malformed chunk terminator".to_string()));
        }
        pos += 2;
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    parse_chunked(body, Some(&mut out), true)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::HttpVersion;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    fn url(port: u16) -> Url {
        Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap()
    }

    fn serve_once(response: &'static [u8]) -> (u16, thread::JoinHandle<Vec<u8>>) {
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

    #[test]
    fn sends_request_and_reads_content_length() {
        let (port, handle) = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
        );
        let mut headers = HeaderMap::new();
        headers.set("User-Agent", "curl/test");
        let resp = StdTransport
            .send(HttpRequest {
                method: "GET".into(),
                url: url(port),
                headers,
                body: vec![],
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
            })
            .unwrap();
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
        let (port, handle) = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let resp = StdTransport
            .send(HttpRequest {
                method: "GET".into(),
                url: url(port),
                headers: HeaderMap::new(),
                body: vec![],
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
            })
            .unwrap();
        handle.join().unwrap();
        assert_eq!(resp.body, b"hello world");
    }

    #[test]
    fn sends_post_body_with_content_length() {
        let (port, handle) = serve_once(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
        let resp = StdTransport
            .send(HttpRequest {
                method: "POST".into(),
                url: url(port),
                headers: HeaderMap::new(),
                body: b"a=1".to_vec(),
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
            })
            .unwrap();
        let request = handle.join().unwrap();
        let request = String::from_utf8(request).unwrap();
        assert!(request.contains("Content-Length: 3\r\n"));
        assert!(request.ends_with("a=1"));
        assert_eq!(resp.status, 201);
    }

    #[test]
    fn empty_reply_is_reported() {
        let (port, handle) = serve_once(b"");
        let err = StdTransport
            .send(HttpRequest {
                method: "GET".into(),
                url: url(port),
                headers: HeaderMap::new(),
                body: vec![],
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
            })
            .unwrap_err();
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
        assert!(decode_chunked(b"5\r\nhi").is_err());
        assert!(decode_chunked(b"zz\r\n").is_err());
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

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

    fn request(port: u16, method: &str) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            url: Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap(),
            headers: HeaderMap::new(),
            body: vec![],
            request_target: None,
            allow_http09: false,
            suppress_host: false,
            version: HttpVersion::Http11,
            connect_timeout: None,
            max_time: None,
        }
    }

    #[test]
    fn skips_100_continue_response() {
        let (port, handle) = serve(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        let resp = StdTransport.send(request(port, "GET")).unwrap();
        handle.join().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
    }

    #[test]
    fn head_returns_only_headers() {
        let (port, handle) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        );
        let resp = StdTransport.send(request(port, "HEAD")).unwrap();
        handle.join().unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn response_without_length_reads_to_eof() {
        let (port, handle) = serve(b"HTTP/1.1 200 OK\r\n\r\nbody until close");
        let resp = StdTransport.send(request(port, "GET")).unwrap();
        handle.join().unwrap();
        assert_eq!(resp.body, b"body until close");
    }

    #[test]
    fn malformed_status_is_rejected() {
        let (port, handle) = serve(b"NOT HTTP\r\n\r\n");
        let err = StdTransport.send(request(port, "GET")).unwrap_err();
        handle.join().unwrap();
        assert!(matches!(err, CurlError::WeirdReply(_)));
    }

    #[test]
    fn chunked_with_trailers_is_decoded() {
        let (port, handle) = serve(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
        );
        let resp = StdTransport.send(request(port, "GET")).unwrap();
        handle.join().unwrap();
        assert_eq!(resp.body, b"abc");
    }

    #[test]
    fn connects_to_all_resolved_addresses_failure() {
        // Port 1 on loopback is normally closed; either connection refused or
        // the listener accepted. The error path is what matters here.
        let err = StdTransport
            .send(HttpRequest {
                method: "GET".into(),
                url: Url::parse("http://127.0.0.1:1/").unwrap(),
                headers: HeaderMap::new(),
                body: vec![],
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: Some(Duration::from_millis(50)),
                max_time: None,
            })
            .unwrap_err();
        assert!(matches!(err, CurlError::Connect(_)));
    }

    #[test]
    fn https_is_rejected_by_std_transport() {
        let err = StdTransport
            .send(HttpRequest {
                method: "GET".into(),
                url: Url::parse("https://example.com/").unwrap(),
                headers: HeaderMap::new(),
                body: vec![],
                request_target: None,
                allow_http09: false,
                suppress_host: false,
                version: HttpVersion::Http11,
                connect_timeout: None,
                max_time: None,
            })
            .unwrap_err();
        assert_eq!(err.exit_code(), 1);
    }
}
