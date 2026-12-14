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
                    request.url.host(), request.url.port()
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
            .map_err(map_write_error)?;
        stream.flush().map_err(map_write_error)?;

        let (raw, informational) =
            read_response(&mut stream, &request.method, request.allow_http09)?;
        if !request.allow_http09 && !raw.starts_with(b"HTTP/") {
            return Err(CurlError::WeirdReply(
                "response does not start with an HTTP status line".to_string(),
            ));
        }
        let mut response = parse_response(&raw, request.method == "HEAD")?;
        response.informational = informational;
        response.remote_ip = remote_ip;
        response.local_ip = local.map(|addr| addr.ip().to_string());
        response.local_port = local.map(|addr| addr.port());
        Ok(response)
    }
}

fn encode_request(request: &HttpRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + request.body.len());
    let version = match request.version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let target = request
        .request_target
        .clone()
        .unwrap_or_else(|| request.url.wire_target());
    let _ = std::io::Write::write_fmt(
        &mut out,
        format_args!("{} {} {}\r\n", request.method, target, version),
    );
    if !request.suppress_host && !request.headers.contains("host") {
        let _ = std::io::Write::write_fmt(
            &mut out,
            format_args!("Host: {}\r\n", request.url.host_header()),
        );
    }
    for (name, value) in request.headers.iter() {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        let _ = std::io::Write::write_fmt(&mut out, format_args!("{name}: {value}\r\n"));
    }
    if !request.body.is_empty()
        || matches!(
            request.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    {
        let _ = std::io::Write::write_fmt(
            &mut out,
            format_args!("Content-Length: {}\r\n", request.body.len()),
        );
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&request.body);
    out
}

fn map_read_error(error: std::io::Error) -> CurlError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        CurlError::Timeout(error.to_string())
    } else {
        CurlError::Recv(error.to_string())
    }
}

fn map_write_error(error: std::io::Error) -> CurlError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        CurlError::Timeout(error.to_string())
    } else {
        CurlError::Send(error.to_string())
    }
}

fn read_response(
    stream: &mut TcpStream,
    method: &str,
    allow_http09: bool,
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut informational = Vec::new();
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).map_err(map_read_error)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        loop {
            let Some(end) = header_end(&buf) else {
                break;
            };
            if is_informational(&buf[..end]) {
                informational.push(buf[..end].to_vec());
                buf.drain(..end);
                continue;
            }
            if method == "HEAD" {
                return Ok((buf[..end].to_vec(), informational));
            }
            let (content_length, chunked) = response_body_shape(&buf[..end]);
            if chunked {
                if let Some(body_end) = chunked_end(&buf[end..]) {
                    return Ok((buf[..end + body_end].to_vec(), informational));
                }
            } else if let Some(length) = content_length {
                if buf.len() >= end + length {
                    return Ok((buf[..end + length].to_vec(), informational));
                }
            } else {
                // Read until the server closes the connection.
            }
            break;
        }
        if buf.len() > 64 * 1024 * 1024 {
            return Err(CurlError::Recv("response too large".to_string()));
        }
    }
    if buf.is_empty() {
        Err(CurlError::EmptyReply)
    } else if header_end(&buf).is_none() && !allow_http09 {
        Err(CurlError::WeirdReply(
            "connection closed before response headers".to_string(),
        ))
    } else {
        Ok((buf, informational))
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    let crlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4);
    // curl's test suite frequently sends LF-only header blocks unless the test
    // file asks for `crlf="headers"`. Pick the earliest terminator so a
    // chunked body's CRLF framing cannot make us swallow the headers.
    let lf = buf
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|p| p + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Returns `(content_length, chunked)` from the header block.
fn is_informational(headers: &[u8]) -> bool {
    let text = String::from_utf8_lossy(headers);
    let Some(line) = text.lines().next() else {
        return false;
    };
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|status| (100..200).contains(&status))
}

fn response_body_shape(headers: &[u8]) -> (Option<usize>, bool) {
    let text = String::from_utf8_lossy(headers);
    let mut length = None;
    let mut chunked = false;
    for line in text.split('\n').skip(1) {
        let line = line.trim_end_matches('\r');
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if let Some(first) = value.split(',').next() {
                if let Ok(n) = first.trim().parse::<usize>() {
                    length = Some(n);
                }
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    (length, chunked)
}

fn chunked_end(body: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        let line_end = body[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let line = &body[pos..line_end];
        let size_part = line.split(|b| *b == b';').next().unwrap_or(line);
        let size = usize::from_str_radix(
            std::str::from_utf8(size_part).ok()?.trim(),
            16,
        )
        .ok()?;
        pos = line_end + 2;
        if size == 0 {
            // Optional trailer section ends with an empty line.
            let trailer_end = body[pos..].windows(4).position(|w| w == b"\r\n\r\n");
            if let Some(offset) = trailer_end {
                return Some(pos + offset + 4);
            }
            if body[pos..].starts_with(b"\r\n") {
                return Some(pos + 2);
            }
            return None;
        }
        if pos + size + 2 > body.len() {
            return None;
        }
        pos += size;
        if body.get(pos..pos + 2) != Some(b"\r\n") {
            return None;
        }
        pos += 2;
    }
}

fn parse_response(raw: &[u8], is_head: bool) -> Result<HttpResponse> {
    if !raw.starts_with(b"HTTP/") {
        return Ok(HttpResponse {
            http_version: "HTTP/0.9".to_string(),
            status: 200,
            reason: "OK".to_string(),
            headers: HeaderMap::new(),
            body: raw.to_vec(),
            remote_ip: None,
            local_ip: None,
            local_port: None,
            informational: Vec::new(),
            newline: "\r\n",
        });
    }
    let end = header_end(raw).ok_or_else(|| {
        CurlError::WeirdReply("missing end of response headers".to_string())
    })?;
    let head = &raw[..end];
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
    let mut content_lengths: Vec<u64> = Vec::new();
    let mut locations: Vec<String> = Vec::new();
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
                    content_lengths.push(parsed);
                }
                // Out-of-range values are ignored and the body is read until
                // the connection closes, matching curl test 395.
            }
        }
        if name.eq_ignore_ascii_case("location") {
            locations.push(value.to_string());
        }
        headers.append(name, value);
    }
    if let Some(first) = content_lengths.first() {
        if content_lengths.iter().any(|value| value != first) {
            return Err(CurlError::WeirdReply(
                "conflicting Content-Length headers".to_string(),
            ));
        }
    }
    if let Some(first) = locations.first() {
        if locations.iter().any(|location| location != first) {
            return Err(CurlError::WeirdReply(
                "conflicting Location headers".to_string(),
            ));
        }
    }
    let body_start = end;
    let (content_length, chunked) = response_body_shape(head);
    let body = if is_head {
        Vec::new()
    } else if chunked {
        decode_chunked(&raw[body_start..])?
    } else if let Some(length) = content_length {
        if raw.len() < body_start + length {
            return Err(CurlError::Recv(format!(
                "response body truncated (wanted {length} bytes)"
            )));
        }
        raw[body_start..body_start + length].to_vec()
    } else {
        raw[body_start..].to_vec()
    };
    let newline = if head.windows(2).any(|window| window == b"\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    Ok(HttpResponse {
        http_version: version.to_string(),
        status,
        reason,
        headers,
        body,
        remote_ip: None,
        local_ip: None,
        local_port: None,
        informational: Vec::new(),
        newline,
    })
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

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = body[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| CurlError::Recv("truncated chunk size".to_string()))?
            + pos;
        let line = &body[pos..line_end];
        let size_part = line.split(|b| *b == b';').next().unwrap_or(line);
        let size = usize::from_str_radix(
            std::str::from_utf8(size_part)
                .map_err(|_| CurlError::Recv("invalid chunk size".to_string()))?
                .trim(),
            16,
        )
        .map_err(|_| CurlError::Recv("invalid chunk size".to_string()))?;
        pos = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if pos + size + 2 > body.len() {
            return Err(CurlError::Recv("truncated chunk".to_string()));
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size;
        if body.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(CurlError::Recv("malformed chunk terminator".to_string()));
        }
        pos += 2;
    }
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
