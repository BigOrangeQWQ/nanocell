//! A tiny HTTP/1.x test server, modelled on curl's `tests/server/sws.c`.
//!
//! It listens on `127.0.0.1:0`, reads one request per connection, records the
//! exact bytes it received (for `<verify><protocol>` / `<verify><upload>`) and
//! writes the reply selected by the request path.
//!
//! Curl's test server selects the reply from the number in the *last* path
//! segment: a segment such as `110002` means "test 11, reply part 2". We keep
//! that convention because redirect tests rely on it.
//!
//! The server always closes the connection after one reply. nanocell's curl
//! sends `Connection: close` and never pipelines, so connection reuse cannot
//! be observed in these tests; always closing also avoids a deadlock for reply
//! bodies without `Content-Length`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Request {
    /// Bytes exactly as received, headers and body.
    pub raw: Vec<u8>,
    pub method: String,
    pub target: String,
    pub version: String,
    /// Lower-cased header names, values trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Default)]
struct Shared {
    responses: HashMap<u64, Vec<u8>>,
    requests: Vec<Request>,
    error: Option<String>,
    bounce: bool,
    last_part: u64,
}

pub struct Server {
    port: u16,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start() -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_shared = Arc::clone(&shared);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name(format!("curl-test-server-{port}"))
            .spawn(move || accept_loop(listener, thread_shared, thread_stop))
            .map_err(|err| io::Error::other(err.to_string()))?;
        // Readiness probe: wait until the accept loop actually owns the
        // listener. Without this, a fast client can connect before the server
        // thread starts, and `shutdown` may stop the loop before it accepts.
        let _ = TcpStream::connect(("127.0.0.1", port));
        Ok(Self {
            port,
            shared,
            stop,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn set_responses(&self, responses: HashMap<u64, Vec<u8>>) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.responses = responses;
        }
    }

    #[allow(dead_code)]
    pub fn requests(&self) -> Vec<Request> {
        self.shared
            .lock()
            .map(|shared| shared.requests.clone())
            .unwrap_or_default()
    }

    /// Stops the server and returns everything it observed.
    pub fn shutdown(mut self) -> (Vec<Request>, Option<String>) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake a blocking `accept` so the loop can observe the stop flag.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let shared = Arc::clone(&self.shared);
        let guard = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.requests.clone(), guard.error.clone())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Mutex<Shared>>, stop: Arc<AtomicBool>) {
    let mut handled = 0usize;
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                handled += 1;
                if handled > 512 {
                    break;
                }
                if let Err(err) = handle_connection(stream, &shared) {
                    if let Ok(mut state) = shared.lock() {
                        if state.error.is_none() {
                            state.error = Some(err.to_string());
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
}

fn handle_connection(mut stream: TcpStream, shared: &Arc<Mutex<Shared>>) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = header_end(&buf) {
            break end;
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                if std::env::var_os("CURL_SUITE_DEBUG").is_some() {
                    eprintln!("server: EOF while reading headers, {} bytes", buf.len());
                }
                if buf.is_empty() {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client closed before end of headers",
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        if buf.len() > MAX_BODY {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request too large"));
        }
    };

    let head = buf[..header_end].to_vec();
    let mut request = parse_head(&head)?;

    // `Expect: 100-continue` handling, just like curl's sws.
    if request
        .header("expect")
        .is_some_and(|value| value.to_ascii_lowercase().contains("100-continue"))
    {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }

    if request
        .header("content-length")
        .is_some_and(|value| !value.is_empty())
    {
        let length: usize = request
            .header("content-length")
            .unwrap_or("0")
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length"))?;
        if length > MAX_BODY {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
        }
        while buf.len() < header_end + length {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        let end = (header_end + length).min(buf.len());
        request.body = buf[header_end..end].to_vec();
    } else if request
        .header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        // Read (and decode) a chunked request body.
        loop {
            if let Some(body) = decode_chunks(&buf[header_end..]) {
                request.body = body;
                break;
            }
            match stream.read(&mut chunk) {
                Ok(0) => {
                    request.body = decode_chunks(&buf[header_end..]).unwrap_or_default();
                    break;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => {
                    request.body = decode_chunks(&buf[header_end..]).unwrap_or_default();
                    break;
                }
            }
            if buf.len() > MAX_BODY {
                break;
            }
        }
    }

    request.raw = buf[..].to_vec();

    // Pick the reply part.
    let requested_part = part_from_target(&request.target);
    let (response, close_after) = {
        let mut state = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let part = if state.bounce {
            state.last_part.saturating_add(1)
        } else {
            requested_part
        };
        let response = state.responses.get(&part).cloned();
        let bounce = response
            .as_deref()
            .is_some_and(|data| contains(data, b"swsbounce"));
        let close_after = response
            .as_deref()
            .map_or(true, |data| data.is_empty() || contains(data, b"swsclose"));
        state.last_part = part;
        state.bounce = bounce;
        state.requests.push(request);
        (response, close_after)
    };

    if std::env::var_os("CURL_SUITE_DEBUG").is_some() {
        eprintln!(
            "server: {} {} -> part {} response={:?} close={}",
            request_method(&buf),
            request_target(&buf),
            requested_part,
            response.as_ref().map(|r| r.len()),
            close_after
        );
    }
    if let Some(response) = response {
        if !response.is_empty() {
            stream.write_all(&response)?;
            stream.flush()?;
        }
    }
    let _ = close_after;
    // Always finish this connection with a clean FIN. `Shutdown::Both` can
    // turn the close into an RST on some platforms, which the client then
    // reports as a receive error instead of the response the test expects.
    // All request bytes have been consumed, so a half close is sufficient.
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn request_method(buf: &[u8]) -> String {
    String::from_utf8_lossy(buf)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

fn request_target(buf: &[u8]) -> String {
    String::from_utf8_lossy(buf)
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some(pos + 2);
    }
    None
}

fn parse_head(head: &[u8]) -> io::Result<Request> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n');
    let request_line = lines.next().unwrap_or_default().trim_end_matches('\r');
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let version = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad request line: {request_line:?}"),
        ));
    }
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                let last: &mut (String, String) = last;
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok(Request {
        raw: Vec::new(),
        method,
        target,
        version,
        headers,
        body: Vec::new(),
    })
}

/// Determines the reply part number from the last path segment, mirroring
/// curl's sws.c: digits greater than 10000 encode `test * 10000 + part`.
fn part_from_target(target: &str) -> u64 {
    let path = target.split(['?', '#']).next().unwrap_or(target);
    let Some(slash) = path.rfind('/') else {
        return 0;
    };
    let digits: String = path[slash + 1..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if let Ok(number) = digits.parse::<u64>() {
        if number > 10000 {
            return number % 10000;
        }
    }
    // Redirect tests can move the encoded test/part number into the query
    // string, e.g. `...?testcase=/40002`. curl's sws falls back to the command
    // file's `Testnum`; mirror that by scanning the whole target for a
    // five-digit or larger number and taking the last one.
    let mut fallback = 0;
    let mut current = 0u64;
    let mut digits = 0;
    for ch in target.chars() {
        if let Some(digit) = ch.to_digit(10) {
            current = current.saturating_mul(10).saturating_add(digit as u64);
            digits += 1;
        } else {
            if digits >= 5 && current > 10000 {
                fallback = current;
            }
            current = 0;
            digits = 0;
        }
    }
    if digits >= 5 && current > 10000 {
        fallback = current;
    }
    if fallback > 0 {
        fallback % 10000
    } else {
        0
    }
}

fn read_chunk_size(buf: &[u8]) -> Option<(usize, usize)> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&buf[..line_end]).ok()?;
    let size_text = line.split(';').next()?.trim();
    let size = usize::from_str_radix(size_text, 16).ok()?;
    Some((size, line_end + 2))
}

fn decode_chunks(buf: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let (size, line_end) = read_chunk_size(&buf[offset..])?;
        let start = offset + line_end;
        if size == 0 {
            return Some(out);
        }
        let end = start + size;
        if end > buf.len() {
            return None;
        }
        out.extend_from_slice(&buf[start..end]);
        offset = end + 2;
        if offset > buf.len() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_part_from_last_segment() {
        assert_eq!(part_from_target("/want/11"), 0);
        assert_eq!(part_from_target("/want/data/110002.txt?x=1"), 2);
        assert_eq!(part_from_target("/10110002"), 2);
        assert_eq!(part_from_target("/"), 0);
    }

    #[test]
    fn decodes_chunks() {
        let raw = b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(decode_chunks(raw), Some(b"abcde".to_vec()));
    }
}
