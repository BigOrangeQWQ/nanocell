use std::borrow::Cow;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{CurlError, Result};
use crate::transport::HttpResponse;
use crate::url::Url;

/// Small case-insensitive, insertion-ordered header multimap.
///
/// HTTP header names are case-insensitive. Keeping insertion order matters for
/// protocol dumps and for deterministic tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderMap {
    entries: Vec<(String, String)>,
}

impl HeaderMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    /// Removes all values for `name` and inserts `value`, preserving the
    /// position of the first previous value when one existed.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        if let Some(pos) = self.position(&name) {
            self.entries[pos] = (name, value);
            let mut idx = pos + 1;
            while idx < self.entries.len() {
                if self.entries[idx].0.eq_ignore_ascii_case(&self.entries[pos].0) {
                    self.entries.remove(idx);
                } else {
                    idx += 1;
                }
            }
        } else {
            self.entries.push((name, value));
        }
    }

    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries.push((name.into(), value.into()));
    }

    pub fn remove(&mut self, name: &str) {
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case(name))
    }
}

/// Standard base64 (RFC 4648) with padding, used for HTTP Basic auth.
pub fn base64_encode(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

/// Formats an HTTP Basic `Authorization` header value (`Basic <base64>`),
/// appending `:` when `credentials` does not already contain one.
pub fn basic_auth_header(credentials: &str) -> String {
    let encoded = if credentials.contains(':') {
        base64_encode(credentials.as_bytes())
    } else {
        base64_encode(format!("{credentials}:").as_bytes())
    };
    format!("Basic {encoded}")
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
///
/// `space_as_plus` is used for `application/x-www-form-urlencoded` data.
pub fn percent_encode(input: &[u8], space_as_plus: bool) -> String {
    use percent_encoding::{percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    let encoded = percent_encode(input, UNRESERVED).to_string();
    if space_as_plus {
        encoded.replace("%20", "+")
    } else {
        encoded
    }
}

/// Reads the next option value from a `lexopt::Parser` as UTF-8.
pub fn lexopt_next_string(parser: &mut lexopt::Parser) -> std::result::Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|_| "non-UTF-8 argument".to_string())
}

/// Returns `true` if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

/// Returns `true` if `name` is a safe single-component local filename
/// (non-empty, not `.` or `..`, and containing no `/`, `\`, or NUL byte).
pub fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
}

/// Parses a curl-style seconds value (`2`, `0.5`).
pub fn parse_seconds(value: &str) -> Option<Duration> {
    let secs: f64 = value.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(secs).ok()
}

/// Standard HTTP reason phrase for common status codes.
pub fn status_reason(status: u16) -> &'static str {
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
        410 => "Gone",
        413 => "Content Too Large",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Returns `path` if it does not exist, or the first non-existent `path{sep}N`
/// (`N = 1, 2, ...`). Falls back to a single directory listing after 16 collisions
/// to avoid O(M^2) repeated `stat` syscalls when many files share a base name.
pub fn unique_path(path: &Path, sep: char) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    const LINEAR_PROBE_LIMIT: u32 = 16;
    for n in 1..=LINEAR_PROBE_LIMIT {
        let candidate = PathBuf::from(format!("{}{sep}{n}", path.display()));
        if !candidate.exists() {
            return candidate;
        }
    }
    if let Some(file_name) = path.file_name().and_then(|s| s.to_str()) {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(entries) = std::fs::read_dir(parent) {
            let prefix = format!("{file_name}{sep}");
            let mut used = std::collections::HashSet::new();
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && let Some(suffix) = name.strip_prefix(&prefix)
                    && let Ok(n) = suffix.parse::<u32>()
                    && n > LINEAR_PROBE_LIMIT
                {
                    used.insert(n);
                }
            }
            for n in (LINEAR_PROBE_LIMIT + 1).. {
                if !used.contains(&n) {
                    let candidate = PathBuf::from(format!("{}{sep}{n}", path.display()));
                    if !candidate.exists() {
                        return candidate;
                    }
                }
            }
        }
    }
    for n in (LINEAR_PROBE_LIMIT + 1).. {
        let candidate = PathBuf::from(format!("{}{sep}{n}", path.display()));
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}

/// Extracts a safe local filename from `url`'s final path segment, or `fallback`
/// when empty or unsafe (`.`, `..`, or containing `/`, `\`, or NUL).
///
/// When `ignore_trailing_slashes` is `true` (curl `-O`), trailing `/` characters
/// are trimmed before extracting the last segment (so `/a/b/` yields `b`, while
/// `/` yields `fallback`).
pub fn remote_name_or_with(url: &Url, fallback: &str, ignore_trailing_slashes: bool) -> String {
    let path = if ignore_trailing_slashes {
        url.path().trim_end_matches('/')
    } else {
        url.path()
    };
    let last = path.rsplit('/').next().unwrap_or("");
    let decoded = percent_encoding::percent_decode_str(last).decode_utf8_lossy();
    if is_safe_filename(&decoded) {
        decoded.into_owned()
    } else {
        fallback.to_string()
    }
}

/// Extracts a safe local filename from `url`'s final path segment, or `fallback`
/// when the path ends with `/`, is empty, or decodes to `.` / `..` / a path
/// containing `/`, `\`, or NUL.
pub fn remote_name_or(url: &Url, fallback: &str) -> String {
    remote_name_or_with(url, fallback, false)
}

/// Guesses a MIME type from a file path, falling back to `application/octet-stream`.
pub fn guess_mime(path: impl AsRef<Path>) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .to_string()
}

/// A single part in a `multipart/form-data` payload (owned or borrowed).
pub struct MultipartPart<'a> {
    pub name: Cow<'a, str>,
    pub filename: Option<Cow<'a, str>>,
    pub content_type: Option<Cow<'a, str>>,
    pub data: Cow<'a, [u8]>,
}

impl<'a> MultipartPart<'a> {
    pub fn new(
        name: impl Into<Cow<'a, str>>,
        filename: Option<Cow<'a, str>>,
        content_type: Option<Cow<'a, str>>,
        data: impl Into<Cow<'a, [u8]>>,
    ) -> Self {
        Self { name: name.into(), filename, content_type, data: data.into() }
    }
}

fn write_quoted_param(out: &mut Vec<u8>, value: &str) {
    for b in value.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\r' => out.extend_from_slice(b"%0D"),
            b'\n' => out.extend_from_slice(b"%0A"),
            other => out.push(other),
        }
    }
}

/// Single-buffer streaming `multipart/form-data` builder that appends fields and file readers
/// directly into one `Vec<u8>` without staging an intermediate `Vec<MultipartPart>` (1x RAM).
pub struct MultipartBuilder {
    body: Vec<u8>,
    boundary: String,
}

impl MultipartBuilder {
    pub fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ SEQ
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        // Match libcurl's 46-byte multipart boundary length.
        let boundary = format!("------------------------------{seed:016x}");
        Self {
            body: Vec::new(),
            boundary,
        }
    }

    pub fn reserve(&mut self, additional: usize) {
        self.body.reserve(additional);
    }

    fn write_part_header(
        &mut self,
        name: &str,
        filename: Option<&str>,
        content_type: Option<&str>,
    ) {
        let _ = write!(
            self.body,
            "--{}\r\nContent-Disposition: form-data; name=\"",
            self.boundary
        );
        write_quoted_param(&mut self.body, name);
        self.body.push(b'"');
        if let Some(filename) = filename {
            self.body.extend_from_slice(b"; filename=\"");
            write_quoted_param(&mut self.body, filename);
            self.body.push(b'"');
        }
        self.body.extend_from_slice(b"\r\n");
        if let Some(ct) = content_type {
            self.body.extend_from_slice(b"Content-Type: ");
            for b in ct.bytes() {
                if b != b'\r' && b != b'\n' {
                    self.body.push(b);
                }
            }
            self.body.extend_from_slice(b"\r\n");
        }
        self.body.extend_from_slice(b"\r\n");
    }

    pub fn push_bytes(
        &mut self,
        name: &str,
        filename: Option<&str>,
        content_type: Option<&str>,
        data: &[u8],
    ) {
        self.write_part_header(name, filename, content_type);
        self.body.extend_from_slice(data);
        self.body.extend_from_slice(b"\r\n");
    }

    pub fn push_reader(
        &mut self,
        name: &str,
        filename: Option<&str>,
        content_type: Option<&str>,
        reader: &mut impl Read,
    ) -> std::io::Result<()> {
        self.write_part_header(name, filename, content_type);
        std::io::copy(reader, &mut self.body)?;
        self.body.extend_from_slice(b"\r\n");
        Ok(())
    }

    pub fn finish(mut self) -> (Vec<u8>, String) {
        let _ = write!(self.body, "--{}--\r\n", self.boundary);
        (self.body, self.boundary)
    }
}

impl Default for MultipartBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes `parts` as a `multipart/form-data` body, returning `(body, boundary)`.
pub fn encode_multipart(parts: &[MultipartPart<'_>]) -> (Vec<u8>, String) {
    let mut builder = MultipartBuilder::new();
    let estimated: usize = parts
        .iter()
        .map(|p| {
            builder.boundary.len()
                + 64
                + p.name.len()
                + p.filename.as_deref().map_or(0, |f| f.len() + 16)
                + p.content_type.as_deref().map_or(0, |c| c.len() + 18)
                + p.data.len()
        })
        .sum::<usize>()
        + builder.boundary.len()
        + 8;
    builder.reserve(estimated);
    for part in parts {
        builder.push_bytes(
            &part.name,
            part.filename.as_deref(),
            part.content_type.as_deref(),
            &part.data,
        );
    }
    builder.finish()
}

/// Default ceiling for HTTP body decompression (256 MiB) to defend against decompression bombs.
pub const MAX_DECOMPRESSED_BODY_BYTES: u64 = 256 * 1024 * 1024;

/// Read at most `max_bytes` from `reader`, returning an error if the stream exceeds the cap.
pub fn read_bounded<R: Read>(reader: R, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let limit = max_bytes.saturating_add(1);
    reader.take(limit).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("decompressed response exceeds maximum size ({max_bytes} bytes)"),
        ));
    }
    Ok(out)
}

/// Decodes `gzip`/`x-gzip`/`deflate` response bodies with a maximum decompressed byte cap.
/// Returns `None` for other encodings so callers can handle `br`/`zstd` separately.
pub fn decode_gzip_deflate_bounded(
    body: &[u8],
    encoding: &str,
    max_bytes: u64,
) -> Option<std::io::Result<Vec<u8>>> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Some(read_bounded(flate2::read::GzDecoder::new(body), max_bytes)),
        "deflate" => {
            if let Ok(out) = read_bounded(flate2::read::ZlibDecoder::new(body), max_bytes) {
                return Some(Ok(out));
            }
            Some(read_bounded(
                flate2::read::DeflateDecoder::new(body),
                max_bytes,
            ))
        }
        _ => None,
    }
}

/// Decodes `gzip`/`x-gzip`/`deflate` response bodies (bounded by [`MAX_DECOMPRESSED_BODY_BYTES`]).
pub fn decode_gzip_deflate(body: &[u8], encoding: &str) -> Option<std::io::Result<Vec<u8>>> {
    decode_gzip_deflate_bounded(body, encoding, MAX_DECOMPRESSED_BODY_BYTES)
}

/// Resolves an HTTP redirect from `resp` and mutates `(url, method, headers, body)`
/// for the next hop. Returns `Ok(true)` if a redirect was applied, `Ok(false)` if
/// `resp` is not a redirect, or `Err(TooManyRedirects)` when `hops >= max_redirects`.
#[allow(clippy::too_many_arguments)]
pub fn follow_redirect(
    url: &mut Url,
    method: &mut String,
    headers: &mut HeaderMap,
    body: &mut std::sync::Arc<[u8]>,
    resp: &HttpResponse,
    hops: u32,
    max_redirects: u32,
    downgrade_body: bool,
    keep_method: bool,
    keep_auth: bool,
) -> Result<bool> {
    if !(300..400).contains(&resp.status) {
        return Ok(false);
    }
    let Some(loc) = resp
        .headers
        .get("location")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };
    if hops >= max_redirects {
        return Err(CurlError::TooManyRedirects(max_redirects));
    }
    let next = url.resolve(loc)?;
    if !keep_auth
        && (next.scheme() != url.scheme()
            || !next.host().eq_ignore_ascii_case(url.host())
            || next.port() != url.port())
    {
        headers.remove("authorization");
    }
    if downgrade_body {
        if !keep_method && method != "HEAD" {
            *method = "GET".to_string();
        }
        *body = std::sync::Arc::from([]);
        headers.remove("content-type");
        headers.remove("content-length");
    }
    *url = next;
    Ok(true)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_map_is_case_insensitive_and_ordered() {
        let mut h = HeaderMap::new();
        h.append("Accept", "*/*");
        h.append("X-Test", "one");
        h.append("x-test", "two");
        assert_eq!(h.get("X-TEST"), Some("one"));
        assert_eq!(h.get_all("X-Test").collect::<Vec<_>>(), vec!["one", "two"]);
        h.set("accept", "text/plain");
        assert_eq!(h.len(), 3);
        assert_eq!(h.entries()[0], ("accept".to_string(), "text/plain".to_string()));
        h.remove("x-test");
        assert!(!h.contains("X-Test"));
        assert!(h.is_empty() == false);
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn percent_encoding_handles_spaces_and_unicode() {
        assert_eq!(percent_encode(b"a b", true), "a+b");
        assert_eq!(percent_encode(b"a b", false), "a%20b");
        assert_eq!(percent_encode(b"a/b?c", false), "a%2Fb%3Fc");
        assert_eq!(percent_encode("é".as_bytes(), false), "%C3%A9");
        assert_eq!(percent_encode(b"-._~", false), "-._~");
    }

    #[test]
    fn seconds_round_trip() {
        assert_eq!(parse_seconds("2"), Some(Duration::from_secs(2)));
        assert_eq!(parse_seconds("0.25"), Some(Duration::from_millis(250)));
        assert_eq!(parse_seconds("-1"), None);
        assert_eq!(parse_seconds("abc"), None);
        assert_eq!(parse_seconds("1e30"), None);
    }

    #[test]
    fn remote_name_sanitizes_traversal_and_special_chars() {
        let u = Url::parse("http://example.com/a/file.txt").unwrap();
        assert_eq!(remote_name_or_with(&u, "curl_response", true), "file.txt");
        let u = Url::parse("http://example.com/a/").unwrap();
        assert_eq!(remote_name_or_with(&u, "curl_response", true), "a");
        assert_eq!(remote_name_or(&u, "index.html"), "index.html");
        for bad in [
            "http://example.com/%2e%2e%2fetc%2fpasswd",
            "http://example.com/%2e%2e",
            "http://example.com/%2e",
            "http://example.com/a%5cb",
            "http://example.com/a%00b",
            "http://example.com/",
        ] {
            let u = Url::parse(bad).unwrap();
            assert_eq!(
                remote_name_or_with(&u, "curl_response", true),
                "curl_response",
                "bad url {bad}"
            );
            assert_eq!(
                remote_name_or(&u, "index.html"),
                "index.html",
                "bad url {bad}"
            );
        }
    }

    #[test]
    fn encode_multipart_escapes_quotes_backslashes_and_crlf() {
        let parts = [MultipartPart::new(
            "a\"b\\c\r\nX-Evil: 1",
            Some(Cow::Borrowed("f\"name\\x\r\nInjected: yes")),
            Some(Cow::Borrowed("text/plain\r\nX-Bad: 2")),
            b"payload".as_slice(),
        )];
        let (body, _boundary) = encode_multipart(&parts);
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("\r\nX-Evil:"));
        assert!(!text.contains("\r\nInjected:"));
        assert!(!text.contains("\r\nX-Bad:"));
        assert!(text.contains(r#"name="a\"b\\c%0D%0AX-Evil: 1""#));
        assert!(text.contains(r#"filename="f\"name\\x%0D%0AInjected: yes""#));
        assert!(text.contains("Content-Type: text/plainX-Bad: 2\r\n"));
    }

    #[test]
    fn follow_redirect_strips_auth_on_scheme_change() {
        let mut url = Url::parse("https://example.com:8080/start").unwrap();
        let mut method = "GET".to_string();
        let mut headers = HeaderMap::new();
        headers.set("Authorization", "Bearer secret");
        let mut body: std::sync::Arc<[u8]> = std::sync::Arc::from([]);
        let mut resp_headers = HeaderMap::new();
        resp_headers.set("Location", "http://example.com:8080/next");
        let resp = HttpResponse {
            http_version: "HTTP/1.1".to_string(),
            status: 302,
            reason: "Found".to_string(),
            headers: resp_headers,
            body: Vec::new(),
            remote_ip: None,
            local_ip: None,
            local_port: None,
            informational: Vec::new(),
            newline: "\r\n",
        };
        let redirected = follow_redirect(
            &mut url, &mut method, &mut headers, &mut body, &resp, 0, 5, false, false, false,
        )
        .unwrap();
        assert!(redirected);
        assert_eq!(url.effective(), "http://example.com:8080/next");
        assert!(!headers.contains("authorization"));
    }
}
