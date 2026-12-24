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
            self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
            self.entries.insert(pos, (name, value));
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

/// Parses a curl-style seconds value (`2`, `0.5`).
pub fn parse_seconds(value: &str) -> Option<Duration> {
    let secs: f64 = value.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(secs).ok()
}

/// Formats a duration in seconds with six decimals, like curl's time variables.
pub fn format_seconds(duration: Duration) -> String {
    format!("{:.6}", duration.as_secs_f64())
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
/// (`N = 1, 2, ...`).
pub fn unique_path(path: &Path, sep: char) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    for n in 1u32.. {
        let candidate = PathBuf::from(format!("{}{sep}{n}", path.display()));
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}

/// Extracts a safe local filename from `url`'s final path segment, or `fallback`
/// when the path ends with `/`, is empty, or decodes to `.` / `..` / a path
/// containing `/`.
pub fn remote_name_or(url: &Url, fallback: &str) -> String {
    let last = url.path().rsplit('/').next().unwrap_or("");
    let decoded = percent_encoding::percent_decode_str(last).decode_utf8_lossy();
    if decoded.is_empty() || decoded == "." || decoded == ".." || decoded.contains('/') {
        fallback.to_string()
    } else {
        decoded.into_owned()
    }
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

/// Encodes `parts` as a `multipart/form-data` body, returning `(body, boundary)`.
pub fn encode_multipart(parts: &[MultipartPart<'_>]) -> (Vec<u8>, String) {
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
    let mut body = Vec::new();
    for part in parts {
        let _ = write!(
            body,
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
            part.name
        );
        if let Some(filename) = &part.filename {
            let _ = write!(body, "; filename=\"{filename}\"");
        }
        body.extend_from_slice(b"\r\n");
        if let Some(ct) = &part.content_type {
            let _ = write!(body, "Content-Type: {ct}\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&part.data);
        body.extend_from_slice(b"\r\n");
    }
    let _ = write!(body, "--{boundary}--\r\n");
    (body, boundary)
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
    body: &mut Vec<u8>,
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
    if !keep_auth && (next.host() != url.host() || next.port() != url.port()) {
        headers.remove("authorization");
    }
    if downgrade_body {
        if !keep_method && method != "HEAD" {
            *method = "GET".to_string();
        }
        body.clear();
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
        assert_eq!(format_seconds(Duration::from_millis(1250)), "1.250000");
    }


}
