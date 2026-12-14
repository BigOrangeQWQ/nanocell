use url::{Position, Url as InnerUrl};

use crate::error::{CurlError, Result};

/// A parsed absolute HTTP(S) URL.
///
/// This is a thin convenience wrapper around the [`url`] crate so the rest of
/// the client does not have to re-implement RFC 3986 / WHATWG URL parsing,
/// relative-reference resolution, IDNA, or percent-encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    inner: InnerUrl,
    /// Raw path preserved for `--path-as-is`; `url` normalizes dot segments.
    raw_path: Option<String>,
}

impl Url {
    /// Parses a URL, defaulting to `http://` when the scheme is omitted.
    ///
    /// This keeps the curl-friendly behaviour scripts rely on (`example.com`,
    /// `127.0.0.1:8080/path`) while delegating all actual parsing to `url`.
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty() {
            return Err(CurlError::MalformedUrl("no URL specified".into()));
        }
        if input.chars().any(char::is_control) {
            return Err(CurlError::MalformedUrl(
                "URL contains illegal characters".into(),
            ));
        }
        let candidate = if has_scheme(input) {
            input.to_string()
        } else {
            format!("http://{input}")
        };
        if let Some((_, rest)) = candidate.split_once("://") {
            if rest.starts_with('/') {
                return Err(CurlError::MalformedUrl(
                    "no host part in the URL".into(),
                ));
            }
        }
        let inner = InnerUrl::parse(&candidate)
            .map_err(|err| CurlError::MalformedUrl(err.to_string()))?;
        match inner.scheme() {
            "http" | "https" => {}
            scheme => return Err(CurlError::UnsupportedProtocol(scheme.to_string())),
        }
        if inner.host_str().is_none() {
            return Err(CurlError::MalformedUrl("no host part in the URL".into()));
        }
        Ok(Self { inner, raw_path: None })
    }

    /// Parses a URL while preserving the literal path for `--path-as-is`.
    pub fn parse_path_as_is(input: &str) -> Result<Self> {
        let mut parsed = Self::parse(input)?;
        parsed.raw_path = raw_path_of(input);
        Ok(parsed)
    }

    pub fn is_https(&self) -> bool {
        self.inner.scheme() == "https"
    }

    pub fn scheme(&self) -> &str {
        self.inner.scheme()
    }

    pub fn host(&self) -> &str {
        self.inner.host_str().unwrap_or("")
    }

    pub fn port(&self) -> u16 {
        self.inner.port_or_known_default().unwrap_or(80)
    }

    pub fn user(&self) -> Option<String> {
        let user = self.inner.username();
        if user.is_empty() && self.inner.password().is_none() {
            None
        } else {
            Some(percent_decode(user))
        }
    }

    pub fn password(&self) -> Option<String> {
        self.inner.password().map(percent_decode)
    }

    pub fn path(&self) -> &str {
        self.inner.path()
    }

    pub fn query(&self) -> Option<&str> {
        self.inner.query()
    }

    pub fn set_query(&mut self, query: Option<String>) {
        self.inner.set_query(query.as_deref());
    }

    pub fn set_path(&mut self, path: &str) {
        self.inner.set_path(path);
    }

    /// `host[:port]`, omitting the scheme's default port.
    pub fn authority(&self) -> String {
        let host = self.host();
        if self.port() == default_port(self.scheme()) {
            host.to_string()
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.port())
        } else {
            format!("{}:{}", host, self.port())
        }
    }

    /// Value for the HTTP `Host` header.
    pub fn host_header(&self) -> String {
        self.authority()
    }

    /// Path plus query, as serialized by `url` (already percent-encoded).
    pub fn request_target(&self) -> String {
        let mut target = self
            .raw_path
            .clone()
            .unwrap_or_else(|| self.path().to_string());
        if let Some(query) = self.query() {
            if !query.is_empty() {
                target.push('?');
                target.push_str(query);
            }
        }
        target
    }

    /// Request target with curl's on-the-wire encoding.
    ///
    /// The `url` crate correctly turns spaces in the path into `%20`; curl's
    /// query writer uses `+` for spaces, so mirror that here.
    pub fn wire_target(&self) -> String {
        let mut target = self
            .raw_path
            .clone()
            .map(|path| path.replace(' ', "%20"))
            .unwrap_or_else(|| self.path().to_string());
        if let Some(query) = self.query() {
            if !query.is_empty() {
                target.push('?');
                target.push_str(&query.replace("%20", "+"));
            }
        }
        target
    }

    /// The URL as shown by `%{url_effective}` and verbose output.
    pub fn effective(&self) -> String {
        self.inner[..Position::AfterQuery].to_string()
    }

    pub fn remote_name(&self) -> String {
        let last = self
            .inner
            .path_segments()
            .and_then(|segments| segments.filter(|s| !s.is_empty()).next_back());
        match last {
            Some(segment) => percent_decode(segment),
            None => "curl_response".to_string(),
        }
    }

    /// Resolves an HTTP `Location` value against this URL.
    pub fn resolve(&self, link: &str) -> Result<Self> {
        let link = link.trim();
        if link.is_empty() {
            return Err(CurlError::MalformedUrl("empty redirect location".into()));
        }
        let inner = self
            .inner
            .join(link)
            .map_err(|err| CurlError::MalformedUrl(err.to_string()))?;
        match inner.scheme() {
            "http" | "https" => Ok(Self { inner, raw_path: None }),
            scheme => Err(CurlError::UnsupportedProtocol(scheme.to_string())),
        }
    }

    /// Appends already-decoded query pairs using form-urlencoding rules.
    pub fn append_query_pairs(&mut self, pairs: &[(String, String)]) {
        if pairs.is_empty() {
            return;
        }
        let mut serializer = self.inner.query_pairs_mut();
        for (name, value) in pairs {
            if name.is_empty() {
                serializer.append_key_only(value);
            } else {
                serializer.append_pair(name, value);
            }
        }
    }
}

fn raw_path_of(input: &str) -> Option<String> {
    let (_, after_scheme) = input.split_once("://")?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let rest = &after_scheme[authority_end..];
    if !rest.starts_with('/') {
        return None;
    }
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn has_scheme(input: &str) -> bool {
    let Some(pos) = input.find("://") else {
        return false;
    };
    let candidate = &input[..pos];
    !candidate.is_empty()
        && candidate
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && candidate
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

fn percent_decode(input: &str) -> String {
    percent_encoding::percent_decode_str(input)
        .decode_utf8_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_urls() {
        let u = Url::parse("http://example.com/a/b?x=1#frag").unwrap();
        assert_eq!(u.scheme(), "http");
        assert_eq!(u.host(), "example.com");
        assert_eq!(u.port(), 80);
        assert_eq!(u.path(), "/a/b");
        assert_eq!(u.query(), Some("x=1"));
        assert_eq!(u.request_target(), "/a/b?x=1");
        assert_eq!(u.effective(), "http://example.com/a/b?x=1");
    }

    #[test]
    fn defaults_scheme_and_path() {
        let u = Url::parse("127.0.0.1:8080").unwrap();
        assert_eq!(u.scheme(), "http");
        assert_eq!(u.host(), "127.0.0.1");
        assert_eq!(u.port(), 8080);
        assert_eq!(u.path(), "/");
        assert_eq!(u.authority(), "127.0.0.1:8080");
    }

    #[test]
    fn parses_userinfo_and_ipv6() {
        let u = Url::parse("https://user:pa%20ss@[::1]:8443/x").unwrap();
        assert_eq!(u.user().as_deref(), Some("user"));
        assert_eq!(u.password().as_deref(), Some("pa ss"));
        assert_eq!(u.host(), "[::1]");
        assert_eq!(u.port(), 8443);
        assert_eq!(u.authority(), "[::1]:8443");
        assert!(u.is_https());
    }

    #[test]
    fn rejects_bad_urls() {
        assert!(matches!(Url::parse(""), Err(CurlError::MalformedUrl(_))));
        assert!(matches!(
            Url::parse("ftp://example.com/"),
            Err(CurlError::UnsupportedProtocol(_))
        ));
        assert!(matches!(
            Url::parse("http:///path"),
            Err(CurlError::MalformedUrl(_))
        ));
        // `url` accepts port 0; the connect attempt will fail later.
        assert!(Url::parse("http://example.com:0/").is_ok());
    }

    #[test]
    fn resolves_redirects() {
        let base = Url::parse("http://example.com/a/b/c?q=1").unwrap();
        assert_eq!(
            base.resolve("/root").unwrap().effective(),
            "http://example.com/root"
        );
        assert_eq!(
            base.resolve("d?x=2").unwrap().effective(),
            "http://example.com/a/b/d?x=2"
        );
        assert_eq!(
            base.resolve("../up").unwrap().effective(),
            "http://example.com/a/up"
        );
        assert_eq!(
            base.resolve("//other/x").unwrap().effective(),
            "http://other/x"
        );
        assert_eq!(
            base.resolve("https://secure/x").unwrap().effective(),
            "https://secure/x"
        );
        assert_eq!(
            base.resolve("?only=query").unwrap().effective(),
            "http://example.com/a/b/c?only=query"
        );
    }

    #[test]
    fn query_pairs_are_encoded_and_appended() {
        let mut u = Url::parse("http://example.com/p?a=1").unwrap();
        u.append_query_pairs(&[
            ("sort".to_string(), "by name".to_string()),
            ("x".to_string(), "a/b".to_string()),
        ]);
        assert_eq!(u.query(), Some("a=1&sort=by+name&x=a%2Fb"));
    }

    #[test]
    fn wire_target_encodes_spaces_like_curl() {
        let u = Url::parse("http://example.com/a b/c?x=d e&y=1").unwrap();
        assert_eq!(u.wire_target(), "/a%20b/c?x=d+e&y=1");
        let u = Url::parse("http://example.com/%2F?x=%2F").unwrap();
        assert_eq!(u.wire_target(), "/%2F?x=%2F");
        let u = Url::parse("http://example.com/we/want/[]/page/1290").unwrap();
        assert_eq!(u.wire_target(), "/we/want/[]/page/1290");
    }

    #[test]
    fn remote_name_handles_trailing_slash() {
        let u = Url::parse("http://example.com/a/file.txt").unwrap();
        assert_eq!(u.remote_name(), "file.txt");
        let u = Url::parse("http://example.com/a/").unwrap();
        assert_eq!(u.remote_name(), "a");
    }
}
