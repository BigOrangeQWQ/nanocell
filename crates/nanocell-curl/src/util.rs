use std::time::Duration;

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

/// Percent-encodes everything except RFC 3986 unreserved characters.
///
/// `space_as_plus` is used for `application/x-www-form-urlencoded` data.
pub fn percent_encode(input: &[u8], space_as_plus: bool) -> String {
    use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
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
    Some(Duration::from_secs_f64(secs))
}

/// Formats a duration in seconds with six decimals, like curl's time variables.
pub fn format_seconds(duration: Duration) -> String {
    format!("{:.6}", duration.as_secs_f64())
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
        assert_eq!(format_seconds(Duration::from_millis(1250)), "1.250000");
    }


}
