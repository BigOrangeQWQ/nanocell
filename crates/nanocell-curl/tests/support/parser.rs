//! A small line-oriented parser for curl's `<testcase>` XML-ish test files.
//!
//! The format is documented in `curl/docs/tests/FILEFORMAT.md`. Curl's own
//! harness (`tests/getpart.pm`) treats it as line based: a section such as
//! `<reply>` starts at the beginning of a line and a part such as `<data>` is
//! everything up to the matching `</data>` line. We deliberately mirror that
//! instead of pulling in an XML crate: reply bodies frequently contain lines
//! that are not valid XML entities but are sent verbatim on the wire.

/// Attributes of a tag, e.g. `crlf="headers" mode="text"`.
#[derive(Debug, Clone, Default)]
pub struct Attrs {
    entries: Vec<(String, String)>,
}

impl Attrs {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// `true` unless the attribute is present with the value `"no"`.
    pub fn flag(&self, name: &str) -> bool {
        match self.get(name) {
            Some(value) => !value.eq_ignore_ascii_case("no"),
            None => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Part {
    /// Section name: `info`, `reply`, `client` or `verify`.
    pub section: String,
    /// Part name: `data`, `data1`, `protocol`, `file`, ...
    pub name: String,
    pub attrs: Attrs,
    /// Raw part content, newlines preserved.
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Doc {
    pub parts: Vec<Part>,
}

impl Doc {
    pub fn get(&self, section: &str, name: &str) -> Option<&Part> {
        self.parts
            .iter()
            .find(|part| part.section == section && part.name == name)
    }

    #[allow(dead_code)]
    pub fn get_all(&self, section: &str, name: &str) -> Vec<&Part> {
        self.parts
            .iter()
            .filter(|part| part.section == section && part.name == name)
            .collect()
    }

    pub fn has(&self, section: &str, name: &str) -> bool {
        self.get(section, name).is_some()
    }

    /// First part in `section` whose name starts with `prefix` and, when
    /// `suffix_digits` is given, is followed only by digits.
    #[allow(dead_code)]
    pub fn first_numbered(&self, section: &str, prefix: &str) -> Option<&Part> {
        self.parts.iter().find(|part| {
            part.section == section
                && part.name.strip_prefix(prefix).is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                })
        })
    }

    /// Text of a part, with trailing `\r` stripped from each line.
    pub fn text(&self, section: &str, name: &str) -> Option<String> {
        self.get(section, name).map(|part| {
            String::from_utf8_lossy(&part.content)
                .replace("\r\n", "\n")
                .trim_end_matches('\n')
                .to_string()
        })
    }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

/// Parses a (macro-expanded) test file.
pub fn parse(input: &[u8]) -> Result<Doc, String> {
    let mut parts = Vec::new();
    let mut section: Option<String> = None;
    let mut part: Option<Part> = None;
    let mut lineno = 0usize;

    for line in input.split_inclusive(|b| *b == b'\n') {
        lineno += 1;
        let trimmed = trim_ascii(line);
        if trimmed.is_empty() {
            if let Some(current) = part.as_mut() {
                current.content.extend_from_slice(line);
            }
            continue;
        }
        if trimmed.starts_with(b"#") || trimmed.starts_with(b"<!--") {
            // Comments are allowed between parts.
            if part.is_some() {
                // ...but inside a part they are data.
                part.as_mut().unwrap().content.extend_from_slice(line);
            }
            continue;
        }

        if let Some(current) = part.as_mut() {
            let close = format!("</{}", current.name);
            if trimmed.starts_with(close.as_bytes())
                && (trimmed.len() == close.len()
                    || trimmed[close.len()] == b'>'
                    || trimmed[close.len()].is_ascii_whitespace())
            {
                let finished = part.take().unwrap();
                parts.push(finished);
            } else {
                current.content.extend_from_slice(line);
            }
            continue;
        }

        if trimmed.starts_with(b"<") {
            let tag = parse_tag(trimmed)?;
            match tag {
                Some((closing, name, attrs, self_closing)) => {
                    if closing {
                        if section.as_deref() == Some(name.as_str()) {
                            section = None;
                        } else if section.is_none() && name == "testcase" {
                            // end of file
                        }
                        // A closing tag for something we never opened is
                        // ignored, just like curl's parser.
                        continue;
                    }
                    if matches!(name.as_str(), "testcase" | "info" | "reply" | "client" | "verify")
                    {
                        section = Some(name);
                        continue;
                    }
                    if section.is_some() {
                        if self_closing {
                            parts.push(Part {
                                section: section.clone().unwrap(),
                                name,
                                attrs,
                                content: Vec::new(),
                            });
                        } else {
                            part = Some(Part {
                                section: section.clone().unwrap(),
                                name,
                                attrs,
                                content: Vec::new(),
                            });
                        }
                    }
                }
                None => {}
            }
        }
    }

    if let Some(open) = part {
        return Err(format!(
            "unterminated <{}> in section {} (line {lineno})",
            open.name, open.section
        ));
    }
    Ok(Doc { parts })
}

type Tag = (bool, String, Attrs, bool);

fn parse_tag(line: &[u8]) -> Result<Option<Tag>, String> {
    let text = std::str::from_utf8(line)
        .map_err(|_| format!("non-UTF-8 tag line: {}", String::from_utf8_lossy(line)))?;
    let mut rest = text.trim();
    if !rest.starts_with('<') {
        return Ok(None);
    }
    rest = &rest[1..];
    let closing = rest.starts_with('/');
    if closing {
        rest = &rest[1..];
    }
    let name_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(rest.len());
    if name_end == 0 {
        return Ok(None);
    }
    let name = rest[..name_end].to_string();
    let mut tail = &rest[name_end..];
    let self_closing = tail.trim_end().ends_with("/>");
    if let Some(pos) = tail.rfind('>') {
        tail = &tail[..pos];
    }
    let attrs = parse_attrs(tail);
    Ok(Some((closing, name, attrs, self_closing)))
}

fn parse_attrs(input: &str) -> Attrs {
    let mut entries = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
        {
            i += 1;
        }
        if key_start == i {
            i += 1;
            continue;
        }
        let key = input[key_start..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let value = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let value = input[start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
                value
            } else {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                input[start..i].to_string()
            };
            entries.push((key, value));
        } else {
            // A bare attribute such as `sendzero` in older test files.
            entries.push((key, String::new()));
        }
    }
    Attrs { entries }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_and_parts() {
        let doc = parse(
            b"<testcase>\n<info>\n<keywords>\nHTTP\n</keywords>\n</info>\n\
              <reply>\n<data crlf=\"headers\">\nHTTP/1.1 200 OK\n\nbody\n</data>\n\
              <data2 nonewline=\"yes\">\nhello\n</data2>\n</reply>\n\
              <client>\n<server>\nhttp\n</server>\n</client>\n</testcase>\n",
        )
        .unwrap();
        assert_eq!(
            doc.get("reply", "data").unwrap().attrs.get("crlf"),
            Some("headers")
        );
        assert_eq!(
            doc.get("reply", "data").unwrap().content,
            b"HTTP/1.1 200 OK\n\nbody\n".to_vec()
        );
        assert!(doc.get("reply", "data2").unwrap().attrs.flag("nonewline"));
        assert_eq!(doc.text("client", "server").as_deref(), Some("http"));
    }

    #[test]
    fn keeps_xml_looking_body_lines() {
        let doc = parse(b"<reply>\n<data>\n<html>\n</html>\n</data>\n</reply>\n").unwrap();
        assert_eq!(
            doc.get("reply", "data").unwrap().content,
            b"<html>\n</html>\n".to_vec()
        );
    }
}
