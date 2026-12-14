//! The macro preprocessor used by curl's test suite.
//!
//! Curl expands a test file before the server or the client sees it: first the
//! `%if`/`%else`/`%endif` conditionals, then the variables (`%HOSTIP`,
//! `%HTTPPORT`, ...), then the character macros (`%SP`, `%CR`, ...), then the
//! functional ones (`%b64[...]b64%`, `%hex[...]hex%`, `%repeat[N x ...]%`).
//! Data sections with `crlf="yes|headers"` get their newlines converted while
//! this happens. See `curl/docs/tests/FILEFORMAT.md`.

pub struct Context {
    pub test_number: u32,
    pub port: u16,
    /// Port that is guaranteed to have no listener.
    pub nolisten_port: u16,
    pub version: String,
    pub pwd: std::path::PathBuf,
    pub logdir: std::path::PathBuf,
    pub data_dir: std::path::PathBuf,
    pub user: String,
    pub dev_null: String,
    pub date: String,
    pub features: Vec<String>,
}

impl Context {
    fn variable(&self, name: &str) -> Option<Vec<u8>> {
        let value = match name {
            "HOSTIP" | "CLIENTIP" | "CLIENT6IP-NB" => "127.0.0.1".to_string(),
            "CLIENT6IP" | "HOST6IP" => "127.0.0.1".to_string(),
            "HTTPPORT" => self.port.to_string(),
            "HTTP6PORT" => self.port.to_string(),
            "NOLISTENPORT" => self.nolisten_port.to_string(),
            "TESTNUMBER" => self.test_number.to_string(),
            "VERSION" => self.version.clone(),
            "VERNUM" => self.version.split('-').next().unwrap_or_default().to_string(),
            "USER" => self.user.clone(),
            "PWD" => self.pwd.display().to_string(),
            "FILE_PWD" => self.pwd.display().to_string(),
            "LOGDIR" => self.logdir.display().to_string(),
            "DEV_NULL" => self.dev_null.clone(),
            "DATE" => self.date.clone(),
            "SRCDIR" => self.data_dir.display().to_string(),
            "CURL" => env!("CARGO_BIN_EXE_curl").to_string(),
            "PERL" => "perl".to_string(),
            _ => return None,
        };
        Some(value.into_bytes())
    }

    fn has_feature(&self, name: &str) -> bool {
        self.features.iter().any(|feature| feature == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crlf {
    No,
    All,
    Headers,
}

pub fn preprocess(input: &[u8], ctx: &Context) -> Result<Vec<u8>, String> {
    let lines: Vec<&[u8]> = input.split_inclusive(|b| *b == b'\n').collect();
    let mut out = Vec::with_capacity(input.len());
    let mut crlf = Crlf::No;
    let mut prev_header_line = false;
    let mut show = true;
    let mut show_stack: Vec<bool> = Vec::new();
    let mut alt_stack: Vec<bool> = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let trimmed = trim_start(line);

        if let Some(cond) = directive(trimmed, b"%if ") {
            let cond = String::from_utf8_lossy(cond).trim().to_string();
            let (negated, name) = match cond.strip_prefix('!') {
                Some(rest) => (true, rest.to_string()),
                None => (false, cond),
            };
            let mut value = ctx.has_feature(&name);
            if negated {
                value = !value;
            }
            show_stack.push(show);
            alt_stack.push(if show { !value } else { false });
            if show {
                show = value;
            }
            continue;
        }
        if trimmed.starts_with(b"%else") {
            let alt = alt_stack.last_mut().ok_or("%else without %if")?;
            show = *alt;
            *alt = show;
            continue;
        }
        if trimmed.starts_with(b"%endif") {
            show = show_stack.pop().ok_or("%endif without %if")?;
            alt_stack.pop();
            continue;
        }
        if !show {
            continue;
        }

        // `%for NAME FROM:TO` blocks are used for long generated bodies.
        if let Some(rest) = directive(trimmed, b"%for ") {
            let rest = String::from_utf8_lossy(rest).trim().to_string();
            let mut pieces = rest.split_whitespace();
            let var = pieces.next().ok_or("invalid %for")?;
            let range = pieces.next().ok_or("invalid %for range")?;
            let (from, to) = range.split_once(':').ok_or("invalid %for range")?;
            let mut from: i64 = from.parse().map_err(|_| "invalid %for start")?;
            let to: i64 = to.parse().map_err(|_| "invalid %for end")?;
            let step = if from <= to { 1 } else { -1 };
            let mut block = Vec::new();
            let mut depth = 0usize;
            loop {
                let Some(next) = lines.get(i) else {
                    return Err("unterminated %for".to_string());
                };
                i += 1;
                if directive(trim_start(next), b"%for ").is_some() {
                    depth += 1;
                }
                if trim_start(next).starts_with(b"%endfor") {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                block.push(*next);
            }
            if depth != 0 {
                return Err("nested %for".to_string());
            }
            loop {
                for block_line in &block {
                    let expanded = replace_loop_var(block_line, var, &from.to_string());
                    process_line(&expanded, ctx, &mut out, &mut crlf, &mut prev_header_line)?;
                }
                if from == to {
                    break;
                }
                from += step;
            }
            continue;
        }
        if trimmed.starts_with(b"%endfor") {
            return Err("%endfor without %for".to_string());
        }

        process_line(line, ctx, &mut out, &mut crlf, &mut prev_header_line)?;
    }

    if !show_stack.is_empty() {
        return Err("unterminated %if".to_string());
    }
    Ok(out)
}

fn directive<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(prefix)
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && bytes[start].is_ascii_whitespace() && bytes[start] != b'\n' {
        start += 1;
    }
    &bytes[start..]
}

fn replace_loop_var(line: &[u8], var: &str, value: &str) -> Vec<u8> {
    let needle = format!("%{var}");
    let mut out = Vec::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        if line[i..].starts_with(needle.as_bytes()) {
            let end = i + needle.len();
            let followed_by_word = line
                .get(end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if !followed_by_word {
                out.extend_from_slice(value.as_bytes());
                i = end;
                continue;
            }
        }
        out.push(line[i]);
        i += 1;
    }
    out
}

fn process_line(
    line: &[u8],
    ctx: &Context,
    out: &mut Vec<u8>,
    crlf: &mut Crlf,
    prev_header_line: &mut bool,
) -> Result<(), String> {
    let trimmed = trim_start(line);

    // Track `<data crlf=...>` / `<connect crlf=...>` sections.
    if trimmed.starts_with(b"<data") || trimmed.starts_with(b"<connect") {
        if let Some(tag) = std::str::from_utf8(trimmed).ok().and_then(|line| {
            let end = line.find('>')?;
            Some(&line[..=end])
        }) {
            if tag.contains("crlf=\"yes\"") {
                *crlf = Crlf::All;
            } else if tag.contains("crlf=\"headers\"") {
                *crlf = Crlf::Headers;
            } else {
                *crlf = Crlf::No;
            }
        }
    } else if trimmed.starts_with(b"</data") || trimmed.starts_with(b"</connect") {
        *crlf = Crlf::No;
    }

    let mut expanded = substitute_variables(line, ctx);
    expanded = substitute_chars(&expanded);
    expanded = substitute_funcs(&expanded, ctx)?;

    // Newline conversion happens last, per line, exactly like curl's
    // `subnewlines()`.
    match *crlf {
        Crlf::No => {}
        Crlf::All => force_crlf(&mut expanded),
        Crlf::Headers => {
            if is_header_line(&expanded) {
                force_crlf(&mut expanded);
                *prev_header_line = true;
            } else if expanded == b"\n" && *prev_header_line {
                force_crlf(&mut expanded);
                *prev_header_line = false;
            } else {
                *prev_header_line = false;
            }
        }
    }

    out.extend_from_slice(&expanded);
    Ok(())
}

fn force_crlf(line: &mut Vec<u8>) {
    let mut i = 0;
    while i < line.len() {
        if line[i] == b'\n' {
            let mut start = i;
            while start > 0 && line[start - 1] == b'\r' {
                start -= 1;
            }
            line.splice(start..=i, [b'\r', b'\n']);
            return;
        }
        i += 1;
    }
}

fn is_header_line(line: &[u8]) -> bool {
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.contains('\r') {
        return false;
    }
    if let Some(rest) = text.strip_prefix("HTTP/") {
        let mut parts = rest.splitn(2, ' ');
        let version = parts.next().unwrap_or_default();
        let code = parts.next().unwrap_or_default();
        if matches!(version, "1.0" | "1.1" | "2" | "3")
            && code
                .chars()
                .next()
                .is_some_and(|c| ('1'..='5').contains(&c) || c == '9')
        {
            return true;
        }
    }
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT"] {
        if let Some(rest) = text.strip_prefix(method) {
            if let Some(rest) = rest.strip_prefix(' ') {
                if let Some(pos) = rest.find(" HTTP/") {
                    let target = &rest[..pos];
                    let version = &rest[pos + 1..];
                    if !target.is_empty() && version.starts_with("HTTP/") {
                        return true;
                    }
                }
            }
        }
    }
    if text.starts_with("curl: (") {
        return false;
    }
    if let Some((name, _)) = text.split_once(':') {
        if !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && text.as_bytes().get(name.len()) == Some(&b':')
            && text.as_bytes().get(name.len() + 1) == Some(&b' ')
        {
            return true;
        }
    }
    false
}

fn substitute_variables(line: &[u8], ctx: &Context) -> Vec<u8> {
    let mut current = line.to_vec();
    let mut names: Vec<&str> = vec![
        "HOSTIP", "CLIENTIP", "CLIENT6IP", "CLIENT6IP-NB", "HOST6IP", "HTTPPORT",
        "HTTP6PORT", "NOLISTENPORT", "TESTNUMBER", "VERSION", "VERNUM", "USER", "PWD",
        "FILE_PWD", "LOGDIR", "DEV_NULL", "DATE", "SRCDIR", "CURL", "PERL",
    ];
    // Longest first so `%CLIENT6IP` does not get replaced inside
    // `%CLIENT6IP-NB`.
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    for name in names {
        let Some(value) = ctx.variable(name) else {
            continue;
        };
        let needle = format!("%{name}").into_bytes();
        if current.windows(needle.len()).any(|w| w == needle) {
            current = replace_all_bytes(&current, &needle, &value);
        }
    }
    current
}

fn replace_all_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn substitute_chars(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let rest = &line[i..];
        if rest.starts_with(b"%SP") {
            out.push(b' ');
            i += 3;
        } else if rest.starts_with(b"%TAB") {
            out.push(b'\t');
            i += 4;
        } else if rest.starts_with(b"%CR") {
            out.push(b'\r');
            i += 3;
        } else if rest.starts_with(b"%LT") {
            out.push(b'<');
            i += 3;
        } else if rest.starts_with(b"%GT") {
            out.push(b'>');
            i += 3;
        } else if rest.starts_with(b"%AMP") {
            out.push(b'&');
            i += 4;
        } else {
            out.push(line[i]);
            i += 1;
        }
    }
    out
}

fn substitute_funcs(line: &[u8], ctx: &Context) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let rest = &line[i..];
        if let Some(after) = rest.strip_prefix(b"%b64[") {
            let end = find(after, b"]b64%").ok_or("unterminated %b64[")?;
            let decoded = percent_decode(&after[..end]);
            out.extend_from_slice(base64_encode(&decoded).as_bytes());
            i += 5 + end + 5;
            continue;
        }
        if let Some(after) = rest.strip_prefix(b"%hex[") {
            let end = find(after, b"]hex%").ok_or("unterminated %hex[")?;
            out.extend_from_slice(&percent_decode(&after[..end]));
            i += 5 + end + 5;
            continue;
        }
        if let Some(after) = rest.strip_prefix(b"%repeat[") {
            let end = find(after, b"]%").ok_or("unterminated %repeat[")?;
            let body = &after[..end];
            let (count, template) = parse_repeat(body)?;
            out.extend_from_slice(&template.repeat(count));
            i += 8 + end + 2;
            continue;
        }
        if rest.starts_with(b"%days[") {
            return Err("unsupported %days[] macro".to_string());
        }
        if rest.starts_with(b"%alternatives[") {
            return Err("unsupported %alternatives macro".to_string());
        }
        if rest.starts_with(b"%include ") || rest.starts_with(b"%includetext ") {
            return Err("unsupported %include macro".to_string());
        }
        if rest.starts_with(b"%sha256b64file[") || rest.starts_with(b"%strippemfile[") {
            return Err("unsupported file-hash macro".to_string());
        }
        if rest.starts_with(b"%for ") || rest.starts_with(b"%endfor") {
            return Err("unsupported nested %for".to_string());
        }
        // A known variable that the context does not provide would otherwise
        // be sent literally and silently break a test.
        if rest.starts_with(b"%") {
            let name_len = rest[1..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                .count();
            if name_len > 0 {
                let name = std::str::from_utf8(&rest[1..1 + name_len]).unwrap_or_default();
                if !ctx.has_feature("allow-unknown-macros")
                    && !matches!(
                        name,
                        "EMPTY"
                            | "CR"
                            | "SP"
                            | "TAB"
                            | "AMP"
                            | "GT"
                            | "LT"
                            | "b64"
                            | "hex"
                            | "repeat"
                    )
                    && ctx.variable(name).is_none()
                    && !is_hex_escape(rest)
                {
                    return Err(format!("unsupported macro %{name}"));
                }
            }
        }
        out.push(line[i]);
        i += 1;
    }
    Ok(out)
}

fn is_hex_escape(rest: &[u8]) -> bool {
    rest.len() >= 3
        && rest[0] == b'%'
        && rest[1].is_ascii_hexdigit()
        && rest[2].is_ascii_hexdigit()
}

fn parse_repeat(body: &[u8]) -> Result<(usize, Vec<u8>), String> {
    let sep = find(body, b" x ").ok_or("invalid %repeat syntax")?;
    let count_bytes = percent_decode(&body[..sep]);
    let count_text = String::from_utf8_lossy(&count_bytes);
    let count: usize = count_text
        .trim()
        .parse()
        .map_err(|_| format!("invalid %repeat count: {count_text}"))?;
    if count == 0 {
        return Err("invalid %repeat count 0".to_string());
    }
    let template = percent_decode(&body[sep + 3..]);
    Ok((count, template))
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && input[i + 1].is_ascii_hexdigit()
            && input[i + 2].is_ascii_hexdigit()
        {
            let value = hex_value(input[i + 1]) * 16 + hex_value(input[i + 2]);
            out.push(value);
            i += 3;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 0x3f] as char);
        out.push(TABLE[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Applies the `crlf` / `nonewline` attributes that curl applies when it
/// compares stdout, stderr, protocol dumps or files.
pub fn normalize_part(content: &[u8], crlf: Option<&str>, nonewline: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 16);
    match crlf {
        Some("yes") => {
            for line in content.split_inclusive(|b| *b == b'\n') {
                let mut line = line.to_vec();
                force_crlf(&mut line);
                out.extend_from_slice(&line);
            }
        }
        Some("headers") => {
            let mut prev = false;
            for line in content.split_inclusive(|b| *b == b'\n') {
                let mut line = line.to_vec();
                if is_header_line(&line) {
                    force_crlf(&mut line);
                    prev = true;
                } else if line == b"\n" && prev {
                    force_crlf(&mut line);
                    prev = false;
                } else {
                    prev = false;
                }
                out.extend_from_slice(&line);
            }
        }
        _ => out.extend_from_slice(content),
    }
    if nonewline && out.ends_with(b"\n") {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Context {
        Context {
            test_number: 42,
            port: 1234,
            nolisten_port: 4321,
            version: "0.1.0".to_string(),
            pwd: "/tmp/t".into(),
            logdir: "/tmp/t/log".into(),
            data_dir: "/data".into(),
            user: "tester".to_string(),
            dev_null: "/dev/null".to_string(),
            date: "2026-01-01".to_string(),
            features: vec!["http".to_string(), "cookies".to_string()],
        }
    }

    #[test]
    fn expands_variables_and_chars() {
        let out = preprocess(
            b"GET %SP/%TESTNUMBER%CR\nhttp://%HOSTIP:%HTTPPORT\n",
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            out,
            b"GET  /42\r\nhttp://127.0.0.1:1234\n".to_vec()
        );
    }

    #[test]
    fn expands_b64_hex_and_repeat() {
        let out = preprocess(b"%b64[user:pass]b64%\n%hex[%00%41]hex%\n%repeat[3 x ab]%\n", &ctx())
            .unwrap();
        assert_eq!(out, b"dXNlcjpwYXNz\n\x00A\nababab\n".to_vec());
    }

    #[test]
    fn crlf_headers_keeps_body_alone() {
        let out = preprocess(
            b"<data crlf=\"headers\">\nHTTP/1.1 200 OK\nX: y\n\nbody\n</data>\n",
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            out,
            b"<data crlf=\"headers\">\nHTTP/1.1 200 OK\r\nX: y\r\n\r\nbody\n</data>\n".to_vec()
        );
    }

    #[test]
    fn conditionals_follow_features() {
        let out = preprocess(
            b"%if cookies\ncookie\n%else\nnocookie\n%endif\n%if !cookies\nhidden\n%endif\n",
            &ctx(),
        )
        .unwrap();
        assert_eq!(out, b"cookie\n".to_vec());
    }
}
