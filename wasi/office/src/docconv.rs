use std::io::{Cursor, Read};

use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;

use crate::util::{format_md_table, xml_attr_str, xml_general_ref_str};

// ==================== HTML -> Markdown ====================

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = input[i..].find(';').filter(|&p| p <= 12) {
                let ent = &input[i + 1..i + semi];
                let decoded = match ent {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" | "#39" | "#x27" => Some("'".to_string()),
                    "nbsp" => Some(" ".to_string()),
                    "mdash" => Some("—".to_string()),
                    "ndash" => Some("–".to_string()),
                    "copy" => Some("©".to_string()),
                    "hellip" => Some("…".to_string()),
                    s if s.starts_with("#x") || s.starts_with("#X") => {
                        u32::from_str_radix(&s[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    }
                    s if s.starts_with('#') => s[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string()),
                    _ => None,
                };
                if let Some(d) = decoded {
                    out.push_str(&d);
                    i += semi + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_attr(tag_body: &str, attr_name: &str) -> Option<String> {
    let lower = tag_body.to_ascii_lowercase();
    let pat = format!("{attr_name}=");
    let pos = lower.find(&pat)?;
    let rest = tag_body[pos + pat.len()..].trim_start();
    if let Some(q) = rest.strip_prefix('"') {
        let end = q.find('"')?;
        Some(decode_html_entities(&q[..end]))
    } else if let Some(q) = rest.strip_prefix('\'') {
        let end = q.find('\'')?;
        Some(decode_html_entities(&q[..end]))
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        Some(decode_html_entities(&rest[..end]))
    }
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

pub fn html_to_markdown(bytes: &[u8]) -> Result<String, String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::GB18030.decode(bytes).0.into_owned(),
    };

    let mut out = String::new();
    let mut skip_depth: usize = 0;
    let mut in_pre = false;
    let mut in_table = false;
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut in_cell = false;
    let mut cur_cell = String::new();
    let mut link_href: Option<String> = None;
    let mut link_text = String::new();
    let mut list_stack: Vec<bool> = Vec::new(); // true = ol, false = ul
    let mut ol_counters: Vec<usize> = Vec::new();
    let mut in_blockquote = false;

    let mut i = 0;
    let n = text.len();

    let push_text = |target: &mut String,
                     in_cell: bool,
                     cur_cell: &mut String,
                     link_href: &Option<String>,
                     link_text: &mut String,
                     chunk: &str| {
        if link_href.is_some() {
            link_text.push_str(chunk);
        } else if in_cell {
            cur_cell.push_str(chunk);
        } else {
            target.push_str(chunk);
        }
    };

    while i < n {
        if text.as_bytes()[i] == b'<' {
            // HTML comment
            if text[i..].starts_with("<!--") {
                if let Some(end) = text[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            let Some(rel_end) = text[i + 1..].find('>') else {
                break;
            };
            let raw_tag = text[i + 1..i + 1 + rel_end].trim();
            i += rel_end + 2;

            if raw_tag.is_empty() || raw_tag.starts_with('!') || raw_tag.starts_with('?') {
                continue;
            }
            let is_closing = raw_tag.starts_with('/');
            let body = if is_closing {
                raw_tag[1..].trim()
            } else {
                raw_tag.trim_end_matches('/').trim()
            };
            let tag_name = body
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();

            if matches!(
                tag_name.as_str(),
                "script" | "style" | "noscript" | "head" | "svg" | "template"
            ) {
                if is_closing {
                    skip_depth = skip_depth.saturating_sub(1);
                } else if !raw_tag.ends_with('/') {
                    skip_depth += 1;
                }
                continue;
            }
            if skip_depth > 0 {
                continue;
            }

            match (tag_name.as_str(), is_closing) {
                ("h1" | "h2" | "h3" | "h4" | "h5" | "h6", false) => {
                    let lvl = tag_name[1..].parse::<usize>().unwrap_or(1);
                    if !out.ends_with("\n\n") && !out.is_empty() {
                        out.push_str("\n\n");
                    }
                    for _ in 0..lvl {
                        out.push('#');
                    }
                    out.push(' ');
                }
                ("h1" | "h2" | "h3" | "h4" | "h5" | "h6", true) => {
                    out.push_str("\n\n");
                }
                ("p" | "div" | "section" | "article", false) => {
                    if !in_cell && !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    if in_blockquote && !in_cell {
                        out.push_str("> ");
                    }
                }
                ("p" | "div" | "section" | "article", true) => {
                    if !in_cell && !out.ends_with("\n\n") {
                        out.push_str("\n\n");
                    }
                }
                ("br", _) => {
                    if in_cell {
                        cur_cell.push(' ');
                    } else {
                        out.push('\n');
                    }
                }
                ("hr", _) => {
                    out.push_str("\n---\n\n");
                }
                ("strong" | "b", false) => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "**");
                }
                ("strong" | "b", true) => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "**");
                }
                ("em" | "i", false) => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "*");
                }
                ("em" | "i", true) => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "*");
                }
                ("code", false) if !in_pre => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "`");
                }
                ("code", true) if !in_pre => {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, "`");
                }
                ("pre", false) => {
                    in_pre = true;
                    out.push_str("\n```\n");
                }
                ("pre", true) => {
                    in_pre = false;
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("```\n\n");
                }
                ("blockquote", false) => {
                    in_blockquote = true;
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                }
                ("blockquote", true) => {
                    in_blockquote = false;
                    out.push('\n');
                }
                ("ul", false) => {
                    list_stack.push(false);
                    ol_counters.push(0);
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                }
                ("ol", false) => {
                    list_stack.push(true);
                    ol_counters.push(0);
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                }
                ("ul" | "ol", true) => {
                    list_stack.pop();
                    ol_counters.pop();
                    if list_stack.is_empty() {
                        out.push('\n');
                    }
                }
                ("li", false) => {
                    let indent = "  ".repeat(list_stack.len().saturating_sub(1));
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    if list_stack.last().copied().unwrap_or(false) {
                        if let Some(c) = ol_counters.last_mut() {
                            *c += 1;
                            out.push_str(&format!("{indent}{c}. "));
                        }
                    } else {
                        out.push_str(&format!("{indent}- "));
                    }
                }
                ("li", true) => {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                ("a", false) => {
                    if let Some(href) = extract_attr(body, "href") {
                        link_href = Some(href);
                        link_text.clear();
                    }
                }
                ("a", true) => {
                    if let Some(href) = link_href.take() {
                        let txt = link_text.trim().to_string();
                        let md = if txt.is_empty() || txt == href {
                            href
                        } else {
                            format!("[{txt}]({href})")
                        };
                        if in_cell {
                            cur_cell.push_str(&md);
                        } else {
                            out.push_str(&md);
                        }
                        link_text.clear();
                    }
                }
                ("table", false) => {
                    in_table = true;
                    table_rows.clear();
                }
                ("table", true) => {
                    if in_table {
                        in_table = false;
                        if !table_rows.is_empty() {
                            if !out.ends_with("\n\n") && !out.is_empty() {
                                out.push_str("\n\n");
                            }
                            out.push_str(&format_md_table(&table_rows));
                            out.push('\n');
                        }
                        table_rows.clear();
                    }
                }
                ("tr", false) if in_table => {
                    cur_row.clear();
                }
                ("tr", true) if in_table => {
                    if !cur_row.is_empty() {
                        table_rows.push(std::mem::take(&mut cur_row));
                    }
                }
                ("td" | "th", false) if in_table => {
                    in_cell = true;
                    cur_cell.clear();
                }
                ("td" | "th", true) if in_table => {
                    in_cell = false;
                    cur_row.push(cur_cell.trim().to_string());
                    cur_cell.clear();
                }
                _ => {}
            }
        } else {
            let next_lt = text[i..].find('<').map(|p| i + p).unwrap_or(n);
            if skip_depth == 0 {
                let raw = &text[i..next_lt];
                let decoded = decode_html_entities(raw);
                let chunk = if in_pre {
                    decoded
                } else {
                    collapse_ws(&decoded)
                };
                if !chunk.trim().is_empty() || in_pre {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, &chunk);
                } else if !chunk.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                    push_text(&mut out, in_cell, &mut cur_cell, &link_href, &mut link_text, " ");
                }
            }
            i = next_lt;
        }
    }

    // Normalize excessive blank lines
    let mut cleaned = String::with_capacity(out.len());
    let mut blank_run = 0usize;
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !cleaned.is_empty() {
                cleaned.push('\n');
            }
        } else {
            blank_run = 0;
            cleaned.push_str(trimmed);
            cleaned.push('\n');
        }
    }
    Ok(cleaned)
}

// ==================== RTF -> Markdown ====================

pub fn rtf_to_markdown(bytes: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    let mut stack: Vec<(usize, bool)> = Vec::new(); // (uc_skip, skip_group)
    let mut uc_skip: usize = 1;
    let mut skip_group = false;
    let mut i = 0;
    let n = bytes.len();

    while i < n {
        match bytes[i] {
            b'{' => {
                stack.push((uc_skip, skip_group));
                i += 1;
                // Check for ignorable destination `\*` or known metadata groups
                if i + 1 < n && bytes[i] == b'\\' && bytes[i + 1] == b'*' {
                    skip_group = true;
                    i += 2;
                }
            }
            b'}' => {
                if let Some((prev_uc, prev_skip)) = stack.pop() {
                    uc_skip = prev_uc;
                    skip_group = prev_skip;
                }
                i += 1;
            }
            b'\r' | b'\n' => {
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= n {
                    break;
                }
                match bytes[i] {
                    b'\\' | b'{' | b'}' => {
                        if !skip_group {
                            out.push(bytes[i] as char);
                        }
                        i += 1;
                    }
                    b'~' => {
                        if !skip_group {
                            out.push(' ');
                        }
                        i += 1;
                    }
                    b'\n' | b'\r' => {
                        if !skip_group {
                            out.push('\n');
                        }
                        i += 1;
                    }
                    b'\'' => {
                        // Hex escaped byte `\'xx` (collect consecutive runs to decode multibyte GBK/UTF-8)
                        let mut hex_bytes = Vec::new();
                        while i + 2 < n && bytes[i] == b'\'' {
                            let h1 = bytes[i + 1] as char;
                            let h2 = bytes[i + 2] as char;
                            let pair = format!("{h1}{h2}");
                            if let Ok(val) = u8::from_str_radix(&pair, 16) {
                                hex_bytes.push(val);
                                i += 3;
                                if i < n && bytes[i] == b'\\' && i + 1 < n && bytes[i + 1] == b'\'' {
                                    i += 1;
                                    continue;
                                }
                            }
                            break;
                        }
                        if !skip_group && !hex_bytes.is_empty() {
                            if let Ok(s) = std::str::from_utf8(&hex_bytes) {
                                out.push_str(s);
                            } else {
                                let (cow, _, had_err) = encoding_rs::GB18030.decode(&hex_bytes);
                                if !had_err {
                                    out.push_str(&cow);
                                } else {
                                    out.push_str(&encoding_rs::WINDOWS_1252.decode(&hex_bytes).0);
                                }
                            }
                        }
                    }
                    b if b.is_ascii_alphabetic() => {
                        let start = i;
                        while i < n && bytes[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
                        let mut sign = 1i32;
                        if i < n && bytes[i] == b'-' {
                            sign = -1;
                            i += 1;
                        }
                        let num_start = i;
                        while i < n && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let param: Option<i32> = if i > num_start {
                            std::str::from_utf8(&bytes[num_start..i])
                                .ok()
                                .and_then(|s| s.parse::<i32>().ok())
                                .map(|v| v * sign)
                        } else {
                            None
                        };
                        if i < n && bytes[i] == b' ' {
                            i += 1;
                        }

                        if matches!(
                            word,
                            "fonttbl"
                                | "colortbl"
                                | "stylesheet"
                                | "info"
                                | "pict"
                                | "object"
                                | "header"
                                | "footer"
                                | "listtable"
                                | "listoverridetable"
                                | "revtbl"
                                | "rsidtbl"
                                | "generator"
                                | "mmathPr"
                        ) {
                            skip_group = true;
                            continue;
                        }

                        if skip_group {
                            continue;
                        }

                        match word {
                            "par" => out.push_str("\n\n"),
                            "line" => out.push('\n'),
                            "tab" => out.push('\t'),
                            "emdash" => out.push('—'),
                            "endash" => out.push('–'),
                            "lquote" => out.push('\''),
                            "rquote" => out.push('\''),
                            "ldblquote" | "rdblquote" => out.push('"'),
                            "bullet" => out.push_str("- "),
                            "uc" => {
                                if let Some(v) = param {
                                    uc_skip = v.max(0) as usize;
                                }
                            }
                            "u" => {
                                if let Some(code) = param {
                                    let u16_val = if code < 0 {
                                        (code + 65536) as u32
                                    } else {
                                        code as u32
                                    };
                                    if let Some(ch) = char::from_u32(u16_val) {
                                        out.push(ch);
                                    }
                                    // Skip ANSI fallback chars after `\uN`
                                    let mut skipped = 0;
                                    while skipped < uc_skip && i < n {
                                        if bytes[i] == b'\\' && i + 3 < n && bytes[i + 1] == b'\'' {
                                            i += 4;
                                        } else if bytes[i] == b'{' || bytes[i] == b'}' {
                                            break;
                                        } else {
                                            i += 1;
                                        }
                                        skipped += 1;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            b => {
                if !skip_group {
                    out.push(b as char);
                }
                i += 1;
            }
        }
    }

    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("{trimmed}\n"))
    }
}

// ==================== ODT (OpenDocument Text) -> Markdown ====================

pub fn odt_to_markdown(bytes: &[u8]) -> Result<String, String> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("invalid ODT archive: {e}"))?;
    let mut xml = Vec::new();
    archive
        .by_name("content.xml")
        .map_err(|e| format!("ODT missing content.xml: {e}"))?
        .read_to_end(&mut xml)
        .map_err(|e| format!("failed to read ODT content.xml: {e}"))?;

    let mut rdr = XmlReader::from_reader(xml.as_slice());
    let mut buf = Vec::new();
    let mut out = String::new();

    let mut in_heading: Option<u8> = None;
    let mut in_para = false;
    let mut in_list_item = false;
    let mut cur_text = String::new();

    let mut in_table = false;
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut in_cell = false;
    let mut cur_cell = String::new();

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "h" => {
                    let mut lvl = 1u8;
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "outline-level" {
                            if let Some(v) = xml_attr_str(&a).and_then(|s| s.parse::<u8>().ok()) {
                                lvl = v.clamp(1, 6);
                            }
                        }
                    }
                    in_heading = Some(lvl);
                    cur_text.clear();
                }
                "p" => {
                    if in_cell {
                        if !cur_cell.is_empty() {
                            cur_cell.push(' ');
                        }
                    } else {
                        in_para = true;
                        cur_text.clear();
                    }
                }
                "list-item" => in_list_item = true,
                "table" => {
                    in_table = true;
                    table_rows.clear();
                }
                "table-row" if in_table => cur_row.clear(),
                "table-cell" if in_table => {
                    in_cell = true;
                    cur_cell.clear();
                }
                _ => {}
            },
            Ok(Event::Empty(e)) => match e.local_name().as_ref() {
                "s" => {
                    if in_cell {
                        cur_cell.push(' ');
                    } else if in_para || in_heading.is_some() {
                        cur_text.push(' ');
                    }
                }
                "tab" => {
                    if in_cell {
                        cur_cell.push('\t');
                    } else if in_para || in_heading.is_some() {
                        cur_text.push('\t');
                    }
                }
                "line-break" => {
                    if in_cell {
                        cur_cell.push(' ');
                    } else if in_para || in_heading.is_some() {
                        cur_text.push('\n');
                    }
                }
                _ => {}
            },
            Ok(Event::Text(t)) => {
                let s = t.xml10_content();
                if in_cell {
                    cur_cell.push_str(&s);
                } else if in_para || in_heading.is_some() {
                    cur_text.push_str(&s);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some(s) = xml_general_ref_str(&r) {
                    if in_cell {
                        cur_cell.push_str(&s);
                    } else if in_para || in_heading.is_some() {
                        cur_text.push_str(&s);
                    }
                }
            }
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "h" => {
                    if let Some(lvl) = in_heading.take() {
                        let txt = cur_text.trim();
                        if !txt.is_empty() {
                            for _ in 0..lvl {
                                out.push('#');
                            }
                            out.push(' ');
                            out.push_str(txt);
                            out.push_str("\n\n");
                        }
                    }
                }
                "p" if !in_cell => {
                    in_para = false;
                    let txt = cur_text.trim();
                    if !txt.is_empty() {
                        if in_list_item {
                            out.push_str("- ");
                            out.push_str(txt);
                            out.push('\n');
                        } else {
                            out.push_str(txt);
                            out.push_str("\n\n");
                        }
                    }
                }
                "list-item" => in_list_item = false,
                "list" => {
                    if !out.ends_with("\n\n") {
                        out.push('\n');
                    }
                }
                "table-cell" if in_table => {
                    in_cell = false;
                    cur_row.push(cur_cell.trim().to_string());
                    cur_cell.clear();
                }
                "table-row" if in_table => {
                    if !cur_row.is_empty() {
                        table_rows.push(std::mem::take(&mut cur_row));
                    }
                }
                "table" if in_table => {
                    in_table = false;
                    if !table_rows.is_empty() {
                        out.push_str(&format_md_table(&table_rows));
                        out.push('\n');
                    }
                    table_rows.clear();
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("ODT XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(out)
}
