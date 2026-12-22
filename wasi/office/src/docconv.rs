use std::borrow::Cow;
use std::io::{Cursor, Read};

use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;

use crate::util::{format_md_table, xml_attr_str, xml_general_ref_str};

// ==================== HTML -> Markdown ====================

fn unescape_plain_ampersands(md: &str) -> String {
    if !md.contains("\\&") {
        return md.to_string();
    }
    let mut out = String::with_capacity(md.len());
    let bytes = md.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
            let rest = &md[i + 2..];
            let looks_like_entity = rest
                .find(';')
                .filter(|&p| p > 0 && p <= 16)
                .is_some_and(|p| {
                    rest[..p]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'#')
                });
            if !looks_like_entity {
                out.push('&');
                i += 2;
                continue;
            }
        }
        let ch = md[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn html_to_markdown(bytes: &[u8]) -> Result<String, String> {
    let text: Cow<'_, str> = match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => encoding_rs::GB18030.decode(bytes).0,
    };

    let converter = htmd::HtmlToMarkdown::builder()
        .options(htmd::options::Options {
            pad_table_cells: false,
            bullet_list_marker: htmd::options::BulletListMarker::Dash,
            ul_bullet_spacing: 1,
            ol_number_spacing: 1,
            bare_pre_as_code_block: true,
            ..htmd::options::Options::default()
        })
        .skip_tags(vec!["script", "style", "noscript", "head", "svg", "template"])
        .build();

    let raw_md = converter
        .convert(text.as_ref())
        .map_err(|e| format!("HTML to Markdown conversion failed: {e}"))?;
    let mut md = unescape_plain_ampersands(&raw_md);
    if !md.is_empty() && !md.ends_with('\n') {
        md.push('\n');
    }
    Ok(md)
}

// ==================== RTF -> Markdown ====================

pub fn rtf_to_markdown(bytes: &[u8]) -> Result<String, String> {
    let text: Cow<'_, str> = match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => encoding_rs::WINDOWS_1252.decode(bytes).0,
    };
    let src = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if src.is_empty() {
        return Ok(String::new());
    }

    let raw_tokens =
        rtf_parser::Lexer::scan(src).map_err(|e| format!("RTF lex error: {e}"))?;

    // rtf-parser's Parser ignores ControlWord::Par when building body text, so expand
    // `\par` into paragraph breaks (`\n\n`) via `ControlWord::Line` tokens.
    let mut tokens = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        match tok {
            rtf_parser::Token::ControlSymbol((rtf_parser::ControlWord::Par, _)) => {
                tokens.push(rtf_parser::Token::ControlSymbol((
                    rtf_parser::ControlWord::Line,
                    rtf_parser::Property::None,
                )));
                tokens.push(rtf_parser::Token::ControlSymbol((
                    rtf_parser::ControlWord::Line,
                    rtf_parser::Property::None,
                )));
            }
            other => tokens.push(other),
        }
    }

    let doc = rtf_parser::Parser::new(tokens)
        .parse()
        .map_err(|e| format!("RTF parse error: {e}"))?;

    let mut out = String::new();
    for block in &doc.body {
        let s = block.text.as_str();
        if s.is_empty() {
            continue;
        }
        let has_inline_style = (block.painter.bold || block.painter.italic)
            && !s.contains('\n')
            && !s.trim().is_empty();
        if has_inline_style {
            let lead = s.len() - s.trim_start().len();
            let trail = s.len() - s.trim_end().len();
            let core = &s[lead..s.len() - trail];
            out.push_str(&s[..lead]);
            let marker = match (block.painter.bold, block.painter.italic) {
                (true, true) => "***",
                (true, false) => "**",
                (false, true) => "*",
                (false, false) => "",
            };
            out.push_str(marker);
            out.push_str(core);
            out.push_str(marker);
            out.push_str(&s[s.len() - trail..]);
        } else {
            out.push_str(s);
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
    let trimmed = cleaned.trim().to_string();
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
