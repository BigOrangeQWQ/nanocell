use std::collections::BTreeMap;

use quick_xml::events::Event;
use quick_xml::Reader as XmlReader;
use serde::Serialize;

use crate::util::{apply_template_vars, xml_escape};

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OoxmlMetadata {
    pub title: Option<String>,
    pub creator: Option<String>,
    pub subject: Option<String>,
    pub description: Option<String>,
    pub created: Option<String>,
    pub modified: Option<String>,
}

pub fn parse_core_properties(xml: &[u8]) -> OoxmlMetadata {
    let mut meta = OoxmlMetadata::default();
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut current_tag: Option<String> = None;
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current_tag = Some(e.local_name().as_ref().to_string());
            }
            Ok(Event::End(_)) => {
                current_tag = None;
            }
            Ok(Event::Text(t)) => {
                if let Some(tag) = &current_tag {
                    let val = t.xml10_content();
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        match tag.as_str() {
                            "title" => meta.title = Some(trimmed.to_string()),
                            "creator" => meta.creator = Some(trimmed.to_string()),
                            "subject" => meta.subject = Some(trimmed.to_string()),
                            "description" => meta.description = Some(trimmed.to_string()),
                            "created" => meta.created = Some(trimmed.to_string()),
                            "modified" => meta.modified = Some(trimmed.to_string()),
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    meta
}

/// Replace `{{var}}` placeholders inside OOXML XML (handles placeholders split across
/// consecutive text runs inside a paragraph while preserving the first run's styling).
pub fn replace_placeholders_in_xml_paragraphs(
    xml_str: &str,
    p_open_prefix: &str,
    p_close_tag: &str,
    t_open_prefix: &str,
    t_close_tag: &str,
    vars: &BTreeMap<String, String>,
) -> String {
    if vars.is_empty() || !xml_str.contains("{{") {
        return xml_str.to_string();
    }

    let mut out = String::with_capacity(xml_str.len());
    let mut cursor = 0usize;

    while let Some(rel_start) = xml_str[cursor..].find(p_open_prefix) {
        let p_start = cursor + rel_start;
        let after_prefix = p_start + p_open_prefix.len();
        let valid_tag = xml_str
            .as_bytes()
            .get(after_prefix)
            .is_some_and(|&b| b == b'>' || b == b' ' || b == b'\t' || b == b'\n' || b == b'\r');
        if !valid_tag {
            out.push_str(&xml_str[cursor..after_prefix]);
            cursor = after_prefix;
            continue;
        }
        let Some(rel_end) = xml_str[p_start..].find(p_close_tag) else {
            break;
        };
        let p_end = p_start + rel_end + p_close_tag.len();
        out.push_str(&xml_str[cursor..p_start]);

        let para = &xml_str[p_start..p_end];
        let replaced_para =
            replace_placeholders_in_single_para(para, t_open_prefix, t_close_tag, vars);
        out.push_str(&replaced_para);
        cursor = p_end;
    }
    out.push_str(&xml_str[cursor..]);
    out
}

fn replace_placeholders_in_single_para(
    para: &str,
    t_open_prefix: &str,
    t_close_tag: &str,
    vars: &BTreeMap<String, String>,
) -> String {
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = para[pos..].find(t_open_prefix) {
        let open_start = pos + rel;
        let after = open_start + t_open_prefix.len();
        let valid = para
            .as_bytes()
            .get(after)
            .is_some_and(|&b| b == b'>' || b == b' ' || b == b'\t');
        if !valid {
            pos = after;
            continue;
        }
        let Some(gt_rel) = para[open_start..].find('>') else {
            break;
        };
        let content_start = open_start + gt_rel + 1;
        if para.as_bytes().get(open_start + gt_rel - 1) == Some(&b'/') {
            pos = content_start;
            continue;
        }
        let Some(close_rel) = para[content_start..].find(t_close_tag) else {
            break;
        };
        let content_end = content_start + close_rel;
        let decoded = unescape_basic_xml(&para[content_start..content_end]);
        spans.push((content_start, content_end, decoded));
        pos = content_end + t_close_tag.len();
    }

    if spans.is_empty() {
        return para.to_string();
    }

    let combined: String = spans.iter().map(|(_, _, s)| s.as_str()).collect();
    if !combined.contains("{{") {
        return para.to_string();
    }
    let replaced = apply_template_vars(&combined, vars);
    if replaced == combined {
        return para.to_string();
    }

    let mut out = String::with_capacity(para.len() + replaced.len());
    let mut prev = 0usize;
    for (idx, (c_start, c_end, _)) in spans.iter().enumerate() {
        out.push_str(&para[prev..*c_start]);
        if idx == 0 {
            out.push_str(&xml_escape(&replaced));
        }
        prev = *c_end;
    }
    out.push_str(&para[prev..]);
    out
}

fn unescape_basic_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}
