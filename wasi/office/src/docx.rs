use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use lexopt::prelude::*;
use quick_xml::events::Event;
use quick_xml::Reader as XmlReader;
use serde::{Deserialize, Serialize};

use crate::ooxml_common::{
    OoxmlMetadata as DocxMetadata, parse_core_properties, replace_placeholders_in_xml_paragraphs,
};
use crate::util::{
    extract_zip_media, format_md_table, lexopt_next_str, lexopt_val_str, load_template_vars,
    read_input_bytes, write_bytes_output, write_text_output, xml_attr_str, xml_escape,
    xml_general_ref_str,
};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum DocxBlock {
    Heading { level: u8, text: String },
    Paragraph { text: String, list: bool },
    Table { rows: Vec<Vec<String>> },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocxComment {
    pub id: String,
    pub author: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocxDocument {
    pub metadata: DocxMetadata,
    pub blocks: Vec<DocxBlock>,
    pub comments: Vec<DocxComment>,
    pub media_files: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocxInfo {
    pub format: &'static str,
    pub metadata: DocxMetadata,
    pub headings: Vec<String>,
    pub paragraph_count: usize,
    pub table_count: usize,
    pub comment_count: usize,
    pub media_files: Vec<String>,
}

fn heading_level_from_style(style: &str) -> Option<u8> {
    let lower = style.to_ascii_lowercase();
    if lower == "title" {
        return Some(1);
    }
    if lower == "subtitle" {
        return Some(2);
    }
    if let Some(rest) = lower.strip_prefix("heading")
        && let Ok(n) = rest.trim().parse::<u8>()
        && (1..=6).contains(&n)
    {
        return Some(n);
    }
    // Some localized Word templates use plain "1".."6" as style IDs for Heading 1..6
    if let Ok(n) = lower.parse::<u8>()
        && (1..=6).contains(&n)
    {
        return Some(n);
    }
    None
}

fn parse_comments_xml(xml: &[u8]) -> Vec<DocxComment> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut cur_id = String::new();
    let mut cur_author = String::new();
    let mut cur_text = String::new();
    let mut in_comment = false;
    let mut in_text = false;

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "comment" => {
                    in_comment = true;
                    cur_id.clear();
                    cur_author.clear();
                    cur_text.clear();
                    for a in e.attributes().flatten() {
                        match a.key.local_name().as_ref() {
                            "id" => cur_id = xml_attr_str(&a).unwrap_or_default(),
                            "author" => cur_author = xml_attr_str(&a).unwrap_or_default(),
                            _ => {}
                        }
                    }
                }
                "t" if in_comment => in_text = true,
                _ => {}
            },
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "comment" if in_comment => {
                    in_comment = false;
                    let text = cur_text.trim().to_string();
                    if !text.is_empty() {
                        out.push(DocxComment {
                            id: cur_id.clone(),
                            author: cur_author.clone(),
                            text,
                        });
                    }
                }
                "t" => in_text = false,
                "p" if in_comment && !cur_text.is_empty() && !cur_text.ends_with('\n') => {
                    cur_text.push('\n');
                }
                _ => {}
            },
            Ok(Event::Text(t)) if in_comment && in_text => {
                cur_text.push_str(&t.xml10_content());
            }
            Ok(Event::GeneralRef(r)) if in_comment && in_text => {
                if let Some(s) = xml_general_ref_str(&r) {
                    cur_text.push_str(&s);
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

pub fn parse_docx(bytes: &[u8], include_revisions: bool) -> Result<DocxDocument, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("failed to open docx archive: {e}"))?;

    let mut media_files = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index_raw(i)
            && let Ok(name) = f.name()
            && name.starts_with("word/media/")
            && !f.is_dir()
        {
            media_files.push(name.trim_start_matches("word/media/").to_string());
        }
    }
    media_files.sort();

    let metadata = match archive.by_name("docProps/core.xml") {
        Ok(mut f) => {
            let mut xml = Vec::new();
            let _ = f.read_to_end(&mut xml);
            parse_core_properties(&xml)
        }
        Err(_) => DocxMetadata::default(),
    };

    let comments = match archive.by_name("word/comments.xml") {
        Ok(mut f) => {
            let mut xml = Vec::new();
            let _ = f.read_to_end(&mut xml);
            parse_comments_xml(&xml)
        }
        Err(_) => Vec::new(),
    };

    let mut doc_xml = Vec::new();
    archive
        .by_name("word/document.xml")
        .map_err(|_| "invalid docx: missing word/document.xml".to_string())?
        .read_to_end(&mut doc_xml)
        .map_err(|e| format!("failed to read word/document.xml: {e}"))?;

    let blocks = parse_document_xml(&doc_xml, include_revisions)?;

    Ok(DocxDocument {
        metadata,
        blocks,
        comments,
        media_files,
    })
}

fn parse_document_xml(xml: &[u8], include_revisions: bool) -> Result<Vec<DocxBlock>, String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut blocks = Vec::new();

    // State tracking
    let mut tbl_depth: usize = 0;
    let mut cur_table: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_cell_paras: Vec<String> = Vec::new();

    let mut in_p = false;
    let mut in_t = false;
    let mut in_del = false;
    let mut in_del_text = false;
    let mut p_text = String::new();
    let mut p_heading: Option<u8> = None;
    let mut p_is_list = false;

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "tbl" => {
                    tbl_depth += 1;
                    if tbl_depth == 1 {
                        cur_table.clear();
                    }
                }
                "tr" if tbl_depth == 1 => {
                    cur_row.clear();
                }
                "tc" if tbl_depth == 1 => {
                    cur_cell_paras.clear();
                }
                "p" => {
                    in_p = true;
                    p_text.clear();
                    p_heading = None;
                    p_is_list = false;
                }
                "numPr" if in_p => {
                    p_is_list = true;
                }
                "pStyle" if in_p => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "val"
                            && let Some(v) = xml_attr_str(&a)
                        {
                            p_heading = p_heading.or_else(|| heading_level_from_style(&v));
                        }
                    }
                }
                "outlineLvl" if in_p => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "val"
                            && let Some(v) = xml_attr_str(&a)
                            && let Ok(lvl) = v.parse::<u8>()
                            && lvl < 6
                        {
                            p_heading = p_heading.or(Some(lvl + 1));
                        }
                    }
                }
                "del" if in_p => {
                    in_del = true;
                }
                "t" if in_p => {
                    in_t = true;
                }
                "delText" if in_p => {
                    in_del_text = true;
                }
                _ => {}
            },
            Ok(Event::Empty(e)) => match e.local_name().as_ref() {
                "pStyle" if in_p => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "val"
                            && let Some(v) = xml_attr_str(&a)
                        {
                            p_heading = p_heading.or_else(|| heading_level_from_style(&v));
                        }
                    }
                }
                "outlineLvl" if in_p => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "val"
                            && let Some(v) = xml_attr_str(&a)
                            && let Ok(lvl) = v.parse::<u8>()
                            && lvl < 6
                        {
                            p_heading = p_heading.or(Some(lvl + 1));
                        }
                    }
                }
                "numPr" if in_p => {
                    p_is_list = true;
                }
                "tab" if in_p && (!in_del || include_revisions) => {
                    p_text.push('\t');
                }
                "br" | "cr" if in_p && (!in_del || include_revisions) => {
                    p_text.push('\n');
                }
                _ => {}
            },
            Ok(Event::Text(t)) if in_p => {
                if in_t && !in_del {
                    p_text.push_str(&t.xml10_content());
                } else if in_del_text && include_revisions {
                    p_text.push_str("~~");
                    p_text.push_str(&t.xml10_content());
                    p_text.push_str("~~");
                }
            }
            Ok(Event::GeneralRef(r)) if in_p => {
                if let Some(s) = xml_general_ref_str(&r) {
                    if in_t && !in_del {
                        p_text.push_str(&s);
                    } else if in_del_text && include_revisions {
                        p_text.push_str(&s);
                    }
                }
            }
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "t" => in_t = false,
                "delText" => in_del_text = false,
                "del" => in_del = false,
                "p" if in_p => {
                    in_p = false;
                    let text = p_text.trim().to_string();
                    if tbl_depth >= 1 {
                        if !text.is_empty() {
                            cur_cell_paras.push(text);
                        }
                    } else if !text.is_empty() {
                        if let Some(level) = p_heading {
                            blocks.push(DocxBlock::Heading { level, text });
                        } else {
                            blocks.push(DocxBlock::Paragraph {
                                text,
                                list: p_is_list,
                            });
                        }
                    }
                }
                "tc" if tbl_depth == 1 => {
                    cur_row.push(cur_cell_paras.join("\n"));
                    cur_cell_paras.clear();
                }
                "tr" if tbl_depth == 1 => {
                    if !cur_row.is_empty() {
                        cur_table.push(std::mem::take(&mut cur_row));
                    }
                }
                "tbl" => {
                    if tbl_depth == 1 && !cur_table.is_empty() {
                        blocks.push(DocxBlock::Table {
                            rows: std::mem::take(&mut cur_table),
                        });
                    }
                    tbl_depth = tbl_depth.saturating_sub(1);
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("docx XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(blocks)
}

pub fn render_docx_markdown(doc: &DocxDocument, include_comments: bool) -> String {
    let mut out = String::new();
    for block in &doc.blocks {
        match block {
            DocxBlock::Heading { level, text } => {
                let hashes = "#".repeat((*level).clamp(1, 6) as usize);
                out.push_str(&format!("{hashes} {text}\n\n"));
            }
            DocxBlock::Paragraph { text, list } => {
                if *list {
                    out.push_str(&format!("- {text}\n"));
                } else {
                    out.push_str(text);
                    out.push_str("\n\n");
                }
            }
            DocxBlock::Table { rows } => {
                out.push_str(&format_md_table(rows));
                out.push('\n');
            }
        }
    }
    if include_comments && !doc.comments.is_empty() {
        out.push_str("## Comments\n\n");
        for c in &doc.comments {
            if c.author.is_empty() {
                out.push_str(&format!("- [{}] {}\n", c.id, c.text));
            } else {
                out.push_str(&format!("- [{}] **{}**: {}\n", c.id, c.author, c.text));
            }
        }
    }
    out
}

pub fn render_docx_text(doc: &DocxDocument, include_comments: bool) -> String {
    let mut out = String::new();
    for block in &doc.blocks {
        match block {
            DocxBlock::Heading { text, .. } | DocxBlock::Paragraph { text, .. } => {
                out.push_str(text);
                out.push('\n');
            }
            DocxBlock::Table { rows } => {
                for row in rows {
                    out.push_str(&row.join("\t"));
                    out.push('\n');
                }
            }
        }
    }
    if include_comments && !doc.comments.is_empty() {
        out.push_str("\n--- Comments ---\n");
        for c in &doc.comments {
            out.push_str(&format!("[{}] {}: {}\n", c.id, c.author, c.text));
        }
    }
    out
}

pub fn to_markdown(bytes: &[u8]) -> Result<String, String> {
    let doc = parse_docx(bytes, false)?;
    Ok(render_docx_markdown(&doc, true))
}

pub fn inspect_docx(bytes: &[u8]) -> Result<DocxInfo, String> {
    let doc = parse_docx(bytes, false)?;
    let mut headings = Vec::new();
    let mut paragraph_count = 0usize;
    let mut table_count = 0usize;
    for b in &doc.blocks {
        match b {
            DocxBlock::Heading { level, text } => {
                headings.push(format!("{} {text}", "#".repeat(*level as usize)));
            }
            DocxBlock::Paragraph { .. } => paragraph_count += 1,
            DocxBlock::Table { .. } => table_count += 1,
        }
    }
    Ok(DocxInfo {
        format: "docx",
        metadata: doc.metadata,
        headings,
        paragraph_count,
        table_count,
        comment_count: doc.comments.len(),
        media_files: doc.media_files,
    })
}

pub fn apply_docx_template(
    docx_bytes: &[u8],
    vars: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(docx_bytes))
        .map_err(|e| format!("failed to open docx template: {e}"))?;
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).map_err(|e| e.to_string())?;
            if f.is_dir() {
                continue;
            }
            let name = f.name().map(|c| c.into_owned()).unwrap_or_default();
            let mut data = Vec::new();
            f.read_to_end(&mut data).map_err(|e| e.to_string())?;
            let is_target_xml = name == "word/document.xml"
                || (name.starts_with("word/header") && name.ends_with(".xml"))
                || (name.starts_with("word/footer") && name.ends_with(".xml"));
            if is_target_xml && let Ok(text) = String::from_utf8(data.clone()) {
                let replaced = replace_placeholders_in_xml_paragraphs(
                    &text, "<w:p", "</w:p>", "<w:t", "</w:t>", vars,
                );
                data = replaced.into_bytes();
            }
            zw.start_file(name, options).map_err(|e| e.to_string())?;
            zw.write_all(&data).map_err(|e| e.to_string())?;
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(out_cursor.into_inner())
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum CreateBlock {
    Heading { level: u8, text: String },
    Paragraph { text: String },
    Bullet { text: String },
    Code { text: String },
    Table { rows: Vec<Vec<String>> },
}

#[derive(Debug, Deserialize)]
struct CreateDocSpec {
    title: Option<String>,
    blocks: Vec<CreateBlock>,
}

fn parse_markdown_to_blocks(md: &str) -> Vec<CreateBlock> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = md.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        // Fenced code block
        if trimmed.starts_with("```") {
            i += 1;
            let mut code = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            blocks.push(CreateBlock::Code {
                text: code.join("\n"),
            });
            continue;
        }
        // Headings
        if let Some(rest) = trimmed.strip_prefix('#') {
            let mut level = 1u8;
            let mut r = rest;
            while let Some(next) = r.strip_prefix('#') {
                if level < 6 {
                    level += 1;
                }
                r = next;
            }
            if r.starts_with(' ') {
                blocks.push(CreateBlock::Heading {
                    level,
                    text: r.trim().to_string(),
                });
                i += 1;
                continue;
            }
        }
        // Markdown table
        if trimmed.starts_with('|') && i + 1 < lines.len() && lines[i + 1].trim().starts_with('|')
            && lines[i + 1].contains("---")
        {
            let mut rows = Vec::new();
            let parse_row = |l: &str| -> Vec<String> {
                let s = l.trim().trim_start_matches('|').trim_end_matches('|');
                s.split('|').map(|c| c.trim().to_string()).collect()
            };
            rows.push(parse_row(trimmed));
            i += 2; // skip header + separator
            while i < lines.len() && lines[i].trim().starts_with('|') {
                rows.push(parse_row(lines[i]));
                i += 1;
            }
            blocks.push(CreateBlock::Table { rows });
            continue;
        }
        // Bullet list
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            blocks.push(CreateBlock::Bullet {
                text: rest.trim().to_string(),
            });
            i += 1;
            continue;
        }
        // Regular paragraph (join consecutive plain lines)
        let mut para = vec![trimmed.to_string()];
        i += 1;
        while i < lines.len() {
            let nxt = lines[i].trim();
            if nxt.is_empty()
                || nxt.starts_with('#')
                || nxt.starts_with("```")
                || nxt.starts_with("- ")
                || nxt.starts_with("* ")
                || nxt.starts_with('|')
            {
                break;
            }
            para.push(nxt.to_string());
            i += 1;
        }
        blocks.push(CreateBlock::Paragraph {
            text: para.join(" "),
        });
    }
    blocks
}

pub fn create_docx_from_input(
    input_bytes: &[u8],
    input_path: &str,
    title_override: Option<&str>,
) -> Result<Vec<u8>, String> {
    let raw_str = std::str::from_utf8(input_bytes)
        .map_err(|e| format!("docx create input must be UTF-8: {e}"))?;
    let trimmed = raw_str.trim();

    let (title, blocks) = if input_path.ends_with(".json") || trimmed.starts_with('{') {
        let spec: CreateDocSpec = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON document spec: {e}"))?;
        (
            title_override.map(String::from).or(spec.title),
            spec.blocks,
        )
    } else {
        (
            title_override.map(String::from),
            parse_markdown_to_blocks(raw_str),
        )
    };

    let mut body_xml = String::new();
    for block in &blocks {
        match block {
            CreateBlock::Heading { level, text } => {
                let style = format!("Heading{}", (*level).clamp(1, 6));
                let sz = match level {
                    1 => 32,
                    2 => 26,
                    3 => 22,
                    _ => 20,
                };
                body_xml.push_str(&format!(
                    "<w:p><w:pPr><w:pStyle w:val=\"{style}\"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val=\"{sz}\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                    xml_escape(text)
                ));
            }
            CreateBlock::Paragraph { text } => {
                body_xml.push_str(&format!(
                    "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                    xml_escape(text)
                ));
            }
            CreateBlock::Bullet { text } => {
                body_xml.push_str(&format!(
                    "<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:ind w:left=\"360\"/></w:pPr><w:r><w:t xml:space=\"preserve\">• {}</w:t></w:r></w:p>",
                    xml_escape(text)
                ));
            }
            CreateBlock::Code { text } => {
                for line in text.lines() {
                    body_xml.push_str(&format!(
                        "<w:p><w:r><w:rPr><w:rFonts w:ascii=\"Courier New\" w:hAnsi=\"Courier New\"/><w:sz w:val=\"18\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                        xml_escape(line)
                    ));
                }
            }
            CreateBlock::Table { rows } => {
                body_xml.push_str("<w:tbl><w:tblPr><w:tblBorders><w:top w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/><w:left w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/><w:right w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/><w:insideH w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/><w:insideV w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"auto\"/></w:tblBorders></w:tblPr>");
                for (r_idx, row) in rows.iter().enumerate() {
                    body_xml.push_str("<w:tr>");
                    for cell in row {
                        let bold = if r_idx == 0 { "<w:rPr><w:b/></w:rPr>" } else { "" };
                        body_xml.push_str(&format!(
                            "<w:tc><w:p><w:r>{bold}<w:t xml:space=\"preserve\">{}</w:t></w:r></w:p></w:tc>",
                            xml_escape(cell)
                        ));
                    }
                    body_xml.push_str("</w:tr>");
                }
                body_xml.push_str("</w:tbl>");
            }
        }
    }

    let document_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body_xml}<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr></w:body></w:document>"#
    );

    let title_xml = title
        .as_deref()
        .map(|t| format!("<dc:title>{}</dc:title>", xml_escape(t)))
        .unwrap_or_default();
    let core_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">{title_xml}<dc:creator>nanocell-office</dc:creator></cp:coreProperties>"#
    );

    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>"#;

    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>"#;

    let doc_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"#;

    let styles_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:outlineLvl w:val="0"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:outlineLvl w:val="1"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:outlineLvl w:val="2"/></w:pPr></w:style>
  <w:style w:type="paragraph" w:styleId="ListParagraph"><w:name w:val="List Paragraph"/></w:style>
</w:styles>"#;

    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, content) in [
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("docProps/core.xml", core_xml.as_bytes()),
            ("word/document.xml", document_xml.as_bytes()),
            ("word/styles.xml", styles_xml.as_bytes()),
            ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
        ] {
            zw.start_file(name, options).map_err(|e| e.to_string())?;
            zw.write_all(content).map_err(|e| e.to_string())?;
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(out_cursor.into_inner())
}

pub fn print_help() {
    let _ = write_text_output(
        None,
        "Usage: docx <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info     <file> [--json]\n\
         \x20 read     <file> [--format md|text|json] [--comments] [--revisions] [--extract-images <dir>] [-o <out>]\n\
         \x20 create   <out.docx> --from <in.md|in.json|-> [--title \"...\"]\n\
         \x20 template <in.docx> -o <out.docx> [--vars vars.json] [--var key=val]\n\n\
         Classic aliases: docx2txt <file> [-o <out>], doc2txt <file> [-o <out>]\n",
    );
}

pub fn run_docx(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_info(&args[1..]),
        "read" => run_read(&args[1..]),
        "create" => run_create(&args[1..]),
        "template" => run_template(&args[1..]),
        other => Err(format!("docx: unknown subcommand '{other}' (try 'docx --help')")),
    }
}

pub fn run_docx2txt(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("docx2txt: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: docx2txt <file> [-o <out.txt>]\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("docx2txt: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "docx2txt: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let doc = parse_docx(&bytes, false)?;
    write_text_output(out.as_deref(), &render_docx_text(&doc, false))?;
    Ok(0)
}

fn run_info(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("docx info: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: docx info <file> [--json]\n")?;
                return Ok(0);
            }
            Long("json") => json = true,
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("docx info: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "docx info: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let info = inspect_docx(&bytes)?;
    if json {
        let s = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
        write_text_output(None, &format!("{s}\n"))?;
    } else {
        let mut out = format!(
            "Format: docx\nParagraphs: {}\nTables: {}\nComments: {}\nMedia: {}\n",
            info.paragraph_count,
            info.table_count,
            info.comment_count,
            info.media_files.len()
        );
        if let Some(t) = &info.metadata.title {
            out.push_str(&format!("Title: {t}\n"));
        }
        if let Some(c) = &info.metadata.creator {
            out.push_str(&format!("Creator: {c}\n"));
        }
        if !info.headings.is_empty() {
            out.push_str("Outline:\n");
            for h in &info.headings {
                out.push_str(&format!("  {h}\n"));
            }
        }
        write_text_output(None, &out)?;
    }
    Ok(0)
}

fn run_read(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut format = "md".to_string();
    let mut comments = false;
    let mut revisions = false;
    let mut extract_images: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("docx read: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('f') | Long("format") => {
                format = lexopt_next_str(&mut parser)?.to_ascii_lowercase()
            }
            Long("comments") => comments = true,
            Long("revisions") => revisions = true,
            Long("extract-images") => extract_images = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("docx read: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "docx read: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    if let Some(dir) = extract_images.as_deref() {
        let _ = extract_zip_media(&bytes, "word/media/", dir)?;
    }
    let doc = parse_docx(&bytes, revisions)?;
    let rendered = match format.as_str() {
        "md" | "markdown" => render_docx_markdown(&doc, comments),
        "text" | "txt" => render_docx_text(&doc, comments),
        "json" => format!(
            "{}\n",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        ),
        other => return Err(format!("docx read: unsupported format '{other}'")),
    };
    write_text_output(out.as_deref(), &rendered)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    let mut out_path: Option<String> = None;
    let mut from_path: Option<String> = None;
    let mut title: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("docx create: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("from") | Short('i') => from_path = Some(lexopt_next_str(&mut parser)?),
            Long("title") => title = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => out_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("docx create: {}", other.unexpected())),
        }
    }
    let dest = out_path.ok_or_else(|| "docx create: missing output .docx path".to_string())?;
    let src = from_path.as_deref().unwrap_or("-");
    let input_bytes = read_input_bytes(src)?;
    let docx_bytes = create_docx_from_input(&input_bytes, src, title.as_deref())?;
    write_bytes_output(Some(&dest), &docx_bytes)?;
    Ok(0)
}

fn run_template(args: &[String]) -> Result<i32, String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut vars_file: Option<String> = None;
    let mut inline_vars: Vec<(String, String)> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("docx template: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("vars") => vars_file = Some(lexopt_next_str(&mut parser)?),
            Long("var") => {
                let raw = lexopt_next_str(&mut parser)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("--var expects key=value, got '{raw}'"))?;
                inline_vars.push((k.to_string(), v.to_string()));
            }
            Value(val) => in_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("docx template: {}", other.unexpected())),
        }
    }
    let src = in_path.ok_or_else(|| "docx template: missing input .docx path".to_string())?;
    let dest = out_path.ok_or_else(|| "docx template: missing -o <out.docx>".to_string())?;
    let vars = load_template_vars(vars_file.as_deref(), &inline_vars)?;
    let bytes = read_input_bytes(&src)?;
    let rendered = apply_docx_template(&bytes, &vars)?;
    write_bytes_output(Some(&dest), &rendered)?;
    Ok(0)
}
