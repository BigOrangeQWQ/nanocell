use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read, Write};

use lexopt::prelude::*;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader as XmlReader, Writer as XmlWriter};
use serde::{Deserialize, Serialize};

use crate::ooxml_common::{
    OoxmlMetadata as DocxMetadata, parse_core_properties, replace_placeholders_in_xml_paragraphs,
};
use crate::util::{
    extract_zip_media, format_md_table, lexopt_next_str, lexopt_val_str, load_template_vars,
    parse_range_spec, read_input_bytes, write_bytes_output, write_text_output, xml_attr_str,
    xml_escape, xml_general_ref_str,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PptxSlide {
    pub index: usize,
    pub title: Option<String>,
    pub paragraphs: Vec<String>,
    pub tables: Vec<Vec<Vec<String>>>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PptxDocument {
    pub metadata: DocxMetadata,
    pub slides: Vec<PptxSlide>,
    pub media_files: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PptxSlideSummary {
    pub index: usize,
    pub title: Option<String>,
    pub has_notes: bool,
    pub table_count: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PptxInfo {
    pub format: &'static str,
    pub metadata: DocxMetadata,
    pub slide_count: usize,
    pub slides: Vec<PptxSlideSummary>,
    pub media_files: Vec<String>,
}

fn parse_rels(xml: &[u8]) -> HashMap<String, (String, String)> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut map = HashMap::new();
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if e.local_name().as_ref() == "Relationship" =>
            {
                let mut id = None;
                let mut rel_type = String::new();
                let mut target = None;
                for a in e.attributes().flatten() {
                    match a.key.local_name().as_ref() {
                        "Id" => id = xml_attr_str(&a),
                        "Type" => rel_type = xml_attr_str(&a).unwrap_or_default(),
                        "Target" => target = xml_attr_str(&a),
                        _ => {}
                    }
                }
                if let (Some(i), Some(t)) = (id, target) {
                    map.insert(i, (rel_type, t));
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    map
}

fn resolve_ppt_path(base_dir: &str, target: &str) -> String {
    if let Some(abs) = target.strip_prefix('/') {
        return abs.to_string();
    }
    let mut parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn ordered_slide_paths(archive: &mut zip::ZipArchive<Cursor<&[u8]>>) -> Result<Vec<String>, String> {
    let mut pres_xml = Vec::new();
    let has_pres = archive
        .by_name("ppt/presentation.xml")
        .ok()
        .and_then(|mut f| f.read_to_end(&mut pres_xml).ok())
        .is_some();
    let mut rels_xml = Vec::new();
    let has_rels = archive
        .by_name("ppt/_rels/presentation.xml.rels")
        .ok()
        .and_then(|mut f| f.read_to_end(&mut rels_xml).ok())
        .is_some();

    if has_pres && has_rels {
        let rels = parse_rels(&rels_xml);
        let mut rdr = XmlReader::from_reader(pres_xml.as_slice());
        let mut buf = Vec::new();
        let mut paths = Vec::new();
        loop {
            match rdr.read_event_into(&mut buf) {
                Ok(Event::Start(e)) | Ok(Event::Empty(e))
                    if e.local_name().as_ref() == "sldId" =>
                {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "id"
                            && a.key.prefix().is_some()
                            && let Some(rid) = xml_attr_str(&a)
                            && let Some((_, target)) = rels.get(&rid)
                        {
                            paths.push(resolve_ppt_path("ppt", target));
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Err(_) => break,
                _ => {}
            }
            buf.clear();
        }
        if !paths.is_empty() {
            return Ok(paths);
        }
    }

    // Fallback: numeric sort over ppt/slides/slideN.xml
    let mut slides: Vec<(usize, String)> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index_raw(i)
            && let Ok(name) = f.name()
            && let Some(rest) = name
                .strip_prefix("ppt/slides/slide")
                .and_then(|s| s.strip_suffix(".xml"))
            && let Ok(n) = rest.parse::<usize>()
        {
            slides.push((n, name.into_owned()));
        }
    }
    slides.sort_by_key(|(n, _)| *n);
    Ok(slides.into_iter().map(|(_, p)| p).collect())
}

fn parse_slide_xml(xml: &[u8], index: usize, notes: Option<String>) -> Result<PptxSlide, String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();

    let mut title: Option<String> = None;
    let mut paragraphs: Vec<String> = Vec::new();
    let mut tables: Vec<Vec<Vec<String>>> = Vec::new();

    let mut in_sp = false;
    let mut sp_is_title = false;
    let mut sp_paras: Vec<String> = Vec::new();

    let mut in_tbl = false;
    let mut cur_table: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_cell: Vec<String> = Vec::new();

    let mut in_p = false;
    let mut in_t = false;
    let mut p_text = String::new();

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "sp" => {
                    in_sp = true;
                    sp_is_title = false;
                    sp_paras.clear();
                }
                "ph" if in_sp => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "type"
                            && let Some(v) = xml_attr_str(&a)
                            && matches!(v.as_str(), "title" | "ctrTitle")
                        {
                            sp_is_title = true;
                        }
                    }
                }
                "tbl" => {
                    in_tbl = true;
                    cur_table.clear();
                }
                "tr" if in_tbl => cur_row.clear(),
                "tc" if in_tbl => cur_cell.clear(),
                "p" => {
                    in_p = true;
                    p_text.clear();
                }
                "t" if in_p => in_t = true,
                _ => {}
            },
            Ok(Event::Empty(e)) => match e.local_name().as_ref() {
                "ph" if in_sp => {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "type"
                            && let Some(v) = xml_attr_str(&a)
                            && matches!(v.as_str(), "title" | "ctrTitle")
                        {
                            sp_is_title = true;
                        }
                    }
                }
                "br" if in_p => p_text.push('\n'),
                _ => {}
            },
            Ok(Event::Text(t)) if in_p && in_t => {
                p_text.push_str(&t.xml10_content());
            }
            Ok(Event::GeneralRef(r)) if in_p && in_t => {
                if let Some(s) = xml_general_ref_str(&r) {
                    p_text.push_str(&s);
                }
            }
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "t" => in_t = false,
                "p" if in_p => {
                    in_p = false;
                    let trimmed = p_text.trim().to_string();
                    if !trimmed.is_empty() {
                        if in_tbl {
                            cur_cell.push(trimmed);
                        } else if in_sp {
                            sp_paras.push(trimmed);
                        } else {
                            paragraphs.push(trimmed);
                        }
                    }
                }
                "tc" if in_tbl => {
                    cur_row.push(cur_cell.join("\n"));
                    cur_cell.clear();
                }
                "tr" if in_tbl => {
                    if !cur_row.is_empty() {
                        cur_table.push(std::mem::take(&mut cur_row));
                    }
                }
                "tbl" if in_tbl => {
                    in_tbl = false;
                    if !cur_table.is_empty() {
                        tables.push(std::mem::take(&mut cur_table));
                    }
                }
                "sp" if in_sp => {
                    in_sp = false;
                    if !sp_paras.is_empty() {
                        if sp_is_title && title.is_none() {
                            title = Some(sp_paras.join(" "));
                        } else {
                            paragraphs.extend(sp_paras.drain(..));
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("pptx slide {index} XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(PptxSlide {
        index,
        title,
        paragraphs,
        tables,
        notes,
    })
}

fn parse_notes_xml(xml: &[u8]) -> Option<String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut paras = Vec::new();
    let mut in_p = false;
    let mut in_t = false;
    let mut in_fld = false;
    let mut p_text = String::new();

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "fld" => in_fld = true, // skip slide-number field
                "p" => {
                    in_p = true;
                    p_text.clear();
                }
                "t" if in_p && !in_fld => in_t = true,
                _ => {}
            },
            Ok(Event::Text(t)) if in_p && in_t && !in_fld => {
                p_text.push_str(&t.xml10_content());
            }
            Ok(Event::GeneralRef(r)) if in_p && in_t && !in_fld => {
                if let Some(s) = xml_general_ref_str(&r) {
                    p_text.push_str(&s);
                }
            }
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "fld" => in_fld = false,
                "t" => in_t = false,
                "p" if in_p => {
                    in_p = false;
                    let trimmed = p_text.trim();
                    if !trimmed.is_empty() {
                        paras.push(trimmed.to_string());
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    if paras.is_empty() {
        None
    } else {
        Some(paras.join("\n"))
    }
}

pub fn parse_pptx(bytes: &[u8], slide_range: Option<&str>) -> Result<PptxDocument, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("failed to open pptx archive: {e}"))?;

    let mut media_files = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index_raw(i)
            && let Ok(name) = f.name()
            && name.starts_with("ppt/media/")
            && !f.is_dir()
        {
            media_files.push(name.trim_start_matches("ppt/media/").to_string());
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

    let slide_paths = ordered_slide_paths(&mut archive)?;
    let total = slide_paths.len();
    let selected_indices: Vec<usize> = match slide_range {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };

    let mut slides = Vec::with_capacity(selected_indices.len());
    for idx in selected_indices {
        let slide_path = &slide_paths[idx - 1];
        let mut slide_xml = Vec::new();
        archive
            .by_name(slide_path)
            .map_err(|_| format!("missing slide XML '{slide_path}'"))?
            .read_to_end(&mut slide_xml)
            .map_err(|e| format!("failed to read '{slide_path}': {e}"))?;

        // Locate speaker notes via slide rels
        let notes = find_slide_notes(&mut archive, slide_path);
        slides.push(parse_slide_xml(&slide_xml, idx, notes)?);
    }

    Ok(PptxDocument {
        metadata,
        slides,
        media_files,
    })
}

fn find_slide_notes(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    slide_path: &str,
) -> Option<String> {
    let (dir, fname) = slide_path.rsplit_once('/')?;
    let rels_path = format!("{dir}/_rels/{fname}.rels");
    let mut rels_xml = Vec::new();
    archive
        .by_name(&rels_path)
        .ok()?
        .read_to_end(&mut rels_xml)
        .ok()?;
    let rels = parse_rels(&rels_xml);
    let notes_target = rels.values().find_map(|(ty, tgt)| {
        if ty.ends_with("/notesSlide") {
            Some(resolve_ppt_path(dir, tgt))
        } else {
            None
        }
    })?;
    let mut notes_xml = Vec::new();
    archive
        .by_name(&notes_target)
        .ok()?
        .read_to_end(&mut notes_xml)
        .ok()?;
    parse_notes_xml(&notes_xml)
}

pub fn render_pptx_markdown(doc: &PptxDocument, include_notes: bool) -> String {
    let mut out = String::new();
    for (i, slide) in doc.slides.iter().enumerate() {
        if i > 0 {
            out.push_str("\n---\n\n");
        }
        match &slide.title {
            Some(t) => out.push_str(&format!("## Slide {}: {t}\n\n", slide.index)),
            None => out.push_str(&format!("## Slide {}\n\n", slide.index)),
        }
        for p in &slide.paragraphs {
            out.push_str(&format!("- {p}\n"));
        }
        if !slide.paragraphs.is_empty() {
            out.push('\n');
        }
        for tbl in &slide.tables {
            out.push_str(&format_md_table(tbl));
            out.push('\n');
        }
        if include_notes
            && let Some(notes) = &slide.notes
        {
            out.push_str(&format!("> **Notes:** {}\n", notes.replace('\n', "\n> ")));
        }
    }
    out
}

pub fn render_pptx_text(doc: &PptxDocument, include_notes: bool) -> String {
    let mut out = String::new();
    for slide in &doc.slides {
        out.push_str(&format!("=== Slide {} ===\n", slide.index));
        if let Some(t) = &slide.title {
            out.push_str(t);
            out.push('\n');
        }
        for p in &slide.paragraphs {
            out.push_str(p);
            out.push('\n');
        }
        for tbl in &slide.tables {
            for row in tbl {
                out.push_str(&row.join("\t"));
                out.push('\n');
            }
        }
        if include_notes
            && let Some(notes) = &slide.notes
        {
            out.push_str(&format!("[Notes] {notes}\n"));
        }
        out.push('\n');
    }
    out
}

pub fn to_markdown(bytes: &[u8], slide_range: Option<&str>) -> Result<String, String> {
    let doc = parse_pptx(bytes, slide_range)?;
    Ok(render_pptx_markdown(&doc, true))
}

pub fn inspect_pptx(bytes: &[u8]) -> Result<PptxInfo, String> {
    let doc = parse_pptx(bytes, None)?;
    let summaries = doc
        .slides
        .iter()
        .map(|s| PptxSlideSummary {
            index: s.index,
            title: s.title.clone(),
            has_notes: s.notes.is_some(),
            table_count: s.tables.len(),
        })
        .collect();
    Ok(PptxInfo {
        format: "pptx",
        metadata: doc.metadata,
        slide_count: doc.slides.len(),
        slides: summaries,
        media_files: doc.media_files,
    })
}

fn filter_presentation_slides(xml: &[u8], keep_1based: &[usize]) -> Result<Vec<u8>, String> {
    // First collect all `<p:sldId .../>` attributes in order
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut sld_attrs: Vec<Vec<(String, String)>> = Vec::new();
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if e.local_name().as_ref() == "sldId" =>
            {
                let mut attrs = Vec::new();
                for a in e.attributes().flatten() {
                    let k = a.key.as_ref().to_string();
                    let v = xml_attr_str(&a).unwrap_or_default();
                    attrs.push((k, v));
                }
                sld_attrs.push(attrs);
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("presentation.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    let mut rdr2 = XmlReader::from_reader(xml);
    let mut wtr = XmlWriter::new(Cursor::new(Vec::new()));
    let mut buf2 = Vec::new();
    let mut in_list = false;
    loop {
        match rdr2.read_event_into(&mut buf2) {
            Ok(Event::Start(e)) if e.local_name().as_ref() == "sldIdLst" => {
                wtr.write_event(Event::Start(e.into_owned()))
                    .map_err(|e| e.to_string())?;
                for &idx in keep_1based {
                    if let Some(attrs) = sld_attrs.get(idx - 1) {
                        let mut el = BytesStart::new("p:sldId");
                        for (k, v) in attrs {
                            el.push_attribute((k.as_str(), v.as_str()));
                        }
                        wtr.write_event(Event::Empty(el))
                            .map_err(|e| e.to_string())?;
                    }
                }
                in_list = true;
            }
            Ok(Event::End(e)) if e.local_name().as_ref() == "sldIdLst" => {
                in_list = false;
                wtr.write_event(Event::End(e.into_owned()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if !in_list {
                    wtr.write_event(ev.into_owned()).map_err(|e| e.to_string())?;
                }
            }
            Err(e) => return Err(format!("presentation.xml rewrite error: {e}")),
        }
        buf2.clear();
    }
    Ok(wtr.into_inner().into_inner())
}

pub fn apply_pptx_template(
    pptx_bytes: &[u8],
    vars: &BTreeMap<String, String>,
    keep_slides: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(pptx_bytes))
        .map_err(|e| format!("failed to open pptx template: {e}"))?;
    let total_slides = ordered_slide_paths(&mut archive)?.len();
    let keep_list = match keep_slides {
        Some(spec) => Some(parse_range_spec(spec, total_slides)?),
        None => None,
    };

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

            if name == "ppt/presentation.xml"
                && let Some(keep) = &keep_list
            {
                data = filter_presentation_slides(&data, keep)?;
            } else if ((name.starts_with("ppt/slides/slide")
                || name.starts_with("ppt/notesSlides/notesSlide"))
                && name.ends_with(".xml"))
                && let Ok(text) = String::from_utf8(data.clone())
            {
                let replaced = replace_placeholders_in_xml_paragraphs(
                    &text, "<a:p", "</a:p>", "<a:t", "</a:t>", vars,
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
struct CreateSlideSpec {
    title: Option<String>,
    #[serde(default)]
    body: Vec<String>,
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateDeckSpec {
    title: Option<String>,
    slides: Vec<CreateSlideSpec>,
}

fn parse_markdown_to_slides(md: &str) -> Vec<CreateSlideSpec> {
    let mut slides = Vec::new();
    for raw_section in md.split("\n---") {
        let section = raw_section.trim().trim_start_matches("---").trim();
        if section.is_empty() {
            continue;
        }
        let mut title = None;
        let mut body = Vec::new();
        let mut notes = Vec::new();
        for line in section.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if title.is_none()
                && (t.starts_with("# ") || t.starts_with("## "))
            {
                title = Some(t.trim_start_matches('#').trim().to_string());
            } else if let Some(n) = t
                .strip_prefix("> Note:")
                .or_else(|| t.strip_prefix("> Notes:"))
                .or_else(|| t.strip_prefix("> **Notes:**"))
            {
                notes.push(n.trim().to_string());
            } else if let Some(b) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                body.push(b.trim().to_string());
            } else {
                body.push(t.to_string());
            }
        }
        if title.is_some() || !body.is_empty() || !notes.is_empty() {
            slides.push(CreateSlideSpec {
                title,
                body,
                notes: if notes.is_empty() {
                    None
                } else {
                    Some(notes.join("\n"))
                },
            });
        }
    }
    slides
}

pub fn create_pptx_from_input(input_bytes: &[u8], input_path: &str) -> Result<Vec<u8>, String> {
    let raw_str = std::str::from_utf8(input_bytes)
        .map_err(|e| format!("pptx create input must be UTF-8: {e}"))?;
    let trimmed = raw_str.trim();

    let (deck_title, slides) = if input_path.ends_with(".json") || trimmed.starts_with('{') {
        let spec: CreateDeckSpec = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON presentation spec: {e}"))?;
        (spec.title, spec.slides)
    } else {
        (None, parse_markdown_to_slides(raw_str))
    };

    if slides.is_empty() {
        return Err("pptx create: no slides found in input".to_string());
    }

    let mut content_overrides = String::new();
    let mut pres_rels = String::new();
    let mut sld_id_lst = String::new();

    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        for (idx, slide) in slides.iter().enumerate() {
            let n = idx + 1;
            let rid = format!("rId{n}");
            let sld_id = 256 + idx;
            content_overrides.push_str(&format!(
                "  <Override PartName=\"/ppt/slides/slide{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>\n"
            ));
            pres_rels.push_str(&format!(
                "  <Relationship Id=\"{rid}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide{n}.xml\"/>\n"
            ));
            sld_id_lst.push_str(&format!("    <p:sldId id=\"{sld_id}\" r:id=\"{rid}\"/>\n"));

            let title_sp = slide
                .title
                .as_deref()
                .map(|t| {
                    format!(
                        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/><p:cNvSpPr/><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x=\"457200\" y=\"274638\"/><a:ext cx=\"8229600\" cy=\"1143000\"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang=\"en-US\" sz=\"3200\" b=\"1\"/><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>",
                        xml_escape(t)
                    )
                })
                .unwrap_or_default();

            let mut body_paras = String::new();
            for line in &slide.body {
                body_paras.push_str(&format!(
                    "<a:p><a:r><a:rPr lang=\"en-US\" sz=\"2000\"/><a:t>{}</a:t></a:r></a:p>",
                    xml_escape(line)
                ));
            }
            let body_sp = if !body_paras.is_empty() {
                format!(
                    "<p:sp><p:nvSpPr><p:cNvPr id=\"3\" name=\"Content 2\"/><p:cNvSpPr/><p:nvPr><p:ph idx=\"1\"/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x=\"457200\" y=\"1600200\"/><a:ext cx=\"8229600\" cy=\"4525963\"/></a:xfrm></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/>{body_paras}</p:txBody></p:sp>"
                )
            } else {
                String::new()
            };

            let slide_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>{title_sp}{body_sp}</p:spTree></p:cSld></p:sld>"#
            );
            zw.start_file(format!("ppt/slides/slide{n}.xml"), options)
                .map_err(|e| e.to_string())?;
            zw.write_all(slide_xml.as_bytes()).map_err(|e| e.to_string())?;

            if let Some(note_text) = &slide.notes {
                content_overrides.push_str(&format!(
                    "  <Override PartName=\"/ppt/notesSlides/notesSlide{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml\"/>\n"
                ));
                let slide_rel = format!(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{n}.xml"/>
</Relationships>"#
                );
                zw.start_file(format!("ppt/slides/_rels/slide{n}.xml.rels"), options)
                    .map_err(|e| e.to_string())?;
                zw.write_all(slide_rel.as_bytes()).map_err(|e| e.to_string())?;

                let mut note_paras = String::new();
                for l in note_text.lines() {
                    note_paras.push_str(&format!(
                        "<a:p><a:r><a:t>{}</a:t></a:r></a:p>",
                        xml_escape(l)
                    ));
                }
                let notes_xml = format!(
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>{note_paras}</p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#
                );
                zw.start_file(format!("ppt/notesSlides/notesSlide{n}.xml"), options)
                    .map_err(|e| e.to_string())?;
                zw.write_all(notes_xml.as_bytes()).map_err(|e| e.to_string())?;
            }
        }

        let content_types = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
{content_overrides}</Types>"#
        );

        let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>"#;

        let presentation_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldIdLst>
{sld_id_lst}  </p:sldIdLst>
  <p:sldSz cx="9144000" cy="6858000" type="screen4x3"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>"#
        );

        let presentation_rels_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
{pres_rels}</Relationships>"#
        );

        let title_xml = deck_title
            .as_deref()
            .or_else(|| slides.first().and_then(|s| s.title.as_deref()))
            .map(|t| format!("<dc:title>{}</dc:title>", xml_escape(t)))
            .unwrap_or_default();
        let core_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">{title_xml}<dc:creator>nanocell-office</dc:creator></cp:coreProperties>"#
        );

        for (name, content) in [
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("docProps/core.xml", core_xml.as_bytes()),
            ("ppt/presentation.xml", presentation_xml.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", presentation_rels_xml.as_bytes()),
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
        "Usage: pptx <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info     <file> [--json]\n\
         \x20 read     <file> [--slides 1-5] [--format md|text|json] [--notes] [--no-notes] [--extract-images <dir>] [-o <out>]\n\
         \x20 create   <out.pptx> --from <in.md|in.json|->\n\
         \x20 template <in.pptx> -o <out.pptx> [--vars vars.json] [--var key=val] [--keep-slides 1,3,5]\n\n\
         Classic aliases: pptx2txt <file> [-o <out>], ppt2txt <file> [-o <out>]\n",
    );
}

pub fn run_pptx(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_info(&args[1..]),
        "read" => run_read(&args[1..]),
        "create" => run_create(&args[1..]),
        "template" => run_template(&args[1..]),
        other => Err(format!("pptx: unknown subcommand '{other}' (try 'pptx --help')")),
    }
}

pub fn run_pptx2txt(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pptx2txt: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: pptx2txt <file> [-o <out.txt>]\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pptx2txt: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "pptx2txt: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let doc = parse_pptx(&bytes, None)?;
    write_text_output(out.as_deref(), &render_pptx_text(&doc, true))?;
    Ok(0)
}

fn run_info(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pptx info: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: pptx info <file> [--json]\n")?;
                return Ok(0);
            }
            Long("json") => json = true,
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pptx info: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "pptx info: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let info = inspect_pptx(&bytes)?;
    if json {
        let s = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
        write_text_output(None, &format!("{s}\n"))?;
    } else {
        let mut out = format!(
            "Format: pptx\nSlides: {}\nMedia: {}\n",
            info.slide_count,
            info.media_files.len()
        );
        if let Some(t) = &info.metadata.title {
            out.push_str(&format!("Title: {t}\n"));
        }
        for s in &info.slides {
            let t = s.title.as_deref().unwrap_or("(untitled)");
            let note_flag = if s.has_notes { " [notes]" } else { "" };
            out.push_str(&format!("  {}. {t}{note_flag}\n", s.index));
        }
        write_text_output(None, &out)?;
    }
    Ok(0)
}

fn run_read(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut slides: Option<String> = None;
    let mut format = "md".to_string();
    let mut notes = true;
    let mut extract_images: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pptx read: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("slides") => slides = Some(lexopt_next_str(&mut parser)?),
            Short('f') | Long("format") => {
                format = lexopt_next_str(&mut parser)?.to_ascii_lowercase()
            }
            Long("notes") => notes = true,
            Long("no-notes") => notes = false,
            Long("extract-images") => extract_images = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pptx read: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "pptx read: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    if let Some(dir) = extract_images.as_deref() {
        let _ = extract_zip_media(&bytes, "ppt/media/", dir)?;
    }
    let doc = parse_pptx(&bytes, slides.as_deref())?;
    let rendered = match format.as_str() {
        "md" | "markdown" => render_pptx_markdown(&doc, notes),
        "text" | "txt" => render_pptx_text(&doc, notes),
        "json" => format!(
            "{}\n",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        ),
        other => return Err(format!("pptx read: unsupported format '{other}'")),
    };
    write_text_output(out.as_deref(), &rendered)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    let mut out_path: Option<String> = None;
    let mut from_path: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pptx create: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("from") | Short('i') => from_path = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => out_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("pptx create: {}", other.unexpected())),
        }
    }
    let dest = out_path.ok_or_else(|| "pptx create: missing output .pptx path".to_string())?;
    let src = from_path.as_deref().unwrap_or("-");
    let input_bytes = read_input_bytes(src)?;
    let pptx_bytes = create_pptx_from_input(&input_bytes, src)?;
    write_bytes_output(Some(&dest), &pptx_bytes)?;
    Ok(0)
}

fn run_template(args: &[String]) -> Result<i32, String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut vars_file: Option<String> = None;
    let mut inline_vars: Vec<(String, String)> = Vec::new();
    let mut keep_slides: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("pptx template: {e}"))?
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
            Long("keep-slides") => keep_slides = Some(lexopt_next_str(&mut parser)?),
            Value(val) => in_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("pptx template: {}", other.unexpected())),
        }
    }
    let src = in_path.ok_or_else(|| "pptx template: missing input .pptx path".to_string())?;
    let dest = out_path.ok_or_else(|| "pptx template: missing -o <out.pptx>".to_string())?;
    let vars = load_template_vars(vars_file.as_deref(), &inline_vars)?;
    let bytes = read_input_bytes(&src)?;
    let rendered = apply_pptx_template(&bytes, &vars, keep_slides.as_deref())?;
    write_bytes_output(Some(&dest), &rendered)?;
    Ok(0)
}
