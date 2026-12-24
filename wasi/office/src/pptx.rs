use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor};

use lexopt::prelude::*;
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};

use crate::ooxml_common::{
    OoxmlMetadata as DocxMetadata, build_ooxml_package, list_zip_media, load_core_metadata,
    parse_rels, read_zip_entry, replace_placeholders_in_xml_paragraphs, rewrite_xml_section,
    transform_zip, write_empty_xml_el,
};
use crate::util::{
    BoundedReader, MAX_DECOMPRESSED_BYTES, extract_zip_media, format_md_table, load_template_vars,
    parse_range_spec, read_input_bytes, write_bytes_output, write_json_output, write_text_output,
    xml_attr, xml_attr_str, xml_escape, xml_event_text,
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
    if let (Some(pres_xml), Some(rels_xml)) = (
        read_zip_entry(archive, "ppt/presentation.xml"),
        read_zip_entry(archive, "ppt/_rels/presentation.xml.rels"),
    ) {
        let rels = parse_rels(&rels_xml).unwrap_or_default();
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

fn parse_slide_xml<R: BufRead>(
    reader: R,
    index: usize,
    notes: Option<String>,
) -> Result<PptxSlide, String> {
    let mut rdr = XmlReader::from_reader(reader);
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
            Ok(Event::Start(e) | Event::Empty(e))
                if in_sp && e.local_name().as_ref() == "ph" =>
            {
                if xml_attr(&e, "type").is_some_and(|v| matches!(v.as_str(), "title" | "ctrTitle"))
                {
                    sp_is_title = true;
                }
            }
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "sp" => {
                    in_sp = true;
                    sp_is_title = false;
                    sp_paras.clear();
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
            Ok(Event::Empty(e)) if in_p && e.local_name().as_ref() == "br" => p_text.push('\n'),
            Ok(ev @ (Event::Text(_) | Event::GeneralRef(_))) if in_p && in_t => {
                if let Some(s) = xml_event_text(&ev) {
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
            Ok(ev @ (Event::Text(_) | Event::GeneralRef(_))) if in_p && in_t && !in_fld => {
                if let Some(s) = xml_event_text(&ev) {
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

    let media_files = list_zip_media(&mut archive, "ppt/media/");
    let metadata = load_core_metadata(&mut archive);

    let slide_paths = ordered_slide_paths(&mut archive)?;
    let total = slide_paths.len();
    let selected_indices: Vec<usize> = match slide_range {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };

    let mut slides = Vec::with_capacity(selected_indices.len());
    for idx in selected_indices {
        let slide_path = &slide_paths[idx - 1];
        let mut slide = {
            let entry = archive
                .by_name(slide_path)
                .map_err(|_| format!("missing slide XML '{slide_path}'"))?;
            parse_slide_xml(
                BufReader::new(BoundedReader::new(entry, MAX_DECOMPRESSED_BYTES, slide_path)),
                idx,
                None,
            )?
        };
        slide.notes = find_slide_notes(&mut archive, slide_path);
        slides.push(slide);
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
    let rels_xml = read_zip_entry(archive, &format!("{dir}/_rels/{fname}.rels"))?;
    let rels = parse_rels(&rels_xml).ok()?;
    let notes_target = rels.values().find_map(|(ty, tgt)| {
        ty.ends_with("/notesSlide")
            .then(|| resolve_ppt_path(dir, tgt))
    })?;
    let notes_xml = read_zip_entry(archive, &notes_target)?;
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

    rewrite_xml_section(xml, "sldIdLst", true, |wtr| {
        for &idx in keep_1based {
            if let Some(attrs) = sld_attrs.get(idx - 1) {
                let pairs: Vec<(&str, &str)> =
                    attrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                write_empty_xml_el(wtr, "p:sldId", &pairs)?;
            }
        }
        Ok(())
    })
}

pub fn apply_pptx_template(
    pptx_bytes: &[u8],
    vars: &BTreeMap<String, String>,
    keep_slides: Option<&str>,
) -> Result<Vec<u8>, String> {
    let keep_list = if let Some(spec) = keep_slides {
        let mut archive = zip::ZipArchive::new(Cursor::new(pptx_bytes))
            .map_err(|e| format!("failed to open pptx template: {e}"))?;
        let total = ordered_slide_paths(&mut archive)?.len();
        Some(parse_range_spec(spec, total)?)
    } else {
        None
    };

    let has_keep = keep_list.is_some();
    let should_transform = move |name: &str| {
        (has_keep && name == "ppt/presentation.xml")
            || ((name.starts_with("ppt/slides/slide")
                || name.starts_with("ppt/notesSlides/notesSlide"))
                && name.ends_with(".xml"))
    };

    transform_zip(pptx_bytes, should_transform, |name, data| {
        if name == "ppt/presentation.xml"
            && let Some(keep) = &keep_list
        {
            return filter_presentation_slides(&data, keep);
        }
        if let Ok(text) = std::str::from_utf8(&data) {
            return Ok(
                replace_placeholders_in_xml_paragraphs(text, "<a:p", "</a:p>", "<a:t", "</a:t>", vars)
                    .into_bytes(),
            );
        }
        Ok(data)
    })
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

    let mut overrides: Vec<(String, &str)> = Vec::new();
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pres_rels = String::new();
    let mut sld_id_lst = String::new();

    for (idx, slide) in slides.iter().enumerate() {
        let n = idx + 1;
        let rid = format!("rId{n}");
        let sld_id = 256 + idx;
        overrides.push((
            format!("/ppt/slides/slide{n}.xml"),
            "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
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

        let body_paras: String = slide
            .body
            .iter()
            .map(|line| {
                format!(
                    "<a:p><a:r><a:rPr lang=\"en-US\" sz=\"2000\"/><a:t>{}</a:t></a:r></a:p>",
                    xml_escape(line)
                )
            })
            .collect();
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
        entries.push((format!("ppt/slides/slide{n}.xml"), slide_xml.into_bytes()));

        if let Some(note_text) = &slide.notes {
            overrides.push((
                format!("/ppt/notesSlides/notesSlide{n}.xml"),
                "application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml",
            ));
            let slide_rel = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{n}.xml"/>
</Relationships>"#
            );
            entries.push((format!("ppt/slides/_rels/slide{n}.xml.rels"), slide_rel.into_bytes()));

            let note_paras: String = note_text
                .lines()
                .map(|l| format!("<a:p><a:r><a:t>{}</a:t></a:r></a:p>", xml_escape(l)))
                .collect();
            let notes_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>{note_paras}</p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#
            );
            entries.push((format!("ppt/notesSlides/notesSlide{n}.xml"), notes_xml.into_bytes()));
        }
    }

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
    entries.push(("ppt/presentation.xml".to_string(), presentation_xml.into_bytes()));
    entries.push((
        "ppt/_rels/presentation.xml.rels".to_string(),
        presentation_rels_xml.into_bytes(),
    ));

    let title = deck_title
        .as_deref()
        .or_else(|| slides.first().and_then(|s| s.title.as_deref()));
    build_ooxml_package(
        "ppt/presentation.xml",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        title,
        &overrides,
        entries,
    )
}

const HELP_TEXT: &str = "Usage: pptx <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info     <file> [--json]\n\
         \x20 read     <file> [--slides 1-5] [--format md|text|json] [--notes] [--no-notes] [--extract-images <dir>] [-o <out>]\n\
         \x20 create   <out.pptx> --from <in.md|in.json|->\n\
         \x20 template <in.pptx> -o <out.pptx> [--vars vars.json] [--var key=val] [--keep-slides 1,3,5]\n\n\
         Classic aliases: pptx2txt <file> [-o <out>], ppt2txt <file> [-o <out>]\n";

pub fn print_help() {
    let _ = write_text_output(None, HELP_TEXT);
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
    crate::parse_cli!(args, "pptx2txt", help: "Usage: pptx2txt <file> [-o <out.txt>]\n",
        pos path: req("missing input file"),
        opt Short('o') | Long("output") => out: opt,
    );
    let doc = parse_pptx(&read_input_bytes(&path)?, None)?;
    write_text_output(out.as_deref(), &render_pptx_text(&doc, true))?;
    Ok(0)
}

pub(crate) fn run_info_from_bytes(bytes: &[u8], json: bool) -> Result<i32, String> {
    let info = inspect_pptx(bytes)?;
    if json {
        write_json_output(None, &info)?;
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

fn run_info(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pptx info", help: "Usage: pptx info <file> [--json]\n",
        pos path: req("missing input file"),
        flag Long("json") => json,
    );
    run_info_from_bytes(&read_input_bytes(&path)?, json)
}

fn run_read(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pptx read", help: HELP_TEXT,
        pos path: req("missing input file"),
        opt Long("slides") => slides: opt,
        opt Short('f') | Long("format") => format: lower = "md",
        flag Long("notes") => notes = true,
        on Long("no-notes") => notes = false,
        opt Long("extract-images") => extract_images: opt,
        opt Short('o') | Long("output") => out: opt,
    );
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
    crate::parse_cli!(args, "pptx create", help: HELP_TEXT,
        pos_or Short('o') | Long("output") => dest: req("missing output .pptx path"),
        opt Long("from") | Short('i') => from_path: opt,
    );
    let src = from_path.as_deref().unwrap_or("-");
    let input_bytes = read_input_bytes(src)?;
    let pptx_bytes = create_pptx_from_input(&input_bytes, src)?;
    write_bytes_output(Some(&dest), &pptx_bytes)?;
    Ok(0)
}

fn run_template(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pptx template", help: HELP_TEXT,
        pos input: req("missing input path"),
        opt Short('o') | Long("output") => output: req("missing -o <output>"),
        opt Long("vars") => vars_file: opt,
        opt Long("var") => raw_vars: multi,
        opt Long("keep-slides") => keep_slides: opt,
    );
    let vars = load_template_vars(vars_file.as_deref(), &raw_vars)?;
    let rendered =
        apply_pptx_template(&read_input_bytes(&input)?, &vars, keep_slides.as_deref())?;
    write_bytes_output(Some(&output), &rendered)?;
    Ok(0)
}
