use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lexopt::prelude::*;
use lopdf::content::{Content, Operation};
use lopdf::{
    Dictionary, Document, Object, ObjectId, Stream, StringFormat, decode_text_string, dictionary,
    text_string,
};
use serde::Serialize;

use crate::util::{
    add_flate_image_xobject, add_pdf_page, decode_utf16le, finalize_pdf_document,
    finalize_pdf_to_path, load_template_vars, parse_jpeg_dimensions, parse_range_spec,
    read_input_bytes, save_pdf_to_path, write_json_output, write_text_output,
};

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfMetadata {
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub keywords: Option<String>,
    pub creator: Option<String>,
    pub producer: Option<String>,
    pub creation_date: Option<String>,
    pub mod_date: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfFormField {
    pub name: String,
    pub field_type: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfInfo {
    pub format: &'static str,
    pub version: String,
    pub pages: usize,
    pub encrypted: bool,
    pub metadata: PdfMetadata,
    pub outlines: Vec<String>,
    pub form_field_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfPageText {
    pub page: u32,
    pub text: String,
}

fn load_pdf(bytes: &[u8]) -> Result<Document, String> {
    Document::load_mem(bytes).map_err(|e| format!("failed to load PDF: {e}"))
}

fn save_pdf_bytes(doc: &mut Document) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| format!("failed to serialize PDF: {e}"))?;
    Ok(out)
}

fn select_pages(
    doc: &Document,
    pages_spec: Option<&str>,
    default_first_only: bool,
) -> Result<Vec<(u32, ObjectId)>, String> {
    let pages_map = doc.get_pages();
    let total = pages_map.len();
    match pages_spec {
        Some(spec) => Ok(parse_range_spec(spec, total)?
            .into_iter()
            .filter_map(|p| {
                let pnum = p as u32;
                pages_map.get(&pnum).map(|&id| (pnum, id))
            })
            .collect()),
        None if default_first_only => Ok(pages_map.into_iter().next().into_iter().collect()),
        None => Ok(pages_map.into_iter().collect()),
    }
}

fn read_dict_str(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    match dict.get_deref(key, doc).ok()? {
        obj @ Object::String(bytes, _) => {
            let s = if bytes.starts_with(&[0xFF, 0xFE]) {
                decode_utf16le(&bytes[2..])
            } else {
                decode_text_string(obj)
                    .unwrap_or_else(|_| encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned())
            };
            (!s.trim().is_empty()).then_some(s)
        }
        Object::Name(n) => Some(String::from_utf8_lossy(n).into_owned()),
        _ => None,
    }
}

fn extract_metadata(doc: &Document) -> PdfMetadata {
    let Ok(dict) = doc.get_dict_in_dict(&doc.trailer, b"Info") else {
        return PdfMetadata::default();
    };
    PdfMetadata {
        title: read_dict_str(doc, dict, b"Title"),
        author: read_dict_str(doc, dict, b"Author"),
        subject: read_dict_str(doc, dict, b"Subject"),
        keywords: read_dict_str(doc, dict, b"Keywords"),
        creator: read_dict_str(doc, dict, b"Creator"),
        producer: read_dict_str(doc, dict, b"Producer"),
        creation_date: read_dict_str(doc, dict, b"CreationDate"),
        mod_date: read_dict_str(doc, dict, b"ModDate"),
    }
}

fn collect_outlines(
    doc: &Document,
    item_id: ObjectId,
    depth: usize,
    out: &mut Vec<String>,
    guard: &mut usize,
) {
    if *guard > 512 {
        return;
    }
    *guard += 1;
    let Ok(dict) = doc.get_dictionary(item_id) else {
        return;
    };
    if let Some(title) = read_dict_str(doc, dict, b"Title") {
        out.push(format!("{}{title}", "  ".repeat(depth)));
    }
    if let Ok(Object::Reference(first_id)) = dict.get(b"First") {
        collect_outlines(doc, *first_id, depth + 1, out, guard);
    }
    if let Ok(Object::Reference(next_id)) = dict.get(b"Next") {
        collect_outlines(doc, *next_id, depth, out, guard);
    }
}

fn extract_outlines(doc: &Document) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(catalog) = doc.catalog() else {
        return out;
    };
    let Ok(outlines_dict) = doc.get_dict_in_dict(catalog, b"Outlines") else {
        return out;
    };
    if let Ok(Object::Reference(first_id)) = outlines_dict.get(b"First") {
        let mut guard = 0usize;
        collect_outlines(doc, *first_id, 0, &mut out, &mut guard);
    }
    out
}

fn join_field_name(prefix: &str, local: Option<&str>) -> String {
    match (prefix.is_empty(), local) {
        (true, Some(n)) => n.to_string(),
        (false, Some(n)) => format!("{prefix}.{n}"),
        (_, None) => prefix.to_string(),
    }
}

fn acroform_root(doc: &Document) -> Option<(Option<ObjectId>, Vec<Object>)> {
    let catalog = doc.catalog().ok()?;
    let (acro_id, acro_obj) = doc.dereference(catalog.get(b"AcroForm").ok()?).ok()?;
    let fields = acro_obj.as_dict().ok()?.get_deref(b"Fields", doc).ok()?.as_array().ok()?;
    Some((acro_id, fields.clone()))
}

fn collect_form_fields_rec(
    doc: &Document,
    fields: &[Object],
    prefix: &str,
    inherited_ft: Option<&str>,
    out: &mut Vec<PdfFormField>,
) {
    for obj in fields {
        let Ok((_, resolved)) = doc.dereference(obj) else {
            continue;
        };
        let Ok(dict) = resolved.as_dict() else {
            continue;
        };
        let full_name = join_field_name(prefix, read_dict_str(doc, dict, b"T").as_deref());
        let ft = dict
            .get_deref(b"FT", doc)
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .or_else(|| inherited_ft.map(String::from));

        if let Ok(Object::Array(kids)) = dict.get_deref(b"Kids", doc)
            && !kids.is_empty()
            && kids.iter().any(|k| {
                doc.dereference(k)
                    .ok()
                    .and_then(|(_, o)| o.as_dict().ok())
                    .is_some_and(|kd| kd.has(b"T"))
            })
        {
            collect_form_fields_rec(doc, kids, &full_name, ft.as_deref(), out);
            continue;
        }

        if !full_name.is_empty() {
            out.push(PdfFormField {
                name: full_name,
                field_type: ft.unwrap_or_else(|| "Unknown".to_string()),
                value: read_dict_str(doc, dict, b"V"),
            });
        }
    }
}

pub fn list_form_fields(doc: &Document) -> Vec<PdfFormField> {
    let mut out = Vec::new();
    if let Some((_, fields)) = acroform_root(doc) {
        collect_form_fields_rec(doc, &fields, "", None, &mut out);
    }
    out
}

fn fill_form_fields_rec(
    doc: &mut Document,
    field_ids: Vec<ObjectId>,
    prefix: &str,
    values: &BTreeMap<String, String>,
    filled: &mut usize,
) {
    for id in field_ids {
        let (full_name, child_ids) = {
            let Ok(dict) = doc.get_dictionary(id) else {
                continue;
            };
            let full_name = join_field_name(prefix, read_dict_str(doc, dict, b"T").as_deref());
            let kids_out: Vec<ObjectId> = dict
                .get(b"Kids")
                .ok()
                .and_then(|k| k.as_array().ok())
                .map(|arr| arr.iter().filter_map(|o| o.as_reference().ok()).collect())
                .unwrap_or_default();
            (full_name, kids_out)
        };

        if let Some(new_val) = values.get(&full_name)
            && let Ok(dict) = doc.get_object_mut(id).and_then(Object::as_dict_mut)
        {
            let is_btn = dict
                .get(b"FT")
                .ok()
                .and_then(|o| o.as_name().ok())
                .is_some_and(|n| n == b"Btn");
            if is_btn {
                let name_val = if new_val.eq_ignore_ascii_case("true")
                    || new_val.eq_ignore_ascii_case("yes")
                    || new_val == "1"
                {
                    b"Yes".to_vec()
                } else if new_val.eq_ignore_ascii_case("false")
                    || new_val.eq_ignore_ascii_case("off")
                    || new_val == "0"
                {
                    b"Off".to_vec()
                } else {
                    new_val.as_bytes().to_vec()
                };
                dict.set("V", Object::Name(name_val.clone()));
                dict.set("AS", Object::Name(name_val));
            } else {
                dict.set("V", text_string(new_val));
                dict.remove(b"AP");
            }
            *filled += 1;
        }
        if !child_ids.is_empty() {
            fill_form_fields_rec(doc, child_ids, &full_name, values, filled);
        }
    }
}

pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInfo, String> {
    let doc = load_pdf(bytes)?;
    Ok(PdfInfo {
        format: "pdf",
        version: doc.version.clone(),
        pages: doc.get_pages().len(),
        encrypted: doc.is_encrypted(),
        metadata: extract_metadata(&doc),
        outlines: extract_outlines(&doc),
        form_field_count: list_form_fields(&doc).len(),
    })
}

pub fn prepare_pdf_page_extraction(
    bytes: &[u8],
    page_range: Option<&str>,
) -> Result<(Document, Vec<u32>), String> {
    let doc = load_pdf(bytes)?;
    let selected = select_pages(&doc, page_range, false)?;
    Ok((doc, selected.into_iter().map(|(p, _)| p).collect()))
}

pub fn extract_single_pdf_page_text(doc: &Document, page: u32) -> String {
    doc.extract_text(&[page])
        .map(|t| clean_extracted_pdf_text(&t))
        .unwrap_or_default()
}

pub fn extract_pdf_pages(bytes: &[u8], page_range: Option<&str>) -> Result<Vec<PdfPageText>, String> {
    let (doc, pages) = prepare_pdf_page_extraction(bytes, page_range)?;
    Ok(pages
        .into_iter()
        .map(|p| PdfPageText {
            page: p,
            text: extract_single_pdf_page_text(&doc, p),
        })
        .collect())
}

fn clean_extracted_pdf_text(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_string()
}

pub fn to_markdown(bytes: &[u8], page_range: Option<&str>) -> Result<String, String> {
    let pages = extract_pdf_pages(bytes, page_range)?;
    let mut out = String::new();
    for (idx, p) in pages.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n---\n\n");
        }
        out.push_str(&format!("## Page {}\n\n", p.page));
        if !p.text.is_empty() {
            out.push_str(&p.text);
            out.push('\n');
        }
    }
    Ok(out)
}

struct PdfMerger {
    max_id: u32,
    documents_pages: Vec<(ObjectId, Object)>,
    documents_objects: BTreeMap<ObjectId, Object>,
    final_doc: Document,
}

impl PdfMerger {
    fn new() -> Self {
        Self {
            max_id: 1,
            documents_pages: Vec::new(),
            documents_objects: BTreeMap::new(),
            final_doc: Document::with_version("1.5"),
        }
    }

    fn add_document(&mut self, mut doc: Document) {
        doc.renumber_objects_with(self.max_id);
        self.max_id = doc.max_id + 1;

        for (_, object_id) in doc.get_pages() {
            if let Some(obj) = doc.objects.remove(&object_id) {
                self.documents_pages.push((object_id, obj));
            }
        }
        self.documents_objects.extend(doc.objects);
    }

    fn finish(mut self) -> Result<(Document, usize), String> {
        let mut catalog_object: Option<(ObjectId, Object)> = None;
        let mut pages_object: Option<(ObjectId, Object)> = None;

        for (object_id, object) in self.documents_objects {
            match object.type_name().unwrap_or(b"") {
                b"Catalog" => {
                    catalog_object = Some((
                        if let Some((id, _)) = catalog_object {
                            id
                        } else {
                            object_id
                        },
                        object,
                    ));
                }
                b"Pages" => {
                    if let Object::Dictionary(mut dictionary) = object {
                        if let Some((_, ref old_obj)) = pages_object
                            && let Ok(old_dict) = old_obj.as_dict()
                        {
                            dictionary.extend(old_dict);
                        }
                        pages_object = Some((
                            if let Some((id, _)) = pages_object {
                                id
                            } else {
                                object_id
                            },
                            Object::Dictionary(dictionary),
                        ));
                    }
                }
                b"Page" | b"Outlines" | b"Outline" => {}
                _ => {
                    self.final_doc.objects.insert(object_id, object);
                }
            }
        }

        let (pages_id, pages_obj) =
            pages_object.ok_or_else(|| "pdf merge: no Pages root found".to_string())?;
        let (catalog_id, catalog_obj) =
            catalog_object.ok_or_else(|| "pdf merge: no Catalog found".to_string())?;

        let mut kids = Vec::with_capacity(self.documents_pages.len());
        for (object_id, mut object) in self.documents_pages {
            if let Ok(dict) = object.as_dict_mut() {
                dict.set("Parent", pages_id);
                self.final_doc.objects.insert(object_id, object);
                kids.push(Object::Reference(object_id));
            }
        }
        let page_count = kids.len();

        let mut pages_dict = match pages_obj {
            Object::Dictionary(d) => d,
            _ => return Err("pdf merge: invalid Pages dictionary".to_string()),
        };
        pages_dict.set("Count", page_count as u32);
        pages_dict.set("Kids", kids);
        self.final_doc
            .objects
            .insert(pages_id, Object::Dictionary(pages_dict));

        let mut catalog_dict = match catalog_obj {
            Object::Dictionary(d) => d,
            _ => return Err("pdf merge: invalid Catalog dictionary".to_string()),
        };
        catalog_dict.set("Pages", pages_id);
        catalog_dict.remove(b"Outlines");
        self.final_doc
            .objects
            .insert(catalog_id, Object::Dictionary(catalog_dict));

        self.final_doc.trailer.set("Root", catalog_id);
        self.final_doc.max_id = self.final_doc.objects.len() as u32;
        self.final_doc.renumber_objects();
        self.final_doc.compress();
        Ok((self.final_doc, page_count))
    }
}

pub fn merge_pdfs(inputs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if inputs.is_empty() {
        return Err("pdf merge: at least one input PDF is required".to_string());
    }
    let mut merger = PdfMerger::new();
    for (idx, bytes) in inputs.iter().enumerate() {
        let doc = load_pdf(bytes)
            .map_err(|e| format!("pdf merge: input #{} failed: {e}", idx + 1))?;
        merger.add_document(doc);
    }
    let (mut final_doc, _page_count) = merger.finish()?;
    save_pdf_bytes(&mut final_doc)
}

/// Merge PDF files one at a time (dropping raw bytes + parsed doc per file), stream the result
/// directly to `output`, and return the merged page count without re-parsing the output.
pub fn merge_pdf_files_to_path(inputs: &[String], output: &str) -> Result<u32, String> {
    if inputs.is_empty() {
        return Err("pdf merge: at least one input PDF is required".to_string());
    }
    let mut merger = PdfMerger::new();
    for (idx, path) in inputs.iter().enumerate() {
        let doc = {
            let bytes = read_input_bytes(path)?;
            load_pdf(&bytes)
                .map_err(|e| format!("pdf merge: input #{} failed: {e}", idx + 1))?
        };
        merger.add_document(doc);
    }
    let (mut final_doc, page_count) = merger.finish()?;
    save_pdf_to_path(&mut final_doc, output)?;
    Ok(page_count as u32)
}

fn keep_only_pages_in_doc(doc: &mut Document, total: usize, keep_1based: &[usize]) {
    let keep_set: std::collections::HashSet<u32> = keep_1based.iter().map(|&p| p as u32).collect();
    let to_delete: Vec<u32> = (1..=total as u32)
        .filter(|p| !keep_set.contains(p))
        .collect();
    if !to_delete.is_empty() {
        doc.delete_pages(&to_delete);
    }
    doc.prune_objects();
    doc.renumber_objects();
}

fn rotate_pdf_doc(doc: &mut Document, pages_spec: Option<&str>, angle: i64) -> Result<(), String> {
    if angle % 90 != 0 {
        return Err(format!("pdf rotate: angle must be a multiple of 90, got {angle}"));
    }
    for (_, page_id) in select_pages(doc, pages_spec, false)? {
        if let Ok(dict) = doc.get_object_mut(page_id).and_then(Object::as_dict_mut) {
            let cur = dict.get(b"Rotate").ok().and_then(|o| o.as_i64().ok()).unwrap_or(0);
            dict.set("Rotate", Object::Integer((cur + angle).rem_euclid(360)));
        }
    }
    Ok(())
}

fn delete_pdf_doc(doc: &mut Document, pages_spec: &str) -> Result<(), String> {
    let total = doc.get_pages().len();
    let to_delete: Vec<u32> = select_pages(doc, Some(pages_spec), false)?
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    if to_delete.len() >= total {
        return Err("pdf delete: cannot delete all pages from PDF".to_string());
    }
    doc.delete_pages(&to_delete);
    doc.prune_objects();
    doc.renumber_objects();
    Ok(())
}

fn update_pdf_meta_doc(doc: &mut Document, updates: &[(String, String)]) -> Result<(), String> {
    let info_id = match doc.trailer.get(b"Info") {
        Ok(Object::Reference(id)) => *id,
        _ => {
            let id = doc.add_object(Dictionary::new());
            doc.trailer.set("Info", id);
            id
        }
    };
    let dict = doc
        .get_object_mut(info_id)
        .and_then(Object::as_dict_mut)
        .map_err(|_| "pdf meta: invalid /Info object".to_string())?;
    for (k, v) in updates {
        let canonical = match k.to_ascii_lowercase().as_str() {
            "title" => "Title",
            "author" => "Author",
            "subject" => "Subject",
            "keywords" => "Keywords",
            "creator" => "Creator",
            "producer" => "Producer",
            _ => k.as_str(),
        };
        dict.set(canonical, text_string(v));
    }
    Ok(())
}

fn encode_png(
    width: u32,
    height: u32,
    color: png::ColorType,
    raw_pixels: &[u8],
) -> Result<Vec<u8>, String> {
    let expected = (width as usize) * (height as usize) * color.samples();
    let pixels = raw_pixels
        .get(..expected)
        .ok_or_else(|| "insufficient image pixel data for PNG encoding".to_string())?;
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(color);
        enc.set_depth(png::BitDepth::Eight);
        let mut wtr = enc.write_header().map_err(|e| e.to_string())?;
        wtr.write_image_data(pixels).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

pub(crate) fn extract_pdf_images(
    bytes: &[u8],
    out_dir: &str,
    pages_spec: Option<&str>,
) -> Result<Vec<String>, String> {
    let doc = load_pdf(bytes)?;
    let selected = select_pages(&doc, pages_spec, false)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create image directory '{out_dir}': {e}"))?;

    let mut written = Vec::new();
    let mut img_seq = 0usize;

    for (p, page_id) in selected {
        let Ok(images) = doc.get_page_images(page_id) else {
            continue;
        };
        for img in images {
            img_seq += 1;
            let first_filter = img
                .filters
                .as_deref()
                .and_then(|f| f.first())
                .map(String::as_str);
            let fname = match first_filter {
                Some("DCTDecode") => {
                    let name = format!("page{p}_img{img_seq}.jpg");
                    fs::write(Path::new(out_dir).join(&name), img.content)
                        .map_err(|e| e.to_string())?;
                    name
                }
                Some("JPXDecode") => {
                    let name = format!("page{p}_img{img_seq}.jp2");
                    fs::write(Path::new(out_dir).join(&name), img.content)
                        .map_err(|e| e.to_string())?;
                    name
                }
                _ => {
                    let color_type = match img.color_space.as_deref() {
                        Some("DeviceGray") => png::ColorType::Grayscale,
                        _ => png::ColorType::Rgb,
                    };
                    let decompressed = doc
                        .get_object(img.id)
                        .and_then(Object::as_stream)
                        .and_then(Stream::decompressed_content);
                    if let Ok(raw) = decompressed
                        && img.width > 0
                        && img.height > 0
                        && let Ok(png) = encode_png(img.width as u32, img.height as u32, color_type, &raw)
                    {
                        let name = format!("page{p}_img{img_seq}.png");
                        fs::write(Path::new(out_dir).join(&name), &png)
                            .map_err(|e| e.to_string())?;
                        name
                    } else {
                        let name = format!("page{p}_img{img_seq}.bin");
                        fs::write(Path::new(out_dir).join(&name), img.content)
                            .map_err(|e| e.to_string())?;
                        name
                    }
                }
            };
            written.push(fname);
        }
    }
    Ok(written)
}

fn add_type1_font(doc: &mut Document, base_font: &[u8]) -> ObjectId {
    doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => Object::Name(base_font.to_vec()),
        "Encoding" => "WinAnsiEncoding",
    })
}

fn add_opacity_gstate(doc: &mut Document, opacity: f32) -> ObjectId {
    let alpha = opacity.clamp(0.02, 1.0) as f64;
    doc.add_object(dictionary! {
        "Type" => "ExtGState",
        "ca" => alpha,
        "CA" => alpha,
    })
}

fn add_page_font(doc: &mut Document, page_id: ObjectId, name: &str, font_id: ObjectId) -> Result<(), String> {
    let resources = doc
        .get_or_create_resources(page_id)
        .and_then(Object::as_dict_mut)
        .map_err(|e| e.to_string())?;
    if !resources.has(b"Font") {
        resources.set("Font", Dictionary::new());
    }
    let fonts_ref = resources.get(b"Font").and_then(Object::as_reference).ok();
    let fonts = if let Some(fid) = fonts_ref {
        doc.get_object_mut(fid).and_then(Object::as_dict_mut)
    } else {
        resources.get_mut(b"Font").and_then(Object::as_dict_mut)
    }
    .map_err(|e| e.to_string())?;
    fonts.set(name, font_id);
    Ok(())
}

fn format_metadata_lines(meta: &PdfMetadata, aligned: bool) -> String {
    let mut out = String::new();
    let fields: &[(&str, &Option<String>)] = if aligned {
        &[
            ("Title:          ", &meta.title),
            ("Author:         ", &meta.author),
            ("Subject:        ", &meta.subject),
            ("Creator:        ", &meta.creator),
            ("Producer:       ", &meta.producer),
        ]
    } else {
        &[
            ("Title: ", &meta.title),
            ("Author: ", &meta.author),
            ("Subject: ", &meta.subject),
            ("Keywords: ", &meta.keywords),
            ("Creator: ", &meta.creator),
            ("Producer: ", &meta.producer),
        ]
    };
    for &(prefix, val) in fields {
        if let Some(v) = val {
            out.push_str(prefix);
            out.push_str(v);
            out.push('\n');
        }
    }
    out
}

fn build_pdf_from_text(input: &str) -> Result<(Document, ObjectId, Vec<Object>), String> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_regular_id = add_type1_font(&mut doc, b"Helvetica");
    let font_bold_id = add_type1_font(&mut doc, b"Helvetica-Bold");
    let font_mono_id = add_type1_font(&mut doc, b"Courier");

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_regular_id,
            "F2" => font_bold_id,
            "F3" => font_mono_id,
        },
    });

    // Prepare styled lines: (font_key, font_size, leading, text)
    let mut styled_lines: Vec<(&'static str, f32, f32, String)> = Vec::new();
    let mut in_code = false;
    for raw_line in input.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            styled_lines.push(("F3", 9.5, 13.0, raw_line.to_string()));
            continue;
        }
        if trimmed.is_empty() {
            styled_lines.push(("F1", 11.0, 10.0, String::new()));
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("# ") {
            styled_lines.push(("F2", 18.0, 24.0, h.trim().to_string()));
        } else if let Some(h) = trimmed.strip_prefix("## ") {
            styled_lines.push(("F2", 14.5, 20.0, h.trim().to_string()));
        } else if let Some(h) = trimmed.strip_prefix("### ") {
            styled_lines.push(("F2", 12.5, 17.0, h.trim().to_string()));
        } else if let Some(b) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            for wrapped in wrap_text(&format!("* {}", b.trim()), 80) {
                styled_lines.push(("F1", 11.0, 15.0, wrapped));
            }
        } else {
            for wrapped in wrap_text(trimmed, 82) {
                styled_lines.push(("F1", 11.0, 15.0, wrapped));
            }
        }
    }
    if styled_lines.is_empty() {
        styled_lines.push(("F1", 11.0, 15.0, String::new()));
    }

    // Paginate onto US Letter (612 x 792 pt, margins 54pt)
    let mut page_ids: Vec<Object> = Vec::new();
    let mut ops: Vec<Operation> = Vec::new();
    let mut y: f32 = 738.0;

    let flush_page = |doc: &mut Document,
                      ops: &mut Vec<Operation>,
                      page_ids: &mut Vec<Object>|
     -> Result<(), String> {
        let encoded = Content {
            operations: std::mem::take(ops),
        }
        .encode()
        .map_err(|e| e.to_string())?;
        page_ids.push(add_pdf_page(
            doc,
            pages_id,
            612.0,
            792.0,
            Object::Reference(resources_id),
            encoded,
        ));
        Ok(())
    };

    for (font, size, leading, text) in styled_lines {
        if y - leading < 54.0 && !ops.is_empty() {
            flush_page(&mut doc, &mut ops, &mut page_ids)?;
            y = 738.0;
        }
        if !text.is_empty() {
            let (win_bytes, _, _) = encoding_rs::WINDOWS_1252.encode(&text);
            ops.push(Operation::new("BT", vec![]));
            ops.push(Operation::new(
                "Tf",
                vec![Object::Name(font.as_bytes().to_vec()), Object::Real(size.into())],
            ));
            ops.push(Operation::new(
                "Td",
                vec![Object::Real(54.0), Object::Real(y.into())],
            ));
            ops.push(Operation::new(
                "Tj",
                vec![Object::String(win_bytes.into_owned(), StringFormat::Literal)],
            ));
            ops.push(Operation::new("ET", vec![]));
        }
        y -= leading;
    }
    if !ops.is_empty() || page_ids.is_empty() {
        flush_page(&mut doc, &mut ops, &mut page_ids)?;
    }

    Ok((doc, pages_id, page_ids))
}

/// Create a clean multi-page PDF from Markdown or plain text using standard PDF fonts
/// (Helvetica / Helvetica-Bold / Courier) with automatic word wrapping and pagination.
pub fn create_pdf_from_text(input: &str, title: Option<&str>) -> Result<Vec<u8>, String> {
    let (mut doc, pages_id, page_ids) = build_pdf_from_text(input)?;
    finalize_pdf_document(&mut doc, pages_id, page_ids, title, true, true)
}

fn wrap_text(s: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.chars().count() + 1 + word.chars().count() <= max_chars {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

const HELP_TEXT: &str = "Usage: pdf <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info   <file> [--json]\n\
         \x20 text   <file> [--pages 1-5] [--format text|md|json] [-o <out>]\n\
         \x20 merge  <a.pdf> <b.pdf> ... -o <out.pdf>\n\
         \x20 split  <in.pdf> -o <out_dir> [--pages 1-3,4-6 | --every N]\n\
         \x20 rotate <in.pdf> -o <out.pdf> [--pages 1,3] --angle <90|180|270>\n\
         \x20 delete <in.pdf> -o <out.pdf> --pages 2,4\n\
         \x20 meta   <in.pdf> [--json | --set key=val ... -o <out.pdf>]\n\
         \x20 form   <in.pdf> [--list [--json] | --fill <fields.json> -o <out.pdf>]\n\
         \x20 images    <in.pdf> -o <out_dir> [--pages 1-5]\n\
         \x20 watermark <in.pdf> -o <out.pdf> --text \"...\" [--pages 1-5] [--opacity 0.25] [--angle 45] [--size 48] [--color \"#888888\"]\n\
         \x20 stamp     <in.pdf> -o <out.pdf> --image <img.png|jpg> [--pages 1] [--x 400] [--y 80] [--width 120] [--height 120] [--opacity 0.9]\n\
         \x20 create    <out.pdf> --from <in.md|in.txt|-> [--title \"...\"]\n\n\
         Classic aliases: pdftotext [-f N] [-l N] <in.pdf> [out.txt|-], pdfinfo <in.pdf>, pdfmerge, pdfsplit\n";

pub fn print_help() {
    let _ = write_text_output(None, HELP_TEXT);
}

pub fn run_pdf(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_info(&args[1..]),
        "text" => run_text(&args[1..]),
        "merge" => run_merge(&args[1..]),
        "split" => run_split(&args[1..]),
        "rotate" => run_rotate(&args[1..]),
        "delete" => run_delete(&args[1..]),
        "meta" => run_meta(&args[1..]),
        "form" => run_form(&args[1..]),
        "images" => run_images(&args[1..]),
        "watermark" => run_watermark(&args[1..]),
        "stamp" => run_stamp(&args[1..]),
        "create" => run_create(&args[1..]),
        other => Err(format!("pdf: unknown subcommand '{other}' (try 'pdf --help')")),
    }
}

pub fn run_pdftotext(args: &[String]) -> Result<i32, String> {
    // Normalize Poppler single-dash long flags before handing tokens to lexopt.
    let normalized: Vec<String> = args
        .iter()
        .map(|a| match a.as_str() {
            "-layout" => "--layout".to_string(),
            "-raw" => "--raw".to_string(),
            "-nopgbrk" => "--nopgbrk".to_string(),
            "-enc" => "--enc".to_string(),
            _ => a.clone(),
        })
        .collect();
    crate::parse_cli!(&normalized, "pdftotext",
        help: "Usage: pdftotext [-f <first-page>] [-l <last-page>] <PDF-file> [text-file|-]\n",
        pos positional: multi("missing input PDF file"),
        opt Short('f') => first: parse_opt(usize),
        opt Short('l') => last: parse_opt(usize),
        on Long("layout") | Long("raw") | Long("nopgbrk") | Short('q') => {},
        on_val Long("enc") => |_enc| {},
    );
    let in_path = &positional[0];
    let out_path = positional.get(1).map(String::as_str);
    let page_spec = match (first, last) {
        (Some(f), Some(l)) => Some(format!("{f}-{l}")),
        (Some(f), None) => Some(format!("{f}-")),
        (None, Some(l)) => Some(format!("1-{l}")),
        (None, None) => None,
    };
    let pages = extract_pdf_pages(&read_input_bytes(in_path)?, page_spec.as_deref())?;
    let mut out = String::new();
    for (idx, p) in pages.iter().enumerate() {
        if idx > 0 {
            out.push('\x0C');
        }
        out.push_str(&p.text);
        if !p.text.ends_with('\n') {
            out.push('\n');
        }
    }
    write_text_output(out_path, &out)?;
    Ok(0)
}

pub fn run_pdfinfo(args: &[String]) -> Result<i32, String> {
    run_info(args)
}

pub fn run_pdfmerge(args: &[String]) -> Result<i32, String> {
    run_merge(args)
}

pub fn run_pdfsplit(args: &[String]) -> Result<i32, String> {
    run_split(args)
}

pub(crate) fn run_info_from_bytes(bytes: &[u8], json: bool) -> Result<i32, String> {
    let info = inspect_pdf(bytes)?;
    if json {
        write_json_output(None, &info)?;
    } else {
        let mut out = format_metadata_lines(&info.metadata, true);
        out.push_str(&format!(
            "Pages:          {}\nEncrypted:      {}\nPDF version:    {}\nForm fields:    {}\n",
            info.pages,
            if info.encrypted { "yes" } else { "no" },
            info.version,
            info.form_field_count
        ));
        if !info.outlines.is_empty() {
            out.push_str("Outlines:\n");
            for o in &info.outlines {
                out.push_str(&format!("  {o}\n"));
            }
        }
        write_text_output(None, &out)?;
    }
    Ok(0)
}

fn run_info(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf info", help: "Usage: pdfinfo <file.pdf> [--json]\n",
        pos path: req("missing input file"),
        flag Long("json") => json,
    );
    run_info_from_bytes(&read_input_bytes(&path)?, json)
}

fn run_text(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf text", help: HELP_TEXT,
        pos path: req("missing input PDF file"),
        opt Long("pages") | Short('p') => pages: opt,
        opt Short('f') | Long("format") => format: lower = "text",
        opt Short('o') | Long("output") => out: opt,
    );
    let bytes = read_input_bytes(&path)?;
    let rendered = match format.as_str() {
        "md" | "markdown" => to_markdown(&bytes, pages.as_deref())?,
        "json" => {
            let items = extract_pdf_pages(&bytes, pages.as_deref())?;
            format!(
                "{}\n",
                serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
            )
        }
        "text" | "txt" => {
            let items = extract_pdf_pages(&bytes, pages.as_deref())?;
            let mut s = String::new();
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    s.push('\n');
                }
                s.push_str(&item.text);
                if !item.text.ends_with('\n') {
                    s.push('\n');
                }
            }
            s
        }
        other => return Err(format!("pdf text: unsupported format '{other}'")),
    };
    write_text_output(out.as_deref(), &rendered)?;
    Ok(0)
}

fn run_merge(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf merge", help: "Usage: pdf merge <a.pdf> <b.pdf> ... -o <out.pdf>\n",
        pos inputs: multi("missing input files"),
        opt Short('o') | Long("output") => output: req("missing -o <output>"),
    );
    merge_pdf_files_to_path(&inputs, &output)?;
    Ok(0)
}

fn run_split(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf split",
        help: "Usage: pdf split <in.pdf> -o <out_dir> [--pages 1-3,4-6 | --every N]\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => dir: req("missing -o <out_dir>"),
        opt Long("pages") => pages_groups: opt,
        opt Long("every") => every: parse_opt(usize),
    );
    if every == Some(0) {
        return Err("pdf split: invalid --every '0'".to_string());
    }
    let base_doc = {
        let bytes = read_input_bytes(&src)?;
        load_pdf(&bytes)?
    };
    let total = base_doc.get_pages().len();
    if total == 0 {
        return Err("pdf split: input PDF has 0 pages".to_string());
    }

    let chunks: Vec<Vec<usize>> = if let Some(spec) = pages_groups {
        let mut list = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pages = parse_range_spec(trimmed, total)?;
            if !pages.is_empty() {
                list.push(pages);
            }
        }
        list
    } else {
        let step = every.unwrap_or(1);
        (1..=total)
            .step_by(step)
            .map(|start| (start..=(start + step - 1).min(total)).collect())
            .collect()
    };

    fs::create_dir_all(&dir)
        .map_err(|e| format!("pdf split: failed to create '{dir}': {e}"))?;
    let mut base_opt = Some(base_doc);
    let chunk_count = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let mut doc = if idx + 1 == chunk_count {
            base_opt.take().unwrap()
        } else {
            base_opt.as_ref().unwrap().clone()
        };
        keep_only_pages_in_doc(&mut doc, total, chunk);
        let out_file = Path::new(&dir).join(format!("part_{:03}.pdf", idx + 1));
        save_pdf_to_path(&mut doc, &out_file.to_string_lossy())?;
    }
    Ok(0)
}

fn run_rotate(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf rotate",
        help: "Usage: pdf rotate <in.pdf> -o <out.pdf> [--pages 1,3] --angle <90|180|270>\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => out_path: opt,
        opt Long("pages") => pages: opt,
        opt Long("angle") => angle: parse_req(i64, "missing --angle <90|180|270>"),
    );
    let dest = out_path.unwrap_or_else(|| src.clone());
    let mut doc = {
        let bytes = read_input_bytes(&src)?;
        load_pdf(&bytes)?
    };
    rotate_pdf_doc(&mut doc, pages.as_deref(), angle)?;
    save_pdf_to_path(&mut doc, &dest)?;
    Ok(0)
}

fn run_delete(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf delete",
        help: "Usage: pdf delete <in.pdf> -o <out.pdf> --pages 2,4\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => out_path: opt,
        opt Long("pages") => spec: req("missing --pages"),
    );
    let dest = out_path.unwrap_or_else(|| src.clone());
    let mut doc = {
        let bytes = read_input_bytes(&src)?;
        load_pdf(&bytes)?
    };
    delete_pdf_doc(&mut doc, &spec)?;
    save_pdf_to_path(&mut doc, &dest)?;
    Ok(0)
}

fn run_meta(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf meta",
        help: "Usage: pdf meta <in.pdf> [--json | --set title=... author=... -o <out.pdf>]\n",
        pos src: req("missing input PDF"),
        flag Long("json") => json,
        opt Short('o') | Long("output") => out_path: opt,
        opt Long("set") => raw_sets: multi,
    );
    let mut doc = {
        let bytes = read_input_bytes(&src)?;
        load_pdf(&bytes)?
    };
    if raw_sets.is_empty() {
        let meta = extract_metadata(&doc);
        if json {
            write_json_output(None, &meta)?;
        } else {
            write_text_output(None, &format_metadata_lines(&meta, false))?;
        }
    } else {
        let sets: Vec<(String, String)> = raw_sets
            .iter()
            .map(|raw| {
                raw.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .ok_or_else(|| format!("pdf meta: --set expects key=val, got '{raw}'"))
            })
            .collect::<Result<_, _>>()?;
        let dest = out_path.unwrap_or_else(|| src.clone());
        update_pdf_meta_doc(&mut doc, &sets)?;
        save_pdf_to_path(&mut doc, &dest)?;
    }
    Ok(0)
}

fn run_form(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf form",
        help: "Usage: pdf form <in.pdf> [--list [--json] | --fill <fields.json> -o <out.pdf>]\n",
        pos src: req("missing input PDF"),
        on Long("list") => {},
        flag Long("json") => json,
        opt Long("fill") => fill_path: opt,
        opt Short('o') | Long("output") => out_path: opt,
    );
    let mut doc = {
        let bytes = read_input_bytes(&src)?;
        load_pdf(&bytes)?
    };
    if let Some(fp) = fill_path {
        let dest = out_path.ok_or_else(|| "pdf form --fill: missing -o <out.pdf>".to_string())?;
        let map = load_template_vars(Some(&fp), &[])?;
        if let Some((acro_id, fields)) = acroform_root(&doc) {
            let root_ids = fields.iter().filter_map(|o| o.as_reference().ok()).collect();
            let mut filled = 0usize;
            fill_form_fields_rec(&mut doc, root_ids, "", &map, &mut filled);
            if let Some(aid) = acro_id
                && let Ok(acro_dict) = doc.get_object_mut(aid).and_then(Object::as_dict_mut)
            {
                acro_dict.set("NeedAppearances", Object::Boolean(true));
            }
        }
        save_pdf_to_path(&mut doc, &dest)?;
    } else {
        let fields = list_form_fields(&doc);
        if json {
            write_json_output(None, &fields)?;
        } else {
            let out: String = fields
                .iter()
                .map(|f| {
                    format!(
                        "{} [{}] = {}\n",
                        f.name,
                        f.field_type,
                        f.value.as_deref().unwrap_or("")
                    )
                })
                .collect();
            write_text_output(None, &out)?;
        }
    }
    Ok(0)
}

fn run_images(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf images",
        help: "Usage: pdf images <in.pdf> -o <out_dir> [--pages 1-5]\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => dir: req("missing -o <out_dir>"),
        opt Long("pages") => pages: opt,
    );
    let files = extract_pdf_images(&read_input_bytes(&src)?, &dir, pages.as_deref())?;
    let summary: String = files.iter().map(|f| format!("{f}\n")).collect();
    write_text_output(None, &summary)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf create",
        help: "Usage: pdf create <out.pdf> --from <in.md|in.txt|-> [--title \"...\"]\n",
        pos_or Short('o') | Long("output") => dest: req("missing output .pdf path"),
        opt Long("from") | Short('i') => from_path: opt,
        opt Long("title") => title: opt,
        on_val Long("font") => |_font| {},
    );
    let src = from_path.as_deref().unwrap_or("-");
    let text = String::from_utf8(read_input_bytes(src)?)
        .map_err(|e| format!("pdf create: input must be UTF-8: {e}"))?;
    let (mut doc, pages_id, page_ids) = build_pdf_from_text(&text)?;
    drop(text);
    finalize_pdf_to_path(&mut doc, pages_id, page_ids, title.as_deref(), true, true, &dest)?;
    Ok(0)
}

fn parse_hex_color(hex: &str) -> (f32, f32, f32) {
    let s = hex.trim().trim_start_matches('#');
    if s.len() == 6 {
        let r = u8::from_str_radix(&s[0..2], 16).unwrap_or(128) as f32 / 255.0;
        let g = u8::from_str_radix(&s[2..4], 16).unwrap_or(128) as f32 / 255.0;
        let b = u8::from_str_radix(&s[4..6], 16).unwrap_or(128) as f32 / 255.0;
        return (r, g, b);
    }
    (0.5, 0.5, 0.5)
}

fn page_media_box(doc: &Document, page_id: ObjectId) -> (f32, f32) {
    let mut cur = Some(page_id);
    while let Some(id) = cur {
        let Ok(dict) = doc.get_dictionary(id) else {
            break;
        };
        if let Ok(arr) = dict.get(b"MediaBox").and_then(Object::as_array)
            && arr.len() == 4
        {
            let num = |o: &Object| -> f32 {
                match o {
                    Object::Integer(i) => *i as f32,
                    Object::Real(r) => *r as f32,
                    _ => 0.0,
                }
            };
            let w = (num(&arr[2]) - num(&arr[0])).abs();
            let h = (num(&arr[3]) - num(&arr[1])).abs();
            if w > 0.0 && h > 0.0 {
                return (w, h);
            }
        }
        cur = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }
    (595.0, 842.0)
}

fn watermark_pdf_doc(
    bytes: &[u8],
    text: &str,
    pages_spec: Option<&str>,
    opacity: f32,
    angle_deg: f32,
    font_size: f32,
    color_hex: &str,
) -> Result<Document, String> {
    let mut doc = load_pdf(bytes)?;
    let selected = select_pages(&doc, pages_spec, false)?;
    let font_id = add_type1_font(&mut doc, b"Helvetica-Bold");
    let gs_id = add_opacity_gstate(&mut doc, opacity);

    let (r, g, b) = parse_hex_color(color_hex);
    let rad = angle_deg.to_radians();
    let cos = rad.cos();
    let sin = rad.sin();
    let escaped: String = text
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)");

    for (_, page_id) in selected {
        let (pw, ph) = page_media_box(&doc, page_id);
        add_page_font(&mut doc, page_id, "NcWmF1", font_id)?;
        doc.add_graphics_state(page_id, "NcWmGS", gs_id)
            .map_err(|e| e.to_string())?;

        let approx_w = (escaped.len() as f32) * font_size * 0.55;
        let cx = pw * 0.5 - (approx_w * 0.5) * cos;
        let cy = ph * 0.5 - (approx_w * 0.5) * sin;
        let ops = format!(
            "q /NcWmGS gs {r:.3} {g:.3} {b:.3} rg BT /NcWmF1 {font_size:.1} Tf {cos:.4} {sin:.4} {nsin:.4} {cos:.4} {cx:.2} {cy:.2} Tm ({escaped}) Tj ET Q\n",
            nsin = -sin
        );
        doc.add_page_contents(page_id, ops.into_bytes())
            .map_err(|e| e.to_string())?;
    }

    doc.compress();
    Ok(doc)
}

/// Overlay a semi-transparent rotated text watermark onto selected pages of a PDF.
pub fn watermark_pdf(
    bytes: &[u8],
    text: &str,
    pages_spec: Option<&str>,
    opacity: f32,
    angle_deg: f32,
    font_size: f32,
    color_hex: &str,
) -> Result<Vec<u8>, String> {
    let mut doc = watermark_pdf_doc(bytes, text, pages_spec, opacity, angle_deg, font_size, color_hex)?;
    save_pdf_bytes(&mut doc)
}

pub fn watermark_pdf_to_path(
    src_path: &str,
    out_path: &str,
    text: &str,
    pages_spec: Option<&str>,
    opacity: f32,
    angle_deg: f32,
    font_size: f32,
    color_hex: &str,
) -> Result<u64, String> {
    let mut doc = {
        let bytes = read_input_bytes(src_path)?;
        watermark_pdf_doc(&bytes, text, pages_spec, opacity, angle_deg, font_size, color_hex)?
    };
    save_pdf_to_path(&mut doc, out_path)
}

fn embed_image_xobject(doc: &mut Document, img_bytes: &[u8]) -> Result<(ObjectId, u32, u32), String> {
    // 1. JPEG (`FF D8`) -> direct DCTDecode XObject
    if img_bytes.len() >= 4 && img_bytes[0] == 0xFF && img_bytes[1] == 0xD8 {
        let (w, h, comps) = parse_jpeg_dimensions(img_bytes)
            .ok_or_else(|| "pdf stamp: invalid JPEG image header".to_string())?;
        let cs = if comps == 1 {
            b"DeviceGray".to_vec()
        } else if comps == 4 {
            b"DeviceCMYK".to_vec()
        } else {
            b"DeviceRGB".to_vec()
        };
        let dict = dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => w as i64,
            "Height" => h as i64,
            "ColorSpace" => Object::Name(cs),
            "BitsPerComponent" => 8,
            "Filter" => "DCTDecode",
        };
        let id = doc.add_object(Stream::new(dict, img_bytes.to_vec()));
        return Ok((id, w, h));
    }

    // 2. PNG (`89 50 4E 47`) -> decode RGB + optional alpha SMask for transparent seals/signatures
    if img_bytes.len() >= 8 && &img_bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        let mut decoder = png::Decoder::new(std::io::Cursor::new(img_bytes));
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder
            .read_info()
            .map_err(|e| format!("pdf stamp: failed to decode PNG: {e}"))?;
        const MAX_STAMP_PIXELS: u64 = 64_000_000;
        let info_hdr = reader.info();
        let pixel_count = (info_hdr.width as u64).saturating_mul(info_hdr.height as u64);
        if pixel_count == 0 || pixel_count > MAX_STAMP_PIXELS {
            return Err(format!(
                "pdf stamp: PNG dimensions {}x{} exceed maximum allowed ({MAX_STAMP_PIXELS} pixels)",
                info_hdr.width, info_hdr.height
            ));
        }
        let buf_size = reader
            .output_buffer_size()
            .ok_or_else(|| "pdf stamp: PNG buffer size overflow".to_string())?;
        if buf_size > (MAX_STAMP_PIXELS as usize).saturating_mul(4) {
            return Err(format!("pdf stamp: PNG frame buffer ({buf_size} bytes) too large"));
        }
        let mut buf = vec![0; buf_size];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|e| format!("pdf stamp: failed to read PNG frame: {e}"))?;
        let raw = &buf[..info.buffer_size()];
        let w = info.width;
        let h = info.height;

        let px_total = (w as usize)
            .checked_mul(h as usize)
            .ok_or_else(|| "pdf stamp: PNG dimensions overflow".to_string())?;
        let rgb_cap = px_total
            .checked_mul(3)
            .ok_or_else(|| "pdf stamp: PNG RGB buffer overflow".to_string())?;
        let mut rgb = Vec::with_capacity(rgb_cap);
        let mut alpha: Option<Vec<u8>> = None;

        match info.color_type {
            png::ColorType::Rgb => rgb.extend_from_slice(raw),
            png::ColorType::Rgba => {
                let mut a = Vec::with_capacity(px_total);
                for px in raw.chunks_exact(4) {
                    rgb.extend_from_slice(&px[..3]);
                    a.push(px[3]);
                }
                alpha = Some(a);
            }
            png::ColorType::Grayscale => {
                for &g in raw {
                    rgb.extend_from_slice(&[g, g, g]);
                }
            }
            png::ColorType::GrayscaleAlpha => {
                let mut a = Vec::with_capacity(px_total);
                for px in raw.chunks_exact(2) {
                    rgb.extend_from_slice(&[px[0], px[0], px[0]]);
                    a.push(px[1]);
                }
                alpha = Some(a);
            }
            other => {
                return Err(format!("pdf stamp: unsupported PNG color type {other:?}"));
            }
        }
        drop(buf);

        let smask_id = match alpha {
            Some(a_bytes) => {
                let id = add_flate_image_xobject(doc, w, h, b"DeviceGray", &a_bytes, None)?;
                drop(a_bytes);
                Some(id)
            }
            None => None,
        };
        let id = add_flate_image_xobject(doc, w, h, b"DeviceRGB", &rgb, smask_id)?;
        return Ok((id, w, h));
    }

    Err("pdf stamp: image must be PNG or JPEG".to_string())
}

fn stamp_pdf_doc(
    pdf_bytes: &[u8],
    img_bytes: &[u8],
    pages_spec: Option<&str>,
    x: f32,
    y: f32,
    width: Option<f32>,
    height: Option<f32>,
    opacity: f32,
) -> Result<Document, String> {
    let mut doc = load_pdf(pdf_bytes)?;
    let (img_id, iw, ih) = embed_image_xobject(&mut doc, img_bytes)?;
    let aspect = (ih as f32) / (iw.max(1) as f32);
    let (draw_w, draw_h) = match (width, height) {
        (Some(w), Some(h)) => (w, h),
        (Some(w), None) => (w, w * aspect),
        (None, Some(h)) => (h / aspect.max(0.001), h),
        (None, None) => (120.0, 120.0 * aspect),
    };

    let gs_id = add_opacity_gstate(&mut doc, opacity);
    let selected = select_pages(&doc, pages_spec, true)?;

    for (_, page_id) in selected {
        doc.add_xobject(page_id, "NcStamp1", img_id)
            .map_err(|e| e.to_string())?;
        doc.add_graphics_state(page_id, "NcStGS", gs_id)
            .map_err(|e| e.to_string())?;

        let ops = format!(
            "q /NcStGS gs {draw_w:.2} 0 0 {draw_h:.2} {x:.2} {y:.2} cm /NcStamp1 Do Q\n"
        );
        doc.add_page_contents(page_id, ops.into_bytes())
            .map_err(|e| e.to_string())?;
    }

    doc.compress();
    Ok(doc)
}

/// Overlay a PNG (preserving alpha transparency) or JPEG stamp/signature onto PDF page(s).
pub fn stamp_pdf(
    pdf_bytes: &[u8],
    img_bytes: &[u8],
    pages_spec: Option<&str>,
    x: f32,
    y: f32,
    width: Option<f32>,
    height: Option<f32>,
    opacity: f32,
) -> Result<Vec<u8>, String> {
    let mut doc = stamp_pdf_doc(pdf_bytes, img_bytes, pages_spec, x, y, width, height, opacity)?;
    save_pdf_bytes(&mut doc)
}

#[allow(clippy::too_many_arguments)]
pub fn stamp_pdf_to_path(
    src_path: &str,
    img_path: &str,
    out_path: &str,
    pages_spec: Option<&str>,
    x: f32,
    y: f32,
    width: Option<f32>,
    height: Option<f32>,
    opacity: f32,
) -> Result<u64, String> {
    let mut doc = {
        let pdf_bytes = read_input_bytes(src_path)?;
        let img_bytes = read_input_bytes(img_path)?;
        stamp_pdf_doc(&pdf_bytes, &img_bytes, pages_spec, x, y, width, height, opacity)?
    };
    save_pdf_to_path(&mut doc, out_path)
}

fn run_watermark(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf watermark",
        help: "Usage: pdf watermark <in.pdf> -o <out.pdf> --text \"...\" [--pages 1-5] [--opacity 0.25] [--angle 45] [--size 48] [--color \"#888888\"]\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => dest: req("missing -o <out.pdf>"),
        opt Long("text") | Short('t') => wm_text: req("missing --text \"...\""),
        opt Long("pages") => pages: opt,
        opt Long("opacity") => opacity: parse(f32) = 0.25,
        opt Long("angle") => angle: parse(f32) = 45.0,
        opt Long("size") => size: parse(f32) = 48.0,
        opt Long("color") => color: str = "#888888",
    );
    watermark_pdf_to_path(&src, &dest, &wm_text, pages.as_deref(), opacity, angle, size, &color)?;
    Ok(0)
}

fn run_stamp(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "pdf stamp",
        help: "Usage: pdf stamp <in.pdf> -o <out.pdf> --image <img.png|jpg> [--pages 1] [--x 400] [--y 80] [--width 120] [--height 120] [--opacity 0.95]\n",
        pos src: req("missing input PDF"),
        opt Short('o') | Long("output") => dest: req("missing -o <out.pdf>"),
        opt Long("image") | Long("stamp") => img: req("missing --image <png|jpg>"),
        opt Long("pages") | Long("page") => pages: opt,
        opt Long("x") => x: parse(f32) = 400.0,
        opt Long("y") => y: parse(f32) = 80.0,
        opt Long("width") => width: parse_opt(f32),
        opt Long("height") => height: parse_opt(f32),
        opt Long("opacity") => opacity: parse(f32) = 0.95,
    );
    stamp_pdf_to_path(&src, &img, &dest, pages.as_deref(), x, y, width, height, opacity)?;
    Ok(0)
}
