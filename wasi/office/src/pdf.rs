use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::Path;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use lexopt::prelude::*;
use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use serde::Serialize;

use crate::util::{
    lexopt_next_str, lexopt_val_str, parse_range_spec, read_input_bytes, write_bytes_output,
    write_text_output,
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

fn decode_pdf_string(bytes: &[u8]) -> String {
    // UTF-16BE BOM
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let mut u16s = Vec::with_capacity((bytes.len() - 2) / 2);
        for chunk in bytes[2..].chunks_exact(2) {
            u16s.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        return String::from_utf16_lossy(&u16s);
    }
    // UTF-16LE BOM
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let mut u16s = Vec::with_capacity((bytes.len() - 2) / 2);
        for chunk in bytes[2..].chunks_exact(2) {
            u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        return String::from_utf16_lossy(&u16s);
    }
    // UTF-8 BOM
    if bytes.len() >= 3 && bytes[..3] == [0xEF, 0xBB, 0xBF] {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    decoded.into_owned()
}

fn encode_pdf_string(s: &str) -> Object {
    if s.is_ascii() {
        Object::String(s.as_bytes().to_vec(), StringFormat::Literal)
    } else {
        // Encode as UTF-16BE with BOM for full Unicode/CJK compatibility across PDF viewers
        let mut bytes = Vec::with_capacity(2 + s.len() * 2);
        bytes.push(0xFE);
        bytes.push(0xFF);
        for unit in s.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        Object::String(bytes, StringFormat::Hexadecimal)
    }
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

fn read_info_dict_field(doc: &Document, info_dict: &Dictionary, key: &[u8]) -> Option<String> {
    let obj = info_dict.get(key).ok()?;
    let resolved = match obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match resolved {
        Object::String(bytes, _) => {
            let s = decode_pdf_string(bytes);
            if s.trim().is_empty() {
                None
            } else {
                Some(s)
            }
        }
        Object::Name(n) => Some(String::from_utf8_lossy(n).into_owned()),
        _ => None,
    }
}

fn extract_metadata(doc: &Document) -> PdfMetadata {
    let info_dict = doc
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|o| match o {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        });
    let Some(dict) = info_dict else {
        return PdfMetadata::default();
    };
    PdfMetadata {
        title: read_info_dict_field(doc, dict, b"Title"),
        author: read_info_dict_field(doc, dict, b"Author"),
        subject: read_info_dict_field(doc, dict, b"Subject"),
        keywords: read_info_dict_field(doc, dict, b"Keywords"),
        creator: read_info_dict_field(doc, dict, b"Creator"),
        producer: read_info_dict_field(doc, dict, b"Producer"),
        creation_date: read_info_dict_field(doc, dict, b"CreationDate"),
        mod_date: read_info_dict_field(doc, dict, b"ModDate"),
    }
}

fn collect_outlines(doc: &Document, item_id: ObjectId, depth: usize, out: &mut Vec<String>, guard: &mut usize) {
    if *guard > 512 {
        return;
    }
    *guard += 1;
    let Ok(dict) = doc.get_dictionary(item_id) else {
        return;
    };
    if let Some(title) = read_info_dict_field(doc, dict, b"Title") {
        let indent = "  ".repeat(depth);
        out.push(format!("{indent}{title}"));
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
    let Ok(Object::Reference(outlines_id)) = catalog.get(b"Outlines") else {
        return out;
    };
    let Ok(outlines_dict) = doc.get_dictionary(*outlines_id) else {
        return out;
    };
    if let Ok(Object::Reference(first_id)) = outlines_dict.get(b"First") {
        let mut guard = 0usize;
        collect_outlines(doc, *first_id, 0, &mut out, &mut guard);
    }
    out
}

fn collect_form_fields_rec(
    doc: &Document,
    field_ids: &[Object],
    prefix: &str,
    inherited_ft: Option<&str>,
    out: &mut Vec<PdfFormField>,
) {
    for obj in field_ids {
        let dict = match obj {
            Object::Reference(id) => match doc.get_dictionary(*id) {
                Ok(d) => d,
                Err(_) => continue,
            },
            Object::Dictionary(d) => d,
            _ => continue,
        };
        let local_name = read_info_dict_field(doc, dict, b"T");
        let full_name = match (prefix.is_empty(), local_name.as_deref()) {
            (true, Some(n)) => n.to_string(),
            (false, Some(n)) => format!("{prefix}.{n}"),
            (_, None) => prefix.to_string(),
        };
        let ft = dict
            .get(b"FT")
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .or_else(|| inherited_ft.map(String::from));

        if let Ok(Object::Array(kids)) = dict.get(b"Kids")
            && !kids.is_empty()
        {
            // Check if kids are sub-fields (have /T) or widget annotations
            let has_child_fields = kids.iter().any(|k| {
                if let Object::Reference(id) = k
                    && let Ok(kd) = doc.get_dictionary(*id)
                {
                    return kd.has(b"T");
                }
                false
            });
            if has_child_fields {
                collect_form_fields_rec(doc, kids, &full_name, ft.as_deref(), out);
                continue;
            }
        }

        if !full_name.is_empty() {
            let value = read_info_dict_field(doc, dict, b"V");
            out.push(PdfFormField {
                name: full_name,
                field_type: ft.unwrap_or_else(|| "Unknown".to_string()),
                value,
            });
        }
    }
}

pub fn list_form_fields(doc: &Document) -> Vec<PdfFormField> {
    let mut out = Vec::new();
    let Ok(catalog) = doc.catalog() else {
        return out;
    };
    let acro = match catalog.get(b"AcroForm") {
        Ok(Object::Reference(id)) => doc.get_dictionary(*id).ok(),
        Ok(Object::Dictionary(d)) => Some(d),
        _ => None,
    };
    let Some(acro_dict) = acro else {
        return out;
    };
    if let Ok(Object::Array(fields)) = acro_dict.get(b"Fields") {
        collect_form_fields_rec(doc, fields, "", None, &mut out);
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
            let local_name = read_info_dict_field(doc, dict, b"T");
            let full_name = match (prefix.is_empty(), local_name.as_deref()) {
                (true, Some(n)) => n.to_string(),
                (false, Some(n)) => format!("{prefix}.{n}"),
                (_, None) => prefix.to_string(),
            };
            let mut kids_out = Vec::new();
            if let Ok(Object::Array(kids)) = dict.get(b"Kids") {
                for k in kids {
                    if let Object::Reference(kid_id) = k {
                        kids_out.push(*kid_id);
                    }
                }
            }
            (full_name, kids_out)
        };

        if let Some(new_val) = values.get(&full_name) {
            if let Ok(dict) = doc.get_object_mut(id).and_then(Object::as_dict_mut) {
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
                    dict.set("V", encode_pdf_string(new_val));
                    dict.remove(b"AP");
                }
                *filled += 1;
            }
        }
        if !child_ids.is_empty() {
            fill_form_fields_rec(doc, child_ids, &full_name, values, filled);
        }
    }
}

pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInfo, String> {
    let doc = load_pdf(bytes)?;
    let pages = doc.get_pages().len();
    let encrypted = doc.is_encrypted();
    let metadata = extract_metadata(&doc);
    let outlines = extract_outlines(&doc);
    let form_field_count = list_form_fields(&doc).len();
    Ok(PdfInfo {
        format: "pdf",
        version: doc.version.clone(),
        pages,
        encrypted,
        metadata,
        outlines,
        form_field_count,
    })
}

pub fn extract_pdf_pages(bytes: &[u8], page_range: Option<&str>) -> Result<Vec<PdfPageText>, String> {
    let doc = load_pdf(bytes)?;
    let pages_map = doc.get_pages();
    let total = pages_map.len();
    let selected = match page_range {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };

    let mut results = Vec::with_capacity(selected.len());
    for page_num in selected {
        let p = page_num as u32;
        let text = match doc.extract_text(&[p]) {
            Ok(t) => clean_extracted_pdf_text(&t),
            Err(_) => String::new(),
        };
        results.push(PdfPageText { page: p, text });
    }
    Ok(results)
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

pub fn merge_pdfs(inputs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if inputs.is_empty() {
        return Err("pdf merge: at least one input PDF is required".to_string());
    }
    let mut max_id = 1u32;
    let mut documents_pages: BTreeMap<ObjectId, Object> = BTreeMap::new();
    let mut documents_objects: BTreeMap<ObjectId, Object> = BTreeMap::new();
    let mut final_doc = Document::with_version("1.5");

    for (idx, bytes) in inputs.iter().enumerate() {
        let mut doc = load_pdf(bytes)
            .map_err(|e| format!("pdf merge: input #{} failed: {e}", idx + 1))?;
        doc.renumber_objects_with(max_id);
        max_id = doc.max_id + 1;

        for (_, object_id) in doc.get_pages() {
            if let Ok(obj) = doc.get_object(object_id) {
                documents_pages.insert(object_id, obj.clone());
            }
        }
        documents_objects.extend(doc.objects);
    }

    let mut catalog_object: Option<(ObjectId, Object)> = None;
    let mut pages_object: Option<(ObjectId, Object)> = None;

    for (object_id, object) in documents_objects {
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
                if let Ok(dictionary) = object.as_dict() {
                    let mut dictionary = dictionary.clone();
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
                final_doc.objects.insert(object_id, object);
            }
        }
    }

    let (pages_id, pages_obj) =
        pages_object.ok_or_else(|| "pdf merge: no Pages root found".to_string())?;
    let (catalog_id, catalog_obj) =
        catalog_object.ok_or_else(|| "pdf merge: no Catalog found".to_string())?;

    for (object_id, mut object) in documents_pages.clone() {
        if let Ok(dict) = object.as_dict_mut() {
            dict.set("Parent", pages_id);
            final_doc.objects.insert(object_id, object);
        }
    }

    let mut pages_dict = pages_obj
        .as_dict()
        .map_err(|_| "pdf merge: invalid Pages dictionary".to_string())?
        .clone();
    pages_dict.set("Count", documents_pages.len() as u32);
    pages_dict.set(
        "Kids",
        documents_pages
            .keys()
            .map(|&id| Object::Reference(id))
            .collect::<Vec<_>>(),
    );
    final_doc
        .objects
        .insert(pages_id, Object::Dictionary(pages_dict));

    let mut catalog_dict = catalog_obj
        .as_dict()
        .map_err(|_| "pdf merge: invalid Catalog dictionary".to_string())?
        .clone();
    catalog_dict.set("Pages", pages_id);
    catalog_dict.remove(b"Outlines");
    final_doc
        .objects
        .insert(catalog_id, Object::Dictionary(catalog_dict));

    final_doc.trailer.set("Root", catalog_id);
    final_doc.max_id = final_doc.objects.len() as u32;
    final_doc.renumber_objects();
    final_doc.compress();
    save_pdf_bytes(&mut final_doc)
}

fn keep_only_pages(bytes: &[u8], keep_1based: &[usize]) -> Result<Vec<u8>, String> {
    let mut doc = load_pdf(bytes)?;
    let total = doc.get_pages().len();
    let keep_set: std::collections::HashSet<u32> = keep_1based.iter().map(|&p| p as u32).collect();
    let to_delete: Vec<u32> = (1..=total as u32)
        .filter(|p| !keep_set.contains(p))
        .collect();
    if !to_delete.is_empty() {
        doc.delete_pages(&to_delete);
    }
    doc.prune_objects();
    doc.renumber_objects();
    save_pdf_bytes(&mut doc)
}

fn rotate_pdf_pages(bytes: &[u8], pages_spec: Option<&str>, angle: i64) -> Result<Vec<u8>, String> {
    if angle % 90 != 0 {
        return Err(format!("pdf rotate: angle must be a multiple of 90, got {angle}"));
    }
    let mut doc = load_pdf(bytes)?;
    let pages_map = doc.get_pages();
    let total = pages_map.len();
    let selected = match pages_spec {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };
    for p in selected {
        if let Some(&page_id) = pages_map.get(&(p as u32))
            && let Ok(dict) = doc.get_object_mut(page_id).and_then(Object::as_dict_mut)
        {
            let cur = dict.get(b"Rotate").ok().and_then(|o| o.as_i64().ok()).unwrap_or(0);
            let next = (cur + angle).rem_euclid(360);
            dict.set("Rotate", Object::Integer(next));
        }
    }
    save_pdf_bytes(&mut doc)
}

fn delete_pdf_pages(bytes: &[u8], pages_spec: &str) -> Result<Vec<u8>, String> {
    let mut doc = load_pdf(bytes)?;
    let total = doc.get_pages().len();
    let to_delete: Vec<u32> = parse_range_spec(pages_spec, total)?
        .into_iter()
        .map(|p| p as u32)
        .collect();
    if to_delete.len() >= total {
        return Err("pdf delete: cannot delete all pages from PDF".to_string());
    }
    doc.delete_pages(&to_delete);
    doc.prune_objects();
    doc.renumber_objects();
    save_pdf_bytes(&mut doc)
}

fn update_pdf_meta(bytes: &[u8], updates: &[(String, String)]) -> Result<Vec<u8>, String> {
    let mut doc = load_pdf(bytes)?;
    let info_id = match doc.trailer.get(b"Info") {
        Ok(Object::Reference(id)) => *id,
        _ => {
            let id = doc.add_object(Object::Dictionary(Dictionary::new()));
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
        dict.set(canonical, encode_pdf_string(v));
    }
    save_pdf_bytes(&mut doc)
}

// --- Minimal pure-Rust PNG writer for FlateDecode / raw PDF image extraction ---

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let c = crc32(&out[start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn encode_png(width: u32, height: u32, color_type: u8, raw_pixels: &[u8]) -> Result<Vec<u8>, String> {
    let channels: usize = match color_type {
        0 => 1, // Grayscale
        2 => 3, // RGB
        6 => 4, // RGBA
        _ => return Err(format!("unsupported PNG color type {color_type}")),
    };
    let stride = (width as usize) * channels;
    if raw_pixels.len() < stride * (height as usize) {
        return Err("insufficient image pixel data for PNG encoding".to_string());
    }
    let mut filtered = Vec::with_capacity((stride + 1) * (height as usize));
    for y in 0..(height as usize) {
        filtered.push(0u8); // filter type None
        let row = &raw_pixels[y * stride..(y + 1) * stride];
        filtered.extend_from_slice(row);
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&filtered).map_err(|e| e.to_string())?;
    let idat = z.finish().map_err(|e| e.to_string())?;

    let mut png = Vec::with_capacity(idat.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(color_type);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn extract_pdf_images(
    bytes: &[u8],
    out_dir: &str,
    pages_spec: Option<&str>,
) -> Result<Vec<String>, String> {
    let doc = load_pdf(bytes)?;
    let pages_map = doc.get_pages();
    let total = pages_map.len();
    let selected = match pages_spec {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create image directory '{out_dir}': {e}"))?;

    let mut written = Vec::new();
    let mut img_seq = 0usize;

    for p in selected {
        let Some(&page_id) = pages_map.get(&(p as u32)) else {
            continue;
        };
        let Ok((res_opt, _)) = doc.get_page_resources(page_id) else {
            continue;
        };
        let Some(res_dict) = res_opt else {
            continue;
        };
        let xobjs = match res_dict.get(b"XObject") {
            Ok(Object::Reference(id)) => doc.get_dictionary(*id).ok(),
            Ok(Object::Dictionary(d)) => Some(d),
            _ => None,
        };
        let Some(xobj_dict) = xobjs else {
            continue;
        };

        for (_, obj_ref) in xobj_dict.iter() {
            let Object::Reference(xid) = obj_ref else {
                continue;
            };
            let Ok(Object::Stream(stream)) = doc.get_object(*xid) else {
                continue;
            };
            let is_img = stream
                .dict
                .get(b"Subtype")
                .ok()
                .and_then(|o| o.as_name().ok())
                .is_some_and(|n| n == b"Image");
            if !is_img {
                continue;
            }
            img_seq += 1;
            let filter_name = stream
                .dict
                .get(b"Filter")
                .ok()
                .and_then(|o| match o {
                    Object::Name(n) => Some(n.as_slice()),
                    Object::Array(arr) => arr.first().and_then(|f| f.as_name().ok()),
                    _ => None,
                });

            match filter_name {
                Some(b"DCTDecode") => {
                    let fname = format!("page{p}_img{img_seq}.jpg");
                    let dest = Path::new(out_dir).join(&fname);
                    fs::write(&dest, &stream.content).map_err(|e| e.to_string())?;
                    written.push(fname);
                }
                Some(b"JPXDecode") => {
                    let fname = format!("page{p}_img{img_seq}.jp2");
                    let dest = Path::new(out_dir).join(&fname);
                    fs::write(&dest, &stream.content).map_err(|e| e.to_string())?;
                    written.push(fname);
                }
                _ => {
                    let width = stream.dict.get(b"Width").ok().and_then(|o| o.as_i64().ok()).unwrap_or(0) as u32;
                    let height = stream.dict.get(b"Height").ok().and_then(|o| o.as_i64().ok()).unwrap_or(0) as u32;
                    let cs = stream
                        .dict
                        .get(b"ColorSpace")
                        .ok()
                        .and_then(|o| o.as_name().ok());
                    let color_type = match cs {
                        Some(b"DeviceGray") => 0u8,
                        _ => 2u8,
                    };
                    if let Ok(decompressed) = stream.decompressed_content()
                        && width > 0
                        && height > 0
                        && let Ok(png) = encode_png(width, height, color_type, &decompressed)
                    {
                        let fname = format!("page{p}_img{img_seq}.png");
                        let dest = Path::new(out_dir).join(&fname);
                        fs::write(&dest, &png).map_err(|e| e.to_string())?;
                        written.push(fname);
                    } else {
                        let fname = format!("page{p}_img{img_seq}.bin");
                        let dest = Path::new(out_dir).join(&fname);
                        fs::write(&dest, &stream.content).map_err(|e| e.to_string())?;
                        written.push(fname);
                    }
                }
            }
        }
    }
    Ok(written)
}

/// Create a clean multi-page PDF from Markdown or plain text using standard PDF fonts
/// (Helvetica / Helvetica-Bold / Courier) with automatic word wrapping and pagination.
pub fn create_pdf_from_text(input: &str, title: Option<&str>) -> Result<Vec<u8>, String> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_regular_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica".to_vec())),
        ("Encoding", Object::Name(b"WinAnsiEncoding".to_vec())),
    ]));
    let font_bold_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Helvetica-Bold".to_vec())),
        ("Encoding", Object::Name(b"WinAnsiEncoding".to_vec())),
    ]));
    let font_mono_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Font".to_vec())),
        ("Subtype", Object::Name(b"Type1".to_vec())),
        ("BaseFont", Object::Name(b"Courier".to_vec())),
        ("Encoding", Object::Name(b"WinAnsiEncoding".to_vec())),
    ]));

    let resources_id = doc.add_object(Dictionary::from_iter(vec![(
        "Font",
        Object::Dictionary(Dictionary::from_iter(vec![
            ("F1", Object::Reference(font_regular_id)),
            ("F2", Object::Reference(font_bold_id)),
            ("F3", Object::Reference(font_mono_id)),
        ])),
    )]));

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
        let content = Content {
            operations: std::mem::take(ops),
        };
        let encoded = content.encode().map_err(|e| e.to_string())?;
        let content_id = doc.add_object(Stream::new(Dictionary::new(), encoded));
        let page_id = doc.add_object(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Page".to_vec())),
            ("Parent", Object::Reference(pages_id)),
            (
                "MediaBox",
                Object::Array(vec![0.into(), 0.into(), 612.into(), 792.into()]),
            ),
            ("Resources", Object::Reference(resources_id)),
            ("Contents", Object::Reference(content_id)),
        ]));
        page_ids.push(Object::Reference(page_id));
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

    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(page_ids.clone())),
            ("Count", Object::Integer(page_ids.len() as i64)),
        ])),
    );

    let catalog_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
    ]));
    doc.trailer.set("Root", catalog_id);

    let mut info = Dictionary::new();
    info.set("Producer", encode_pdf_string("nanocell-office"));
    if let Some(t) = title {
        info.set("Title", encode_pdf_string(t));
    }
    let info_id = doc.add_object(Object::Dictionary(info));
    doc.trailer.set("Info", info_id);

    doc.compress();
    save_pdf_bytes(&mut doc)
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

pub fn print_help() {
    let _ = write_text_output(
        None,
        "Usage: pdf <subcommand> [options]\n\n\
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
         Classic aliases: pdftotext [-f N] [-l N] <in.pdf> [out.txt|-], pdfinfo <in.pdf>, pdfmerge, pdfsplit\n",
    );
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
    let mut first: Option<usize> = None;
    let mut last: Option<usize> = None;
    let mut positional: Vec<String> = Vec::new();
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
    let mut parser = lexopt::Parser::from_args(&normalized);
    while let Some(arg) = parser.next().map_err(|e| format!("pdftotext: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdftotext [-f <first-page>] [-l <last-page>] <PDF-file> [text-file|-]\n",
                )?;
                return Ok(0);
            }
            Short('f') => {
                first = Some(
                    lexopt_next_str(&mut parser)?
                        .parse()
                        .map_err(|_| "pdftotext: invalid -f page number".to_string())?,
                );
            }
            Short('l') => {
                last = Some(
                    lexopt_next_str(&mut parser)?
                        .parse()
                        .map_err(|_| "pdftotext: invalid -l page number".to_string())?,
                );
            }
            Long("layout") | Long("raw") | Long("nopgbrk") | Short('q') => {
                // Accepted Poppler compatibility flags
            }
            Long("enc") => {
                let _ = lexopt_next_str(&mut parser)?;
            }
            Value(val) => positional.push(lexopt_val_str(val)?),
            other => return Err(format!("pdftotext: {}", other.unexpected())),
        }
    }
    let in_path = positional
        .first()
        .ok_or_else(|| "pdftotext: missing input PDF file".to_string())?;
    let out_path = positional.get(1).map(String::as_str);
    let page_spec = match (first, last) {
        (Some(f), Some(l)) => Some(format!("{f}-{l}")),
        (Some(f), None) => Some(format!("{f}-")),
        (None, Some(l)) => Some(format!("1-{l}")),
        (None, None) => None,
    };
    let bytes = read_input_bytes(in_path)?;
    let pages = extract_pdf_pages(&bytes, page_spec.as_deref())?;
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
    // Poppler default: if out_path is omitted, write to `<stem>.txt` unless stdin; for agent ergonomics,
    // if user passes `-` or omits out_path when stdout is expected, write to stdout (or specified file).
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

fn run_info(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf info: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: pdfinfo <file.pdf> [--json]\n")?;
                return Ok(0);
            }
            Long("json") => json = true,
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf info: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "pdf info: missing input PDF file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let info = inspect_pdf(&bytes)?;
    if json {
        let s = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
        write_text_output(None, &format!("{s}\n"))?;
    } else {
        let mut out = String::new();
        if let Some(t) = &info.metadata.title {
            out.push_str(&format!("Title:          {t}\n"));
        }
        if let Some(a) = &info.metadata.author {
            out.push_str(&format!("Author:         {a}\n"));
        }
        if let Some(s) = &info.metadata.subject {
            out.push_str(&format!("Subject:        {s}\n"));
        }
        if let Some(c) = &info.metadata.creator {
            out.push_str(&format!("Creator:        {c}\n"));
        }
        if let Some(p) = &info.metadata.producer {
            out.push_str(&format!("Producer:       {p}\n"));
        }
        out.push_str(&format!("Pages:          {}\n", info.pages));
        out.push_str(&format!(
            "Encrypted:      {}\n",
            if info.encrypted { "yes" } else { "no" }
        ));
        out.push_str(&format!("PDF version:    {}\n", info.version));
        out.push_str(&format!("Form fields:    {}\n", info.form_field_count));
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

fn run_text(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut format = "text".to_string();
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf text: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("pages") | Short('p') => pages = Some(lexopt_next_str(&mut parser)?),
            Short('f') | Long("format") => {
                format = lexopt_next_str(&mut parser)?.to_ascii_lowercase()
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf text: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "pdf text: missing input PDF file".to_string())?;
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
    let mut files: Vec<String> = Vec::new();
    let mut out_path: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf merge: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: pdf merge <a.pdf> <b.pdf> ... -o <out.pdf>\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => files.push(lexopt_val_str(val)?),
            other => return Err(format!("pdf merge: {}", other.unexpected())),
        }
    }
    let dest = out_path.ok_or_else(|| "pdf merge: missing -o <out.pdf>".to_string())?;
    if files.is_empty() {
        return Err("pdf merge: missing input PDF files".to_string());
    }
    let mut inputs = Vec::with_capacity(files.len());
    for f in &files {
        inputs.push(read_input_bytes(f)?);
    }
    let merged = merge_pdfs(&inputs)?;
    write_bytes_output(Some(&dest), &merged)?;
    Ok(0)
}

fn run_split(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut pages_groups: Option<String> = None;
    let mut every: Option<usize> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf split: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf split <in.pdf> -o <out_dir> [--pages 1-3,4-6 | --every N]\n",
                )?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_dir = Some(lexopt_next_str(&mut parser)?),
            Long("pages") => pages_groups = Some(lexopt_next_str(&mut parser)?),
            Long("every") => {
                let raw = lexopt_next_str(&mut parser)?;
                every = Some(
                    raw.parse::<usize>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| format!("pdf split: invalid --every '{raw}'"))?,
                );
            }
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf split: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf split: missing input PDF".to_string())?;
    let dir = out_dir.ok_or_else(|| "pdf split: missing -o <out_dir>".to_string())?;
    let bytes = read_input_bytes(&src)?;
    let total = load_pdf(&bytes)?.get_pages().len();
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
        let mut list = Vec::new();
        let mut start = 1usize;
        while start <= total {
            let end = (start + step - 1).min(total);
            list.push((start..=end).collect());
            start = end + 1;
        }
        list
    };

    fs::create_dir_all(&dir)
        .map_err(|e| format!("pdf split: failed to create '{dir}': {e}"))?;
    for (idx, chunk) in chunks.iter().enumerate() {
        let part_bytes = keep_only_pages(&bytes, chunk)?;
        let out_file = Path::new(&dir).join(format!("part_{:03}.pdf", idx + 1));
        fs::write(&out_file, &part_bytes)
            .map_err(|e| format!("pdf split: failed to write '{}': {e}", out_file.display()))?;
    }
    Ok(0)
}

fn run_rotate(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut angle: Option<i64> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf rotate: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf rotate <in.pdf> -o <out.pdf> [--pages 1,3] --angle <90|180|270>\n",
                )?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("pages") => pages = Some(lexopt_next_str(&mut parser)?),
            Long("angle") => {
                angle = Some(
                    lexopt_next_str(&mut parser)?
                        .parse()
                        .map_err(|_| "pdf rotate: invalid --angle".to_string())?,
                );
            }
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf rotate: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf rotate: missing input PDF".to_string())?;
    let dest = out_path.unwrap_or_else(|| src.clone());
    let deg = angle.ok_or_else(|| "pdf rotate: missing --angle <90|180|270>".to_string())?;
    let bytes = read_input_bytes(&src)?;
    let rotated = rotate_pdf_pages(&bytes, pages.as_deref(), deg)?;
    write_bytes_output(Some(&dest), &rotated)?;
    Ok(0)
}

fn run_delete(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf delete: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: pdf delete <in.pdf> -o <out.pdf> --pages 2,4\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("pages") => pages = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf delete: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf delete: missing input PDF".to_string())?;
    let dest = out_path.unwrap_or_else(|| src.clone());
    let spec = pages.ok_or_else(|| "pdf delete: missing --pages".to_string())?;
    let bytes = read_input_bytes(&src)?;
    let updated = delete_pdf_pages(&bytes, &spec)?;
    write_bytes_output(Some(&dest), &updated)?;
    Ok(0)
}

fn run_meta(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut json = false;
    let mut sets: Vec<(String, String)> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf meta: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf meta <in.pdf> [--json | --set title=... author=... -o <out.pdf>]\n",
                )?;
                return Ok(0);
            }
            Long("json") => json = true,
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("set") => {
                let raw = lexopt_next_str(&mut parser)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("pdf meta: --set expects key=val, got '{raw}'"))?;
                sets.push((k.to_string(), v.to_string()));
            }
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf meta: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf meta: missing input PDF".to_string())?;
    let bytes = read_input_bytes(&src)?;
    if sets.is_empty() {
        let doc = load_pdf(&bytes)?;
        let meta = extract_metadata(&doc);
        if json {
            let s = serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?;
            write_text_output(None, &format!("{s}\n"))?;
        } else {
            let mut out = String::new();
            for (label, val) in [
                ("Title", &meta.title),
                ("Author", &meta.author),
                ("Subject", &meta.subject),
                ("Keywords", &meta.keywords),
                ("Creator", &meta.creator),
                ("Producer", &meta.producer),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("{label}: {v}\n"));
                }
            }
            write_text_output(None, &out)?;
        }
    } else {
        let dest = out_path.unwrap_or_else(|| src.clone());
        let updated = update_pdf_meta(&bytes, &sets)?;
        write_bytes_output(Some(&dest), &updated)?;
    }
    Ok(0)
}

fn run_form(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut fill_path: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf form: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf form <in.pdf> [--list [--json] | --fill <fields.json> -o <out.pdf>]\n",
                )?;
                return Ok(0);
            }
            Long("list") => {}
            Long("json") => json = true,
            Long("fill") => fill_path = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf form: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf form: missing input PDF".to_string())?;
    let bytes = read_input_bytes(&src)?;
    if let Some(fp) = fill_path {
        let dest = out_path.ok_or_else(|| "pdf form --fill: missing -o <out.pdf>".to_string())?;
        let raw_json = read_input_bytes(&fp)?;
        let val: serde_json::Value = serde_json::from_slice(&raw_json)
            .map_err(|e| format!("pdf form: invalid JSON '{fp}': {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "pdf form: JSON must be an object mapping field -> value".to_string())?;
        let mut map = BTreeMap::new();
        for (k, v) in obj {
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
        let mut doc = load_pdf(&bytes)?;
        let acro_id = doc
            .catalog()
            .ok()
            .and_then(|c| c.get(b"AcroForm").ok())
            .and_then(|o| o.as_reference().ok());
        let root_fields: Vec<ObjectId> = doc
            .catalog()
            .ok()
            .and_then(|c| match c.get(b"AcroForm").ok()? {
                Object::Reference(id) => doc.get_dictionary(*id).ok(),
                Object::Dictionary(d) => Some(d),
                _ => None,
            })
            .and_then(|acro| acro.get(b"Fields").ok())
            .and_then(|f| f.as_array().ok())
            .map(|arr| {
                arr.iter()
                    .filter_map(|o| o.as_reference().ok())
                    .collect()
            })
            .unwrap_or_default();

        let mut filled = 0usize;
        fill_form_fields_rec(&mut doc, root_fields, "", &map, &mut filled);
        if let Some(aid) = acro_id
            && let Ok(acro_dict) = doc.get_object_mut(aid).and_then(Object::as_dict_mut)
        {
            acro_dict.set("NeedAppearances", Object::Boolean(true));
        }
        let saved = save_pdf_bytes(&mut doc)?;
        write_bytes_output(Some(&dest), &saved)?;
    } else {
        let doc = load_pdf(&bytes)?;
        let fields = list_form_fields(&doc);
        if json {
            let s = serde_json::to_string_pretty(&fields).map_err(|e| e.to_string())?;
            write_text_output(None, &format!("{s}\n"))?;
        } else {
            let mut out = String::new();
            for f in &fields {
                out.push_str(&format!(
                    "{} [{}] = {}\n",
                    f.name,
                    f.field_type,
                    f.value.as_deref().unwrap_or("")
                ));
            }
            write_text_output(None, &out)?;
        }
    }
    Ok(0)
}

fn run_images(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf images: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf images <in.pdf> -o <out_dir> [--pages 1-5]\n",
                )?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_dir = Some(lexopt_next_str(&mut parser)?),
            Long("pages") => pages = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf images: {}", other.unexpected())),
        }
    }
    let src = file.ok_or_else(|| "pdf images: missing input PDF".to_string())?;
    let dir = out_dir.ok_or_else(|| "pdf images: missing -o <out_dir>".to_string())?;
    let bytes = read_input_bytes(&src)?;
    let files = extract_pdf_images(&bytes, &dir, pages.as_deref())?;
    let mut summary = String::new();
    for f in &files {
        summary.push_str(f);
        summary.push('\n');
    }
    write_text_output(None, &summary)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    let mut out_path: Option<String> = None;
    let mut from_path: Option<String> = None;
    let mut title: Option<String> = None;
    let mut _font_path: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf create: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf create <out.pdf> --from <in.md|in.txt|-> [--title \"...\"]\n",
                )?;
                return Ok(0);
            }
            Long("from") | Short('i') => from_path = Some(lexopt_next_str(&mut parser)?),
            Long("title") => title = Some(lexopt_next_str(&mut parser)?),
            Long("font") => _font_path = Some(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => out_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf create: {}", other.unexpected())),
        }
    }
    let dest = out_path.ok_or_else(|| "pdf create: missing output .pdf path".to_string())?;
    let src = from_path.as_deref().unwrap_or("-");
    let input_bytes = read_input_bytes(src)?;
    let text = String::from_utf8(input_bytes)
        .map_err(|e| format!("pdf create: input must be UTF-8: {e}"))?;
    let pdf_bytes = create_pdf_from_text(&text, title.as_deref())?;
    write_bytes_output(Some(&dest), &pdf_bytes)?;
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

fn ensure_page_resources_dict(doc: &mut Document, page_id: ObjectId) -> Result<ObjectId, String> {
    let existing = doc
        .get_dictionary(page_id)
        .ok()
        .and_then(|d| d.get(b"Resources").ok())
        .cloned();
    match existing {
        Some(Object::Reference(rid)) => Ok(rid),
        Some(Object::Dictionary(dict)) => {
            let rid = doc.add_object(Object::Dictionary(dict));
            if let Ok(pd) = doc.get_object_mut(page_id).and_then(Object::as_dict_mut) {
                pd.set("Resources", Object::Reference(rid));
            }
            Ok(rid)
        }
        _ => {
            let rid = doc.add_object(Object::Dictionary(Dictionary::new()));
            if let Ok(pd) = doc.get_object_mut(page_id).and_then(Object::as_dict_mut) {
                pd.set("Resources", Object::Reference(rid));
            }
            Ok(rid)
        }
    }
}

fn insert_resource_subentry(
    doc: &mut Document,
    res_id: ObjectId,
    category: &[u8],
    key: &str,
    val: Object,
) {
    let sub_ref = doc
        .get_dictionary(res_id)
        .ok()
        .and_then(|d| d.get(category).ok())
        .cloned();
    match sub_ref {
        Some(Object::Reference(sid)) => {
            if let Ok(sd) = doc.get_object_mut(sid).and_then(Object::as_dict_mut) {
                sd.set(key, val);
            }
        }
        Some(Object::Dictionary(mut sd)) => {
            sd.set(key, val);
            if let Ok(rd) = doc.get_object_mut(res_id).and_then(Object::as_dict_mut) {
                rd.set(category, Object::Dictionary(sd));
            }
        }
        _ => {
            let mut sd = Dictionary::new();
            sd.set(key, val);
            if let Ok(rd) = doc.get_object_mut(res_id).and_then(Object::as_dict_mut) {
                rd.set(category, Object::Dictionary(sd));
            }
        }
    }
}

fn append_page_overlay_stream(
    doc: &mut Document,
    page_id: ObjectId,
    overlay_ops: &[u8],
) -> Result<(), String> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(overlay_ops).map_err(|e| e.to_string())?;
    let compressed = enc.finish().map_err(|e| e.to_string())?;
    let mut sdict = Dictionary::new();
    sdict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
    let overlay_id = doc.add_object(Object::Stream(Stream::new(sdict, compressed)));

    let existing = doc
        .get_dictionary(page_id)
        .ok()
        .and_then(|d| d.get(b"Contents").ok())
        .cloned();
    let new_contents = match existing {
        Some(Object::Array(mut arr)) => {
            arr.push(Object::Reference(overlay_id));
            Object::Array(arr)
        }
        Some(Object::Reference(cid)) => {
            Object::Array(vec![Object::Reference(cid), Object::Reference(overlay_id)])
        }
        _ => Object::Reference(overlay_id),
    };
    if let Ok(pd) = doc.get_object_mut(page_id).and_then(Object::as_dict_mut) {
        pd.set("Contents", new_contents);
    }
    Ok(())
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
    let mut doc = load_pdf(bytes)?;
    let pages_map = doc.get_pages();
    let total = pages_map.len();
    let selected: Vec<u32> = match pages_spec {
        Some(spec) => parse_range_spec(spec, total)?
            .into_iter()
            .map(|p| p as u32)
            .collect(),
        None => pages_map.keys().copied().collect(),
    };

    let mut font_dict = Dictionary::new();
    font_dict.set("Type", Object::Name(b"Font".to_vec()));
    font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
    font_dict.set("BaseFont", Object::Name(b"Helvetica-Bold".to_vec()));
    font_dict.set("Encoding", Object::Name(b"WinAnsiEncoding".to_vec()));
    let font_id = doc.add_object(Object::Dictionary(font_dict));

    let alpha = opacity.clamp(0.02, 1.0);
    let mut gs_dict = Dictionary::new();
    gs_dict.set("Type", Object::Name(b"ExtGState".to_vec()));
    gs_dict.set("ca", Object::Real(alpha as f64));
    gs_dict.set("CA", Object::Real(alpha as f64));
    let gs_id = doc.add_object(Object::Dictionary(gs_dict));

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

    for pnum in selected {
        let Some(&page_id) = pages_map.get(&pnum) else {
            continue;
        };
        let (pw, ph) = page_media_box(&doc, page_id);
        let res_id = ensure_page_resources_dict(&mut doc, page_id)?;
        insert_resource_subentry(&mut doc, res_id, b"Font", "NcWmF1", Object::Reference(font_id));
        insert_resource_subentry(&mut doc, res_id, b"ExtGState", "NcWmGS", Object::Reference(gs_id));

        let approx_w = (escaped.len() as f32) * font_size * 0.55;
        let cx = pw * 0.5 - (approx_w * 0.5) * cos;
        let cy = ph * 0.5 - (approx_w * 0.5) * sin;
        let ops = format!(
            "q /NcWmGS gs {r:.3} {g:.3} {b:.3} rg BT /NcWmF1 {font_size:.1} Tf {cos:.4} {sin:.4} {nsin:.4} {cos:.4} {cx:.2} {cy:.2} Tm ({escaped}) Tj ET Q\n",
            nsin = -sin
        );
        append_page_overlay_stream(&mut doc, page_id, ops.as_bytes())?;
    }

    save_pdf_bytes(&mut doc)
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32, u8)> {
    let mut i = 2usize;
    while i + 9 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as u32;
            let comps = bytes[i + 9];
            return Some((w, h, comps));
        }
        if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if i + 4 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        if seg_len < 2 {
            break;
        }
        i += 2 + seg_len;
    }
    None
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
        let mut dict = Dictionary::new();
        dict.set("Type", Object::Name(b"XObject".to_vec()));
        dict.set("Subtype", Object::Name(b"Image".to_vec()));
        dict.set("Width", Object::Integer(w as i64));
        dict.set("Height", Object::Integer(h as i64));
        dict.set("ColorSpace", Object::Name(cs));
        dict.set("BitsPerComponent", Object::Integer(8));
        dict.set("Filter", Object::Name(b"DCTDecode".to_vec()));
        let id = doc.add_object(Object::Stream(Stream::new(dict, img_bytes.to_vec())));
        return Ok((id, w, h));
    }

    // 2. PNG (`89 50 4E 47`) -> decode RGB + optional alpha SMask for transparent seals/signatures
    if img_bytes.len() >= 8 && &img_bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        let mut decoder = png::Decoder::new(std::io::Cursor::new(img_bytes));
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder
            .read_info()
            .map_err(|e| format!("pdf stamp: failed to decode PNG: {e}"))?;
        let mut buf = vec![0; reader.output_buffer_size().unwrap_or(0)];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|e| format!("pdf stamp: failed to read PNG frame: {e}"))?;
        let raw = &buf[..info.buffer_size()];
        let w = info.width;
        let h = info.height;

        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        let mut alpha: Option<Vec<u8>> = None;

        match info.color_type {
            png::ColorType::Rgb => rgb.extend_from_slice(raw),
            png::ColorType::Rgba => {
                let mut a = Vec::with_capacity((w * h) as usize);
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
                let mut a = Vec::with_capacity((w * h) as usize);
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

        let smask_id = if let Some(a_bytes) = alpha {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&a_bytes).map_err(|e| e.to_string())?;
            let compressed_a = enc.finish().map_err(|e| e.to_string())?;
            let mut mdict = Dictionary::new();
            mdict.set("Type", Object::Name(b"XObject".to_vec()));
            mdict.set("Subtype", Object::Name(b"Image".to_vec()));
            mdict.set("Width", Object::Integer(w as i64));
            mdict.set("Height", Object::Integer(h as i64));
            mdict.set("ColorSpace", Object::Name(b"DeviceGray".to_vec()));
            mdict.set("BitsPerComponent", Object::Integer(8));
            mdict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
            Some(doc.add_object(Object::Stream(Stream::new(mdict, compressed_a))))
        } else {
            None
        };

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&rgb).map_err(|e| e.to_string())?;
        let compressed_rgb = enc.finish().map_err(|e| e.to_string())?;
        let mut dict = Dictionary::new();
        dict.set("Type", Object::Name(b"XObject".to_vec()));
        dict.set("Subtype", Object::Name(b"Image".to_vec()));
        dict.set("Width", Object::Integer(w as i64));
        dict.set("Height", Object::Integer(h as i64));
        dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
        dict.set("BitsPerComponent", Object::Integer(8));
        dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
        if let Some(sid) = smask_id {
            dict.set("SMask", Object::Reference(sid));
        }
        let id = doc.add_object(Object::Stream(Stream::new(dict, compressed_rgb)));
        return Ok((id, w, h));
    }

    Err("pdf stamp: image must be PNG or JPEG".to_string())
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
    let mut doc = load_pdf(pdf_bytes)?;
    let (img_id, iw, ih) = embed_image_xobject(&mut doc, img_bytes)?;
    let aspect = (ih as f32) / (iw.max(1) as f32);
    let (draw_w, draw_h) = match (width, height) {
        (Some(w), Some(h)) => (w, h),
        (Some(w), None) => (w, w * aspect),
        (None, Some(h)) => (h / aspect.max(0.001), h),
        (None, None) => (120.0, 120.0 * aspect),
    };

    let alpha = opacity.clamp(0.02, 1.0);
    let mut gs_dict = Dictionary::new();
    gs_dict.set("Type", Object::Name(b"ExtGState".to_vec()));
    gs_dict.set("ca", Object::Real(alpha as f64));
    gs_dict.set("CA", Object::Real(alpha as f64));
    let gs_id = doc.add_object(Object::Dictionary(gs_dict));

    let pages_map = doc.get_pages();
    let total = pages_map.len();
    let selected: Vec<u32> = match pages_spec {
        Some(spec) => parse_range_spec(spec, total)?
            .into_iter()
            .map(|p| p as u32)
            .collect(),
        None => pages_map.keys().next().copied().into_iter().collect(),
    };

    for pnum in selected {
        let Some(&page_id) = pages_map.get(&pnum) else {
            continue;
        };
        let res_id = ensure_page_resources_dict(&mut doc, page_id)?;
        insert_resource_subentry(&mut doc, res_id, b"XObject", "NcStamp1", Object::Reference(img_id));
        insert_resource_subentry(&mut doc, res_id, b"ExtGState", "NcStGS", Object::Reference(gs_id));

        let ops = format!(
            "q /NcStGS gs {draw_w:.2} 0 0 {draw_h:.2} {x:.2} {y:.2} cm /NcStamp1 Do Q\n"
        );
        append_page_overlay_stream(&mut doc, page_id, ops.as_bytes())?;
    }

    save_pdf_bytes(&mut doc)
}

fn run_watermark(args: &[String]) -> Result<i32, String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut text: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut opacity: f32 = 0.25;
    let mut angle: f32 = 45.0;
    let mut size: f32 = 48.0;
    let mut color = "#888888".to_string();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("pdf watermark: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf watermark <in.pdf> -o <out.pdf> --text \"...\" [--pages 1-5] [--opacity 0.25] [--angle 45] [--size 48] [--color \"#888888\"]\n",
                )?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("text") | Short('t') => text = Some(lexopt_next_str(&mut parser)?),
            Long("pages") => pages = Some(lexopt_next_str(&mut parser)?),
            Long("opacity") => {
                opacity = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --opacity")?;
            }
            Long("angle") => {
                angle = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --angle")?;
            }
            Long("size") => {
                size = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --size")?;
            }
            Long("color") => color = lexopt_next_str(&mut parser)?,
            Value(val) => in_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf watermark: {}", other.unexpected())),
        }
    }
    let src = in_path.ok_or_else(|| "pdf watermark: missing input PDF".to_string())?;
    let dest = out_path.ok_or_else(|| "pdf watermark: missing -o <out.pdf>".to_string())?;
    let wm_text = text.ok_or_else(|| "pdf watermark: missing --text \"...\"".to_string())?;
    let bytes = read_input_bytes(&src)?;
    let out = watermark_pdf(&bytes, &wm_text, pages.as_deref(), opacity, angle, size, &color)?;
    write_bytes_output(Some(&dest), &out)?;
    Ok(0)
}

fn run_stamp(args: &[String]) -> Result<i32, String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut img_path: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut x: f32 = 400.0;
    let mut y: f32 = 80.0;
    let mut width: Option<f32> = None;
    let mut height: Option<f32> = None;
    let mut opacity: f32 = 0.95;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("pdf stamp: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: pdf stamp <in.pdf> -o <out.pdf> --image <img.png|jpg> [--pages 1] [--x 400] [--y 80] [--width 120] [--height 120] [--opacity 0.95]\n",
                )?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("image") | Long("stamp") => img_path = Some(lexopt_next_str(&mut parser)?),
            Long("pages") | Long("page") => pages = Some(lexopt_next_str(&mut parser)?),
            Long("x") => {
                x = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --x")?;
            }
            Long("y") => {
                y = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --y")?;
            }
            Long("width") => {
                width = Some(
                    lexopt_next_str(&mut parser)?
                        .parse()
                        .map_err(|_| "invalid --width")?,
                );
            }
            Long("height") => {
                height = Some(
                    lexopt_next_str(&mut parser)?
                        .parse()
                        .map_err(|_| "invalid --height")?,
                );
            }
            Long("opacity") => {
                opacity = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --opacity")?;
            }
            Value(val) => in_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("pdf stamp: {}", other.unexpected())),
        }
    }
    let src = in_path.ok_or_else(|| "pdf stamp: missing input PDF".to_string())?;
    let dest = out_path.ok_or_else(|| "pdf stamp: missing -o <out.pdf>".to_string())?;
    let img = img_path.ok_or_else(|| "pdf stamp: missing --image <png|jpg>".to_string())?;
    let pdf_bytes = read_input_bytes(&src)?;
    let img_bytes = read_input_bytes(&img)?;
    let out = stamp_pdf(&pdf_bytes, &img_bytes, pages.as_deref(), x, y, width, height, opacity)?;
    write_bytes_output(Some(&dest), &out)?;
    Ok(0)
}

#[allow(dead_code)]
fn _unused_map_guard(_: HashMap<String, String>) {}
