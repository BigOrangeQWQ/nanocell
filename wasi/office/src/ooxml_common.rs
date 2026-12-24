use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Write};

use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::{Reader as XmlReader, Writer as XmlWriter};
use serde::Serialize;

use crate::util::{apply_template_vars, xml_attr, xml_escape};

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

/// Parse OOXML `.rels` XML into `Id -> (Type, Target)`.
pub fn parse_rels(xml: &[u8]) -> Result<HashMap<String, (String, String)>, String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut map = HashMap::new();
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if e.local_name().as_ref() == "Relationship" =>
            {
                if let (Some(i), Some(t)) = (xml_attr(&e, "Id"), xml_attr(&e, "Target")) {
                    map.insert(i, (xml_attr(&e, "Type").unwrap_or_default(), t));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("rels xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(map)
}

/// Read an optional entry by exact name from an open ZIP archive (bounded against zip bombs).
pub fn read_zip_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Option<Vec<u8>> {
    let f = archive.by_name(name).ok()?;
    crate::util::read_bounded(f, crate::util::MAX_DECOMPRESSED_BYTES, name).ok()
}

/// List sorted media filenames inside an OOXML archive under `prefix` (e.g. `"word/media/"`).
pub fn list_zip_media(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, prefix: &str) -> Vec<String> {
    let mut media_files = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index_raw(i)
            && let Ok(name) = f.name()
            && name.starts_with(prefix)
            && !f.is_dir()
        {
            media_files.push(name.trim_start_matches(prefix).to_string());
        }
    }
    media_files.sort();
    media_files
}

/// Load and parse `docProps/core.xml` metadata from an OOXML archive, defaulting if absent.
pub fn load_core_metadata(archive: &mut zip::ZipArchive<Cursor<&[u8]>>) -> OoxmlMetadata {
    read_zip_entry(archive, "docProps/core.xml")
        .map(|xml| parse_core_properties(&xml))
        .unwrap_or_default()
}

/// Rewrite selected non-directory entries of a ZIP archive through `transform(name, bytes)`.
/// Entries for which `should_transform(name)` returns `false` (e.g. `word/media/*`, `ppt/media/*`)
/// are raw-copied directly without decompressing or re-compressing.
pub fn transform_zip(
    zip_bytes: &[u8],
    mut should_transform: impl FnMut(&str) -> bool,
    mut transform: impl FnMut(&str, Vec<u8>) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("failed to open archive: {e}"))?;
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for i in 0..archive.len() {
            let raw = archive.by_index_raw(i).map_err(|e| e.to_string())?;
            if raw.is_dir() {
                continue;
            }
            let name = raw.name().map(|c| c.into_owned()).unwrap_or_default();
            if !should_transform(&name) {
                zw.raw_copy_file(raw).map_err(|e| e.to_string())?;
                continue;
            }
            drop(raw);
            let f = archive.by_index(i).map_err(|e| e.to_string())?;
            let data = crate::util::read_bounded(f, crate::util::MAX_DECOMPRESSED_BYTES, &name)?;
            let out_data = transform(&name, data)?;
            zw.start_file(name, options).map_err(|e| e.to_string())?;
            zw.write_all(&out_data).map_err(|e| e.to_string())?;
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(out_cursor.into_inner())
}

/// Read all non-directory entries of a ZIP archive into a `BTreeMap`.
pub fn read_zip_entries(zip_bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("failed to open archive: {e}"))?;
    let mut entries = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for i in 0..archive.len() {
        let f = archive.by_index(i).map_err(|e| e.to_string())?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().map(|c| c.into_owned()).unwrap_or_default();
        let remaining = crate::util::MAX_DECOMPRESSED_BYTES.saturating_sub(total_bytes);
        let buf = crate::util::read_bounded(f, remaining, &name)?;
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        entries.insert(name, buf);
    }
    Ok(entries)
}

/// Package an iterator of `(entry_name, data)` pairs into a Deflate-compressed ZIP buffer.
pub fn write_zip_entries<S, B>(entries: impl IntoIterator<Item = (S, B)>) -> Result<Vec<u8>, String>
where
    S: Into<String>,
    B: AsRef<[u8]>,
{
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(name.into(), options)
                .map_err(|e| e.to_string())?;
            zw.write_all(data.as_ref()).map_err(|e| e.to_string())?;
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(out_cursor.into_inner())
}

/// Build an OOXML package with shared `[Content_Types].xml`, `_rels/.rels`, and `docProps/core.xml`.
pub fn build_ooxml_package(
    main_part: &str,
    main_content_type: &str,
    title: Option<&str>,
    extra_overrides: &[(String, &str)],
    mut entries: Vec<(String, Vec<u8>)>,
) -> Result<Vec<u8>, String> {
    let mut overrides = format!(
        "  <Override PartName=\"/{main_part}\" ContentType=\"{main_content_type}\"/>\n\
         \x20 <Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>\n"
    );
    for (part, ctype) in extra_overrides {
        overrides.push_str(&format!(
            "  <Override PartName=\"{part}\" ContentType=\"{ctype}\"/>\n"
        ));
    }
    let content_types = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\n\
         \x20 <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\n\
         \x20 <Default Extension=\"xml\" ContentType=\"application/xml\"/>\n\
         {overrides}</Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\n\
         \x20 <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"{main_part}\"/>\n\
         \x20 <Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>\n\
         </Relationships>"
    );
    let title_xml = title
        .map(|t| format!("<dc:title>{}</dc:title>", xml_escape(t)))
        .unwrap_or_default();
    let core_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">{title_xml}<dc:creator>nanocell-office</dc:creator></cp:coreProperties>"
    );
    entries.push(("[Content_Types].xml".to_string(), content_types.into_bytes()));
    entries.push(("_rels/.rels".to_string(), root_rels.into_bytes()));
    entries.push(("docProps/core.xml".to_string(), core_xml.into_bytes()));
    write_zip_entries(entries)
}

/// Write a self-closing XML element with attributes to `wtr`.
pub fn write_empty_xml_el(
    wtr: &mut XmlWriter<Cursor<Vec<u8>>>,
    tag: &str,
    attrs: &[(&str, &str)],
) -> Result<(), String> {
    let mut el = BytesStart::new(tag);
    for &(k, v) in attrs {
        el.push_attribute((k, v));
    }
    wtr.write_event(Event::Empty(el)).map_err(|e| e.to_string())
}

/// Rewrite an XML container element by either replacing all of its children (`replace = true`)
/// or appending elements just before its closing tag (`replace = false`).
pub fn rewrite_xml_section(
    xml: &[u8],
    container_tag: &str,
    replace: bool,
    mut emit: impl FnMut(&mut XmlWriter<Cursor<Vec<u8>>>) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut wtr = XmlWriter::new(Cursor::new(Vec::new()));
    let mut buf = Vec::new();
    let mut skipping = false;
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if replace && e.local_name().as_ref() == container_tag => {
                wtr.write_event(Event::Start(e.into_owned()))
                    .map_err(|e| e.to_string())?;
                emit(&mut wtr)?;
                skipping = true;
            }
            Ok(Event::Empty(e)) if e.local_name().as_ref() == container_tag => {
                let end_name = e.name().as_ref().to_string();
                wtr.write_event(Event::Start(e.into_owned()))
                    .map_err(|e| e.to_string())?;
                emit(&mut wtr)?;
                wtr.write_event(Event::End(BytesEnd::new(end_name)))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::End(e)) if e.local_name().as_ref() == container_tag => {
                if !replace {
                    emit(&mut wtr)?;
                }
                skipping = false;
                wtr.write_event(Event::End(e.into_owned()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Eof) => break,
            Ok(ev) if !skipping => {
                wtr.write_event(ev.into_owned()).map_err(|e| e.to_string())?;
            }
            Ok(_) => {}
            Err(e) => return Err(format!("{container_tag} xml rewrite error: {e}")),
        }
        buf.clear();
    }
    Ok(wtr.into_inner().into_inner())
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
