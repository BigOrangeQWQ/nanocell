use std::io::{Cursor, Read};

use lexopt::prelude::*;
use serde::Serialize;

use crate::util::{
    lexopt_next_str, lexopt_val_str, parse_range_spec, read_input_bytes, write_text_output,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyDocInfo {
    pub format: &'static str,
    pub paragraphs: usize,
    pub chars: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyPptSlide {
    pub index: usize,
    pub paragraphs: Vec<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyPptInfo {
    pub format: &'static str,
    pub slide_count: usize,
    pub slides: Vec<LegacyPptSlide>,
}

#[inline]
fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let slice = data.get(off..off + 4)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&u16s)
}

fn clean_ms_doc_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut field_depth: usize = 0;
    let mut in_field_code = false;
    let mut prev_cell = false;

    for ch in raw.chars() {
        match ch {
            '\x13' => {
                field_depth += 1;
                in_field_code = true;
                prev_cell = false;
            }
            '\x14' => {
                if field_depth > 0 {
                    in_field_code = false;
                }
                prev_cell = false;
            }
            '\x15' => {
                field_depth = field_depth.saturating_sub(1);
                if field_depth == 0 {
                    in_field_code = false;
                }
                prev_cell = false;
            }
            _ if in_field_code => {}
            '\r' | '\x0B' | '\x0C' => {
                out.push('\n');
                prev_cell = false;
            }
            '\x07' => {
                if prev_cell {
                    // End of table row
                    if out.ends_with('\t') {
                        out.pop();
                    }
                    out.push('\n');
                    prev_cell = false;
                } else {
                    out.push('\t');
                    prev_cell = true;
                }
            }
            '\t' => {
                out.push('\t');
                prev_cell = false;
            }
            c if (c as u32) < 0x20 => {
                prev_cell = false;
            }
            c => {
                out.push(c);
                prev_cell = false;
            }
        }
    }

    // Normalize excessive blank lines
    let mut lines = Vec::new();
    let mut blank_run = 0usize;
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.to_string());
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut result = lines.join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    result
}

/// Extract plain text from a legacy Word 97–2003 `.doc` (OLE2 / MS-DOC) binary file.
pub fn extract_legacy_doc_text(bytes: &[u8]) -> Result<String, String> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes))
        .map_err(|e| format!("failed to open .doc OLE2 container: {e}"))?;

    let mut word_doc = Vec::new();
    comp.open_stream("WordDocument")
        .map_err(|_| "invalid .doc: missing WordDocument stream".to_string())?
        .read_to_end(&mut word_doc)
        .map_err(|e| format!("failed to read WordDocument stream: {e}"))?;

    if word_doc.len() < 34 {
        return Err("invalid .doc: WordDocument stream too short".to_string());
    }

    let w_ident = read_u16_le(&word_doc, 0).unwrap_or(0);
    if w_ident != 0xA5EC && w_ident != 0xA5DC {
        return Err(format!("invalid .doc FIB signature: 0x{w_ident:04X}"));
    }

    let flags = read_u16_le(&word_doc, 0x000A).unwrap_or(0);
    if (flags & 0x0100) != 0 {
        return Err("encrypted .doc files are not supported".to_string());
    }
    let table_name = if (flags & 0x0200) != 0 {
        "1Table"
    } else {
        "0Table"
    };

    // Walk variable-length FIB sections per [MS-DOC] 2.5.1:
    // FibBase (32 bytes) -> csw (2) + FibRgW (csw*2) -> cslw (2) + FibRgLw (cslw*4) -> cbRgFcLcb (2) + FibRgFcLcb
    let mut pos = 32usize;
    let csw = read_u16_le(&word_doc, pos)
        .ok_or_else(|| "truncated .doc FIB (csw)".to_string())? as usize;
    pos += 2 + csw * 2;

    let cslw = read_u16_le(&word_doc, pos)
        .ok_or_else(|| "truncated .doc FIB (cslw)".to_string())? as usize;
    let fib_rg_lw_off = pos + 2;
    let ccp_text = read_i32_le(&word_doc, fib_rg_lw_off + 12)
        .unwrap_or(0)
        .max(0) as usize;
    pos = fib_rg_lw_off + cslw * 4;

    let cb_rg_fc_lcb = read_u16_le(&word_doc, pos)
        .ok_or_else(|| "truncated .doc FIB (cbRgFcLcb)".to_string())? as usize;
    let fib_rg_fc_lcb_off = pos + 2;

    // Pair index 33 (offset 33*8 = 264) is (fcClx, lcbClx)
    if cb_rg_fc_lcb < 34 || fib_rg_fc_lcb_off + 34 * 8 > word_doc.len() {
        return Err("invalid .doc FIB: missing fcClx/lcbClx".to_string());
    }
    let fc_clx = read_u32_le(&word_doc, fib_rg_fc_lcb_off + 33 * 8).unwrap_or(0) as usize;
    let lcb_clx = read_u32_le(&word_doc, fib_rg_fc_lcb_off + 33 * 8 + 4).unwrap_or(0) as usize;

    let mut table_stream = Vec::new();
    comp.open_stream(table_name)
        .map_err(|_| format!("invalid .doc: missing {table_name} stream"))?
        .read_to_end(&mut table_stream)
        .map_err(|e| format!("failed to read {table_name} stream: {e}"))?;

    let clx = table_stream
        .get(fc_clx..fc_clx.saturating_add(lcb_clx))
        .ok_or_else(|| "invalid .doc: CLX offset out of bounds".to_string())?;

    // Locate Pcdt (clxt == 0x02) inside CLX
    let mut clx_pos = 0usize;
    let mut pcdt_slice: Option<&[u8]> = None;
    while clx_pos < clx.len() {
        match clx[clx_pos] {
            0x01 => {
                // Prc: 1 byte + 2 byte cbGrpprl + cbGrpprl bytes
                let cb = read_u16_le(clx, clx_pos + 1).unwrap_or(0) as usize;
                clx_pos = clx_pos.saturating_add(3 + cb);
            }
            0x02 => {
                let lcb = read_u32_le(clx, clx_pos + 1).unwrap_or(0) as usize;
                let start = clx_pos + 5;
                pcdt_slice = clx.get(start..start.saturating_add(lcb));
                break;
            }
            _ => break,
        }
    }

    let plc = pcdt_slice.ok_or_else(|| "invalid .doc: missing piece table (Pcdt)".to_string())?;
    if plc.len() < 16 || (plc.len() - 4) % 12 != 0 {
        return Err("invalid .doc: malformed piece table length".to_string());
    }
    let n_pieces = (plc.len() - 4) / 12;
    let pcd_array_off = (n_pieces + 1) * 4;

    let mut raw_text = String::new();
    for i in 0..n_pieces {
        let cp_start = read_u32_le(plc, i * 4).unwrap_or(0) as usize;
        let cp_end = read_u32_le(plc, (i + 1) * 4).unwrap_or(0) as usize;
        if cp_end <= cp_start {
            continue;
        }
        let char_count = cp_end - cp_start;
        let pcd_off = pcd_array_off + i * 8;
        let fc_raw = read_u32_le(plc, pcd_off + 2).unwrap_or(0);
        let compressed = (fc_raw & 0x4000_0000) != 0;
        let fc_val = (fc_raw & 0x3FFF_FFFF) as usize;

        if compressed {
            let byte_off = fc_val / 2;
            if let Some(slice) = word_doc.get(byte_off..byte_off.saturating_add(char_count)) {
                let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(slice);
                raw_text.push_str(&decoded);
            }
        } else {
            let byte_off = fc_val;
            let byte_len = char_count.saturating_mul(2);
            if let Some(slice) = word_doc.get(byte_off..byte_off.saturating_add(byte_len)) {
                raw_text.push_str(&decode_utf16le(slice));
            }
        }
    }

    // Restrict to main body (`ccpText`) when non-zero
    let main_text: String = if ccp_text > 0 {
        raw_text.chars().take(ccp_text).collect()
    } else {
        raw_text
    };

    Ok(clean_ms_doc_text(&main_text))
}

pub fn doc_to_markdown(bytes: &[u8]) -> Result<String, String> {
    extract_legacy_doc_text(bytes)
}

pub fn inspect_legacy_doc(bytes: &[u8]) -> Result<LegacyDocInfo, String> {
    let text = extract_legacy_doc_text(bytes)?;
    let paragraphs = text.lines().filter(|l| !l.trim().is_empty()).count();
    Ok(LegacyDocInfo {
        format: "doc",
        paragraphs,
        chars: text.chars().count(),
    })
}

// --- Legacy PowerPoint (.ppt / MS-PPT) ---

const RT_SLIDE: u16 = 0x03EE;
const RT_NOTES: u16 = 0x03F0;
const RT_SLIDE_PERSIST_ATOM: u16 = 0x03F3;
const RT_SLIDE_LIST_WITH_TEXT: u16 = 0x0FF0;
const RT_TEXT_CHARS_ATOM: u16 = 0x0FA0;
const RT_TEXT_BYTES_ATOM: u16 = 0x0FA8;

fn clean_ppt_text(s: &str) -> Vec<String> {
    s.replace("\r\n", "\n")
        .replace(['\r', '\x0B'], "\n")
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn collect_ppt_text_atoms(buf: &[u8], out: &mut Vec<String>) {
    let mut pos = 0usize;
    while pos + 8 <= buf.len() {
        let ver_inst = read_u16_le(buf, pos).unwrap_or(0);
        let rec_type = read_u16_le(buf, pos + 2).unwrap_or(0);
        let rec_len = read_u32_le(buf, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        let end = pos.saturating_add(rec_len).min(buf.len());
        let payload = &buf[pos..end];
        let is_container = (ver_inst & 0x0F) == 0x0F;
        if is_container {
            collect_ppt_text_atoms(payload, out);
        } else if rec_type == RT_TEXT_CHARS_ATOM {
            out.extend(clean_ppt_text(&decode_utf16le(payload)));
        } else if rec_type == RT_TEXT_BYTES_ATOM {
            let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(payload);
            out.extend(clean_ppt_text(&decoded));
        }
        pos = end;
    }
}

fn walk_ppt_records(
    buf: &[u8],
    slwt_slides: &mut Vec<Vec<String>>,
    slwt_notes: &mut Vec<Vec<String>>,
    direct_slides: &mut Vec<Vec<String>>,
    direct_notes: &mut Vec<Vec<String>>,
) {
    let mut pos = 0usize;
    while pos + 8 <= buf.len() {
        let ver_inst = read_u16_le(buf, pos).unwrap_or(0);
        let rec_type = read_u16_le(buf, pos + 2).unwrap_or(0);
        let rec_len = read_u32_le(buf, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        let end = pos.saturating_add(rec_len).min(buf.len());
        let payload = &buf[pos..end];
        let is_container = (ver_inst & 0x0F) == 0x0F;
        let inst = ver_inst >> 4;

        if is_container {
            if rec_type == RT_SLIDE_LIST_WITH_TEXT {
                // inst == 0: main slides, inst == 2: notes slides
                let target = if inst == 0 {
                    Some(&mut *slwt_slides)
                } else if inst == 2 {
                    Some(&mut *slwt_notes)
                } else {
                    None
                };
                if let Some(bucket) = target {
                    let mut sub = 0usize;
                    let mut current: Option<Vec<String>> = None;
                    while sub + 8 <= payload.len() {
                        let s_vi = read_u16_le(payload, sub).unwrap_or(0);
                        let s_rt = read_u16_le(payload, sub + 2).unwrap_or(0);
                        let s_len = read_u32_le(payload, sub + 4).unwrap_or(0) as usize;
                        sub += 8;
                        let s_end = sub.saturating_add(s_len).min(payload.len());
                        let s_pay = &payload[sub..s_end];
                        if s_rt == RT_SLIDE_PERSIST_ATOM {
                            if let Some(prev) = current.take() {
                                bucket.push(prev);
                            }
                            current = Some(Vec::new());
                        } else if let Some(cur) = current.as_mut() {
                            if (s_vi & 0x0F) == 0x0F {
                                collect_ppt_text_atoms(s_pay, cur);
                            } else if s_rt == RT_TEXT_CHARS_ATOM {
                                cur.extend(clean_ppt_text(&decode_utf16le(s_pay)));
                            } else if s_rt == RT_TEXT_BYTES_ATOM {
                                let (dec, _, _) = encoding_rs::WINDOWS_1252.decode(s_pay);
                                cur.extend(clean_ppt_text(&dec));
                            }
                        }
                        sub = s_end;
                    }
                    if let Some(last) = current.take() {
                        bucket.push(last);
                    }
                }
            } else if rec_type == RT_SLIDE {
                let mut texts = Vec::new();
                collect_ppt_text_atoms(payload, &mut texts);
                if !texts.is_empty() {
                    direct_slides.push(texts);
                }
            } else if rec_type == RT_NOTES {
                let mut texts = Vec::new();
                collect_ppt_text_atoms(payload, &mut texts);
                if !texts.is_empty() {
                    direct_notes.push(texts);
                }
            } else {
                walk_ppt_records(payload, slwt_slides, slwt_notes, direct_slides, direct_notes);
            }
        }
        pos = end;
    }
}

/// Extract per-slide text and speaker notes from a legacy PowerPoint 97–2003 `.ppt` file.
pub fn parse_legacy_ppt(bytes: &[u8], slide_range: Option<&str>) -> Result<LegacyPptInfo, String> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes))
        .map_err(|e| format!("failed to open .ppt OLE2 container: {e}"))?;

    let mut ppt_stream = Vec::new();
    comp.open_stream("PowerPoint Document")
        .map_err(|_| "invalid .ppt: missing 'PowerPoint Document' stream".to_string())?
        .read_to_end(&mut ppt_stream)
        .map_err(|e| format!("failed to read PowerPoint Document stream: {e}"))?;

    let mut slwt_slides = Vec::new();
    let mut slwt_notes = Vec::new();
    let mut direct_slides = Vec::new();
    let mut direct_notes = Vec::new();

    walk_ppt_records(
        &ppt_stream,
        &mut slwt_slides,
        &mut slwt_notes,
        &mut direct_slides,
        &mut direct_notes,
    );

    let slide_texts = if slwt_slides.iter().any(|s| !s.is_empty()) {
        slwt_slides
    } else {
        direct_slides
    };
    let note_texts = if slwt_notes.iter().any(|n| !n.is_empty()) {
        slwt_notes
    } else {
        direct_notes
    };

    let total = slide_texts.len();
    let selected = match slide_range {
        Some(spec) => parse_range_spec(spec, total)?,
        None => (1..=total).collect(),
    };

    let mut slides = Vec::with_capacity(selected.len());
    for idx in selected {
        let paragraphs = slide_texts.get(idx - 1).cloned().unwrap_or_default();
        let notes = note_texts
            .get(idx - 1)
            .filter(|v| !v.is_empty())
            .map(|v| v.join("\n"));
        slides.push(LegacyPptSlide {
            index: idx,
            paragraphs,
            notes,
        });
    }

    Ok(LegacyPptInfo {
        format: "ppt",
        slide_count: slides.len(),
        slides,
    })
}

pub fn ppt_to_markdown(bytes: &[u8], slide_range: Option<&str>) -> Result<String, String> {
    let doc = parse_legacy_ppt(bytes, slide_range)?;
    let mut out = String::new();
    for (i, slide) in doc.slides.iter().enumerate() {
        if i > 0 {
            out.push_str("\n---\n\n");
        }
        out.push_str(&format!("## Slide {}\n\n", slide.index));
        for p in &slide.paragraphs {
            out.push_str(&format!("- {p}\n"));
        }
        if let Some(notes) = &slide.notes {
            out.push_str(&format!("\n> **Notes:** {}\n", notes.replace('\n', "\n> ")));
        }
    }
    Ok(out)
}

pub fn ppt_to_text(bytes: &[u8]) -> Result<String, String> {
    let doc = parse_legacy_ppt(bytes, None)?;
    let mut out = String::new();
    for slide in &doc.slides {
        out.push_str(&format!("=== Slide {} ===\n", slide.index));
        for p in &slide.paragraphs {
            out.push_str(p);
            out.push('\n');
        }
        if let Some(notes) = &slide.notes {
            out.push_str(&format!("[Notes] {notes}\n"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn run_doc2txt(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("doc2txt: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: doc2txt <file.doc> [-o <out.txt>]\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("doc2txt: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "doc2txt: missing input .doc file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    // Also tolerate .docx passed to doc2txt gracefully
    #[cfg(feature = "docx")]
    if crate::detect::detect_format(&bytes, Some(&path)) == crate::detect::OfficeFormat::Docx {
        let doc = crate::docx::parse_docx(&bytes, false)?;
        write_text_output(out.as_deref(), &crate::docx::render_docx_text(&doc, false))?;
        return Ok(0);
    }
    let text = extract_legacy_doc_text(&bytes)?;
    write_text_output(out.as_deref(), &text)?;
    Ok(0)
}

pub fn run_ppt2txt(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("ppt2txt: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: ppt2txt <file.ppt> [-o <out.txt>]\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("ppt2txt: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "ppt2txt: missing input .ppt file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    // Also tolerate .pptx passed to ppt2txt gracefully
    #[cfg(feature = "pptx")]
    if crate::detect::detect_format(&bytes, Some(&path)) == crate::detect::OfficeFormat::Pptx {
        let doc = crate::pptx::parse_pptx(&bytes, None)?;
        write_text_output(out.as_deref(), &crate::pptx::render_pptx_text(&doc, true))?;
        return Ok(0);
    }
    let text = ppt_to_text(&bytes)?;
    write_text_output(out.as_deref(), &text)?;
    Ok(0)
}
