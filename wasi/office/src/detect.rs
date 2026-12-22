#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
use std::io::{Cursor, Read};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficeFormat {
    Pdf,
    Docx,
    Pptx,
    Xlsx,
    Ods,
    Odt,
    Doc,
    Ppt,
    Xls,
    Html,
    Rtf,
    Unknown,
}

impl OfficeFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            OfficeFormat::Pdf => "pdf",
            OfficeFormat::Docx => "docx",
            OfficeFormat::Pptx => "pptx",
            OfficeFormat::Xlsx => "xlsx",
            OfficeFormat::Ods => "ods",
            OfficeFormat::Odt => "odt",
            OfficeFormat::Doc => "doc",
            OfficeFormat::Ppt => "ppt",
            OfficeFormat::Xls => "xls",
            OfficeFormat::Html => "html",
            OfficeFormat::Rtf => "rtf",
            OfficeFormat::Unknown => "unknown",
        }
    }
}

/// Detect the document format primarily from magic bytes and container structure,
/// falling back to file extension only when structure is ambiguous.
pub fn detect_format(bytes: &[u8], path_hint: Option<&str>) -> OfficeFormat {
    // 1. PDF (`%PDF-`, allowing up to 1024 leading junk bytes per PDF spec)
    let pdf_scan_len = bytes.len().min(1024);
    if bytes[..pdf_scan_len]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        return OfficeFormat::Pdf;
    }

    // 2. ZIP container (OOXML: docx/pptx/xlsx, or OpenDocument: ods/odt)
    #[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
    if bytes.len() >= 4 && &bytes[..4] == b"PK\x03\x04"
        && let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes))
    {
        // Check OpenDocument mimetype first
        if let Ok(mut mt) = archive.by_name("mimetype") {
            let mut s = String::new();
            let _ = mt.read_to_string(&mut s);
            if s.contains("spreadsheet") {
                return OfficeFormat::Ods;
            }
            if s.contains("opendocument.text") {
                return OfficeFormat::Odt;
            }
        }
        let mut has_word = false;
        let mut has_ppt = false;
        let mut has_xl = false;
        for i in 0..archive.len() {
            if let Ok(entry) = archive.by_index_raw(i)
                && let Ok(name) = entry.name()
            {
                if name == "word/document.xml" || name.starts_with("word/") {
                    has_word = true;
                } else if name == "ppt/presentation.xml" || name.starts_with("ppt/") {
                    has_ppt = true;
                } else if name == "xl/workbook.xml" || name.starts_with("xl/") {
                    has_xl = true;
                }
            }
        }
        if has_word {
            return OfficeFormat::Docx;
        }
        if has_ppt {
            return OfficeFormat::Pptx;
        }
        if has_xl {
            return OfficeFormat::Xlsx;
        }
    }

    // 3. OLE2 Compound File Binary (legacy .doc, .ppt, .xls)
    #[cfg(any(feature = "excel", feature = "docx", feature = "pptx"))]
    if bytes.len() >= 8 && bytes[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]
        && let Ok(comp) = cfb::CompoundFile::open(Cursor::new(bytes))
    {
        if comp.exists("WordDocument") {
            return OfficeFormat::Doc;
        }
        if comp.exists("PowerPoint Document") {
            return OfficeFormat::Ppt;
        }
        if comp.exists("Workbook") || comp.exists("Book") {
            return OfficeFormat::Xls;
        }
    }

    // 3b. RTF (`{\rtf`) and HTML (`<!DOCTYPE html` / `<html`)
    let trimmed_start = bytes
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let head_slice = &bytes[trimmed_start..bytes.len().min(trimmed_start + 512)];
    if head_slice.starts_with(b"{\\rtf") {
        return OfficeFormat::Rtf;
    }
    if let Ok(head_str) = std::str::from_utf8(head_slice) {
        let lower = head_str.to_ascii_lowercase();
        if lower.starts_with("<!doctype html")
            || lower.starts_with("<html")
            || lower.contains("<html ")
            || lower.contains("<body")
        {
            return OfficeFormat::Html;
        }
    }

    // 4. Fallback to file extension
    if let Some(p) = path_hint
        && let Some(ext) = Path::new(p).extension().and_then(|e| e.to_str())
    {
        return match ext.to_ascii_lowercase().as_str() {
            "pdf" => OfficeFormat::Pdf,
            "docx" => OfficeFormat::Docx,
            "pptx" => OfficeFormat::Pptx,
            "xlsx" | "xlsm" | "xlsb" => OfficeFormat::Xlsx,
            "ods" => OfficeFormat::Ods,
            "odt" => OfficeFormat::Odt,
            "doc" => OfficeFormat::Doc,
            "ppt" => OfficeFormat::Ppt,
            "xls" => OfficeFormat::Xls,
            "html" | "htm" | "xhtml" => OfficeFormat::Html,
            "rtf" => OfficeFormat::Rtf,
            _ => OfficeFormat::Unknown,
        };
    }

    OfficeFormat::Unknown
}
