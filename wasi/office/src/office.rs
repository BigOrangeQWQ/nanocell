use lexopt::prelude::*;
use serde::Serialize;

use crate::detect::{OfficeFormat, detect_format};
use crate::util::{
    extract_zip_media, lexopt_next_str, lexopt_val_str, parse_file_and_json, read_input_bytes,
    write_json_output, write_text_output,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Office2MdJson {
    format: String,
    markdown: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extracted_images: Vec<String>,
}

pub fn convert_to_markdown(
    fmt: OfficeFormat,
    bytes: &[u8],
    pages_or_slides: Option<&str>,
    sheet: Option<&str>,
    path_hint: &str,
) -> Result<String, String> {
    match fmt {
        OfficeFormat::Pdf => crate::pdf::to_markdown(bytes, pages_or_slides),
        OfficeFormat::Docx => crate::docx::to_markdown(bytes),
        OfficeFormat::Pptx => crate::pptx::to_markdown(bytes, pages_or_slides),
        OfficeFormat::Xlsx | OfficeFormat::Xls | OfficeFormat::Ods => {
            crate::excel::to_markdown(bytes, sheet)
        }
        OfficeFormat::Doc => crate::legacy::doc_to_markdown(bytes),
        OfficeFormat::Ppt => crate::legacy::ppt_to_markdown(bytes, pages_or_slides),
        OfficeFormat::Html => crate::docconv::html_to_markdown(bytes),
        OfficeFormat::Rtf => crate::docconv::rtf_to_markdown(bytes),
        OfficeFormat::Odt => crate::docconv::odt_to_markdown(bytes),
        OfficeFormat::Unknown => Err(format!(
            "unsupported or unrecognized document format for '{path_hint}'"
        )),
    }
}

pub fn print_office_help() {
    let _ = write_text_output(
        None,
        "Usage: office <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info <file> [--json]                                  Detect format & inspect metadata/outline\n\
         \x20 md   <file> [--pages 1-5] [--slides 1-3] [--sheet S] [--extract-images <dir>] [--json] [-o <out>]\n\n\
         Format commands: xlsx, docx, pptx, pdf, office2md\n\
         Classic aliases: xlsx2csv, xls2csv, docx2txt, doc2txt, pptx2txt, ppt2txt, pdftotext, pdfinfo, pdfmerge, pdfsplit\n",
    );
}

pub fn run_office(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_office_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_office_info(&args[1..]),
        "md" | "to-md" | "markdown" => run_office2md(&args[1..]),
        "xlsx" => crate::excel::run_xlsx(&args[1..]),
        "docx" => crate::docx::run_docx(&args[1..]),
        "pptx" => crate::pptx::run_pptx(&args[1..]),
        "pdf" => crate::pdf::run_pdf(&args[1..]),
        other => Err(format!("office: unknown subcommand '{other}' (try 'office --help')")),
    }
}

pub fn run_office_info(args: &[String]) -> Result<i32, String> {
    let Some((path, json)) =
        parse_file_and_json(args, "office info", "Usage: office info <file> [--json]\n")?
    else {
        return Ok(0);
    };
    let bytes = read_input_bytes(&path)?;
    let fmt = detect_format(&bytes, Some(&path));

    let forward_args = |sub: &str| {
        let mut a = vec![sub.to_string(), path.clone()];
        if json {
            a.push("--json".to_string());
        }
        a
    };

    match fmt {
        OfficeFormat::Pdf => {
            let a = if json { vec![path, "--json".to_string()] } else { vec![path] };
            crate::pdf::run_pdfinfo(&a)
        }
        OfficeFormat::Docx => crate::docx::run_docx(&forward_args("info")),
        OfficeFormat::Pptx => crate::pptx::run_pptx(&forward_args("info")),
        OfficeFormat::Xlsx | OfficeFormat::Xls | OfficeFormat::Ods => {
            crate::excel::run_xlsx(&forward_args("info"))
        }
        OfficeFormat::Doc => {
            let info = crate::legacy::inspect_legacy_doc(&bytes)?;
            if json {
                write_json_output(None, &info)?;
            } else {
                write_text_output(
                    None,
                    &format!("Format: doc\nParagraphs: {}\nCharacters: {}\n", info.paragraphs, info.chars),
                )?;
            }
            Ok(0)
        }
        OfficeFormat::Ppt => {
            let info = crate::legacy::parse_legacy_ppt(&bytes, None)?;
            if json {
                write_json_output(None, &info)?;
            } else {
                write_text_output(None, &format!("Format: ppt\nSlides: {}\n", info.slide_count))?;
            }
            Ok(0)
        }
        OfficeFormat::Html | OfficeFormat::Rtf | OfficeFormat::Odt => {
            let md = convert_to_markdown(fmt, &bytes, None, None, &path)?;
            if json {
                write_json_output(
                    None,
                    &serde_json::json!({
                        "format": fmt.as_str(),
                        "bytes": bytes.len(),
                        "chars": md.chars().count(),
                    }),
                )?;
            } else {
                write_text_output(
                    None,
                    &format!(
                        "Format: {}\nBytes: {}\nCharacters: {}\n",
                        fmt.as_str(),
                        bytes.len(),
                        md.chars().count()
                    ),
                )?;
            }
            Ok(0)
        }
        OfficeFormat::Unknown => Err(format!(
            "office info: unsupported or unrecognized document format for '{path}'"
        )),
    }
}

pub fn run_office2md(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut pages: Option<String> = None;
    let mut slides: Option<String> = None;
    let mut sheet: Option<String> = None;
    let mut extract_images: Option<String> = None;
    let mut json = false;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);

    while let Some(arg) = parser.next().map_err(|e| format!("office2md: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(
                    None,
                    "Usage: office2md <file> [--pages 1-5] [--slides 1-3] [--sheet <name|idx>] [--extract-images <dir>] [--json] [-o <out>]\n",
                )?;
                return Ok(0);
            }
            Long("pages") => pages = Some(lexopt_next_str(&mut parser)?),
            Long("slides") => slides = Some(lexopt_next_str(&mut parser)?),
            Long("sheet") | Short('s') => sheet = Some(lexopt_next_str(&mut parser)?),
            Long("extract-images") => extract_images = Some(lexopt_next_str(&mut parser)?),
            Long("json") => json = true,
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("office2md: {}", other.unexpected())),
        }
    }

    let path = file.ok_or_else(|| "office2md: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let fmt = detect_format(&bytes, Some(&path));

    let mut extracted_images = Vec::new();
    if let Some(dir) = extract_images.as_deref() {
        match fmt {
            OfficeFormat::Pdf => {
                let mut img_args = vec!["images".to_string(), path.clone(), "-o".to_string(), dir.to_string()];
                if let Some(p) = &pages {
                    img_args.push("--pages".to_string());
                    img_args.push(p.clone());
                }
                let _ = crate::pdf::run_pdf(&img_args);
            }
            OfficeFormat::Docx => extracted_images = extract_zip_media(&bytes, "word/media/", dir)?,
            OfficeFormat::Pptx => extracted_images = extract_zip_media(&bytes, "ppt/media/", dir)?,
            _ => {}
        }
    }

    let range_sel = if fmt == OfficeFormat::Pdf {
        pages.as_deref()
    } else {
        slides.as_deref().or(pages.as_deref())
    };
    let markdown = convert_to_markdown(fmt, &bytes, range_sel, sheet.as_deref(), &path)?;

    if json {
        write_json_output(
            out.as_deref(),
            &Office2MdJson {
                format: fmt.as_str().to_string(),
                markdown,
                extracted_images,
            },
        )?;
    } else {
        write_text_output(out.as_deref(), &markdown)?;
    }
    Ok(0)
}
