use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::Path;
use std::process;
use std::str::FromStr;

use lexopt::prelude::*;

/// Standard multicall binary entry point for all WASI/CLI binaries in `wasi/office/src/bin/`.
pub fn run_multicall_main(
    default_name: &str,
    dispatch: impl FnOnce(&str, &[String]) -> Result<i32, String>,
) {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or(default_name);
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    match dispatch(invoked, args) {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            process::exit(1);
        }
    }
}

/// Define a WASI 0.3 WIT component module's embedded WIT source section, `bindings` module,
/// and unit component struct.
#[macro_export]
macro_rules! define_wit_component {
    ($static_name:ident, $component:ident, $world:literal, $wit_path:literal) => {
        #[cfg(target_os = "wasi")]
        #[unsafe(link_section = "nanocell:wit-source")]
        #[used]
        static $static_name: [u8; include_bytes!(concat!("../", $wit_path)).len()] =
            *include_bytes!(concat!("../", $wit_path));

        #[cfg(target_os = "wasi")]
        pub mod bindings {
            wit_bindgen::generate!({
                world: $world,
                path: $wit_path,
                pub_export_macro: true,
            });
        }

        #[cfg(target_os = "wasi")]
        pub struct $component;
    };
}

/// Spawn a local async task that writes `items` into a fresh `wit_stream` and returns its reader.
#[macro_export]
macro_rules! spawn_wit_stream {
    ($bindings:ident, $items:expr) => {{
        let (mut tx, rx) = $bindings::wit_stream::new();
        let items = $items;
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(items).await;
        });
        rx
    }};
}

/// Read raw bytes from `path` (or stdin if `path == "-"`).
pub fn read_raw_bytes(path: &str) -> Result<Vec<u8>, String> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))
    }
}

/// Read input bytes and transparently decompress standalone `.zst`, `.bz2`, or `.gz`
/// wrappers (detected by magic header) so compressed office documents work seamlessly.
pub fn read_input_bytes(path: &str) -> Result<Vec<u8>, String> {
    let raw = read_raw_bytes(path)?;
    maybe_decompress(raw)
}

/// Read and transparently decompress a list of input file paths.
pub fn read_all_inputs(paths: &[String]) -> Result<Vec<Vec<u8>>, String> {
    paths.iter().map(|p| read_input_bytes(p)).collect()
}

/// Transparently decompress standalone zstd / bzip2 / gzip frames while leaving
/// ZIP/OOXML (`PK..`), OLE2 (`D0 CF 11 E0`), and PDF (`%PDF-`) bytes untouched.
pub fn maybe_decompress(data: Vec<u8>) -> Result<Vec<u8>, String> {
    // Zstandard frame magic: 28 B5 2F FD
    if data.len() >= 4 && data[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(Cursor::new(&data))
            .map_err(|e| format!("zstd decode init failed: {e}"))?;
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd decode failed: {e}"))?;
        return Ok(out);
    }
    // Bzip2 magic: "BZh" + '1'..='9'
    if data.len() >= 4 && &data[..3] == b"BZh" && (b'1'..=b'9').contains(&data[3]) {
        let mut decoder = bzip2::read::BzDecoder::new(Cursor::new(&data));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| format!("bzip2 decode failed: {e}"))?;
        return Ok(out);
    }
    // Gzip magic: 1F 8B 08
    if data.len() >= 3 && data[..3] == [0x1F, 0x8B, 0x08] {
        let mut decoder = flate2::read::GzDecoder::new(Cursor::new(&data));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| format!("gzip decode failed: {e}"))?;
        return Ok(out);
    }
    Ok(data)
}

/// Write UTF-8 text to a file path or stdout (when `out_path` is `None` or `Some("-")`).
pub fn write_text_output(out_path: Option<&str>, text: &str) -> Result<(), String> {
    write_bytes_output(out_path, text.as_bytes())
}

/// Serialize `value` as pretty JSON followed by a trailing newline and write to `out_path` or stdout.
pub fn write_json_output<T: serde::Serialize>(
    out_path: Option<&str>,
    value: &T,
) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_text_output(out_path, &format!("{s}\n"))
}

/// Decode UTF-16LE bytes (ignoring a trailing odd byte if any) via `encoding_rs`.
pub fn decode_utf16le(bytes: &[u8]) -> String {
    encoding_rs::UTF_16LE
        .decode_without_bom_handling(&bytes[..bytes.len() & !1])
        .0
        .into_owned()
}

/// Decode UTF-16BE bytes (ignoring a trailing odd byte if any) via `encoding_rs`.
pub fn decode_utf16be(bytes: &[u8]) -> String {
    encoding_rs::UTF_16BE
        .decode_without_bom_handling(&bytes[..bytes.len() & !1])
        .0
        .into_owned()
}

/// Write binary bytes to a file path or stdout (when `out_path` is `None` or `Some("-")`).
pub fn write_bytes_output(out_path: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    match out_path {
        Some(p) if p != "-" => {
            if let Some(parent) = Path::new(p).parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
            }
            fs::write(p, bytes).map_err(|e| format!("failed to write '{p}': {e}"))
        }
        _ => {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            if let Err(e) = lock.write_all(bytes)
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(format!("failed to write stdout: {e}"));
            }
            let _ = lock.flush();
            Ok(())
        }
    }
}

/// Parse a 1-indexed range spec like `"1-3,5,7-"` into deduplicated 1-indexed integers in `[1, max]`.
pub fn parse_range_spec(spec: &str, max: usize) -> Result<Vec<usize>, String> {
    if max == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            let start = if start_s.trim().is_empty() {
                1
            } else {
                start_s
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid range start in '{trimmed}'"))?
            };
            let end = if end_s.trim().is_empty() {
                max
            } else {
                end_s
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid range end in '{trimmed}'"))?
            };
            if start == 0 || end == 0 || start > end {
                return Err(format!("invalid range '{trimmed}'"));
            }
            for n in start..=end.min(max) {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        } else {
            let n = trimmed
                .parse::<usize>()
                .map_err(|_| format!("invalid page/index '{trimmed}'"))?;
            if n == 0 {
                return Err(format!("1-indexed value must be >= 1, got '{trimmed}'"));
            }
            if n <= max && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

/// Escape text for safe inclusion inside XML text nodes or double-quoted attributes.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip illegal XML 1.0 control characters (keep tab, LF, CR)
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape a cell value for Markdown tables.
pub fn md_escape_cell(s: &str) -> String {
    s.replace('\r', "")
        .replace('\n', "<br>")
        .replace('|', "\\|")
}

/// Format a 2D table of strings as a GitHub-Flavored Markdown table.
pub fn format_md_table(rows: &[Vec<String>]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if cols == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (idx, row) in rows.iter().enumerate() {
        out.push('|');
        for c in 0..cols {
            let val = row.get(c).map(|s| md_escape_cell(s)).unwrap_or_default();
            out.push(' ');
            out.push_str(&val);
            out.push_str(" |");
        }
        out.push('\n');
        if idx == 0 {
            out.push('|');
            for _ in 0..cols {
                out.push_str(" --- |");
            }
            out.push('\n');
        }
    }
    out
}

/// Convert a 0-based column index to Excel column letters (`0 -> "A"`, `25 -> "Z"`, `26 -> "AA"`).
pub fn col_to_letters(mut col: u32) -> String {
    let mut chars = Vec::new();
    loop {
        chars.push((b'A' + (col % 26) as u8) as char);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

/// Parse an Excel A1 cell reference (e.g. `"B2"`, `"AA10"`) into 0-based `(row, col)`.
pub fn parse_a1_ref(cell: &str) -> Result<(u32, u32), String> {
    let s = cell.trim().replace('$', "");
    let mut col: u32 = 0;
    let mut col_digits = 0usize;
    let mut row_start = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        if b.is_ascii_alphabetic() {
            let upper = b.to_ascii_uppercase();
            col = col
                .checked_mul(26)
                .and_then(|v| v.checked_add((upper - b'A' + 1) as u32))
                .ok_or_else(|| format!("column overflow in '{cell}'"))?;
            col_digits += 1;
            row_start = idx + 1;
        } else {
            break;
        }
    }
    if col_digits == 0 || row_start >= s.len() {
        return Err(format!("invalid cell reference '{cell}'"));
    }
    let row_1based: u32 = s[row_start..]
        .parse()
        .map_err(|_| format!("invalid row in cell reference '{cell}'"))?;
    if row_1based == 0 {
        return Err(format!("row must be >= 1 in '{cell}'"));
    }
    Ok((row_1based - 1, col - 1))
}

/// Parse an Excel range like `"A1:F50"` or single cell `"B2"` into 0-based `((r1, c1), (r2, c2))`.
pub fn parse_a1_range(range: &str) -> Result<((u32, u32), (u32, u32)), String> {
    if let Some((a, b)) = range.split_once(':') {
        let (r1, c1) = parse_a1_ref(a)?;
        let (r2, c2) = parse_a1_ref(b)?;
        Ok(((r1.min(r2), c1.min(c2)), (r1.max(r2), c1.max(c2))))
    } else {
        let p = parse_a1_ref(range)?;
        Ok((p, p))
    }
}

/// Parse `--vars <json_file>` and/or repeated `--var key=val` into a `BTreeMap<String, String>`.
pub fn load_template_vars(
    vars_file: Option<&str>,
    inline_vars: &[(String, String)],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    if let Some(path) = vars_file {
        let raw = read_input_bytes(path)?;
        let val: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse JSON vars '{path}': {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("vars file '{path}' must be a JSON object"))?;
        for (k, v) in obj {
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
    }
    for (k, v) in inline_vars {
        map.insert(k.clone(), v.clone());
    }
    Ok(map)
}

/// Replace `{{key}}` placeholders in `input` using `vars`.
pub fn apply_template_vars(
    input: &str,
    vars: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, v);
        }
    }
    out
}

/// Read the required value of the current `lexopt` option as a UTF-8 `String`.
pub fn lexopt_next_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

/// Read and parse the required value of the current `lexopt` option into `T`.
pub fn lexopt_next_parse<T: FromStr>(parser: &mut lexopt::Parser, err_msg: &str) -> Result<T, String> {
    lexopt_next_str(parser)?
        .parse::<T>()
        .map_err(|_| err_msg.to_string())
}

/// Convert a `lexopt` positional `OsString` value into a UTF-8 `String`.
pub fn lexopt_val_str(val: std::ffi::OsString) -> Result<String, String> {
    val.into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

/// Parse `<file> [--json]` (with `-h`/`--help` returning `Ok(None)`).
pub fn parse_file_and_json(
    args: &[String],
    cmd: &str,
    help: &str,
) -> Result<Option<(String, bool)>, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("{cmd}: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, help)?;
                return Ok(None);
            }
            Long("json") => json = true,
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("{cmd}: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| format!("{cmd}: missing input file"))?;
    Ok(Some((path, json)))
}

/// Parse `<file> [-o|--output <out>]` (with `-h`/`--help` returning `Ok(None)`).
pub fn parse_file_and_out(
    args: &[String],
    cmd: &str,
    help: &str,
    require_out: bool,
) -> Result<Option<(String, Option<String>)>, String> {
    let mut file: Option<String> = None;
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("{cmd}: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, help)?;
                return Ok(None);
            }
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("{cmd}: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| format!("{cmd}: missing input file"))?;
    if require_out && out.is_none() {
        return Err(format!("{cmd}: missing -o <output>"));
    }
    Ok(Some((path, out)))
}

/// Parsed arguments for `docx template` and `pptx template`.
pub struct TemplateArgs {
    pub input: String,
    pub output: String,
    pub vars: BTreeMap<String, String>,
    pub keep_slides: Option<String>,
}

/// Parse `<in> -o <out> [--vars vars.json] [--var key=val]... [--keep-slides ...]`.
pub fn parse_template_args(
    args: &[String],
    cmd: &str,
    help: &str,
    allow_keep_slides: bool,
) -> Result<Option<TemplateArgs>, String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut vars_file: Option<String> = None;
    let mut inline_vars: Vec<(String, String)> = Vec::new();
    let mut keep_slides: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("{cmd}: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, help)?;
                return Ok(None);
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
            Long("keep-slides") if allow_keep_slides => {
                keep_slides = Some(lexopt_next_str(&mut parser)?);
            }
            Value(val) => in_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("{cmd}: {}", other.unexpected())),
        }
    }
    let input = in_path.ok_or_else(|| format!("{cmd}: missing input path"))?;
    let output = out_path.ok_or_else(|| format!("{cmd}: missing -o <output>"))?;
    let vars = load_template_vars(vars_file.as_deref(), &inline_vars)?;
    Ok(Some(TemplateArgs {
        input,
        output,
        vars,
        keep_slides,
    }))
}

/// Parsed arguments for `pdf merge`, `xlsx merge`, and `img2pdf`.
pub struct MergeArgs {
    pub inputs: Vec<String>,
    pub output: String,
    pub mode: String,
    pub sheet: Option<String>,
}

/// Parse `<in1> <in2> ... -o <out>` (plus optional `--mode` and `-s/--sheet` when `excel_opts` is true).
pub fn parse_merge_args(
    args: &[String],
    cmd: &str,
    help: &str,
    excel_opts: bool,
) -> Result<Option<MergeArgs>, String> {
    let mut inputs: Vec<String> = Vec::new();
    let mut out_path: Option<String> = None;
    let mut mode = "sheets".to_string();
    let mut sheet: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("{cmd}: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, help)?;
                return Ok(None);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("mode") if excel_opts => mode = lexopt_next_str(&mut parser)?.to_ascii_lowercase(),
            Short('s') | Long("sheet") if excel_opts => sheet = Some(lexopt_next_str(&mut parser)?),
            Value(val) => inputs.push(lexopt_val_str(val)?),
            other => return Err(format!("{cmd}: {}", other.unexpected())),
        }
    }
    if inputs.is_empty() {
        return Err(format!("{cmd}: missing input files"));
    }
    let output = out_path.ok_or_else(|| format!("{cmd}: missing -o <output>"))?;
    Ok(Some(MergeArgs {
        inputs,
        output,
        mode,
        sheet,
    }))
}

/// Compress raw 8-bit image pixels with FlateDecode and add a PDF Image XObject to `doc`.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn add_flate_image_xobject(
    doc: &mut lopdf::Document,
    width: u32,
    height: u32,
    color_space: &[u8],
    raw_pixels: &[u8],
    smask_id: Option<lopdf::ObjectId>,
) -> Result<lopdf::ObjectId, String> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(raw_pixels).map_err(|e| e.to_string())?;
    let compressed = enc.finish().map_err(|e| e.to_string())?;
    let mut dict = lopdf::Dictionary::new();
    dict.set("Type", lopdf::Object::Name(b"XObject".to_vec()));
    dict.set("Subtype", lopdf::Object::Name(b"Image".to_vec()));
    dict.set("Width", lopdf::Object::Integer(width as i64));
    dict.set("Height", lopdf::Object::Integer(height as i64));
    dict.set("ColorSpace", lopdf::Object::Name(color_space.to_vec()));
    dict.set("BitsPerComponent", lopdf::Object::Integer(8));
    dict.set("Filter", lopdf::Object::Name(b"FlateDecode".to_vec()));
    if let Some(sid) = smask_id {
        dict.set("SMask", lopdf::Object::Reference(sid));
    }
    Ok(doc.add_object(lopdf::Object::Stream(lopdf::Stream::new(dict, compressed))))
}

/// Decode a `quick_xml` attribute value to a UTF-8 `String` with XML entities unescaped.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn xml_attr_str(attr: &quick_xml::events::attributes::Attribute<'_>) -> Option<String> {
    let raw: &str = attr.value.as_ref();
    Some(
        quick_xml::escape::unescape(raw)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| raw.to_string()),
    )
}

/// Resolve an XML `Event::GeneralRef` (`&amp;`, `&lt;`, `&#123;`, `&#x1F600;`) to its string.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn xml_general_ref_str(r: &quick_xml::events::BytesRef<'_>) -> Option<String> {
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        return Some(ch.to_string());
    }
    let name = r.xml10_content();
    match name.as_ref() {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => None,
    }
}

/// Extract embedded media files from a ZIP archive matching `prefix` into `out_dir`.
/// Returns sorted list of written filenames relative to `out_dir`.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn extract_zip_media(
    zip_bytes: &[u8],
    prefix: &str,
    out_dir: &str,
) -> Result<Vec<String>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("failed to open archive for media extraction: {e}"))?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create media directory '{out_dir}': {e}"))?;
    let mut extracted = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("failed to read archive entry {i}: {e}"))?;
        let name = entry.name().map(|c| c.into_owned()).unwrap_or_default();
        if !name.starts_with(prefix) || entry.is_dir() {
            continue;
        }
        let file_name = Path::new(&name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("media.bin")
            .to_string();
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read media '{name}': {e}"))?;
        let dest = Path::new(out_dir).join(&file_name);
        fs::write(&dest, &buf)
            .map_err(|e| format!("failed to write '{}': {e}", dest.display()))?;
        extracted.push(file_name);
    }
    extracted.sort();
    Ok(extracted)
}
