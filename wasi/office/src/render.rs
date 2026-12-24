use std::fs;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use hayro::hayro_interpret::InterpreterSettings;
use hayro::hayro_interpret::font::{FontData, FontQuery};
use hayro::hayro_syntax::Pdf;
use hayro::vello_cpu::color::palette::css::{TRANSPARENT, WHITE};
use hayro::{PixmapSettings, RenderCache, RenderSettings, render as hayro_render};
use lexopt::prelude::*;
use serde::Serialize;

use crate::svg_raster::{SvgRasterOptions, rasterize_svg_to_png};
use crate::util::{
    parse_range_spec, read_input_bytes, write_bytes_output, write_text_output,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderedPageInfo {
    pub page: u32,
    pub path: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct PdfRenderOptions {
    pub dpi_x: f32,
    pub dpi_y: f32,
    pub scale_to: Option<u32>,
    pub scale_to_x: Option<u32>,
    pub scale_to_y: Option<u32>,
    pub format: PdfOutputFormat,
    pub quality: u8,
    pub transparent: bool,
    pub font_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfOutputFormat {
    Png,
    Jpeg,
}

impl Default for PdfRenderOptions {
    fn default() -> Self {
        Self {
            dpi_x: 150.0,
            dpi_y: 150.0,
            scale_to: None,
            scale_to_x: None,
            scale_to_y: None,
            format: PdfOutputFormat::Png,
            quality: 85,
            transparent: false,
            font_paths: Vec::new(),
        }
    }
}

fn find_first_font_file(paths: &[String]) -> Result<Option<FontData>, String> {
    for raw in paths {
        if let Some(font) = find_first_font_depth(Path::new(raw), 0)? {
            return Ok(Some(font));
        }
    }
    Ok(None)
}

const MAX_FONT_DIR_DEPTH: usize = 16;

fn find_first_font_depth(path: &Path, depth: usize) -> Result<Option<FontData>, String> {
    if depth > MAX_FONT_DIR_DEPTH {
        return Ok(None);
    }
    let meta = if depth == 0 {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .map_err(|e| format!("font path '{}': {e}", path.display()))?;
    if depth > 0 && meta.file_type().is_symlink() {
        return Ok(None);
    }
    if meta.is_file() {
        let data = fs::read(path).map_err(|e| format!("read font '{}': {e}", path.display()))?;
        return Ok(Some(Arc::new(data)));
    }
    if meta.is_dir() {
        let entries =
            fs::read_dir(path).map_err(|e| format!("read font dir '{}': {e}", path.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(child_meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if child_meta.file_type().is_symlink() {
                continue;
            }
            if child_meta.is_dir() {
                if let Some(found) = find_first_font_depth(&p, depth + 1)? {
                    return Ok(Some(found));
                }
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                let lower = ext.to_ascii_lowercase();
                if matches!(lower.as_str(), "ttf" | "otf" | "ttc" | "otc")
                    && let Ok(data) = fs::read(&p)
                {
                    return Ok(Some(Arc::new(data)));
                }
            }
        }
    }
    Ok(None)
}

fn build_interpreter_settings(font_paths: &[String]) -> Result<InterpreterSettings, String> {
    if font_paths.is_empty() {
        return Ok(InterpreterSettings::default());
    }
    let fallback_font = find_first_font_file(font_paths)?;
    Ok(InterpreterSettings {
        font_resolver: Arc::new(move |query| match query {
            FontQuery::Standard(s) => Some(s.get_font_data()),
            FontQuery::Fallback(f) => {
                if f.character_collection.is_some() {
                    if let Some(ref custom) = fallback_font {
                        return Some((Arc::clone(custom), 0));
                    }
                }
                Some(f.pick_standard_font().get_font_data())
            }
        }),
        ..Default::default()
    })
}

fn compute_page_scale(page_w: f32, page_h: f32, opts: &PdfRenderOptions) -> (f32, f32) {
    let pw = page_w.max(1.0);
    let ph = page_h.max(1.0);
    if let Some(target) = opts.scale_to {
        let t = target.max(1) as f32;
        let s = if pw >= ph { t / pw } else { t / ph };
        return (s, s);
    }
    match (opts.scale_to_x, opts.scale_to_y) {
        (Some(tx), Some(ty)) => (tx.max(1) as f32 / pw, ty.max(1) as f32 / ph),
        (Some(tx), None) => {
            let s = tx.max(1) as f32 / pw;
            (s, s)
        }
        (None, Some(ty)) => {
            let s = ty.max(1) as f32 / ph;
            (s, s)
        }
        (None, None) => ((opts.dpi_x / 72.0).max(0.1), (opts.dpi_y / 72.0).max(0.1)),
    }
}

fn encode_pixmap(
    pixmap: hayro::vello_cpu::Pixmap,
    format: PdfOutputFormat,
    quality: u8,
) -> Result<(u32, u32, Vec<u8>), String> {
    let w = pixmap.width() as u32;
    let h = pixmap.height() as u32;
    match format {
        PdfOutputFormat::Png => {
            let bytes = pixmap
                .into_png()
                .map_err(|e| format!("PNG encode failed: {e}"))?;
            Ok((w, h, bytes))
        }
        PdfOutputFormat::Jpeg => {
            // Convert premultiplied RGBA pixels directly to opaque RGB (composited over white)
            // without a PNG encode -> decode intermediate round-trip.
            let src = pixmap.data();
            let mut rgb = Vec::with_capacity(src.len().saturating_mul(3));
            for px in src {
                let inv = 255u8.saturating_sub(px.a);
                rgb.push(px.r.saturating_add(inv));
                rgb.push(px.g.saturating_add(inv));
                rgb.push(px.b.saturating_add(inv));
            }
            drop(pixmap);
            let mut out = Cursor::new(Vec::new());
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
            enc.encode(&rgb, w, h, image::ExtendedColorType::Rgb8)
                .map_err(|e| format!("JPEG encode failed: {e}"))?;
            Ok((w, h, out.into_inner()))
        }
    }
}

/// Parse `pdf_bytes` once and stream rendered pages one-by-one into `on_page`, allowing callers
/// to write and immediately drop each encoded page without buffering all pages in memory.
/// Callback arguments: `(total_pages, page_num, width, height, encoded_bytes)`.
pub fn render_pdf_with_callback<F>(
    pdf_bytes: Vec<u8>,
    page_spec: Option<&str>,
    max_pages: Option<usize>,
    opts: &PdfRenderOptions,
    mut on_page: F,
) -> Result<(), String>
where
    F: FnMut(u32, u32, u32, u32, Vec<u8>) -> Result<(), String>,
{
    let pdf = Pdf::new(pdf_bytes).map_err(|e| format!("failed to parse PDF: {e:?}"))?;
    let total = pdf.pages().len() as u32;
    if total == 0 {
        return Err("PDF contains no pages".to_string());
    }
    let mut selected_pages: Vec<u32> = match page_spec {
        Some(spec) if !spec.trim().is_empty() => parse_range_spec(spec, total as usize)?
            .into_iter()
            .map(|p| p as u32)
            .collect(),
        _ => (1..=total).collect(),
    };
    if let Some(limit) = max_pages {
        selected_pages.truncate(limit);
    }

    let interpreter_settings = build_interpreter_settings(&opts.font_paths)?;
    let cache = RenderCache::new();
    let render_settings = RenderSettings::default();
    let bg_color = if opts.transparent && opts.format == PdfOutputFormat::Png {
        TRANSPARENT
    } else {
        WHITE
    };

    for page_num in selected_pages {
        let idx = (page_num - 1) as usize;
        let page = pdf
            .pages()
            .get(idx)
            .ok_or_else(|| format!("page {page_num} out of range (1..={total})"))?;
        let (pw, ph) = page.render_dimensions();
        let (x_scale, y_scale) = compute_page_scale(pw, ph, opts);
        let pixmap = hayro_render(
            page,
            &cache,
            &interpreter_settings,
            &render_settings,
            &PixmapSettings {
                x_scale,
                y_scale,
                bg_color,
            },
        );
        let (w, h, encoded) = encode_pixmap(pixmap, opts.format, opts.quality)?;
        on_page(total, page_num, w, h, encoded)?;
    }
    Ok(())
}

pub fn render_pdf_pages_bytes(
    pdf_bytes: Vec<u8>,
    page_spec: Option<&str>,
    opts: &PdfRenderOptions,
) -> Result<Vec<(u32, u32, u32, Vec<u8>)>, String> {
    let mut rendered_pages = Vec::new();
    render_pdf_with_callback(pdf_bytes, page_spec, None, opts, |_, page_num, w, h, encoded| {
        rendered_pages.push((page_num, w, h, encoded));
        Ok(())
    })?;
    Ok(rendered_pages)
}

pub fn render_pdf_to_files(
    pdf_bytes: Vec<u8>,
    output_prefix: &str,
    page_spec: Option<&str>,
    single_file: bool,
    opts: &PdfRenderOptions,
) -> Result<Vec<RenderedPageInfo>, String> {
    let ext = match opts.format {
        PdfOutputFormat::Png => "png",
        PdfOutputFormat::Jpeg => "jpg",
    };
    let mut infos = Vec::new();
    let mut rendered_idx = 0usize;
    let max_pages = single_file.then_some(1);

    render_pdf_with_callback(
        pdf_bytes,
        page_spec,
        max_pages,
        opts,
        |total_pages, page_num, w, h, bytes| {
            let width_digits = total_pages.max(1).to_string().len();
            let out_path = if single_file && rendered_idx == 0 {
                let lower = output_prefix.to_ascii_lowercase();
                if lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
                    output_prefix.to_string()
                } else {
                    format!("{output_prefix}.{ext}")
                }
            } else {
                format!("{output_prefix}-{page_num:0>width_digits$}.{ext}")
            };
            rendered_idx += 1;
            write_bytes_output(Some(&out_path), &bytes)?;
            let byte_len = bytes.len() as u64;
            drop(bytes);
            infos.push(RenderedPageInfo {
                page: page_num,
                path: out_path,
                width: w,
                height: h,
                bytes: byte_len,
            });
            Ok(())
        },
    )?;
    Ok(infos)
}

/// Normalize Poppler's single-dash long flags (`-png`, `-jpeg`, `-singlefile`, `-scale-to`, etc.)
/// into standard GNU `--long` flags so `lexopt::Parser` can parse them cleanly.
fn normalize_pdftoppm_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut past_dd = false;
    for a in args {
        if past_dd {
            out.push(a.clone());
            continue;
        }
        if a == "--" {
            past_dd = true;
            out.push(a.clone());
            continue;
        }
        let mapped = match a.as_str() {
            "-png" => "--png",
            "-jpeg" | "-jpg" => "--jpeg",
            "-singlefile" => "--singlefile",
            "-transp" => "--transp",
            "-scale-to" => "--scale-to",
            "-scale-to-x" => "--scale-to-x",
            "-scale-to-y" => "--scale-to-y",
            "-rx" => "--rx",
            "-ry" => "--ry",
            "-jpegopt" => "--jpegopt",
            "-gray" | "-mono" | "-aa" | "-aaVector" | "-cropbox" | "-hide-annotations" => {
                // Accepted compatibility flags (no-op / default behavior).
                "--noop-flag"
            }
            _ => {
                out.push(a.clone());
                continue;
            }
        };
        out.push(mapped.to_string());
    }
    out
}

const PDFTOPPM_HELP: &str = "Usage: pdftoppm [options] <PDF-file> [<output-prefix>]\n\n\
    Options:\n\
    \x20 -png / --png            Generate PNG images (default)\n\
    \x20 -jpeg / --jpeg          Generate JPEG images\n\
    \x20 -r <dpi>                Resolution in DPI (default: 150)\n\
    \x20 -rx <dpi> -ry <dpi>     X / Y resolution in DPI\n\
    \x20 -f <N>                  First page to convert (1-indexed)\n\
    \x20 -l <N>                  Last page to convert (1-indexed)\n\
    \x20 --pages <spec>          Page range spec (e.g. 1-3,5)\n\
    \x20 -singlefile             Write only first page to <prefix>.png without page suffix\n\
    \x20 -scale-to <px>          Scale longest edge to <px> pixels\n\
    \x20 -scale-to-x <px>        Scale width to <px> pixels\n\
    \x20 -scale-to-y <px>        Scale height to <px> pixels\n\
    \x20 -transp                 Use transparent background (PNG only)\n\
    \x20 --quality <1-100>       JPEG quality (default: 85)\n\
    \x20 --font-path <path>      Extra VFS font file or directory\n";

pub fn run_pdftoppm(args: &[String]) -> Result<i32, String> {
    let norm = normalize_pdftoppm_args(args);
    let mut format = PdfOutputFormat::Png;
    let mut dpi_x = 150.0f32;
    let mut dpi_y = 150.0f32;
    let mut first_page: Option<u32> = None;
    let mut last_page: Option<u32> = None;
    let mut pages_spec: Option<String> = None;
    let mut single_file = false;
    let mut transparent = false;
    let mut scale_to: Option<u32> = None;
    let mut scale_to_x: Option<u32> = None;
    let mut scale_to_y: Option<u32> = None;
    let mut quality: u8 = 85;
    let mut font_paths: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(&norm);
    while let Some(arg) = parser.next().map_err(|e| format!("pdftoppm: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, PDFTOPPM_HELP)?;
                return Ok(0);
            }
            Short('v') | Long("version") => {
                write_text_output(None, "pdftoppm (nanocell hayro) 0.10\n")?;
                return Ok(0);
            }
            Long("png") => format = PdfOutputFormat::Png,
            Long("jpeg") => format = PdfOutputFormat::Jpeg,
            Long("singlefile") => single_file = true,
            Long("transp") | Long("transparent") => transparent = true,
            Long("noop-flag") => {}
            Short('r') | Long("dpi") => {
                let d: f32 = crate::util::lexopt_next_parse(&mut parser, "invalid -r dpi")?;
                dpi_x = d;
                dpi_y = d;
            }
            Long("rx") => {
                dpi_x = crate::util::lexopt_next_parse(&mut parser, "invalid -rx dpi")?;
            }
            Long("ry") => {
                dpi_y = crate::util::lexopt_next_parse(&mut parser, "invalid -ry dpi")?;
            }
            Short('f') => {
                first_page = Some(crate::util::lexopt_next_parse(&mut parser, "invalid -f page")?);
            }
            Short('l') => {
                last_page = Some(crate::util::lexopt_next_parse(&mut parser, "invalid -l page")?);
            }
            Long("pages") => {
                pages_spec = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Long("scale-to") => {
                scale_to = Some(crate::util::lexopt_next_parse(&mut parser, "invalid -scale-to")?);
            }
            Long("scale-to-x") => {
                scale_to_x = Some(crate::util::lexopt_next_parse(&mut parser, "invalid -scale-to-x")?);
            }
            Long("scale-to-y") => {
                scale_to_y = Some(crate::util::lexopt_next_parse(&mut parser, "invalid -scale-to-y")?);
            }
            Long("quality") => {
                quality = crate::util::lexopt_next_parse(&mut parser, "invalid --quality")?;
            }
            Long("jpegopt") => {
                let opt_str = crate::util::lexopt_next_str(&mut parser)?;
                for part in opt_str.split(',') {
                    if let Some(q) = part.trim().strip_prefix("quality=") {
                        if let Ok(parsed) = q.parse::<u8>() {
                            quality = parsed.clamp(1, 100);
                        }
                    }
                }
            }
            Long("font-path") => {
                font_paths.push(crate::util::lexopt_next_str(&mut parser)?);
            }
            Value(v) => positional.push(crate::util::lexopt_val_str(v)?),
            other => return Err(format!("pdftoppm: {}", other.unexpected())),
        }
    }

    let pdf_path = positional
        .first()
        .ok_or_else(|| "pdftoppm: missing input PDF file".to_string())?;
    let output_prefix = positional.get(1).map(|s| s.as_str());

    let pdf_bytes = read_input_bytes(pdf_path)?;
    let effective_pages = if let Some(spec) = pages_spec {
        Some(spec)
    } else if first_page.is_some() || last_page.is_some() {
        let f = first_page.unwrap_or(1);
        match last_page {
            Some(l) => Some(format!("{f}-{l}")),
            None => Some(format!("{f}-")),
        }
    } else {
        None
    };

    let opts = PdfRenderOptions {
        dpi_x,
        dpi_y,
        scale_to,
        scale_to_x,
        scale_to_y,
        format,
        quality,
        transparent,
        font_paths,
    };

    match output_prefix {
        None | Some("-") => {
            render_pdf_with_callback(
                pdf_bytes,
                effective_pages.as_deref(),
                Some(1),
                &opts,
                |_, _, _, _, bytes| write_bytes_output(None, &bytes),
            )?;
        }
        Some(prefix) => {
            render_pdf_to_files(
                pdf_bytes,
                prefix,
                effective_pages.as_deref(),
                single_file,
                &opts,
            )?;
        }
    }
    Ok(0)
}

const RSVG_HELP: &str = "Usage: rsvg-convert [options] [<input.svg>]\n\n\
    Options:\n\
    \x20 -w, --width <px>            Output width in pixels\n\
    \x20 -h, --height <px>           Output height in pixels\n\
    \x20 -z, --zoom <factor>         Uniform zoom factor (e.g. 2.0)\n\
    \x20 -d, --dpi-x <dpi>           Resolution in DPI (default: 96)\n\
    \x20 -b, --background-color <c>  Background color (white, transparent, #RRGGBB)\n\
    \x20 -a, --keep-aspect-ratio     Preserve aspect ratio when both -w and -h are given\n\
    \x20 -f, --format <png>          Output format (png)\n\
    \x20 -o, --output <file>         Output PNG file (default: stdout)\n\
    \x20 --font-path <path>          Extra VFS font file or directory\n";

fn read_svg_input(path: Option<&str>) -> Result<Vec<u8>, String> {
    match path {
        None | Some("-") => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("read stdin: {e}"))?;
            Ok(buf)
        }
        Some(p) => read_input_bytes(p),
    }
}

pub fn run_rsvg_convert(args: &[String]) -> Result<i32, String> {
    let mut opts = SvgRasterOptions::default();
    let mut output: Option<String> = None;
    let mut input: Option<String> = None;
    let mut format = "png".to_string();
    let mut explicit_aspect = false;

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("rsvg-convert: {e}"))? {
        match arg {
            Long("help") => {
                write_text_output(None, RSVG_HELP)?;
                return Ok(0);
            }
            Short('v') | Long("version") => {
                write_text_output(None, "rsvg-convert (nanocell resvg) 0.51\n")?;
                return Ok(0);
            }
            Short('w') | Long("width") => {
                opts.width = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --width")?);
            }
            Short('h') | Long("height") => {
                opts.height = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --height")?);
            }
            Short('z') | Long("zoom") | Short('x') | Long("x-zoom") | Short('y') | Long("y-zoom") => {
                opts.zoom = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --zoom")?);
            }
            Short('d') | Long("dpi-x") | Short('p') | Long("dpi-y") | Long("dpi") => {
                opts.dpi = crate::util::lexopt_next_parse(&mut parser, "invalid --dpi")?;
            }
            Short('b') | Long("background-color") | Long("background") => {
                opts.background = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('a') | Long("keep-aspect-ratio") => {
                explicit_aspect = true;
                opts.keep_aspect_ratio = true;
            }
            Short('f') | Long("format") => {
                format = crate::util::lexopt_next_str(&mut parser)?.to_ascii_lowercase();
            }
            Short('o') | Long("output") => {
                output = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Long("font-path") | Long("use-font-file") | Long("use-fonts-dir") => {
                opts.font_paths.push(crate::util::lexopt_next_str(&mut parser)?);
            }
            Value(v) => {
                input = Some(crate::util::lexopt_val_str(v)?);
            }
            other => return Err(format!("rsvg-convert: {}", other.unexpected())),
        }
    }

    if !explicit_aspect && opts.width.is_some() && opts.height.is_some() {
        // Matches librsvg `rsvg-convert`: both `-w` and `-h` without `-a` stretches to exact box.
        opts.keep_aspect_ratio = false;
    }

    if format != "png" {
        return Err(format!(
            "rsvg-convert: unsupported format '{format}' (only 'png' is supported)"
        ));
    }

    let svg_bytes = read_svg_input(input.as_deref())?;
    let png = rasterize_svg_to_png(&svg_bytes, &opts)?;
    write_bytes_output(output.as_deref(), &png)?;
    Ok(0)
}

const RESVG_HELP: &str = "Usage: resvg [options] <in.svg> <out.png>\n\n\
    Options:\n\
    \x20 -w, --width <px>            Output width in pixels\n\
    \x20 -h, --height <px>           Output height in pixels\n\
    \x20 -z, --zoom <factor>         Uniform zoom factor\n\
    \x20 --dpi <dpi>                 Resolution in DPI (default: 96)\n\
    \x20 --background <color>        Background color (white, transparent, #RRGGBB)\n\
    \x20 --use-font-file <file>      Load a custom TTF/OTF font file from VFS\n\
    \x20 --use-fonts-dir <dir>       Load custom TTF/OTF fonts from a VFS directory\n\
    \x20 --font-path <path>          Alias for --use-font-file / --use-fonts-dir\n";

pub fn run_resvg(args: &[String]) -> Result<i32, String> {
    let mut opts = SvgRasterOptions::default();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("resvg: {e}"))? {
        match arg {
            Long("help") => {
                write_text_output(None, RESVG_HELP)?;
                return Ok(0);
            }
            Short('V') | Long("version") => {
                write_text_output(None, "resvg (nanocell) 0.51\n")?;
                return Ok(0);
            }
            Short('w') | Long("width") => {
                opts.width = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --width")?);
            }
            Short('h') | Long("height") => {
                opts.height = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --height")?);
            }
            Short('z') | Long("zoom") => {
                opts.zoom = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --zoom")?);
            }
            Long("dpi") => {
                opts.dpi = crate::util::lexopt_next_parse(&mut parser, "invalid --dpi")?;
            }
            Long("background") => {
                opts.background = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Long("use-font-file") | Long("use-fonts-dir") | Long("font-path") => {
                opts.font_paths.push(crate::util::lexopt_next_str(&mut parser)?);
            }
            Value(v) => positional.push(crate::util::lexopt_val_str(v)?),
            other => return Err(format!("resvg: {}", other.unexpected())),
        }
    }

    let in_path = positional
        .first()
        .ok_or_else(|| "resvg: missing <in.svg>".to_string())?;
    let out_path = positional
        .get(1)
        .ok_or_else(|| "resvg: missing <out.png>".to_string())?;

    let svg_bytes = read_svg_input(Some(in_path))?;
    let png = rasterize_svg_to_png(&svg_bytes, &opts)?;
    let dst = if out_path == "-" { None } else { Some(out_path.as_str()) };
    write_bytes_output(dst, &png)?;
    Ok(0)
}
