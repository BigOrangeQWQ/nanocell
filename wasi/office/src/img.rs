use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read};

use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageFormat};
use lexopt::prelude::*;
use lopdf::{Document, Object, Stream, dictionary};
use qrcode::QrCode;
use qrcode::render::svg as qr_svg;
use rxing::common::HybridBinarizer;
use rxing::multi::{GenericMultipleBarcodeReader, MultipleBarcodeReader};
use rxing::{
    BarcodeFormat, BinaryBitmap, DecodeHints, MultiFormatReader, RGBLuminanceSource, Reader,
};
use serde::Serialize;

use crate::util::{
    add_flate_image_xobject, add_pdf_page, finalize_pdf_document, finalize_pdf_to_path,
    parse_jpeg_dimensions, read_input_bytes, write_bytes_output, write_json_output,
    write_text_output,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInfo {
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub color_type: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BarcodeResult {
    pub format: String,
    pub text: String,
}

fn zbar_format_name(fmt: BarcodeFormat) -> String {
    match fmt {
        BarcodeFormat::QR_CODE => "QR-Code".to_string(),
        BarcodeFormat::CODE_128 => "CODE-128".to_string(),
        BarcodeFormat::CODE_39 => "CODE-39".to_string(),
        BarcodeFormat::CODE_93 => "CODE-93".to_string(),
        BarcodeFormat::EAN_13 => "EAN-13".to_string(),
        BarcodeFormat::EAN_8 => "EAN-8".to_string(),
        BarcodeFormat::UPC_A => "UPC-A".to_string(),
        BarcodeFormat::UPC_E => "UPC-E".to_string(),
        BarcodeFormat::ITF => "I2/5".to_string(),
        BarcodeFormat::CODABAR => "CODABAR".to_string(),
        BarcodeFormat::DATA_MATRIX => "DATA-MATRIX".to_string(),
        BarcodeFormat::PDF_417 => "PDF-417".to_string(),
        BarcodeFormat::AZTEC => "AZTEC".to_string(),
        other => format!("{other:?}"),
    }
}

pub fn decode_barcodes_from_bytes(bytes: &[u8]) -> Result<Vec<BarcodeResult>, String> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| format!("failed to decode image for barcode scan: {e}"))?;
    let rgba = img.into_rgba8();
    let (w, h) = rgba.dimensions();
    let mut pixels = Vec::with_capacity((w as usize).saturating_mul(h as usize));
    for px in rgba.pixels() {
        let [r, g, b, a] = px.0;
        // Alpha-composite onto white so transparent PNG QR codes decode cleanly.
        let alpha = a as u32;
        let inv = 255 - alpha;
        let rr = (r as u32 * alpha + 255 * inv) / 255;
        let gg = (g as u32 * alpha + 255 * inv) / 255;
        let bb = (b as u32 * alpha + 255 * inv) / 255;
        pixels.push((rr << 16) | (gg << 8) | bb);
    }
    drop(rgba);

    let hints = DecodeHints {
        TryHarder: Some(true),
        AlsoInverted: Some(true),
        ..Default::default()
    };

    let mut found: Vec<BarcodeResult> = Vec::new();
    let push_unique = |out: &mut Vec<BarcodeResult>, fmt: BarcodeFormat, text: String| {
        let item = BarcodeResult {
            format: zbar_format_name(fmt),
            text,
        };
        if !out.contains(&item) {
            out.push(item);
        }
    };

    if let Ok(src) =
        RGBLuminanceSource::new_with_width_height_pixels(w as usize, h as usize, &pixels)
    {
        let mut bitmap = BinaryBitmap::new(HybridBinarizer::new(src));
        let mut multi = GenericMultipleBarcodeReader::new(MultiFormatReader::default());
        if let Ok(results) = multi.decode_multiple_with_hints(&mut bitmap, &hints) {
            for r in results {
                push_unique(&mut found, *r.getBarcodeFormat(), r.getText().to_string());
            }
        }
    }

    if found.is_empty() {
        if let Ok(src) =
            RGBLuminanceSource::new_with_width_height_pixels(w as usize, h as usize, &pixels)
        {
            let mut bitmap = BinaryBitmap::new(HybridBinarizer::new(src));
            let mut single = MultiFormatReader::default();
            if let Ok(r) = single.decode_with_hints(&mut bitmap, &hints) {
                push_unique(&mut found, *r.getBarcodeFormat(), r.getText().to_string());
            }
        }
    }

    Ok(found)
}

fn format_name(fmt: ImageFormat) -> &'static str {
    match fmt {
        ImageFormat::Png => "png",
        ImageFormat::Jpeg => "jpeg",
        ImageFormat::WebP => "webp",
        ImageFormat::Gif => "gif",
        ImageFormat::Bmp => "bmp",
        _ => "other",
    }
}

fn infer_output_format(path: &str) -> Result<ImageFormat, String> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        Ok(ImageFormat::Png)
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        Ok(ImageFormat::Jpeg)
    } else if lower.ends_with(".webp") {
        Ok(ImageFormat::WebP)
    } else if lower.ends_with(".gif") {
        Ok(ImageFormat::Gif)
    } else if lower.ends_with(".bmp") {
        Ok(ImageFormat::Bmp)
    } else {
        Err(format!(
            "unsupported output image format for '{path}' (expected .png, .jpg, .webp, .gif, .bmp)"
        ))
    }
}

fn is_compressed_wrapper(header: &[u8]) -> bool {
    (header.len() >= 4 && header[..4] == [0x28, 0xB5, 0x2F, 0xFD])
        || (header.len() >= 4 && &header[..3] == b"BZh" && (b'1'..=b'9').contains(&header[3]))
        || (header.len() >= 3 && header[..3] == [0x1F, 0x8B, 0x08])
}

/// Inspect image metadata from a local file path using header-only decoding (no full-file read),
/// falling back to `read_input_bytes` only for stdin (`"-"`) or transparently compressed wrappers.
pub fn inspect_image_path(path: &str) -> Result<ImageInfo, String> {
    if path == "-" {
        return inspect_image(&read_input_bytes(path)?);
    }
    let file_len = fs::metadata(path)
        .map_err(|e| format!("failed to read '{path}': {e}"))?
        .len() as usize;
    let file = fs::File::open(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let mut buf_reader = BufReader::new(file);
    let head = buf_reader
        .fill_buf()
        .map_err(|e| format!("failed to read '{path}': {e}"))?;
    if is_compressed_wrapper(head) {
        drop(buf_reader);
        return inspect_image(&read_input_bytes(path)?);
    }
    let reader = image::ImageReader::new(buf_reader)
        .with_guessed_format()
        .map_err(|e| format!("unrecognized image format: {e}"))?;
    let fmt = reader
        .format()
        .ok_or_else(|| "unrecognized image format".to_string())?;
    let decoder = reader
        .into_decoder()
        .map_err(|e| format!("failed to read image header: {e}"))?;
    let (w, h) = image::ImageDecoder::dimensions(&decoder);
    let color = image::ImageDecoder::color_type(&decoder);
    Ok(ImageInfo {
        format: format_name(fmt).to_string(),
        width: w,
        height: h,
        color_type: format!("{color:?}"),
        bytes: file_len,
    })
}

pub fn inspect_image(bytes: &[u8]) -> Result<ImageInfo, String> {
    let reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| format!("unrecognized image format: {e}"))?;
    let fmt = reader
        .format()
        .ok_or_else(|| "unrecognized image format".to_string())?;
    let decoder = reader
        .into_decoder()
        .map_err(|e| format!("failed to read image header: {e}"))?;
    let (w, h) = image::ImageDecoder::dimensions(&decoder);
    let color = image::ImageDecoder::color_type(&decoder);
    Ok(ImageInfo {
        format: format_name(fmt).to_string(),
        width: w,
        height: h,
        color_type: format!("{color:?}"),
        bytes: bytes.len(),
    })
}

fn encode_image(img: &DynamicImage, fmt: ImageFormat, quality: u8) -> Result<Vec<u8>, String> {
    let mut out = Cursor::new(Vec::new());
    match fmt {
        ImageFormat::Jpeg => {
            let rgb = img.to_rgb8();
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
            enc.encode_image(&rgb)
                .map_err(|e| format!("JPEG encode failed: {e}"))?;
        }
        other => {
            img.write_to(&mut out, other)
                .map_err(|e| format!("image encode failed: {e}"))?;
        }
    }
    Ok(out.into_inner())
}

fn transform_image(
    bytes: &[u8],
    out_path: &str,
    quality: u8,
    op: impl FnOnce(DynamicImage) -> Result<DynamicImage, String>,
) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let out = op(img)?;
    encode_image(&out, infer_output_format(out_path)?, quality)
}

pub fn resize_image_bytes(
    bytes: &[u8],
    out_path: &str,
    width: Option<u32>,
    height: Option<u32>,
    exact: bool,
    quality: u8,
) -> Result<Vec<u8>, String> {
    transform_image(bytes, out_path, quality, |img| {
        let (ow, oh) = img.dimensions();
        Ok(match (width, height, exact) {
            (Some(w), Some(h), true) => img.resize_exact(w, h, FilterType::Lanczos3),
            (Some(w), Some(h), false) => img.resize(w, h, FilterType::Lanczos3),
            (Some(w), None, _) => {
                let h = ((oh as f64) * (w as f64) / (ow.max(1) as f64)).round().max(1.0) as u32;
                img.resize_exact(w, h, FilterType::Lanczos3)
            }
            (None, Some(h), _) => {
                let w = ((ow as f64) * (h as f64) / (oh.max(1) as f64)).round().max(1.0) as u32;
                img.resize_exact(w, h, FilterType::Lanczos3)
            }
            (None, None, _) => img,
        })
    })
}

pub fn crop_image_bytes(
    bytes: &[u8],
    out_path: &str,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    quality: u8,
) -> Result<Vec<u8>, String> {
    transform_image(bytes, out_path, quality, |mut img| Ok(img.crop(x, y, w, h)))
}

pub fn convert_image_bytes(bytes: &[u8], out_path: &str, quality: u8) -> Result<Vec<u8>, String> {
    transform_image(bytes, out_path, quality, Ok)
}

pub fn rotate_image_bytes(
    bytes: &[u8],
    out_path: &str,
    angle: u32,
    quality: u8,
) -> Result<Vec<u8>, String> {
    transform_image(bytes, out_path, quality, |img| match angle % 360 {
        90 => Ok(img.rotate90()),
        180 => Ok(img.rotate180()),
        270 => Ok(img.rotate270()),
        0 => Ok(img),
        other => Err(format!(
            "invalid rotation angle {other} (expected 90, 180, or 270)"
        )),
    })
}

/// Generate a crisp QR code as SVG text or PNG bytes depending on output extension.
pub fn generate_qr_svg(content: &str, size: u32) -> Result<String, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let svg = code
        .render::<qr_svg::Color>()
        .min_dimensions(size, size)
        .dark_color(qr_svg::Color("#000000"))
        .light_color(qr_svg::Color("#FFFFFF"))
        .build();
    Ok(svg)
}

pub fn generate_qr_png(content: &str, size: u32) -> Result<Vec<u8>, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let modules = code.width();
    let quiet = 4usize;
    let total_mods = modules + quiet * 2;
    let scale = (size as usize / total_mods).max(2);
    let img_dim = (total_mods * scale) as u32;
    let mut img = image::GrayImage::from_pixel(img_dim, img_dim, image::Luma([255u8]));
    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] == qrcode::Color::Dark {
                let px0 = ((x + quiet) * scale) as u32;
                let py0 = ((y + quiet) * scale) as u32;
                for dy in 0..scale as u32 {
                    for dx in 0..scale as u32 {
                        img.put_pixel(px0 + dx, py0 + dy, image::Luma([0u8]));
                    }
                }
            }
        }
    }
    let dyn_img = DynamicImage::ImageLuma8(img);
    encode_image(&dyn_img, ImageFormat::Png, 90)
}

fn append_image_page(
    doc: &mut Document,
    pages_id: lopdf::ObjectId,
    img_bytes: Vec<u8>,
) -> Result<Object, String> {
    // Fast path: embed JPEG directly with /Filter /DCTDecode without decoding to RGB + Flate.
    let (img_id, w, h) = if img_bytes.len() >= 4
        && img_bytes[0] == 0xFF
        && img_bytes[1] == 0xD8
        && let Some((w, h, comps)) = parse_jpeg_dimensions(&img_bytes)
        && w > 0
        && h > 0
        && matches!(comps, 1 | 3 | 4)
    {
        let cs = match comps {
            1 => b"DeviceGray".to_vec(),
            4 => b"DeviceCMYK".to_vec(),
            _ => b"DeviceRGB".to_vec(),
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
        let id = doc.add_object(Stream::new(dict, img_bytes));
        (id, w, h)
    } else {
        let decoded = image::load_from_memory(&img_bytes)
            .map_err(|e| format!("img2pdf: failed to decode image: {e}"))?;
        drop(img_bytes);
        let rgb = decoded.into_rgb8();
        let (w, h) = rgb.dimensions();
        let id = add_flate_image_xobject(doc, w, h, b"DeviceRGB", rgb.as_raw(), None)?;
        (id, w, h)
    };

    // Fit image onto A4 (595x842 pt) or landscape A4 with 24pt margin
    let (page_w, page_h) = if w > h { (842.0f32, 595.0f32) } else { (595.0f32, 842.0f32) };
    let margin = 24.0f32;
    let avail_w = page_w - 2.0 * margin;
    let avail_h = page_h - 2.0 * margin;
    let scale = (avail_w / (w.max(1) as f32)).min(avail_h / (h.max(1) as f32));
    let draw_w = (w as f32) * scale;
    let draw_h = (h as f32) * scale;
    let ox = (page_w - draw_w) * 0.5;
    let oy = (page_h - draw_h) * 0.5;

    let ops = format!("q {draw_w:.2} 0 0 {draw_h:.2} {ox:.2} {oy:.2} cm /Im0 Do Q\n");
    let resources = Object::Dictionary(dictionary! {
        "XObject" => dictionary! { "Im0" => img_id },
    });
    Ok(add_pdf_page(
        doc,
        pages_id,
        page_w as f64,
        page_h as f64,
        resources,
        ops.into_bytes(),
    ))
}

/// Combine one or more images (PNG/JPEG/WebP/BMP/GIF) into a multi-page PDF (one page per image).
pub fn images_to_pdf_bytes(images: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if images.is_empty() {
        return Err("img2pdf: at least one input image is required".to_string());
    }
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut page_ids = Vec::with_capacity(images.len());

    for img_bytes in images {
        page_ids.push(append_image_page(&mut doc, pages_id, img_bytes.clone())?);
    }

    finalize_pdf_document(&mut doc, pages_id, page_ids, None, false, false)
}

/// Process image files one at a time into a multi-page PDF and stream directly to `output`.
pub fn images_to_pdf_to_path(inputs: &[String], output: &str) -> Result<u32, String> {
    if inputs.is_empty() {
        return Err("img2pdf: at least one input image is required".to_string());
    }
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut page_ids = Vec::with_capacity(inputs.len());

    for path in inputs {
        let img_bytes = read_input_bytes(path)?;
        page_ids.push(append_image_page(&mut doc, pages_id, img_bytes)?);
    }

    let count = page_ids.len() as u32;
    finalize_pdf_to_path(&mut doc, pages_id, page_ids, None, false, false, output)?;
    Ok(count)
}

const HELP_TEXT: &str = "Usage: img <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info    <file> [--json]\n\
         \x20 resize  <in> -o <out> [--width W] [--height H] [--exact] [--quality 85]\n\
         \x20 crop    <in> -o <out> --x X --y Y --width W --height H [--quality 85]\n\
         \x20 convert <in> -o <out.png|jpg|webp|bmp> [--quality 85]\n\
         \x20 rotate  <in> -o <out> --angle <90|180|270> [--quality 85]\n\
         \x20 to-pdf  <img1> <img2>... -o <out.pdf>\n\
         \x20 qr      [encode|decode] <text|file> [-o <out.svg|out.png>] [--size 256] [--raw] [--json]\n\
         \x20 scan    <img1> [<img2>...] [--raw] [--json]\n\n\
         Aliases: img2pdf, qr, qrcode, qrencode, zbarimg\n";

pub fn print_help() {
    let _ = write_text_output(None, HELP_TEXT);
}

pub fn run_img(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => {
            crate::parse_cli!(&args[1..], "img info", help: HELP_TEXT,
                pos path: req("missing input file"),
                flag Long("json") => json,
            );
            let info = inspect_image_path(&path)?;
            if json {
                write_json_output(None, &info)?;
            } else {
                write_text_output(
                    None,
                    &format!(
                        "Format: {}\nDimensions: {}x{}\nColor: {}\nBytes: {}\n",
                        info.format, info.width, info.height, info.color_type, info.bytes
                    ),
                )?;
            }
            Ok(0)
        }
        "resize" => {
            crate::parse_cli!(&args[1..], "img resize", long_help: HELP_TEXT,
                pos src: req("missing input file"),
                opt Short('o') | Long("output") => dst: req("missing -o <out>"),
                opt Long("width") | Short('w') => width: parse_opt(u32),
                opt Long("height") | Short('h') => height: parse_opt(u32),
                flag Long("exact") => exact,
                opt Long("quality") | Short('q') => quality: parse(u8) = 85,
            );
            let out = resize_image_bytes(&read_input_bytes(&src)?, &dst, width, height, exact, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "crop" => {
            crate::parse_cli!(&args[1..], "img crop", long_help: HELP_TEXT,
                pos src: req("missing input file"),
                opt Short('o') | Long("output") => dst: req("missing -o <out>"),
                opt Long("x") => x: parse(u32) = 0,
                opt Long("y") => y: parse(u32) = 0,
                opt Long("width") | Short('w') => width: parse_req(u32, "missing --width"),
                opt Long("height") | Short('h') => height: parse_req(u32, "missing --height"),
                opt Long("quality") | Short('q') => quality: parse(u8) = 85,
            );
            let out = crop_image_bytes(&read_input_bytes(&src)?, &dst, x, y, width, height, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "convert" => {
            crate::parse_cli!(&args[1..], "img convert", help: HELP_TEXT,
                pos src: req("missing input file"),
                opt Short('o') | Long("output") => dst: req("missing -o <out>"),
                opt Long("quality") | Short('q') => quality: parse(u8) = 85,
            );
            let out = convert_image_bytes(&read_input_bytes(&src)?, &dst, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "rotate" => {
            crate::parse_cli!(&args[1..], "img rotate", help: HELP_TEXT,
                pos src: req("missing input file"),
                opt Short('o') | Long("output") => dst: req("missing -o <out>"),
                opt Long("angle") => angle: parse(u32) = 90,
                opt Long("quality") | Short('q') => quality: parse(u8) = 85,
            );
            let out = rotate_image_bytes(&read_input_bytes(&src)?, &dst, angle, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "to-pdf" | "img2pdf" => run_img2pdf(&args[1..]),
        "qr" => run_qr(&args[1..]),
        "scan" | "zbarimg" => run_zbarimg(&args[1..]),
        other => Err(format!("img: unknown subcommand '{other}'")),
    }
}

pub fn run_img2pdf(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "img2pdf", help: "Usage: img2pdf <img1> <img2>... -o <out.pdf>\n",
        pos inputs: multi("missing input files"),
        opt Short('o') | Long("output") => output: req("missing -o <output>"),
    );
    images_to_pdf_to_path(&inputs, &output)?;
    Ok(0)
}

pub fn run_qr(args: &[String]) -> Result<i32, String> {
    if args.first().map(|s| s.as_str()) == Some("decode") {
        return run_zbarimg(&args[1..]);
    }
    let rest = if args.first().map(|s| s.as_str()) == Some("encode") {
        &args[1..]
    } else {
        args
    };
    crate::parse_cli!(rest, "qr", help: "Usage: qr [encode] <text> [-o <out.svg|out.png>] [--size 256]\n       qr decode <img_file> [--raw] [--json]\n",
        pos payload: req("missing text payload to encode"),
        opt Short('o') | Long("output") => out_path: opt,
        opt Long("size") => size: parse(u32) = 256,
    );
    match out_path.as_deref() {
        Some(p) if p.to_ascii_lowercase().ends_with(".png") => {
            write_bytes_output(Some(p), &generate_qr_png(&payload, size)?)?;
        }
        other => {
            write_text_output(other, &generate_qr_svg(&payload, size)?)?;
        }
    }
    Ok(0)
}

pub fn run_qrencode(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "qrencode", help: "Usage: qrencode -o <out.png|out.svg> [-t PNG|SVG] [-s <module_size>] [<text>]\n",
        pos payload: opt,
        opt Short('o') | Long("output") => out_path: opt,
        opt Short('t') | Long("type") => fmt: lower = "png",
        opt Short('s') | Long("size") => module_size: parse(u32) = 6,
        opt Short('m') | Long("margin") => _margin: opt,
        opt Short('l') | Long("level") => _level: opt,
        opt Short('d') | Long("dpi") => _dpi: opt,
    );
    let text = match payload {
        Some(t) => t,
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("qrencode: read stdin: {e}"))?;
            buf.trim_end_matches(['\r', '\n']).to_string()
        }
    };
    if text.is_empty() {
        return Err("qrencode: missing text payload".to_string());
    }
    let dim = module_size.saturating_mul(40).clamp(128, 2048);
    let want_svg = fmt == "svg"
        || out_path
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(".svg"));
    if want_svg {
        write_text_output(out_path.as_deref(), &generate_qr_svg(&text, dim)?)?;
    } else {
        write_bytes_output(out_path.as_deref(), &generate_qr_png(&text, dim)?)?;
    }
    Ok(0)
}

pub fn run_zbarimg(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "zbarimg", help: "Usage: zbarimg [-q|--quiet] [--raw] [--json] <image>...\n",
        pos inputs: multi("missing input image file(s)"),
        flag Short('q') | Long("quiet") => quiet,
        flag Long("raw") => raw,
        flag Long("json") => json,
        flag Long("nodisplay") | Short('d') | Long("display") | Short('1') | Long("oneshot") => _ignored,
        opt Short('S') | Long("set") => _set: multi,
    );
    let _ = quiet;
    let mut all_results: Vec<BarcodeResult> = Vec::new();
    for path in &inputs {
        let bytes = read_input_bytes(path)?;
        let decoded = decode_barcodes_from_bytes(&bytes)?;
        all_results.extend(decoded);
    }

    if json {
        write_json_output(None, &all_results)?;
        return Ok(if all_results.is_empty() { 4 } else { 0 });
    }

    if all_results.is_empty() {
        return Ok(4);
    }

    let mut out = String::new();
    for item in &all_results {
        if raw {
            out.push_str(&item.text);
            out.push('\n');
        } else {
            out.push_str(&item.format);
            out.push(':');
            out.push_str(&item.text);
            out.push('\n');
        }
    }
    write_text_output(None, &out)?;
    Ok(0)
}
