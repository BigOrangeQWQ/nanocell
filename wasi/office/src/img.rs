use std::io::Cursor;

use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageFormat};
use lexopt::prelude::*;
use lopdf::{Document, Object, dictionary};
use qrcode::QrCode;
use qrcode::render::svg as qr_svg;
use serde::Serialize;

use crate::util::{
    add_flate_image_xobject, add_pdf_page, finalize_pdf_document, read_all_inputs,
    read_input_bytes, write_bytes_output, write_json_output, write_text_output,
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

pub fn inspect_image(bytes: &[u8]) -> Result<ImageInfo, String> {
    let fmt = image::guess_format(bytes).map_err(|e| format!("unrecognized image format: {e}"))?;
    let img = image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let (w, h) = img.dimensions();
    Ok(ImageInfo {
        format: format_name(fmt).to_string(),
        width: w,
        height: h,
        color_type: format!("{:?}", img.color()),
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

/// Combine one or more images (PNG/JPEG/WebP/BMP/GIF) into a multi-page PDF (one page per image).
pub fn images_to_pdf_bytes(images: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if images.is_empty() {
        return Err("img2pdf: at least one input image is required".to_string());
    }
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut page_ids = Vec::with_capacity(images.len());

    for img_bytes in images {
        let decoded = image::load_from_memory(img_bytes)
            .map_err(|e| format!("img2pdf: failed to decode image: {e}"))?;
        let rgb = decoded.to_rgb8();
        let (w, h) = rgb.dimensions();
        let img_id = add_flate_image_xobject(&mut doc, w, h, b"DeviceRGB", rgb.as_raw(), None)?;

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
        page_ids.push(add_pdf_page(
            &mut doc,
            pages_id,
            page_w as f64,
            page_h as f64,
            resources,
            ops.into_bytes(),
        ));
    }

    finalize_pdf_document(&mut doc, pages_id, page_ids, None, false, false)
}

const HELP_TEXT: &str = "Usage: img <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info    <file> [--json]\n\
         \x20 resize  <in> -o <out> [--width W] [--height H] [--exact] [--quality 85]\n\
         \x20 crop    <in> -o <out> --x X --y Y --width W --height H [--quality 85]\n\
         \x20 convert <in> -o <out.png|jpg|webp|bmp> [--quality 85]\n\
         \x20 rotate  <in> -o <out> --angle <90|180|270> [--quality 85]\n\
         \x20 to-pdf  <img1> <img2>... -o <out.pdf>\n\
         \x20 qr      <text> -o <out.svg|out.png> [--size 256]\n\n\
         Aliases: img2pdf <img1>... -o <out.pdf>, qr <text> -o <out.svg|out.png>\n";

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
            let info = inspect_image(&read_input_bytes(&path)?)?;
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
        other => Err(format!("img: unknown subcommand '{other}'")),
    }
}

pub fn run_img2pdf(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "img2pdf", help: "Usage: img2pdf <img1> <img2>... -o <out.pdf>\n",
        pos inputs: multi("missing input files"),
        opt Short('o') | Long("output") => output: req("missing -o <output>"),
    );
    let pdf = images_to_pdf_bytes(&read_all_inputs(&inputs)?)?;
    write_bytes_output(Some(&output), &pdf)?;
    Ok(0)
}

pub fn run_qr(args: &[String]) -> Result<i32, String> {
    let rest = if args.first().map(|s| s.as_str()) == Some("encode") {
        &args[1..]
    } else {
        args
    };
    crate::parse_cli!(rest, "qr", help: "Usage: qr <text> [-o <out.svg|out.png>] [--size 256]\n",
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
