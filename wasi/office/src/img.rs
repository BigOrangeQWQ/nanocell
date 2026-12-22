use std::io::{Cursor, Write};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageFormat};
use lexopt::prelude::*;
use lopdf::{Dictionary, Document, Object, Stream};
use qrcode::QrCode;
use qrcode::render::svg as qr_svg;
use serde::Serialize;

use crate::util::{
    lexopt_next_str, lexopt_val_str, read_input_bytes, write_bytes_output, write_text_output,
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

pub fn resize_image_bytes(
    bytes: &[u8],
    out_path: &str,
    width: Option<u32>,
    height: Option<u32>,
    exact: bool,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let (ow, oh) = img.dimensions();
    let resized = match (width, height, exact) {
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
    };
    let fmt = infer_output_format(out_path)?;
    encode_image(&resized, fmt, quality)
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
    let mut img =
        image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let cropped = img.crop(x, y, w, h);
    let fmt = infer_output_format(out_path)?;
    encode_image(&cropped, fmt, quality)
}

pub fn convert_image_bytes(bytes: &[u8], out_path: &str, quality: u8) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let fmt = infer_output_format(out_path)?;
    encode_image(&img, fmt, quality)
}

pub fn rotate_image_bytes(
    bytes: &[u8],
    out_path: &str,
    angle: u32,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("failed to decode image: {e}"))?;
    let rotated = match angle % 360 {
        90 => img.rotate90(),
        180 => img.rotate180(),
        270 => img.rotate270(),
        0 => img,
        other => return Err(format!("invalid rotation angle {other} (expected 90, 180, or 270)")),
    };
    let fmt = infer_output_format(out_path)?;
    encode_image(&rotated, fmt, quality)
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

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(rgb.as_raw()).map_err(|e| e.to_string())?;
        let compressed = enc.finish().map_err(|e| e.to_string())?;

        let mut xdict = Dictionary::new();
        xdict.set("Type", Object::Name(b"XObject".to_vec()));
        xdict.set("Subtype", Object::Name(b"Image".to_vec()));
        xdict.set("Width", Object::Integer(w as i64));
        xdict.set("Height", Object::Integer(h as i64));
        xdict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
        xdict.set("BitsPerComponent", Object::Integer(8));
        xdict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
        let img_id = doc.add_object(Object::Stream(Stream::new(xdict, compressed)));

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
        let content_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), ops.into_bytes())));

        let mut xobjs = Dictionary::new();
        xobjs.set("Im0", Object::Reference(img_id));
        let mut resources = Dictionary::new();
        resources.set("XObject", Object::Dictionary(xobjs));

        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));
        page.set(
            "MediaBox",
            Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Real(page_w as f64),
                Object::Real(page_h as f64),
            ]),
        );
        page.set("Resources", Object::Dictionary(resources));
        page.set("Contents", Object::Reference(content_id));
        let pid = doc.add_object(Object::Dictionary(page));
        page_ids.push(Object::Reference(pid));
    }

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(page_ids.clone()));
    pages.set("Count", Object::Integer(page_ids.len() as i64));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set("Root", Object::Reference(cat_id));

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| format!("img2pdf: serialize failed: {e}"))?;
    Ok(out)
}

pub fn print_help() {
    let _ = write_text_output(
        None,
        "Usage: img <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info    <file> [--json]\n\
         \x20 resize  <in> -o <out> [--width W] [--height H] [--exact] [--quality 85]\n\
         \x20 crop    <in> -o <out> --x X --y Y --width W --height H [--quality 85]\n\
         \x20 convert <in> -o <out.png|jpg|webp|bmp> [--quality 85]\n\
         \x20 rotate  <in> -o <out> --angle <90|180|270> [--quality 85]\n\
         \x20 to-pdf  <img1> <img2>... -o <out.pdf>\n\
         \x20 qr      <text> -o <out.svg|out.png> [--size 256]\n\n\
         Aliases: img2pdf <img1>... -o <out.pdf>, qr <text> -o <out.svg|out.png>\n",
    );
}

pub fn run_img(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => {
            let mut file = None;
            let mut json = false;
            let mut parser = lexopt::Parser::from_args(&args[1..]);
            while let Some(arg) = parser.next().map_err(|e| format!("img info: {e}"))? {
                match arg {
                    Short('h') | Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Long("json") => json = true,
                    Value(val) => file = Some(lexopt_val_str(val)?),
                    other => return Err(format!("img info: {}", other.unexpected())),
                }
            }
            let path = file.ok_or_else(|| "img info: missing input file".to_string())?;
            let bytes = read_input_bytes(&path)?;
            let info = inspect_image(&bytes)?;
            if json {
                write_text_output(
                    None,
                    &format!("{}\n", serde_json::to_string_pretty(&info).unwrap()),
                )?;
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
            let mut src = None;
            let mut dst = None;
            let mut w = None;
            let mut h = None;
            let mut exact = false;
            let mut quality = 85u8;
            let mut parser = lexopt::Parser::from_args(&args[1..]);
            while let Some(arg) = parser.next().map_err(|e| format!("img resize: {e}"))? {
                match arg {
                    Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Short('o') | Long("output") => dst = Some(lexopt_next_str(&mut parser)?),
                    Long("width") | Short('w') => {
                        w = Some(
                            lexopt_next_str(&mut parser)?
                                .parse()
                                .map_err(|_| "invalid --width")?,
                        );
                    }
                    Long("height") | Short('h') => {
                        h = Some(
                            lexopt_next_str(&mut parser)?
                                .parse()
                                .map_err(|_| "invalid --height")?,
                        );
                    }
                    Long("exact") => exact = true,
                    Long("quality") | Short('q') => {
                        quality = lexopt_next_str(&mut parser)?
                            .parse()
                            .map_err(|_| "invalid --quality")?;
                    }
                    Value(val) => src = Some(lexopt_val_str(val)?),
                    other => return Err(format!("img resize: {}", other.unexpected())),
                }
            }
            let src = src.ok_or_else(|| "img resize: missing input file".to_string())?;
            let dst = dst.ok_or_else(|| "img resize: missing -o <out>".to_string())?;
            let bytes = read_input_bytes(&src)?;
            let out = resize_image_bytes(&bytes, &dst, w, h, exact, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "crop" => {
            let mut src = None;
            let mut dst = None;
            let mut x = 0u32;
            let mut y = 0u32;
            let mut w = None;
            let mut h = None;
            let mut quality = 85u8;
            let mut parser = lexopt::Parser::from_args(&args[1..]);
            while let Some(arg) = parser.next().map_err(|e| format!("img crop: {e}"))? {
                match arg {
                    Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Short('o') | Long("output") => dst = Some(lexopt_next_str(&mut parser)?),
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
                    Long("width") | Short('w') => {
                        w = Some(
                            lexopt_next_str(&mut parser)?
                                .parse()
                                .map_err(|_| "invalid --width")?,
                        );
                    }
                    Long("height") | Short('h') => {
                        h = Some(
                            lexopt_next_str(&mut parser)?
                                .parse()
                                .map_err(|_| "invalid --height")?,
                        );
                    }
                    Long("quality") | Short('q') => {
                        quality = lexopt_next_str(&mut parser)?
                            .parse()
                            .map_err(|_| "invalid --quality")?;
                    }
                    Value(val) => src = Some(lexopt_val_str(val)?),
                    other => return Err(format!("img crop: {}", other.unexpected())),
                }
            }
            let src = src.ok_or_else(|| "img crop: missing input file".to_string())?;
            let dst = dst.ok_or_else(|| "img crop: missing -o <out>".to_string())?;
            let w = w.ok_or_else(|| "img crop: missing --width".to_string())?;
            let h = h.ok_or_else(|| "img crop: missing --height".to_string())?;
            let bytes = read_input_bytes(&src)?;
            let out = crop_image_bytes(&bytes, &dst, x, y, w, h, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "convert" => {
            let mut src = None;
            let mut dst = None;
            let mut quality = 85u8;
            let mut parser = lexopt::Parser::from_args(&args[1..]);
            while let Some(arg) = parser.next().map_err(|e| format!("img convert: {e}"))? {
                match arg {
                    Short('h') | Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Short('o') | Long("output") => dst = Some(lexopt_next_str(&mut parser)?),
                    Long("quality") | Short('q') => {
                        quality = lexopt_next_str(&mut parser)?
                            .parse()
                            .map_err(|_| "invalid --quality")?;
                    }
                    Value(val) => src = Some(lexopt_val_str(val)?),
                    other => return Err(format!("img convert: {}", other.unexpected())),
                }
            }
            let src = src.ok_or_else(|| "img convert: missing input file".to_string())?;
            let dst = dst.ok_or_else(|| "img convert: missing -o <out>".to_string())?;
            let bytes = read_input_bytes(&src)?;
            let out = convert_image_bytes(&bytes, &dst, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "rotate" => {
            let mut src = None;
            let mut dst = None;
            let mut angle = 90u32;
            let mut quality = 85u8;
            let mut parser = lexopt::Parser::from_args(&args[1..]);
            while let Some(arg) = parser.next().map_err(|e| format!("img rotate: {e}"))? {
                match arg {
                    Short('h') | Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Short('o') | Long("output") => dst = Some(lexopt_next_str(&mut parser)?),
                    Long("angle") => {
                        angle = lexopt_next_str(&mut parser)?
                            .parse()
                            .map_err(|_| "invalid --angle")?;
                    }
                    Long("quality") | Short('q') => {
                        quality = lexopt_next_str(&mut parser)?
                            .parse()
                            .map_err(|_| "invalid --quality")?;
                    }
                    Value(val) => src = Some(lexopt_val_str(val)?),
                    other => return Err(format!("img rotate: {}", other.unexpected())),
                }
            }
            let src = src.ok_or_else(|| "img rotate: missing input file".to_string())?;
            let dst = dst.ok_or_else(|| "img rotate: missing -o <out>".to_string())?;
            let bytes = read_input_bytes(&src)?;
            let out = rotate_image_bytes(&bytes, &dst, angle, quality)?;
            write_bytes_output(Some(&dst), &out)?;
            Ok(0)
        }
        "to-pdf" | "img2pdf" => run_img2pdf(&args[1..]),
        "qr" => run_qr(&args[1..]),
        other => Err(format!("img: unknown subcommand '{other}'")),
    }
}

pub fn run_img2pdf(args: &[String]) -> Result<i32, String> {
    let mut inputs = Vec::new();
    let mut out_path = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("img2pdf: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: img2pdf <img1> <img2>... -o <out.pdf>\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => inputs.push(lexopt_val_str(val)?),
            other => return Err(format!("img2pdf: {}", other.unexpected())),
        }
    }
    let dst = out_path.ok_or_else(|| "img2pdf: missing -o <out.pdf>".to_string())?;
    let mut raw = Vec::with_capacity(inputs.len());
    for p in &inputs {
        raw.push(read_input_bytes(p)?);
    }
    let pdf = images_to_pdf_bytes(&raw)?;
    write_bytes_output(Some(&dst), &pdf)?;
    Ok(0)
}

pub fn run_qr(args: &[String]) -> Result<i32, String> {
    let rest = if args.first().map(|s| s.as_str()) == Some("encode") {
        &args[1..]
    } else {
        args
    };
    let mut text: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut size: u32 = 256;
    let mut parser = lexopt::Parser::from_args(rest);
    while let Some(arg) = parser.next().map_err(|e| format!("qr: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, "Usage: qr <text> [-o <out.svg|out.png>] [--size 256]\n")?;
                return Ok(0);
            }
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("size") => {
                size = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --size")?;
            }
            Value(val) => text = Some(lexopt_val_str(val)?),
            other => return Err(format!("qr: {}", other.unexpected())),
        }
    }
    let payload = text.ok_or_else(|| "qr: missing text payload to encode".to_string())?;
    match out_path.as_deref() {
        Some(p) if p.to_ascii_lowercase().ends_with(".png") => {
            let png = generate_qr_png(&payload, size)?;
            write_bytes_output(Some(p), &png)?;
        }
        other => {
            let svg = generate_qr_svg(&payload, size)?;
            write_text_output(other, &svg)?;
        }
    }
    Ok(0)
}
