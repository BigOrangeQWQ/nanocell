use std::fs;
use std::path::Path;
use std::sync::Arc;

use resvg::tiny_skia::{Color, Pixmap, Transform};
use resvg::usvg::{self, fontdb};

const MAX_RASTER_DIM: u32 = 8192;

#[derive(Debug, Clone)]
pub struct SvgRasterOptions {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub zoom: Option<f32>,
    pub dpi: f32,
    pub background: Option<String>,
    pub keep_aspect_ratio: bool,
    pub font_paths: Vec<String>,
}

impl Default for SvgRasterOptions {
    fn default() -> Self {
        Self {
            width: None,
            height: None,
            zoom: None,
            dpi: 96.0,
            background: None,
            keep_aspect_ratio: true,
            font_paths: Vec::new(),
        }
    }
}

pub fn parse_css_color(spec: &str) -> Result<Option<Color>, String> {
    let s = spec.trim().to_ascii_lowercase();
    if s.is_empty() || s == "none" || s == "transparent" {
        return Ok(None);
    }
    let named = match s.as_str() {
        "white" => Some((255u8, 255, 255, 255)),
        "black" => Some((0, 0, 0, 255)),
        "red" => Some((255, 0, 0, 255)),
        "green" => Some((0, 128, 0, 255)),
        "blue" => Some((0, 0, 255, 255)),
        "gray" | "grey" => Some((128, 128, 128, 255)),
        "yellow" => Some((255, 255, 0, 255)),
        "cyan" => Some((0, 255, 255, 255)),
        "magenta" => Some((255, 0, 255, 255)),
        _ => None,
    };
    if let Some((r, g, b, a)) = named {
        return Ok(Some(Color::from_rgba8(r, g, b, a)));
    }
    if let Some(hex) = s.strip_prefix('#') {
        let parse_hex = |h: &str| u8::from_str_radix(h, 16).map_err(|_| format!("invalid color '{spec}'"));
        let (r, g, b, a) = match hex.len() {
            3 => {
                let r = parse_hex(&hex[0..1])? * 17;
                let g = parse_hex(&hex[1..2])? * 17;
                let b = parse_hex(&hex[2..3])? * 17;
                (r, g, b, 255)
            }
            4 => {
                let r = parse_hex(&hex[0..1])? * 17;
                let g = parse_hex(&hex[1..2])? * 17;
                let b = parse_hex(&hex[2..3])? * 17;
                let a = parse_hex(&hex[3..4])? * 17;
                (r, g, b, a)
            }
            6 => (
                parse_hex(&hex[0..2])?,
                parse_hex(&hex[2..4])?,
                parse_hex(&hex[4..6])?,
                255,
            ),
            8 => (
                parse_hex(&hex[0..2])?,
                parse_hex(&hex[2..4])?,
                parse_hex(&hex[4..6])?,
                parse_hex(&hex[6..8])?,
            ),
            _ => return Err(format!("invalid hex color '{spec}'")),
        };
        return Ok(Some(Color::from_rgba8(r, g, b, a)));
    }
    if let Some(inner) = s.strip_prefix("rgb(").and_then(|v| v.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
        if parts.len() == 3 {
            let r: u8 = parts[0].parse().map_err(|_| format!("invalid color '{spec}'"))?;
            let g: u8 = parts[1].parse().map_err(|_| format!("invalid color '{spec}'"))?;
            let b: u8 = parts[2].parse().map_err(|_| format!("invalid color '{spec}'"))?;
            return Ok(Some(Color::from_rgba8(r, g, b, 255)));
        }
    }
    Err(format!("unsupported color '{spec}' (use transparent, white, black, #RRGGBB, or rgb(r,g,b))"))
}

const MAX_FONT_DIR_DEPTH: usize = 16;

fn load_fonts_from_path(db: &mut fontdb::Database, path: &Path) -> Result<(), String> {
    load_fonts_from_path_depth(db, path, 0)
}

fn load_fonts_from_path_depth(
    db: &mut fontdb::Database,
    path: &Path,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_FONT_DIR_DEPTH {
        return Ok(());
    }
    let meta = if depth == 0 {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .map_err(|e| format!("font path '{}': {e}", path.display()))?;
    if depth > 0 && meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        let data = fs::read(path).map_err(|e| format!("read font '{}': {e}", path.display()))?;
        db.load_font_data(data);
        return Ok(());
    }
    if meta.is_dir() {
        let entries = fs::read_dir(path).map_err(|e| format!("read font dir '{}': {e}", path.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(child_meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if child_meta.file_type().is_symlink() {
                continue;
            }
            if child_meta.is_dir() {
                load_fonts_from_path_depth(db, &p, depth + 1)?;
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                let lower = ext.to_ascii_lowercase();
                if matches!(lower.as_str(), "ttf" | "otf" | "ttc" | "otc") {
                    if let Ok(data) = fs::read(&p) {
                        db.load_font_data(data);
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn build_fontdb(font_paths: &[String]) -> Result<Arc<fontdb::Database>, String> {
    let mut db = fontdb::Database::new();
    // Load user-supplied VFS fonts first so custom/CJK fonts take priority over fallbacks.
    for fp in font_paths {
        load_fonts_from_path(&mut db, Path::new(fp))?;
    }
    db.load_font_source(fontdb::Source::Binary(Arc::new(dejavu::sans::regular())));
    db.load_font_source(fontdb::Source::Binary(Arc::new(dejavu::sans_mono::regular())));
    db.set_sans_serif_family("DejaVu Sans");
    db.set_serif_family("DejaVu Sans");
    db.set_monospace_family("DejaVu Sans Mono");
    Ok(Arc::new(db))
}

/// Rasterize raw SVG/SVGZ bytes into PNG bytes with bundled DejaVu fonts + optional VFS fonts.
pub fn rasterize_svg_to_png(svg_bytes: &[u8], opts: &SvgRasterOptions) -> Result<Vec<u8>, String> {
    let fontdb = build_fontdb(&opts.font_paths)?;
    let font_resolver = usvg::FontdbResolver::new(move || fontdb);
    let resolvers = usvg::Resolvers {
        font: &font_resolver,
        ..usvg::Resolvers::default()
    };
    let mut uopt = usvg::Options::default();
    uopt.dpi = if opts.dpi > 0.0 { opts.dpi } else { 96.0 };
    uopt.font_family = "DejaVu Sans".to_string();

    let tree = usvg::Tree::from_data(svg_bytes, &uopt, &resolvers)
        .map_err(|e| format!("SVG parse failed: {e}"))?;

    let src_size = tree.size();
    let src_w = src_size.width().max(1.0);
    let src_h = src_size.height().max(1.0);

    let (sx, sy) = match (opts.width, opts.height, opts.zoom) {
        (Some(w), Some(h), _) => {
            if opts.keep_aspect_ratio {
                let s = (w as f32 / src_w).min(h as f32 / src_h);
                (s, s)
            } else {
                (w as f32 / src_w, h as f32 / src_h)
            }
        }
        (Some(w), None, _) => {
            let s = w as f32 / src_w;
            (s, s)
        }
        (None, Some(h), _) => {
            let s = h as f32 / src_h;
            (s, s)
        }
        (None, None, Some(z)) => {
            if !z.is_finite() || z <= 0.0 {
                return Err(format!("invalid zoom factor: {z}"));
            }
            (z, z)
        }
        (None, None, None) => {
            let s = (uopt.dpi / 96.0).max(0.05);
            (s, s)
        }
    };

    let out_w = (src_w * sx).ceil().max(1.0) as u32;
    let out_h = (src_h * sy).ceil().max(1.0) as u32;
    if out_w > MAX_RASTER_DIM || out_h > MAX_RASTER_DIM {
        return Err(format!(
            "output image dimensions {out_w}x{out_h} exceed maximum {MAX_RASTER_DIM}x{MAX_RASTER_DIM}"
        ));
    }

    let mut pixmap = Pixmap::new(out_w, out_h)
        .ok_or_else(|| format!("failed to allocate {out_w}x{out_h} pixmap"))?;

    if let Some(bg) = opts.background.as_deref() {
        if let Some(color) = parse_css_color(bg)? {
            pixmap.fill(color);
        }
    }

    let transform = Transform::from_scale(sx, sy);
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    pixmap
        .encode_png()
        .map_err(|e| format!("PNG encode failed: {e}"))
}
