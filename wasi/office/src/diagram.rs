use std::io::{self, Read};

use graphviz_pure::{GlobalAttrs, LayoutOptions};
use lexopt::prelude::*;
use mermaid_rs_renderer::{RenderOptions, Theme, render_with_options};

use crate::svg_raster::{SvgRasterOptions, rasterize_svg_to_png};
use crate::util::{read_input_bytes, write_bytes_output, write_text_output};

fn read_text_source(path: Option<&str>) -> Result<String, String> {
    match path {
        None | Some("-") => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("read stdin: {e}"))?;
            Ok(buf)
        }
        Some(p) => {
            let bytes = read_input_bytes(p)?;
            String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in '{p}': {e}"))
        }
    }
}

pub fn render_mermaid_to_svg(
    source: &str,
    theme_name: Option<&str>,
    background: Option<&str>,
) -> Result<String, String> {
    let mut theme = match theme_name.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("modern") => Theme::modern(),
        Some("default") => Theme::mermaid_default(),
        Some(other) => Theme::from_name(other).ok_or_else(|| {
            format!(
                "unknown Mermaid theme '{other}' (expected: default, modern, dark, forest, neutral)"
            )
        })?,
    };
    if let Some(bg) = background {
        let trimmed = bg.trim();
        if !trimmed.is_empty() {
            theme.background = trimmed.to_string();
        }
    }
    let opts = RenderOptions {
        theme,
        ..RenderOptions::default()
    };
    render_with_options(source, opts).map_err(|e| format!("mermaid render failed: {e}"))
}

pub fn render_mermaid_to_bytes(
    source: &str,
    want_png: bool,
    theme_name: Option<&str>,
    background: Option<&str>,
    width: Option<u32>,
    height: Option<u32>,
    scale: Option<f32>,
    font_paths: &[String],
) -> Result<Vec<u8>, String> {
    let svg = render_mermaid_to_svg(source, theme_name, background)?;
    if !want_png {
        return Ok(svg.into_bytes());
    }
    let bg = match background {
        Some(b) => Some(b.to_string()),
        None => match theme_name.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("dark") => Some("#1e1e1e".to_string()),
            _ => Some("white".to_string()),
        },
    };
    let raster_opts = SvgRasterOptions {
        width,
        height,
        zoom: scale,
        dpi: 96.0,
        background: bg,
        keep_aspect_ratio: true,
        font_paths: font_paths.to_vec(),
    };
    rasterize_svg_to_png(svg.as_bytes(), &raster_opts)
}

const MMDC_HELP: &str = "Usage: mmdc [options] [-i <input.mmd>] [-o <output.svg|output.png>]\n\n\
    Options:\n\
    \x20 -i, --input <file>            Input Mermaid file (default: stdin)\n\
    \x20 -o, --output <file>           Output SVG or PNG file (default: stdout)\n\
    \x20 -e, --outputFormat <svg|png>  Explicit output format (inferred from -o extension)\n\
    \x20 -t, --theme <name>            Theme: modern, default, dark, forest, neutral\n\
    \x20 -b, --backgroundColor <color> Background color (white, transparent, #RRGGBB)\n\
    \x20 -w, --width <px>              PNG output width in pixels\n\
    \x20 -H, --height <px>             PNG output height in pixels\n\
    \x20 -s, --scale <factor>          PNG scale/zoom factor (e.g. 2)\n\
    \x20 --font-path <path>            Extra VFS font file or directory for PNG rendering\n\
    \x20 -q, --quiet                   Suppress non-error output\n\n\
    Aliases: mmdc, mmdr, mermaid\n";

pub fn run_mmdc(args: &[String]) -> Result<i32, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut format: Option<String> = None;
    let mut theme: Option<String> = None;
    let mut background: Option<String> = None;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut scale: Option<f32> = None;
    let mut font_paths: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("mmdc: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                write_text_output(None, MMDC_HELP)?;
                return Ok(0);
            }
            Short('V') | Long("version") => {
                write_text_output(None, "mmdc (nanocell mermaid-rs-renderer) 0.3\n")?;
                return Ok(0);
            }
            Short('i') | Long("input") => {
                input = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('o') | Long("output") => {
                output = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('e') | Long("outputFormat") | Long("format") => {
                format = Some(crate::util::lexopt_next_str(&mut parser)?.to_ascii_lowercase());
            }
            Short('t') | Long("theme") => {
                theme = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('b') | Long("backgroundColor") | Long("background") => {
                background = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('w') | Long("width") => {
                width = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --width")?);
            }
            Short('H') | Long("height") => {
                height = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --height")?);
            }
            Short('s') | Long("scale") => {
                scale = Some(crate::util::lexopt_next_parse(&mut parser, "invalid --scale")?);
            }
            Long("font-path") => {
                font_paths.push(crate::util::lexopt_next_str(&mut parser)?);
            }
            // Drop-in compatibility flags accepted by official `@mermaid-js/mermaid-cli`
            Short('q') | Long("quiet") | Long("svgId") => {}
            Short('c')
            | Long("configFile")
            | Short('C')
            | Long("cssFile")
            | Short('p')
            | Long("puppeteerConfigFile")
            | Short('f')
            | Long("pdfFit") => {
                if !matches!(arg, Short('f') | Long("pdfFit")) {
                    let _ = crate::util::lexopt_next_str(&mut parser)?;
                }
            }
            Value(v) => {
                let s = crate::util::lexopt_val_str(v)?;
                if input.is_none() {
                    input = Some(s);
                } else if output.is_none() {
                    output = Some(s);
                } else {
                    return Err(format!("mmdc: unexpected positional argument '{s}'"));
                }
            }
            other => return Err(format!("mmdc: {}", other.unexpected())),
        }
    }

    let want_png = match format.as_deref() {
        Some("png") => true,
        Some("svg") => false,
        Some(other) => {
            return Err(format!(
                "mmdc: unsupported output format '{other}' (expected svg or png)"
            ));
        }
        None => output
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(".png")),
    };

    let source = read_text_source(input.as_deref())?;
    let bytes = render_mermaid_to_bytes(
        &source,
        want_png,
        theme.as_deref(),
        background.as_deref(),
        width,
        height,
        scale,
        &font_paths,
    )?;
    let dst = match output.as_deref() {
        None | Some("-") => None,
        Some(p) => Some(p),
    };
    write_bytes_output(dst, &bytes)?;
    Ok(0)
}

pub fn render_dot_to_text(
    source: &str,
    engine: &str,
    format: &str,
    globals: &GlobalAttrs,
) -> Result<String, String> {
    let rendered = graphviz_pure::render_dot_all_with_options(
        source,
        engine,
        format,
        globals,
        LayoutOptions::default(),
    )
    .map_err(|e| format!("graphviz ({engine}) failed: {e}"))?;
    let outputs = rendered.into_output();
    if outputs.is_empty() {
        return Err("graphviz: input contained no graphs".to_string());
    }
    Ok(outputs.join("\n"))
}

pub fn render_dot_to_bytes(
    source: &str,
    engine: &str,
    format: &str,
    globals: &GlobalAttrs,
    dpi_override: Option<f32>,
    font_paths: &[String],
) -> Result<Vec<u8>, String> {
    if format.eq_ignore_ascii_case("png") {
        let svg = render_dot_to_text(source, engine, "svg", globals)?;
        let dpi = dpi_override
            .or_else(|| {
                globals
                    .graph
                    .get("dpi")
                    .and_then(|v| v.parse::<f32>().ok())
            })
            .unwrap_or(96.0);
        let bg = globals
            .graph
            .get("bgcolor")
            .cloned()
            .or_else(|| Some("white".to_string()));
        let raster_opts = SvgRasterOptions {
            dpi,
            background: bg,
            font_paths: font_paths.to_vec(),
            ..Default::default()
        };
        return rasterize_svg_to_png(svg.as_bytes(), &raster_opts);
    }
    Ok(render_dot_to_text(source, engine, format, globals)?.into_bytes())
}

const DOT_HELP: &str = "Usage: dot [options] [<input.dot>]\n\n\
    Options:\n\
    \x20 -T<format>            Output format: svg (default), png, json, json0, dot, plain, svg_inline\n\
    \x20 -K<engine>            Layout engine: dot, neato, fdp, sfdp, twopi, circo, osage, patchwork\n\
    \x20 -o <file>             Write output to file (default: stdout)\n\
    \x20 -O                    Auto-name output as <input>.<format>\n\
    \x20 -G<name>=<val>        Set default graph attribute (e.g. -Gdpi=150 -Grankdir=LR)\n\
    \x20 -N<name>=<val>        Set default node attribute (e.g. -Nshape=box)\n\
    \x20 -E<name>=<val>        Set default edge attribute\n\
    \x20 --font-path <path>    Extra VFS font file or directory for -Tpng\n\n\
    Engine aliases: dot, neato, fdp, sfdp, twopi, circo\n";

fn parse_attr_kv(spec: &str) -> (String, String) {
    match spec.split_once('=') {
        Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
        None => (spec.trim().to_string(), "true".to_string()),
    }
}

pub fn run_dot(default_engine: &str, args: &[String]) -> Result<i32, String> {
    let mut engine = default_engine.to_string();
    let mut format: Option<String> = None;
    let mut output: Option<String> = None;
    let mut auto_output = false;
    let mut input: Option<String> = None;
    let mut globals = GlobalAttrs::default();
    let mut font_paths: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| format!("{default_engine}: {e}"))? {
        match arg {
            Short('?') | Short('h') | Long("help") => {
                write_text_output(None, DOT_HELP)?;
                return Ok(0);
            }
            Short('V') | Long("version") => {
                write_text_output(None, "dot (nanocell graphviz-pure) 16.1.0\n")?;
                return Ok(0);
            }
            Short('T') => {
                format = Some(crate::util::lexopt_next_str(&mut parser)?.to_ascii_lowercase());
            }
            Short('K') => {
                engine = crate::util::lexopt_next_str(&mut parser)?.to_ascii_lowercase();
            }
            Short('o') => {
                output = Some(crate::util::lexopt_next_str(&mut parser)?);
            }
            Short('O') => {
                auto_output = true;
            }
            Short('G') => {
                let (k, v) = parse_attr_kv(&crate::util::lexopt_next_str(&mut parser)?);
                globals.graph.insert(k, v);
            }
            Short('N') => {
                let (k, v) = parse_attr_kv(&crate::util::lexopt_next_str(&mut parser)?);
                globals.node.insert(k, v);
            }
            Short('E') => {
                let (k, v) = parse_attr_kv(&crate::util::lexopt_next_str(&mut parser)?);
                globals.edge.insert(k, v);
            }
            Short('v') => {}
            Long("font-path") => {
                font_paths.push(crate::util::lexopt_next_str(&mut parser)?);
            }
            Value(v) => {
                input = Some(crate::util::lexopt_val_str(v)?);
            }
            other => return Err(format!("{default_engine}: {}", other.unexpected())),
        }
    }

    let fmt = format.unwrap_or_else(|| {
        if output
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(".png"))
        {
            "png".to_string()
        } else {
            "svg".to_string()
        }
    });

    let effective_output = if output.is_some() {
        output
    } else if auto_output {
        input.as_ref().map(|p| format!("{p}.{fmt}"))
    } else {
        None
    };

    let source = read_text_source(input.as_deref())?;
    let bytes = render_dot_to_bytes(&source, &engine, &fmt, &globals, None, &font_paths)?;
    let dst = match effective_output.as_deref() {
        None | Some("-") => None,
        Some(p) => Some(p),
    };
    write_bytes_output(dst, &bytes)?;
    Ok(0)
}
