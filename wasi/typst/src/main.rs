use std::collections::HashMap;
use lexopt::prelude::*;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Mutex;

use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime, Duration};
use typst::syntax::{FileId, RootedPath, Source, VirtualPath, VirtualRoot};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};
use typst_layout::PagedDocument;
use typst_pdf::PdfOptions;
use typst_svg::SvgOptions;

#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_TYPST_WIT_SOURCE: [u8; include_bytes!("../wit/typst.wit").len()] =
    *include_bytes!("../wit/typst.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "typst-exports",
        path: "wit/typst.wit",
        pub_export_macro: true,
    });
}

struct NanocellTypstWorld {
    root: PathBuf,
    library: LazyHash<Library>,
    book: LazyHash<FontBook>,
    fonts: Vec<Font>,
    main_id: FileId,
    main_source: Source,
    sources: Mutex<HashMap<FileId, Source>>,
    files: Mutex<HashMap<FileId, Bytes>>,
}

impl NanocellTypstWorld {
    fn new(root: PathBuf, main_text: String, font_dirs: &[String]) -> Self {
        let mut book = FontBook::new();
        let mut fonts = Vec::new();

        // 1. Load bundled Typst fonts (Libertinus Serif, New Computer Modern, DejaVu Sans Mono)
        for data in typst_assets::fonts() {
            let bytes = Bytes::new(data);
            for font in Font::iter(bytes) {
                book.push(font.info().clone());
                fonts.push(font);
            }
        }

        // 2. Load custom fonts (e.g. CJK .ttf/.otf/.ttc) from requested VFS font directories
        for dir in font_dirs {
            load_fonts_recursive(Path::new(dir), &mut book, &mut fonts);
        }

        let main_id = FileId::new(RootedPath::new(
            VirtualRoot::Project,
            VirtualPath::new("main.typ").expect("valid virtual path"),
        ));
        let main_source = Source::new(main_id, main_text);

        Self {
            root,
            library: LazyHash::new(Library::default()),
            book: LazyHash::new(book),
            fonts,
            main_id,
            main_source,
            sources: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_vfs_path(&self, id: FileId) -> FileResult<PathBuf> {
        let vpath = id.vpath().get_with_slash();
        let rel = vpath.strip_prefix('/').unwrap_or(vpath);
        Ok(self.root.join(rel))
    }
}

fn load_fonts_recursive(dir: &Path, book: &mut FontBook, fonts: &mut Vec<Font>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        if path.is_dir() {
            load_fonts_recursive(&path, book, fonts);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "ttf" | "otf" | "ttc" | "otc") {
                if let Ok(raw) = fs::read(&path) {
                    let bytes = Bytes::new(raw);
                    for font in Font::iter(bytes) {
                        book.push(font.info().clone());
                        fonts.push(font);
                    }
                }
            }
        }
    }
}

impl World for NanocellTypstWorld {
    fn library(&self) -> &LazyHash<Library> {
        &self.library
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &self.book
    }

    fn main(&self) -> FileId {
        self.main_id
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.main_id {
            return Ok(self.main_source.clone());
        }
        let mut cache = self.sources.lock().unwrap();
        if let Some(src) = cache.get(&id) {
            return Ok(src.clone());
        }
        let path = self.resolve_vfs_path(id)?;
        let text = fs::read_to_string(&path).map_err(|e| FileError::from_io(e, &path))?;
        let src = Source::new(id, text);
        cache.insert(id, src.clone());
        Ok(src)
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        let mut cache = self.files.lock().unwrap();
        if let Some(b) = cache.get(&id) {
            return Ok(b.clone());
        }
        let path = self.resolve_vfs_path(id)?;
        let raw = fs::read(&path).map_err(|e| FileError::from_io(e, &path))?;
        let bytes = Bytes::new(raw);
        cache.insert(id, bytes.clone());
        Ok(bytes)
    }

    fn font(&self, index: usize) -> Option<Font> {
        self.fonts.get(index).cloned()
    }

    fn today(&self, _offset: Option<Duration>) -> Option<Datetime> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        // Convert unix seconds to civil YYYY-MM-DD (Howard Hinnant's algorithm)
        let z = secs.div_euclid(86_400) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        Datetime::from_ymd(year as i32, m as u8, d as u8)
    }
}

fn compile_document(
    source: String,
    root: PathBuf,
    font_dirs: &[String],
) -> Result<PagedDocument, String> {
    let world = NanocellTypstWorld::new(root, source, font_dirs);
    let warned = typst::compile::<PagedDocument>(&world);
    warned.output.map_err(|errs| {
        errs.iter()
            .map(|e| e.message.to_string())
            .collect::<Vec<_>>()
            .join("; ")
    })
}

fn render_pdf_bytes(
    source: String,
    root: PathBuf,
    font_dirs: &[String],
) -> Result<(Vec<u8>, u32), String> {
    let doc = compile_document(source, root, font_dirs)?;
    let pages = doc.pages().len() as u32;
    let pdf = typst_pdf::pdf(&doc, &PdfOptions::default()).map_err(|errs| {
        errs.iter()
            .map(|e| e.message.to_string())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    Ok((pdf, pages))
}

fn render_svg_pages(
    source: String,
    root: PathBuf,
    font_dirs: &[String],
) -> Result<Vec<String>, String> {
    let doc = compile_document(source, root, font_dirs)?;
    Ok(doc
        .pages()
        .iter()
        .map(|p| typst_svg::svg(p, &SvgOptions::default()))
        .collect())
}

#[cfg(target_os = "wasi")]
pub struct TypstWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::typst::typst::Guest for TypstWitComponent {
    async fn compile_pdf(
        source: String,
        output: String,
        font_dirs: Vec<String>,
        root: Option<String>,
    ) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let root_dir = root.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        let (pdf, pages) = render_pdf_bytes(source, root_dir, &font_dirs)?;
        if let Some(parent) = Path::new(&output).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
        }
        fs::write(&output, &pdf).map_err(|e| format!("{output}: {e}"))?;
        Ok(pages)
    }

    async fn compile_pdf_stream(
        source: String,
        font_dirs: Vec<String>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let (pdf, _) = render_pdf_bytes(source, PathBuf::from("."), &font_dirs)?;
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(pdf).await;
        });
        Ok(rx)
    }

    async fn compile_svg(source: String, font_dirs: Vec<String>) -> Result<Vec<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        render_svg_pages(source, PathBuf::from("."), &font_dirs)
    }

    async fn compile_file(
        input_path: String,
        output_path: String,
        font_dirs: Vec<String>,
    ) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let src = fs::read_to_string(&input_path).map_err(|e| format!("{input_path}: {e}"))?;
        let root_dir = Path::new(&input_path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        if output_path.to_ascii_lowercase().ends_with(".svg") {
            let svgs = render_svg_pages(src, root_dir, &font_dirs)?;
            let count = svgs.len() as u32;
            let body = svgs.first().cloned().unwrap_or_default();
            fs::write(&output_path, body).map_err(|e| format!("{output_path}: {e}"))?;
            Ok(count)
        } else {
            let (pdf, pages) = render_pdf_bytes(src, root_dir, &font_dirs)?;
            fs::write(&output_path, &pdf).map_err(|e| format!("{output_path}: {e}"))?;
            Ok(pages)
        }
    }
}

#[cfg(target_os = "wasi")]
bindings::export!(TypstWitComponent with_types_in bindings);

fn print_help() {
    println!(
        "Usage: typst <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 compile, c <in.typ|-> [out.pdf|out.svg] [--root <dir>] [--font-path <dir>] [--format pdf|svg]\n\
         \x20 fonts      [--font-path <dir>]\n\
         \x20 --version"
    );
}

fn run_cli(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("typst 0.15.1 (nanocell-wasi)");
        return Ok(0);
    }

    match args[0].as_str() {
        "compile" | "c" => {
            let mut input: Option<String> = None;
            let mut output: Option<String> = None;
            let mut root: Option<String> = None;
            let mut font_dirs: Vec<String> = Vec::new();
            let mut format: Option<String> = None;
            let mut parser = lexopt::Parser::from_args(args[1..].iter());
            while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
                match arg {
                    Short('h') | Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Long("root") => {
                        let v = parser
                            .value()
                            .map_err(|_| "--root requires a directory".to_string())?
                            .into_string()
                            .map_err(|_| "--root must be valid UTF-8".to_string())?;
                        root = Some(v);
                    }
                    Long("font-path") => {
                        let v = parser
                            .value()
                            .map_err(|_| "--font-path requires a directory".to_string())?
                            .into_string()
                            .map_err(|_| "--font-path must be valid UTF-8".to_string())?;
                        font_dirs.push(v);
                    }
                    Short('f') | Long("format") => {
                        let v = parser
                            .value()
                            .map_err(|_| "--format requires pdf or svg".to_string())?
                            .into_string()
                            .map_err(|_| "--format must be valid UTF-8".to_string())?;
                        format = Some(v.to_ascii_lowercase());
                    }
                    Value(val) => {
                        let s = val
                            .into_string()
                            .map_err(|_| "argument must be valid UTF-8".to_string())?;
                        if input.is_none() {
                            input = Some(s);
                        } else if output.is_none() {
                            output = Some(s);
                        } else {
                            return Err(format!("unexpected argument '{s}'"));
                        }
                    }
                    other => return Err(format!("{}", other.unexpected())),
                }
            }

            let in_path = input.ok_or_else(|| "typst compile: missing input file".to_string())?;
            let source = if in_path == "-" {
                let mut s = String::new();
                io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| format!("stdin read failed: {e}"))?;
                s
            } else {
                fs::read_to_string(&in_path).map_err(|e| format!("{in_path}: {e}"))?
            };

            let out_path = output.unwrap_or_else(|| {
                if in_path == "-" {
                    "-".to_string()
                } else {
                    let ext = format.as_deref().unwrap_or("pdf");
                    let p = Path::new(&in_path);
                    p.with_extension(ext).to_string_lossy().into_owned()
                }
            });

            let root_dir = root.map(PathBuf::from).unwrap_or_else(|| {
                if in_path == "-" {
                    PathBuf::from(".")
                } else {
                    Path::new(&in_path)
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| PathBuf::from("."))
                }
            });

            let is_svg = format.as_deref() == Some("svg")
                || out_path.to_ascii_lowercase().ends_with(".svg");

            if is_svg {
                let svgs = render_svg_pages(source, root_dir, &font_dirs)?;
                if out_path == "-" {
                    let mut stdout = io::stdout().lock();
                    for svg in &svgs {
                        stdout.write_all(svg.as_bytes()).map_err(|e| e.to_string())?;
                    }
                    stdout.flush().map_err(|e| e.to_string())?;
                } else if svgs.len() <= 1 || !out_path.contains("{n}") {
                    let body = svgs.first().cloned().unwrap_or_default();
                    if let Some(parent) = Path::new(&out_path).parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                    }
                    fs::write(&out_path, body).map_err(|e| format!("{out_path}: {e}"))?;
                } else {
                    for (idx, svg) in svgs.iter().enumerate() {
                        let page_out = out_path.replace("{n}", &(idx + 1).to_string());
                        fs::write(&page_out, svg).map_err(|e| format!("{page_out}: {e}"))?;
                    }
                }
            } else {
                let (pdf, _) = render_pdf_bytes(source, root_dir, &font_dirs)?;
                if out_path == "-" {
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(&pdf).map_err(|e| e.to_string())?;
                    stdout.flush().map_err(|e| e.to_string())?;
                } else {
                    if let Some(parent) = Path::new(&out_path).parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                    }
                    fs::write(&out_path, &pdf).map_err(|e| format!("{out_path}: {e}"))?;
                }
            }
            Ok(0)
        }
        "fonts" => {
            let mut font_dirs: Vec<String> = Vec::new();
            let mut parser = lexopt::Parser::from_args(args[1..].iter());
            while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
                match arg {
                    Short('h') | Long("help") => {
                        print_help();
                        return Ok(0);
                    }
                    Long("font-path") => {
                        let v = parser
                            .value()
                            .map_err(|_| "--font-path requires a directory".to_string())?
                            .into_string()
                            .map_err(|_| "--font-path must be valid UTF-8".to_string())?;
                        font_dirs.push(v);
                    }
                    other => return Err(format!("{}", other.unexpected())),
                }
            }
            let world = NanocellTypstWorld::new(PathBuf::from("."), String::new(), &font_dirs);
            let mut families: Vec<String> = world
                .book
                .families()
                .map(|(name, _)| name.to_string())
                .collect();
            families.sort();
            families.dedup();
            for fam in families {
                println!("{fam}");
            }
            Ok(0)
        }
        other => Err(format!("typst: unknown subcommand '{other}' (try 'typst --help')")),
    }
}

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            process::exit(1);
        }
    }
}
