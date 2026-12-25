use std::collections::HashMap;
use lexopt::prelude::*;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Mutex, OnceLock};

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

enum FontSource {
    Static(&'static [u8]),
    File(PathBuf),
}

struct FontSlot {
    source: FontSource,
    face_index: u32,
    font: OnceLock<Option<Font>>,
}

impl FontSlot {
    fn new(source: FontSource, face_index: u32) -> Self {
        Self {
            source,
            face_index,
            font: OnceLock::new(),
        }
    }

    fn load(&self) -> Option<Font> {
        self.font
            .get_or_init(|| match &self.source {
                FontSource::Static(data) => Font::new(Bytes::new(*data), self.face_index),
                FontSource::File(path) => {
                    let raw = fs::read(path).ok()?;
                    Font::new(Bytes::new(raw), self.face_index)
                }
            })
            .clone()
    }
}

struct NanocellTypstWorld {
    root: PathBuf,
    library: LazyHash<Library>,
    book: LazyHash<FontBook>,
    fonts: Vec<FontSlot>,
    main_id: FileId,
    main_source: Source,
    sources: Mutex<HashMap<FileId, Source>>,
    files: Mutex<HashMap<FileId, Bytes>>,
}

impl NanocellTypstWorld {
    fn new(root: PathBuf, main_text: String, font_dirs: &[String]) -> Self {
        let mut book = FontBook::new();
        let mut fonts = Vec::new();

        // 1. Index bundled Typst fonts (Libertinus Serif, New Computer Modern, DejaVu Sans Mono)
        for data in typst_assets::fonts() {
            let bytes = Bytes::new(data);
            for font in Font::iter(bytes) {
                book.push(font.info().clone());
                fonts.push(FontSlot::new(FontSource::Static(data), font.index()));
            }
        }

        // 2. Index custom fonts (e.g. CJK .ttf/.otf/.ttc) from requested VFS font directories;
        //    drop raw font bytes immediately after header parsing and load lazily in `World::font`.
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

const MAX_FONT_DIR_DEPTH: usize = 16;

fn load_fonts_recursive(dir: &Path, book: &mut FontBook, fonts: &mut Vec<FontSlot>) {
    load_fonts_depth(dir, 0, book, fonts);
}

fn load_fonts_depth(dir: &Path, depth: usize, book: &mut FontBook, fonts: &mut Vec<FontSlot>) {
    if depth > MAX_FONT_DIR_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            load_fonts_depth(&path, depth + 1, book, fonts);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "ttf" | "otf" | "ttc" | "otc") {
                if let Ok(raw) = fs::read(&path) {
                    let bytes = Bytes::new(raw);
                    for font in Font::iter(bytes) {
                        book.push(font.info().clone());
                        fonts.push(FontSlot::new(
                            FontSource::File(path.clone()),
                            font.index(),
                        ));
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
        self.fonts.get(index).and_then(FontSlot::load)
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

fn format_diags(errs: &[typst::diag::SourceDiagnostic]) -> String {
    errs.iter()
        .map(|e| e.message.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

fn compile_document(
    source: String,
    root: PathBuf,
    font_dirs: &[String],
) -> Result<PagedDocument, String> {
    let world = NanocellTypstWorld::new(root, source, font_dirs);
    typst::compile::<PagedDocument>(&world)
        .output
        .map_err(|errs| format_diags(&errs))
}

fn render_pdf_bytes(
    source: String,
    root: PathBuf,
    font_dirs: &[String],
) -> Result<(Vec<u8>, u32), String> {
    let doc = compile_document(source, root, font_dirs)?;
    let pages = doc.pages().len() as u32;
    let pdf = typst_pdf::pdf(&doc, &PdfOptions::default()).map_err(|errs| format_diags(&errs))?;
    Ok((pdf, pages))
}

#[cfg(target_os = "wasi")]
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

fn infer_root_dir(explicit: Option<String>, in_path: &str) -> PathBuf {
    explicit.map(PathBuf::from).unwrap_or_else(|| {
        if in_path == "-" {
            PathBuf::from(".")
        } else {
            Path::new(in_path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        }
    })
}

fn write_output_bytes(out_path: &str, bytes: &[u8]) -> Result<(), String> {
    if out_path == "-" {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes).map_err(|e| e.to_string())?;
        return stdout.flush().map_err(|e| e.to_string());
    }
    if let Some(parent) = Path::new(out_path).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(out_path, bytes).map_err(|e| format!("{out_path}: {e}"))
}

fn compile_and_write(
    source: String,
    root_dir: PathBuf,
    font_dirs: &[String],
    out_path: &str,
    format: Option<&str>,
) -> Result<u32, String> {
    let is_svg = format == Some("svg") || out_path.to_ascii_lowercase().ends_with(".svg");
    if is_svg {
        let doc = compile_document(source, root_dir, font_dirs)?;
        let pages = doc.pages();
        let count = pages.len() as u32;
        let opts = SvgOptions::default();
        if out_path == "-" {
            let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
            for page in pages {
                let svg = typst_svg::svg(page, &opts);
                if let Err(e) = stdout.write_all(svg.as_bytes()) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(count);
                    }
                    return Err(e.to_string());
                }
            }
            if let Err(e) = stdout.flush()
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(e.to_string());
            }
        } else if pages.len() <= 1 || !out_path.contains("{n}") {
            let svg = pages.first().map(|p| typst_svg::svg(p, &opts));
            let body = svg.as_deref().map(str::as_bytes).unwrap_or(&[]);
            write_output_bytes(out_path, body)?;
        } else {
            for (idx, page) in pages.iter().enumerate() {
                let svg = typst_svg::svg(page, &opts);
                let page_out = out_path.replace("{n}", &(idx + 1).to_string());
                write_output_bytes(&page_out, svg.as_bytes())?;
            }
        }
        Ok(count)
    } else {
        let (pdf, pages) = render_pdf_bytes(source, root_dir, font_dirs)?;
        write_output_bytes(out_path, &pdf)?;
        Ok(pages)
    }
}

#[cfg(target_os = "wasi")]
fn spawn_byte_stream(bytes: Vec<u8>) -> wit_bindgen::StreamReader<u8> {
    const CHUNK_SIZE: usize = 64 * 1024;
    let (mut tx, rx) = bindings::wit_stream::new();
    wit_bindgen::spawn_local(async move {
        if bytes.len() <= CHUNK_SIZE {
            let _ = tx.write_all(bytes).await;
            return;
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + CHUNK_SIZE).min(bytes.len());
            let rem = tx.write_all(bytes[offset..end].to_vec()).await;
            if !rem.is_empty() {
                break;
            }
            offset = end;
        }
    });
    rx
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
        write_output_bytes(&output, &pdf)?;
        Ok(pages)
    }

    async fn compile_pdf_stream(
        source: String,
        font_dirs: Vec<String>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let (pdf, _) = render_pdf_bytes(source, PathBuf::from("."), &font_dirs)?;
        Ok(spawn_byte_stream(pdf))
    }

    async fn compile_svg(source: String, font_dirs: Vec<String>) -> Result<Vec<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        render_svg_pages(source, PathBuf::from("."), &font_dirs)
    }

    async fn compile_svg_stream(
        source: String,
        font_dirs: Vec<String>,
    ) -> Result<wit_bindgen::StreamReader<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let doc = compile_document(source, PathBuf::from("."), &font_dirs)?;
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            let opts = SvgOptions::default();
            for page in doc.pages() {
                let svg = typst_svg::svg(page, &opts);
                if tx.write_one(svg).await.is_some() {
                    break;
                }
            }
        });
        Ok(rx)
    }

    async fn compile_file(
        input_path: String,
        output_path: String,
        font_dirs: Vec<String>,
    ) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let src = fs::read_to_string(&input_path).map_err(|e| format!("{input_path}: {e}"))?;
        let root_dir = infer_root_dir(None, &input_path);
        compile_and_write(src, root_dir, &font_dirs, &output_path, None)
    }
}

#[cfg(target_os = "wasi")]
bindings::export!(TypstWitComponent with_types_in bindings);

fn next_arg_str(parser: &mut lexopt::Parser, flag: &str, expect: &str) -> Result<String, String> {
    parser
        .value()
        .map_err(|_| format!("{flag} requires {expect}"))?
        .into_string()
        .map_err(|_| format!("{flag} must be valid UTF-8"))
}

fn print_help() {
    let _ = writeln!(
        io::stdout(),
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
        let _ = writeln!(io::stdout(), "typst 0.15.1 (nanocell-wasi)");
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
                    Long("root") => root = Some(next_arg_str(&mut parser, "--root", "a directory")?),
                    Long("font-path") => {
                        font_dirs.push(next_arg_str(&mut parser, "--font-path", "a directory")?);
                    }
                    Short('f') | Long("format") => {
                        format = Some(
                            next_arg_str(&mut parser, "--format", "pdf or svg")?
                                .to_ascii_lowercase(),
                        );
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
                    Path::new(&in_path).with_extension(ext).to_string_lossy().into_owned()
                }
            });

            let root_dir = infer_root_dir(root, &in_path);
            compile_and_write(source, root_dir, &font_dirs, &out_path, format.as_deref())?;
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
                        font_dirs.push(next_arg_str(&mut parser, "--font-path", "a directory")?);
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
            let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
            for fam in families {
                if let Err(e) = writeln!(stdout, "{fam}") {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(0);
                    }
                    return Err(e.to_string());
                }
            }
            if let Err(e) = stdout.flush()
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(e.to_string());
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
