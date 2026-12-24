use std::fs::File;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;

use crate::common::{
    ArchiveFormat, COPY_BUF_SIZE, ExtractOptions, ListStyle, StreamKind, collect_input_paths,
    detect_format_by_extension, detect_stream_magic, ensure_parent_dir, extract_archive_bytes,
    extract_archive_file, extract_tar_reader, is_7z_magic, is_zip_magic, list_archive_bytes,
    list_archive_file, list_tar_reader, next_str, peek_head, print_listing, write_tar_to_writer,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Create,
    Extract,
    List,
}

struct TarOptions {
    mode: Mode,
    file: Option<String>,
    compression: Option<StreamKind>,
    auto_compress: bool,
    verbose: bool,
    to_stdout: bool,
    strip_components: usize,
    base_dir: Option<PathBuf>,
    excludes: Vec<String>,
    items: Vec<(Option<PathBuf>, String)>,
}

fn parse_args(args: &[String]) -> Result<TarOptions, String> {
    let mut mode: Option<Mode> = None;
    let mut file: Option<String> = None;
    let mut compression: Option<StreamKind> = None;
    let mut auto_compress = false;
    let mut verbose = false;
    let mut to_stdout = false;
    let mut strip_components: usize = 0;
    let mut current_dir: Option<PathBuf> = None;
    let mut initial_dir: Option<PathBuf> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut items: Vec<(Option<PathBuf>, String)> = Vec::new();

    // Legacy bundled first argument without leading `-` (e.g. `tar czf archive.tar.gz dir`)
    let mut normalized: Vec<String> = args.to_vec();
    if let Some(first) = normalized.first_mut()
        && !first.starts_with('-')
        && first.chars().all(|c| "cxtzjJafvpOk".contains(c))
        && first.chars().any(|c| "cxt".contains(c))
    {
        first.insert(0, '-');
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('c') | Long("create") => mode = Some(Mode::Create),
            Short('x') | Long("extract") | Long("get") => mode = Some(Mode::Extract),
            Short('t') | Long("list") => mode = Some(Mode::List),
            Short('z') | Long("gzip") | Long("gunzip") | Long("ungzip") => {
                compression = Some(StreamKind::Gzip);
            }
            Short('j') | Long("bzip2") => compression = Some(StreamKind::Bzip2),
            Short('J') | Long("xz") => compression = Some(StreamKind::Xz),
            Long("zstd") => compression = Some(StreamKind::Zstd),
            Short('a') | Long("auto-compress") => auto_compress = true,
            Short('v') | Long("verbose") => verbose = true,
            Short('O') | Long("to-stdout") => to_stdout = true,
            Short('p') | Short('k') | Long("preserve-permissions") | Long("same-permissions") => {}
            Long("exclude") => excludes.push(next_str(&mut parser, None)?),
            Short('f') | Long("file") => file = Some(next_str(&mut parser, None)?),
            Short('C') | Long("directory") => {
                let d = PathBuf::from(next_str(&mut parser, None)?);
                if initial_dir.is_none() {
                    initial_dir = Some(d.clone());
                }
                current_dir = Some(d);
            }
            Long("strip-components") => {
                let v = next_str(&mut parser, None)?;
                strip_components = v
                    .parse()
                    .map_err(|_| format!("invalid --strip-components value: {v}"))?;
            }
            Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: tar [-c|-x|-t] [-z|-j|-J|--zstd|-a] [-f ARCHIVE] [-C DIR] [-v] [-O] [--strip-components N] [FILE...]"
                );
                std::process::exit(0);
            }
            Value(val) => {
                items.push((
                    current_dir.clone(),
                    val.string().map_err(|e| e.to_string())?,
                ));
            }
            other => return Err(other.unexpected().to_string()),
        }
    }

    let mode = mode.ok_or_else(|| "must specify one of -c, -x, or -t".to_string())?;
    Ok(TarOptions {
        mode,
        file,
        compression,
        auto_compress,
        verbose,
        to_stdout,
        strip_components,
        base_dir: initial_dir,
        excludes,
        items,
    })
}

fn infer_create_stream_kind(opts: &TarOptions) -> StreamKind {
    opts.compression.unwrap_or_else(|| {
        opts.auto_compress
            .then(|| {
                opts.file
                    .as_deref()
                    .and_then(detect_format_by_extension)
                    .map(ArchiveFormat::stream_kind)
            })
            .flatten()
            .unwrap_or(StreamKind::None)
    })
}

fn do_create(opts: &TarOptions) -> Result<i32, String> {
    if opts.items.is_empty() {
        return Err("cowardly refusing to create an empty archive".to_string());
    }
    let collected = collect_input_paths(&opts.items, &opts.excludes)?;
    let kind = infer_create_stream_kind(opts);
    match opts.file.as_deref() {
        None | Some("-") => {
            let stdout = BufWriter::with_capacity(COPY_BUF_SIZE, io::stdout().lock());
            write_tar_to_writer(stdout, &collected, kind, None, opts.verbose, true)?;
        }
        Some(path) => {
            ensure_parent_dir(Path::new(path))?;
            let file = File::create(path).map_err(|e| format!("{path}: {e}"))?;
            let writer = BufWriter::with_capacity(COPY_BUF_SIZE, file);
            write_tar_to_writer(writer, &collected, kind, None, opts.verbose, false)?;
        }
    }
    Ok(0)
}

fn do_list(opts: &TarOptions) -> Result<i32, String> {
    // bsdtar-style support: allow `tar -tf foo.zip` / `foo.7z` in addition to tar.*
    let (resolved_fmt, entries) = match opts.file.as_deref() {
        Some(path) if path != "-" => {
            let file = File::open(path).map_err(|e| format!("{path}: Cannot open: {e}"))?;
            let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
            let head = peek_head(&mut reader, 512)?;
            if is_zip_magic(&head) || is_7z_magic(&head) {
                drop(reader);
                list_archive_file(Path::new(path), None, None)?
            } else {
                let kind = opts
                    .compression
                    .unwrap_or_else(|| detect_stream_magic(&head));
                let chained = Cursor::new(head).chain(reader);
                (
                    ArchiveFormat::from_stream(kind, true),
                    list_tar_reader(chained, kind, None)?,
                )
            }
        }
        _ => {
            let mut stdin = BufReader::with_capacity(COPY_BUF_SIZE, io::stdin().lock());
            let mut head = peek_head(&mut stdin, 512)?;
            if is_zip_magic(&head) || is_7z_magic(&head) {
                stdin.read_to_end(&mut head).map_err(|e| e.to_string())?;
                list_archive_bytes(&head, None, None, None)?
            } else {
                let kind = opts
                    .compression
                    .unwrap_or_else(|| detect_stream_magic(&head));
                let chained = Cursor::new(head).chain(stdin);
                (
                    ArchiveFormat::from_stream(kind, true),
                    list_tar_reader(chained, kind, None)?,
                )
            }
        }
    };
    print_listing(opts.file.as_deref(), resolved_fmt, &entries, ListStyle::Plain)?;
    Ok(0)
}

fn do_extract(opts: &TarOptions) -> Result<i32, String> {
    let ex_opts = ExtractOptions {
        dest_dir: opts.base_dir.clone().unwrap_or_else(|| PathBuf::from(".")),
        password: None,
        encoding: None,
        strip_components: opts.strip_components,
        flatten: false,
        overwrite: true,
        verbose: opts.verbose,
        to_stdout: opts.to_stdout,
        filters: opts.items.iter().map(|(_, p)| p.clone()).collect(),
    };
    // bsdtar-style fallback: allow `tar -xf foo.zip` or `tar -xf foo.7z`
    match opts.file.as_deref() {
        Some(path) if path != "-" => {
            let file = File::open(path).map_err(|e| format!("{path}: Cannot open: {e}"))?;
            let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
            let head = peek_head(&mut reader, 512)?;
            if !opts.to_stdout && (is_zip_magic(&head) || is_7z_magic(&head)) {
                drop(reader);
                extract_archive_file(Path::new(path), &ex_opts)?;
            } else {
                let kind = opts
                    .compression
                    .unwrap_or_else(|| detect_stream_magic(&head));
                let chained = Cursor::new(head).chain(reader);
                extract_tar_reader(chained, kind, &ex_opts)?;
            }
        }
        _ => {
            let mut stdin = BufReader::with_capacity(COPY_BUF_SIZE, io::stdin().lock());
            let mut head = peek_head(&mut stdin, 512)?;
            if !opts.to_stdout && (is_zip_magic(&head) || is_7z_magic(&head)) {
                stdin.read_to_end(&mut head).map_err(|e| e.to_string())?;
                extract_archive_bytes(&head, None, &ex_opts)?;
            } else {
                let kind = opts
                    .compression
                    .unwrap_or_else(|| detect_stream_magic(&head));
                let chained = Cursor::new(head).chain(stdin);
                extract_tar_reader(chained, kind, &ex_opts)?;
            }
        }
    }
    Ok(0)
}

pub fn run(args: &[String]) -> Result<i32, String> {
    let opts = parse_args(args)?;
    match opts.mode {
        Mode::Create => do_create(&opts),
        Mode::List => do_list(&opts),
        Mode::Extract => do_extract(&opts),
    }
}
