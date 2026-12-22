use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;
use tar::Archive;

use crate::common::{
    ArchiveFormat, ExtractOptions, StreamKind, collect_input_paths, compress_stream,
    create_tar_bytes, decompress_stream, detect_archive_format, detect_format_by_extension,
    detect_stream_magic, extract_archive, list_archive, sanitize_member_path,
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

fn next_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .string()
        .map_err(|e| e.to_string())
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
    if let Some(first) = normalized.first_mut() {
        if !first.starts_with('-')
            && first.chars().all(|c| "cxtzjJafvpOk".contains(c))
            && first.chars().any(|c| "cxt".contains(c))
        {
            first.insert(0, '-');
        }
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
            Long("exclude") => {
                excludes.push(next_str(&mut parser)?);
            }
            Short('f') | Long("file") => {
                file = Some(next_str(&mut parser)?);
            }
            Short('C') | Long("directory") => {
                let d = PathBuf::from(next_str(&mut parser)?);
                if initial_dir.is_none() {
                    initial_dir = Some(d.clone());
                }
                current_dir = Some(d);
            }
            Long("strip-components") => {
                let v = next_str(&mut parser)?;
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
    if let Some(c) = opts.compression {
        return c;
    }
    if opts.auto_compress {
        if let Some(path) = opts.file.as_deref() {
            match detect_format_by_extension(path) {
                Some(ArchiveFormat::TarGz | ArchiveFormat::Gzip) => return StreamKind::Gzip,
                Some(ArchiveFormat::TarBz2 | ArchiveFormat::Bzip2) => return StreamKind::Bzip2,
                Some(ArchiveFormat::TarXz | ArchiveFormat::Xz) => return StreamKind::Xz,
                Some(ArchiveFormat::TarZst | ArchiveFormat::Zstd) => return StreamKind::Zstd,
                _ => {}
            }
        }
    }
    StreamKind::None
}

fn do_create(opts: &TarOptions) -> Result<i32, String> {
    if opts.items.is_empty() {
        return Err("cowardly refusing to create an empty archive".to_string());
    }
    let collected = collect_input_paths(&opts.items, &opts.excludes)?;
    let raw_tar = create_tar_bytes(&collected, opts.verbose)?;
    let kind = infer_create_stream_kind(opts);
    let final_bytes = compress_stream(&raw_tar, kind, None)?;

    match opts.file.as_deref() {
        None | Some("-") => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&final_bytes).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
        Some(out_path) => {
            if let Some(parent) = Path::new(out_path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("{}: {e}", parent.display()))?;
                }
            }
            let mut f =
                File::create(out_path).map_err(|e| format!("{out_path}: Cannot open: {e}"))?;
            f.write_all(&final_bytes).map_err(|e| e.to_string())?;
        }
    }
    Ok(0)
}

fn read_raw_input(opts: &TarOptions) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    match opts.file.as_deref() {
        None | Some("-") => {
            io::stdin().read_to_end(&mut raw).map_err(|e| e.to_string())?;
        }
        Some(path) => {
            let f = File::open(path).map_err(|e| format!("{path}: Cannot open: {e}"))?;
            BufReader::new(f)
                .read_to_end(&mut raw)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(raw)
}

fn do_list(opts: &TarOptions) -> Result<i32, String> {
    let raw = read_raw_input(opts)?;
    let fmt = detect_archive_format(&raw, opts.file.as_deref());
    // bsdtar-style support: allow `tar -tf foo.zip` / `foo.7z` in addition to tar.*
    if matches!(fmt, Ok(ArchiveFormat::Zip | ArchiveFormat::SevenZ)) {
        let (_, entries) = list_archive(&raw, opts.file.as_deref(), None, None)?;
        let mut stdout = io::stdout().lock();
        for ent in entries {
            writeln!(stdout, "{}", ent.name).map_err(|e| e.to_string())?;
        }
        stdout.flush().map_err(|e| e.to_string())?;
        return Ok(0);
    }

    let kind = opts
        .compression
        .unwrap_or_else(|| detect_stream_magic(&raw));
    let tar_bytes = decompress_stream(&raw, kind)?;
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let mut stdout = io::stdout().lock();

    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let path = entry.path().map_err(|e| e.to_string())?;
        let mut display = path.to_string_lossy().into_owned();
        if entry.header().entry_type().is_dir() && !display.ends_with('/') {
            display.push('/');
        }
        writeln!(stdout, "{display}").map_err(|e| e.to_string())?;
    }
    stdout.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

fn do_extract(opts: &TarOptions) -> Result<i32, String> {
    let raw = read_raw_input(opts)?;
    let fmt = detect_archive_format(&raw, opts.file.as_deref());
    // bsdtar-style fallback: allow `tar -xf foo.zip` or `tar -xf foo.7z`
    if !opts.to_stdout && matches!(fmt, Ok(ArchiveFormat::Zip | ArchiveFormat::SevenZ)) {
        let ex_opts = ExtractOptions {
            dest_dir: opts.base_dir.clone().unwrap_or_else(|| PathBuf::from(".")),
            password: None,
            encoding: None,
            strip_components: opts.strip_components,
            flatten: false,
            overwrite: true,
            verbose: opts.verbose,
            filters: opts.items.iter().map(|(_, p)| p.clone()).collect(),
        };
        extract_archive(&raw, opts.file.as_deref(), &ex_opts)?;
        return Ok(0);
    }

    let kind = opts
        .compression
        .unwrap_or_else(|| detect_stream_magic(&raw));
    let tar_bytes = decompress_stream(&raw, kind)?;
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let dest_root = opts.base_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let mut stdout = io::stdout().lock();

    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let raw_str = raw_path.to_string_lossy().into_owned();
        let Some(rel_path) = sanitize_member_path(&raw_str, opts.strip_components) else {
            continue;
        };

        if !opts.items.is_empty() {
            let rel_str = rel_path.to_string_lossy();
            let matched = opts
                .items
                .iter()
                .any(|(_, pat)| rel_str == *pat || raw_str == *pat);
            if !matched {
                continue;
            }
        }

        let etype = entry.header().entry_type();
        if opts.to_stdout {
            if etype.is_file() {
                io::copy(&mut entry, &mut stdout).map_err(|e| e.to_string())?;
            }
            continue;
        }

        if opts.verbose {
            let _ = writeln!(io::stderr(), "{}", rel_path.display());
        }

        let target = dest_root.join(&rel_path);
        if etype.is_dir() {
            fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
        } else if etype.is_file() {
            if let Some(parent) = target.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("{}: {e}", parent.display()))?;
                }
            }
            let mut out =
                File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            io::copy(&mut entry, &mut out).map_err(|e| format!("{}: {e}", target.display()))?;
        } else if etype.is_symlink() {
            if let Ok(Some(link_name)) = entry.link_name() {
                if let Some(parent) = target.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                let _ = fs::remove_file(&target);
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(link_name, &target);
                #[cfg(target_os = "wasi")]
                let _ = std::os::wasi::fs::symlink_path(link_name, &target);
            }
        }
    }

    stdout.flush().map_err(|e| e.to_string())?;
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
