use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};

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

    let mut i = 0;
    let mut end_of_flags = false;

    // Legacy bundled first argument without leading `-` (e.g. `tar czf archive.tar.gz dir`)
    if let Some(first) = args.first() {
        if !first.starts_with('-')
            && first.chars().all(|c| "cxtzjJafvpOk".contains(c))
            && first.chars().any(|c| "cxt".contains(c))
        {
            let mut chars = first.chars().peekable();
            i = 1;
            while let Some(ch) = chars.next() {
                match ch {
                    'c' => mode = Some(Mode::Create),
                    'x' => mode = Some(Mode::Extract),
                    't' => mode = Some(Mode::List),
                    'z' => compression = Some(StreamKind::Gzip),
                    'j' => compression = Some(StreamKind::Bzip2),
                    'J' => compression = Some(StreamKind::Xz),
                    'a' => auto_compress = true,
                    'v' => verbose = true,
                    'O' => to_stdout = true,
                    'p' | 'k' => {}
                    'f' => {
                        let rest: String = chars.collect();
                        if !rest.is_empty() {
                            file = Some(rest);
                        } else if i < args.len() {
                            file = Some(args[i].clone());
                            i += 1;
                        } else {
                            return Err("option requires an argument -- 'f'".to_string());
                        }
                        break;
                    }
                    other => return Err(format!("unsupported option: {other}")),
                }
            }
        }
    }

    while i < args.len() {
        let arg = &args[i];
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with("--") {
            if arg == "--create" {
                mode = Some(Mode::Create);
            } else if arg == "--extract" || arg == "--get" {
                mode = Some(Mode::Extract);
            } else if arg == "--list" {
                mode = Some(Mode::List);
            } else if arg == "--gzip" || arg == "--gunzip" || arg == "--ungzip" {
                compression = Some(StreamKind::Gzip);
            } else if arg == "--bzip2" {
                compression = Some(StreamKind::Bzip2);
            } else if arg == "--xz" {
                compression = Some(StreamKind::Xz);
            } else if arg == "--zstd" {
                compression = Some(StreamKind::Zstd);
            } else if arg == "--auto-compress" {
                auto_compress = true;
            } else if arg == "--verbose" {
                verbose = true;
            } else if arg == "--to-stdout" {
                to_stdout = true;
            } else if arg == "--preserve-permissions" || arg == "--same-permissions" {
                // accepted
            } else if let Some(v) = arg.strip_prefix("--exclude=") {
                excludes.push(v.to_string());
            } else if arg == "--exclude" {
                i += 1;
                excludes.push(
                    args.get(i)
                        .ok_or_else(|| "option '--exclude' requires an argument".to_string())?
                        .clone(),
                );
            } else if let Some(v) = arg.strip_prefix("--file=") {
                file = Some(v.to_string());
            } else if arg == "--file" {
                i += 1;
                file = Some(
                    args.get(i)
                        .ok_or_else(|| "option '--file' requires an argument".to_string())?
                        .clone(),
                );
            } else if let Some(v) = arg.strip_prefix("--directory=") {
                let d = PathBuf::from(v);
                if initial_dir.is_none() {
                    initial_dir = Some(d.clone());
                }
                current_dir = Some(d);
            } else if arg == "--directory" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--directory' requires an argument".to_string())?;
                let d = PathBuf::from(v);
                if initial_dir.is_none() {
                    initial_dir = Some(d.clone());
                }
                current_dir = Some(d);
            } else if let Some(v) = arg.strip_prefix("--strip-components=") {
                strip_components = v
                    .parse()
                    .map_err(|_| format!("invalid --strip-components value: {v}"))?;
            } else if arg == "--strip-components" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--strip-components' requires an argument".to_string())?;
                strip_components = v
                    .parse()
                    .map_err(|_| format!("invalid --strip-components value: {v}"))?;
            } else if arg == "--help" {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: tar [-c|-x|-t] [-z|-j|-J|--zstd|-a] [-f ARCHIVE] [-C DIR] [-v] [-O] [--strip-components N] [FILE...]"
                );
                std::process::exit(0);
            } else {
                return Err(format!("unrecognized option '{arg}'"));
            }
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'c' => mode = Some(Mode::Create),
                    'x' => mode = Some(Mode::Extract),
                    't' => mode = Some(Mode::List),
                    'z' => compression = Some(StreamKind::Gzip),
                    'j' => compression = Some(StreamKind::Bzip2),
                    'J' => compression = Some(StreamKind::Xz),
                    'a' => auto_compress = true,
                    'v' => verbose = true,
                    'O' => to_stdout = true,
                    'p' | 'k' => {}
                    'f' => {
                        let rest: String = chars.collect();
                        if !rest.is_empty() {
                            file = Some(rest);
                        } else {
                            i += 1;
                            file = Some(
                                args.get(i)
                                    .ok_or_else(|| "option requires an argument -- 'f'".to_string())?
                                    .clone(),
                            );
                        }
                        break;
                    }
                    'C' => {
                        let rest: String = chars.collect();
                        let dir_str = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 'C'".to_string())?
                                .clone()
                        };
                        let d = PathBuf::from(dir_str);
                        if initial_dir.is_none() {
                            initial_dir = Some(d.clone());
                        }
                        current_dir = Some(d);
                        break;
                    }
                    other => return Err(format!("invalid option -- '{other}'")),
                }
            }
            i += 1;
            continue;
        }
        items.push((current_dir.clone(), arg.clone()));
        i += 1;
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
