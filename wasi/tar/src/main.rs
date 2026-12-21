#![cfg_attr(target_os = "wasi", feature(wasi_ext))]

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process;
use tar::{Archive, Builder};

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    match run() {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "tar: {err}");
            process::exit(1);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Create,
    Extract,
    List,
}

struct TarOptions {
    mode: Mode,
    file: Option<String>,
    gzip: bool,
    verbose: bool,
    to_stdout: bool,
    strip_components: usize,
    base_dir: Option<PathBuf>,
    /// `(optional_dir_override, path)` items for create or extract filters
    items: Vec<(Option<PathBuf>, String)>,
}

fn parse_args(args: &[String]) -> Result<TarOptions, String> {
    let mut mode: Option<Mode> = None;
    let mut file: Option<String> = None;
    let mut gzip = false;
    let mut verbose = false;
    let mut to_stdout = false;
    let mut strip_components: usize = 0;
    let mut current_dir: Option<PathBuf> = None;
    let mut initial_dir: Option<PathBuf> = None;
    let mut items: Vec<(Option<PathBuf>, String)> = Vec::new();

    let mut i = 0;
    let mut end_of_flags = false;

    // Legacy bundled first argument without leading `-` (e.g. `tar czf archive.tar.gz dir`)
    if let Some(first) = args.first() {
        if !first.starts_with('-')
            && first.chars().all(|c| "cxtzfvpOjk".contains(c))
            && first.chars().any(|c| "cxt".contains(c))
        {
            let mut chars = first.chars().peekable();
            i = 1;
            while let Some(ch) = chars.next() {
                match ch {
                    'c' => mode = Some(Mode::Create),
                    'x' => mode = Some(Mode::Extract),
                    't' => mode = Some(Mode::List),
                    'z' => gzip = true,
                    'v' => verbose = true,
                    'O' => to_stdout = true,
                    'p' => {}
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
            } else if arg == "--gzip" || arg == "--gunzip" {
                gzip = true;
            } else if arg == "--verbose" {
                verbose = true;
            } else if arg == "--to-stdout" {
                to_stdout = true;
            } else if arg == "--preserve-permissions" || arg == "--same-permissions" {
                // accepted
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
                    'z' => gzip = true,
                    'v' => verbose = true,
                    'O' => to_stdout = true,
                    'p' => {}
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
        gzip,
        verbose,
        to_stdout,
        strip_components,
        base_dir: initial_dir,
        items,
    })
}

/// Normalize archive member name for `-c`: strip leading `/` and `./` components cleanly.
fn sanitize_archive_name(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {}
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn append_path_recursive<W: Write>(
    builder: &mut Builder<W>,
    src_path: &Path,
    archive_name: &Path,
    verbose: bool,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src_path)
        .map_err(|e| format!("{}: Cannot stat: {e}", src_path.display()))?;

    if meta.is_dir() {
        if !archive_name.as_os_str().is_empty() {
            if verbose {
                let _ = writeln!(io::stderr(), "{}/", archive_name.display());
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_mtime(mtime_secs(&meta));
            header.set_cksum();
            builder
                .append_data(&mut header, archive_name, io::empty())
                .map_err(|e| format!("{}: {e}", src_path.display()))?;
        }
        let mut entries: Vec<_> = fs::read_dir(src_path)
            .map_err(|e| format!("{}: {e}", src_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", src_path.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_src = entry.path();
            let child_name = if archive_name.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                archive_name.join(entry.file_name())
            };
            append_path_recursive(builder, &child_src, &child_name, verbose)?;
        }
    } else if meta.file_type().is_symlink() {
        let target = fs::read_link(src_path).map_err(|e| format!("{}: {e}", src_path.display()))?;
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_mtime(mtime_secs(&meta));
        if verbose {
            let _ = writeln!(io::stderr(), "{}", archive_name.display());
        }
        builder
            .append_link(&mut header, archive_name, target)
            .map_err(|e| format!("{}: {e}", src_path.display()))?;
    } else {
        if verbose {
            let _ = writeln!(io::stderr(), "{}", archive_name.display());
        }
        let mut f = File::open(src_path).map_err(|e| format!("{}: {e}", src_path.display()))?;
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(meta.len());
        header.set_mode(0o644);
        header.set_mtime(mtime_secs(&meta));
        header.set_cksum();
        builder
            .append_data(&mut header, archive_name, &mut f)
            .map_err(|e| format!("{}: {e}", src_path.display()))?;
    }
    Ok(())
}

fn do_create(opts: &TarOptions) -> Result<i32, String> {
    if opts.items.is_empty() {
        return Err("cowardly refusing to create an empty archive".to_string());
    }

    let mut raw_tar: Vec<u8> = Vec::new();
    {
        let mut builder = Builder::new(&mut raw_tar);
        for (dir_override, raw_item) in &opts.items {
            let src_path = if Path::new(raw_item).is_absolute() {
                PathBuf::from(raw_item)
            } else if let Some(d) = dir_override {
                d.join(raw_item)
            } else {
                PathBuf::from(raw_item)
            };
            let arch_name = sanitize_archive_name(raw_item);
            append_path_recursive(&mut builder, &src_path, &arch_name, opts.verbose)?;
        }
        builder.finish().map_err(|e| e.to_string())?;
    }

    let final_bytes = if opts.gzip {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw_tar).map_err(|e| e.to_string())?;
        enc.finish().map_err(|e| e.to_string())?
    } else {
        raw_tar
    };

    match opts.file.as_deref() {
        None | Some("-") => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&final_bytes).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
        Some(out_path) => {
            let mut f = File::create(out_path)
                .map_err(|e| format!("{out_path}: Cannot open: {e}"))?;
            f.write_all(&final_bytes).map_err(|e| e.to_string())?;
        }
    }

    Ok(0)
}

fn read_archive_bytes(opts: &TarOptions) -> Result<Vec<u8>, String> {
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

    let is_gzip_magic = raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    if opts.gzip || is_gzip_magic {
        let mut dec = GzDecoder::new(Cursor::new(raw));
        let mut decompressed = Vec::new();
        dec.read_to_end(&mut decompressed)
            .map_err(|e| format!("gzip decompression failed: {e}"))?;
        Ok(decompressed)
    } else {
        Ok(raw)
    }
}

fn strip_path_components(path: &Path, strip: usize) -> Option<PathBuf> {
    let comps: Vec<_> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    if comps.len() <= strip {
        return None;
    }
    let mut out = PathBuf::new();
    for seg in &comps[strip..] {
        out.push(seg);
    }
    Some(out)
}

fn do_list(opts: &TarOptions) -> Result<i32, String> {
    let tar_bytes = read_archive_bytes(opts)?;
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
    let tar_bytes = read_archive_bytes(opts)?;
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let dest_root = opts.base_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let mut stdout = io::stdout().lock();

    for entry_res in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let Some(rel_path) = strip_path_components(&raw_path, opts.strip_components) else {
            continue;
        };

        if !opts.items.is_empty() {
            let rel_str = rel_path.to_string_lossy();
            let raw_str = raw_path.to_string_lossy();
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
            // Best-effort symlink extraction (WASI supports symlink_at)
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

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(&args)?;
    match opts.mode {
        Mode::Create => do_create(&opts),
        Mode::List => do_list(&opts),
        Mode::Extract => do_extract(&opts),
    }
}
