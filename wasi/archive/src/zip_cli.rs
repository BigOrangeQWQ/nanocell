use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::common::{
    COPY_BUF_SIZE, copy_bounded, decode_entry_name, ensure_no_symlink_components,
    ensure_parent_dir, glob_match, matches_filters, max_extract_bytes, next_str, resolve_encoding,
    sanitize_member_path,
};

fn unique_temp_path(archive_path: &str) -> String {
    for n in 0u32.. {
        let cand = format!("{archive_path}.nanocell-tmp-{n}");
        if !Path::new(&cand).exists() {
            return cand;
        }
    }
    format!("{archive_path}.nanocell-tmp")
}

fn zip_err(code: i32, msg: impl std::fmt::Display) -> i32 {
    let _ = writeln!(io::stderr(), "zip error: {msg}");
    code
}

fn unzip_err(code: i32, msg: impl std::fmt::Display) -> i32 {
    let _ = writeln!(io::stderr(), "unzip: {msg}");
    code
}

fn file_unix_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = is_dir;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if is_dir { 0o755 } else { 0o644 }
    }
}

fn zip_entry_name(display_path: &str, junk_paths: bool) -> String {
    let cleaned = display_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    if junk_paths {
        cleaned.rsplit('/').next().unwrap_or(&cleaned).to_string()
    } else {
        cleaned
    }
}

const MAX_ZIP_RECURSION_DEPTH: usize = 256;

fn collect_zip_inputs(
    src_path: &Path,
    display_path: &str,
    recursive: bool,
    excludes: &[String],
    out: &mut Vec<(PathBuf, String, bool, u32)>,
) {
    collect_zip_inputs_depth(src_path, display_path, recursive, excludes, 0, out);
}

fn collect_zip_inputs_depth(
    src_path: &Path,
    display_path: &str,
    recursive: bool,
    excludes: &[String],
    depth: usize,
    out: &mut Vec<(PathBuf, String, bool, u32)>,
) {
    if depth > MAX_ZIP_RECURSION_DEPTH {
        let _ = writeln!(io::stderr(), "zip warning: {display_path}: max recursion depth exceeded");
        return;
    }
    let meta = match fs::symlink_metadata(src_path) {
        Ok(m) => m,
        Err(e) => {
            let _ = writeln!(io::stderr(), "zip warning: {display_path}: {e}");
            return;
        }
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let clean_disp = display_path.trim_start_matches("./").trim_start_matches('/');
    if excludes
        .iter()
        .any(|pat| glob_match(pat, clean_disp) || glob_match(pat, display_path))
    {
        return;
    }

    let is_dir = meta.is_dir();
    let mode = file_unix_mode(&meta, is_dir);
    if is_dir {
        if !clean_disp.is_empty() && clean_disp != "." {
            out.push((src_path.to_path_buf(), display_path.to_string(), true, mode));
        }
        if recursive {
            match fs::read_dir(src_path) {
                Ok(rd) => {
                    let mut list: Vec<_> = rd.filter_map(Result::ok).collect();
                    list.sort_by_key(|e| e.file_name());
                    for ent in list {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        let child_disp = if display_path == "." || display_path == "./" {
                            name
                        } else if display_path.ends_with('/') {
                            format!("{display_path}{name}")
                        } else {
                            format!("{display_path}/{name}")
                        };
                        collect_zip_inputs_depth(
                            &ent.path(),
                            &child_disp,
                            true,
                            excludes,
                            depth + 1,
                            out,
                        );
                    }
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "zip warning: {display_path}: {e}");
                }
            }
        }
    } else {
        out.push((src_path.to_path_buf(), display_path.to_string(), false, mode));
    }
}

// ==================== `zip` ====================

pub fn run_zip(args: &[String]) -> Result<i32, String> {
    let mut recursive = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut delete_mode = false;
    let mut level: Option<i64> = None;
    let mut password: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return Ok(zip_err(16, e)),
    } {
        match arg {
            Short('h') | Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: zip [-rqjd0-9] [-P password] [-x exclude...] archive.zip files..."
                );
                return Ok(0);
            }
            Short('r') => recursive = true,
            Short('q') => quiet = true,
            Short('j') => junk_paths = true,
            Short('d') => delete_mode = true,
            Short('u' | 'f' | 'y' | 'X') => {}
            Short(ch @ '0'..='9') => level = Some((ch as u8 - b'0') as i64),
            Short('P') | Long("password") => {
                match next_str(&mut parser, Some("-P requires a password argument")) {
                    Ok(p) => password = Some(p),
                    Err(e) => return Ok(zip_err(16, e)),
                }
            }
            Short('x') => {
                if let Ok(vals) = parser.values() {
                    for v in vals {
                        if let Ok(s) = v.string() {
                            excludes.push(s);
                        }
                    }
                }
            }
            Value(val) => {
                if let Ok(s) = val.string() {
                    positional.push(s);
                }
            }
            other => return Ok(zip_err(16, other.unexpected())),
        }
    }

    if positional.len() < 2 {
        return Ok(zip_err(
            12,
            "Nothing to do! (usage: zip [-rqj0-9] archive.zip files...)",
        ));
    }

    let raw_archive = &positional[0];
    let archive_name = if raw_archive.ends_with(".zip") || Path::new(raw_archive).exists() {
        raw_archive.clone()
    } else {
        format!("{raw_archive}.zip")
    };
    let inputs = &positional[1..];

    if delete_mode {
        let existing_file = match File::open(&archive_name) {
            Ok(f) => f,
            Err(e) => return Ok(zip_err(12, format!("{archive_name}: {e}"))),
        };
        let mut reader = match ZipArchive::new(BufReader::with_capacity(COPY_BUF_SIZE, existing_file)) {
            Ok(r) => r,
            Err(e) => return Ok(zip_err(12, format!("invalid archive '{archive_name}': {e}"))),
        };
        let mut any_match = false;
        for idx in 0..reader.len() {
            let Ok(entry) = reader.by_index_raw(idx) else {
                continue;
            };
            let name = decode_entry_name(entry.name_raw(), None)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());
            if inputs
                .iter()
                .any(|pat| glob_match(pat, &name) || glob_match(pat, name.trim_end_matches('/')))
            {
                any_match = true;
                break;
            }
        }
        if !any_match {
            return Ok(zip_err(12, "Nothing to do!"));
        }
        ensure_parent_dir(Path::new(&archive_name))?;
        let tmp_path = unique_temp_path(&archive_name);
        let tmp_file = match File::create(&tmp_path) {
            Ok(f) => f,
            Err(e) => return Ok(zip_err(14, format!("{tmp_path}: {e}"))),
        };
        let mut deleted = 0usize;
        {
            let mut writer = ZipWriter::new(BufWriter::with_capacity(COPY_BUF_SIZE, tmp_file));
            for idx in 0..reader.len() {
                let Ok(entry) = reader.by_index_raw(idx) else {
                    continue;
                };
                let name = decode_entry_name(entry.name_raw(), None)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());
                let should_del = inputs
                    .iter()
                    .any(|pat| glob_match(pat, &name) || glob_match(pat, name.trim_end_matches('/')));
                if should_del {
                    deleted += 1;
                    if !quiet {
                        let _ = writeln!(io::stdout(), "deleting: {name}");
                    }
                    continue;
                }
                if let Err(e) = writer.raw_copy_file(entry) {
                    drop(writer);
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(zip_err(1, e));
                }
            }
            match writer.finish().and_then(|mut bw| bw.flush().map_err(Into::into)) {
                Ok(()) => {}
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(zip_err(1, e));
                }
            }
        }
        drop(reader);
        if deleted == 0 {
            let _ = fs::remove_file(&tmp_path);
            return Ok(zip_err(12, "Nothing to do!"));
        }
        if let Err(e) = fs::rename(&tmp_path, &archive_name) {
            let _ = fs::remove_file(&tmp_path);
            return Ok(zip_err(14, format!("{archive_name}: {e}")));
        }
        return Ok(0);
    }

    let mut collected = Vec::new();
    for inp in inputs {
        collect_zip_inputs(Path::new(inp), inp, recursive, &excludes, &mut collected);
    }
    if collected.is_empty() {
        return Ok(zip_err(12, "Nothing to do!"));
    }

    let compression = if level == Some(0) {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };

    ensure_parent_dir(Path::new(&archive_name))?;
    let out_file = match File::create(&archive_name) {
        Ok(f) => f,
        Err(e) => return Ok(zip_err(14, format!("{archive_name}: {e}"))),
    };
    let mut writer = ZipWriter::new(BufWriter::with_capacity(COPY_BUF_SIZE, out_file));
    for (src_path, disp_path, is_dir, mode) in &collected {
        let mut name = zip_entry_name(disp_path, junk_paths);
        if name.is_empty() {
            continue;
        }
        let mut fopts = SimpleFileOptions::default()
            .compression_method(compression)
            .unix_permissions(*mode);
        if let Some(lv) = level
            && lv > 0
        {
            fopts = fopts.compression_level(Some(lv));
        }
        if *is_dir {
            if junk_paths {
                continue;
            }
            if !name.ends_with('/') {
                name.push('/');
            }
            if let Err(e) = writer.add_directory(&name, fopts) {
                let _ = writeln!(io::stderr(), "zip error: {name}: {e}");
                continue;
            }
            if !quiet {
                let _ = writeln!(io::stdout(), "  adding: {name} (stored 0%)");
            }
        } else {
            let src_file = match File::open(src_path) {
                Ok(f) => f,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "zip warning: {disp_path}: {e}");
                    continue;
                }
            };
            let start_res = if let Some(ref pwd) = password {
                writer.start_file(&name, fopts.with_aes_encryption(AesMode::Aes256, pwd))
            } else {
                writer.start_file(&name, fopts)
            };
            if let Err(e) = start_res {
                let _ = writeln!(io::stderr(), "zip error: {name}: {e}");
                continue;
            }
            let mut src_reader = BufReader::with_capacity(COPY_BUF_SIZE, src_file);
            if let Err(e) = io::copy(&mut src_reader, &mut writer) {
                let _ = writeln!(io::stderr(), "zip error: {name}: {e}");
                continue;
            }
            if !quiet {
                let method_str = if compression == CompressionMethod::Stored {
                    "stored"
                } else {
                    "deflated"
                };
                let _ = writeln!(io::stdout(), "  adding: {name} ({method_str})");
            }
        }
    }
    if let Err(e) = writer.finish().and_then(|mut bw| bw.flush().map_err(Into::into)) {
        return Ok(zip_err(1, e));
    }
    Ok(0)
}

// ==================== `unzip` ====================

struct ZipEntryMeta {
    name: String,
    is_dir: bool,
    encrypted: bool,
    #[cfg(unix)]
    unix_mode: Option<u32>,
    compression: CompressionMethod,
    size: u64,
    last_modified: Option<zip::DateTime>,
}

fn read_entry_meta<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    charset: Option<&str>,
) -> Result<ZipEntryMeta, String> {
    let e = archive.by_index_raw(idx).map_err(|e| e.to_string())?;
    let name = decode_entry_name(e.name_raw(), charset)
        .map(|(n, _)| n)
        .unwrap_or_else(|_| String::from_utf8_lossy(e.name_raw()).into_owned());
    Ok(ZipEntryMeta {
        is_dir: name.ends_with('/') || e.is_dir(),
        name,
        encrypted: e.encrypted(),
        #[cfg(unix)]
        unix_mode: e.unix_mode(),
        compression: e.compression(),
        size: e.size(),
        last_modified: e.last_modified(),
    })
}

enum ZipReadErr {
    NeedPassword,
    Other(String),
}

fn open_zip_entry<'a, R: Read + Seek>(
    archive: &'a mut ZipArchive<R>,
    idx: usize,
    encrypted: bool,
    password: Option<&str>,
) -> Result<zip::read::ZipFile<'a, R>, ZipReadErr> {
    if encrypted {
        let pwd = password.ok_or(ZipReadErr::NeedPassword)?;
        archive.by_index_decrypt(idx, pwd.as_bytes())
    } else {
        archive.by_index(idx)
    }
    .map_err(|e| ZipReadErr::Other(e.to_string()))
}

pub fn run_unzip(args: &[String]) -> Result<i32, String> {
    let mut list_only = false;
    let mut test_only = false;
    let mut to_stdout = false;
    let mut to_stdout_named = false;
    let mut never_overwrite = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut dest_dir: Option<PathBuf> = None;
    let mut password: Option<String> = None;
    let mut charset: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return Ok(unzip_err(10, e)),
    } {
        match arg {
            Short('h') | Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: unzip [-ltpconqj] [-P password] [-O charset] [-d exdir] file.zip [files...] [-x excludes...]"
                );
                return Ok(0);
            }
            Short('l' | 'v') => list_only = true,
            Short('t') => test_only = true,
            Short('p') => to_stdout = true,
            Short('c') => to_stdout_named = true,
            Short('o') => never_overwrite = false,
            Short('n') => never_overwrite = true,
            Short('q') => quiet = true,
            Short('j') => junk_paths = true,
            Short('a' | 'C' | 'L' | 'u' | 'f') => {}
            Short('P') | Long("password") => {
                match next_str(&mut parser, Some("-P requires a password argument")) {
                    Ok(p) => password = Some(p),
                    Err(e) => return Ok(unzip_err(10, e)),
                }
            }
            Short('O' | 'I') | Long("encoding") => {
                match next_str(&mut parser, Some("-O requires a charset argument")) {
                    Ok(c) => charset = Some(c),
                    Err(e) => return Ok(unzip_err(10, e)),
                }
            }
            Short('d') => {
                match next_str(&mut parser, Some("-d requires a directory argument")) {
                    Ok(d) => dest_dir = Some(PathBuf::from(d)),
                    Err(e) => return Ok(unzip_err(10, e)),
                }
            }
            Short('x') => {
                if let Ok(vals) = parser.values() {
                    for v in vals {
                        if let Ok(s) = v.string() {
                            excludes.push(s);
                        }
                    }
                }
            }
            Value(val) => {
                if let Ok(s) = val.string() {
                    positional.push(s);
                }
            }
            other => return Ok(unzip_err(10, other.unexpected())),
        }
    }

    if positional.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "Usage: unzip [-ltpconqj] [-d exdir] file.zip [files...]"
        );
        return Ok(10);
    }

    if let Some(ref enc_name) = charset
        && !enc_name.eq_ignore_ascii_case("auto")
        && resolve_encoding(enc_name).is_err()
    {
        return Ok(unzip_err(10, format!("unsupported charset '{enc_name}'")));
    }

    let raw_archive = &positional[0];
    let archive_path = if Path::new(raw_archive).exists() || raw_archive.ends_with(".zip") {
        PathBuf::from(raw_archive)
    } else {
        let with_ext = PathBuf::from(format!("{raw_archive}.zip"));
        if with_ext.exists() {
            with_ext
        } else {
            PathBuf::from(raw_archive)
        }
    };

    let archive_file = match File::open(&archive_path) {
        Ok(f) => f,
        Err(e) => return Ok(unzip_err(9, format!("cannot find or open {raw_archive}: {e}"))),
    };
    let mut archive = match ZipArchive::new(BufReader::with_capacity(COPY_BUF_SIZE, archive_file)) {
        Ok(a) => a,
        Err(e) => return Ok(unzip_err(9, format!("{raw_archive}: {e}"))),
    };

    let includes = &positional[1..];
    let matches_filter = |name: &str| -> bool {
        if !matches_filters(name, includes) {
            return false;
        }
        let stripped = name.trim_end_matches('/');
        !excludes
            .iter()
            .any(|pat| glob_match(pat, name) || glob_match(pat, stripped))
    };

    if list_only {
        let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
        let res: io::Result<()> = (|| {
            writeln!(
                stdout,
                "Archive:  {raw_archive}\n  Length      Date    Time    Name\n---------  ---------- -----   ----"
            )?;
            let mut total_bytes: u64 = 0;
            let mut count: usize = 0;
            for idx in 0..archive.len() {
                let Ok(meta) = read_entry_meta(&mut archive, idx, charset.as_deref()) else {
                    continue;
                };
                if !matches_filter(&meta.name) {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(meta.size);
                count += 1;
                let (date_s, time_s) = match meta.last_modified {
                    Some(dt) => (
                        format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day()),
                        format!("{:02}:{:02}", dt.hour(), dt.minute()),
                    ),
                    None => ("1980-01-01".to_string(), "00:00".to_string()),
                };
                writeln!(stdout, "{:>9}  {date_s} {time_s}   {}", meta.size, meta.name)?;
            }
            let f_word = if count == 1 { "file" } else { "files" };
            writeln!(
                stdout,
                "---------                     -------\n{total_bytes:>9}                     {count} {f_word}"
            )?;
            stdout.flush()
        })();
        return match res {
            Ok(()) => Ok(0),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            Err(e) => Err(e.to_string()),
        };
    }

    let limit = max_extract_bytes();
    let mut total_read: u64 = 0;

    if test_only {
        let mut stdout = io::stdout().lock();
        let mut errors = 0usize;
        if !quiet {
            let _ = writeln!(stdout, "Archive:  {raw_archive}");
        }
        for idx in 0..archive.len() {
            let meta = match read_entry_meta(&mut archive, idx, charset.as_deref()) {
                Ok(m) => m,
                Err(e) => {
                    errors += 1;
                    let _ = writeln!(stdout, "    error: {e}");
                    continue;
                }
            };
            if !matches_filter(&meta.name) {
                continue;
            }
            let remaining = limit.saturating_sub(total_read);
            let test_res = open_zip_entry(&mut archive, idx, meta.encrypted, password.as_deref())
                .and_then(|mut entry| {
                    copy_bounded(&mut entry, &mut io::sink(), remaining, false)
                        .map_err(ZipReadErr::Other)
                });
            match test_res {
                Ok(stats) => {
                    total_read = total_read.saturating_add(stats.bytes);
                    if !quiet {
                        let _ = writeln!(stdout, "    testing: {}   OK", meta.name);
                    }
                }
                Err(ZipReadErr::NeedPassword) => {
                    errors += 1;
                    let _ = writeln!(stdout, "    testing: {}   BAD (encrypted, use -P)", meta.name);
                }
                Err(ZipReadErr::Other(e)) => {
                    errors += 1;
                    let _ = writeln!(stdout, "    testing: {}   BAD ({e})", meta.name);
                }
            }
        }
        if errors == 0 {
            if !quiet {
                let _ = writeln!(
                    stdout,
                    "No errors detected in compressed data of {raw_archive}."
                );
            }
        } else {
            let _ = writeln!(stdout, "{errors} error(s) detected in {raw_archive}.");
        }
        stdout.flush().map_err(|e| e.to_string())?;
        return Ok(if errors == 0 { 0 } else { 2 });
    }

    if to_stdout || to_stdout_named {
        let mut stdout = BufWriter::with_capacity(COPY_BUF_SIZE, io::stdout().lock());
        if to_stdout_named && !quiet {
            match write!(stdout, "Archive:  {raw_archive}\n") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                Err(e) => return Err(e.to_string()),
            }
        }
        for idx in 0..archive.len() {
            let meta = match read_entry_meta(&mut archive, idx, charset.as_deref()) {
                Ok(m) => m,
                Err(e) => return Ok(unzip_err(2, format!("read error: {e}"))),
            };
            if meta.is_dir || !matches_filter(&meta.name) {
                continue;
            }
            let remaining = limit.saturating_sub(total_read);
            let mut entry = match open_zip_entry(
                &mut archive,
                idx,
                meta.encrypted,
                password.as_deref(),
            ) {
                Ok(e) => e,
                Err(ZipReadErr::NeedPassword) => {
                    return Ok(unzip_err(
                        82,
                        format!("{}: encrypted entry requires -P password", meta.name),
                    ));
                }
                Err(ZipReadErr::Other(msg)) => {
                    return Ok(unzip_err(2, format!("{}: {msg}", meta.name)));
                }
            };
            if to_stdout_named {
                match write!(stdout, "  inflating: {}  \n", meta.name) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                    Err(e) => return Err(e.to_string()),
                }
            }
            match copy_bounded(&mut entry, &mut stdout, remaining, true) {
                Ok(stats) => {
                    total_read = total_read.saturating_add(stats.bytes);
                    if stats.broken_pipe {
                        return Ok(0);
                    }
                }
                Err(msg) => {
                    return Ok(unzip_err(2, format!("{}: {msg}", meta.name)));
                }
            }
        }
        match stdout.flush() {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Err(e) => return Err(e.to_string()),
        }
        return Ok(0);
    }

    let base_dir = match dest_dir {
        Some(d) => {
            if let Err(e) = fs::create_dir_all(&d) {
                return Ok(unzip_err(
                    50,
                    format!("cannot create directory '{}': {e}", d.display()),
                ));
            }
            d
        }
        None => PathBuf::from("."),
    };

    let mut had_err = false;
    if !quiet {
        let _ = writeln!(io::stdout(), "Archive:  {raw_archive}");
    }

    for idx in 0..archive.len() {
        let meta = match read_entry_meta(&mut archive, idx, charset.as_deref()) {
            Ok(m) => m,
            Err(e) => {
                had_err = true;
                let _ = writeln!(io::stderr(), "unzip: read error: {e}");
                continue;
            }
        };
        if !matches_filter(&meta.name) {
            continue;
        }
        let Some(safe_rel) = sanitize_member_path(&meta.name, 0) else {
            had_err = true;
            let _ = writeln!(
                io::stderr(),
                "unzip: skipped unsafe path '{}' (path traversal rejected)",
                meta.name
            );
            continue;
        };

        let rel_path = if junk_paths {
            if meta.is_dir {
                continue;
            }
            match safe_rel.file_name() {
                Some(f) => PathBuf::from(f),
                None => continue,
            }
        } else {
            safe_rel
        };
        let rel_disp = rel_path.to_string_lossy().replace('\\', "/");
        let target = base_dir.join(&rel_path);

        if let Err(e) = ensure_no_symlink_components(&base_dir, &rel_path) {
            had_err = true;
            let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {e}");
            continue;
        }

        if meta.is_dir {
            if let Err(e) = fs::create_dir_all(&target) {
                had_err = true;
                let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {e}");
            } else if !quiet {
                let _ = writeln!(io::stdout(), "   creating: {rel_disp}/");
            }
            continue;
        }

        if never_overwrite && target.exists() {
            continue;
        }

        let remaining = limit.saturating_sub(total_read);
        let mut entry = match open_zip_entry(
            &mut archive,
            idx,
            meta.encrypted,
            password.as_deref(),
        ) {
            Ok(e) => e,
            Err(ZipReadErr::NeedPassword) => {
                had_err = true;
                let _ = writeln!(
                    io::stderr(),
                    "unzip: {rel_disp}: encrypted entry requires -P password"
                );
                continue;
            }
            Err(ZipReadErr::Other(e)) => {
                had_err = true;
                let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {e}");
                continue;
            }
        };

        if let Err(e) = ensure_parent_dir(&target) {
            had_err = true;
            let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {e}");
            continue;
        }
        let out_file = match File::create(&target) {
            Ok(f) => f,
            Err(e) => {
                had_err = true;
                let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {}: {e}", target.display());
                continue;
            }
        };
        let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, out_file);
        match copy_bounded(&mut entry, &mut writer, remaining, false) {
            Ok(stats) => {
                total_read = total_read.saturating_add(stats.bytes);
            }
            Err(e) => {
                drop(writer);
                let _ = fs::remove_file(&target);
                had_err = true;
                let _ = writeln!(io::stderr(), "unzip: {rel_disp}: {e}");
                continue;
            }
        }
        #[cfg(unix)]
        if let Some(m) = meta.unix_mode.map(|m| m & 0o7777).filter(|&m| m != 0) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(m));
        }
        if !quiet {
            let verb = if meta.compression == CompressionMethod::Stored {
                "extracting"
            } else {
                "inflating"
            };
            let _ = writeln!(io::stdout(), "  {verb}: {rel_disp}");
        }
    }

    Ok(if had_err { 2 } else { 0 })
}
