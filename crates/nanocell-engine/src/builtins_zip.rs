use std::io::{Cursor, Read, Write};

use lexopt::prelude::*;
use nanocell_vfs::{FileType, MkdirOptions, WriteFileOptions, dirname, join_path, normalize_path};
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::builtins::{lexopt_next_str, lexopt_val_str};
use crate::builtins_fs::glob_match;
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

fn resolve_zip_encoding(name: &str) -> Result<&'static encoding_rs::Encoding, String> {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "utf8" | "utf-8" => Ok(encoding_rs::UTF_8),
        "gbk" | "gb2312" | "gb18030" | "cp936" | "zh" | "chinese" => Ok(encoding_rs::GB18030),
        "big5" | "cp950" => Ok(encoding_rs::BIG5),
        "shift-jis" | "shift_jis" | "sjis" | "cp932" | "jp" => Ok(encoding_rs::SHIFT_JIS),
        "euc-kr" | "euckr" | "cp949" | "kr" => Ok(encoding_rs::EUC_KR),
        "cp1252" | "windows-1252" | "latin1" | "iso-8859-1" => Ok(encoding_rs::WINDOWS_1252),
        "cp866" | "ibm866" => Ok(encoding_rs::IBM866),
        "windows-1251" | "cp1251" => Ok(encoding_rs::WINDOWS_1251),
        _ => encoding_rs::Encoding::for_label(lower.as_bytes())
            .ok_or_else(|| format!("unsupported charset '{name}'")),
    }
}

/// Decode raw ZIP entry filename bytes with optional explicit `-O <charset>`, or automatic
/// UTF-8 -> GB18030 (Windows Chinese ZIP) -> Shift-JIS -> Big5 fallback.
fn decode_zip_name(raw: &[u8], explicit: Option<&str>) -> Result<String, String> {
    if let Some(enc_name) = explicit {
        if !enc_name.eq_ignore_ascii_case("auto") {
            let enc = resolve_zip_encoding(enc_name)?;
            let (cow, _, _) = enc.decode(raw);
            return Ok(cow.into_owned());
        }
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return Ok(s.to_string());
    }
    for enc in [encoding_rs::GB18030, encoding_rs::SHIFT_JIS, encoding_rs::BIG5] {
        let (cow, _, had_errors) = enc.decode(raw);
        if !had_errors && !cow.chars().any(|c| c.is_control() && c != '\t') {
            return Ok(cow.into_owned());
        }
    }
    let (cow, _, _) = encoding_rs::GB18030.decode(raw);
    Ok(cow.into_owned())
}

/// Sanitize a ZIP member path to prevent Zip Slip (`..` traversal or leading `/`).
fn sanitize_zip_member(raw: &str) -> Option<String> {
    let forward = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in forward.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn zip_entry_name(display_path: &str, junk_paths: bool) -> String {
    let cleaned = display_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    if junk_paths {
        cleaned
            .rsplit('/')
            .next()
            .unwrap_or(&cleaned)
            .to_string()
    } else {
        cleaned
    }
}

fn collect_zip_inputs(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_path: &str,
    recursive: bool,
    excludes: &[String],
    out: &mut Vec<(String, String, FileType, u32)>,
    err: &mut String,
) -> bool {
    let st = match ctx.vfs.lock().unwrap().stat(vfs_path) {
        Ok(s) => s,
        Err(e) => {
            err.push_str(&format!("zip warning: {display_path}: {}\n", e.message));
            return false;
        }
    };
    let clean_disp = display_path.trim_start_matches("./").trim_start_matches('/');
    if excludes
        .iter()
        .any(|pat| glob_match(pat, clean_disp) || glob_match(pat, display_path))
    {
        return true;
    }

    if st.file_type == FileType::Dir {
        if !clean_disp.is_empty() && clean_disp != "." {
            out.push((
                vfs_path.to_string(),
                display_path.to_string(),
                FileType::Dir,
                st.mode & 0o7777,
            ));
        }
        if recursive {
            let entries = ctx.vfs.lock().unwrap().readdir(vfs_path);
            match entries {
                Ok(mut list) => {
                    list.sort_by(|a, b| a.name.cmp(&b.name));
                    for ent in list {
                        let child_vfs = if vfs_path == "/" {
                            format!("/{}", ent.name)
                        } else {
                            format!("{vfs_path}/{}", ent.name)
                        };
                        let child_disp = if display_path == "." || display_path == "./" {
                            ent.name.clone()
                        } else if display_path.ends_with('/') {
                            format!("{display_path}{}", ent.name)
                        } else {
                            format!("{display_path}/{}", ent.name)
                        };
                        collect_zip_inputs(ctx, &child_vfs, &child_disp, true, excludes, out, err);
                    }
                }
                Err(e) => {
                    err.push_str(&format!("zip warning: {display_path}: {}\n", e.message));
                    return false;
                }
            }
        }
    } else {
        out.push((
            vfs_path.to_string(),
            display_path.to_string(),
            FileType::File,
            st.mode & 0o7777,
        ));
    }
    true
}

// ==================== `zip` ====================

pub async fn run_zip(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut recursive = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut delete_mode = false;
    let mut level: Option<i64> = None;
    let mut password: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('r'))) => recursive = true,
            Ok(Some(Short('q'))) => quiet = true,
            Ok(Some(Short('j'))) => junk_paths = true,
            Ok(Some(Short('d'))) => delete_mode = true,
            Ok(Some(Short('u' | 'f' | 'y' | 'X'))) => {}
            Ok(Some(Short(ch @ '0'..='9'))) => level = Some((ch as u8 - b'0') as i64),
            Ok(Some(Short('P') | Long("password"))) => match lexopt_next_str(&mut parser) {
                Ok(p) => password = Some(p),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"zip error: -P requires a password argument\n")
                        .await;
                    return 16;
                }
            },
            Ok(Some(Short('x'))) => {
                if let Ok(vals) = parser.values() {
                    for v in vals {
                        if let Ok(s) = lexopt_val_str(v) {
                            excludes.push(s);
                        }
                    }
                }
            }
            Ok(Some(Value(val))) => {
                if let Ok(s) = lexopt_val_str(val) {
                    positional.push(s);
                }
            }
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("zip error: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 16;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("zip error: {e}\n").as_bytes())
                    .await;
                return 16;
            }
        }
    }

    if positional.len() < 2 {
        let _ = stderr_pipe
            .write_all_async(b"zip error: Nothing to do! (usage: zip [-rqj0-9] archive.zip files...)\n")
            .await;
        return 12;
    }

    let raw_archive = &positional[0];
    let archive_name = if raw_archive.ends_with(".zip")
        || ctx
            .vfs
            .lock()
            .unwrap()
            .exists(&resolve_path(&ctx.cwd, raw_archive))
    {
        raw_archive.clone()
    } else {
        format!("{raw_archive}.zip")
    };
    let archive_vfs = resolve_path(&ctx.cwd, &archive_name);
    let inputs = &positional[1..];

    let mut out = String::new();
    let mut err = String::new();

    if delete_mode {
        let read_res = ctx.vfs.lock().unwrap().read_file(&archive_vfs);
        let existing_bytes = match read_res {
            Ok(b) => b,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("zip error: {archive_name}: {}\n", e.message).as_bytes())
                    .await;
                return 12;
            }
        };
        let mut reader = match ZipArchive::new(Cursor::new(existing_bytes)) {
            Ok(r) => r,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("zip error: invalid archive '{archive_name}': {e}\n").as_bytes())
                    .await;
                return 12;
            }
        };
        let mut buf = Cursor::new(Vec::new());
        let mut deleted = 0usize;
        {
            let mut writer = ZipWriter::new(&mut buf);
            for idx in 0..reader.len() {
                let Ok(mut entry) = reader.by_index(idx) else {
                    continue;
                };
                let name = entry.name().to_string();
                let should_del = inputs
                    .iter()
                    .any(|pat| glob_match(pat, &name) || glob_match(pat, name.trim_end_matches('/')));
                if should_del {
                    deleted += 1;
                    if !quiet {
                        out.push_str(&format!("deleting: {name}\n"));
                    }
                    continue;
                }
                let mut fopts = SimpleFileOptions::default().compression_method(entry.compression());
                if let Some(m) = entry.unix_mode() {
                    fopts = fopts.unix_permissions(m & 0o7777);
                }
                if entry.is_dir() {
                    let _ = writer.add_directory(&name, fopts);
                } else {
                    let mut data = Vec::new();
                    let _ = entry.read_to_end(&mut data);
                    if writer.start_file(&name, fopts).is_ok() {
                        let _ = writer.write_all(&data);
                    }
                }
            }
            if let Err(e) = writer.finish() {
                let _ = stderr_pipe
                    .write_all_async(format!("zip error: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
        if deleted == 0 {
            let _ = stderr_pipe
                .write_all_async(b"zip error: Nothing to do!\n")
                .await;
            return 12;
        }
        let write_res = ctx.vfs.lock().unwrap().write_file(
            &archive_vfs,
            buf.get_ref(),
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        );
        if let Err(e) = write_res {
            let _ = stderr_pipe
                .write_all_async(format!("zip error: {archive_name}: {}\n", e.message).as_bytes())
                .await;
            return 1;
        }
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        return 0;
    }

    let mut collected = Vec::new();
    for inp in inputs {
        let full = resolve_path(&ctx.cwd, inp);
        collect_zip_inputs(ctx, &full, inp, recursive, &excludes, &mut collected, &mut err);
    }

    if collected.is_empty() {
        if !err.is_empty() {
            let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
        }
        let _ = stderr_pipe
            .write_all_async(b"zip error: Nothing to do!\n")
            .await;
        return 12;
    }

    let compression = if level == Some(0) {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };

    let mut buf = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut buf);
        for (vfs_path, disp_path, ft, mode) in &collected {
            let mut name = zip_entry_name(disp_path, junk_paths);
            if name.is_empty() {
                continue;
            }
            let mut fopts = SimpleFileOptions::default()
                .compression_method(compression)
                .unix_permissions(*mode);
            if let Some(lv) = level {
                if lv > 0 {
                    fopts = fopts.compression_level(Some(lv));
                }
            }
            if *ft == FileType::Dir {
                if junk_paths {
                    continue;
                }
                if !name.ends_with('/') {
                    name.push('/');
                }
                if let Err(e) = writer.add_directory(&name, fopts) {
                    err.push_str(&format!("zip error: {name}: {e}\n"));
                    continue;
                }
                if !quiet {
                    out.push_str(&format!("  adding: {name} (stored 0%)\n"));
                }
            } else {
                let data = match ctx.vfs.lock().unwrap().read_file(vfs_path) {
                    Ok(d) => d,
                    Err(e) => {
                        err.push_str(&format!("zip warning: {disp_path}: {}\n", e.message));
                        continue;
                    }
                };
                if let Some(ref pwd) = password {
                    let enc_opts = fopts.with_aes_encryption(AesMode::Aes256, pwd);
                    if let Err(e) = writer.start_file(&name, enc_opts) {
                        err.push_str(&format!("zip error: {name}: {e}\n"));
                        continue;
                    }
                } else if let Err(e) = writer.start_file(&name, fopts) {
                    err.push_str(&format!("zip error: {name}: {e}\n"));
                    continue;
                }
                if let Err(e) = writer.write_all(&data) {
                    err.push_str(&format!("zip error: {name}: {e}\n"));
                    continue;
                }
                if !quiet {
                    let method_str = if compression == CompressionMethod::Stored {
                        "stored"
                    } else {
                        "deflated"
                    };
                    out.push_str(&format!("  adding: {name} ({method_str})\n"));
                }
            }
        }
        if let Err(e) = writer.finish() {
            let _ = stderr_pipe
                .write_all_async(format!("zip error: {e}\n").as_bytes())
                .await;
            return 1;
        }
    }

    let write_res = ctx.vfs.lock().unwrap().write_file(
        &archive_vfs,
        buf.get_ref(),
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    );
    if let Err(e) = write_res {
        let _ = stderr_pipe
            .write_all_async(format!("zip error: {archive_name}: {}\n", e.message).as_bytes())
            .await;
        return 1;
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if !err.is_empty() {
        let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
    }
    0
}

// ==================== `unzip` ====================

pub async fn run_unzip(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut list_only = false;
    let mut test_only = false;
    let mut to_stdout = false;
    let mut to_stdout_named = false;
    let mut overwrite = true;
    let mut never_overwrite = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut dest_dir: Option<String> = None;
    let mut password: Option<String> = None;
    let mut charset: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('l' | 'v'))) => list_only = true,
            Ok(Some(Short('t'))) => test_only = true,
            Ok(Some(Short('p'))) => to_stdout = true,
            Ok(Some(Short('c'))) => to_stdout_named = true,
            Ok(Some(Short('o'))) => {
                overwrite = true;
                never_overwrite = false;
            }
            Ok(Some(Short('n'))) => {
                never_overwrite = true;
                overwrite = false;
            }
            Ok(Some(Short('q'))) => quiet = true,
            Ok(Some(Short('j'))) => junk_paths = true,
            Ok(Some(Short('a' | 'C' | 'L' | 'u' | 'f'))) => {}
            Ok(Some(Short('P') | Long("password"))) => match lexopt_next_str(&mut parser) {
                Ok(p) => password = Some(p),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"unzip: -P requires a password argument\n")
                        .await;
                    return 10;
                }
            },
            Ok(Some(Short('O') | Short('I') | Long("encoding"))) => {
                match lexopt_next_str(&mut parser) {
                    Ok(enc) => charset = Some(enc),
                    Err(_) => {
                        let _ = stderr_pipe
                            .write_all_async(b"unzip: -O requires a charset argument\n")
                            .await;
                        return 10;
                    }
                }
            }
            Ok(Some(Short('d'))) => match lexopt_next_str(&mut parser) {
                Ok(dir) => dest_dir = Some(dir),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"unzip: -d requires a directory argument\n")
                        .await;
                    return 10;
                }
            },
            Ok(Some(Short('x'))) => {
                if let Ok(vals) = parser.values() {
                    for v in vals {
                        if let Ok(s) = lexopt_val_str(v) {
                            excludes.push(s);
                        }
                    }
                }
            }
            Ok(Some(Value(val))) => {
                if let Ok(s) = lexopt_val_str(val) {
                    positional.push(s);
                }
            }
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("unzip: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 10;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("unzip: {e}\n").as_bytes())
                    .await;
                return 10;
            }
        }
    }

    if positional.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"Usage: unzip [-ltpconqj] [-d exdir] file.zip [files...]\n")
            .await;
        return 10;
    }

    let raw_archive = &positional[0];
    let candidate_a = resolve_path(&ctx.cwd, raw_archive);
    let archive_vfs = if ctx.vfs.lock().unwrap().exists(&candidate_a) {
        candidate_a
    } else if !raw_archive.ends_with(".zip") {
        let with_ext = resolve_path(&ctx.cwd, &format!("{raw_archive}.zip"));
        if ctx.vfs.lock().unwrap().exists(&with_ext) {
            with_ext
        } else {
            candidate_a
        }
    } else {
        candidate_a
    };

    let read_res = ctx.vfs.lock().unwrap().read_file(&archive_vfs);
    let archive_bytes = match read_res {
        Ok(b) => b,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(
                    format!("unzip: cannot find or open {raw_archive}: {}\n", e.message).as_bytes(),
                )
                .await;
            return 9;
        }
    };

    let mut archive = match ZipArchive::new(Cursor::new(archive_bytes)) {
        Ok(a) => a,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("unzip: {raw_archive}: {e}\n").as_bytes())
                .await;
            return 9;
        }
    };

    let includes = &positional[1..];
    let matches_filter = |name: &str| -> bool {
        if !includes.is_empty()
            && !includes
                .iter()
                .any(|pat| glob_match(pat, name) || glob_match(pat, name.trim_end_matches('/')))
        {
            return false;
        }
        if excludes
            .iter()
            .any(|pat| glob_match(pat, name) || glob_match(pat, name.trim_end_matches('/')))
        {
            return false;
        }
        true
    };

    if let Some(ref enc_name) = charset {
        if !enc_name.eq_ignore_ascii_case("auto") {
            if let Err(e) = resolve_zip_encoding(enc_name) {
                let _ = stderr_pipe
                    .write_all_async(format!("unzip: {e}\n").as_bytes())
                    .await;
                return 10;
            }
        }
    }

    if list_only {
        let mut out = String::new();
        out.push_str(&format!("Archive:  {raw_archive}\n"));
        out.push_str("  Length      Date    Time    Name\n");
        out.push_str("---------  ---------- -----   ----\n");
        let mut total_bytes: u64 = 0;
        let mut count: usize = 0;
        for idx in 0..archive.len() {
            let Ok(entry) = archive.by_index_raw(idx) else {
                continue;
            };
            let name = decode_zip_name(entry.name_raw(), charset.as_deref())
                .unwrap_or_else(|_| entry.name().to_string());
            if !matches_filter(&name) {
                continue;
            }
            let sz = entry.size();
            total_bytes = total_bytes.saturating_add(sz);
            count += 1;
            let (date_s, time_s) = match entry.last_modified() {
                Some(dt) => (
                    format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day()),
                    format!("{:02}:{:02}", dt.hour(), dt.minute()),
                ),
                None => ("1980-01-01".to_string(), "00:00".to_string()),
            };
            out.push_str(&format!("{sz:>9}  {date_s} {time_s}   {name}\n"));
        }
        out.push_str("---------                     -------\n");
        let f_word = if count == 1 { "file" } else { "files" };
        out.push_str(&format!("{total_bytes:>9}                     {count} {f_word}\n"));
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        return 0;
    }

    if test_only {
        let mut out = String::new();
        let mut errors = 0usize;
        if !quiet {
            out.push_str(&format!("Archive:  {raw_archive}\n"));
        }
        for idx in 0..archive.len() {
            let (name, encrypted) = match archive.by_index_raw(idx) {
                Ok(e) => (
                    decode_zip_name(e.name_raw(), charset.as_deref())
                        .unwrap_or_else(|_| e.name().to_string()),
                    e.encrypted(),
                ),
                Err(e) => {
                    errors += 1;
                    out.push_str(&format!("    error: {e}\n"));
                    continue;
                }
            };
            if !matches_filter(&name) {
                continue;
            }
            let entry_res = if encrypted {
                match password.as_deref() {
                    Some(pwd) => archive.by_index_decrypt(idx, pwd.as_bytes()),
                    None => {
                        errors += 1;
                        out.push_str(&format!("    testing: {name}   BAD (encrypted, use -P)\n"));
                        continue;
                    }
                }
            } else {
                archive.by_index(idx)
            };
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    errors += 1;
                    out.push_str(&format!("    testing: {name}   BAD ({e})\n"));
                    continue;
                }
            };
            let mut sink = Vec::new();
            match entry.read_to_end(&mut sink) {
                Ok(_) => {
                    if !quiet {
                        out.push_str(&format!("    testing: {name}   OK\n"));
                    }
                }
                Err(e) => {
                    errors += 1;
                    out.push_str(&format!("    testing: {name}   BAD ({e})\n"));
                }
            }
        }
        if errors == 0 {
            if !quiet {
                out.push_str(&format!("No errors detected in compressed data of {raw_archive}.\n"));
            }
        } else {
            out.push_str(&format!("{errors} error(s) detected in {raw_archive}.\n"));
        }
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        return if errors == 0 { 0 } else { 2 };
    }

    if to_stdout || to_stdout_named {
        if to_stdout_named && !quiet {
            let _ = stdout_pipe
                .write_all_async(format!("Archive:  {raw_archive}\n").as_bytes())
                .await;
        }
        for idx in 0..archive.len() {
            let (name, is_dir, encrypted) = match archive.by_index_raw(idx) {
                Ok(e) => {
                    let n = decode_zip_name(e.name_raw(), charset.as_deref())
                        .unwrap_or_else(|_| e.name().to_string());
                    (n, e.is_dir(), e.encrypted())
                }
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("unzip: read error: {e}\n").as_bytes())
                        .await;
                    return 2;
                }
            };
            if is_dir || !matches_filter(&name) {
                continue;
            }
            let entry_res = if encrypted {
                match password.as_deref() {
                    Some(pwd) => archive.by_index_decrypt(idx, pwd.as_bytes()),
                    None => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("unzip: {name}: encrypted entry requires -P password\n")
                                    .as_bytes(),
                            )
                            .await;
                        return 82;
                    }
                }
            } else {
                archive.by_index(idx)
            };
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("unzip: {name}: {e}\n").as_bytes())
                        .await;
                    return 2;
                }
            };
            let mut data = Vec::new();
            if let Err(e) = entry.read_to_end(&mut data) {
                let _ = stderr_pipe
                    .write_all_async(format!("unzip: {name}: {e}\n").as_bytes())
                    .await;
                return 2;
            }
            if to_stdout_named {
                let _ = stdout_pipe
                    .write_all_async(format!("  inflating: {name}  \n").as_bytes())
                    .await;
            }
            let _ = stdout_pipe.write_all_async(&data).await;
        }
        return 0;
    }

    // Extract to filesystem
    let base_dir = match dest_dir {
        Some(ref d) => {
            let full = resolve_path(&ctx.cwd, d);
            let mkdir_res = ctx.vfs.lock().unwrap().mkdir(
                &full,
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            );
            if let Err(e) = mkdir_res {
                let _ = stderr_pipe
                    .write_all_async(format!("unzip: cannot create directory '{d}': {}\n", e.message).as_bytes())
                    .await;
                return 50;
            }
            full
        }
        None => ctx.cwd.clone(),
    };

    let mut out = String::new();
    let mut err = String::new();
    let mut had_err = false;
    if !quiet {
        out.push_str(&format!("Archive:  {raw_archive}\n"));
    }

    for idx in 0..archive.len() {
        let (raw_name, is_dir, encrypted, unix_mode, compression) = match archive.by_index_raw(idx) {
            Ok(e) => {
                let n = decode_zip_name(e.name_raw(), charset.as_deref())
                    .unwrap_or_else(|_| e.name().to_string());
                (
                    n,
                    e.is_dir(),
                    e.encrypted(),
                    e.unix_mode(),
                    e.compression(),
                )
            }
            Err(e) => {
                had_err = true;
                err.push_str(&format!("unzip: read error: {e}\n"));
                continue;
            }
        };
        if !matches_filter(&raw_name) {
            continue;
        }
        let Some(safe_rel) = sanitize_zip_member(&raw_name) else {
            had_err = true;
            err.push_str(&format!(
                "unzip: skipped unsafe path '{raw_name}' (path traversal rejected)\n"
            ));
            continue;
        };

        let rel_path = if junk_paths {
            if is_dir {
                continue;
            }
            safe_rel.rsplit('/').next().unwrap_or(&safe_rel).to_string()
        } else {
            safe_rel
        };

        let target_vfs = join_path(&[&base_dir, &rel_path]).unwrap_or_else(|_| {
            format!("{base_dir}/{rel_path}")
        });

        if is_dir {
            if let Err(e) = ctx.vfs.lock().unwrap().mkdir(
                &target_vfs,
                MkdirOptions {
                    recursive: true,
                    mode: unix_mode.map(|m| m & 0o7777),
                },
            ) {
                had_err = true;
                err.push_str(&format!("unzip: {rel_path}: {}\n", e.message));
            } else if !quiet {
                out.push_str(&format!("   creating: {rel_path}/\n"));
            }
            continue;
        }

        if never_overwrite && ctx.vfs.lock().unwrap().exists(&target_vfs) {
            continue;
        }
        let _ = overwrite;

        let entry_res = if encrypted {
            match password.as_deref() {
                Some(pwd) => archive.by_index_decrypt(idx, pwd.as_bytes()),
                None => {
                    had_err = true;
                    err.push_str(&format!(
                        "unzip: {rel_path}: encrypted entry requires -P password\n"
                    ));
                    continue;
                }
            }
        } else {
            archive.by_index(idx)
        };
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                had_err = true;
                err.push_str(&format!("unzip: {rel_path}: {e}\n"));
                continue;
            }
        };

        let mut data = Vec::new();
        if let Err(e) = entry.read_to_end(&mut data) {
            had_err = true;
            err.push_str(&format!("unzip: {rel_path}: {e}\n"));
            continue;
        }

        let parent = dirname(&target_vfs).unwrap_or_else(|_| "/".to_string());
        if parent != "/" {
            let _ = ctx.vfs.lock().unwrap().mkdir(
                &parent,
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            );
        }

        let mode = unix_mode.map(|m| m & 0o7777).filter(|&m| m != 0);
        if let Err(e) = ctx.vfs.lock().unwrap().write_file(
            &target_vfs,
            &data,
            WriteFileOptions {
                recursive: true,
                mode,
            },
        ) {
            had_err = true;
            err.push_str(&format!("unzip: {rel_path}: {}\n", e.message));
            continue;
        }
        if !quiet {
            let verb = if compression == CompressionMethod::Stored {
                "extracting"
            } else {
                "inflating"
            };
            out.push_str(&format!("  {verb}: {rel_path}\n"));
        }
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if !err.is_empty() {
        let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
    }
    if had_err { 2 } else { 0 }
}
