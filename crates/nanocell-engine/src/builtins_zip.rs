use std::io::{Cursor, Read, Write};

use lexopt::prelude::*;
use nanocell_vfs::{FileType, MkdirOptions, WriteFileOptions, dirname, join_path};
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::builtins::{
    BuiltinErr, BuiltinResult, lexopt_str, lexopt_val_str, resolve_encoding, resolve_path,
    vfs_read_bytes, vfs_write_bytes,
};
use crate::builtins_fs::glob_match;
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

/// Decode raw ZIP entry filename bytes with optional explicit `-O <charset>`, or automatic
/// UTF-8 -> GB18030 (Windows Chinese ZIP) -> Shift-JIS -> Big5 fallback.
fn decode_zip_name(raw: &[u8], explicit: Option<&str>) -> Result<String, String> {
    if let Some(enc_name) = explicit
        && !enc_name.eq_ignore_ascii_case("auto")
    {
        let enc = resolve_encoding(enc_name)
            .ok_or_else(|| format!("unsupported charset '{enc_name}'"))?;
        let (cow, _, _) = enc.decode(raw);
        return Ok(cow.into_owned());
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
    (!parts.is_empty()).then(|| parts.join("/"))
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

pub(crate) async fn run_zip(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut recursive = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut delete_mode = false;
    let mut level: Option<i64> = None;
    let mut password: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let parse_res: Result<(), BuiltinErr> = (|| {
        let mut parser = lexopt::Parser::from_args(args.iter());
        while let Some(arg) = parser.next()? {
            match arg {
                Short('r') => recursive = true,
                Short('q') => quiet = true,
                Short('j') => junk_paths = true,
                Short('d') => delete_mode = true,
                Short('u' | 'f' | 'y' | 'X') => {}
                Short(ch @ '0'..='9') => level = Some((ch as u8 - b'0') as i64),
                Short('P') | Long("password") => {
                    password = Some(
                        lexopt_str(&mut parser).map_err(|_| "-P requires a password argument")?,
                    );
                }
                Short('x') => {
                    if let Ok(vals) = parser.values() {
                        for v in vals {
                            if let Ok(s) = lexopt_val_str(v) {
                                excludes.push(s);
                            }
                        }
                    }
                }
                Value(val) => {
                    if let Ok(s) = lexopt_val_str(val) {
                        positional.push(s);
                    }
                }
                other => return Err(other.unexpected().into()),
            }
        }
        Ok(())
    })();
    parse_res.map_err(|e| e.with_code(16))?;

    if positional.len() < 2 {
        return Err(BuiltinErr::code(
            12,
            "Nothing to do! (usage: zip [-rqj0-9] archive.zip files...)",
        ));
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
    let inputs = &positional[1..];

    let mut out = String::new();
    let mut err = String::new();

    if delete_mode {
        let existing_bytes = vfs_read_bytes(ctx, &archive_name).map_err(|e| e.with_code(12))?;
        let mut reader = ZipArchive::new(Cursor::new(existing_bytes))
            .map_err(|e| BuiltinErr::code(12, format!("invalid archive '{archive_name}': {e}")))?;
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
                let mut fopts =
                    SimpleFileOptions::default().compression_method(entry.compression());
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
            writer.finish().map_err(|e| BuiltinErr::msg(e.to_string()))?;
        }
        if deleted == 0 {
            return Err(BuiltinErr::code(12, "Nothing to do!"));
        }
        vfs_write_bytes(
            ctx,
            &archive_name,
            buf.get_ref(),
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )?;
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        return Ok(0);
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
        return Err(BuiltinErr::code(12, "Nothing to do!"));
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
            if let Some(lv) = level
                && lv > 0
            {
                fopts = fopts.compression_level(Some(lv));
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
                let start_res = if let Some(ref pwd) = password {
                    writer.start_file(&name, fopts.with_aes_encryption(AesMode::Aes256, pwd))
                } else {
                    writer.start_file(&name, fopts)
                };
                if let Err(e) = start_res.and_then(|()| writer.write_all(&data).map_err(Into::into))
                {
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
        writer.finish().map_err(|e| BuiltinErr::msg(e.to_string()))?;
    }

    vfs_write_bytes(
        ctx,
        &archive_name,
        buf.get_ref(),
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )?;

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if !err.is_empty() {
        let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
    }
    Ok(0)
}

// ==================== `unzip` ====================

struct ZipEntryMeta {
    name: String,
    is_dir: bool,
    encrypted: bool,
    unix_mode: Option<u32>,
    compression: CompressionMethod,
    size: u64,
    last_modified: Option<zip::DateTime>,
}

fn read_entry_meta(
    archive: &mut ZipArchive<Cursor<Vec<u8>>>,
    idx: usize,
    charset: Option<&str>,
) -> Result<ZipEntryMeta, String> {
    let e = archive.by_index_raw(idx).map_err(|e| e.to_string())?;
    let name = decode_zip_name(e.name_raw(), charset).unwrap_or_else(|_| e.name().to_string());
    Ok(ZipEntryMeta {
        name,
        is_dir: e.is_dir(),
        encrypted: e.encrypted(),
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

fn read_zip_entry(
    archive: &mut ZipArchive<Cursor<Vec<u8>>>,
    idx: usize,
    encrypted: bool,
    password: Option<&str>,
) -> Result<Vec<u8>, ZipReadErr> {
    let mut entry = if encrypted {
        let pwd = password.ok_or(ZipReadErr::NeedPassword)?;
        archive.by_index_decrypt(idx, pwd.as_bytes())
    } else {
        archive.by_index(idx)
    }
    .map_err(|e| ZipReadErr::Other(e.to_string()))?;
    let mut data = Vec::new();
    entry
        .read_to_end(&mut data)
        .map_err(|e| ZipReadErr::Other(e.to_string()))?;
    Ok(data)
}

pub(crate) async fn run_unzip(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut list_only = false;
    let mut test_only = false;
    let mut to_stdout = false;
    let mut to_stdout_named = false;
    let mut never_overwrite = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut dest_dir: Option<String> = None;
    let mut password: Option<String> = None;
    let mut charset: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let parse_res: Result<(), BuiltinErr> = (|| {
        let mut parser = lexopt::Parser::from_args(args.iter());
        while let Some(arg) = parser.next()? {
            match arg {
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
                    password = Some(
                        lexopt_str(&mut parser).map_err(|_| "-P requires a password argument")?,
                    );
                }
                Short('O' | 'I') | Long("encoding") => {
                    charset = Some(
                        lexopt_str(&mut parser).map_err(|_| "-O requires a charset argument")?,
                    );
                }
                Short('d') => {
                    dest_dir = Some(
                        lexopt_str(&mut parser).map_err(|_| "-d requires a directory argument")?,
                    );
                }
                Short('x') => {
                    if let Ok(vals) = parser.values() {
                        for v in vals {
                            if let Ok(s) = lexopt_val_str(v) {
                                excludes.push(s);
                            }
                        }
                    }
                }
                Value(val) => {
                    if let Ok(s) = lexopt_val_str(val) {
                        positional.push(s);
                    }
                }
                other => return Err(other.unexpected().into()),
            }
        }
        Ok(())
    })();
    parse_res.map_err(|e| e.with_code(10))?;

    if positional.is_empty() {
        return Err(BuiltinErr::raw(
            10,
            "Usage: unzip [-ltpconqj] [-d exdir] file.zip [files...]",
        ));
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

    let archive_bytes = ctx
        .vfs
        .lock()
        .unwrap()
        .read_file(&archive_vfs)
        .map_err(|e| BuiltinErr::code(9, format!("cannot find or open {raw_archive}: {}", e.message)))?;

    let mut archive = ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|e| BuiltinErr::code(9, format!("{raw_archive}: {e}")))?;

    let includes = &positional[1..];
    let matches_filter = |name: &str| -> bool {
        let stripped = name.trim_end_matches('/');
        if !includes.is_empty()
            && !includes
                .iter()
                .any(|pat| glob_match(pat, name) || glob_match(pat, stripped))
        {
            return false;
        }
        !excludes
            .iter()
            .any(|pat| glob_match(pat, name) || glob_match(pat, stripped))
    };

    if let Some(ref enc_name) = charset
        && !enc_name.eq_ignore_ascii_case("auto")
        && resolve_encoding(enc_name).is_none()
    {
        return Err(BuiltinErr::code(10, format!("unsupported charset '{enc_name}'")));
    }

    if list_only {
        let mut out = format!(
            "Archive:  {raw_archive}\n  Length      Date    Time    Name\n---------  ---------- -----   ----\n"
        );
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
            out.push_str(&format!("{:>9}  {date_s} {time_s}   {}\n", meta.size, meta.name));
        }
        let f_word = if count == 1 { "file" } else { "files" };
        out.push_str(&format!(
            "---------                     -------\n{total_bytes:>9}                     {count} {f_word}\n"
        ));
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        return Ok(0);
    }

    if test_only {
        let mut out = String::new();
        let mut errors = 0usize;
        if !quiet {
            out.push_str(&format!("Archive:  {raw_archive}\n"));
        }
        for idx in 0..archive.len() {
            let meta = match read_entry_meta(&mut archive, idx, charset.as_deref()) {
                Ok(m) => m,
                Err(e) => {
                    errors += 1;
                    out.push_str(&format!("    error: {e}\n"));
                    continue;
                }
            };
            if !matches_filter(&meta.name) {
                continue;
            }
            match read_zip_entry(&mut archive, idx, meta.encrypted, password.as_deref()) {
                Ok(_) => {
                    if !quiet {
                        out.push_str(&format!("    testing: {}   OK\n", meta.name));
                    }
                }
                Err(ZipReadErr::NeedPassword) => {
                    errors += 1;
                    out.push_str(&format!("    testing: {}   BAD (encrypted, use -P)\n", meta.name));
                }
                Err(ZipReadErr::Other(e)) => {
                    errors += 1;
                    out.push_str(&format!("    testing: {}   BAD ({e})\n", meta.name));
                }
            }
        }
        if errors == 0 {
            if !quiet {
                out.push_str(&format!(
                    "No errors detected in compressed data of {raw_archive}.\n"
                ));
            }
        } else {
            out.push_str(&format!("{errors} error(s) detected in {raw_archive}.\n"));
        }
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        return Ok(if errors == 0 { 0 } else { 2 });
    }

    if to_stdout || to_stdout_named {
        if to_stdout_named && !quiet {
            let _ = stdout_pipe
                .write_all_async(format!("Archive:  {raw_archive}\n").as_bytes())
                .await;
        }
        for idx in 0..archive.len() {
            let meta = read_entry_meta(&mut archive, idx, charset.as_deref())
                .map_err(|e| BuiltinErr::code(2, format!("read error: {e}")))?;
            if meta.is_dir || !matches_filter(&meta.name) {
                continue;
            }
            let data = read_zip_entry(&mut archive, idx, meta.encrypted, password.as_deref())
                .map_err(|e| match e {
                    ZipReadErr::NeedPassword => BuiltinErr::code(
                        82,
                        format!("{}: encrypted entry requires -P password", meta.name),
                    ),
                    ZipReadErr::Other(msg) => BuiltinErr::code(2, format!("{}: {msg}", meta.name)),
                })?;
            if to_stdout_named {
                let _ = stdout_pipe
                    .write_all_async(format!("  inflating: {}  \n", meta.name).as_bytes())
                    .await;
            }
            let _ = stdout_pipe.write_all_async(&data).await;
        }
        return Ok(0);
    }

    // Extract to filesystem
    let base_dir = match dest_dir {
        Some(ref d) => {
            let full = resolve_path(&ctx.cwd, d);
            ctx.vfs
                .lock()
                .unwrap()
                .mkdir(
                    &full,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )
                .map_err(|e| {
                    BuiltinErr::code(50, format!("cannot create directory '{d}': {}", e.message))
                })?;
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
        let meta = match read_entry_meta(&mut archive, idx, charset.as_deref()) {
            Ok(m) => m,
            Err(e) => {
                had_err = true;
                err.push_str(&format!("unzip: read error: {e}\n"));
                continue;
            }
        };
        if !matches_filter(&meta.name) {
            continue;
        }
        let Some(safe_rel) = sanitize_zip_member(&meta.name) else {
            had_err = true;
            err.push_str(&format!(
                "unzip: skipped unsafe path '{}' (path traversal rejected)\n",
                meta.name
            ));
            continue;
        };

        let rel_path = if junk_paths {
            if meta.is_dir {
                continue;
            }
            safe_rel.rsplit('/').next().unwrap_or(&safe_rel).to_string()
        } else {
            safe_rel
        };

        let target_vfs =
            join_path(&[&base_dir, &rel_path]).unwrap_or_else(|_| format!("{base_dir}/{rel_path}"));

        if meta.is_dir {
            if let Err(e) = ctx.vfs.lock().unwrap().mkdir(
                &target_vfs,
                MkdirOptions {
                    recursive: true,
                    mode: meta.unix_mode.map(|m| m & 0o7777),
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

        let data = match read_zip_entry(&mut archive, idx, meta.encrypted, password.as_deref()) {
            Ok(d) => d,
            Err(ZipReadErr::NeedPassword) => {
                had_err = true;
                err.push_str(&format!(
                    "unzip: {rel_path}: encrypted entry requires -P password\n"
                ));
                continue;
            }
            Err(ZipReadErr::Other(e)) => {
                had_err = true;
                err.push_str(&format!("unzip: {rel_path}: {e}\n"));
                continue;
            }
        };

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

        let mode = meta.unix_mode.map(|m| m & 0o7777).filter(|&m| m != 0);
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
            let verb = if meta.compression == CompressionMethod::Stored {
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
    Ok(if had_err { 2 } else { 0 })
}
