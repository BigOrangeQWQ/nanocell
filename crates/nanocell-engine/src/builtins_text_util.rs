use std::collections::BTreeMap;

use encoding_rs::Encoding;
use lexopt::prelude::*;
use nanocell_vfs::{WriteFileOptions, join_path, normalize_path};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::builtins::{lexopt_next_str, lexopt_val_str};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

fn resolve_encoding(name: &str) -> Result<&'static Encoding, String> {
    let cleaned = name
        .trim()
        .trim_end_matches("//IGNORE")
        .trim_end_matches("//TRANSLIT")
        .trim_end_matches("//ignore")
        .trim_end_matches("//translit")
        .to_ascii_lowercase();
    match cleaned.as_str() {
        "utf8" | "utf-8" | "utf8-bom" => Ok(encoding_rs::UTF_8),
        "utf16" | "utf-16" | "utf16le" | "utf-16le" => Ok(encoding_rs::UTF_16LE),
        "utf16be" | "utf-16be" => Ok(encoding_rs::UTF_16BE),
        "gbk" | "gb2312" | "gb18030" | "cp936" | "zh" | "chinese" => Ok(encoding_rs::GB18030),
        "big5" | "cp950" => Ok(encoding_rs::BIG5),
        "shift-jis" | "shift_jis" | "sjis" | "cp932" | "jp" => Ok(encoding_rs::SHIFT_JIS),
        "euc-jp" | "eucjp" => Ok(encoding_rs::EUC_JP),
        "euc-kr" | "euckr" | "cp949" | "kr" => Ok(encoding_rs::EUC_KR),
        "latin1" | "iso-8859-1" | "iso8859-1" | "cp1252" | "windows-1252" | "ascii" => {
            Ok(encoding_rs::WINDOWS_1252)
        }
        "windows-1250" | "cp1250" => Ok(encoding_rs::WINDOWS_1250),
        "windows-1251" | "cp1251" => Ok(encoding_rs::WINDOWS_1251),
        "koi8-r" | "koi8r" => Ok(encoding_rs::KOI8_R),
        "ibm866" | "cp866" => Ok(encoding_rs::IBM866),
        _ => Encoding::for_label(cleaned.as_bytes())
            .ok_or_else(|| format!("conversion from/to '{name}' is not supported")),
    }
}

fn detect_encoding_auto(bytes: &[u8]) -> &'static Encoding {
    if let Some((enc, _)) = Encoding::for_bom(bytes) {
        return enc;
    }
    if std::str::from_utf8(bytes).is_ok() {
        return encoding_rs::UTF_8;
    }
    for enc in [
        encoding_rs::GB18030,
        encoding_rs::SHIFT_JIS,
        encoding_rs::BIG5,
        encoding_rs::EUC_KR,
    ] {
        let (_, _, had_err) = enc.decode(bytes);
        if !had_err {
            return enc;
        }
    }
    encoding_rs::WINDOWS_1252
}

// ==================== `iconv` ====================

pub async fn run_iconv(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut from_enc: Option<String> = None;
    let mut to_enc: Option<String> = None;
    let mut output_file: Option<String> = None;
    let mut ignore_errors = false;
    let mut list_only = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: iconv [-f FROM_ENC] [-t TO_ENC] [-c] [-o OUT] [FILE...]\n\
                    \x20 -f, --from-code=ENC   input encoding (default: auto; supports gbk/gb18030/utf-8/utf-16le/big5/shift-jis/...)\n\
                    \x20 -t, --to-code=ENC     output encoding (default: utf-8; suffix //IGNORE supported)\n\
                    \x20 -c                    discard unconvertible characters\n\
                    \x20 -o, --output=FILE     write output to FILE\n\
                    \x20 -l, --list            list common supported encodings\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('l') | Long("list"))) => list_only = true,
            Ok(Some(Short('c'))) => ignore_errors = true,
            Ok(Some(Short('s') | Long("silent"))) => {}
            Ok(Some(Short('f') | Long("from-code"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => from_enc = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("iconv: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Short('t') | Long("to-code"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => to_enc = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("iconv: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Short('o') | Long("output"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => output_file = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("iconv: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => files.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("iconv: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("iconv: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("iconv: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    if list_only {
        let list = "UTF-8\nUTF-16LE\nUTF-16BE\nGBK\nGB18030\nGB2312\nBIG5\nSHIFT_JIS\nEUC-JP\nEUC-KR\nISO-8859-1\nWINDOWS-1252\nWINDOWS-1251\nKOI8-R\nIBM866\n";
        let _ = stdout_pipe.write_all_async(list.as_bytes()).await;
        return 0;
    }

    let to_spec = to_enc.as_deref().unwrap_or("utf-8");
    if to_spec.to_ascii_uppercase().contains("//IGNORE")
        || to_spec.to_ascii_uppercase().contains("//TRANSLIT")
    {
        ignore_errors = true;
    }
    let dst_enc = match resolve_encoding(to_spec) {
        Ok(e) => e,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("iconv: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    let explicit_src = match from_enc.as_deref() {
        None | Some("auto") | Some("AUTO") => None,
        Some(spec) => match resolve_encoding(spec) {
            Ok(e) => Some(e),
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("iconv: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        },
    };

    let mut input_bytes = Vec::new();
    if files.is_empty() {
        input_bytes = stdin_pipe.drain_all_async().await;
    } else {
        let mut stdin_used = false;
        for f in &files {
            if f == "-" {
                if !stdin_used {
                    stdin_used = true;
                    input_bytes.extend_from_slice(&stdin_pipe.drain_all_async().await);
                }
            } else {
                let full = resolve_path(&ctx.cwd, f);
                let read_res = ctx.vfs.lock().unwrap().read_file(&full);
                match read_res {
                    Ok(b) => input_bytes.extend_from_slice(&b),
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("iconv: {f}: {}\n", e.message).as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
        }
    }

    let src_enc = explicit_src.unwrap_or_else(|| detect_encoding_auto(&input_bytes));
    let (decoded, _, had_decode_err) = src_enc.decode(&input_bytes);
    if had_decode_err && !ignore_errors && explicit_src.is_some() {
        let _ = stderr_pipe
            .write_all_async(
                format!(
                    "iconv: illegal input sequence for encoding {} (pass -c to ignore)\n",
                    src_enc.name()
                )
                .as_bytes(),
            )
            .await;
        return 1;
    }
    let clean_text = if ignore_errors && had_decode_err {
        decoded.replace('\u{FFFD}', "")
    } else {
        decoded.into_owned()
    };

    let out_bytes: Vec<u8> = if dst_enc == encoding_rs::UTF_8 {
        clean_text.into_bytes()
    } else if dst_enc == encoding_rs::UTF_16LE {
        let mut out = Vec::with_capacity(clean_text.len() * 2);
        for u in clean_text.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    } else if dst_enc == encoding_rs::UTF_16BE {
        let mut out = Vec::with_capacity(clean_text.len() * 2);
        for u in clean_text.encode_utf16() {
            out.extend_from_slice(&u.to_be_bytes());
        }
        out
    } else {
        let (encoded, _, had_encode_err) = dst_enc.encode(&clean_text);
        if had_encode_err && !ignore_errors {
            let _ = stderr_pipe
                .write_all_async(
                    format!(
                        "iconv: cannot convert some characters to {} (pass -c to ignore)\n",
                        dst_enc.name()
                    )
                    .as_bytes(),
                )
                .await;
            return 1;
        }
        encoded.into_owned()
    };

    if let Some(ref out_p) = output_file {
        let full = resolve_path(&ctx.cwd, out_p);
        let write_res = ctx.vfs.lock().unwrap().write_file(
            &full,
            &out_bytes,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        );
        if let Err(e) = write_res {
            let _ = stderr_pipe
                .write_all_async(format!("iconv: {out_p}: {}\n", e.message).as_bytes())
                .await;
            return 1;
        }
    } else {
        let _ = stdout_pipe.write_all_async(&out_bytes).await;
    }
    0
}

// ==================== `dos2unix` / `unix2dos` ====================

fn convert_dos2unix(bytes: &[u8], strip_bom: bool) -> Vec<u8> {
    let slice = if strip_bom && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        bytes
    };
    let mut out = Vec::with_capacity(slice.len());
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'\r' && i + 1 < slice.len() && slice[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(slice[i]);
            i += 1;
        }
    }
    out
}

fn convert_unix2dos(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 16);
    let mut prev: u8 = 0;
    for &b in bytes {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

pub async fn run_line_ending_conv(
    to_dos: bool,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let cmd = if to_dos { "unix2dos" } else { "dos2unix" };
    let mut newfile_mode = false;
    let mut strip_bom = !to_dos;
    let mut quiet = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let _ = stdout_pipe
                    .write_all_async(
                        format!(
                            "Usage: {cmd} [-n IN OUT] [-r|--remove-bom] [-m|--add-bom] [-q] [FILE...]\n"
                        )
                        .as_bytes(),
                    )
                    .await;
                return 0;
            }
            Ok(Some(Short('n') | Long("newfile"))) => newfile_mode = true,
            Ok(Some(Short('r') | Long("remove-bom"))) => strip_bom = true,
            Ok(Some(
                Short('k')
                | Long("keepdate")
                | Short('f')
                | Long("force")
                | Short('o')
                | Long("oldfile"),
            )) => {}
            Ok(Some(Short('q') | Long("quiet"))) => quiet = true,
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => files.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd}: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd}: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd}: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let transform = |data: &[u8]| -> Vec<u8> {
        if to_dos {
            convert_unix2dos(data)
        } else {
            convert_dos2unix(data, strip_bom)
        }
    };

    if files.is_empty() || (files.len() == 1 && files[0] == "-") {
        let raw = stdin_pipe.drain_all_async().await;
        let out = transform(&raw);
        let _ = stdout_pipe.write_all_async(&out).await;
        return 0;
    }

    if newfile_mode {
        if files.len() % 2 != 0 {
            let _ = stderr_pipe
                .write_all_async(format!("{cmd}: -n requires pairs of INFILE OUTFILE\n").as_bytes())
                .await;
            return 1;
        }
        for pair in files.chunks_exact(2) {
            let src = resolve_path(&ctx.cwd, &pair[0]);
            let dst = resolve_path(&ctx.cwd, &pair[1]);
            let read_res = ctx.vfs.lock().unwrap().read_file(&src);
            let raw = match read_res {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd}: {}: {}\n", pair[0], e.message).as_bytes())
                        .await;
                    return 1;
                }
            };
            let converted = transform(&raw);
            let write_res = ctx.vfs.lock().unwrap().write_file(
                &dst,
                &converted,
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            );
            if let Err(e) = write_res {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd}: {}: {}\n", pair[1], e.message).as_bytes())
                    .await;
                return 1;
            }
        }
        return 0;
    }

    let mut exit_code = 0;
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let read_res = {
            let mut vfs = ctx.vfs.lock().unwrap();
            let mode = vfs.stat(&full).ok().map(|s| s.mode);
            vfs.read_file(&full).map(|b| (b, mode))
        };
        let (raw, mode) = match read_res {
            Ok(v) => v,
            Err(e) => {
                exit_code = 1;
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd}: {f}: {}\n", e.message).as_bytes())
                    .await;
                continue;
            }
        };
        let converted = transform(&raw);
        let write_res = ctx.vfs.lock().unwrap().write_file(
            &full,
            &converted,
            WriteFileOptions {
                recursive: false,
                mode,
            },
        );
        if let Err(e) = write_res {
            exit_code = 1;
            let _ = stderr_pipe
                .write_all_async(format!("{cmd}: {f}: {}\n", e.message).as_bytes())
                .await;
        } else if !quiet {
            let _ = stderr_pipe
                .write_all_async(format!("{cmd}: converting file {f} ...\n").as_bytes())
                .await;
        }
    }
    exit_code
}

// ==================== `jo` (safe JSON constructor) ====================

fn coerce_jo_value(raw: &str, force_string: bool) -> JsonValue {
    if force_string {
        return JsonValue::String(raw.to_string());
    }
    if raw.is_empty() || raw == "null" {
        return JsonValue::Null;
    }
    if raw == "true" {
        return JsonValue::Bool(true);
    }
    if raw == "false" {
        return JsonValue::Bool(false);
    }
    if let Ok(i) = raw.parse::<i64>() {
        return JsonValue::Number(i.into());
    }
    if let Ok(f) = raw.parse::<f64>() {
        if f.is_finite() {
            if let Some(num) = serde_json::Number::from_f64(f) {
                return JsonValue::Number(num);
            }
        }
    }
    // Embedded JSON object or array produced by nested `$(jo ...)`
    let trimmed = raw.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(parsed) = serde_json::from_str::<JsonValue>(trimmed) {
            return parsed;
        }
    }
    JsonValue::String(raw.to_string())
}

pub async fn run_jo(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut array_mode = false;
    let mut pretty = false;
    let mut skip_empty = false;
    let mut items: Vec<String> = Vec::new();

    // Preserve negative numeric literals (e.g. `jo -a -1 -2.5`) and dash-prefixed k=v tokens
    // as positional values before `--`, while delegating all flag parsing to `lexopt`.
    let mut normalized: Vec<String> = Vec::with_capacity(args.len());
    let mut past_dd = false;
    for a in args {
        if !past_dd && a == "--" {
            past_dd = true;
            normalized.push(a.clone());
        } else if !past_dd
            && a.starts_with('-')
            && a.len() > 1
            && (a.parse::<f64>().is_ok() || a.contains('=') || a.contains('@'))
        {
            normalized.push(format!("\0{a}"));
        } else {
            normalized.push(a.clone());
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: jo [-a] [-p] [-n] [--] [word...]\n\n\
                    Build JSON objects or arrays safely without shell quote-escaping pain.\n\
                    \x20 key=val       auto-typed JSON field (int/float/bool/null/nested JSON/string)\n\
                    \x20 key:=json     raw JSON literal value\n\
                    \x20 key@file      read string content from VFS file\n\
                    \x20 key:=@file    read & parse JSON from VFS file\n\
                    \x20 -s key=val    force string value (prefix token with -s)\n\
                    \x20 -a            create a JSON array from words (or stdin lines if empty)\n\
                    \x20 -p            pretty-print JSON\n\
                    \x20 -n            omit keys with empty values\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('a'))) => array_mode = true,
            Ok(Some(Short('p'))) => pretty = true,
            Ok(Some(Short('n'))) => skip_empty = true,
            Ok(Some(Short('B' | 'e'))) => {}
            Ok(Some(Short('s'))) => items.push("-s".to_string()),
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => items.push(s.strip_prefix('\0').unwrap_or(&s).to_string()),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("jo: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("jo: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("jo: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    if items.is_empty() && array_mode {
        let raw_in = String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned();
        for line in raw_in.lines() {
            items.push(line.to_string());
        }
    }

    let result = if array_mode {
        let mut arr = Vec::with_capacity(items.len());
        let mut next_force_str = false;
        for item in &items {
            if item == "-s" {
                next_force_str = true;
                continue;
            }
            if skip_empty && item.is_empty() {
                next_force_str = false;
                continue;
            }
            arr.push(coerce_jo_value(item, next_force_str));
            next_force_str = false;
        }
        JsonValue::Array(arr)
    } else {
        let mut obj = JsonMap::new();
        let mut next_force_str = false;
        for item in &items {
            if item == "-s" {
                next_force_str = true;
                continue;
            }
            if let Some((k, v)) = item.split_once(":=@") {
                let full = resolve_path(&ctx.cwd, v);
                let read_res = ctx.vfs.lock().unwrap().read_file(&full);
                let bytes = match read_res {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("jo: {v}: {}\n", e.message).as_bytes())
                            .await;
                        return 1;
                    }
                };
                match serde_json::from_slice::<JsonValue>(&bytes) {
                    Ok(parsed) => {
                        obj.insert(k.to_string(), parsed);
                    }
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("jo: {v}: invalid JSON: {e}\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            } else if let Some((k, v)) = item.split_once(":=") {
                match serde_json::from_str::<JsonValue>(v) {
                    Ok(parsed) => {
                        obj.insert(k.to_string(), parsed);
                    }
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("jo: invalid JSON for '{k}': {e}\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            } else if let Some((k, v)) = item.split_once('=') {
                if skip_empty && v.is_empty() {
                    next_force_str = false;
                    continue;
                }
                obj.insert(k.to_string(), coerce_jo_value(v, next_force_str));
            } else if let Some((k, v)) = item.split_once('@') {
                let full = resolve_path(&ctx.cwd, v);
                let read_res = ctx.vfs.lock().unwrap().read_file(&full);
                match read_res {
                    Ok(b) => {
                        let s = String::from_utf8_lossy(&b).trim_end_matches('\n').to_string();
                        obj.insert(k.to_string(), JsonValue::String(s));
                    }
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("jo: {v}: {}\n", e.message).as_bytes())
                            .await;
                        return 1;
                    }
                }
            } else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("jo: argument '{item}' is neither k=v nor k:=json\n").as_bytes(),
                    )
                    .await;
                return 1;
            }
            next_force_str = false;
        }
        JsonValue::Object(obj)
    };

    let serialized = if pretty {
        serde_json::to_string_pretty(&result).unwrap_or_default()
    } else {
        serde_json::to_string(&result).unwrap_or_default()
    };
    let _ = stdout_pipe
        .write_all_async(format!("{serialized}\n").as_bytes())
        .await;
    0
}

// ==================== `gron` (greppable JSON & --ungron) ====================

fn is_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn flatten_gron(val: &JsonValue, path: &str, out: &mut Vec<String>) {
    match val {
        JsonValue::Object(map) => {
            out.push(format!("{path} = {{}};"));
            for (k, v) in map {
                let child = if is_js_ident(k) {
                    format!("{path}.{k}")
                } else {
                    let escaped = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
                    format!("{path}[{escaped}]")
                };
                flatten_gron(v, &child, out);
            }
        }
        JsonValue::Array(arr) => {
            out.push(format!("{path} = [];"));
            for (idx, v) in arr.iter().enumerate() {
                let child = format!("{path}[{idx}]");
                flatten_gron(v, &child, out);
            }
        }
        other => {
            let lit = serde_json::to_string(other).unwrap_or_else(|_| "null".to_string());
            out.push(format!("{path} = {lit};"));
        }
    }
}

#[derive(Debug, Clone)]
enum GronStep {
    Key(String),
    Index(usize),
}

fn parse_gron_path(lhs: &str) -> Result<Vec<GronStep>, String> {
    let s = lhs.trim();
    let mut i = 0;
    let bytes = s.as_bytes();
    // Skip root identifier (e.g. `json`)
    while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
        i += 1;
    }
    let mut steps = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                i += 1;
            }
            if i == start {
                return Err(format!("empty key segment in '{lhs}'"));
            }
            steps.push(GronStep::Key(s[start..i].to_string()));
        } else if bytes[i] == b'[' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'"' {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let key: String = serde_json::from_str(&s[start..i])
                    .map_err(|e| format!("invalid quoted key in '{lhs}': {e}"))?;
                if i >= bytes.len() || bytes[i] != b']' {
                    return Err(format!("missing ']' in '{lhs}'"));
                }
                i += 1;
                steps.push(GronStep::Key(key));
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(format!("missing ']' in '{lhs}'"));
                }
                let idx: usize = s[start..i]
                    .parse()
                    .map_err(|_| format!("invalid array index in '{lhs}'"))?;
                i += 1;
                steps.push(GronStep::Index(idx));
            }
        } else {
            return Err(format!("unexpected character in path '{lhs}'"));
        }
    }
    Ok(steps)
}

#[derive(Debug)]
enum SparseNode {
    Obj(BTreeMap<String, SparseNode>),
    Arr(BTreeMap<usize, SparseNode>),
    Leaf(JsonValue),
}

impl SparseNode {
    fn insert(&mut self, steps: &[GronStep], val: JsonValue) {
        if steps.is_empty() {
            match (&mut *self, &val) {
                (SparseNode::Obj(_), JsonValue::Object(m)) if m.is_empty() => {}
                (SparseNode::Arr(_), JsonValue::Array(a)) if a.is_empty() => {}
                _ => {
                    *self = match val {
                        JsonValue::Object(m) if m.is_empty() => SparseNode::Obj(BTreeMap::new()),
                        JsonValue::Array(a) if a.is_empty() => SparseNode::Arr(BTreeMap::new()),
                        other => SparseNode::Leaf(other),
                    };
                }
            }
            return;
        }
        match &steps[0] {
            GronStep::Key(k) => {
                if !matches!(self, SparseNode::Obj(_)) {
                    *self = SparseNode::Obj(BTreeMap::new());
                }
                if let SparseNode::Obj(map) = self {
                    let child = map
                        .entry(k.clone())
                        .or_insert_with(|| SparseNode::Leaf(JsonValue::Null));
                    child.insert(&steps[1..], val);
                }
            }
            GronStep::Index(idx) => {
                if !matches!(self, SparseNode::Arr(_)) {
                    *self = SparseNode::Arr(BTreeMap::new());
                }
                if let SparseNode::Arr(map) = self {
                    let child = map
                        .entry(*idx)
                        .or_insert_with(|| SparseNode::Leaf(JsonValue::Null));
                    child.insert(&steps[1..], val);
                }
            }
        }
    }

    fn into_json(self) -> JsonValue {
        match self {
            SparseNode::Leaf(v) => v,
            SparseNode::Obj(map) => {
                let mut out = JsonMap::new();
                for (k, v) in map {
                    out.insert(k, v.into_json());
                }
                JsonValue::Object(out)
            }
            SparseNode::Arr(map) => {
                let arr: Vec<JsonValue> = map.into_values().map(|v| v.into_json()).collect();
                JsonValue::Array(arr)
            }
        }
    }
}

fn ungron_text(input: &str) -> Result<JsonValue, String> {
    let mut root = SparseNode::Leaf(JsonValue::Null);
    let mut saw_any = false;
    for (line_no, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs_raw)) = line.split_once('=') else {
            return Err(format!("line {}: expected '=' assignment", line_no + 1));
        };
        let rhs = rhs_raw.trim().trim_end_matches(';').trim();
        let val: JsonValue = serde_json::from_str(rhs)
            .map_err(|e| format!("line {}: invalid JSON value '{rhs}': {e}", line_no + 1))?;
        let steps = parse_gron_path(lhs)?;
        root.insert(&steps, val);
        saw_any = true;
    }
    if !saw_any {
        return Ok(JsonValue::Null);
    }
    Ok(root.into_json())
}

pub async fn run_gron(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut ungron = false;
    let mut values_only = false;
    let mut file: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: gron [-u|--ungron] [-v|--values] [FILE]\n\n\
                    Make JSON greppable by flattening into discrete assignment statements,\n\
                    or pass -u/--ungron to reconstruct valid JSON from grepped lines.\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('u') | Long("ungron"))) => ungron = true,
            Ok(Some(Short('v') | Long("values"))) => values_only = true,
            Ok(Some(
                Short('m')
                | Long("monochrome")
                | Short('n')
                | Long("nocolor")
                | Short('c')
                | Long("colorize"),
            )) => {}
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => file = Some(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("gron: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("gron: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("gron: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let raw = match file.as_deref() {
        None | Some("-") => String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned(),
        Some(path) => {
            let full = resolve_path(&ctx.cwd, path);
            let read_res = ctx.vfs.lock().unwrap().read_file(&full);
            match read_res {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("gron: {path}: {}\n", e.message).as_bytes())
                        .await;
                    return 1;
                }
            }
        }
    };

    if ungron {
        match ungron_text(&raw) {
            Ok(val) => {
                let out = serde_json::to_string_pretty(&val).unwrap_or_default();
                let _ = stdout_pipe
                    .write_all_async(format!("{out}\n").as_bytes())
                    .await;
                0
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("gron: {e}\n").as_bytes())
                    .await;
                1
            }
        }
    } else {
        let parsed: JsonValue = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("gron: failed to parse JSON: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        };
        let mut lines = Vec::new();
        flatten_gron(&parsed, "json", &mut lines);
        let out = if values_only {
            lines
                .into_iter()
                .filter_map(|l| l.split_once(" = ").map(|(_, v)| v.trim_end_matches(';').to_string()))
                .filter(|v| v != "{}" && v != "[]")
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            lines.join("\n")
        };
        if !out.is_empty() {
            let _ = stdout_pipe
                .write_all_async(format!("{out}\n").as_bytes())
                .await;
        }
        0
    }
}
