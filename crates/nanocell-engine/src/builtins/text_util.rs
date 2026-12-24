use std::fmt::Write as _;
use std::collections::BTreeMap;

use encoding_rs::Encoding;
use lexopt::prelude::*;
use nanocell_vfs::WriteFileOptions;
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, lexopt_os, lexopt_str, normalize_cli_args,
    read_one_input, resolve_encoding, resolve_path, vfs_read_bytes, vfs_write_bytes,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_iconv_encoding(name: &str) -> Result<&'static Encoding, BuiltinErr> {
    resolve_encoding(name)
        .ok_or_else(|| BuiltinErr::msg(format!("conversion from/to '{name}' is not supported")))
}

fn detect_encoding_auto(bytes: &[u8]) -> &'static Encoding {
    if let Some((enc, _)) = Encoding::for_bom(bytes) {
        return enc;
    }
    let sample = &bytes[..bytes.len().min(65_536)];
    if std::str::from_utf8(sample).is_ok() {
        return encoding_rs::UTF_8;
    }
    // Trim up to 3 trailing bytes in case a 64 KiB sample cut through a multi-byte char.
    let utf8_trimmed = if sample.len() == 65_536 {
        let mut valid_len = sample.len();
        while valid_len > sample.len().saturating_sub(4)
            && std::str::from_utf8(&sample[..valid_len]).is_err()
        {
            valid_len -= 1;
        }
        valid_len > sample.len().saturating_sub(4) && std::str::from_utf8(&sample[..valid_len]).is_ok()
    } else {
        false
    };
    if utf8_trimmed {
        return encoding_rs::UTF_8;
    }
    for enc in [
        encoding_rs::GB18030,
        encoding_rs::SHIFT_JIS,
        encoding_rs::BIG5,
        encoding_rs::EUC_KR,
    ] {
        let (_, _, had_err) = enc.decode(sample);
        if !had_err {
            return enc;
        }
    }
    encoding_rs::WINDOWS_1252
}

// ==================== `iconv` ====================

pub(crate) async fn run_iconv(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut from_enc: Option<String> = None;
    let mut to_enc: Option<String> = None;
    let mut output_file: Option<String> = None;
    let mut ignore_errors = false;
    let mut list_only = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                let help = "Usage: iconv [-f FROM_ENC] [-t TO_ENC] [-c] [-o OUT] [FILE...]\n\
                    \x20 -f, --from-code=ENC   input encoding (default: auto; supports gbk/gb18030/utf-8/utf-16le/big5/shift-jis/...)\n\
                    \x20 -t, --to-code=ENC     output encoding (default: utf-8; suffix //IGNORE supported)\n\
                    \x20 -c                    discard unconvertible characters\n\
                    \x20 -o, --output=FILE     write output to FILE\n\
                    \x20 -l, --list            list common supported encodings\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return Ok(0);
            }
            Short('l') | Long("list") => list_only = true,
            Short('c') => ignore_errors = true,
            Short('s') | Long("silent") => {}
            Short('f') | Long("from-code") => from_enc = Some(lexopt_str(&mut parser)?),
            Short('t') | Long("to-code") => to_enc = Some(lexopt_str(&mut parser)?),
            Short('o') | Long("output") => output_file = Some(lexopt_str(&mut parser)?),
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    if list_only {
        let list = "UTF-8\nUTF-16LE\nUTF-16BE\nGBK\nGB18030\nGB2312\nBIG5\nSHIFT_JIS\nEUC-JP\nEUC-KR\nISO-8859-1\nWINDOWS-1252\nWINDOWS-1251\nKOI8-R\nIBM866\n";
        let _ = stdout_pipe.write_all_async(list.as_bytes()).await;
        return Ok(0);
    }

    let to_spec = to_enc.as_deref().unwrap_or("utf-8");
    if to_spec.to_ascii_uppercase().contains("//IGNORE")
        || to_spec.to_ascii_uppercase().contains("//TRANSLIT")
    {
        ignore_errors = true;
    }
    let dst_enc = resolve_iconv_encoding(to_spec)?;
    let explicit_src = match from_enc.as_deref() {
        None | Some("auto") | Some("AUTO") => None,
        Some(spec) => Some(resolve_iconv_encoding(spec)?),
    };

    // Streaming 64 KiB fast path when writing to stdout: O(1) RAM (~256 KiB) with early EPIPE exit.
    if output_file.is_none() {
        let targets: Vec<String> = if files.is_empty() {
            vec!["-".to_string()]
        } else {
            files
        };
        let mut stdin_used = false;
        let mut buf = vec![0u8; 64 * 1024];
        let mut decoded_chunk = String::with_capacity(64 * 1024 * 2);
        let mut encoded_chunk: Vec<u8> = Vec::with_capacity(64 * 1024 * 2);

        let mut src_enc: Option<&'static encoding_rs::Encoding> = explicit_src;
        let mut decoder: Option<encoding_rs::Decoder> = explicit_src.map(|e| e.new_decoder());
        let mut encoder = dst_enc.new_encoder();

        let flush_decoded_chunk = |text: &str,
                                   enc: &mut encoding_rs::Encoder,
                                   out: &mut Vec<u8>|
         -> Result<(), BuiltinErr> {
            out.clear();
            if dst_enc == encoding_rs::UTF_8 {
                out.extend_from_slice(text.as_bytes());
            } else if dst_enc == encoding_rs::UTF_16LE {
                out.reserve(text.len() * 2);
                for u in text.encode_utf16() {
                    out.extend_from_slice(&u.to_le_bytes());
                }
            } else if dst_enc == encoding_rs::UTF_16BE {
                out.reserve(text.len() * 2);
                for u in text.encode_utf16() {
                    out.extend_from_slice(&u.to_be_bytes());
                }
            } else {
                let mut rem = text;
                while !rem.is_empty() {
                    let needed = enc
                        .max_buffer_length_from_utf8_if_no_unmappables(rem.len())
                        .unwrap_or(rem.len() * 4 + 32)
                        .min(256 * 1024);
                    let start = out.len();
                    out.resize(start + needed, 0);
                    let (res, read, written) = enc.encode_from_utf8_without_replacement(
                        rem,
                        &mut out[start..],
                        false,
                    );
                    out.truncate(start + written);
                    rem = &rem[read..];
                    match res {
                        encoding_rs::EncoderResult::InputEmpty => break,
                        encoding_rs::EncoderResult::OutputFull => {}
                        encoding_rs::EncoderResult::Unmappable(_) => {
                            if !ignore_errors {
                                return Err(format!(
                                    "cannot convert some characters to {} (pass -c to ignore)",
                                    dst_enc.name()
                                )
                                .into());
                            }
                        }
                    }
                }
            }
            Ok(())
        };

        let process_bytes = |chunk: &[u8],
                                 is_last: bool,
                                 src_enc: &mut Option<&'static encoding_rs::Encoding>,
                                 decoder: &mut Option<encoding_rs::Decoder>,
                                 encoder: &mut encoding_rs::Encoder,
                                 decoded_chunk: &mut String,
                                 encoded_chunk: &mut Vec<u8>|
         -> Result<(), BuiltinErr> {
            let active_src = *src_enc.get_or_insert_with(|| detect_encoding_auto(chunk));
            let dec = decoder.get_or_insert_with(|| active_src.new_decoder());
            decoded_chunk.clear();
            let mut rem = chunk;
            loop {
                let cap = dec
                    .max_utf8_buffer_length(rem.len())
                    .unwrap_or(rem.len() * 3 + 16);
                decoded_chunk.reserve(cap);
                let (res, read, had_err) = dec.decode_to_string(rem, decoded_chunk, is_last);
                if had_err && !ignore_errors && explicit_src.is_some() {
                    return Err(format!(
                        "illegal input sequence for encoding {} (pass -c to ignore)",
                        active_src.name()
                    )
                    .into());
                }
                rem = &rem[read..];
                match res {
                    encoding_rs::CoderResult::InputEmpty => break,
                    encoding_rs::CoderResult::OutputFull => {}
                }
            }
            if ignore_errors && decoded_chunk.contains('\u{FFFD}') {
                let cleaned = decoded_chunk.replace('\u{FFFD}', "");
                flush_decoded_chunk(&cleaned, encoder, encoded_chunk)?;
            } else {
                flush_decoded_chunk(decoded_chunk, encoder, encoded_chunk)?;
            }
            Ok(())
        };

        for (ti, f) in targets.iter().enumerate() {
            let is_final_target = ti + 1 == targets.len();
            if ctx.is_cancelled() || stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                return Ok(141);
            }
            if f == "-" {
                if stdin_used {
                    continue;
                }
                stdin_used = true;
                loop {
                    if ctx.is_cancelled() || stdout_pipe.is_read_closed() {
                        stdin_pipe.close_read();
                        return Ok(141);
                    }
                    let n = std::future::poll_fn(|cx| stdin_pipe.poll_read_slice(cx, &mut buf))
                        .await
                        .unwrap_or(0);
                    let eof = n == 0;
                    if n > 0 || (eof && is_final_target) {
                        process_bytes(
                            &buf[..n],
                            eof && is_final_target,
                            &mut src_enc,
                            &mut decoder,
                            &mut encoder,
                            &mut decoded_chunk,
                            &mut encoded_chunk,
                        )?;
                        if !encoded_chunk.is_empty()
                            && !stdout_pipe.write_all_async(&encoded_chunk).await
                        {
                            stdin_pipe.close_read();
                            return Ok(141);
                        }
                    }
                    if eof {
                        break;
                    }
                }
            } else {
                let full = resolve_path(&ctx.cwd, f);
                let mut reader = crate::builtins::VfsChunkReader::open(ctx, &full, 0, None)
                    .map_err(|e| BuiltinErr::msg(format!("{f}: {}", e.message)))?;
                loop {
                    if ctx.is_cancelled() || stdout_pipe.is_read_closed() {
                        return Ok(141);
                    }
                    let n = reader
                        .read_chunk(&mut buf)
                        .map_err(|e| BuiltinErr::msg(format!("{f}: {}", e.message)))?;
                    let eof = n == 0;
                    if n > 0 || (eof && is_final_target) {
                        process_bytes(
                            &buf[..n],
                            eof && is_final_target,
                            &mut src_enc,
                            &mut decoder,
                            &mut encoder,
                            &mut decoded_chunk,
                            &mut encoded_chunk,
                        )?;
                        if !encoded_chunk.is_empty()
                            && !stdout_pipe.write_all_async(&encoded_chunk).await
                        {
                            return Ok(141);
                        }
                    }
                    if eof {
                        break;
                    }
                }
            }
        }
        // Flush any final encoder state (e.g. ISO-2022-JP shift-out).
        if dst_enc != encoding_rs::UTF_8
            && dst_enc != encoding_rs::UTF_16LE
            && dst_enc != encoding_rs::UTF_16BE
        {
            let mut tail = [0u8; 32];
            let (_, _, written) = encoder.encode_from_utf8_without_replacement("", &mut tail, true);
            if written > 0 {
                let _ = stdout_pipe.write_all_async(&tail[..written]).await;
            }
        }
        return Ok(0);
    }

    let mut input_bytes = Vec::new();
    if files.is_empty() {
        input_bytes = stdin_pipe.drain_all_async().await;
    } else {
        let mut stdin_used = false;
        for f in &files {
            let (b, _) = read_one_input(ctx, f, stdin_pipe, &mut stdin_used, None).await?;
            input_bytes.extend_from_slice(&b);
        }
    }

    let src_enc = explicit_src.unwrap_or_else(|| detect_encoding_auto(&input_bytes));
    let (decoded, _, had_decode_err) = src_enc.decode(&input_bytes);
    if had_decode_err && !ignore_errors && explicit_src.is_some() {
        return Err(format!(
            "illegal input sequence for encoding {} (pass -c to ignore)",
            src_enc.name()
        )
        .into());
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
            return Err(format!(
                "cannot convert some characters to {} (pass -c to ignore)",
                dst_enc.name()
            )
            .into());
        }
        encoded.into_owned()
    };

    if let Some(ref out_p) = output_file {
        vfs_write_bytes(
            ctx,
            out_p,
            &out_bytes,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )?;
    } else {
        let _ = stdout_pipe.write_all_async(&out_bytes).await;
    }
    Ok(0)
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

pub(crate) async fn run_line_ending_conv(
    to_dos: bool,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let cmd = if to_dos { "unix2dos" } else { "dos2unix" };
    let mut newfile_mode = false;
    let mut strip_bom = !to_dos;
    let mut quiet = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                let _ = stdout_pipe
                    .write_all_async(
                        format!(
                            "Usage: {cmd} [-n IN OUT] [-r|--remove-bom] [-m|--add-bom] [-q] [FILE...]\n"
                        )
                        .as_bytes(),
                    )
                    .await;
                return Ok(0);
            }
            Short('n') | Long("newfile") => newfile_mode = true,
            Short('r') | Long("remove-bom") => strip_bom = true,
            Short('k' | 'f' | 'o') | Long("keepdate" | "force" | "oldfile") => {}
            Short('q') | Long("quiet") => quiet = true,
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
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
        fn push_dos2unix_bytes(bytes: &[u8], pending_cr: &mut bool, out: &mut Vec<u8>) {
            for &b in bytes {
                if *pending_cr {
                    if b == b'\n' {
                        out.push(b'\n');
                        *pending_cr = false;
                    } else if b == b'\r' {
                        out.push(b'\r');
                    } else {
                        out.push(b'\r');
                        out.push(b);
                        *pending_cr = false;
                    }
                } else if b == b'\r' {
                    *pending_cr = true;
                } else {
                    out.push(b);
                }
            }
        }

        // Stream 64 KiB chunks so large stdin pipes never double-buffer in RAM.
        let mut read_buf = vec![0u8; 64 * 1024];
        let mut out = Vec::with_capacity(64 * 1024);
        let mut bom_buf: Vec<u8> = Vec::new();
        let mut bom_done = to_dos || !strip_bom;
        let mut pending_cr = false;
        let mut prev_was_cr = false;

        loop {
            if ctx.is_cancelled() || stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                return Ok(141);
            }
            let n = match std::future::poll_fn(|cx| stdin_pipe.poll_read_slice(cx, &mut read_buf))
                .await
            {
                Ok(n) => n,
                Err(_) => 0,
            };
            let mut slice: &[u8] = &read_buf[..n];
            if !bom_done {
                let need = 3usize.saturating_sub(bom_buf.len());
                let take = need.min(slice.len());
                bom_buf.extend_from_slice(&slice[..take]);
                slice = &slice[take..];
                if bom_buf.len() == 3 || n == 0 {
                    bom_done = true;
                    if bom_buf.as_slice() != [0xEF, 0xBB, 0xBF] {
                        push_dos2unix_bytes(&bom_buf, &mut pending_cr, &mut out);
                    }
                    bom_buf.clear();
                } else {
                    continue;
                }
            }

            if to_dos {
                for &b in slice {
                    if b == b'\n' && !prev_was_cr {
                        out.push(b'\r');
                    }
                    out.push(b);
                    prev_was_cr = b == b'\r';
                }
            } else {
                push_dos2unix_bytes(slice, &mut pending_cr, &mut out);
                if n == 0 && pending_cr {
                    out.push(b'\r');
                    pending_cr = false;
                }
            }

            if !out.is_empty() {
                if !stdout_pipe.write_all_async(&out).await {
                    return Ok(141);
                }
                out.clear();
            }
            if n == 0 {
                break;
            }
        }
        return Ok(0);
    }

    if newfile_mode {
        if !files.len().is_multiple_of(2) {
            return Err("-n requires pairs of INFILE OUTFILE".into());
        }
        for pair in files.chunks_exact(2) {
            let raw = vfs_read_bytes(ctx, &pair[0])?;
            vfs_write_bytes(
                ctx,
                &pair[1],
                &transform(&raw),
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )?;
        }
        return Ok(0);
    }

    let mut exit_code = 0;
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let read_res = crate::lock_vfs(&ctx.vfs).and_then(|mut vfs| {
            let mode = vfs.stat(&full).ok().map(|s| s.mode);
            vfs.read_file(&full).map(|b| (b, mode))
        });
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
        let write_res = crate::lock_vfs(&ctx.vfs).and_then(|mut vfs| {
            vfs.write_file(
                &full,
                &converted,
                WriteFileOptions {
                    recursive: false,
                    mode,
                },
            )
        });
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
    Ok(exit_code)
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

pub(crate) async fn run_jo(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut array_mode = false;
    let mut pretty = false;
    let mut skip_empty = false;
    let mut items: Vec<String> = Vec::new();

    // Preserve negative numeric literals (e.g. `jo -a -1 -2.5`) and dash-prefixed k=v tokens
    // as positional values before `--`, while delegating all flag parsing to `lexopt`.
    let normalized = normalize_cli_args(args, |a| {
        if a.starts_with('-')
            && a.len() > 1
            && (a.parse::<f64>().is_ok() || a.contains('=') || a.contains('@'))
        {
            ArgAction::Replace(format!("\0{a}"), false)
        } else {
            ArgAction::Pass
        }
    });

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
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
                return Ok(0);
            }
            Short('a') => array_mode = true,
            Short('p') => pretty = true,
            Short('n') => skip_empty = true,
            Short('B' | 'e') => {}
            Short('s') => items.push("-s".to_string()),
            Value(val) => {
                let s = lexopt_os(val)?;
                items.push(s.strip_prefix('\0').unwrap_or(&s).to_string());
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if items.is_empty() && array_mode {
        let raw_in = String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned();
        items.extend(raw_in.lines().map(str::to_string));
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
                let bytes = vfs_read_bytes(ctx, v)?;
                let parsed = serde_json::from_slice::<JsonValue>(&bytes)
                    .map_err(|e| BuiltinErr::msg(format!("{v}: invalid JSON: {e}")))?;
                obj.insert(k.to_string(), parsed);
            } else if let Some((k, v)) = item.split_once(":=") {
                let parsed = serde_json::from_str::<JsonValue>(v)
                    .map_err(|e| BuiltinErr::msg(format!("invalid JSON for '{k}': {e}")))?;
                obj.insert(k.to_string(), parsed);
            } else if let Some((k, v)) = item.split_once('=') {
                if skip_empty && v.is_empty() {
                    next_force_str = false;
                    continue;
                }
                obj.insert(k.to_string(), coerce_jo_value(v, next_force_str));
            } else if let Some((k, v)) = item.split_once('@') {
                let b = vfs_read_bytes(ctx, v)?;
                let s = String::from_utf8_lossy(&b).trim_end_matches('\n').to_string();
                obj.insert(k.to_string(), JsonValue::String(s));
            } else {
                return Err(format!("argument '{item}' is neither k=v nor k:=json").into());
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
    Ok(0)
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

fn push_gron_key(path_buf: &mut String, key: &str) {
    if is_js_ident(key) {
        path_buf.push('.');
        path_buf.push_str(key);
    } else {
        let escaped = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
        path_buf.push('[');
        path_buf.push_str(&escaped);
        path_buf.push(']');
    }
}

#[cfg(test)]
fn flatten_gron_buf(val: &JsonValue, path_buf: &mut String, emit: &mut impl FnMut(&str, &str)) {
    match val {
        JsonValue::Object(map) => {
            emit(path_buf, "{}");
            for (k, v) in map {
                let saved = path_buf.len();
                push_gron_key(path_buf, k);
                flatten_gron_buf(v, path_buf, emit);
                path_buf.truncate(saved);
            }
        }
        JsonValue::Array(arr) => {
            emit(path_buf, "[]");
            for (idx, v) in arr.iter().enumerate() {
                let saved = path_buf.len();
                let _ = write!(path_buf, "[{idx}]");
                flatten_gron_buf(v, path_buf, emit);
                path_buf.truncate(saved);
            }
        }
        other => {
            let lit = serde_json::to_string(other).unwrap_or_else(|_| "null".to_string());
            emit(path_buf, &lit);
        }
    }
}

#[cfg(test)]
fn flatten_gron(val: &JsonValue, path: &str, out: &mut Vec<String>) {
    let mut path_buf = path.to_string();
    flatten_gron_buf(val, &mut path_buf, &mut |p, rhs| {
        out.push(format!("{p} = {rhs};"));
    });
}

/// Iterative streaming gron emission: O(D) path buffer, O(1) output chunk buffer,
/// and direct leaf emission for `-v` (`values_only`) without building or re-parsing paths.
async fn stream_gron_output(
    root: &JsonValue,
    values_only: bool,
    stdout_pipe: &BytePipe,
) {
    const FLUSH_THRESHOLD: usize = 32 * 1024;
    let mut out = String::with_capacity(FLUSH_THRESHOLD);

    if values_only {
        let mut stack: Vec<&JsonValue> = vec![root];
        while let Some(val) = stack.pop() {
            if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                return;
            }
            match val {
                JsonValue::Object(map) => {
                    // Push in reverse so pop order preserves original map iteration order.
                    let children: Vec<&JsonValue> = map.values().collect();
                    for v in children.into_iter().rev() {
                        stack.push(v);
                    }
                }
                JsonValue::Array(arr) => {
                    for v in arr.iter().rev() {
                        stack.push(v);
                    }
                }
                other => {
                    let lit = serde_json::to_string(other).unwrap_or_else(|_| "null".to_string());
                    out.push_str(&lit);
                    out.push('\n');
                    if out.len() >= FLUSH_THRESHOLD {
                        if !stdout_pipe.write_all_async(out.as_bytes()).await {
                            return;
                        }
                        out.clear();
                    }
                }
            }
        }
    } else {
        enum Step<'a> {
            Visit(&'a JsonValue),
            PushKey(&'a str, &'a JsonValue),
            PushIdx(usize, &'a JsonValue),
            Truncate(usize),
        }
        let mut path_buf = String::from("json");
        let mut stack: Vec<Step<'_>> = vec![Step::Visit(root)];
        while let Some(step) = stack.pop() {
            if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                return;
            }
            match step {
                Step::Truncate(saved) => {
                    path_buf.truncate(saved);
                }
                Step::PushKey(k, v) => {
                    let saved = path_buf.len();
                    push_gron_key(&mut path_buf, k);
                    stack.push(Step::Truncate(saved));
                    stack.push(Step::Visit(v));
                }
                Step::PushIdx(idx, v) => {
                    let saved = path_buf.len();
                    let _ = write!(path_buf, "[{idx}]");
                    stack.push(Step::Truncate(saved));
                    stack.push(Step::Visit(v));
                }
                Step::Visit(val) => match val {
                    JsonValue::Object(map) => {
                        out.push_str(&path_buf);
                        out.push_str(" = {};\n");
                        let entries: Vec<(&str, &JsonValue)> =
                            map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                        for (k, v) in entries.into_iter().rev() {
                            stack.push(Step::PushKey(k, v));
                        }
                    }
                    JsonValue::Array(arr) => {
                        out.push_str(&path_buf);
                        out.push_str(" = [];\n");
                        for (idx, v) in arr.iter().enumerate().rev() {
                            stack.push(Step::PushIdx(idx, v));
                        }
                    }
                    other => {
                        let lit =
                            serde_json::to_string(other).unwrap_or_else(|_| "null".to_string());
                        out.push_str(&path_buf);
                        out.push_str(" = ");
                        out.push_str(&lit);
                        out.push_str(";\n");
                    }
                },
            }
            if out.len() >= FLUSH_THRESHOLD {
                if !stdout_pipe.write_all_async(out.as_bytes()).await {
                    return;
                }
                out.clear();
            }
        }
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
}

#[derive(Debug, Clone)]
enum GronStep {
    Key(String),
    Index(usize),
}

const MAX_GRON_PATH_DEPTH: usize = 128;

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
        if steps.len() >= MAX_GRON_PATH_DEPTH {
            return Err(format!(
                "gron path nesting depth exceeds limit ({MAX_GRON_PATH_DEPTH})"
            ));
        }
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

/// Split a gron assignment (`lhs = rhs;`) on the first `=` outside quoted strings/keys
/// so keys like `json["a=b"] = 1;` round-trip cleanly.
fn split_gron_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'=' {
            return Some((&line[..i], &line[i + 1..]));
        }
        i += 1;
    }
    None
}

fn ungron_text(input: &str) -> Result<JsonValue, String> {
    let mut root = SparseNode::Leaf(JsonValue::Null);
    let mut saw_any = false;
    for (line_no, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs_raw)) = split_gron_assignment(line) else {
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

pub(crate) async fn run_gron(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut ungron = false;
    let mut values_only = false;
    let mut file: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                let help = "Usage: gron [-u|--ungron] [-v|--values] [FILE]\n\n\
                    Make JSON greppable by flattening into discrete assignment statements,\n\
                    or pass -u/--ungron to reconstruct valid JSON from grepped lines.\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return Ok(0);
            }
            Short('u') | Long("ungron") => ungron = true,
            Short('v') | Long("values") => values_only = true,
            Short('m' | 'n' | 'c') | Long("monochrome" | "nocolor" | "colorize") => {}
            Value(val) => file = Some(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    let mut stdin_used = false;
    let raw_bytes = match file.as_deref() {
        None => stdin_pipe.drain_all_async().await,
        Some(path) => read_one_input(ctx, path, stdin_pipe, &mut stdin_used, None).await?.0,
    };
    let raw = String::from_utf8_lossy(&raw_bytes);

    if ungron {
        let val = ungron_text(&raw)?;
        let out = serde_json::to_string_pretty(&val).unwrap_or_default();
        let _ = stdout_pipe
            .write_all_async(format!("{out}\n").as_bytes())
            .await;
    } else {
        let parsed: JsonValue = serde_json::from_str(&raw)
            .map_err(|e| BuiltinErr::msg(format!("failed to parse JSON: {e}")))?;
        stream_gron_output(&parsed, values_only, stdout_pipe).await;
    }
    Ok(0)
}

#[cfg(test)]
mod gron_tests {
    use super::*;

    #[test]
    fn gron_and_ungron_handle_equals_inside_quoted_keys() {
        let orig: JsonValue = serde_json::json!({
            "a=b": 1,
            "nested": { "k=1": "v=2" }
        });
        let mut lines = Vec::new();
        flatten_gron(&orig, "json", &mut lines);
        let flat = lines.join("\n");
        assert!(flat.contains(r#"json["a=b"] = 1;"#), "got: {flat}");

        let reconstructed = ungron_text(&flat).unwrap();
        assert_eq!(reconstructed, orig);

        // `-v` value extraction splits on `=` outside quotes
        let vals: Vec<String> = lines
            .iter()
            .filter_map(|l| {
                split_gron_assignment(l)
                    .map(|(_, v)| v.trim().trim_end_matches(';').trim().to_string())
            })
            .filter(|v| v != "{}" && v != "[]")
            .collect();
        assert!(vals.contains(&"1".to_string()), "vals={vals:?}");
        assert!(vals.contains(&"\"v=2\"".to_string()), "vals={vals:?}");
    }
}
