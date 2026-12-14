use std::collections::BTreeMap;

use nanocell_vfs::{FileType, join_path, normalize_path};

use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

// ==================== `file` ====================

struct FileDetection {
    description: String,
    mime_type: &'static str,
    mime_encoding: &'static str,
}

fn detect_bytes(data: &[u8]) -> FileDetection {
    if data.is_empty() {
        return FileDetection {
            description: "empty".to_string(),
            mime_type: "inode/x-empty",
            mime_encoding: "binary",
        };
    }

    // 1. Magic byte signatures
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return FileDetection {
            description: "PNG image data".to_string(),
            mime_type: "image/png",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return FileDetection {
            description: "JPEG image data".to_string(),
            mime_type: "image/jpeg",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return FileDetection {
            description: "GIF image data".to_string(),
            mime_type: "image/gif",
            mime_encoding: "binary",
        };
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return FileDetection {
            description: "RIFF (little-endian) data, Web/P image".to_string(),
            mime_type: "image/webp",
            mime_encoding: "binary",
        };
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return FileDetection {
            description: "RIFF (little-endian) data, WAVE audio".to_string(),
            mime_type: "audio/x-wav",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"%PDF-") {
        return FileDetection {
            description: "PDF document".to_string(),
            mime_type: "application/pdf",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0x1F, 0x8B]) {
        return FileDetection {
            description: "gzip compressed data".to_string(),
            mime_type: "application/gzip",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") || data.starts_with(b"PK\x07\x08") {
        return FileDetection {
            description: "Zip archive data".to_string(),
            mime_type: "application/zip",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"BZh") {
        return FileDetection {
            description: "bzip2 compressed data".to_string(),
            mime_type: "application/x-bzip2",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        return FileDetection {
            description: "XZ compressed data".to_string(),
            mime_type: "application/x-xz",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return FileDetection {
            description: "Zstandard compressed data".to_string(),
            mime_type: "application/zstd",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return FileDetection {
            description: "7-zip archive data".to_string(),
            mime_type: "application/x-7z-compressed",
            mime_encoding: "binary",
        };
    }
    if data.len() >= 262 && &data[257..262] == b"ustar" {
        return FileDetection {
            description: "POSIX tar archive".to_string(),
            mime_type: "application/x-tar",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"\0asm") {
        return FileDetection {
            description: "WebAssembly (wasm) binary module".to_string(),
            mime_type: "application/wasm",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"\x7fELF") {
        let bits = match data.get(4) {
            Some(1) => "32-bit",
            Some(2) => "64-bit",
            _ => "",
        };
        let desc = if bits.is_empty() {
            "ELF executable".to_string()
        } else {
            format!("ELF {bits} executable")
        };
        return FileDetection {
            description: desc,
            mime_type: "application/x-executable",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        return FileDetection {
            description: "Mach-O 64-bit binary".to_string(),
            mime_type: "application/x-mach-binary",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"SQLite format 3\0") {
        return FileDetection {
            description: "SQLite 3.x database".to_string(),
            mime_type: "application/vnd.sqlite3",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"MZ") && data.len() >= 64 {
        return FileDetection {
            description: "PE32 executable (MS Windows)".to_string(),
            mime_type: "application/vnd.microsoft.portable-executable",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"ID3") {
        return FileDetection {
            description: "Audio file with ID3".to_string(),
            mime_type: "audio/mpeg",
            mime_encoding: "binary",
        };
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return FileDetection {
            description: "ISO Media, MP4".to_string(),
            mime_type: "video/mp4",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"OggS") {
        return FileDetection {
            description: "Ogg data".to_string(),
            mime_type: "application/ogg",
            mime_encoding: "binary",
        };
    }
    if data.starts_with(b"BM") && data.len() >= 26 {
        return FileDetection {
            description: "PC bitmap".to_string(),
            mime_type: "image/bmp",
            mime_encoding: "binary",
        };
    }

    // UTF-16 BOM
    if data.starts_with(&[0xFF, 0xFE]) {
        return FileDetection {
            description: "Unicode text, UTF-16, little-endian text".to_string(),
            mime_type: "text/plain",
            mime_encoding: "utf-16le",
        };
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        return FileDetection {
            description: "Unicode text, UTF-16, big-endian text".to_string(),
            mime_type: "text/plain",
            mime_encoding: "utf-16be",
        };
    }

    // 2. Text vs binary heuristic (inspect up to first 64 KiB)
    let sample = &data[..data.len().min(65536)];
    if sample.contains(&0) {
        return FileDetection {
            description: "data".to_string(),
            mime_type: "application/octet-stream",
            mime_encoding: "binary",
        };
    }

    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(_) => {
            // Check if truncated multi-byte UTF-8 at sample boundary
            if sample.len() == 65536 {
                let mut valid_len = sample.len();
                while valid_len > sample.len().saturating_sub(4) && std::str::from_utf8(&sample[..valid_len]).is_err() {
                    valid_len -= 1;
                }
                match std::str::from_utf8(&sample[..valid_len]) {
                    Ok(s) => s,
                    Err(_) => {
                        return FileDetection {
                            description: "data".to_string(),
                            mime_type: "application/octet-stream",
                            mime_encoding: "binary",
                        };
                    }
                }
            } else {
                return FileDetection {
                    description: "data".to_string(),
                    mime_type: "application/octet-stream",
                    mime_encoding: "binary",
                };
            }
        }
    };

    // Reject text with excessive control bytes (excluding \t, \n, \r, \x0c, \x1b)
    let ctrl_count = text
        .bytes()
        .filter(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B))
        .count();
    if ctrl_count * 20 > text.len().max(1) {
        return FileDetection {
            description: "data".to_string(),
            mime_type: "application/octet-stream",
            mime_encoding: "binary",
        };
    }

    let has_utf8_bom = text.starts_with('\u{FEFF}');
    let clean = text.trim_start_matches('\u{FEFF}');
    let is_ascii = clean.is_ascii();
    let enc = if is_ascii && !has_utf8_bom {
        "us-ascii"
    } else {
        "utf-8"
    };
    let enc_label = if has_utf8_bom {
        "UTF-8 Unicode (with BOM) text"
    } else if is_ascii {
        "ASCII text"
    } else {
        "UTF-8 Unicode text"
    };
    let crlf_suffix = if clean.contains("\r\n") {
        ", with CRLF line terminators"
    } else {
        ""
    };

    // Shebang scripts
    if let Some(first_line) = clean.lines().next() {
        if let Some(shebang) = first_line.strip_prefix("#!") {
            let sb = shebang.trim();
            if sb.contains("python") {
                return FileDetection {
                    description: format!("Python script, {enc_label}{crlf_suffix}"),
                    mime_type: "text/x-script.python",
                    mime_encoding: enc,
                };
            }
            if sb.contains("bash") {
                return FileDetection {
                    description: format!("Bourne-Again shell script, {enc_label}{crlf_suffix}"),
                    mime_type: "text/x-shellscript",
                    mime_encoding: enc,
                };
            }
            if sb.contains("sh") {
                return FileDetection {
                    description: format!("POSIX shell script, {enc_label}{crlf_suffix}"),
                    mime_type: "text/x-shellscript",
                    mime_encoding: enc,
                };
            }
            if sb.contains("node") {
                return FileDetection {
                    description: format!("Node.js script, {enc_label}{crlf_suffix}"),
                    mime_type: "text/javascript",
                    mime_encoding: enc,
                };
            }
        }
    }

    let trimmed = clean.trim_start();
    if trimmed.starts_with("<?xml") {
        return FileDetection {
            description: format!("XML 1.0 document, {enc_label}{crlf_suffix}"),
            mime_type: "text/xml",
            mime_encoding: enc,
        };
    }
    let lower_head: String = trimmed.chars().take(64).collect::<String>().to_ascii_lowercase();
    if lower_head.starts_with("<!doctype html") || lower_head.starts_with("<html") {
        return FileDetection {
            description: format!("HTML document, {enc_label}{crlf_suffix}"),
            mime_type: "text/html",
            mime_encoding: enc,
        };
    }
    if lower_head.starts_with("<svg") {
        return FileDetection {
            description: format!("SVG Scalable Vector Graphics image, {enc_label}{crlf_suffix}"),
            mime_type: "image/svg+xml",
            mime_encoding: enc,
        };
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && data.len() <= 256 * 1024
        && serde_json::from_slice::<serde_json::Value>(clean.as_bytes()).is_ok()
    {
        return FileDetection {
            description: "JSON data".to_string(),
            mime_type: "application/json",
            mime_encoding: enc,
        };
    }

    FileDetection {
        description: format!("{enc_label}{crlf_suffix}"),
        mime_type: "text/plain",
        mime_encoding: enc,
    }
}

pub async fn run_file(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut brief = false;
    let mut mime = false;
    let mut mime_type_only = false;
    let mut mime_enc_only = false;
    let mut dereference = false;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--brief" => brief = true,
                "--mime" => mime = true,
                "--mime-type" => mime_type_only = true,
                "--mime-encoding" => mime_enc_only = true,
                "--dereference" => dereference = true,
                "--no-dereference" => dereference = false,
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("file: unrecognized option '{a}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'b' => brief = true,
                    'i' | 'I' => mime = true,
                    'L' => dereference = true,
                    'h' => dereference = false,
                    's' | 'N' | 'p' => {}
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(format!("file: invalid option -- '{other}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
            continue;
        }
        files.push(a.clone());
    }

    if files.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"Usage: file [-biL] [--mime-type] [--mime-encoding] FILE...\n")
            .await;
        return 1;
    }

    let format_det = |det: &FileDetection| -> String {
        if mime_type_only {
            det.mime_type.to_string()
        } else if mime_enc_only {
            det.mime_encoding.to_string()
        } else if mime {
            format!("{}; charset={}", det.mime_type, det.mime_encoding)
        } else {
            det.description.clone()
        }
    };

    let mut out = String::new();
    let mut had_err = false;
    let mut stdin_used = false;

    for f in &files {
        let label = if f == "-" { "/dev/stdin" } else { f.as_str() };
        let det = if f == "-" {
            let bytes = if !stdin_used {
                stdin_used = true;
                stdin_pipe.drain_all_async().await
            } else {
                Vec::new()
            };
            detect_bytes(&bytes)
        } else {
            let full = resolve_path(&ctx.cwd, f);
            let st_res = {
                let mut vfs = ctx.vfs.lock().unwrap();
                if dereference {
                    vfs.stat(&full)
                } else {
                    vfs.lstat(&full)
                }
            };
            match st_res {
                Err(e) => {
                    had_err = true;
                    let msg = format!("cannot open `{f}' ({})", e.message);
                    if brief {
                        out.push_str(&format!("{msg}\n"));
                    } else {
                        out.push_str(&format!("{label}: {msg}\n"));
                    }
                    continue;
                }
                Ok(st) => match st.file_type {
                    FileType::Dir => FileDetection {
                        description: "directory".to_string(),
                        mime_type: "inode/directory",
                        mime_encoding: "binary",
                    },
                    FileType::Symlink => {
                        let target = ctx
                            .vfs
                            .lock()
                            .unwrap()
                            .readlink(&full)
                            .unwrap_or_else(|_| "?".to_string());
                        FileDetection {
                            description: format!("symbolic link to {target}"),
                            mime_type: "inode/symlink",
                            mime_encoding: "binary",
                        }
                    }
                    FileType::File => match ctx.vfs.lock().unwrap().read_file(&full) {
                        Ok(bytes) => detect_bytes(&bytes),
                        Err(e) => {
                            had_err = true;
                            let msg = format!("cannot open `{f}' ({})", e.message);
                            if brief {
                                out.push_str(&format!("{msg}\n"));
                            } else {
                                out.push_str(&format!("{label}: {msg}\n"));
                            }
                            continue;
                        }
                    },
                },
            }
        };

        let rendered = format_det(&det);
        if brief {
            out.push_str(&format!("{rendered}\n"));
        } else {
            out.push_str(&format!("{label}: {rendered}\n"));
        }
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if had_err { 1 } else { 0 }
}

// ==================== `xxd` ====================

fn parse_xxd_num(s: &str) -> Result<i64, String> {
    let trimmed = s.trim();
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let val = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("xxd: invalid number '{s}'"))?
    } else {
        rest.parse::<i64>()
            .map_err(|_| format!("xxd: invalid number '{s}'"))?
    };
    Ok(if neg { -val } else { val })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn xxd_reverse_plain(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2);
    let mut high: Option<u8> = None;
    for &b in input {
        if let Some(n) = hex_nibble(b) {
            if let Some(h) = high.take() {
                out.push((h << 4) | n);
            } else {
                high = Some(n);
            }
        }
    }
    out
}

fn xxd_reverse_dump(input: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(input);
    let mut out: Vec<u8> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((addr_part, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let Ok(offset) = usize::from_str_radix(addr_part.trim(), 16) else {
            continue;
        };
        // Hex section ends at double space before ASCII column (or end of line)
        let hex_section = if let Some(idx) = rest.find("  ") {
            &rest[..idx]
        } else {
            rest
        };
        let bytes = xxd_reverse_plain(hex_section.as_bytes());
        if offset > out.len() {
            out.resize(offset, 0);
        }
        for (k, b) in bytes.into_iter().enumerate() {
            let pos = offset + k;
            if pos < out.len() {
                out[pos] = b;
            } else {
                out.push(b);
            }
        }
    }
    out
}

pub async fn run_xxd(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut reverse = false;
    let mut plain = false;
    let mut uppercase = false;
    let mut c_include = false;
    let mut bits_mode = false;
    let mut cols: Option<usize> = None;
    let mut group: Option<usize> = None;
    let mut max_len: Option<usize> = None;
    let mut seek: i64 = 0;
    let mut display_offset: u64 = 0;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;

    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && (a == "-ps" || a == "-postscript" || a == "-plain") {
            plain = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'r' => reverse = true,
                    'p' => plain = true,
                    'u' => uppercase = true,
                    'i' => c_include = true,
                    'b' => bits_mode = true,
                    'a' => {}
                    'c' | 'g' | 'l' | 's' | 'o' => {
                        let flag = chars[j];
                        let rest: String = chars[j + 1..].iter().collect();
                        let val_str = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = stderr_pipe
                                .write_all_async(
                                    format!("xxd: option requires an argument -- '{flag}'\n")
                                        .as_bytes(),
                                )
                                .await;
                            return 1;
                        };
                        match parse_xxd_num(&val_str) {
                            Ok(n) => match flag {
                                'c' => cols = Some(n.max(1) as usize),
                                'g' => group = Some(n.max(0) as usize),
                                'l' => max_len = Some(n.max(0) as usize),
                                's' => seek = n,
                                'o' => display_offset = n.max(0) as u64,
                                _ => {}
                            },
                            Err(msg) => {
                                let _ = stderr_pipe
                                    .write_all_async(format!("{msg}\n").as_bytes())
                                    .await;
                                return 1;
                            }
                        }
                        break;
                    }
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(format!("xxd: invalid option -- '{other}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        positional.push(a.clone());
        i += 1;
    }

    // Read input bytes
    let input_name = positional.first().map(|s| s.as_str()).unwrap_or("-");
    let raw_data = if input_name == "-" {
        stdin_pipe.drain_all_async().await
    } else {
        let full = resolve_path(&ctx.cwd, input_name);
        if let Some(rest) = full.strip_prefix("/dev/fd/") {
            if let Ok(fd) = rest.parse::<u32>() {
                if let Some((pipe, _)) = extra_fds.get(&fd) {
                    pipe.drain_all_async().await
                } else {
                    let _ = stderr_pipe
                        .write_all_async(format!("xxd: {input_name}: Bad file descriptor\n").as_bytes())
                        .await;
                    return 1;
                }
            } else {
                let _ = stderr_pipe
                    .write_all_async(format!("xxd: {input_name}: No such file or directory\n").as_bytes())
                    .await;
                return 1;
            }
        } else {
            let read_res = ctx.vfs.lock().unwrap().read_file(&full);
            match read_res {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xxd: {input_name}: {}\n", e.message).as_bytes())
                        .await;
                    return 1;
                }
            }
        }
    };

    let output_bytes: Vec<u8> = if reverse {
        if plain {
            xxd_reverse_plain(&raw_data)
        } else {
            xxd_reverse_dump(&raw_data)
        }
    } else {
        let start = if seek >= 0 {
            (seek as usize).min(raw_data.len())
        } else {
            raw_data.len().saturating_sub((-seek) as usize)
        };
        let end = match max_len {
            Some(l) => (start + l).min(raw_data.len()),
            None => raw_data.len(),
        };
        let slice = &raw_data[start..end];
        let mut s = String::new();

        if plain {
            let line_cols = cols.unwrap_or(30);
            for (idx, &b) in slice.iter().enumerate() {
                if uppercase {
                    s.push_str(&format!("{b:02X}"));
                } else {
                    s.push_str(&format!("{b:02x}"));
                }
                if line_cols > 0 && (idx + 1) % line_cols == 0 {
                    s.push('\n');
                }
            }
            if !slice.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
        } else if c_include {
            let var_name: String = if input_name == "-" {
                "stdin".to_string()
            } else {
                input_name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect()
            };
            s.push_str(&format!("unsigned char {var_name}[] = {{\n"));
            let line_cols = cols.unwrap_or(12);
            for (ci, chunk) in slice.chunks(line_cols).enumerate() {
                s.push_str("  ");
                for (bi, &b) in chunk.iter().enumerate() {
                    if bi > 0 {
                        s.push_str(", ");
                    }
                    if uppercase {
                        s.push_str(&format!("0x{b:02X}"));
                    } else {
                        s.push_str(&format!("0x{b:02x}"));
                    }
                }
                if (ci + 1) * line_cols < slice.len() {
                    s.push(',');
                }
                s.push('\n');
            }
            s.push_str(&format!("}};\nunsigned int {var_name}_len = {};\n", slice.len()));
        } else if bits_mode {
            let line_cols = cols.unwrap_or(6);
            for (ci, chunk) in slice.chunks(line_cols).enumerate() {
                let addr = display_offset + (start + ci * line_cols) as u64;
                s.push_str(&format!("{addr:08x}: "));
                for j in 0..line_cols {
                    if j > 0 {
                        s.push(' ');
                    }
                    if j < chunk.len() {
                        s.push_str(&format!("{:08b}", chunk[j]));
                    } else {
                        s.push_str("        ");
                    }
                }
                s.push_str("  ");
                for &b in chunk {
                    s.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
                }
                s.push('\n');
            }
        } else {
            let line_cols = cols.unwrap_or(16);
            let grp = group.unwrap_or(2);
            for (ci, chunk) in slice.chunks(line_cols).enumerate() {
                let addr = display_offset + (start + ci * line_cols) as u64;
                s.push_str(&format!("{addr:08x}: "));
                for j in 0..line_cols {
                    if j < chunk.len() {
                        if uppercase {
                            s.push_str(&format!("{:02X}", chunk[j]));
                        } else {
                            s.push_str(&format!("{:02x}", chunk[j]));
                        }
                    } else {
                        s.push_str("  ");
                    }
                    if grp > 0 && (j + 1) % grp == 0 {
                        s.push(' ');
                    }
                }
                s.push(' ');
                for &b in chunk {
                    s.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
                }
                s.push('\n');
            }
        }
        s.into_bytes()
    };

    if let Some(out_file) = positional.get(1) {
        let full_out = resolve_path(&ctx.cwd, out_file);
        let write_res = ctx
            .vfs
            .lock()
            .unwrap()
            .write_file(&full_out, &output_bytes, nanocell_vfs::WriteFileOptions::default());
        if let Err(e) = write_res {
            let _ = stderr_pipe
                .write_all_async(format!("xxd: {out_file}: {}\n", e.message).as_bytes())
                .await;
            return 1;
        }
    } else if !output_bytes.is_empty() {
        let _ = stdout_pipe.write_all_async(&output_bytes).await;
    }

    0
}
