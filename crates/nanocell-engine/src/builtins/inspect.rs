use std::collections::BTreeMap;

use lexopt::prelude::*;
use nanocell_vfs::FileType;

use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, lexopt_str, lexopt_val_str, normalize_cli_args,
    resolve_path, try_read_pipe_source, vfs_read_bytes, vfs_write_bytes,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

// ==================== `file` ====================

struct FileDetection {
    description: String,
    mime_type: &'static str,
    mime_encoding: &'static str,
}

impl FileDetection {
    fn binary(description: impl Into<String>, mime_type: &'static str) -> Self {
        Self {
            description: description.into(),
            mime_type,
            mime_encoding: "binary",
        }
    }

    fn text(
        description: impl Into<String>,
        mime_type: &'static str,
        mime_encoding: &'static str,
    ) -> Self {
        Self {
            description: description.into(),
            mime_type,
            mime_encoding,
        }
    }
}

type MagicEntry = (usize, &'static [u8], usize, &'static str, &'static str);

const MAGIC_PRE_ELF: &[MagicEntry] = &[
    (0, b"\x89PNG\r\n\x1a\n", 8, "PNG image data", "image/png"),
    (0, &[0xFF, 0xD8, 0xFF], 3, "JPEG image data", "image/jpeg"),
    (0, b"GIF87a", 6, "GIF image data", "image/gif"),
    (0, b"GIF89a", 6, "GIF image data", "image/gif"),
    (0, b"%PDF-", 5, "PDF document", "application/pdf"),
    (0, &[0x1F, 0x8B], 2, "gzip compressed data", "application/gzip"),
    (0, b"PK\x03\x04", 4, "Zip archive data", "application/zip"),
    (0, b"PK\x05\x06", 4, "Zip archive data", "application/zip"),
    (0, b"PK\x07\x08", 4, "Zip archive data", "application/zip"),
    (0, b"BZh", 3, "bzip2 compressed data", "application/x-bzip2"),
    (0, &[0xFD, b'7', b'z', b'X', b'Z', 0x00], 6, "XZ compressed data", "application/x-xz"),
    (0, &[0x28, 0xB5, 0x2F, 0xFD], 4, "Zstandard compressed data", "application/zstd"),
    (0, &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 6, "7-zip archive data", "application/x-7z-compressed"),
    (257, b"ustar", 262, "POSIX tar archive", "application/x-tar"),
    (0, b"\0asm", 4, "WebAssembly (wasm) binary module", "application/wasm"),
];

const MAGIC_POST_ELF: &[MagicEntry] = &[
    (0, &[0xCF, 0xFA, 0xED, 0xFE], 4, "Mach-O 64-bit binary", "application/x-mach-binary"),
    (0, &[0xFE, 0xED, 0xFA, 0xCF], 4, "Mach-O 64-bit binary", "application/x-mach-binary"),
    (0, &[0xCE, 0xFA, 0xED, 0xFE], 4, "Mach-O 64-bit binary", "application/x-mach-binary"),
    (0, &[0xCA, 0xFE, 0xBA, 0xBE], 4, "Mach-O 64-bit binary", "application/x-mach-binary"),
    (0, b"SQLite format 3\0", 16, "SQLite 3.x database", "application/vnd.sqlite3"),
    (0, b"MZ", 64, "PE32 executable (MS Windows)", "application/vnd.microsoft.portable-executable"),
    (0, b"ID3", 3, "Audio file with ID3", "audio/mpeg"),
    (4, b"ftyp", 12, "ISO Media, MP4", "video/mp4"),
    (0, b"OggS", 4, "Ogg data", "application/ogg"),
    (0, b"BM", 26, "PC bitmap", "image/bmp"),
];

const SHEBANG_SIGNATURES: &[(&str, &str, &str)] = &[
    ("python", "Python script", "text/x-script.python"),
    ("bash", "Bourne-Again shell script", "text/x-shellscript"),
    ("sh", "POSIX shell script", "text/x-shellscript"),
    ("node", "Node.js script", "text/javascript"),
];

fn match_magic(data: &[u8], table: &[MagicEntry]) -> Option<FileDetection> {
    table.iter().find_map(|&(off, sig, min_len, desc, mime)| {
        (data.len() >= min_len && data.get(off..off + sig.len()) == Some(sig))
            .then(|| FileDetection::binary(desc, mime))
    })
}

fn detect_bytes(data: &[u8]) -> FileDetection {
    if data.is_empty() {
        return FileDetection::binary("empty", "inode/x-empty");
    }

    // 1. Magic byte signatures
    if data.len() >= 12 && &data[0..4] == b"RIFF" {
        if &data[8..12] == b"WEBP" {
            return FileDetection::binary("RIFF (little-endian) data, Web/P image", "image/webp");
        }
        if &data[8..12] == b"WAVE" {
            return FileDetection::binary("RIFF (little-endian) data, WAVE audio", "audio/x-wav");
        }
    }
    if let Some(det) = match_magic(data, MAGIC_PRE_ELF) {
        return det;
    }
    if data.starts_with(b"\x7fELF") {
        let desc = match data.get(4) {
            Some(1) => "ELF 32-bit executable",
            Some(2) => "ELF 64-bit executable",
            _ => "ELF executable",
        };
        return FileDetection::binary(desc, "application/x-executable");
    }
    if let Some(det) = match_magic(data, MAGIC_POST_ELF) {
        return det;
    }

    // UTF-16 BOM
    if data.starts_with(&[0xFF, 0xFE]) {
        return FileDetection::text(
            "Unicode text, UTF-16, little-endian text",
            "text/plain",
            "utf-16le",
        );
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        return FileDetection::text(
            "Unicode text, UTF-16, big-endian text",
            "text/plain",
            "utf-16be",
        );
    }

    // 2. Text vs binary heuristic (inspect up to first 64 KiB)
    let sample = &data[..data.len().min(65536)];
    let binary_fallback = || FileDetection::binary("data", "application/octet-stream");
    if sample.contains(&0) {
        return binary_fallback();
    }

    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(_) if sample.len() == 65536 => {
            let mut valid_len = sample.len();
            while valid_len > sample.len().saturating_sub(4)
                && std::str::from_utf8(&sample[..valid_len]).is_err()
            {
                valid_len -= 1;
            }
            match std::str::from_utf8(&sample[..valid_len]) {
                Ok(s) => s,
                Err(_) => return binary_fallback(),
            }
        }
        Err(_) => return binary_fallback(),
    };

    // Reject text with excessive control bytes (excluding \t, \n, \r, \x0c, \x1b)
    let ctrl_count = text
        .bytes()
        .filter(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B))
        .count();
    if ctrl_count * 20 > text.len().max(1) {
        return binary_fallback();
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
    if let Some(sb) = clean
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("#!"))
        .map(str::trim)
    {
        for &(needle, label, mime) in SHEBANG_SIGNATURES {
            if sb.contains(needle) {
                return FileDetection::text(format!("{label}, {enc_label}{crlf_suffix}"), mime, enc);
            }
        }
    }

    let trimmed = clean.trim_start();
    if trimmed.starts_with("<?xml") {
        return FileDetection::text(
            format!("XML 1.0 document, {enc_label}{crlf_suffix}"),
            "text/xml",
            enc,
        );
    }
    let lower_head: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_head.starts_with("<!doctype html") || lower_head.starts_with("<html") {
        return FileDetection::text(
            format!("HTML document, {enc_label}{crlf_suffix}"),
            "text/html",
            enc,
        );
    }
    if lower_head.starts_with("<svg") {
        return FileDetection::text(
            format!("SVG Scalable Vector Graphics image, {enc_label}{crlf_suffix}"),
            "image/svg+xml",
            enc,
        );
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && data.len() <= 256 * 1024
        && serde_json::from_slice::<serde_json::Value>(clean.as_bytes()).is_ok()
    {
        return FileDetection::text("JSON data", "application/json", enc);
    }

    FileDetection::text(format!("{enc_label}{crlf_suffix}"), "text/plain", enc)
}

pub(crate) async fn run_file(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut brief = false;
    let mut mime = false;
    let mut mime_type_only = false;
    let mut mime_enc_only = false;
    let mut dereference = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('b') | Long("brief") => brief = true,
            Short('i' | 'I') | Long("mime") => mime = true,
            Long("mime-type") => mime_type_only = true,
            Long("mime-encoding") => mime_enc_only = true,
            Short('L') | Long("dereference") => dereference = true,
            Short('h') | Long("no-dereference") => dereference = false,
            Short('s' | 'N' | 'p') => {}
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if files.is_empty() {
        return Err(BuiltinErr::raw(
            1,
            "Usage: file [-biL] [--mime-type] [--mime-encoding] FILE...",
        ));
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

    let push_entry = |out: &mut String, label: &str, text: &str| {
        if brief {
            out.push_str(&format!("{text}\n"));
        } else {
            out.push_str(&format!("{label}: {text}\n"));
        }
    };

    let mut out = String::new();
    let mut had_err = false;
    let mut stdin_used = false;

    for f in &files {
        let label = if f == "-" { "/dev/stdin" } else { f.as_str() };
        let det = if f == "-" {
            let bytes = if stdin_used {
                Vec::new()
            } else {
                stdin_used = true;
                stdin_pipe.drain_bounded_async(65536).await
            };
            detect_bytes(&bytes)
        } else {
            let full = resolve_path(&ctx.cwd, f);
            let st_res = crate::lock_vfs(&ctx.vfs).and_then(|mut vfs| {
                if dereference {
                    vfs.stat(&full)
                } else {
                    vfs.lstat(&full)
                }
            });
            match st_res {
                Err(e) => {
                    had_err = true;
                    push_entry(&mut out, label, &format!("cannot open `{f}' ({})", e.message));
                    continue;
                }
                Ok(st) => match st.file_type {
                    FileType::Dir => FileDetection::binary("directory", "inode/directory"),
                    FileType::Symlink => {
                        let target = crate::lock_vfs(&ctx.vfs)
                            .and_then(|mut g| g.readlink(&full))
                            .unwrap_or_else(|_| "?".to_string());
                        FileDetection::binary(format!("symbolic link to {target}"), "inode/symlink")
                    }
                    FileType::File => match crate::lock_vfs(&ctx.vfs)
                        .and_then(|mut g| g.read_at(&full, 0, 65536))
                    {
                        Ok(bytes) => detect_bytes(&bytes),
                        Err(e) => {
                            had_err = true;
                            push_entry(
                                &mut out,
                                label,
                                &format!("cannot open `{f}' ({})", e.message),
                            );
                            continue;
                        }
                    },
                },
            }
        };

        push_entry(&mut out, label, &format_det(&det));
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== `xxd` ====================

fn parse_xxd_num(s: &str) -> Result<i64, BuiltinErr> {
    let trimmed = s.trim();
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let val = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16)
    } else {
        rest.parse::<i64>()
    }
    .map_err(|_| BuiltinErr::msg(format!("invalid number '{s}'")))?;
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

const MAX_XXD_REVERSE_BYTES: usize = 64 * 1024 * 1024;

fn xxd_reverse_dump(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, BuiltinErr> {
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
        let hex_section = rest.find("  ").map_or(rest, |idx| &rest[..idx]);
        let bytes = xxd_reverse_plain(hex_section.as_bytes());
        let end = offset.saturating_add(bytes.len());
        if end > max_bytes {
            return Err(BuiltinErr::msg(format!(
                "xxd: reverse target offset {offset:#x} exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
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
    Ok(out)
}

#[derive(Clone, Copy)]
enum XxdMode {
    Plain,
    CInclude,
    Bits,
    Hex { group: usize },
}

struct XxdFormatter {
    mode: XxdMode,
    line_cols: usize,
    uppercase: bool,
    addr_base: u64,
    expected_total: Option<u64>,
    written_bytes: u64,
    plain_col_idx: usize,
    /// Used in streaming `CInclude` mode when `expected_total` is unknown (`None`):
    /// defers emitting `,\n` until we observe the next chunk, or `\n` on `finish`.
    c_include_pending_eol: bool,
}

impl XxdFormatter {
    fn new(
        plain: bool,
        c_include: bool,
        bits_mode: bool,
        cols: Option<usize>,
        group: Option<usize>,
        uppercase: bool,
        addr_base: u64,
        expected_total: Option<u64>,
    ) -> Self {
        let (mode, line_cols) = if plain {
            // `-p -c 0` explicitly disables line wrapping (single-line hex).
            (XxdMode::Plain, cols.unwrap_or(30))
        } else if c_include {
            (XxdMode::CInclude, cols.filter(|&c| c > 0).unwrap_or(12))
        } else if bits_mode {
            (XxdMode::Bits, cols.filter(|&c| c > 0).unwrap_or(6))
        } else {
            (
                XxdMode::Hex {
                    group: group.unwrap_or(2),
                },
                cols.filter(|&c| c > 0).unwrap_or(16),
            )
        };
        Self {
            mode,
            line_cols,
            uppercase,
            addr_base,
            expected_total,
            written_bytes: 0,
            plain_col_idx: 0,
            c_include_pending_eol: false,
        }
    }

    #[inline]
    fn push_hex(&self, out: &mut String, b: u8) {
        const HEX_LO: &[u8; 16] = b"0123456789abcdef";
        const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
        let tbl = if self.uppercase { HEX_UP } else { HEX_LO };
        out.push(tbl[(b >> 4) as usize] as char);
        out.push(tbl[(b & 0x0F) as usize] as char);
    }

    fn format_slice(&mut self, slice: &[u8], out: &mut String) {
        use std::fmt::Write as _;
        if slice.is_empty() {
            return;
        }
        match self.mode {
            XxdMode::Plain => {
                for &b in slice {
                    self.push_hex(out, b);
                    self.plain_col_idx += 1;
                    if self.line_cols > 0 && self.plain_col_idx.is_multiple_of(self.line_cols) {
                        out.push('\n');
                    }
                }
                self.written_bytes += slice.len() as u64;
            }
            XxdMode::CInclude => {
                for chunk in slice.chunks(self.line_cols) {
                    if self.c_include_pending_eol {
                        out.push_str(",\n");
                        self.c_include_pending_eol = false;
                    }
                    out.push_str("  ");
                    for (bi, &b) in chunk.iter().enumerate() {
                        if bi > 0 {
                            out.push_str(", ");
                        }
                        out.push_str("0x");
                        self.push_hex(out, b);
                    }
                    self.written_bytes += chunk.len() as u64;
                    match self.expected_total {
                        Some(total) => {
                            if self.written_bytes < total {
                                out.push(',');
                            }
                            out.push('\n');
                        }
                        None => {
                            self.c_include_pending_eol = true;
                        }
                    }
                }
            }
            XxdMode::Bits => {
                for chunk in slice.chunks(self.line_cols) {
                    let addr = self.addr_base + self.written_bytes;
                    let _ = write!(out, "{addr:08x}: ");
                    for j in 0..self.line_cols {
                        if j > 0 {
                            out.push(' ');
                        }
                        if j < chunk.len() {
                            let _ = write!(out, "{:08b}", chunk[j]);
                        } else {
                            out.push_str("        ");
                        }
                    }
                    out.push_str("  ");
                    for &b in chunk {
                        out.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
                    }
                    out.push('\n');
                    self.written_bytes += chunk.len() as u64;
                }
            }
            XxdMode::Hex { group } => {
                for chunk in slice.chunks(self.line_cols) {
                    let addr = self.addr_base + self.written_bytes;
                    let _ = write!(out, "{addr:08x}: ");
                    for j in 0..self.line_cols {
                        if j < chunk.len() {
                            self.push_hex(out, chunk[j]);
                        } else {
                            out.push_str("  ");
                        }
                        if group > 0 && (j + 1).is_multiple_of(group) {
                            out.push(' ');
                        }
                    }
                    out.push(' ');
                    for &b in chunk {
                        out.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
                    }
                    out.push('\n');
                    self.written_bytes += chunk.len() as u64;
                }
            }
        }
    }

    fn finish(&self, c_var_name: Option<&str>, out: &mut String) {
        if self.c_include_pending_eol {
            out.push('\n');
        }
        if matches!(self.mode, XxdMode::Plain)
            && self.written_bytes > 0
            && (self.line_cols == 0 || !self.plain_col_idx.is_multiple_of(self.line_cols))
        {
            out.push('\n');
        }
        if let Some(var_name) = c_var_name {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "}};\nunsigned int {var_name}_len = {};",
                self.written_bytes
            );
        }
    }
}

fn c_include_var_name(input_name: &str) -> String {
    if input_name == "-" {
        "stdin".to_string()
    } else {
        input_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    }
}

pub(crate) async fn run_xxd(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> BuiltinResult {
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

    // Normalize xxd's single-dash long aliases (`-ps`, `-postscript`, `-plain`) before `--`.
    let normalized = normalize_cli_args(args, |a| {
        if matches!(a, "-ps" | "-postscript" | "-plain") {
            ArgAction::Replace("--plain".to_string(), false)
        } else {
            ArgAction::Pass
        }
    });

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('r') => reverse = true,
            Short('p') | Long("plain") => plain = true,
            Short('u') => uppercase = true,
            Short('i') => c_include = true,
            Short('b') => bits_mode = true,
            Short('a') => {}
            Short(flag @ ('c' | 'g' | 'l' | 's' | 'o')) => {
                let n = parse_xxd_num(&lexopt_str(&mut parser)?)?;
                match flag {
                    'c' => cols = Some(n.max(0) as usize),
                    'g' => group = Some(n.max(0) as usize),
                    'l' => max_len = Some(n.max(0) as usize),
                    's' => seek = n,
                    'o' => display_offset = n.max(0) as u64,
                    _ => {}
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

    // Streaming fast path: `!reverse`, VFS file input, writing directly to stdout.
    // Formats in 64 KiB aligned chunks so `xxd big.bin | head -n 5` uses < 128 KiB RAM
    // instead of reading the entire file and allocating a 4x output String.
    let input_name = positional.first().map(|s| s.as_str()).unwrap_or("-");
    // Streaming fast path for forward dump to stdout (supports both VFS files and non-negative-seek pipes).
    let pipe_source: Option<&BytePipe> = if input_name == "-" {
        Some(stdin_pipe)
    } else if let Some(rest) = resolve_path(&ctx.cwd, input_name).strip_prefix("/dev/fd/") {
        if let Ok(fd_num) = rest.parse::<u32>() {
            if let Some((pipe, _)) = extra_fds.get(&fd_num) {
                Some(pipe)
            } else {
                return Err(format!("{input_name}: Bad file descriptor").into());
            }
        } else {
            return Err(format!("{input_name}: No such file or directory").into());
        }
    } else {
        None
    };

    if !reverse && positional.get(1).is_none() && (pipe_source.is_none() || seek >= 0) {
        enum XxdStreamSrc<'a> {
            Vfs(crate::builtins::VfsChunkReader),
            Pipe {
                pipe: &'a BytePipe,
                skip_rem: u64,
                max_rem: Option<usize>,
            },
        }
        let (mut src, start_offset, expected_total) = match pipe_source {
            Some(pipe) => (
                XxdStreamSrc::Pipe {
                    pipe,
                    skip_rem: seek as u64,
                    max_rem: max_len,
                },
                seek as u64,
                None,
            ),
            None => {
                let full = resolve_path(&ctx.cwd, input_name);
                let reader =
                    crate::builtins::VfsChunkReader::open_with_seek(ctx, &full, seek, max_len)
                        .map_err(|e| BuiltinErr::msg(format!("{input_name}: {}", e.message)))?;
                let start_off = reader.start_offset();
                let total = reader.expected_total_bytes();
                (XxdStreamSrc::Vfs(reader), start_off, Some(total))
            }
        };

        let mut fmt = XxdFormatter::new(
            plain,
            c_include,
            bits_mode,
            cols,
            group,
            uppercase,
            display_offset + start_offset,
            expected_total,
        );
        let chunk_cap = if fmt.line_cols > 0 {
            ((64 * 1024) / fmt.line_cols).max(1) * fmt.line_cols
        } else {
            64 * 1024
        };
        let mut read_buf = vec![0u8; chunk_cap];
        let mut s = String::with_capacity(32 * 1024);

        let c_var_name = if c_include {
            let var_name = c_include_var_name(input_name);
            s.push_str(&format!("unsigned char {var_name}[] = {{\n"));
            Some(var_name)
        } else {
            None
        };
        let mut carry: Vec<u8> = Vec::new();

        loop {
            if ctx.is_cancelled() || stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                if let XxdStreamSrc::Pipe { pipe, .. } = &src {
                    pipe.close_read();
                }
                return Ok(141);
            }
            let n = match &mut src {
                XxdStreamSrc::Vfs(reader) => reader
                    .read_chunk(&mut read_buf)
                    .map_err(|e| BuiltinErr::msg(format!("{input_name}: {}", e.message)))?,
                XxdStreamSrc::Pipe {
                    pipe,
                    skip_rem,
                    max_rem,
                } => {
                    if *max_rem == Some(0) {
                        pipe.close_read();
                        0
                    } else {
                        let mut got = 0usize;
                        loop {
                            let want = match *max_rem {
                                Some(rem) if *skip_rem == 0 => read_buf.len().min(rem),
                                _ => read_buf.len(),
                            };
                            if want == 0 {
                                break;
                            }
                            let rn = std::future::poll_fn(|cx| {
                                pipe.poll_read_slice(cx, &mut read_buf[..want])
                            })
                            .await
                            .unwrap_or(0);
                            if rn == 0 {
                                break;
                            }
                            if *skip_rem > 0 {
                                let skip = (*skip_rem).min(rn as u64) as usize;
                                *skip_rem -= skip as u64;
                                let remain = rn - skip;
                                if remain == 0 {
                                    continue;
                                }
                                read_buf.copy_within(skip..rn, 0);
                                got = remain;
                            } else {
                                got = rn;
                            }
                            if let Some(rem) = max_rem.as_mut() {
                                if got > *rem {
                                    got = *rem;
                                }
                                *rem -= got;
                            }
                            break;
                        }
                        got
                    }
                }
            };
            let eof = n == 0;
            if n > 0 {
                carry.extend_from_slice(&read_buf[..n]);
            }
            let process_len = if eof || fmt.line_cols == 0 {
                carry.len()
            } else {
                (carry.len() / fmt.line_cols) * fmt.line_cols
            };
            if process_len > 0 {
                fmt.format_slice(&carry[..process_len], &mut s);
                carry.drain(..process_len);
            }
            if s.len() >= 32 * 1024 {
                if !stdout_pipe.write_all_async(s.as_bytes()).await {
                    if let XxdStreamSrc::Pipe { pipe, .. } = &src {
                        pipe.close_read();
                    }
                    return Ok(141);
                }
                s.clear();
            }
            if eof {
                fmt.finish(c_var_name.as_deref(), &mut s);
                if !s.is_empty() && !stdout_pipe.write_all_async(s.as_bytes()).await {
                    return Ok(141);
                }
                break;
            }
        }
        return Ok(0);
    }

    // Read input bytes (use ranged VFS read when `!reverse` and `-l` is specified)
    let mut stdin_used = false;
    let mut pre_sliced_start: Option<u64> = None;
    let raw_data = if let Some(b) = try_read_pipe_source(
        &ctx.cwd,
        input_name,
        stdin_pipe,
        &mut stdin_used,
        Some(extra_fds),
    )
    .await
    {
        b
    } else if let Some(rest) = resolve_path(&ctx.cwd, input_name).strip_prefix("/dev/fd/") {
        if rest.parse::<u32>().is_ok() {
            return Err(format!("{input_name}: Bad file descriptor").into());
        }
        return Err(format!("{input_name}: No such file or directory").into());
    } else if !reverse && let Some(limit) = max_len {
        let full = resolve_path(&ctx.cwd, input_name);
        let (off, bytes) = crate::lock_vfs(&ctx.vfs)
            .and_then(|mut g| {
                let off = if seek >= 0 {
                    seek as u64
                } else {
                    let st = g.stat(&full)?;
                    st.size.saturating_sub(seek.unsigned_abs())
                };
                let data = g.read_at(&full, off, limit)?;
                Ok((off, data))
            })
            .map_err(|e| BuiltinErr::msg(format!("{input_name}: {}", e.message)))?;
        pre_sliced_start = Some(off);
        bytes
    } else {
        vfs_read_bytes(ctx, input_name)?
    };

    let output_bytes: Vec<u8> = if reverse {
        if plain {
            xxd_reverse_plain(&raw_data)
        } else {
            let max_rev = (ctx.memory_limit_bytes / 2).clamp(1024 * 1024, MAX_XXD_REVERSE_BYTES);
            xxd_reverse_dump(&raw_data, max_rev)?
        }
    } else {
        let (addr_base, slice): (u64, &[u8]) = if let Some(off) = pre_sliced_start {
            (off, &raw_data[..])
        } else {
            let start = if seek >= 0 {
                (seek as usize).min(raw_data.len())
            } else {
                let back = usize::try_from(seek.unsigned_abs()).unwrap_or(usize::MAX);
                raw_data.len().saturating_sub(back)
            };
            let end = match max_len {
                Some(l) => start.saturating_add(l).min(raw_data.len()),
                None => raw_data.len(),
            };
            (start as u64, &raw_data[start..end])
        };
        let mut s = String::new();
        let c_var_name = if c_include {
            let var_name = c_include_var_name(input_name);
            s.push_str(&format!("unsigned char {var_name}[] = {{\n"));
            Some(var_name)
        } else {
            None
        };
        let mut fmt = XxdFormatter::new(
            plain,
            c_include,
            bits_mode,
            cols,
            group,
            uppercase,
            display_offset + addr_base,
            Some(slice.len() as u64),
        );
        fmt.format_slice(slice, &mut s);
        fmt.finish(c_var_name.as_deref(), &mut s);
        s.into_bytes()
    };

    if let Some(out_file) = positional.get(1) {
        vfs_write_bytes(ctx, out_file, &output_bytes, Default::default())?;
    } else if !output_bytes.is_empty() {
        let _ = stdout_pipe.write_all_async(&output_bytes).await;
    }

    Ok(0)
}

#[cfg(test)]
mod xxd_tests {
    use super::*;

    #[test]
    fn xxd_reverse_dump_rejects_huge_offsets_without_panicking() {
        assert!(xxd_reverse_dump(b"ffffffffffffffff: 41", MAX_XXD_REVERSE_BYTES).is_err());
        assert!(xxd_reverse_dump(b"10000000: 41", MAX_XXD_REVERSE_BYTES).is_err());
        let ok = xxd_reverse_dump(b"00000000: 4865 6c6c 6f  Hello\n", MAX_XXD_REVERSE_BYTES).unwrap();
        assert_eq!(ok, b"Hello");
    }

    #[tokio::test]
    async fn xxd_plain_c0_produces_single_line_unwrapped_hex() {
        use crate::fs_p3::DEFAULT_MAX_OPEN_HANDLES;
        use crate::net::{NetworkBlockTracker, NetworkPolicy};
        use crate::registry::DEFAULT_MEMORY_LIMIT_BYTES;
        use nanocell_vfs::{
            DefaultDevicesOptions, MemoryVfs, WriteFileOptions, create_default_device_registry,
        };
        use std::sync::{Arc, Mutex};
        use std::sync::atomic::AtomicBool;

        let vfs: crate::fs_p3::SharedVfs = Arc::new(Mutex::new(Box::new(MemoryVfs::new())));
        let data = vec![0xABu8; 40]; // > default 30-byte plain wrap width
        vfs.lock()
            .unwrap()
            .write_file("/data.bin", &data, WriteFileOptions::default())
            .unwrap();

        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        let engine = wasmtime::Engine::new(&config).unwrap();
        let ctx = ChildRunContext {
            engine,
            vfs,
            devices: Arc::new(create_default_device_registry(
                DefaultDevicesOptions::default(),
            )),
            device_policy: None,
            cwd: "/".to_string(),
            env: Vec::new(),
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_output_bytes: 256 * 1024,
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            memory_budget: None,
            deadline: None,
            abort_flag: Arc::new(AtomicBool::new(false)),
            network_policy: Arc::new(NetworkPolicy::from_legacy_allow(false)),
            network_blocks: Arc::new(NetworkBlockTracker::default()),
        };

        let expected = format!("{}\n", "ab".repeat(40));

        // 1. Streaming VFS file path: `xxd -p -c 0 /data.bin`
        let stdout_vfs = BytePipe::new(None);
        let code = run_xxd(
            &ctx,
            &["-p".into(), "-c".into(), "0".into(), "/data.bin".into()],
            &BytePipe::from_bytes(b""),
            &stdout_vfs,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        stdout_vfs.close_write();
        assert_eq!(
            String::from_utf8(stdout_vfs.drain_all_async().await).unwrap(),
            expected
        );

        // 2. Buffered stdin path: `xxd -p -c 0`
        let stdout_stdin = BytePipe::new(None);
        let code2 = run_xxd(
            &ctx,
            &["-p".into(), "-c".into(), "0".into()],
            &BytePipe::from_bytes(&data),
            &stdout_stdin,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        stdout_stdin.close_write();
        assert_eq!(
            String::from_utf8(stdout_stdin.drain_all_async().await).unwrap(),
            expected
        );

        // 3. Non-plain `xxd -c 0` falls back to default 16 cols without panicking.
        let stdout_hex = BytePipe::new(None);
        let code3 = run_xxd(
            &ctx,
            &["-c".into(), "0".into(), "/data.bin".into()],
            &BytePipe::from_bytes(b""),
            &stdout_hex,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(code3, 0);
        stdout_hex.close_write();
        assert!(!stdout_hex.drain_all_async().await.is_empty());
    }
}
