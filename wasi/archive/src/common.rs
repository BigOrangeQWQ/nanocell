use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use bzip2::Compression as BzCompression;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use flate2::Compression as GzCompression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use lexopt::ValueExt;
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use ruzstd::decoding::StreamingDecoder as ZstdDecoder;
use ruzstd::encoding::{CompressionLevel as ZstdLevel, compress as zstd_compress_stream};
use serde::Serialize;
use sevenz_rust2::encoder_options::AesEncoderOptions;
use sevenz_rust2::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod,
    Password as SevenZPassword,
};
use tar::{Archive as TarArchive, Builder as TarBuilder};
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

/// Default total extracted bytes limit (512 MiB) to defend against zip/archive bombs.
pub const DEFAULT_MAX_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;

pub fn max_extract_bytes() -> u64 {
    std::env::var("NANOCELL_MAX_EXTRACT_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_EXTRACT_BYTES)
}

// ==================== Declarative Format & Stream Tables ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamKind {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

const STREAM_SPECS: &[(StreamKind, &str, &str, &[(&str, &str)])] = &[
    (StreamKind::Gzip, "gzip", ".gz", &[(".tgz", ".tar"), (".gz", ""), ("-gz", ""), (".z", ""), ("_z", "")]),
    (StreamKind::Bzip2, "bzip2", ".bz2", &[(".tbz2", ".tar"), (".tbz", ".tar"), (".bz2", ""), (".bz", "")]),
    (StreamKind::Xz, "xz", ".xz", &[(".txz", ".tar"), (".xz", ""), (".lzma", "")]),
    (StreamKind::Zstd, "zstd", ".zst", &[(".tzst", ".tar"), (".zst", ""), (".zstd", "")]),
];

impl StreamKind {
    fn spec(self) -> Option<&'static (StreamKind, &'static str, &'static str, &'static [(&'static str, &'static str)])> {
        STREAM_SPECS.iter().find(|s| s.0 == self)
    }

    pub fn label(self) -> &'static str { self.spec().map_or("raw", |s| s.1) }
    pub fn primary_ext(self) -> &'static str { self.spec().map_or("", |s| s.2) }

    pub fn strip_suffix(self, path: &str) -> Option<String> {
        let lower = path.to_ascii_lowercase();
        self.spec()?.3.iter().find_map(|&(sfx, repl)| {
            let stem = lower.ends_with(sfx).then(|| &path[..path.len() - sfx.len()])?;
            (!stem.is_empty()).then(|| format!("{stem}{repl}"))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

const FORMAT_SPECS: &[(ArchiveFormat, &str, StreamKind, bool, &[&str])] = &[
    (ArchiveFormat::TarGz,  "tar.gz",  StreamKind::Gzip,  true,  &[".tar.gz", ".tgz"]),
    (ArchiveFormat::TarBz2, "tar.bz2", StreamKind::Bzip2, true,  &[".tar.bz2", ".tbz2", ".tbz"]),
    (ArchiveFormat::TarXz,  "tar.xz",  StreamKind::Xz,    true,  &[".tar.xz", ".txz"]),
    (ArchiveFormat::TarZst, "tar.zst", StreamKind::Zstd,  true,  &[".tar.zst", ".tar.zstd", ".tzst"]),
    (ArchiveFormat::Tar,    "tar",     StreamKind::None,  true,  &[".tar"]),
    (ArchiveFormat::Zip,    "zip",     StreamKind::None,  false, &[".zip", ".jar", ".whl", ".docx", ".xlsx", ".pptx"]),
    (ArchiveFormat::SevenZ, "7z",      StreamKind::None,  false, &[".7z"]),
    (ArchiveFormat::Gzip,   "gz",      StreamKind::Gzip,  false, &[".gz"]),
    (ArchiveFormat::Bzip2,  "bz2",     StreamKind::Bzip2, false, &[".bz2"]),
    (ArchiveFormat::Xz,     "xz",      StreamKind::Xz,    false, &[".xz"]),
    (ArchiveFormat::Zstd,   "zst",     StreamKind::Zstd,  false, &[".zst", ".zstd"]),
];

impl ArchiveFormat {
    fn spec(self) -> &'static (ArchiveFormat, &'static str, StreamKind, bool, &'static [&'static str]) {
        FORMAT_SPECS.iter().find(|s| s.0 == self).expect("format in table")
    }

    pub fn as_str(&self) -> &'static str { self.spec().1 }
    pub fn stream_kind(self) -> StreamKind { self.spec().2 }
    pub fn is_tar(self) -> bool { self.spec().3 }

    pub fn from_stream(kind: StreamKind, is_tar: bool) -> Self {
        FORMAT_SPECS.iter().find(|s| s.2 == kind && s.3 == is_tar).map_or(Self::Tar, |s| s.0)
    }
}

// ==================== Shared CLI Helpers ====================

pub fn next_str(parser: &mut lexopt::Parser, missing_msg: Option<&str>) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| missing_msg.map(str::to_string).unwrap_or_else(|| e.to_string()))?
        .string()
        .map_err(|e| e.to_string())
}

pub enum ArgNorm {
    Pass,
    PassNext,
    Replace(String),
    ReplaceNext(String),
}

pub fn normalize_args(args: &[String], mut f: impl FnMut(&str) -> ArgNorm) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut seen_dd = false;
    let mut expect_val = false;
    for a in args {
        if expect_val || seen_dd {
            out.push(a.clone());
            expect_val = false;
        } else if a == "--" {
            seen_dd = true;
            out.push(a.clone());
        } else {
            match f(a) {
                ArgNorm::Pass => out.push(a.clone()),
                ArgNorm::PassNext => {
                    out.push(a.clone());
                    expect_val = true;
                }
                ArgNorm::Replace(s) => out.push(s),
                ArgNorm::ReplaceNext(s) => {
                    out.push(s);
                    expect_val = true;
                }
            }
        }
    }
    out
}

pub fn write_to_stdout(data: &[u8]) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(data).map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())
}

pub fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    Ok(())
}

pub fn write_output_file_or_stdout(out_path: Option<&str>, data: &[u8]) -> Result<(), String> {
    match out_path {
        None | Some("-") => write_to_stdout(data),
        Some(path) => {
            ensure_parent_dir(Path::new(path))?;
            fs::write(path, data).map_err(|e| format!("{path}: {e}"))
        }
    }
}

pub enum ListStyle {
    Plain,
    Json { include_archive: bool },
    SevenZTable,
    LsarLong,
}

pub fn print_listing(
    archive_path: Option<&str>,
    fmt: ArchiveFormat,
    entries: &[ListedEntry],
    style: ListStyle,
) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    match style {
        ListStyle::Json { include_archive } => {
            let obj = match archive_path.filter(|_| include_archive) {
                Some(path) => serde_json::json!({
                    "archive": path,
                    "format": fmt.as_str(),
                    "entries": entries,
                }),
                None => serde_json::json!({
                    "format": fmt.as_str(),
                    "entries": entries,
                }),
            };
            writeln!(stdout, "{}", serde_json::to_string_pretty(&obj).unwrap())
                .map_err(|e| e.to_string())?;
        }
        ListStyle::SevenZTable => {
            let label = archive_path.unwrap_or("-");
            writeln!(stdout, "Archive: {label} ({})", fmt.as_str()).map_err(|e| e.to_string())?;
            writeln!(stdout, "{:>12}  {:>5}  Name", "Size", "Attr").map_err(|e| e.to_string())?;
            writeln!(stdout, "{}", "-".repeat(48)).map_err(|e| e.to_string())?;
            for e in entries {
                let attr = match (e.is_dir, e.encrypted) {
                    (true, _) => "D....",
                    (false, true) => "....E",
                    (false, false) => "....A",
                };
                writeln!(stdout, "{:>12}  {attr}  {}", e.size, e.name)
                    .map_err(|err| err.to_string())?;
            }
        }
        ListStyle::LsarLong => {
            let label = archive_path.unwrap_or("-");
            writeln!(stdout, "{label}: {}", fmt.as_str()).map_err(|e| e.to_string())?;
            for (idx, ent) in entries.iter().enumerate() {
                let d = if ent.is_dir { 'D' } else { '-' };
                let e = if ent.encrypted { 'E' } else { '-' };
                writeln!(
                    stdout,
                    "{idx:>4}  {d}{e}  {:>10}  [{}]  {}",
                    ent.size,
                    ent.encoding.as_deref().unwrap_or("UTF-8"),
                    ent.name
                )
                .map_err(|err| err.to_string())?;
            }
        }
        ListStyle::Plain => {
            for ent in entries {
                writeln!(stdout, "{}", ent.name).map_err(|e| e.to_string())?;
            }
        }
    }
    stdout.flush().map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub compressed_size: Option<u64>,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

// ==================== Format & Magic Detection ====================

/// Detect single-layer stream compression by magic header bytes.
pub fn detect_stream_magic(bytes: &[u8]) -> StreamKind {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        StreamKind::Gzip
    } else if bytes.len() >= 3 && &bytes[..3] == b"BZh" {
        StreamKind::Bzip2
    } else if bytes.len() >= 6 && bytes[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        StreamKind::Xz
    } else if bytes.len() >= 4 && bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        StreamKind::Zstd
    } else {
        StreamKind::None
    }
}

pub fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0] == b'P'
        && bytes[1] == b'K'
        && matches!((bytes[2], bytes[3]), (0x03, 0x04) | (0x05, 0x06) | (0x07, 0x08))
}

pub fn is_7z_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && bytes[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]
}

pub fn is_tar_header(bytes: &[u8]) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    if &bytes[257..262] == b"ustar" {
        return true;
    }
    let Ok(s) = std::str::from_utf8(&bytes[148..156]) else {
        return false;
    };
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    let Ok(expected) = u32::from_str_radix(trimmed, 8) else {
        return false;
    };
    let sum: u32 = bytes[..512]
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { b' ' as u32 } else { b as u32 })
        .sum();
    sum == expected && expected > 0
}

pub fn detect_format_by_extension(path: &str) -> Option<ArchiveFormat> {
    let lower = path.to_ascii_lowercase();
    FORMAT_SPECS
        .iter()
        .find(|spec| spec.4.iter().any(|ext| lower.ends_with(ext)))
        .map(|spec| spec.0)
}

pub fn detect_archive_format(bytes: &[u8], path_hint: Option<&str>) -> Result<ArchiveFormat, String> {
    if is_zip_magic(bytes) {
        return Ok(ArchiveFormat::Zip);
    }
    if is_7z_magic(bytes) {
        return Ok(ArchiveFormat::SevenZ);
    }
    let stream = detect_stream_magic(bytes);
    if stream != StreamKind::None {
        let head = decompress_stream_prefix(bytes, stream, 512)?;
        let looks_like_tar = is_tar_header(&head)
            || path_hint
                .and_then(detect_format_by_extension)
                .is_some_and(ArchiveFormat::is_tar);
        return Ok(ArchiveFormat::from_stream(stream, looks_like_tar));
    }
    if is_tar_header(bytes) {
        return Ok(ArchiveFormat::Tar);
    }
    path_hint
        .and_then(detect_format_by_extension)
        .ok_or_else(|| "unrecognized archive format".to_string())
}

// ==================== Stream Codecs ====================

pub fn read_bounded<R: Read + ?Sized>(reader: &mut R, limit: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("read error: {e}"))?;
    if out.len() as u64 > limit {
        return Err(format!(
            "decompressed output exceeds safety limit ({limit} bytes)"
        ));
    }
    Ok(out)
}

pub fn open_stream_decoder<'a>(
    bytes: &'a [u8],
    kind: StreamKind,
) -> Result<Box<dyn Read + 'a>, String> {
    Ok(match kind {
        StreamKind::None => Box::new(Cursor::new(bytes)),
        StreamKind::Gzip => Box::new(MultiGzDecoder::new(Cursor::new(bytes))),
        StreamKind::Bzip2 => Box::new(BzDecoder::new(Cursor::new(bytes))),
        StreamKind::Xz => Box::new(XzReader::new(Cursor::new(bytes), true)),
        StreamKind::Zstd => Box::new(
            ZstdDecoder::new(Cursor::new(bytes))
                .map_err(|e| format!("zstd decompression failed: {e}"))?,
        ),
    })
}

pub fn decompress_stream_prefix(
    bytes: &[u8],
    kind: StreamKind,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let dec = open_stream_decoder(bytes, kind)?;
    let mut buf = Vec::with_capacity(max_bytes);
    let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
    Ok(buf)
}

pub fn decompress_stream(bytes: &[u8], kind: StreamKind) -> Result<Vec<u8>, String> {
    if kind == StreamKind::None {
        return Ok(bytes.to_vec());
    }
    let mut dec = open_stream_decoder(bytes, kind)?;
    read_bounded(&mut *dec, max_extract_bytes())
        .map_err(|e| format!("{} decompression failed: {e}", kind.label()))
}

fn compress_with(
    kind: StreamKind,
    level: Option<u32>,
    write_fn: impl FnOnce(&mut dyn Write) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    match kind {
        StreamKind::None => {
            let mut out = Vec::new();
            write_fn(&mut out)?;
            Ok(out)
        }
        StreamKind::Gzip => {
            let lvl = level.map(|n| GzCompression::new(n.min(9))).unwrap_or_default();
            let mut enc = GzEncoder::new(Vec::new(), lvl);
            write_fn(&mut enc)?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamKind::Bzip2 => {
            let lvl = level
                .map(|n| BzCompression::new(n.clamp(1, 9)))
                .unwrap_or_else(BzCompression::default);
            let mut enc = BzEncoder::new(Vec::new(), lvl);
            write_fn(&mut enc)?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamKind::Xz => {
            let preset = level.unwrap_or(6).min(9);
            let mut enc = XzWriter::new(Vec::new(), XzOptions::with_preset(preset))
                .map_err(|e| format!("xz compression init failed: {e}"))?;
            write_fn(&mut enc)?;
            enc.finish().map_err(|e| format!("xz compression failed: {e}"))
        }
        StreamKind::Zstd => {
            let mut raw = Vec::new();
            write_fn(&mut raw)?;
            let lvl = match level {
                Some(0) => ZstdLevel::Uncompressed,
                _ => ZstdLevel::Fastest,
            };
            let mut out = Vec::new();
            zstd_compress_stream(Cursor::new(raw), &mut out, lvl);
            Ok(out)
        }
    }
}

pub fn compress_stream(bytes: &[u8], kind: StreamKind, level: Option<u32>) -> Result<Vec<u8>, String> {
    if kind == StreamKind::None {
        return Ok(bytes.to_vec());
    }
    compress_with(kind, level, |w| w.write_all(bytes).map_err(|e| e.to_string()))
}

// ==================== Encoding & Path Helpers ====================

/// Resolve an encoding name string to an `encoding_rs::Encoding`.
pub fn resolve_encoding(name: &str) -> Result<&'static encoding_rs::Encoding, String> {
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
            .ok_or_else(|| format!("unsupported filename encoding: '{name}'")),
    }
}

/// Decode raw archive entry filename bytes with optional explicit encoding, or automatic
/// UTF-8 -> GB18030 (Windows Chinese ZIP) -> Shift-JIS / Big5 fallback.
pub fn decode_entry_name(
    raw: &[u8],
    explicit_encoding: Option<&str>,
) -> Result<(String, &'static str), String> {
    if let Some(enc_name) = explicit_encoding
        && !enc_name.eq_ignore_ascii_case("auto")
    {
        let enc = resolve_encoding(enc_name)?;
        let (cow, _, _) = enc.decode(raw);
        return Ok((cow.into_owned(), enc.name()));
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return Ok((s.to_string(), "UTF-8"));
    }
    for &(enc, label) in &[
        (encoding_rs::GB18030, "GB18030"),
        (encoding_rs::SHIFT_JIS, "Shift_JIS"),
        (encoding_rs::BIG5, "Big5"),
    ] {
        let (cow, _, had_errors) = enc.decode(raw);
        if !had_errors && !cow.chars().any(|c| c.is_control() && c != '\t') {
            return Ok((cow.into_owned(), label));
        }
    }
    let (cow, _, _) = encoding_rs::GB18030.decode(raw);
    Ok((cow.into_owned(), "GB18030"))
}

/// Sanitize a member path to prevent Zip-Slip / Tar-Slip (`..` traversal or leading `/`).
pub fn sanitize_member_path(raw: &str, strip_components: usize) -> Option<PathBuf> {
    let forward = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in forward.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.len() <= strip_components {
        return None;
    }
    Some(parts[strip_components..].iter().collect())
}

/// Sanitize a path when adding into a newly created archive (strips leading `/` and `./`).
pub fn sanitize_archive_create_name(raw: &str) -> PathBuf {
    Path::new(raw)
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect()
}

pub fn mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn matches_filters(name: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let trimmed = name.trim_end_matches('/');
    filters
        .iter()
        .any(|pat| trimmed == pat || glob_match(pat, trimmed) || glob_match(pat, name))
}

pub fn derive_single_stream_output_name(input_path: &str) -> String {
    let file_name = Path::new(input_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    for &(kind, _, _, _) in STREAM_SPECS {
        if let Some(stripped) = kind.strip_suffix(&file_name) {
            return stripped;
        }
    }
    format!("{file_name}.out")
}

/// Collect `(source_path, archive_relative_name, is_dir)` recursively for creating archives.
pub fn collect_input_paths(
    inputs: &[(Option<PathBuf>, String)],
    excludes: &[String],
) -> Result<Vec<(PathBuf, String, bool)>, String> {
    let mut out = Vec::new();
    for (dir_override, raw_item) in inputs {
        let src_path = if Path::new(raw_item).is_absolute() {
            PathBuf::from(raw_item)
        } else if let Some(d) = dir_override {
            d.join(raw_item)
        } else {
            PathBuf::from(raw_item)
        };
        let arch_name = sanitize_archive_create_name(raw_item);
        collect_one(&src_path, &arch_name, excludes, &mut out)?;
    }
    Ok(out)
}

fn collect_one(
    src_path: &Path,
    arch_name: &Path,
    excludes: &[String],
    out: &mut Vec<(PathBuf, String, bool)>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src_path)
        .map_err(|e| format!("{}: Cannot stat: {e}", src_path.display()))?;
    let name_str = arch_name.to_string_lossy().replace('\\', "/");
    if !name_str.is_empty()
        && excludes
            .iter()
            .any(|pat| glob_match(pat, &name_str) || glob_match(pat, &src_path.to_string_lossy()))
    {
        return Ok(());
    }
    if meta.is_dir() {
        if !name_str.is_empty() {
            out.push((src_path.to_path_buf(), name_str, true));
        }
        let mut entries: Vec<_> = fs::read_dir(src_path)
            .map_err(|e| format!("{}: {e}", src_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", src_path.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let child_name = if arch_name.as_os_str().is_empty() {
                PathBuf::from(ent.file_name())
            } else {
                arch_name.join(ent.file_name())
            };
            collect_one(&ent.path(), &child_name, excludes, out)?;
        }
    } else {
        let final_name = if name_str.is_empty() {
            src_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string())
        } else {
            name_str
        };
        out.push((src_path.to_path_buf(), final_name, false));
    }
    Ok(())
}

// ==================== Unified Entry Visitor & Extract/Cat Sinks ====================

#[derive(Debug, Default, Clone)]
pub struct ExtractOptions {
    pub dest_dir: PathBuf,
    pub password: Option<String>,
    pub encoding: Option<String>,
    pub strip_components: usize,
    pub flatten: bool,
    pub overwrite: bool,
    pub verbose: bool,
    pub to_stdout: bool,
    pub filters: Vec<String>,
}

enum EntryKind {
    File,
    Dir,
    Symlink(PathBuf),
}

trait EntrySink {
    fn wants(&self, name: &str, kind: &EntryKind) -> bool;
    fn accept(
        &mut self,
        name: &str,
        kind: &EntryKind,
        reader: Option<&mut dyn Read>,
    ) -> Result<bool, String>;
}

fn write_extracted_file(
    dest_root: &Path,
    rel: &Path,
    flatten: bool,
    overwrite: bool,
    data: &[u8],
    verbose: bool,
) -> Result<(), String> {
    let target = if flatten {
        let Some(fname) = rel.file_name() else {
            return Ok(());
        };
        dest_root.join(fname)
    } else {
        dest_root.join(rel)
    };
    if !overwrite && target.exists() {
        return Ok(());
    }
    ensure_parent_dir(&target)?;
    if verbose {
        let _ = writeln!(io::stderr(), "{}", rel.display());
    }
    fs::write(&target, data).map_err(|e| format!("{}: {e}", target.display()))
}

struct ExtractSink<'a> {
    opts: &'a ExtractOptions,
    limit: u64,
    total_written: u64,
    count: usize,
}

impl<'a> ExtractSink<'a> {
    fn new(opts: &'a ExtractOptions) -> Self {
        Self {
            opts,
            limit: max_extract_bytes(),
            total_written: 0,
            count: 0,
        }
    }

    fn read_file(&mut self, reader: &mut dyn Read) -> Result<Vec<u8>, String> {
        let remaining = self.limit.saturating_sub(self.total_written);
        let data = read_bounded(reader, remaining)?;
        self.total_written = self.total_written.saturating_add(data.len() as u64);
        Ok(data)
    }
}

impl EntrySink for ExtractSink<'_> {
    fn wants(&self, name: &str, kind: &EntryKind) -> bool {
        let Some(rel) = sanitize_member_path(name, self.opts.strip_components) else {
            return false;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !matches_filters(&rel_str, &self.opts.filters)
            && !matches_filters(name, &self.opts.filters)
        {
            return false;
        }
        if self.opts.to_stdout {
            return matches!(kind, EntryKind::File);
        }
        true
    }

    fn accept(
        &mut self,
        name: &str,
        kind: &EntryKind,
        reader: Option<&mut dyn Read>,
    ) -> Result<bool, String> {
        let Some(rel) = sanitize_member_path(name, self.opts.strip_components) else {
            return Ok(true);
        };
        if self.opts.to_stdout {
            if let Some(r) = reader {
                let data = self.read_file(r)?;
                write_to_stdout(&data)?;
                self.count += 1;
            }
            return Ok(true);
        }
        match kind {
            EntryKind::Dir => {
                if !self.opts.flatten {
                    if self.opts.verbose {
                        let _ = writeln!(io::stderr(), "{}", rel.display());
                    }
                    let target = self.opts.dest_dir.join(&rel);
                    fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
                }
            }
            EntryKind::File => {
                if let Some(r) = reader {
                    let data = self.read_file(r)?;
                    write_extracted_file(
                        &self.opts.dest_dir,
                        &rel,
                        self.opts.flatten,
                        self.opts.overwrite,
                        &data,
                        self.opts.verbose,
                    )?;
                    self.count += 1;
                }
            }
            EntryKind::Symlink(link_name) if !self.opts.flatten => {
                if self.opts.verbose {
                    let _ = writeln!(io::stderr(), "{}", rel.display());
                }
                let target = self.opts.dest_dir.join(&rel);
                let _ = ensure_parent_dir(&target);
                let _ = fs::remove_file(&target);
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(link_name, &target);
                #[cfg(target_os = "wasi")]
                let _ = std::os::wasi::fs::symlink_path(link_name, &target);
            }
            EntryKind::Symlink(_) => {}
        }
        Ok(true)
    }
}

struct CatSink<'a> {
    member: &'a str,
    target_norm: &'a str,
    limit: u64,
    found: Option<Vec<u8>>,
}

impl EntrySink for CatSink<'_> {
    fn wants(&self, name: &str, kind: &EntryKind) -> bool {
        if !matches!(kind, EntryKind::File) {
            return false;
        }
        let norm = name.trim_start_matches("./").trim_start_matches('/');
        norm == self.target_norm || name == self.member
    }

    fn accept(
        &mut self,
        _name: &str,
        _kind: &EntryKind,
        reader: Option<&mut dyn Read>,
    ) -> Result<bool, String> {
        if let Some(r) = reader {
            self.found = Some(read_bounded(r, self.limit)?);
        }
        Ok(false)
    }
}

fn visit_zip(
    bytes: &[u8],
    password: Option<&str>,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("invalid zip archive: {e}"))?;
    for i in 0..archive.len() {
        let (name, kind, encrypted) = {
            let raw_entry = archive
                .by_index_raw(i)
                .map_err(|e| format!("zip entry {i}: {e}"))?;
            let (name, _) = decode_entry_name(raw_entry.name_raw(), encoding)?;
            let kind = if name.ends_with('/') || raw_entry.is_dir() {
                EntryKind::Dir
            } else {
                EntryKind::File
            };
            (name, kind, raw_entry.encrypted())
        };
        if !sink.wants(&name, &kind) {
            continue;
        }
        let cont = if matches!(kind, EntryKind::Dir) {
            sink.accept(&name, &kind, None)?
        } else {
            let mut file = if encrypted {
                let pwd = password.ok_or_else(|| {
                    format!("zip entry '{name}' is encrypted; provide a password (-p)")
                })?;
                archive
                    .by_index_decrypt(i, pwd.as_bytes())
                    .map_err(|e| format!("failed to decrypt '{name}': {e}"))?
            } else {
                archive
                    .by_index(i)
                    .map_err(|e| format!("failed to read '{name}': {e}"))?
            };
            sink.accept(&name, &kind, Some(&mut file))?
        };
        if !cont {
            break;
        }
    }
    Ok(())
}

fn visit_7z(bytes: &[u8], password: Option<&str>, sink: &mut dyn EntrySink) -> Result<(), String> {
    let pwd = password
        .map(SevenZPassword::from)
        .unwrap_or_else(SevenZPassword::empty);
    let mut reader = ArchiveReader::new(Cursor::new(bytes), pwd)
        .map_err(|e| format!("failed to open 7z archive: {e}"))?;
    let mut err_msg: Option<String> = None;
    reader
        .for_each_entries(|entry, data_reader| {
            let kind = if entry.is_directory() {
                EntryKind::Dir
            } else {
                EntryKind::File
            };
            if !sink.wants(entry.name(), &kind) {
                return Ok(true);
            }
            let r = (!entry.is_directory()).then_some(data_reader as &mut dyn Read);
            match sink.accept(entry.name(), &kind, r) {
                Ok(cont) => Ok(cont),
                Err(e) => {
                    err_msg = Some(e);
                    Ok(false)
                }
            }
        })
        .map_err(|e| format!("7z extraction failed: {e}"))?;
    if let Some(e) = err_msg {
        return Err(e);
    }
    Ok(())
}

fn visit_tar(
    bytes: &[u8],
    stream_kind: StreamKind,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let dec = open_stream_decoder(bytes, stream_kind)?;
    let mut archive = TarArchive::new(dec);
    for entry_res in archive.entries().map_err(|e| format!("invalid tar: {e}"))? {
        let mut entry = entry_res.map_err(|e| format!("tar entry: {e}"))?;
        let raw_bytes = entry.path_bytes().into_owned();
        let (name, _) = decode_entry_name(&raw_bytes, encoding)?;
        let etype = entry.header().entry_type();
        let kind = if etype.is_dir() {
            EntryKind::Dir
        } else if etype.is_file() {
            EntryKind::File
        } else if etype.is_symlink() {
            match entry.link_name() {
                Ok(Some(link)) => EntryKind::Symlink(link.into_owned()),
                _ => continue,
            }
        } else {
            continue;
        };
        if !sink.wants(&name, &kind) {
            continue;
        }
        let cont = if matches!(kind, EntryKind::File) {
            sink.accept(&name, &kind, Some(&mut entry))?
        } else {
            sink.accept(&name, &kind, None)?
        };
        if !cont {
            break;
        }
    }
    Ok(())
}

fn visit_archive_entries(
    bytes: &[u8],
    fmt: ArchiveFormat,
    password: Option<&str>,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    match fmt {
        ArchiveFormat::Zip => visit_zip(bytes, password, encoding, sink),
        ArchiveFormat::SevenZ => visit_7z(bytes, password, sink),
        f if f.is_tar() => visit_tar(bytes, f.stream_kind(), encoding, sink),
        _ => Err(format!("archive format '{}' has no member entries", fmt.as_str())),
    }
}

// ==================== Unified List / Extract / Cat / Create ====================

pub fn list_archive(
    bytes: &[u8],
    path_hint: Option<&str>,
    password: Option<&str>,
    encoding: Option<&str>,
) -> Result<(ArchiveFormat, Vec<ListedEntry>), String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    let entries = match fmt {
        ArchiveFormat::Zip => list_zip(bytes, encoding)?,
        ArchiveFormat::SevenZ => list_7z(bytes, password)?,
        f if f.is_tar() => list_tar_stream(bytes, f.stream_kind(), encoding)?,
        _ => vec![ListedEntry {
            name: derive_single_stream_output_name(path_hint.unwrap_or("data")),
            is_dir: false,
            size: 0,
            compressed_size: Some(bytes.len() as u64),
            encrypted: false,
            encoding: Some("UTF-8".to_string()),
        }],
    };
    Ok((fmt, entries))
}

fn list_zip(bytes: &[u8], encoding: Option<&str>) -> Result<Vec<ListedEntry>, String> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("invalid zip archive: {e}"))?;
    let mut out = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let file = archive
            .by_index_raw(i)
            .map_err(|e| format!("zip entry {i}: {e}"))?;
        let (decoded, enc_label) = decode_entry_name(file.name_raw(), encoding)?;
        let is_dir = decoded.ends_with('/') || file.is_dir();
        out.push(ListedEntry {
            name: decoded,
            is_dir,
            size: file.size(),
            compressed_size: Some(file.compressed_size()),
            encrypted: file.encrypted(),
            encoding: Some(enc_label.to_string()),
        });
    }
    Ok(out)
}

fn list_7z(bytes: &[u8], password: Option<&str>) -> Result<Vec<ListedEntry>, String> {
    let pwd = password
        .map(SevenZPassword::from)
        .unwrap_or_else(SevenZPassword::empty);
    let reader = ArchiveReader::new(Cursor::new(bytes), pwd)
        .map_err(|e| format!("failed to open 7z archive: {e}"))?;
    Ok(reader
        .archive()
        .files
        .iter()
        .map(|entry| ListedEntry {
            name: entry.name().to_string(),
            is_dir: entry.is_directory(),
            size: entry.size(),
            compressed_size: None,
            encrypted: password.is_some(),
            encoding: Some("UTF-8".to_string()),
        })
        .collect())
}

pub fn list_tar_stream(
    bytes: &[u8],
    stream_kind: StreamKind,
    encoding: Option<&str>,
) -> Result<Vec<ListedEntry>, String> {
    let dec = open_stream_decoder(bytes, stream_kind)?;
    let mut archive = TarArchive::new(dec);
    let mut out = Vec::new();
    for entry_res in archive.entries().map_err(|e| format!("invalid tar: {e}"))? {
        let entry = entry_res.map_err(|e| format!("tar entry: {e}"))?;
        let raw_bytes = entry.path_bytes();
        let (mut name, enc_label) = decode_entry_name(&raw_bytes, encoding)?;
        let is_dir = entry.header().entry_type().is_dir();
        if is_dir && !name.ends_with('/') {
            name.push('/');
        }
        out.push(ListedEntry {
            name,
            is_dir,
            size: entry.header().size().unwrap_or(0),
            compressed_size: None,
            encrypted: false,
            encoding: Some(enc_label.to_string()),
        });
    }
    Ok(out)
}

pub fn extract_tar_stream(
    bytes: &[u8],
    stream_kind: StreamKind,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let mut sink = ExtractSink::new(opts);
    visit_tar(bytes, stream_kind, opts.encoding.as_deref(), &mut sink)?;
    Ok(sink.count)
}

pub fn extract_archive(
    bytes: &[u8],
    path_hint: Option<&str>,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    if !fmt.is_tar() && !matches!(fmt, ArchiveFormat::Zip | ArchiveFormat::SevenZ) {
        let data = decompress_stream(bytes, fmt.stream_kind())?;
        let out_name = derive_single_stream_output_name(path_hint.unwrap_or("output"));
        fs::create_dir_all(&opts.dest_dir)
            .map_err(|e| format!("{}: {e}", opts.dest_dir.display()))?;
        write_extracted_file(
            &opts.dest_dir,
            Path::new(&out_name),
            false,
            opts.overwrite,
            &data,
            opts.verbose,
        )?;
        return Ok(1);
    }
    let mut sink = ExtractSink::new(opts);
    visit_archive_entries(
        bytes,
        fmt,
        opts.password.as_deref(),
        opts.encoding.as_deref(),
        &mut sink,
    )?;
    Ok(sink.count)
}

pub fn cat_member(
    bytes: &[u8],
    path_hint: Option<&str>,
    member: &str,
    password: Option<&str>,
    encoding: Option<&str>,
) -> Result<Vec<u8>, String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    if !fmt.is_tar() && !matches!(fmt, ArchiveFormat::Zip | ArchiveFormat::SevenZ) {
        return decompress_stream(bytes, fmt.stream_kind());
    }
    let target_norm = member.trim_start_matches("./").trim_start_matches('/');
    let mut sink = CatSink {
        member,
        target_norm,
        limit: max_extract_bytes(),
        found: None,
    };
    visit_archive_entries(bytes, fmt, password, encoding, &mut sink)?;
    sink.found
        .ok_or_else(|| format!("member not found in {}: '{member}'", fmt.as_str()))
}

pub fn create_archive(
    out_path: &str,
    inputs: &[(Option<PathBuf>, String)],
    excludes: &[String],
    password: Option<&str>,
    level: Option<u32>,
    verbose: bool,
) -> Result<(), String> {
    let fmt = detect_format_by_extension(out_path)
        .ok_or_else(|| format!("cannot infer archive format from output filename '{out_path}'"))?;
    let collected = collect_input_paths(inputs, excludes)?;
    if collected.is_empty() {
        return Err("refusing to create an empty archive".to_string());
    }

    let final_bytes = match fmt {
        ArchiveFormat::Zip => create_zip_bytes(&collected, password, level, verbose)?,
        ArchiveFormat::SevenZ => create_7z_bytes(&collected, password, verbose)?,
        f if f.is_tar() => write_tar_stream(&collected, f.stream_kind(), level, verbose)?,
        f => {
            let files: Vec<_> = collected.iter().filter(|(_, _, is_dir)| !*is_dir).collect();
            if files.len() != 1 {
                return Err(format!(
                    "{} only compresses a single file (got {}); use .tar.{} for multiple files",
                    f.as_str(),
                    files.len(),
                    f.as_str()
                ));
            }
            let raw = fs::read(&files[0].0)
                .map_err(|e| format!("{}: {e}", files[0].0.display()))?;
            compress_stream(&raw, f.stream_kind(), level)?
        }
    };

    write_output_file_or_stdout(Some(out_path), &final_bytes)
}

fn write_tar_into(
    writer: &mut dyn Write,
    collected: &[(PathBuf, String, bool)],
    verbose: bool,
) -> Result<(), String> {
    let mut builder = TarBuilder::new(writer);
    for (src, arch_name, is_dir) in collected {
        let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
        let mut header = tar::Header::new_gnu();
        header.set_mtime(mtime_secs(&meta));
        if *is_dir {
            if verbose { let _ = writeln!(io::stderr(), "{arch_name}/"); }
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, arch_name, io::empty())
        } else if meta.file_type().is_symlink() {
            if verbose { let _ = writeln!(io::stderr(), "{arch_name}"); }
            let target = fs::read_link(src).map_err(|e| format!("{}: {e}", src.display()))?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder.append_link(&mut header, arch_name, target)
        } else {
            if verbose { let _ = writeln!(io::stderr(), "{arch_name}"); }
            let mut f = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, arch_name, &mut f)
        }
        .map_err(|e| format!("{}: {e}", src.display()))?;
    }
    builder.finish().map_err(|e| e.to_string())
}

pub fn write_tar_stream(
    collected: &[(PathBuf, String, bool)],
    kind: StreamKind,
    level: Option<u32>,
    verbose: bool,
) -> Result<Vec<u8>, String> {
    compress_with(kind, level, |w| write_tar_into(w, collected, verbose))
}

fn create_zip_bytes(
    collected: &[(PathBuf, String, bool)],
    password: Option<&str>,
    level: Option<u32>,
    verbose: bool,
) -> Result<Vec<u8>, String> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let method = if level == Some(0) {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        for (src, arch_name, is_dir) in collected {
            if *is_dir {
                let dir_name = if arch_name.ends_with('/') {
                    arch_name.clone()
                } else {
                    format!("{arch_name}/")
                };
                if verbose {
                    let _ = writeln!(io::stderr(), "{dir_name}");
                }
                let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                writer
                    .add_directory(&dir_name, opts)
                    .map_err(|e| format!("zip dir '{dir_name}': {e}"))?;
            } else {
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}");
                }
                let mut opts = SimpleFileOptions::default().compression_method(method);
                if let Some(lvl) = level
                    && method == CompressionMethod::Deflated
                {
                    opts = opts.compression_level(Some(lvl.min(9) as i64));
                }
                if let Some(pwd) = password {
                    opts = opts.with_aes_encryption(AesMode::Aes256, pwd);
                }
                writer
                    .start_file(arch_name, opts)
                    .map_err(|e| format!("zip entry '{arch_name}': {e}"))?;
                let data = fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
                writer
                    .write_all(&data)
                    .map_err(|e| format!("zip write '{arch_name}': {e}"))?;
            }
        }
        writer.finish().map_err(|e| format!("zip finish: {e}"))?;
    }
    Ok(cursor.into_inner())
}

fn create_7z_bytes(
    collected: &[(PathBuf, String, bool)],
    password: Option<&str>,
    verbose: bool,
) -> Result<Vec<u8>, String> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ArchiveWriter::new(&mut cursor)
            .map_err(|e| format!("7z writer init failed: {e}"))?;
        if let Some(pwd) = password {
            writer.set_content_methods(vec![
                AesEncoderOptions::new(SevenZPassword::from(pwd)).into(),
                EncoderConfiguration::new(EncoderMethod::LZMA2),
            ]);
        } else {
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]);
        }

        for (src, arch_name, is_dir) in collected {
            if *is_dir {
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}/");
                }
                let entry = ArchiveEntry::new_directory(arch_name);
                writer
                    .push_archive_entry::<&[u8]>(entry, None)
                    .map_err(|e| format!("7z dir '{arch_name}': {e}"))?;
            } else {
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}");
                }
                let data = fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
                let entry = ArchiveEntry::new_file(arch_name);
                writer
                    .push_archive_entry(entry, Some(Cursor::new(data)))
                    .map_err(|e| format!("7z file '{arch_name}': {e}"))?;
            }
        }
        writer.finish().map_err(|e| format!("7z finish failed: {e}"))?;
    }
    Ok(cursor.into_inner())
}
