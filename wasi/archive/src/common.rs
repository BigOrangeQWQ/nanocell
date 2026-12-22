use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use bzip2::Compression as BzCompression;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use flate2::Compression as GzCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamKind {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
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

impl ArchiveFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarBz2 => "tar.bz2",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
            Self::Gzip => "gz",
            Self::Bzip2 => "bz2",
            Self::Xz => "xz",
            Self::Zstd => "zst",
        }
    }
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
        && matches!(
            (bytes[2], bytes[3]),
            (0x03, 0x04) | (0x05, 0x06) | (0x07, 0x08)
        )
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
    // Verify classic tar checksum as fallback for v7 tar
    let chksum_field = &bytes[148..156];
    let Ok(s) = std::str::from_utf8(chksum_field) else {
        return false;
    };
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    let Ok(expected) = u32::from_str_radix(trimmed, 8) else {
        return false;
    };
    let mut sum: u32 = 0;
    for (idx, &b) in bytes[..512].iter().enumerate() {
        sum += if (148..156).contains(&idx) {
            b' ' as u32
        } else {
            b as u32
        };
    }
    sum == expected && expected > 0
}

pub fn detect_format_by_extension(path: &str) -> Option<ArchiveFormat> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(ArchiveFormat::TarGz)
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
        Some(ArchiveFormat::TarBz2)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        Some(ArchiveFormat::TarXz)
    } else if lower.ends_with(".tar.zst")
        || lower.ends_with(".tar.zstd")
        || lower.ends_with(".tzst")
    {
        Some(ArchiveFormat::TarZst)
    } else if lower.ends_with(".tar") {
        Some(ArchiveFormat::Tar)
    } else if lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".whl")
        || lower.ends_with(".docx")
        || lower.ends_with(".xlsx")
        || lower.ends_with(".pptx")
    {
        Some(ArchiveFormat::Zip)
    } else if lower.ends_with(".7z") {
        Some(ArchiveFormat::SevenZ)
    } else if lower.ends_with(".gz") {
        Some(ArchiveFormat::Gzip)
    } else if lower.ends_with(".bz2") {
        Some(ArchiveFormat::Bzip2)
    } else if lower.ends_with(".xz") {
        Some(ArchiveFormat::Xz)
    } else if lower.ends_with(".zst") || lower.ends_with(".zstd") {
        Some(ArchiveFormat::Zstd)
    } else {
        None
    }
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
        // Peek first 512 bytes of decompressed stream to tell `.tar.<ext>` from raw `.<ext>`
        let head = decompress_stream_prefix(bytes, stream, 512)?;
        let looks_like_tar = is_tar_header(&head)
            || path_hint
                .and_then(detect_format_by_extension)
                .is_some_and(|f| {
                    matches!(
                        f,
                        ArchiveFormat::TarGz
                            | ArchiveFormat::TarBz2
                            | ArchiveFormat::TarXz
                            | ArchiveFormat::TarZst
                    )
                });
        return Ok(match (stream, looks_like_tar) {
            (StreamKind::Gzip, true) => ArchiveFormat::TarGz,
            (StreamKind::Bzip2, true) => ArchiveFormat::TarBz2,
            (StreamKind::Xz, true) => ArchiveFormat::TarXz,
            (StreamKind::Zstd, true) => ArchiveFormat::TarZst,
            (StreamKind::Gzip, false) => ArchiveFormat::Gzip,
            (StreamKind::Bzip2, false) => ArchiveFormat::Bzip2,
            (StreamKind::Xz, false) => ArchiveFormat::Xz,
            (StreamKind::Zstd, false) => ArchiveFormat::Zstd,
            (StreamKind::None, _) => unreachable!(),
        });
    }
    if is_tar_header(bytes) {
        return Ok(ArchiveFormat::Tar);
    }
    if let Some(ext) = path_hint.and_then(detect_format_by_extension) {
        return Ok(ext);
    }
    Err("unrecognized archive format".to_string())
}

pub fn read_bounded<R: Read + ?Sized>(reader: &mut R, limit: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut limited = reader.take(limit.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("read error: {e}"))?;
    if out.len() as u64 > limit {
        return Err(format!(
            "decompressed output exceeds safety limit ({limit} bytes)"
        ));
    }
    Ok(out)
}

pub fn decompress_stream_prefix(
    bytes: &[u8],
    kind: StreamKind,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(max_bytes);
    match kind {
        StreamKind::None => {
            let take = bytes.len().min(max_bytes);
            buf.extend_from_slice(&bytes[..take]);
        }
        StreamKind::Gzip => {
            let dec = GzDecoder::new(Cursor::new(bytes));
            let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
        }
        StreamKind::Bzip2 => {
            let dec = BzDecoder::new(Cursor::new(bytes));
            let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
        }
        StreamKind::Xz => {
            let dec = XzReader::new(Cursor::new(bytes), true);
            let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
        }
        StreamKind::Zstd => {
            let dec = ZstdDecoder::new(Cursor::new(bytes))
                .map_err(|e| format!("zstd decode init failed: {e}"))?;
            let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
        }
    }
    Ok(buf)
}

pub fn decompress_stream(bytes: &[u8], kind: StreamKind) -> Result<Vec<u8>, String> {
    let limit = max_extract_bytes();
    match kind {
        StreamKind::None => Ok(bytes.to_vec()),
        StreamKind::Gzip => {
            let mut dec = GzDecoder::new(Cursor::new(bytes));
            read_bounded(&mut dec, limit).map_err(|e| format!("gzip decompression failed: {e}"))
        }
        StreamKind::Bzip2 => {
            let mut dec = BzDecoder::new(Cursor::new(bytes));
            read_bounded(&mut dec, limit).map_err(|e| format!("bzip2 decompression failed: {e}"))
        }
        StreamKind::Xz => {
            let mut dec = XzReader::new(Cursor::new(bytes), true);
            read_bounded(&mut dec, limit).map_err(|e| format!("xz decompression failed: {e}"))
        }
        StreamKind::Zstd => {
            let mut dec = ZstdDecoder::new(Cursor::new(bytes))
                .map_err(|e| format!("zstd decompression failed: {e}"))?;
            read_bounded(&mut dec, limit).map_err(|e| format!("zstd decompression failed: {e}"))
        }
    }
}

pub fn compress_stream(bytes: &[u8], kind: StreamKind, level: Option<u32>) -> Result<Vec<u8>, String> {
    match kind {
        StreamKind::None => Ok(bytes.to_vec()),
        StreamKind::Gzip => {
            let lvl = level.map(|n| GzCompression::new(n.min(9))).unwrap_or_default();
            let mut enc = GzEncoder::new(Vec::new(), lvl);
            enc.write_all(bytes).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamKind::Bzip2 => {
            let lvl = level
                .map(|n| BzCompression::new(n.clamp(1, 9)))
                .unwrap_or_else(BzCompression::default);
            let mut enc = BzEncoder::new(Vec::new(), lvl);
            enc.write_all(bytes).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())
        }
        StreamKind::Xz => {
            let preset = level.unwrap_or(6).min(9);
            let mut enc = XzWriter::new(Vec::new(), XzOptions::with_preset(preset))
                .map_err(|e| format!("xz compression init failed: {e}"))?;
            enc.write_all(bytes).map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| format!("xz compression failed: {e}"))
        }
        StreamKind::Zstd => {
            // ruzstd 0.9 implements Uncompressed and Fastest (level 1).
            let lvl = match level {
                Some(0) => ZstdLevel::Uncompressed,
                _ => ZstdLevel::Fastest,
            };
            let mut out = Vec::new();
            zstd_compress_stream(Cursor::new(bytes), &mut out, lvl);
            Ok(out)
        }
    }
}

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
/// UTF-8 -> GB18030 (Windows Chinese ZIP) -> Shift-JIS / Big5 / Windows-1252 fallback.
pub fn decode_entry_name(
    raw: &[u8],
    explicit_encoding: Option<&str>,
) -> Result<(String, &'static str), String> {
    if let Some(enc_name) = explicit_encoding {
        if !enc_name.eq_ignore_ascii_case("auto") {
            let enc = resolve_encoding(enc_name)?;
            let (cow, _, _) = enc.decode(raw);
            return Ok((cow.into_owned(), enc.name()));
        }
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return Ok((s.to_string(), "UTF-8"));
    }
    // Non-UTF-8 bytes: score GB18030, Shift-JIS, Big5, and fall back to Windows-1252.
    // On Chinese Windows, GBK/GB18030 is by far the #1 source of mojibake ZIP entries.
    let candidates: &[(&'static encoding_rs::Encoding, &'static str)] = &[
        (encoding_rs::GB18030, "GB18030"),
        (encoding_rs::SHIFT_JIS, "Shift_JIS"),
        (encoding_rs::BIG5, "Big5"),
    ];
    for &(enc, label) in candidates {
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
    let mut out = PathBuf::new();
    for seg in &parts[strip_components..] {
        out.push(seg);
    }
    Some(out)
}

/// Sanitize a path when adding into a newly created archive (strips leading `/` and `./`).
pub fn sanitize_archive_create_name(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) | Component::ParentDir => {}
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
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

#[derive(Debug, Default, Clone)]
pub struct ExtractOptions {
    pub dest_dir: PathBuf,
    pub password: Option<String>,
    pub encoding: Option<String>,
    pub strip_components: usize,
    pub flatten: bool,
    pub overwrite: bool,
    pub verbose: bool,
    pub filters: Vec<String>,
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
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    if verbose {
        let _ = writeln!(io::stderr(), "{}", rel.display());
    }
    let mut f = File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    f.write_all(data)
        .map_err(|e| format!("{}: {e}", target.display()))?;
    Ok(())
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
            out.push((src_path.to_path_buf(), name_str.clone(), true));
        }
        let mut entries: Vec<_> = fs::read_dir(src_path)
            .map_err(|e| format!("{}: {e}", src_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", src_path.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let child_src = ent.path();
            let child_name = if arch_name.as_os_str().is_empty() {
                PathBuf::from(ent.file_name())
            } else {
                arch_name.join(ent.file_name())
            };
            collect_one(&child_src, &child_name, excludes, out)?;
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
        ArchiveFormat::Tar => list_tar(bytes, encoding)?,
        ArchiveFormat::TarGz => list_tar(&decompress_stream(bytes, StreamKind::Gzip)?, encoding)?,
        ArchiveFormat::TarBz2 => list_tar(&decompress_stream(bytes, StreamKind::Bzip2)?, encoding)?,
        ArchiveFormat::TarXz => list_tar(&decompress_stream(bytes, StreamKind::Xz)?, encoding)?,
        ArchiveFormat::TarZst => list_tar(&decompress_stream(bytes, StreamKind::Zstd)?, encoding)?,
        ArchiveFormat::Gzip | ArchiveFormat::Bzip2 | ArchiveFormat::Xz | ArchiveFormat::Zstd => {
            let single_name = derive_single_stream_output_name(path_hint.unwrap_or("data"));
            vec![ListedEntry {
                name: single_name,
                is_dir: false,
                size: 0,
                compressed_size: Some(bytes.len() as u64),
                encrypted: false,
                encoding: Some("UTF-8".to_string()),
            }]
        }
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
    let pwd = match password {
        Some(p) => SevenZPassword::from(p),
        None => SevenZPassword::empty(),
    };
    let reader = ArchiveReader::new(Cursor::new(bytes), pwd)
        .map_err(|e| format!("failed to open 7z archive: {e}"))?;
    let mut out = Vec::new();
    for entry in &reader.archive().files {
        out.push(ListedEntry {
            name: entry.name().to_string(),
            is_dir: entry.is_directory(),
            size: entry.size(),
            compressed_size: None,
            encrypted: password.is_some(),
            encoding: Some("UTF-8".to_string()),
        });
    }
    Ok(out)
}

fn list_tar(tar_bytes: &[u8], encoding: Option<&str>) -> Result<Vec<ListedEntry>, String> {
    let mut archive = TarArchive::new(Cursor::new(tar_bytes));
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

pub fn derive_single_stream_output_name(input_path: &str) -> String {
    let file_name = Path::new(input_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    for ext in [".zst", ".zstd", ".xz", ".bz2", ".gz"] {
        if let Some(stem) = file_name
            .to_ascii_lowercase()
            .ends_with(ext)
            .then(|| &file_name[..file_name.len() - ext.len()])
        {
            if !stem.is_empty() {
                return stem.to_string();
            }
        }
    }
    format!("{file_name}.out")
}

pub fn extract_archive(
    bytes: &[u8],
    path_hint: Option<&str>,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    match fmt {
        ArchiveFormat::Zip => extract_zip(bytes, opts),
        ArchiveFormat::SevenZ => extract_7z(bytes, opts),
        ArchiveFormat::Tar => extract_tar(bytes, opts),
        ArchiveFormat::TarGz => extract_tar(&decompress_stream(bytes, StreamKind::Gzip)?, opts),
        ArchiveFormat::TarBz2 => extract_tar(&decompress_stream(bytes, StreamKind::Bzip2)?, opts),
        ArchiveFormat::TarXz => extract_tar(&decompress_stream(bytes, StreamKind::Xz)?, opts),
        ArchiveFormat::TarZst => extract_tar(&decompress_stream(bytes, StreamKind::Zstd)?, opts),
        ArchiveFormat::Gzip => extract_single_stream(bytes, StreamKind::Gzip, path_hint, opts),
        ArchiveFormat::Bzip2 => extract_single_stream(bytes, StreamKind::Bzip2, path_hint, opts),
        ArchiveFormat::Xz => extract_single_stream(bytes, StreamKind::Xz, path_hint, opts),
        ArchiveFormat::Zstd => extract_single_stream(bytes, StreamKind::Zstd, path_hint, opts),
    }
}

fn extract_single_stream(
    bytes: &[u8],
    kind: StreamKind,
    path_hint: Option<&str>,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let data = decompress_stream(bytes, kind)?;
    let out_name = derive_single_stream_output_name(path_hint.unwrap_or("output"));
    let rel = PathBuf::from(&out_name);
    fs::create_dir_all(&opts.dest_dir)
        .map_err(|e| format!("{}: {e}", opts.dest_dir.display()))?;
    write_extracted_file(&opts.dest_dir, &rel, false, opts.overwrite, &data, opts.verbose)?;
    Ok(1)
}

fn extract_zip(bytes: &[u8], opts: &ExtractOptions) -> Result<usize, String> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("invalid zip archive: {e}"))?;
    let limit = max_extract_bytes();
    let mut total_written: u64 = 0;
    let mut count = 0usize;

    for i in 0..archive.len() {
        let (decoded_name, is_dir, encrypted) = {
            let raw_entry = archive
                .by_index_raw(i)
                .map_err(|e| format!("zip entry {i}: {e}"))?;
            let (name, _) = decode_entry_name(raw_entry.name_raw(), opts.encoding.as_deref())?;
            let dir = name.ends_with('/') || raw_entry.is_dir();
            (name, dir, raw_entry.encrypted())
        };

        let Some(rel) = sanitize_member_path(&decoded_name, opts.strip_components) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !matches_filters(&rel_str, &opts.filters) && !matches_filters(&decoded_name, &opts.filters) {
            continue;
        }

        if is_dir {
            if !opts.flatten {
                let target = opts.dest_dir.join(&rel);
                fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            }
            continue;
        }

        let mut file = if encrypted {
            let pwd = opts.password.as_deref().ok_or_else(|| {
                format!("zip entry '{decoded_name}' is encrypted; provide a password (-p)")
            })?;
            archive
                .by_index_decrypt(i, pwd.as_bytes())
                .map_err(|e| format!("failed to decrypt '{decoded_name}': {e}"))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| format!("failed to read '{decoded_name}': {e}"))?
        };

        let remaining = limit.saturating_sub(total_written);
        let data = read_bounded(&mut file, remaining)?;
        total_written = total_written.saturating_add(data.len() as u64);

        write_extracted_file(
            &opts.dest_dir,
            &rel,
            opts.flatten,
            opts.overwrite,
            &data,
            opts.verbose,
        )?;
        count += 1;
    }

    Ok(count)
}

fn extract_7z(bytes: &[u8], opts: &ExtractOptions) -> Result<usize, String> {
    let pwd = match opts.password.as_deref() {
        Some(p) => SevenZPassword::from(p),
        None => SevenZPassword::empty(),
    };
    let mut reader = ArchiveReader::new(Cursor::new(bytes), pwd)
        .map_err(|e| format!("failed to open 7z archive: {e}"))?;
    let limit = max_extract_bytes();
    let mut total_written: u64 = 0;
    let mut count = 0usize;
    let mut err_msg: Option<String> = None;

    reader
        .for_each_entries(|entry, data_reader| {
            let raw_name = entry.name();
            let Some(rel) = sanitize_member_path(raw_name, opts.strip_components) else {
                return Ok(true);
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !matches_filters(&rel_str, &opts.filters) && !matches_filters(raw_name, &opts.filters)
            {
                return Ok(true);
            }

            if entry.is_directory() {
                if !opts.flatten {
                    let target = opts.dest_dir.join(&rel);
                    if let Err(e) = fs::create_dir_all(&target) {
                        err_msg = Some(format!("{}: {e}", target.display()));
                        return Ok(false);
                    }
                }
                return Ok(true);
            }

            let remaining = limit.saturating_sub(total_written);
            let data = match read_bounded(data_reader, remaining) {
                Ok(d) => d,
                Err(e) => {
                    err_msg = Some(e);
                    return Ok(false);
                }
            };
            total_written = total_written.saturating_add(data.len() as u64);

            if let Err(e) = write_extracted_file(
                &opts.dest_dir,
                &rel,
                opts.flatten,
                opts.overwrite,
                &data,
                opts.verbose,
            ) {
                err_msg = Some(e);
                return Ok(false);
            }
            count += 1;
            Ok(true)
        })
        .map_err(|e| format!("7z extraction failed: {e}"))?;

    if let Some(e) = err_msg {
        return Err(e);
    }
    Ok(count)
}

fn extract_tar(tar_bytes: &[u8], opts: &ExtractOptions) -> Result<usize, String> {
    let mut archive = TarArchive::new(Cursor::new(tar_bytes));
    let limit = max_extract_bytes();
    let mut total_written: u64 = 0;
    let mut count = 0usize;

    for entry_res in archive.entries().map_err(|e| format!("invalid tar: {e}"))? {
        let mut entry = entry_res.map_err(|e| format!("tar entry: {e}"))?;
        let raw_bytes = entry.path_bytes().into_owned();
        let (decoded_name, _) = decode_entry_name(&raw_bytes, opts.encoding.as_deref())?;
        let Some(rel) = sanitize_member_path(&decoded_name, opts.strip_components) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !matches_filters(&rel_str, &opts.filters) && !matches_filters(&decoded_name, &opts.filters)
        {
            continue;
        }

        let etype = entry.header().entry_type();
        if etype.is_dir() {
            if !opts.flatten {
                let target = opts.dest_dir.join(&rel);
                fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            }
        } else if etype.is_file() {
            let remaining = limit.saturating_sub(total_written);
            let data = read_bounded(&mut entry, remaining)?;
            total_written = total_written.saturating_add(data.len() as u64);
            write_extracted_file(
                &opts.dest_dir,
                &rel,
                opts.flatten,
                opts.overwrite,
                &data,
                opts.verbose,
            )?;
            count += 1;
        } else if etype.is_symlink() && !opts.flatten {
            if let Ok(Some(link_name)) = entry.link_name() {
                let target = opts.dest_dir.join(&rel);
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

    Ok(count)
}

pub fn cat_member(
    bytes: &[u8],
    path_hint: Option<&str>,
    member: &str,
    password: Option<&str>,
    encoding: Option<&str>,
) -> Result<Vec<u8>, String> {
    let target_norm = member.trim_start_matches("./").trim_start_matches('/');
    let fmt = detect_archive_format(bytes, path_hint)?;
    let limit = max_extract_bytes();

    match fmt {
        ArchiveFormat::Zip => {
            let mut archive = ZipArchive::new(Cursor::new(bytes))
                .map_err(|e| format!("invalid zip archive: {e}"))?;
            for i in 0..archive.len() {
                let (name, encrypted) = {
                    let f = archive.by_index_raw(i).map_err(|e| e.to_string())?;
                    let (n, _) = decode_entry_name(f.name_raw(), encoding)?;
                    (n, f.encrypted())
                };
                let norm = name.trim_start_matches("./").trim_start_matches('/');
                if norm == target_norm || name == member {
                    let mut f = if encrypted {
                        let pwd = password.ok_or_else(|| {
                            format!("zip entry '{name}' is encrypted; provide a password (-p)")
                        })?;
                        archive
                            .by_index_decrypt(i, pwd.as_bytes())
                            .map_err(|e| format!("decrypt failed: {e}"))?
                    } else {
                        archive.by_index(i).map_err(|e| e.to_string())?
                    };
                    return read_bounded(&mut f, limit);
                }
            }
            Err(format!("member not found in zip: '{member}'"))
        }
        ArchiveFormat::SevenZ => {
            let pwd = match password {
                Some(p) => SevenZPassword::from(p),
                None => SevenZPassword::empty(),
            };
            let mut reader = ArchiveReader::new(Cursor::new(bytes), pwd)
                .map_err(|e| format!("failed to open 7z archive: {e}"))?;
            let mut found: Option<Vec<u8>> = None;
            let mut err_msg: Option<String> = None;
            reader
                .for_each_entries(|entry, data_reader| {
                    let norm = entry.name().trim_start_matches("./").trim_start_matches('/');
                    if !entry.is_directory() && (norm == target_norm || entry.name() == member) {
                        match read_bounded(data_reader, limit) {
                            Ok(d) => found = Some(d),
                            Err(e) => err_msg = Some(e),
                        }
                        return Ok(false);
                    }
                    Ok(true)
                })
                .map_err(|e| format!("7z read failed: {e}"))?;
            if let Some(e) = err_msg {
                return Err(e);
            }
            found.ok_or_else(|| format!("member not found in 7z: '{member}'"))
        }
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => {
            let tar_bytes = match fmt {
                ArchiveFormat::Tar => bytes.to_vec(),
                ArchiveFormat::TarGz => decompress_stream(bytes, StreamKind::Gzip)?,
                ArchiveFormat::TarBz2 => decompress_stream(bytes, StreamKind::Bzip2)?,
                ArchiveFormat::TarXz => decompress_stream(bytes, StreamKind::Xz)?,
                ArchiveFormat::TarZst => decompress_stream(bytes, StreamKind::Zstd)?,
                _ => unreachable!(),
            };
            let mut archive = TarArchive::new(Cursor::new(tar_bytes));
            for entry_res in archive.entries().map_err(|e| e.to_string())? {
                let mut entry = entry_res.map_err(|e| e.to_string())?;
                let raw_bytes = entry.path_bytes().into_owned();
                let (name, _) = decode_entry_name(&raw_bytes, encoding)?;
                let norm = name.trim_start_matches("./").trim_start_matches('/');
                if entry.header().entry_type().is_file() && (norm == target_norm || name == member) {
                    return read_bounded(&mut entry, limit);
                }
            }
            Err(format!("member not found in tar: '{member}'"))
        }
        ArchiveFormat::Gzip => decompress_stream(bytes, StreamKind::Gzip),
        ArchiveFormat::Bzip2 => decompress_stream(bytes, StreamKind::Bzip2),
        ArchiveFormat::Xz => decompress_stream(bytes, StreamKind::Xz),
        ArchiveFormat::Zstd => decompress_stream(bytes, StreamKind::Zstd),
    }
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
        ArchiveFormat::Tar => create_tar_bytes(&collected, verbose)?,
        ArchiveFormat::TarGz => {
            compress_stream(&create_tar_bytes(&collected, verbose)?, StreamKind::Gzip, level)?
        }
        ArchiveFormat::TarBz2 => {
            compress_stream(&create_tar_bytes(&collected, verbose)?, StreamKind::Bzip2, level)?
        }
        ArchiveFormat::TarXz => {
            compress_stream(&create_tar_bytes(&collected, verbose)?, StreamKind::Xz, level)?
        }
        ArchiveFormat::TarZst => {
            compress_stream(&create_tar_bytes(&collected, verbose)?, StreamKind::Zstd, level)?
        }
        ArchiveFormat::Gzip | ArchiveFormat::Bzip2 | ArchiveFormat::Xz | ArchiveFormat::Zstd => {
            let files: Vec<_> = collected.iter().filter(|(_, _, is_dir)| !*is_dir).collect();
            if files.len() != 1 {
                return Err(format!(
                    "{} only compresses a single file (got {}); use .tar.{} for multiple files",
                    fmt.as_str(),
                    files.len(),
                    fmt.as_str()
                ));
            }
            let raw = fs::read(&files[0].0)
                .map_err(|e| format!("{}: {e}", files[0].0.display()))?;
            let sk = match fmt {
                ArchiveFormat::Gzip => StreamKind::Gzip,
                ArchiveFormat::Bzip2 => StreamKind::Bzip2,
                ArchiveFormat::Xz => StreamKind::Xz,
                ArchiveFormat::Zstd => StreamKind::Zstd,
                _ => unreachable!(),
            };
            compress_stream(&raw, sk, level)?
        }
    };

    if out_path == "-" {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&final_bytes).map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    } else {
        if let Some(parent) = Path::new(out_path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
        }
        fs::write(out_path, &final_bytes).map_err(|e| format!("{out_path}: {e}"))?;
    }
    Ok(())
}

pub fn create_tar_bytes(
    collected: &[(PathBuf, String, bool)],
    verbose: bool,
) -> Result<Vec<u8>, String> {
    let mut raw_tar = Vec::new();
    {
        let mut builder = TarBuilder::new(&mut raw_tar);
        for (src, arch_name, is_dir) in collected {
            let meta = fs::symlink_metadata(src)
                .map_err(|e| format!("{}: {e}", src.display()))?;
            if *is_dir {
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}/");
                }
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
                header.set_mtime(mtime_secs(&meta));
                header.set_cksum();
                builder
                    .append_data(&mut header, arch_name, io::empty())
                    .map_err(|e| format!("{}: {e}", src.display()))?;
            } else if meta.file_type().is_symlink() {
                let target = fs::read_link(src).map_err(|e| format!("{}: {e}", src.display()))?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_mtime(mtime_secs(&meta));
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}");
                }
                builder
                    .append_link(&mut header, arch_name, target)
                    .map_err(|e| format!("{}: {e}", src.display()))?;
            } else {
                if verbose {
                    let _ = writeln!(io::stderr(), "{arch_name}");
                }
                let mut f = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(meta.len());
                header.set_mode(0o644);
                header.set_mtime(mtime_secs(&meta));
                header.set_cksum();
                builder
                    .append_data(&mut header, arch_name, &mut f)
                    .map_err(|e| format!("{}: {e}", src.display()))?;
            }
        }
        builder.finish().map_err(|e| e.to_string())?;
    }
    Ok(raw_tar)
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
                if let Some(lvl) = level {
                    if method == CompressionMethod::Deflated {
                        opts = opts.compression_level(Some(lvl.min(9) as i64));
                    }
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
