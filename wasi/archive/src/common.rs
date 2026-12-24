use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, Write};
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

/// Default I/O streaming buffer size (64 KiB).
pub const COPY_BUF_SIZE: usize = 64 * 1024;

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

pub fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    Ok(())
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
    let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let res: io::Result<()> = (|| {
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
                let text = serde_json::to_string_pretty(&obj).map_err(io::Error::other)?;
                writeln!(stdout, "{text}")?;
            }
            ListStyle::SevenZTable => {
                let label = archive_path.unwrap_or("-");
                writeln!(stdout, "Archive: {label} ({})", fmt.as_str())?;
                writeln!(stdout, "{:>12}  {:>5}  Name", "Size", "Attr")?;
                writeln!(stdout, "{}", "-".repeat(48))?;
                for e in entries {
                    let attr = match (e.is_dir, e.encrypted) {
                        (true, _) => "D....",
                        (false, true) => "....E",
                        (false, false) => "....A",
                    };
                    writeln!(stdout, "{:>12}  {attr}  {}", e.size, e.name)?;
                }
            }
            ListStyle::LsarLong => {
                let label = archive_path.unwrap_or("-");
                writeln!(stdout, "{label}: {}", fmt.as_str())?;
                for (idx, ent) in entries.iter().enumerate() {
                    let d = if ent.is_dir { 'D' } else { '-' };
                    let e = if ent.encrypted { 'E' } else { '-' };
                    writeln!(
                        stdout,
                        "{idx:>4}  {d}{e}  {:>10}  [{}]  {}",
                        ent.size,
                        ent.encoding.as_deref().unwrap_or("UTF-8"),
                        ent.name
                    )?;
                }
            }
            ListStyle::Plain => {
                for ent in entries {
                    writeln!(stdout, "{}", ent.name)?;
                }
            }
        }
        stdout.flush()
    })();
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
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
        let head = decompress_reader_prefix(Cursor::new(bytes), stream, 512)?;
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

pub fn detect_archive_format_from_file(path: &Path) -> Result<ArchiveFormat, String> {
    let path_str = path.to_string_lossy();
    let file = File::open(path).map_err(|e| format!("{path_str}: {e}"))?;
    let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
    let head = peek_head(&mut reader, 512).map_err(|e| format!("{path_str}: {e}"))?;
    if is_zip_magic(&head) {
        return Ok(ArchiveFormat::Zip);
    }
    if is_7z_magic(&head) {
        return Ok(ArchiveFormat::SevenZ);
    }
    let stream = detect_stream_magic(&head);
    if stream != StreamKind::None {
        let chained = Cursor::new(head).chain(reader);
        let decompressed_head = decompress_reader_prefix(chained, stream, 512)?;
        let looks_like_tar = is_tar_header(&decompressed_head)
            || detect_format_by_extension(&path_str).is_some_and(ArchiveFormat::is_tar);
        return Ok(ArchiveFormat::from_stream(stream, looks_like_tar));
    }
    if is_tar_header(&head) {
        return Ok(ArchiveFormat::Tar);
    }
    detect_format_by_extension(&path_str)
        .ok_or_else(|| "unrecognized archive format".to_string())
}

// ==================== Stream Codecs ====================

pub struct CopyStats {
    pub bytes: u64,
    pub broken_pipe: bool,
}

/// Read up to `max_len` bytes from `reader`, looping over short reads until EOF or `max_len`.
pub fn peek_head<R: Read + ?Sized>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, String> {
    let mut head = vec![0u8; max_len];
    let mut filled = 0;
    while filled < max_len {
        let n = reader.read(&mut head[filled..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    head.truncate(filled);
    Ok(head)
}

/// Stream from `reader` into `writer` in 64 KiB chunks, enforcing `limit` max bytes.
pub fn copy_bounded<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
    ignore_broken_pipe: bool,
) -> Result<CopyStats, String> {
    copy_bounded_labeled(reader, writer, limit, ignore_broken_pipe, None)
}

fn copy_bounded_labeled<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
    ignore_broken_pipe: bool,
    err_prefix: Option<&str>,
) -> Result<CopyStats, String> {
    let mut buf = [0u8; COPY_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| match err_prefix {
            Some(pfx) => format!("{pfx}: {e}"),
            None => format!("read error: {e}"),
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(match err_prefix {
                Some(pfx) => format!("{pfx}: output exceeds safety limit ({limit} bytes)"),
                None => format!("decompressed output exceeds safety limit ({limit} bytes)"),
            });
        }
        match writer.write_all(&buf[..n]) {
            Ok(()) => {}
            Err(e) if ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => {
                return Ok(CopyStats {
                    bytes: total,
                    broken_pipe: true,
                });
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    match writer.flush() {
        Ok(()) => Ok(CopyStats {
            bytes: total,
            broken_pipe: false,
        }),
        Err(e) if ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => Ok(CopyStats {
            bytes: total,
            broken_pipe: true,
        }),
        Err(e) => Err(e.to_string()),
    }
}

fn copy_unbounded<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    ignore_broken_pipe: bool,
) -> Result<bool, String> {
    let mut buf = [0u8; COPY_BUF_SIZE];
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Ok(false);
        }
        match writer.write_all(&buf[..n]) {
            Ok(()) => {}
            Err(e) if ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => {
                return Ok(true);
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub fn open_stream_decoder<'a, R: Read + 'a>(
    reader: R,
    kind: StreamKind,
) -> Result<Box<dyn Read + 'a>, String> {
    Ok(match kind {
        StreamKind::None => Box::new(reader),
        StreamKind::Gzip => Box::new(MultiGzDecoder::new(reader)),
        StreamKind::Bzip2 => Box::new(BzDecoder::new(reader)),
        StreamKind::Xz => Box::new(XzReader::new(reader, true)),
        StreamKind::Zstd => Box::new(
            ZstdDecoder::new(reader)
                .map_err(|e| format!("zstd decompression failed: {e}"))?,
        ),
    })
}

pub fn decompress_reader_prefix<R: Read>(
    reader: R,
    kind: StreamKind,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let dec = open_stream_decoder(reader, kind)?;
    let mut buf = Vec::with_capacity(max_bytes);
    let _ = dec.take(max_bytes as u64).read_to_end(&mut buf);
    Ok(buf)
}

/// Stream-decompress `reader` directly into `writer` in 64 KiB chunks, enforcing `max_extract_bytes()`
/// and stopping cleanly on `BrokenPipe` (when `ignore_broken_pipe` is true) without buffering in RAM.
pub fn decompress_reader_to_writer<R: Read, W: Write + ?Sized>(
    reader: R,
    kind: StreamKind,
    writer: &mut W,
    ignore_broken_pipe: bool,
) -> Result<CopyStats, String> {
    let mut dec = open_stream_decoder(reader, kind)?;
    let prefix = (kind != StreamKind::None).then(|| format!("{} decompression failed", kind.label()));
    copy_bounded_labeled(
        &mut *dec,
        writer,
        max_extract_bytes(),
        ignore_broken_pipe,
        prefix.as_deref(),
    )
}

struct PipeGuardWriter<W> {
    inner: W,
    ignore_broken_pipe: bool,
    broken_pipe: bool,
}

impl<W: Write> Write for PipeGuardWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.broken_pipe {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        match self.inner.write(buf) {
            Ok(n) => Ok(n),
            Err(e) if self.ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.broken_pipe {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(e) if self.ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

struct ErrCaptureReader<'a, R: ?Sized> {
    inner: &'a mut R,
    err: &'a mut Option<io::Error>,
}

impl<R: Read + ?Sized> Read for ErrCaptureReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.err.is_some() {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                *self.err = Some(e);
                Ok(0)
            }
        }
    }
}

struct ErrCaptureWriter<'a, W: ?Sized> {
    inner: &'a mut W,
    err: &'a mut Option<io::Error>,
}

impl<W: Write + ?Sized> Write for ErrCaptureWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.err.is_some() {
            return Ok(buf.len());
        }
        match self.inner.write(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                *self.err = Some(e);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.err.is_some() {
            return Ok(());
        }
        if let Err(e) = self.inner.flush() {
            *self.err = Some(e);
        }
        Ok(())
    }
}

fn flush_writer<W: Write + ?Sized>(writer: &mut W, ignore_broken_pipe: bool) -> Result<(), String> {
    match writer.flush() {
        Ok(()) => Ok(()),
        Err(e) if ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn compress_zstd_reader_to_writer<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    level: Option<u32>,
    ignore_broken_pipe: bool,
) -> Result<(), String> {
    let lvl = match level {
        Some(0) => ZstdLevel::Uncompressed,
        _ => ZstdLevel::Fastest,
    };
    let mut read_err = None;
    let mut write_err = None;
    {
        let r = ErrCaptureReader {
            inner: reader,
            err: &mut read_err,
        };
        let w = ErrCaptureWriter {
            inner: writer,
            err: &mut write_err,
        };
        zstd_compress_stream(r, w, lvl);
    }
    if let Some(e) = read_err {
        return Err(e.to_string());
    }
    if let Some(e) = write_err {
        if ignore_broken_pipe && e.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(e.to_string());
    }
    flush_writer(writer, ignore_broken_pipe)
}

/// Stream-compress `reader` directly into `writer` without buffering full input or output in RAM.
pub fn compress_reader_to_writer<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    kind: StreamKind,
    level: Option<u32>,
    ignore_broken_pipe: bool,
) -> Result<(), String> {
    if kind == StreamKind::Zstd {
        return compress_zstd_reader_to_writer(reader, writer, level, ignore_broken_pipe);
    }
    compress_to_writer(writer, kind, level, ignore_broken_pipe, |enc| {
        let _ = copy_unbounded(reader, enc, ignore_broken_pipe)?;
        Ok(())
    })
}

/// Stream-compress output produced by `write_fn` directly into `writer`.
pub fn compress_to_writer<W: Write>(
    writer: W,
    kind: StreamKind,
    level: Option<u32>,
    ignore_broken_pipe: bool,
    write_fn: impl FnOnce(&mut dyn Write) -> Result<(), String>,
) -> Result<(), String> {
    let mut guard = PipeGuardWriter {
        inner: writer,
        ignore_broken_pipe,
        broken_pipe: false,
    };
    let res: Result<(), String> = match kind {
        StreamKind::None => write_fn(&mut guard),
        StreamKind::Gzip => {
            let lvl = level
                .map(|n| GzCompression::new(n.min(9)))
                .unwrap_or_default();
            let mut enc = GzEncoder::new(&mut guard, lvl);
            let r = write_fn(&mut enc);
            match r {
                Ok(()) => enc.finish().map(|_| ()).map_err(|e| e.to_string()),
                Err(e) => Err(e),
            }
        }
        StreamKind::Bzip2 => {
            let lvl = level
                .map(|n| BzCompression::new(n.clamp(1, 9)))
                .unwrap_or_else(BzCompression::default);
            let mut enc = BzEncoder::new(&mut guard, lvl);
            let r = write_fn(&mut enc);
            match r {
                Ok(()) => enc.finish().map(|_| ()).map_err(|e| e.to_string()),
                Err(e) => Err(e),
            }
        }
        StreamKind::Xz => {
            let preset = level.unwrap_or(6).min(9);
            let mut enc = XzWriter::new(&mut guard, XzOptions::with_preset(preset))
                .map_err(|e| format!("xz compression init failed: {e}"))?;
            let r = write_fn(&mut enc);
            match r {
                Ok(()) => enc
                    .finish()
                    .map(|_| ())
                    .map_err(|e| format!("xz compression failed: {e}")),
                Err(e) => Err(e),
            }
        }
        StreamKind::Zstd => {
            // `ruzstd::FrameCompressor` is pull-based (`Read -> Write`) and single-frame only,
            // so buffer the raw uncompressed payload once and stream compressed blocks directly
            // into `guard` without allocating a second output buffer.
            let mut raw = Vec::new();
            write_fn(&mut raw)?;
            let mut cur = Cursor::new(raw);
            return compress_zstd_reader_to_writer(
                &mut cur,
                &mut guard.inner,
                level,
                ignore_broken_pipe,
            );
        }
    };
    if guard.broken_pipe {
        return Ok(());
    }
    res?;
    flush_writer(&mut guard.inner, ignore_broken_pipe)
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

/// Verify that `link_name` (interpreted relative to `rel.parent()`) stays strictly inside `dest_dir`.
fn is_safe_symlink_target(rel: &Path, link_name: &str) -> bool {
    if link_name.is_empty() || link_name.starts_with('/') || link_name.starts_with('\\') {
        return false;
    }
    // Reject Windows drive-prefixed targets like `C:\...`
    let b = link_name.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return false;
    }
    let mut depth: usize = rel
        .parent()
        .map(|p| p.components().filter(|c| matches!(c, Component::Normal(_))).count())
        .unwrap_or(0);
    for seg in link_name.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if depth == 0 {
                return false;
            }
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    true
}

/// Verify that no existing component along `rel` under `dest_root` is a symlink (defends against Tar-Slip).
pub fn ensure_no_symlink_components(dest_root: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = dest_root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "refusing to traverse or overwrite symlink '{}' during extraction",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

fn stream_extracted_file(
    dest_root: &Path,
    rel: &Path,
    flatten: bool,
    overwrite: bool,
    reader: &mut dyn Read,
    remaining: u64,
    verbose: bool,
) -> Result<Option<u64>, String> {
    let effective_rel = if flatten {
        let Some(fname) = rel.file_name() else {
            return Ok(None);
        };
        PathBuf::from(fname)
    } else {
        rel.to_path_buf()
    };
    ensure_no_symlink_components(dest_root, &effective_rel)?;
    let target = dest_root.join(&effective_rel);
    if !overwrite && target.exists() {
        return Ok(None);
    }
    ensure_parent_dir(&target)?;
    if verbose {
        let _ = writeln!(io::stderr(), "{}", rel.display());
    }
    let file = File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, file);
    match copy_bounded(reader, &mut writer, remaining, false) {
        Ok(stats) => Ok(Some(stats.bytes)),
        Err(e) => {
            drop(writer);
            let _ = fs::remove_file(&target);
            Err(format!("{}: {e}", target.display()))
        }
    }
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
                let remaining = self.limit.saturating_sub(self.total_written);
                let mut stdout = BufWriter::with_capacity(COPY_BUF_SIZE, io::stdout().lock());
                let stats = copy_bounded(r, &mut stdout, remaining, true)?;
                self.total_written = self.total_written.saturating_add(stats.bytes);
                self.count += 1;
                if stats.broken_pipe {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        match kind {
            EntryKind::Dir => {
                if !self.opts.flatten {
                    ensure_no_symlink_components(&self.opts.dest_dir, &rel)?;
                    if self.opts.verbose {
                        let _ = writeln!(io::stderr(), "{}", rel.display());
                    }
                    let target = self.opts.dest_dir.join(&rel);
                    fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
                }
            }
            EntryKind::File => {
                if let Some(r) = reader {
                    let remaining = self.limit.saturating_sub(self.total_written);
                    if let Some(written) = stream_extracted_file(
                        &self.opts.dest_dir,
                        &rel,
                        self.opts.flatten,
                        self.opts.overwrite,
                        r,
                        remaining,
                        self.opts.verbose,
                    )? {
                        self.total_written = self.total_written.saturating_add(written);
                        self.count += 1;
                    }
                }
            }
            EntryKind::Symlink(link_name) if !self.opts.flatten => {
                let link_str = link_name.to_string_lossy();
                if !is_safe_symlink_target(&rel, &link_str) {
                    return Err(format!(
                        "refusing unsafe symlink '{}' -> '{}' escaping extraction root",
                        rel.display(),
                        link_name.display()
                    ));
                }
                if let Some(parent) = rel.parent() {
                    ensure_no_symlink_components(&self.opts.dest_dir, parent)?;
                }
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
    writer: &'a mut dyn Write,
    found: bool,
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
            copy_bounded(r, self.writer, self.limit, true)?;
            self.found = true;
        }
        Ok(false)
    }
}

fn visit_zip_reader<R: Read + Seek>(
    reader: R,
    password: Option<&str>,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let mut archive = ZipArchive::new(reader).map_err(|e| format!("invalid zip archive: {e}"))?;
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

fn visit_7z_reader<R: Read + Seek>(
    source: R,
    password: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let pwd = password
        .map(SevenZPassword::from)
        .unwrap_or_else(SevenZPassword::empty);
    let mut reader = ArchiveReader::new(source, pwd)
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

fn visit_tar_reader<R: Read>(
    reader: R,
    stream_kind: StreamKind,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let dec = open_stream_decoder(reader, stream_kind)?;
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

fn visit_archive_file(
    path: &Path,
    fmt: ArchiveFormat,
    password: Option<&str>,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
    match fmt {
        ArchiveFormat::Zip => visit_zip_reader(reader, password, encoding, sink),
        ArchiveFormat::SevenZ => visit_7z_reader(reader, password, sink),
        f if f.is_tar() => visit_tar_reader(reader, f.stream_kind(), encoding, sink),
        _ => Err(format!("archive format '{}' has no member entries", fmt.as_str())),
    }
}

fn visit_archive_bytes(
    bytes: &[u8],
    fmt: ArchiveFormat,
    password: Option<&str>,
    encoding: Option<&str>,
    sink: &mut dyn EntrySink,
) -> Result<(), String> {
    match fmt {
        ArchiveFormat::Zip => visit_zip_reader(Cursor::new(bytes), password, encoding, sink),
        ArchiveFormat::SevenZ => visit_7z_reader(Cursor::new(bytes), password, sink),
        f if f.is_tar() => visit_tar_reader(Cursor::new(bytes), f.stream_kind(), encoding, sink),
        _ => Err(format!("archive format '{}' has no member entries", fmt.as_str())),
    }
}

// ==================== Unified List / Extract / Cat / Create ====================

pub fn list_archive_file(
    path: &Path,
    password: Option<&str>,
    encoding: Option<&str>,
) -> Result<(ArchiveFormat, Vec<ListedEntry>), String> {
    let fmt = detect_archive_format_from_file(path)?;
    let path_str = path.to_string_lossy();
    let entries = match fmt {
        ArchiveFormat::Zip => {
            let file = File::open(path).map_err(|e| format!("{path_str}: {e}"))?;
            list_zip_reader(BufReader::with_capacity(COPY_BUF_SIZE, file), encoding)?
        }
        ArchiveFormat::SevenZ => {
            let file = File::open(path).map_err(|e| format!("{path_str}: {e}"))?;
            list_7z_reader(BufReader::with_capacity(COPY_BUF_SIZE, file), password)?
        }
        f if f.is_tar() => {
            let file = File::open(path).map_err(|e| format!("{path_str}: {e}"))?;
            list_tar_reader(
                BufReader::with_capacity(COPY_BUF_SIZE, file),
                f.stream_kind(),
                encoding,
            )?
        }
        _ => {
            let compressed_size = fs::metadata(path).ok().map(|m| m.len());
            vec![ListedEntry {
                name: derive_single_stream_output_name(&path_str),
                is_dir: false,
                size: 0,
                compressed_size,
                encrypted: false,
                encoding: Some("UTF-8".to_string()),
            }]
        }
    };
    Ok((fmt, entries))
}

pub fn list_archive_bytes(
    bytes: &[u8],
    path_hint: Option<&str>,
    password: Option<&str>,
    encoding: Option<&str>,
) -> Result<(ArchiveFormat, Vec<ListedEntry>), String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    let entries = match fmt {
        ArchiveFormat::Zip => list_zip_reader(Cursor::new(bytes), encoding)?,
        ArchiveFormat::SevenZ => list_7z_reader(Cursor::new(bytes), password)?,
        f if f.is_tar() => list_tar_reader(Cursor::new(bytes), f.stream_kind(), encoding)?,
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

fn list_zip_reader<R: Read + Seek>(
    reader: R,
    encoding: Option<&str>,
) -> Result<Vec<ListedEntry>, String> {
    let mut archive = ZipArchive::new(reader).map_err(|e| format!("invalid zip archive: {e}"))?;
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

fn list_7z_reader<R: Read + Seek>(
    source: R,
    password: Option<&str>,
) -> Result<Vec<ListedEntry>, String> {
    let pwd = password
        .map(SevenZPassword::from)
        .unwrap_or_else(SevenZPassword::empty);
    let reader = ArchiveReader::new(source, pwd)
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

pub fn list_tar_reader<R: Read>(
    reader: R,
    stream_kind: StreamKind,
    encoding: Option<&str>,
) -> Result<Vec<ListedEntry>, String> {
    let dec = open_stream_decoder(reader, stream_kind)?;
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

pub fn extract_tar_reader<R: Read>(
    reader: R,
    stream_kind: StreamKind,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let mut sink = ExtractSink::new(opts);
    visit_tar_reader(reader, stream_kind, opts.encoding.as_deref(), &mut sink)?;
    Ok(sink.count)
}

pub fn extract_archive_file(path: &Path, opts: &ExtractOptions) -> Result<usize, String> {
    let fmt = detect_archive_format_from_file(path)?;
    if !fmt.is_tar() && !matches!(fmt, ArchiveFormat::Zip | ArchiveFormat::SevenZ) {
        let path_str = path.to_string_lossy();
        let out_name = derive_single_stream_output_name(&path_str);
        fs::create_dir_all(&opts.dest_dir)
            .map_err(|e| format!("{}: {e}", opts.dest_dir.display()))?;
        let file = File::open(path).map_err(|e| format!("{path_str}: {e}"))?;
        let reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
        let mut dec = open_stream_decoder(reader, fmt.stream_kind())?;
        let wrote = stream_extracted_file(
            &opts.dest_dir,
            Path::new(&out_name),
            false,
            opts.overwrite,
            &mut *dec,
            max_extract_bytes(),
            opts.verbose,
        )?;
        return Ok(usize::from(wrote.is_some()));
    }
    let mut sink = ExtractSink::new(opts);
    visit_archive_file(
        path,
        fmt,
        opts.password.as_deref(),
        opts.encoding.as_deref(),
        &mut sink,
    )?;
    Ok(sink.count)
}

pub fn extract_archive_bytes(
    bytes: &[u8],
    path_hint: Option<&str>,
    opts: &ExtractOptions,
) -> Result<usize, String> {
    let fmt = detect_archive_format(bytes, path_hint)?;
    if !fmt.is_tar() && !matches!(fmt, ArchiveFormat::Zip | ArchiveFormat::SevenZ) {
        let out_name = derive_single_stream_output_name(path_hint.unwrap_or("output"));
        fs::create_dir_all(&opts.dest_dir)
            .map_err(|e| format!("{}: {e}", opts.dest_dir.display()))?;
        let mut dec = open_stream_decoder(Cursor::new(bytes), fmt.stream_kind())?;
        let wrote = stream_extracted_file(
            &opts.dest_dir,
            Path::new(&out_name),
            false,
            opts.overwrite,
            &mut *dec,
            max_extract_bytes(),
            opts.verbose,
        )?;
        return Ok(usize::from(wrote.is_some()));
    }
    let mut sink = ExtractSink::new(opts);
    visit_archive_bytes(
        bytes,
        fmt,
        opts.password.as_deref(),
        opts.encoding.as_deref(),
        &mut sink,
    )?;
    Ok(sink.count)
}

pub fn cat_member_file(
    path: &Path,
    member: &str,
    password: Option<&str>,
    encoding: Option<&str>,
    writer: &mut dyn Write,
) -> Result<(), String> {
    let fmt = detect_archive_format_from_file(path)?;
    if !fmt.is_tar() && !matches!(fmt, ArchiveFormat::Zip | ArchiveFormat::SevenZ) {
        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let reader = BufReader::with_capacity(COPY_BUF_SIZE, file);
        decompress_reader_to_writer(reader, fmt.stream_kind(), writer, true)?;
        return Ok(());
    }
    let target_norm = member.trim_start_matches("./").trim_start_matches('/');
    let mut sink = CatSink {
        member,
        target_norm,
        limit: max_extract_bytes(),
        writer,
        found: false,
    };
    visit_archive_file(path, fmt, password, encoding, &mut sink)?;
    if !sink.found {
        return Err(format!("member not found in {}: '{member}'", fmt.as_str()));
    }
    Ok(())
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

    ensure_parent_dir(Path::new(out_path))?;
    match fmt {
        ArchiveFormat::Zip => {
            let file = File::create(out_path).map_err(|e| format!("{out_path}: {e}"))?;
            let writer = BufWriter::with_capacity(COPY_BUF_SIZE, file);
            create_zip_to_writer(writer, &collected, password, level, verbose)
        }
        ArchiveFormat::SevenZ => {
            let file = File::create(out_path).map_err(|e| format!("{out_path}: {e}"))?;
            let writer = BufWriter::with_capacity(COPY_BUF_SIZE, file);
            create_7z_to_writer(writer, &collected, password, verbose)
        }
        f if f.is_tar() => {
            let file = File::create(out_path).map_err(|e| format!("{out_path}: {e}"))?;
            let writer = BufWriter::with_capacity(COPY_BUF_SIZE, file);
            write_tar_to_writer(writer, &collected, f.stream_kind(), level, verbose, false)
        }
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
            let src_file = File::open(&files[0].0)
                .map_err(|e| format!("{}: {e}", files[0].0.display()))?;
            let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, src_file);
            let out_file = File::create(out_path).map_err(|e| format!("{out_path}: {e}"))?;
            let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, out_file);
            compress_reader_to_writer(&mut reader, &mut writer, f.stream_kind(), level, false)
        }
    }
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
            let f = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
            let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, f);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, arch_name, &mut reader)
        }
        .map_err(|e| format!("{}: {e}", src.display()))?;
    }
    builder.finish().map_err(|e| e.to_string())
}

pub fn write_tar_to_writer<W: Write>(
    writer: W,
    collected: &[(PathBuf, String, bool)],
    kind: StreamKind,
    level: Option<u32>,
    verbose: bool,
    ignore_broken_pipe: bool,
) -> Result<(), String> {
    compress_to_writer(writer, kind, level, ignore_broken_pipe, |w| {
        write_tar_into(w, collected, verbose)
    })
}

fn create_zip_to_writer<W: Write + Seek>(
    out: W,
    collected: &[(PathBuf, String, bool)],
    password: Option<&str>,
    level: Option<u32>,
    verbose: bool,
) -> Result<(), String> {
    let mut writer = ZipWriter::new(out);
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
            let f = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
            let mut reader = BufReader::with_capacity(COPY_BUF_SIZE, f);
            io::copy(&mut reader, &mut writer)
                .map_err(|e| format!("zip write '{arch_name}': {e}"))?;
        }
    }
    let mut inner = writer.finish().map_err(|e| format!("zip finish: {e}"))?;
    inner.flush().map_err(|e| format!("zip flush: {e}"))
}

fn create_7z_to_writer<W: Write + Seek>(
    out: W,
    collected: &[(PathBuf, String, bool)],
    password: Option<&str>,
    verbose: bool,
) -> Result<(), String> {
    let mut writer =
        ArchiveWriter::new(out).map_err(|e| format!("7z writer init failed: {e}"))?;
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
            let f = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
            let reader = BufReader::with_capacity(COPY_BUF_SIZE, f);
            let entry = ArchiveEntry::new_file(arch_name);
            writer
                .push_archive_entry(entry, Some(reader))
                .map_err(|e| format!("7z file '{arch_name}': {e}"))?;
        }
    }
    let mut inner = writer.finish().map_err(|e| format!("7z finish failed: {e}"))?;
    inner.flush().map_err(|e| format!("7z flush failed: {e}"))
}
