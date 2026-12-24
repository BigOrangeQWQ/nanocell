use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::path::Path;
use std::process;
use std::str::FromStr;

#[cfg(any(feature = "pdf", feature = "img"))]
use lopdf::dictionary;

/// Standard multicall binary entry point for all WASI/CLI binaries in `wasi/office/src/bin/`.
pub fn run_multicall_main(
    default_name: &str,
    dispatch: impl FnOnce(&str, &[String]) -> Result<i32, String>,
) {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or(default_name);
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    match dispatch(invoked, args) {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            process::exit(1);
        }
    }
}

/// Define a WASI 0.3 WIT component module's embedded WIT source section, `bindings` module,
/// and unit component struct.
#[macro_export]
macro_rules! define_wit_component {
    ($static_name:ident, $component:ident, $world:literal, $wit_path:literal) => {
        #[cfg(target_os = "wasi")]
        #[unsafe(link_section = "nanocell:wit-source")]
        #[used]
        static $static_name: [u8; include_bytes!(concat!("../", $wit_path)).len()] =
            *include_bytes!(concat!("../", $wit_path));

        #[cfg(target_os = "wasi")]
        pub mod bindings {
            wit_bindgen::generate!({
                world: $world,
                path: $wit_path,
                pub_export_macro: true,
            });
        }

        #[cfg(target_os = "wasi")]
        pub struct $component;
    };
}

/// Default chunk size for async WASI 0.3 `stream<u8>` transfers (64 KiB).
#[cfg(target_os = "wasi")]
pub const WIT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum input bytes accepted from a WASI 0.3 `stream<u8>` parameter (128 MiB).
#[cfg(target_os = "wasi")]
pub const MAX_WIT_STREAM_INPUT_BYTES: usize = 128 * 1024 * 1024;

/// Read a WASI 0.3 `StreamReader<u8>` incrementally in 64 KiB chunks with a hard upper bound,
/// preventing unbounded linear-memory OOM if a caller streams an oversized payload.
#[cfg(target_os = "wasi")]
pub async fn collect_stream_bounded(
    mut reader: wit_bindgen::StreamReader<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk_buf = Vec::with_capacity(WIT_STREAM_CHUNK_BYTES);
    loop {
        chunk_buf.clear();
        let remaining_allowed = max_bytes.saturating_add(1).saturating_sub(out.len());
        let want = remaining_allowed.min(WIT_STREAM_CHUNK_BYTES);
        if chunk_buf.capacity() < want {
            chunk_buf.reserve(want - chunk_buf.capacity());
        }
        let (status, buf) = reader.read(chunk_buf).await;
        chunk_buf = buf;
        if !chunk_buf.is_empty() {
            if out.len().saturating_add(chunk_buf.len()) > max_bytes {
                return Err(format!(
                    "input stream exceeds maximum allowed size ({max_bytes} bytes)"
                ));
            }
            out.extend_from_slice(&chunk_buf);
        }
        match status {
            wit_bindgen::StreamResult::Complete(_) => {}
            wit_bindgen::StreamResult::Dropped => break,
            wit_bindgen::StreamResult::Cancelled => break,
        }
    }
    Ok(out)
}

/// Spawn a local async task that streams `bytes` in 64 KiB chunks into a `wit_stream<u8>`,
/// yielding between chunks and stopping immediately if the consumer drops the stream.
#[macro_export]
macro_rules! spawn_wit_byte_stream {
    ($bindings:ident, $bytes:expr) => {{
        let (mut tx, rx) = $bindings::wit_stream::new();
        let bytes: Vec<u8> = $bytes;
        wit_bindgen::spawn_local(async move {
            let chunk_size = $crate::util::WIT_STREAM_CHUNK_BYTES;
            if bytes.len() <= chunk_size {
                let _ = tx.write_all(bytes).await;
                return;
            }
            let mut offset = 0usize;
            while offset < bytes.len() {
                let end = (offset + chunk_size).min(bytes.len());
                let rem = tx.write_all(bytes[offset..end].to_vec()).await;
                if !rem.is_empty() {
                    break;
                }
                offset = end;
            }
        });
        rx
    }};
}

/// Spawn a local async task that writes `items` into a fresh `wit_stream` and returns its reader.
#[macro_export]
macro_rules! spawn_wit_stream {
    ($bindings:ident, $items:expr) => {{
        let (mut tx, rx) = $bindings::wit_stream::new();
        let items = $items;
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(items).await;
        });
        rx
    }};
}

/// Implement `From<$src> for $dst` on WASI targets with concise 1:1 field forwarding.
#[macro_export]
macro_rules! impl_wit_from {
    ($src:ty => $dst:ty | $v:ident { $($field:ident $(: $expr:expr)?),* $(,)? }) => {
        #[cfg(target_os = "wasi")]
        impl From<$src> for $dst {
            fn from($v: $src) -> Self {
                Self {
                    $($field: $crate::impl_wit_from!(@val $v, $field $(, $expr)?),)*
                }
            }
        }
    };
    (@val $v:ident, $field:ident) => { $v.$field };
    (@val $v:ident, $field:ident, $expr:expr) => { $expr };
}

/// Initialize WASI CWD and read+decompress a file path for WIT PTC entry points.
#[cfg(target_os = "wasi")]
pub fn wit_read(path: &str) -> Result<Vec<u8>, String> {
    nanocell_wasi_init_cwd::init_cwd();
    read_input_bytes(path)
}

/// Initialize WASI CWD and read+decompress a list of file paths for WIT PTC entry points.
#[cfg(target_os = "wasi")]
pub fn wit_read_all(paths: &[String]) -> Result<Vec<Vec<u8>>, String> {
    nanocell_wasi_init_cwd::init_cwd();
    read_all_inputs(paths)
}

/// Initialize WASI CWD, write `bytes` to `output`, and return the written byte length as `u64`.
#[cfg(target_os = "wasi")]
pub fn wit_write_len(output: &str, bytes: &[u8]) -> Result<u64, String> {
    nanocell_wasi_init_cwd::init_cwd();
    write_bytes_output(Some(output), bytes)?;
    Ok(bytes.len() as u64)
}

/// Declarative CLI parser backed 100% by `lexopt::Parser::from_args`.
/// Returns `Ok(0)` immediately when help is requested (`-h`/`--help`, or `--help` with `long_help:`).
#[macro_export]
macro_rules! parse_cli {
    ($args:expr, $cmd:expr, help: $help:expr, $($spec:tt)*) => {
        $crate::parse_cli!(@step (__p, $args, $cmd, (lexopt::Arg::Short('h') | lexopt::Arg::Long("help")), $help) {} {} {} $($spec)*);
    };
    ($args:expr, $cmd:expr, long_help: $help:expr, $($spec:tt)*) => {
        $crate::parse_cli!(@step (__p, $args, $cmd, (lexopt::Arg::Long("help")), $help) {} {} {} $($spec)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} pos $v:ident : req($msg:expr), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<String> = None;} {$($m)* lexopt::Arg::Value(__v) => $v = Some($crate::util::lexopt_val_str(__v)?),} {$($o)* let $v = $v.ok_or_else(|| format!("{}: {}", $c, $msg))?;} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} pos $v:ident : opt, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<String> = None;} {$($m)* lexopt::Arg::Value(__v) => $v = Some($crate::util::lexopt_val_str(__v)?),} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} pos $v:ident : multi($msg:expr), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Vec<String> = Vec::new();} {$($m)* lexopt::Arg::Value(__v) => $v.push($crate::util::lexopt_val_str(__v)?),} {$($o)* if $v.is_empty() { return Err(format!("{}: {}", $c, $msg)); }} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} pos_or $($pat:pat_param)|+ => $v:ident : req($msg:expr), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<String> = None;} {$($m)* $($pat)|+ => $v = Some($crate::util::lexopt_next_str(&mut $p)?), lexopt::Arg::Value(__v) => $v = Some($crate::util::lexopt_val_str(__v)?),} {$($o)* let $v = $v.ok_or_else(|| format!("{}: {}", $c, $msg))?;} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} pos_or $($pat:pat_param)|+ => $v:ident : str = $d:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: String = String::from($d);} {$($m)* $($pat)|+ => $v = $crate::util::lexopt_next_str(&mut $p)?, lexopt::Arg::Value(__v) => $v = $crate::util::lexopt_val_str(__v)?,} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : opt, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<String> = None;} {$($m)* $($pat)|+ => $v = Some($crate::util::lexopt_next_str(&mut $p)?),} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : req($msg:expr), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<String> = None;} {$($m)* $($pat)|+ => $v = Some($crate::util::lexopt_next_str(&mut $p)?),} {$($o)* let $v = $v.ok_or_else(|| format!("{}: {}", $c, $msg))?;} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : str = $d:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: String = String::from($d);} {$($m)* $($pat)|+ => $v = $crate::util::lexopt_next_str(&mut $p)?,} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : lower = $d:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: String = String::from($d);} {$($m)* $($pat)|+ => $v = $crate::util::lexopt_next_str(&mut $p)?.to_ascii_lowercase(),} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : multi, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Vec<String> = Vec::new();} {$($m)* $($pat)|+ => $v.push($crate::util::lexopt_next_str(&mut $p)?),} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : parse($ty:ty) = $d:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: $ty = $d;} {$($m)* $($pat)|+ => $v = $crate::util::lexopt_next_parse(&mut $p, concat!("invalid --", stringify!($v)))?,} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : parse_opt($ty:ty), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<$ty> = None;} {$($m)* $($pat)|+ => $v = Some($crate::util::lexopt_next_parse(&mut $p, concat!("invalid --", stringify!($v)))?),} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} opt $($pat:pat_param)|+ => $v:ident : parse_req($ty:ty, $msg:expr), $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: Option<$ty> = None;} {$($m)* $($pat)|+ => $v = Some($crate::util::lexopt_next_parse(&mut $p, concat!("invalid --", stringify!($v)))?),} {$($o)* let $v = $v.ok_or_else(|| format!("{}: {}", $c, $msg))?;} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} flag $($pat:pat_param)|+ => $v:ident $(= $d:expr)?, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)* let mut $v: bool = false $(|| $d)?;} {$($m)* $($pat)|+ => $v = true,} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} on $($pat:pat_param)|+ => $body:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)*} {$($m)* $($pat)|+ => $body,} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, $hp:tt, $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*} on_val $($pat:pat_param)|+ => |$v:ident| $body:expr, $($r:tt)*) => {
        $crate::parse_cli!(@step ($p, $a, $c, $hp, $h) {$($i)*} {$($m)* $($pat)|+ => { let $v = $crate::util::lexopt_next_str(&mut $p)?; $body },} {$($o)*} $($r)*);
    };
    (@step ($p:ident, $a:expr, $c:expr, ($hp:pat), $h:expr) {$($i:tt)*} {$($m:tt)*} {$($o:tt)*}) => {
        $($i)*
        let mut $p = lexopt::Parser::from_args($a);
        while let Some(__arg) = $p.next().map_err(|e| format!("{}: {e}", $c))? {
            match __arg {
                $hp => { $crate::util::write_text_output(None, $h)?; return Ok(0); }
                $($m)*
                __other => return Err(format!("{}: {}", $c, __other.unexpected())),
            }
        }
        $($o)*
    };
}

/// Read raw bytes from `path` (or stdin if `path == "-"`).
pub fn read_raw_bytes(path: &str) -> Result<Vec<u8>, String> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))
    }
}

/// Read input bytes and transparently decompress standalone `.zst`, `.bz2`, or `.gz`
/// wrappers (detected by magic header) so compressed office documents work seamlessly.
pub fn read_input_bytes(path: &str) -> Result<Vec<u8>, String> {
    let raw = read_raw_bytes(path)?;
    maybe_decompress(raw)
}

/// Read and transparently decompress a list of input file paths.
pub fn read_all_inputs(paths: &[String]) -> Result<Vec<Vec<u8>>, String> {
    paths.iter().map(|p| read_input_bytes(p)).collect()
}

/// Guardrail ceiling for standalone & OOXML archive decompression (256 MiB).
pub const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Streaming reader wrapper that aborts with an `InvalidData` error if more than `max_bytes`
/// are read from `inner`. Allows streaming XML/media directly from compressed entries without
/// buffering the entire payload in memory while still enforcing decompression limits.
pub struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    max_bytes: u64,
    label: String,
}

impl<R: Read> BoundedReader<R> {
    pub fn new(inner: R, max_bytes: u64, label: &str) -> Self {
        Self {
            inner,
            remaining: max_bytes,
            max_bytes,
            label: label.to_string(),
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: decompressed data exceeds maximum allowed size ({} bytes)",
                    self.label, self.max_bytes
                ),
            ));
        }
        let allowed = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..allowed])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Counting `Write` wrapper that tracks exact bytes written while streaming to disk or stdout.
pub struct CountingWriter<W> {
    inner: W,
    written: u64,
}

impl<W: Write> CountingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }

    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Create parent directories for `path` (if any) and open a buffered `File` for writing.
pub fn create_buffered_file(path: &str) -> Result<BufWriter<fs::File>, String> {
    if let Some(parent) = Path::new(path).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    let file = fs::File::create(path).map_err(|e| format!("failed to create '{path}': {e}"))?;
    Ok(BufWriter::new(file))
}

/// Read at most `max_bytes` from `reader`, returning an error if the stream exceeds the cap.
pub fn read_bounded<R: Read>(reader: R, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let limit = max_bytes.saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| format!("{label}: {e}"))?;
    if out.len() as u64 > max_bytes {
        return Err(format!(
            "{label}: decompressed data exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

/// Transparently decompress standalone zstd / bzip2 / gzip frames while leaving
/// ZIP/OOXML (`PK..`), OLE2 (`D0 CF 11 E0`), and PDF (`%PDF-`) bytes untouched.
pub fn maybe_decompress(data: Vec<u8>) -> Result<Vec<u8>, String> {
    // Zstandard frame magic: 28 B5 2F FD
    if data.len() >= 4 && data[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let decoder = ruzstd::decoding::StreamingDecoder::new(Cursor::new(&data))
            .map_err(|e| format!("zstd decode init failed: {e}"))?;
        return read_bounded(decoder, MAX_DECOMPRESSED_BYTES, "zstd decode failed");
    }
    // Bzip2 magic: "BZh" + '1'..='9'
    if data.len() >= 4 && &data[..3] == b"BZh" && (b'1'..=b'9').contains(&data[3]) {
        let decoder = bzip2::read::BzDecoder::new(Cursor::new(&data));
        return read_bounded(decoder, MAX_DECOMPRESSED_BYTES, "bzip2 decode failed");
    }
    // Gzip magic: 1F 8B 08
    if data.len() >= 3 && data[..3] == [0x1F, 0x8B, 0x08] {
        let decoder = flate2::read::GzDecoder::new(Cursor::new(&data));
        return read_bounded(decoder, MAX_DECOMPRESSED_BYTES, "gzip decode failed");
    }
    Ok(data)
}

/// Write UTF-8 text to a file path or stdout (when `out_path` is `None` or `Some("-")`).
pub fn write_text_output(out_path: Option<&str>, text: &str) -> Result<(), String> {
    write_bytes_output(out_path, text.as_bytes())
}

/// Serialize `value` as pretty JSON followed by a trailing newline and write to `out_path` or stdout.
pub fn write_json_output<T: serde::Serialize>(
    out_path: Option<&str>,
    value: &T,
) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_text_output(out_path, &format!("{s}\n"))
}

/// Decode UTF-16LE bytes (ignoring a trailing odd byte if any) via `encoding_rs`.
pub fn decode_utf16le(bytes: &[u8]) -> String {
    encoding_rs::UTF_16LE
        .decode_without_bom_handling(&bytes[..bytes.len() & !1])
        .0
        .into_owned()
}

/// Write binary bytes to a file path or stdout (when `out_path` is `None` or `Some("-")`).
pub fn write_bytes_output(out_path: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    match out_path {
        Some(p) if p != "-" => {
            if let Some(parent) = Path::new(p).parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
            }
            fs::write(p, bytes).map_err(|e| format!("failed to write '{p}': {e}"))
        }
        _ => {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            if let Err(e) = lock.write_all(bytes)
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(format!("failed to write stdout: {e}"));
            }
            let _ = lock.flush();
            Ok(())
        }
    }
}

/// Parse a 1-indexed range spec like `"1-3,5,7-"` into deduplicated 1-indexed integers in `[1, max]`.
pub fn parse_range_spec(spec: &str, max: usize) -> Result<Vec<usize>, String> {
    if max == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            let start = if start_s.trim().is_empty() {
                1
            } else {
                start_s
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid range start in '{trimmed}'"))?
            };
            let end = if end_s.trim().is_empty() {
                max
            } else {
                end_s
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid range end in '{trimmed}'"))?
            };
            if start == 0 || end == 0 || start > end {
                return Err(format!("invalid range '{trimmed}'"));
            }
            for n in start..=end.min(max) {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        } else {
            let n = trimmed
                .parse::<usize>()
                .map_err(|_| format!("invalid page/index '{trimmed}'"))?;
            if n == 0 {
                return Err(format!("1-indexed value must be >= 1, got '{trimmed}'"));
            }
            if n <= max && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

/// Trim line ends, collapse consecutive blank lines to a single blank line,
/// and ensure a single trailing newline when non-empty.
pub fn collapse_blank_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut blank_run = 0usize;
    for line in input.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run == 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

/// Escape text for safe inclusion inside XML text nodes or double-quoted attributes.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip illegal XML 1.0 control characters (keep tab, LF, CR)
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape a cell value for Markdown tables.
pub fn md_escape_cell(s: &str) -> String {
    s.replace('\r', "")
        .replace('\n', "<br>")
        .replace('|', "\\|")
}

/// Format a 2D table of strings as a GitHub-Flavored Markdown table.
pub fn format_md_table(rows: &[Vec<String>]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if cols == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (idx, row) in rows.iter().enumerate() {
        out.push('|');
        for c in 0..cols {
            let val = row.get(c).map(|s| md_escape_cell(s)).unwrap_or_default();
            out.push(' ');
            out.push_str(&val);
            out.push_str(" |");
        }
        out.push('\n');
        if idx == 0 {
            out.push('|');
            for _ in 0..cols {
                out.push_str(" --- |");
            }
            out.push('\n');
        }
    }
    out
}

/// Convert a 0-based column index to Excel column letters (`0 -> "A"`, `25 -> "Z"`, `26 -> "AA"`).
pub fn col_to_letters(mut col: u32) -> String {
    let mut chars = Vec::new();
    loop {
        chars.push((b'A' + (col % 26) as u8) as char);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

/// Parse an Excel A1 cell reference (e.g. `"B2"`, `"AA10"`) into 0-based `(row, col)`.
pub fn parse_a1_ref(cell: &str) -> Result<(u32, u32), String> {
    let s = cell.trim().replace('$', "");
    let mut col: u32 = 0;
    let mut col_digits = 0usize;
    let mut row_start = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        if b.is_ascii_alphabetic() {
            let upper = b.to_ascii_uppercase();
            col = col
                .checked_mul(26)
                .and_then(|v| v.checked_add((upper - b'A' + 1) as u32))
                .ok_or_else(|| format!("column overflow in '{cell}'"))?;
            col_digits += 1;
            row_start = idx + 1;
        } else {
            break;
        }
    }
    if col_digits == 0 || row_start >= s.len() {
        return Err(format!("invalid cell reference '{cell}'"));
    }
    let row_1based: u32 = s[row_start..]
        .parse()
        .map_err(|_| format!("invalid row in cell reference '{cell}'"))?;
    if row_1based == 0 {
        return Err(format!("row must be >= 1 in '{cell}'"));
    }
    Ok((row_1based - 1, col - 1))
}

/// Parse an Excel range like `"A1:F50"` or single cell `"B2"` into 0-based `((r1, c1), (r2, c2))`.
pub fn parse_a1_range(range: &str) -> Result<((u32, u32), (u32, u32)), String> {
    if let Some((a, b)) = range.split_once(':') {
        let (r1, c1) = parse_a1_ref(a)?;
        let (r2, c2) = parse_a1_ref(b)?;
        Ok(((r1.min(r2), c1.min(c2)), (r1.max(r2), c1.max(c2))))
    } else {
        let p = parse_a1_ref(range)?;
        Ok((p, p))
    }
}

/// Parse `--vars <json_file>` and/or repeated `--var key=val` into a `BTreeMap<String, String>`.
pub fn load_template_vars(
    vars_file: Option<&str>,
    inline_vars: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    if let Some(path) = vars_file {
        let raw = read_input_bytes(path)?;
        let val: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse JSON vars '{path}': {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("vars file '{path}' must be a JSON object"))?;
        for (k, v) in obj {
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
    }
    for raw in inline_vars {
        let (k, v) = raw
            .split_once('=')
            .ok_or_else(|| format!("--var expects key=value, got '{raw}'"))?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

/// Replace `{{key}}` placeholders in `input` using `vars`.
pub fn apply_template_vars(
    input: &str,
    vars: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, v);
        }
    }
    out
}

/// Read the required value of the current `lexopt` option as a UTF-8 `String`.
pub fn lexopt_next_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

/// Read and parse the required value of the current `lexopt` option into `T`.
pub fn lexopt_next_parse<T: FromStr>(parser: &mut lexopt::Parser, err_msg: &str) -> Result<T, String> {
    lexopt_next_str(parser)?
        .parse::<T>()
        .map_err(|_| err_msg.to_string())
}

/// Convert a `lexopt` positional `OsString` value into a UTF-8 `String`.
pub fn lexopt_val_str(val: std::ffi::OsString) -> Result<String, String> {
    val.into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

/// Compress raw 8-bit image pixels with FlateDecode and add a PDF Image XObject to `doc`.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn add_flate_image_xobject(
    doc: &mut lopdf::Document,
    width: u32,
    height: u32,
    color_space: &[u8],
    raw_pixels: &[u8],
    smask_id: Option<lopdf::ObjectId>,
) -> Result<lopdf::ObjectId, String> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(raw_pixels).map_err(|e| e.to_string())?;
    let compressed = enc.finish().map_err(|e| e.to_string())?;
    let mut dict = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Image",
        "Width" => width as i64,
        "Height" => height as i64,
        "ColorSpace" => lopdf::Object::Name(color_space.to_vec()),
        "BitsPerComponent" => 8,
        "Filter" => "FlateDecode",
    };
    if let Some(sid) = smask_id {
        dict.set("SMask", lopdf::Object::Reference(sid));
    }
    Ok(doc.add_object(lopdf::Stream::new(dict, compressed)))
}

/// Append a Page dictionary to `doc` with the given `media_box` `[w, h]`, `resources`, and `content_bytes`.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn add_pdf_page(
    doc: &mut lopdf::Document,
    pages_id: lopdf::ObjectId,
    width: f64,
    height: f64,
    resources: lopdf::Object,
    content_bytes: Vec<u8>,
) -> lopdf::Object {
    let content_id = doc.add_object(lopdf::Stream::new(lopdf::Dictionary::new(), content_bytes));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), lopdf::Object::Real(width), lopdf::Object::Real(height)],
        "Resources" => resources,
        "Contents" => content_id,
    });
    lopdf::Object::Reference(page_id)
}

/// Parse JPEG SOF header to extract `(width, height, color_components)` without decoding pixels.
#[cfg(any(feature = "pdf", feature = "img"))]
pub(crate) fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32, u8)> {
    let mut i = 2usize;
    while i + 9 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as u32;
            let comps = bytes[i + 9];
            return Some((w, h, comps));
        }
        if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if i + 4 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        if seg_len < 2 {
            break;
        }
        i += 2 + seg_len;
    }
    None
}

/// Stream a `lopdf::Document` directly to a file path (via `BufWriter<File>`) or stdout (`"-"`),
/// avoiding serializing the entire PDF into an intermediate `Vec<u8>`.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn save_pdf_to_path(doc: &mut lopdf::Document, out_path: &str) -> Result<u64, String> {
    if out_path == "-" {
        let stdout = io::stdout();
        let mut wtr = CountingWriter::new(BufWriter::new(stdout.lock()));
        doc.save_to(&mut wtr)
            .map_err(|e| format!("failed to serialize PDF: {e}"))?;
        let _ = wtr.flush();
        Ok(wtr.bytes_written())
    } else {
        let mut wtr = CountingWriter::new(create_buffered_file(out_path)?);
        doc.save_to(&mut wtr)
            .map_err(|e| format!("failed to serialize PDF to '{out_path}': {e}"))?;
        wtr.flush()
            .map_err(|e| format!("failed to flush '{out_path}': {e}"))?;
        Ok(wtr.bytes_written())
    }
}

/// Finalize a newly created PDF's `Pages`, `Catalog`, optional `/Info`, and optional compression.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn finalize_pdf_document_in_place(
    doc: &mut lopdf::Document,
    pages_id: lopdf::ObjectId,
    page_ids: Vec<lopdf::Object>,
    title: Option<&str>,
    with_info: bool,
    compress: bool,
) {
    let count = page_ids.len() as i64;
    doc.objects.insert(
        pages_id,
        lopdf::Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => page_ids,
            "Count" => count,
        }),
    );
    let cat_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", cat_id);
    if with_info {
        let mut info = dictionary! { "Producer" => lopdf::text_string("nanocell-office") };
        if let Some(t) = title {
            info.set("Title", lopdf::text_string(t));
        }
        let info_id = doc.add_object(info);
        doc.trailer.set("Info", info_id);
    }
    if compress {
        doc.compress();
    }
}

/// Finalize a newly created PDF (`Pages` + `Catalog` + optional `/Info`) and serialize to bytes.
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn finalize_pdf_document(
    doc: &mut lopdf::Document,
    pages_id: lopdf::ObjectId,
    page_ids: Vec<lopdf::Object>,
    title: Option<&str>,
    with_info: bool,
    compress: bool,
) -> Result<Vec<u8>, String> {
    finalize_pdf_document_in_place(doc, pages_id, page_ids, title, with_info, compress);
    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| format!("failed to serialize PDF: {e}"))?;
    Ok(out)
}

/// Finalize a newly created PDF and stream it directly to `out_path` (or stdout if `"-"`).
#[cfg(any(feature = "pdf", feature = "img"))]
pub fn finalize_pdf_to_path(
    doc: &mut lopdf::Document,
    pages_id: lopdf::ObjectId,
    page_ids: Vec<lopdf::Object>,
    title: Option<&str>,
    with_info: bool,
    compress: bool,
    out_path: &str,
) -> Result<u64, String> {
    finalize_pdf_document_in_place(doc, pages_id, page_ids, title, with_info, compress);
    save_pdf_to_path(doc, out_path)
}

/// Decode a `quick_xml` attribute value to a UTF-8 `String` with XML entities unescaped.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn xml_attr_str(attr: &quick_xml::events::attributes::Attribute<'_>) -> Option<String> {
    let raw: &str = attr.value.as_ref();
    Some(
        quick_xml::escape::unescape(raw)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| raw.to_string()),
    )
}

/// Look up an attribute by local name on a `quick_xml` start/empty tag.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn xml_attr(e: &quick_xml::events::BytesStart<'_>, local_name: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == local_name)
        .and_then(|a| xml_attr_str(&a))
}

/// Extract text content from `Event::Text` or `Event::GeneralRef`.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn xml_event_text(ev: &quick_xml::events::Event<'_>) -> Option<String> {
    match ev {
        quick_xml::events::Event::Text(t) => Some(t.xml10_content().into_owned()),
        quick_xml::events::Event::GeneralRef(r) => {
            if let Ok(Some(ch)) = r.resolve_char_ref() {
                return Some(ch.to_string());
            }
            match r.xml10_content().as_ref() {
                "amp" => Some("&".to_string()),
                "lt" => Some("<".to_string()),
                "gt" => Some(">".to_string()),
                "quot" => Some("\"".to_string()),
                "apos" => Some("'".to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract embedded media files from a ZIP archive matching `prefix` into `out_dir`.
/// Streams each entry via bounded `io::copy` to `BufWriter<File>` to avoid unbounded RAM spikes.
/// Returns sorted list of written filenames relative to `out_dir`.
#[cfg(any(feature = "excel", feature = "docx", feature = "pptx", feature = "docconv"))]
pub fn extract_zip_media(
    zip_bytes: &[u8],
    prefix: &str,
    out_dir: &str,
) -> Result<Vec<String>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("failed to open archive for media extraction: {e}"))?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create media directory '{out_dir}': {e}"))?;
    let mut extracted = Vec::new();
    let mut total_bytes: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("failed to read archive entry {i}: {e}"))?;
        let name = entry.name().map(|c| c.into_owned()).unwrap_or_default();
        if !name.starts_with(prefix) || entry.is_dir() {
            continue;
        }
        let file_name = Path::new(&name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("media.bin")
            .to_string();
        let dest = Path::new(out_dir).join(&file_name);
        let remaining = MAX_DECOMPRESSED_BYTES.saturating_sub(total_bytes);
        let mut reader = BoundedReader::new(entry, remaining, &name);
        let file = fs::File::create(&dest)
            .map_err(|e| format!("failed to write '{}': {e}", dest.display()))?;
        let mut writer = BufWriter::new(file);
        let copied = match io::copy(&mut reader, &mut writer) {
            Ok(n) => n,
            Err(e) => {
                drop(writer);
                let _ = fs::remove_file(&dest);
                return Err(format!("failed to read media '{name}': {e}"));
            }
        };
        writer
            .flush()
            .map_err(|e| format!("failed to flush '{}': {e}", dest.display()))?;
        total_bytes = total_bytes.saturating_add(copied);
        extracted.push(file_name);
    }
    extracted.sort();
    Ok(extracted)
}
