pub mod fs;
pub mod grep;
pub mod inspect;
pub mod patch;
pub mod sqlite;
mod sqlite_vfs_bridge;
pub mod text_util;
pub mod time;

use std::collections::{BTreeMap, VecDeque};
use std::ops::AddAssign;
use std::sync::Arc;

use lexopt::prelude::*;
use nanocell_vfs::{
    FileType, MkdirOptions, VfsError, VfsErrorCode, VfsStat, WriteFileOptions, dirname, join_path,
    normalize_path,
};

use crate::fs_p3::SharedVfs;
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

pub(crate) fn lexopt_next_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

pub(crate) fn lexopt_val_str(val: std::ffi::OsString) -> Result<String, String> {
    val.into_string()
        .map_err(|_| "invalid UTF-8 argument".to_string())
}

#[derive(Debug)]
pub(crate) struct BuiltinErr {
    pub code: i32,
    pub msg: String,
    pub raw: bool,
}

impl BuiltinErr {
    pub(crate) fn msg(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            msg: msg.into(),
            raw: false,
        }
    }

    pub(crate) fn code(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            raw: false,
        }
    }

    pub(crate) fn raw(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            raw: true,
        }
    }

    pub(crate) fn with_code(mut self, code: i32) -> Self {
        self.code = code;
        self
    }
}

impl From<String> for BuiltinErr {
    fn from(msg: String) -> Self {
        Self::msg(msg)
    }
}

impl From<&str> for BuiltinErr {
    fn from(msg: &str) -> Self {
        Self::msg(msg)
    }
}

impl From<lexopt::Error> for BuiltinErr {
    fn from(e: lexopt::Error) -> Self {
        Self::msg(e.to_string())
    }
}

pub(crate) type BuiltinResult = Result<i32, BuiltinErr>;

pub(crate) fn lexopt_str(parser: &mut lexopt::Parser) -> Result<String, BuiltinErr> {
    lexopt_next_str(parser).map_err(BuiltinErr::from)
}

pub(crate) fn lexopt_os(val: std::ffi::OsString) -> Result<String, BuiltinErr> {
    lexopt_val_str(val).map_err(BuiltinErr::from)
}

pub(crate) enum ArgAction {
    /// Keep token as-is.
    Pass,
    /// Keep token as-is and pass the next token untouched as its option value.
    TakeValue,
    /// Rewrite token (and optionally pass the next token untouched as its option value).
    Replace(String, bool),
    /// Keep this token and all remaining tokens untouched.
    Stop,
    /// Emit `"--"` before this token, then pass this and all remaining tokens untouched.
    EndOptionsAndPass,
}

/// Normalize non-POSIX CLI tokens (single-dash long flags, negative operands, bare `-`)
/// before handing the argument list to `lexopt::Parser::from_args`.
pub(crate) fn normalize_cli_args(
    args: &[String],
    mut classify: impl FnMut(&str) -> ArgAction,
) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 1);
    let mut past_opts = false;
    let mut expect_val = false;
    for a in args {
        if past_opts || expect_val {
            expect_val = false;
            out.push(a.clone());
            continue;
        }
        if a == "--" {
            past_opts = true;
            out.push(a.clone());
            continue;
        }
        match classify(a) {
            ArgAction::Pass => out.push(a.clone()),
            ArgAction::TakeValue => {
                expect_val = true;
                out.push(a.clone());
            }
            ArgAction::Replace(s, takes_val) => {
                expect_val = takes_val;
                out.push(s);
            }
            ArgAction::Stop => {
                past_opts = true;
                out.push(a.clone());
            }
            ArgAction::EndOptionsAndPass => {
                past_opts = true;
                out.push("--".to_string());
                out.push(a.clone());
            }
        }
    }
    out
}

pub(crate) async fn finish_builtin_result(
    err_prefix: &str,
    res: BuiltinResult,
    stderr_pipe: &BytePipe,
) -> i32 {
    match res {
        Ok(code) => code,
        Err(e) => {
            if !e.msg.is_empty() {
                let text = if e.raw {
                    if e.msg.ends_with('\n') {
                        e.msg
                    } else {
                        format!("{}\n", e.msg)
                    }
                } else {
                    format!("{err_prefix}: {}\n", e.msg)
                };
                let _ = stderr_pipe.write_all_async(text.as_bytes()).await;
            }
            e.code
        }
    }
}

pub(crate) fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

pub(crate) fn vfs_read_bytes(ctx: &ChildRunContext, path: &str) -> Result<Vec<u8>, BuiltinErr> {
    let full = resolve_path(&ctx.cwd, path);
    crate::lock_vfs(&ctx.vfs)
        .and_then(|mut g| g.read_file(&full))
        .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))
}

/// Streaming VFS file reader that opens an inode handle once (avoiding repeated
/// `open/stat/canonicalize/close` per chunk on `OverlayVfs`), holds no VFS mutex across
/// `.await` points, and guarantees inode release on `Drop`.
pub(crate) struct VfsChunkReader {
    vfs: SharedVfs,
    full_path: String,
    open_ino: Option<i64>,
    offset: u64,
    start_offset: u64,
    remaining: Option<usize>,
    file_size: u64,
}

impl VfsChunkReader {
    fn open_inner(
        ctx: &ChildRunContext,
        full_path: &str,
        max_bytes: Option<usize>,
        compute_start: impl FnOnce(u64) -> u64,
    ) -> Result<Self, VfsError> {
        let (file_size, open_ino) = crate::lock_vfs(&ctx.vfs).and_then(|mut g| {
            let st = g.stat(full_path)?;
            if st.file_type == FileType::Dir {
                return Err(VfsError::new(VfsErrorCode::Eisdir, "Is a directory")
                    .with_path(full_path));
            }
            let ino = if g.supports_inode() {
                g.open_inode(full_path, true).ok()
            } else {
                None
            };
            Ok((st.size, ino))
        })?;
        let start_offset = compute_start(file_size);
        Ok(Self {
            vfs: Arc::clone(&ctx.vfs),
            full_path: full_path.to_string(),
            open_ino,
            offset: start_offset,
            start_offset,
            remaining: max_bytes,
            file_size,
        })
    }

    pub(crate) fn open(
        ctx: &ChildRunContext,
        full_path: &str,
        start_offset: u64,
        max_bytes: Option<usize>,
    ) -> Result<Self, VfsError> {
        Self::open_inner(ctx, full_path, max_bytes, |_| start_offset)
    }

    pub(crate) fn open_with_seek(
        ctx: &ChildRunContext,
        full_path: &str,
        seek: i64,
        max_bytes: Option<usize>,
    ) -> Result<Self, VfsError> {
        Self::open_inner(ctx, full_path, max_bytes, |file_size| {
            if seek >= 0 {
                seek as u64
            } else {
                file_size.saturating_sub(seek.unsigned_abs())
            }
        })
    }

    #[inline]
    pub(crate) fn start_offset(&self) -> u64 {
        self.start_offset
    }

    #[inline]
    pub(crate) fn expected_total_bytes(&self) -> u64 {
        let avail = self.file_size.saturating_sub(self.start_offset);
        match self.remaining {
            Some(lim) => avail.min(lim as u64),
            None => avail,
        }
    }

    pub(crate) fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        let want = match self.remaining {
            Some(0) => return Ok(0),
            Some(rem) => buf.len().min(rem),
            None => buf.len(),
        };
        if want == 0 {
            return Ok(0);
        }
        let n = crate::lock_vfs(&self.vfs).and_then(|mut g| match self.open_ino {
            Some(ino) => g.read_inode_at_into(ino, self.offset, &mut buf[..want]),
            None => g.read_at_into(&self.full_path, self.offset, &mut buf[..want]),
        })?;
        self.offset += n as u64;
        if let Some(rem) = &mut self.remaining {
            *rem = rem.saturating_sub(n);
        }
        Ok(n)
    }
}

impl Drop for VfsChunkReader {
    fn drop(&mut self) {
        if let Some(ino) = self.open_ino.take()
            && let Ok(mut g) = crate::lock_vfs(&self.vfs)
        {
            g.close_inode(ino);
        }
    }
}

pub(crate) fn vfs_write_bytes(
    ctx: &ChildRunContext,
    path: &str,
    data: &[u8],
    opts: WriteFileOptions,
) -> Result<(), BuiltinErr> {
    let full = resolve_path(&ctx.cwd, path);
    crate::lock_vfs(&ctx.vfs)
        .and_then(|mut g| g.write_file(&full, data, opts))
        .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))
}

pub(crate) async fn drain_stdin_once(stdin_pipe: &BytePipe, stdin_used: &mut bool) -> Vec<u8> {
    if *stdin_used {
        Vec::new()
    } else {
        *stdin_used = true;
        stdin_pipe.drain_all_async().await
    }
}

pub(crate) async fn try_read_pipe_source(
    cwd: &str,
    path: &str,
    stdin_pipe: &BytePipe,
    stdin_used: &mut bool,
    extra_fds: Option<&BTreeMap<u32, (BytePipe, bool)>>,
) -> Option<Vec<u8>> {
    if path == "-" {
        return Some(drain_stdin_once(stdin_pipe, stdin_used).await);
    }
    if let Some(fds) = extra_fds {
        let full = resolve_path(cwd, path);
        if let Some(rest) = full.strip_prefix("/dev/fd/")
            && let Ok(fd_num) = rest.parse::<u32>()
            && let Some((pipe, _)) = fds.get(&fd_num)
        {
            return Some(pipe.drain_all_async().await);
        }
    }
    None
}

pub(crate) async fn read_one_input(
    ctx: &ChildRunContext,
    path: &str,
    stdin_pipe: &BytePipe,
    stdin_used: &mut bool,
    extra_fds: Option<&BTreeMap<u32, (BytePipe, bool)>>,
) -> Result<(Vec<u8>, bool), BuiltinErr> {
    if let Some(bytes) =
        try_read_pipe_source(&ctx.cwd, path, stdin_pipe, stdin_used, extra_fds).await
    {
        return Ok((bytes, true));
    }
    Ok((vfs_read_bytes(ctx, path)?, false))
}

pub(crate) fn resolve_encoding(name: &str) -> Option<&'static encoding_rs::Encoding> {
    let cleaned = name
        .trim()
        .trim_end_matches("//IGNORE")
        .trim_end_matches("//TRANSLIT")
        .trim_end_matches("//ignore")
        .trim_end_matches("//translit")
        .to_ascii_lowercase();
    match cleaned.as_str() {
        "utf8-bom" => Some(encoding_rs::UTF_8),
        "utf16" | "utf-16" | "utf16le" => Some(encoding_rs::UTF_16LE),
        "utf16be" => Some(encoding_rs::UTF_16BE),
        "gbk" | "gb2312" | "gb18030" | "cp936" | "zh" | "chinese" => Some(encoding_rs::GB18030),
        "cp950" => Some(encoding_rs::BIG5),
        "cp932" | "jp" => Some(encoding_rs::SHIFT_JIS),
        "eucjp" => Some(encoding_rs::EUC_JP),
        "euckr" | "cp949" | "kr" => Some(encoding_rs::EUC_KR),
        "cp1252" => Some(encoding_rs::WINDOWS_1252),
        "cp1250" => Some(encoding_rs::WINDOWS_1250),
        "cp1251" => Some(encoding_rs::WINDOWS_1251),
        "koi8r" => Some(encoding_rs::KOI8_R),
        "cp866" => Some(encoding_rs::IBM866),
        _ => encoding_rs::Encoding::for_label(cleaned.as_bytes()),
    }
}

pub(crate) struct BuiltinIo<'a> {
    pub stdin: &'a BytePipe,
    pub stdout: &'a BytePipe,
    pub stderr: &'a BytePipe,
    pub extra_fds: &'a BTreeMap<u32, (BytePipe, bool)>,
}

macro_rules! define_native_builtins {
    ($($variant:ident => $cmd:literal : |$ctx:ident, $args:ident, $io:ident| $body:expr),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum NativeBuiltinKind {
            $($variant),+
        }

        impl NativeBuiltinKind {
            fn err_prefix(self) -> &'static str {
                match self {
                    $(Self::$variant => $cmd),+
                }
            }
        }

        pub(crate) const ALL_NATIVE_BUILTIN_SPECS: &[(&str, NativeBuiltinKind)] = &[
            $(($cmd, NativeBuiltinKind::$variant)),+
        ];

        async fn dispatch_native_builtin(
            kind: NativeBuiltinKind,
            ctx: &ChildRunContext,
            args: &[String],
            io: &BuiltinIo<'_>,
        ) -> BuiltinResult {
            match kind {
                $(NativeBuiltinKind::$variant => {
                    let ($ctx, $args, $io) = (ctx, args, io);
                    $body
                }),+
            }
        }
    };
}

define_native_builtins! {
    Column   => "column"   : |ctx, args, io| run_column(ctx, args, io).await,
    Rev      => "rev"      : |ctx, args, io| run_rev(ctx, args, io).await,
    Stat     => "stat"     : |ctx, args, io| run_stat(ctx, args, io.stdout, io.stderr).await,
    Mktemp   => "mktemp"   : |ctx, args, io| run_mktemp(ctx, args, io.stdout, io.stderr).await,
    Nl       => "nl"       : |ctx, args, io| run_nl(ctx, args, io).await,
    Wc       => "wc"       : |ctx, args, io| run_wc(ctx, args, io).await,
    Du       => "du"       : |ctx, args, io| fs::run_du(ctx, args, io.stdout, io.stderr).await,
    Df       => "df"       : |ctx, args, io| fs::run_df(ctx, args, io.stdout, io.stderr).await,
    Chmod    => "chmod"    : |ctx, args, io| fs::run_chmod(ctx, args, io.stdout, io.stderr).await,
    Tree     => "tree"     : |ctx, args, io| fs::run_tree(ctx, args, io.stdout, io.stderr).await,
    File     => "file"     : |ctx, args, io| inspect::run_file(ctx, args, io.stdin, io.stdout).await,
    Xxd      => "xxd"      : |ctx, args, io| inspect::run_xxd(ctx, args, io.stdin, io.stdout, io.extra_fds).await,
    Date     => "date"     : |ctx, args, io| time::run_date(ctx, args, io.stdout).await,
    Cal      => "cal"      : |ctx, args, io| time::run_cal(ctx, args, io.stdout).await,
    Dadd     => "dadd"     : |ctx, args, io| time::run_dadd(ctx, args, io.stdin, io.stdout).await,
    Ddiff    => "ddiff"    : |ctx, args, io| time::run_ddiff(ctx, args, io.stdout).await,
    Sleep    => "sleep"    : |_ctx, args, io| time::run_sleep(args, io.stdout).await,
    Iconv    => "iconv"    : |ctx, args, io| text_util::run_iconv(ctx, args, io.stdin, io.stdout).await,
    Dos2Unix => "dos2unix" : |ctx, args, io| text_util::run_line_ending_conv(false, ctx, args, io.stdin, io.stdout, io.stderr).await,
    Unix2Dos => "unix2dos" : |ctx, args, io| text_util::run_line_ending_conv(true, ctx, args, io.stdin, io.stdout, io.stderr).await,
    Jo       => "jo"       : |ctx, args, io| text_util::run_jo(ctx, args, io.stdin, io.stdout).await,
    Gron     => "gron"     : |ctx, args, io| text_util::run_gron(ctx, args, io.stdin, io.stdout).await,
    Patch    => "patch"    : |ctx, args, io| patch::run_patch(ctx, args, io.stdin, io.stdout, io.stderr).await,
    Sqlite3  => "sqlite3"  : |ctx, args, io| sqlite::run_sqlite3(ctx, args, io.stdin, io.stdout).await,
    Pwd      => "pwd"      : |ctx, args, io| run_pwd(ctx, args, io.stdout).await,
    Readlink => "readlink" : |ctx, args, io| run_readlink(ctx, args, io.stdout, io.stderr).await,
    Realpath => "realpath" : |ctx, args, io| run_realpath(ctx, args, io.stdout, io.stderr).await,
}

async fn read_input_sources(
    ctx: &ChildRunContext,
    files: &[String],
    io: &BuiltinIo<'_>,
    cmd_name: &str,
) -> (Vec<Vec<u8>>, bool) {
    if files.is_empty() {
        return (vec![io.stdin.drain_all_async().await], false);
    }
    let mut outputs = Vec::with_capacity(files.len());
    let mut had_err = false;
    let mut stdin_used = false;
    for f in files {
        match read_one_input(ctx, f, io.stdin, &mut stdin_used, Some(io.extra_fds)).await {
            Ok((bytes, _)) => outputs.push(bytes),
            Err(e) => {
                had_err = true;
                let _ = io
                    .stderr
                    .write_all_async(format!("{cmd_name}: {}\n", e.msg).as_bytes())
                    .await;
            }
        }
    }
    (outputs, had_err)
}

pub async fn run_native_builtin(
    kind: NativeBuiltinKind,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let io = BuiltinIo {
        stdin: &stdin_pipe,
        stdout: &stdout_pipe,
        stderr: &stderr_pipe,
        extra_fds: &extra_fds,
    };
    let res = dispatch_native_builtin(kind, ctx, args, &io).await;
    finish_builtin_result(kind.err_prefix(), res, &stderr_pipe).await
}

// ==================== `column` ====================

async fn run_column(ctx: &ChildRunContext, args: &[String], io: &BuiltinIo<'_>) -> BuiltinResult {
    let mut table_mode = false;
    let mut sep_chars: Option<String> = None;
    let mut out_sep = "  ".to_string();
    let mut files = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('t') | Long("table") => table_mode = true,
            Short('s') | Long("separator") => sep_chars = Some(lexopt_str(&mut parser)?),
            Short('o') | Long("output-separator") => out_sep = lexopt_str(&mut parser)?,
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    if !table_mode {
        // Non-table passthrough: stream chunks directly without buffering entire inputs.
        let targets: Vec<String> = if files.is_empty() {
            vec!["-".to_string()]
        } else {
            files
        };
        let mut stdin_used = false;
        let mut had_err = false;
        let mut buf = vec![0u8; 64 * 1024];
        for path in &targets {
            if ctx.is_cancelled() || io.stdout.is_read_closed() || io.stdout.had_broken_pipe() {
                break;
            }
            let pipe_opt = if path == "-" {
                if stdin_used {
                    None
                } else {
                    stdin_used = true;
                    Some(io.stdin)
                }
            } else {
                let full = resolve_path(&ctx.cwd, path);
                full.strip_prefix("/dev/fd/")
                    .and_then(|r| r.parse::<u32>().ok())
                    .and_then(|fd| io.extra_fds.get(&fd).map(|(p, _)| p))
            };
            if let Some(pipe) = pipe_opt {
                loop {
                    if ctx.is_cancelled() || io.stdout.is_read_closed() {
                        pipe.close_read();
                        break;
                    }
                    let n = std::future::poll_fn(|cx| pipe.poll_read_slice(cx, &mut buf))
                        .await
                        .unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if !io.stdout.write_all_async(&buf[..n]).await {
                        pipe.close_read();
                        break;
                    }
                }
                continue;
            }
            if path == "-" {
                continue;
            }
            let full = resolve_path(&ctx.cwd, path);
            let mut reader = match VfsChunkReader::open(ctx, &full, 0, None) {
                Ok(r) => r,
                Err(e) => {
                    let _ = io
                        .stderr
                        .write_all_async(format!("column: {path}: {}\n", e.message).as_bytes())
                        .await;
                    had_err = true;
                    continue;
                }
            };
            loop {
                if ctx.is_cancelled() || io.stdout.is_read_closed() {
                    break;
                }
                match reader.read_chunk(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if !io.stdout.write_all_async(&buf[..n]).await {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = io
                            .stderr
                            .write_all_async(format!("column: {path}: {}\n", e.message).as_bytes())
                            .await;
                        had_err = true;
                        break;
                    }
                }
            }
        }
        return Ok(if had_err { 1 } else { 0 });
    }

    let (inputs, had_err) = read_input_sources(ctx, &files, io, "column").await;
    let total_bytes: usize = inputs.iter().map(|b| b.len()).sum();
    if total_bytes == 0 {
        return Ok(if had_err { 1 } else { 0 });
    }
    let mut combined = String::with_capacity(total_bytes);
    for bytes in inputs {
        combined.push_str(&String::from_utf8_lossy(&bytes));
    }

    // Build O(1) ASCII bitmap + small non-ASCII fallback for `-s` separator matching.
    struct SepMatcher {
        ascii: [bool; 128],
        non_ascii: Vec<char>,
    }
    impl SepMatcher {
        fn new(seps: &str) -> Self {
            let mut ascii = [false; 128];
            let mut non_ascii = Vec::new();
            for c in seps.chars() {
                if (c as u32) < 128 {
                    ascii[c as usize] = true;
                } else if !non_ascii.contains(&c) {
                    non_ascii.push(c);
                }
            }
            Self { ascii, non_ascii }
        }
        #[inline]
        fn contains(&self, c: char) -> bool {
            let cp = c as u32;
            if cp < 128 {
                self.ascii[cp as usize]
            } else {
                self.non_ascii.contains(&c)
            }
        }
    }
    let sep_matcher = sep_chars.as_deref().map(SepMatcher::new);

    // Borrow `&str` slices directly from `combined` and cache each cell's char width once.
    let mut rows: Vec<Vec<(&str, usize)>> = Vec::new();
    let mut widths: Vec<usize> = Vec::new();
    for line in combined.lines() {
        let mut cols: Vec<(&str, usize)> = Vec::new();
        match &sep_matcher {
            Some(matcher) => {
                for cell in line.split(|c| matcher.contains(c)).filter(|s| !s.is_empty()) {
                    let w = cell.chars().count();
                    let idx = cols.len();
                    if idx == widths.len() {
                        widths.push(w);
                    } else if w > widths[idx] {
                        widths[idx] = w;
                    }
                    cols.push((cell, w));
                }
            }
            None => {
                for cell in line.split_whitespace() {
                    let w = cell.chars().count();
                    let idx = cols.len();
                    if idx == widths.len() {
                        widths.push(w);
                    } else if w > widths[idx] {
                        widths[idx] = w;
                    }
                    cols.push((cell, w));
                }
            }
        }
        if !cols.is_empty() {
            rows.push(cols);
        }
    }

    let mut out = String::with_capacity(32 * 1024);
    for row in &rows {
        for (idx, &(cell, cell_w)) in row.iter().enumerate() {
            out.push_str(cell);
            if idx + 1 < row.len() {
                let pad = widths[idx].saturating_sub(cell_w);
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(&out_sep);
            }
        }
        out.push('\n');
        if out.len() >= 32 * 1024 {
            if !io.stdout.write_all_async(out.as_bytes()).await {
                return Ok(if had_err { 1 } else { 0 });
            }
            out.clear();
        }
    }
    if !out.is_empty() {
        let _ = io.stdout.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== Shared chunked line streamer (`rev`, `nl`) ====================

enum LineSource<'a> {
    Pipe(&'a BytePipe),
    Vfs(VfsChunkReader),
}

enum StreamLinesOutcome {
    Eof,
    BrokenPipe,
    ReadErr(VfsError),
}

/// Stream `\n`-delimited lines from either a `BytePipe` or a `VfsChunkReader` using a heap-allocated
/// 64 KiB read buffer (keeping the `Future` state machine tiny) and incremental stdout flushing.
async fn stream_lines_source(
    ctx: &ChildRunContext,
    mut source: LineSource<'_>,
    stdout: &BytePipe,
    out: &mut String,
    mut on_line: impl FnMut(&[u8], bool, &mut String),
) -> StreamLinesOutcome {
    let flush_threshold = match source {
        LineSource::Pipe(_) => 1,
        LineSource::Vfs(_) => 32 * 1024,
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut pending: Vec<u8> = Vec::new();
    let mut scan_from = 0usize;
    loop {
        if ctx.is_cancelled() || stdout.is_read_closed() || stdout.had_broken_pipe() {
            return StreamLinesOutcome::BrokenPipe;
        }
        let n = match &mut source {
            LineSource::Pipe(pipe) => {
                match std::future::poll_fn(|cx| pipe.poll_read_slice(cx, &mut buf)).await {
                    Ok(n) => n,
                    Err(_) => 0,
                }
            }
            LineSource::Vfs(reader) => match reader.read_chunk(&mut buf) {
                Ok(n) => n,
                Err(e) => return StreamLinesOutcome::ReadErr(e),
            },
        };
        if n > 0 {
            pending.extend_from_slice(&buf[..n]);
        }
        let mut consumed = 0usize;
        while let Some(rel) = memchr::memchr(b'\n', &pending[scan_from..]) {
            let nl_pos = scan_from + rel;
            on_line(&pending[consumed..nl_pos], true, out);
            consumed = nl_pos + 1;
            scan_from = consumed;
            if out.len() >= 32 * 1024 {
                if !stdout.write_all_async(out.as_bytes()).await {
                    out.clear();
                    return StreamLinesOutcome::BrokenPipe;
                }
                out.clear();
            }
        }
        if consumed > 0 {
            pending.drain(..consumed);
        }
        scan_from = pending.len();
        if out.len() >= flush_threshold {
            if !stdout.write_all_async(out.as_bytes()).await {
                out.clear();
                return StreamLinesOutcome::BrokenPipe;
            }
            out.clear();
        }
        if n == 0 {
            if !pending.is_empty() {
                on_line(&pending, false, out);
                pending.clear();
            }
            if !out.is_empty() {
                if !stdout.write_all_async(out.as_bytes()).await {
                    out.clear();
                    return StreamLinesOutcome::BrokenPipe;
                }
                out.clear();
            }
            return StreamLinesOutcome::Eof;
        }
    }
}

async fn run_line_streaming_builtin(
    cmd_name: &str,
    ctx: &ChildRunContext,
    files: &[String],
    io: &BuiltinIo<'_>,
    mut on_line: impl FnMut(&[u8], bool, &mut String),
) -> BuiltinResult {
    let mut out = String::new();
    if files.is_empty() {
        return Ok(
            match stream_lines_source(ctx, LineSource::Pipe(io.stdin), io.stdout, &mut out, on_line)
                .await
            {
                StreamLinesOutcome::Eof => 0,
                StreamLinesOutcome::BrokenPipe => 141,
                StreamLinesOutcome::ReadErr(_) => 1,
            },
        );
    }

    let mut had_err = false;
    let mut stdin_used = false;
    for f in files {
        if ctx.is_cancelled() || io.stdout.is_read_closed() || io.stdout.had_broken_pipe() {
            break;
        }
        if f == "-" {
            if !stdin_used {
                stdin_used = true;
                if matches!(
                    stream_lines_source(
                        ctx,
                        LineSource::Pipe(io.stdin),
                        io.stdout,
                        &mut out,
                        &mut on_line,
                    )
                    .await,
                    StreamLinesOutcome::BrokenPipe
                ) {
                    return Ok(141);
                }
            }
            continue;
        }
        let full = resolve_path(&ctx.cwd, f);
        let reader = match VfsChunkReader::open(ctx, &full, 0, None) {
            Ok(r) => r,
            Err(e) => {
                had_err = true;
                let _ = io
                    .stderr
                    .write_all_async(format!("{cmd_name}: {f}: {}\n", e.message).as_bytes())
                    .await;
                continue;
            }
        };
        match stream_lines_source(
            ctx,
            LineSource::Vfs(reader),
            io.stdout,
            &mut out,
            &mut on_line,
        )
        .await
        {
            StreamLinesOutcome::Eof => {}
            StreamLinesOutcome::BrokenPipe => return Ok(141),
            StreamLinesOutcome::ReadErr(e) => {
                had_err = true;
                let _ = io
                    .stderr
                    .write_all_async(format!("{cmd_name}: {f}: {}\n", e.message).as_bytes())
                    .await;
            }
        }
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== `rev` ====================

async fn run_rev(ctx: &ChildRunContext, args: &[String], io: &BuiltinIo<'_>) -> BuiltinResult {
    let mut files = Vec::new();
    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    run_line_streaming_builtin("rev", ctx, &files, io, |line_bytes, had_nl, out| {
        let text = String::from_utf8_lossy(line_bytes);
        if had_nl {
            let (core, has_cr) = match text.strip_suffix('\r') {
                Some(c) => (c, true),
                None => (text.as_ref(), false),
            };
            out.extend(core.chars().rev());
            if has_cr {
                out.push('\r');
            }
            out.push('\n');
        } else {
            out.extend(text.chars().rev());
        }
    })
    .await
}

// ==================== `stat` ====================

fn format_gnu_file_type(st: &VfsStat) -> &'static str {
    match st.file_type {
        FileType::Dir => "directory",
        FileType::Symlink => "symbolic link",
        FileType::File => {
            if st.size == 0 {
                "regular empty file"
            } else {
                "regular file"
            }
        }
    }
}

fn format_stat(fmt: &str, name: &str, st: &VfsStat) -> String {
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                '%' => out.push('%'),
                'n' => out.push_str(name),
                's' => out.push_str(&st.size.to_string()),
                'a' => out.push_str(&format!("{:o}", st.mode & 0o7777)),
                'F' => out.push_str(format_gnu_file_type(st)),
                'u' => out.push_str(&st.uid.to_string()),
                'g' => out.push_str(&st.gid.to_string()),
                'h' => out.push_str(&st.nlink.to_string()),
                'i' => out.push_str(&st.ino.to_string()),
                'X' => out.push_str(&(st.atime_ms / 1000).to_string()),
                'Y' => out.push_str(&(st.mtime_ms / 1000).to_string()),
                'Z' => out.push_str(&(st.ctime_ms / 1000).to_string()),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        } else if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

async fn run_stat(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut format: Option<String> = None;
    let mut dereference = false;
    let mut trailing_newline = true;
    let mut files = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('L') | Long("dereference") => dereference = true,
            Short('c') | Long("format") => {
                format = Some(lexopt_str(&mut parser)?);
                trailing_newline = true;
            }
            Long("printf") => {
                format = Some(lexopt_str(&mut parser)?);
                trailing_newline = false;
            }
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    if files.is_empty() {
        return Err("missing operand".into());
    }

    let mut had_err = false;
    let mut out = String::new();
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let st_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| {
            if dereference {
                g.stat(&full)
            } else {
                g.lstat(&full)
            }
        });
        match st_res {
            Ok(st) => {
                if let Some(fmt) = &format {
                    out.push_str(&format_stat(fmt, f, &st));
                    if trailing_newline {
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!(
                        "  File: {f}\n  Size: {}\t{}\nAccess: ({:04o})\n",
                        st.size,
                        format_gnu_file_type(&st),
                        st.mode & 0o7777
                    ));
                }
            }
            Err(e) => {
                had_err = true;
                let _ = stderr_pipe
                    .write_all_async(
                        format!("stat: cannot statx '{f}': {}\n", e.message).as_bytes(),
                    )
                    .await;
            }
        }
    }
    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== `mktemp` (100% GNU coreutils parity) ====================

fn random_alnum_chars(count: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut raw = vec![0u8; count];
    let _ = getrandom::fill(&mut raw);
    raw.into_iter()
        .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Find the rightmost contiguous run of >= 3 `'X'` characters in `s`.
fn find_x_run(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'X' {
            let end = i + 1;
            while i > 0 && bytes[i - 1] == b'X' {
                i -= 1;
            }
            if end - i >= 3 {
                return Some((i, end));
            }
        }
    }
    None
}

async fn run_mktemp(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut make_dir = false;
    let mut dry_run = false;
    let mut quiet = false;
    let mut tmpdir_opt: Option<Option<String>> = None;
    let mut suffix_opt: Option<String> = None;
    let mut template_arg: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('d') | Long("directory") => make_dir = true,
            Short('u') | Long("dry-run") => dry_run = true,
            Short('q') | Long("quiet") => quiet = true,
            Short('t') => {
                if tmpdir_opt.is_none() {
                    tmpdir_opt = Some(None);
                }
            }
            Short('p') => {
                let val = lexopt_str(&mut parser)?;
                tmpdir_opt = Some((!val.is_empty()).then_some(val));
            }
            Long("tmpdir") => {
                let val = parser
                    .optional_value()
                    .and_then(|v| lexopt_val_str(v).ok())
                    .filter(|s| !s.is_empty());
                tmpdir_opt = Some(val);
            }
            Long("suffix") => suffix_opt = Some(lexopt_str(&mut parser)?),
            Value(val) => {
                let s = lexopt_os(val)?;
                if template_arg.is_none() {
                    template_arg = Some(s);
                } else {
                    return Err("too many templates".into());
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    let env_tmpdir = ctx
        .env
        .iter()
        .find(|(k, _)| k == "TMPDIR")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty());
    let default_dir = || env_tmpdir.unwrap_or("/tmp").to_string();

    let (base_dir, raw_template) = match (template_arg, tmpdir_opt) {
        (None, None | Some(None)) => (Some(default_dir()), "tmp.XXXXXXXXXX".to_string()),
        (None, Some(Some(dir))) => (Some(dir), "tmp.XXXXXXXXXX".to_string()),
        (Some(tmpl), None) => (None, tmpl),
        (Some(tmpl), Some(dir_opt)) => {
            let base = (!tmpl.starts_with('/')).then(|| dir_opt.unwrap_or_else(default_dir));
            (base, tmpl)
        }
    };

    let (prefix_part, x_len, suffix_part) = if let Some(suf) = &suffix_opt {
        if suf.contains('/') {
            return Err(format!("invalid suffix '{suf}', contains directory separator").into());
        }
        if !raw_template.ends_with("XXX") {
            return Err(
                format!("with --suffix, template '{raw_template}' must end in X").into(),
            );
        }
        let x_count = raw_template.bytes().rev().take_while(|&b| b == b'X').count();
        (
            raw_template[..raw_template.len() - x_count].to_string(),
            x_count,
            suf.clone(),
        )
    } else {
        match find_x_run(&raw_template) {
            Some((start, end)) => (
                raw_template[..start].to_string(),
                end - start,
                raw_template[end..].to_string(),
            ),
            // GNU mktemp ALWAYS reports template error even with -q
            None => return Err(format!("too few X's in template '{raw_template}'").into()),
        }
    };

    for _attempt in 0..64 {
        let rand = random_alnum_chars(x_len);
        let rel_name = format!("{prefix_part}{rand}{suffix_part}");
        let display_path = match &base_dir {
            Some(dir) => {
                let trimmed = dir.trim_end_matches('/');
                if trimmed.is_empty() {
                    format!("/{rel_name}")
                } else {
                    format!("{trimmed}/{rel_name}")
                }
            }
            None => rel_name,
        };

        let full_vfs_path = resolve_path(&ctx.cwd, &display_path);
        if dry_run {
            let exists = crate::lock_vfs(&ctx.vfs).is_ok_and(|mut g| g.exists(&full_vfs_path));
            if !exists {
                let _ = stdout_pipe
                    .write_all_async(format!("{display_path}\n").as_bytes())
                    .await;
                return Ok(0);
            }
            continue;
        }

        enum CreateOutcome {
            Exists,
            MissingParent,
            Created,
            Err(String),
        }

        let outcome = match crate::lock_vfs(&ctx.vfs) {
            Err(e) => CreateOutcome::Err(e.message),
            Ok(mut g) => {
                if g.exists(&full_vfs_path) {
                    CreateOutcome::Exists
                } else {
                    let parent = dirname(&full_vfs_path).unwrap_or_else(|_| "/".to_string());
                    if parent != "/" && !g.exists(&parent) {
                        CreateOutcome::MissingParent
                    } else {
                        let res = if make_dir {
                            g.mkdir(
                                &full_vfs_path,
                                MkdirOptions {
                                    recursive: false,
                                    mode: Some(0o700),
                                },
                            )
                        } else {
                            g.write_file(
                                &full_vfs_path,
                                b"",
                                WriteFileOptions {
                                    recursive: false,
                                    mode: Some(0o600),
                                },
                            )
                        };
                        match res {
                            Ok(()) => CreateOutcome::Created,
                            Err(e) => CreateOutcome::Err(e.message),
                        }
                    }
                }
            }
        };

        match outcome {
            CreateOutcome::Exists => continue,
            CreateOutcome::MissingParent => {
                if !quiet {
                    let kind_str = if make_dir { "directory" } else { "file" };
                    let _ = stderr_pipe
                        .write_all_async(
                            format!(
                                "mktemp: failed to create {kind_str} via template '{display_path}': No such file or directory\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                }
                return Ok(1);
            }
            CreateOutcome::Created => {
                let _ = stdout_pipe
                    .write_all_async(format!("{display_path}\n").as_bytes())
                    .await;
                return Ok(0);
            }
            CreateOutcome::Err(msg) => {
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("mktemp: failed to create '{display_path}': {msg}\n")
                                .as_bytes(),
                        )
                        .await;
                }
                return Ok(1);
            }
        }
    }

    if !quiet {
        let _ = stderr_pipe
            .write_all_async(b"mktemp: too many retries creating temporary file\n")
            .await;
    }
    Ok(1)
}

// ==================== `nl` (GNU `nl` blank-line tab parity) ====================

const MAX_NL_WIDTH: usize = 1024;

fn format_nl_line(
    out: &mut String,
    line: &str,
    body_style: char,
    width: usize,
    sep: &str,
    format: &str,
    line_no: &mut i64,
    incr: i64,
) {
    let should_number = match body_style {
        'a' => true,
        'n' => false,
        _ => !line.is_empty(),
    };
    if should_number {
        let num_str = match format {
            "ln" => format!("{:<width$}", *line_no, width = width),
            "rz" => format!("{:0>width$}", *line_no, width = width),
            _ => format!("{:>width$}", *line_no, width = width),
        };
        out.push_str(&num_str);
        out.push_str(sep);
        out.push_str(line);
        out.push('\n');
        *line_no = line_no.saturating_add(incr);
    } else {
        for _ in 0..width {
            out.push(' ');
        }
        out.push_str(sep);
        out.push_str(line);
        out.push('\n');
    }
}

async fn run_nl(ctx: &ChildRunContext, args: &[String], io: &BuiltinIo<'_>) -> BuiltinResult {
    let mut body_style = 't';
    let mut width = 6usize;
    let mut sep = "\t".to_string();
    let mut start_num = 1i64;
    let mut incr = 1i64;
    let mut format = "rn".to_string();
    let mut files = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('b') | Long("body-numbering") => {
                let v = lexopt_str(&mut parser)?;
                body_style = v.chars().next().unwrap_or('t');
            }
            Short('w') | Long("number-width") => {
                let v = lexopt_str(&mut parser)?;
                width = v
                    .parse::<usize>()
                    .map_err(|_| BuiltinErr::msg(format!("invalid line number field width: '{v}'")))?
                    .min(MAX_NL_WIDTH);
            }
            Short('s') | Long("number-separator") => sep = lexopt_str(&mut parser)?,
            Short('v') | Long("starting-line-number") => {
                let v = lexopt_str(&mut parser)?;
                start_num = v
                    .parse()
                    .map_err(|_| BuiltinErr::msg(format!("invalid starting line number: '{v}'")))?;
            }
            Short('i') | Long("line-increment") => {
                let v = lexopt_str(&mut parser)?;
                incr = v
                    .parse()
                    .map_err(|_| BuiltinErr::msg(format!("invalid line number increment: '{v}'")))?;
            }
            Short('n') | Long("number-format") => format = lexopt_str(&mut parser)?,
            Value(val) => files.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    let mut line_no = start_num;
    run_line_streaming_builtin("nl", ctx, &files, io, |line_bytes, _had_nl, out| {
        let line = String::from_utf8_lossy(line_bytes);
        format_nl_line(out, &line, body_style, width, &sep, &format, &mut line_no, incr);
    })
    .await
}

// ==================== `wc` (fast native GNU coreutils parity) ====================

#[derive(Default, Clone, Copy)]
struct WcCounts {
    lines: u64,
    words: u64,
    chars: u64,
    bytes: u64,
    max_line_len: u64,
}

impl AddAssign for WcCounts {
    fn add_assign(&mut self, rhs: Self) {
        self.lines += rhs.lines;
        self.words += rhs.words;
        self.chars += rhs.chars;
        self.bytes += rhs.bytes;
        self.max_line_len = self.max_line_len.max(rhs.max_line_len);
    }
}

#[derive(Default)]
struct StreamingWc {
    counts: WcCounts,
    in_word: bool,
    cur_line_len: u64,
    pending: [u8; 4],
    pending_len: usize,
}

impl StreamingWc {
    #[inline]
    fn push_char(&mut self, ch: char) {
        self.counts.chars += 1;
        if ch == '\n' {
            self.counts.lines += 1;
            self.counts.max_line_len = self.counts.max_line_len.max(self.cur_line_len);
            self.cur_line_len = 0;
            self.in_word = false;
        } else {
            if ch == '\t' {
                self.cur_line_len = (self.cur_line_len / 8 + 1) * 8;
            } else if !ch.is_control() {
                self.cur_line_len += 1;
            }
            if ch.is_whitespace() {
                self.in_word = false;
            } else if !self.in_word {
                self.in_word = true;
                self.counts.words += 1;
            }
        }
    }

    fn push_str(&mut self, s: &str) {
        for ch in s.chars() {
            self.push_char(ch);
        }
    }

    fn push_bytes(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.counts.bytes += chunk.len() as u64;

        let mut slice = chunk;
        if self.pending_len > 0 {
            let need = (4 - self.pending_len).min(slice.len());
            let mut combined = [0u8; 8];
            combined[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
            combined[self.pending_len..self.pending_len + need].copy_from_slice(&slice[..need]);
            let total = self.pending_len + need;
            match std::str::from_utf8(&combined[..total]) {
                Ok(valid) => {
                    self.push_str(valid);
                    self.pending_len = 0;
                    slice = &slice[need..];
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(valid) = std::str::from_utf8(&combined[..valid_up_to]) {
                            self.push_str(valid);
                        }
                    }
                    if let Some(invalid_len) = err.error_len() {
                        self.push_char('\u{FFFD}');
                        let consumed = valid_up_to + invalid_len;
                        if consumed >= self.pending_len {
                            slice = &slice[consumed - self.pending_len..];
                            self.pending_len = 0;
                        } else {
                            let rem = self.pending_len - consumed;
                            self.pending.copy_within(consumed..self.pending_len, 0);
                            self.pending_len = rem;
                            return self.push_bytes(slice);
                        }
                    } else {
                        // Still incomplete UTF-8 at end of chunk
                        let rem = total - valid_up_to;
                        self.pending[..rem].copy_from_slice(&combined[valid_up_to..total]);
                        self.pending_len = rem;
                        return;
                    }
                }
            }
        }

        while !slice.is_empty() {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    self.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(valid) = std::str::from_utf8(&slice[..valid_up_to]) {
                            self.push_str(valid);
                        }
                    }
                    if let Some(invalid_len) = err.error_len() {
                        self.push_char('\u{FFFD}');
                        slice = &slice[valid_up_to + invalid_len..];
                    } else {
                        let rem = slice.len() - valid_up_to;
                        self.pending[..rem].copy_from_slice(&slice[valid_up_to..]);
                        self.pending_len = rem;
                        break;
                    }
                }
            }
        }
    }

    fn finish(mut self) -> WcCounts {
        if self.pending_len > 0 {
            self.push_char('\u{FFFD}');
            self.pending_len = 0;
        }
        self.counts.max_line_len = self.counts.max_line_len.max(self.cur_line_len);
        self.counts
    }
}

#[derive(Clone, Copy)]
enum WcMode {
    BytesOnly,
    LinesAndBytes,
    Full,
}

async fn count_wc_pipe(ctx: &ChildRunContext, pipe: &BytePipe, mode: WcMode) -> WcCounts {
    let mut buf = vec![0u8; 64 * 1024];
    match mode {
        WcMode::BytesOnly => {
            let mut counts = WcCounts::default();
            loop {
                if ctx.is_cancelled() {
                    break;
                }
                let res = std::future::poll_fn(|cx| pipe.poll_read_slice(cx, &mut buf)).await;
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => counts.bytes += n as u64,
                }
            }
            counts
        }
        WcMode::LinesAndBytes => {
            let mut counts = WcCounts::default();
            loop {
                if ctx.is_cancelled() {
                    break;
                }
                let res = std::future::poll_fn(|cx| pipe.poll_read_slice(cx, &mut buf)).await;
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        counts.bytes += n as u64;
                        counts.lines += memchr::memchr_iter(b'\n', &buf[..n]).count() as u64;
                    }
                }
            }
            counts
        }
        WcMode::Full => {
            let mut wc = StreamingWc::default();
            loop {
                if ctx.is_cancelled() {
                    break;
                }
                let res = std::future::poll_fn(|cx| pipe.poll_read_slice(cx, &mut buf)).await;
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => wc.push_bytes(&buf[..n]),
                }
            }
            wc.finish()
        }
    }
}

fn count_wc_vfs_file(ctx: &ChildRunContext, path: &str, mode: WcMode) -> Result<WcCounts, BuiltinErr> {
    let full = resolve_path(&ctx.cwd, path);
    if matches!(mode, WcMode::BytesOnly) {
        let size = crate::lock_vfs(&ctx.vfs)
            .and_then(|mut g| {
                let st = g.stat(&full)?;
                if st.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "Is a directory").with_path(&full)
                    );
                }
                // Enforce PolicyVfs content-read permission without reading file contents.
                if g.supports_inode() {
                    let ino = g.open_inode_with_mode(&full, true, true, false)?;
                    g.close_inode(ino);
                } else {
                    let _ = g.read_at(&full, 0, 0)?;
                }
                Ok(st.size)
            })
            .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))?;
        return Ok(WcCounts {
            bytes: size,
            ..WcCounts::default()
        });
    }

    let mut reader = VfsChunkReader::open(ctx, &full, 0, None)
        .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))?;
    let mut buf = vec![0u8; 64 * 1024];
    match mode {
        WcMode::LinesAndBytes => {
            let mut counts = WcCounts::default();
            loop {
                if ctx.is_cancelled() {
                    break;
                }
                let n = reader
                    .read_chunk(&mut buf)
                    .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))?;
                if n == 0 {
                    break;
                }
                counts.bytes += n as u64;
                counts.lines += memchr::memchr_iter(b'\n', &buf[..n]).count() as u64;
            }
            Ok(counts)
        }
        WcMode::Full | WcMode::BytesOnly => {
            let mut wc = StreamingWc::default();
            loop {
                if ctx.is_cancelled() {
                    break;
                }
                let n = reader
                    .read_chunk(&mut buf)
                    .map_err(|e| BuiltinErr::msg(format!("{path}: {}", e.message)))?;
                if n == 0 {
                    break;
                }
                wc.push_bytes(&buf[..n]);
            }
            Ok(wc.finish())
        }
    }
}

fn num_digits(n: u64) -> usize {
    if n == 0 {
        1
    } else {
        (n.ilog10() as usize) + 1
    }
}

async fn run_wc(ctx: &ChildRunContext, args: &[String], io: &BuiltinIo<'_>) -> BuiltinResult {
    let mut show_lines = false;
    let mut show_words = false;
    let mut show_chars = false;
    let mut show_bytes = false;
    let mut show_max_len = false;
    let mut total_mode = "auto".to_string();
    let mut files = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('l') | Long("lines") => show_lines = true,
            Short('w') | Long("words") => show_words = true,
            Short('m') | Long("chars") => show_chars = true,
            Short('c') | Long("bytes") => show_bytes = true,
            Short('L') | Long("max-line-length") => show_max_len = true,
            Long("total") => total_mode = lexopt_str(&mut parser)?,
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if !show_lines && !show_words && !show_chars && !show_bytes && !show_max_len {
        show_lines = true;
        show_words = true;
        show_bytes = true;
    }

    let num_cols = [show_lines, show_words, show_chars, show_bytes, show_max_len]
        .iter()
        .filter(|&&b| b)
        .count();

    let wc_mode = if !show_words && !show_chars && !show_max_len {
        if !show_lines && show_bytes {
            WcMode::BytesOnly
        } else {
            WcMode::LinesAndBytes
        }
    } else {
        WcMode::Full
    };

    let mut entries: Vec<(Option<String>, WcCounts)> = Vec::new();
    let mut total = WcCounts::default();
    let mut had_err = false;
    let mut any_non_regular = false;

    if files.is_empty() {
        any_non_regular = true;
        let c = count_wc_pipe(ctx, io.stdin, wc_mode).await;
        total = c;
        entries.push((None, c));
    } else {
        let mut stdin_used = false;
        for f in &files {
            if ctx.is_cancelled() {
                break;
            }
            let res: Result<(WcCounts, bool), BuiltinErr> = if f == "-" {
                let c = if stdin_used {
                    WcCounts::default()
                } else {
                    stdin_used = true;
                    count_wc_pipe(ctx, io.stdin, wc_mode).await
                };
                Ok((c, true))
            } else {
                let full = resolve_path(&ctx.cwd, f);
                if let Some(rest) = full.strip_prefix("/dev/fd/")
                    && let Ok(fd_num) = rest.parse::<u32>()
                    && let Some((pipe, _)) = io.extra_fds.get(&fd_num)
                {
                    Ok((count_wc_pipe(ctx, pipe, wc_mode).await, true))
                } else {
                    count_wc_vfs_file(ctx, f, wc_mode).map(|c| (c, false))
                }
            };
            match res {
                Ok((c, from_pipe)) => {
                    any_non_regular |= from_pipe;
                    total += c;
                    entries.push((Some(f.clone()), c));
                }
                Err(e) => {
                    had_err = true;
                    let _ = io
                        .stderr
                        .write_all_async(format!("wc: {}\n", e.msg).as_bytes())
                        .await;
                }
            }
        }
    }

    let width = if files.len() <= 1 && num_cols == 1 {
        1
    } else if any_non_regular {
        let max_v = total
            .lines
            .max(total.words)
            .max(total.chars)
            .max(total.bytes)
            .max(total.max_line_len);
        num_digits(max_v).max(7)
    } else {
        num_digits(total.bytes).max(1)
    };

    let format_row = |c: &WcCounts, name: Option<&str>| -> String {
        let mut vals = Vec::with_capacity(num_cols);
        if show_lines {
            vals.push(c.lines);
        }
        if show_words {
            vals.push(c.words);
        }
        if show_chars {
            vals.push(c.chars);
        }
        if show_bytes {
            vals.push(c.bytes);
        }
        if show_max_len {
            vals.push(c.max_line_len);
        }
        let mut line = String::new();
        for (idx, v) in vals.iter().enumerate() {
            if idx > 0 {
                line.push(' ');
            }
            line.push_str(&format!("{:>width$}", v, width = width));
        }
        if let Some(n) = name {
            line.push(' ');
            line.push_str(n);
        }
        line.push('\n');
        line
    };

    let mut out = String::new();
    if total_mode != "only" {
        for (name, c) in &entries {
            out.push_str(&format_row(c, name.as_deref()));
        }
    }
    let show_total = match total_mode.as_str() {
        "always" | "only" => true,
        "never" => false,
        _ => files.len() > 1,
    };
    if show_total {
        let label = (total_mode != "only").then_some("total");
        out.push_str(&format_row(&total, label));
    }

    if !out.is_empty() {
        let _ = io.stdout.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== pwd / readlink / realpath ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CanonicalizeMode {
    Existing,
    Canonicalize,
    Missing,
    NoSymlinks,
}

fn canonicalize_vfs_path(
    ctx: &ChildRunContext,
    raw_path: &str,
    mode: CanonicalizeMode,
) -> Result<String, VfsError> {
    if raw_path.is_empty() {
        return Err(VfsError::new(
            VfsErrorCode::Enoent,
            "No such file or directory",
        ));
    }
    if mode == CanonicalizeMode::NoSymlinks {
        return Ok(resolve_path(&ctx.cwd, raw_path));
    }

    let start_abs = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else if ctx.cwd == "/" {
        format!("/{raw_path}")
    } else {
        format!("{}/{raw_path}", ctx.cwd.trim_end_matches('/'))
    };

    let mut pending: VecDeque<String> = start_abs
        .split('/')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    // Single reusable path buffer + segment-start stack: O(|path|) instead of O(D^2).
    let mut resolved_path = String::with_capacity(start_abs.len().max(16));
    let mut seg_starts: Vec<usize> = Vec::new();
    let mut hops: usize = 0;
    let mut missing_tail = false;

    let mut vfs = crate::lock_vfs(&ctx.vfs)?;
    while let Some(seg) = pending.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(prev_len) = seg_starts.pop() {
                resolved_path.truncate(prev_len);
            }
            continue;
        }
        let saved_len = resolved_path.len();
        resolved_path.push('/');
        resolved_path.push_str(&seg);
        if missing_tail {
            seg_starts.push(saved_len);
            continue;
        }

        match vfs.lstat(&resolved_path) {
            Ok(st) if st.file_type == FileType::Symlink => {
                hops += 1;
                if hops > 40 {
                    return Err(VfsError::new(
                        VfsErrorCode::Eloop,
                        "Too many levels of symbolic links",
                    ));
                }
                let target = vfs.readlink(&resolved_path)?;
                resolved_path.truncate(saved_len);
                if target.starts_with('/') {
                    resolved_path.clear();
                    seg_starts.clear();
                }
                for tseg in target.rsplit('/').filter(|s| !s.is_empty()) {
                    pending.push_front(tseg.to_string());
                }
            }
            Ok(st) => {
                if !pending.is_empty() && st.file_type != FileType::Dir {
                    if mode == CanonicalizeMode::Missing {
                        seg_starts.push(saved_len);
                        missing_tail = true;
                        continue;
                    }
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "Not a directory"));
                }
                seg_starts.push(saved_len);
            }
            Err(e) if e.is_code(VfsErrorCode::Enoent) => match mode {
                CanonicalizeMode::Existing => return Err(e),
                CanonicalizeMode::Canonicalize => {
                    if !pending.is_empty() {
                        return Err(e);
                    }
                    seg_starts.push(saved_len);
                }
                CanonicalizeMode::Missing => {
                    seg_starts.push(saved_len);
                    missing_tail = true;
                }
                CanonicalizeMode::NoSymlinks => unreachable!(),
            },
            Err(e) => return Err(e),
        }
    }

    if resolved_path.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(resolved_path)
    }
}

fn relative_path_between(target: &str, base: &str) -> String {
    let t_parts: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    let b_parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    let mut common = 0;
    while common < t_parts.len() && common < b_parts.len() && t_parts[common] == b_parts[common] {
        common += 1;
    }
    let mut out = Vec::new();
    for _ in common..b_parts.len() {
        out.push("..");
    }
    out.extend_from_slice(&t_parts[common..]);
    if out.is_empty() {
        ".".to_string()
    } else {
        out.join("/")
    }
}

async fn run_pwd(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut physical = false;
    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('P') | Long("physical") => physical = true,
            Short('L') | Long("logical") => physical = false,
            Value(_) => {}
            other => return Err(other.unexpected().into()),
        }
    }

    let phys_cwd = normalize_path(&ctx.cwd).unwrap_or_else(|_| "/".to_string());
    let chosen = if physical {
        phys_cwd
    } else {
        ctx.env
            .iter()
            .find_map(|(k, v)| (k == "PWD").then_some(v.clone()))
            .filter(|pwd| {
                pwd.starts_with('/')
                    && !pwd.split('/').any(|seg| seg == "." || seg == "..")
                    && ctx
                        .vfs
                        .lock()
                        .ok()
                        .and_then(|mut g| g.realpath(pwd).ok())
                        .is_some_and(|rp| rp == phys_cwd)
            })
            .unwrap_or(phys_cwd)
    };

    let _ = stdout_pipe
        .write_all_async(format!("{chosen}\n").as_bytes())
        .await;
    Ok(0)
}

async fn run_readlink(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut mode: Option<CanonicalizeMode> = None;
    let mut no_newline = false;
    let mut zero = false;
    let mut verbose = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('f') | Long("canonicalize") => mode = Some(CanonicalizeMode::Canonicalize),
            Short('e') | Long("canonicalize-existing") => mode = Some(CanonicalizeMode::Existing),
            Short('m') | Long("canonicalize-missing") => mode = Some(CanonicalizeMode::Missing),
            Short('n') | Long("no-newline") => no_newline = true,
            Short('z') | Long("zero") => zero = true,
            Short('q' | 's') | Long("quiet") | Long("silent") => verbose = false,
            Short('v') | Long("verbose") => verbose = true,
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if files.is_empty() {
        return Err("missing operand".into());
    }

    let delim: &[u8] = if no_newline && files.len() == 1 {
        b""
    } else if zero {
        b"\0"
    } else {
        b"\n"
    };

    let mut exit_code = 0;
    for f in &files {
        let res = match mode {
            Some(m) => canonicalize_vfs_path(ctx, f, m),
            None => {
                let full = resolve_path(&ctx.cwd, f);
                crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.readlink(&full))
            }
        };
        match res {
            Ok(out) => {
                let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
                if !delim.is_empty() {
                    let _ = stdout_pipe.write_all_async(delim).await;
                }
            }
            Err(e) => {
                exit_code = 1;
                if verbose {
                    let _ = stderr_pipe
                        .write_all_async(format!("readlink: {f}: {}\n", e.message).as_bytes())
                        .await;
                }
            }
        }
    }
    Ok(exit_code)
}

async fn run_realpath(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut mode = CanonicalizeMode::Canonicalize;
    let mut quiet = false;
    let mut zero = false;
    let mut relative_to: Option<String> = None;
    let mut relative_base: Option<String> = None;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('e') | Long("canonicalize-existing") => mode = CanonicalizeMode::Existing,
            Short('E') => mode = CanonicalizeMode::Canonicalize,
            Short('m') | Long("canonicalize-missing") => mode = CanonicalizeMode::Missing,
            Short('s') | Long("strip") | Long("no-symlinks") => mode = CanonicalizeMode::NoSymlinks,
            Short('L' | 'P') | Long("logical") | Long("physical") => {}
            Short('q') | Long("quiet") => quiet = true,
            Short('z') | Long("zero") => zero = true,
            Long("relative-to") => relative_to = Some(lexopt_str(&mut parser)?),
            Long("relative-base") => relative_base = Some(lexopt_str(&mut parser)?),
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if files.is_empty() {
        return Err("missing operand".into());
    }

    let resolve_opt_dir = |opt: &Option<String>| -> Result<Option<String>, BuiltinErr> {
        let Some(dir) = opt else { return Ok(None) };
        canonicalize_vfs_path(ctx, dir, mode).map(Some).map_err(|e| {
            if quiet {
                BuiltinErr::raw(1, "")
            } else {
                BuiltinErr::msg(format!("{dir}: {}", e.message))
            }
        })
    };
    let resolved_rel_to = resolve_opt_dir(&relative_to)?;
    let resolved_rel_base = resolve_opt_dir(&relative_base)?;

    let delim: &[u8] = if zero { b"\0" } else { b"\n" };
    let mut exit_code = 0;

    for f in &files {
        match canonicalize_vfs_path(ctx, f, mode) {
            Ok(canon) => {
                let mut out = canon.clone();
                if let Some(ref base) = resolved_rel_base {
                    let inside =
                        canon == *base || base == "/" || canon.starts_with(&format!("{base}/"));
                    if inside {
                        let anchor = resolved_rel_to.as_deref().unwrap_or(base.as_str());
                        out = relative_path_between(&canon, anchor);
                    }
                } else if let Some(ref to) = resolved_rel_to {
                    out = relative_path_between(&canon, to);
                }
                let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
                let _ = stdout_pipe.write_all_async(delim).await;
            }
            Err(e) => {
                exit_code = 1;
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("realpath: {f}: {}\n", e.message).as_bytes())
                        .await;
                }
            }
        }
    }
    Ok(exit_code)
}

#[cfg(test)]
mod wc_streaming_tests {
    use super::*;

    #[test]
    fn streaming_wc_handles_split_utf8_tabs_and_invalid_bytes() {
        let sample = "hello\t世界\n第二行 🚀\tfoo\nbar";
        let bytes = sample.as_bytes();

        // Single-shot push
        let mut full = StreamingWc::default();
        full.push_bytes(bytes);
        let full_c = full.finish();

        // 1-byte chunked push (worst-case multi-byte UTF-8 boundary split)
        let mut by_one = StreamingWc::default();
        for b in bytes {
            by_one.push_bytes(&[*b]);
        }
        let one_c = by_one.finish();

        // 3-byte chunked push
        let mut by_three = StreamingWc::default();
        for chunk in bytes.chunks(3) {
            by_three.push_bytes(chunk);
        }
        let three_c = by_three.finish();

        for c in [one_c, three_c] {
            assert_eq!(c.lines, full_c.lines);
            assert_eq!(c.words, full_c.words);
            assert_eq!(c.chars, full_c.chars);
            assert_eq!(c.bytes, full_c.bytes);
            assert_eq!(c.max_line_len, full_c.max_line_len);
        }
        assert_eq!(full_c.lines, 2);
        assert_eq!(full_c.words, 6);
        assert_eq!(full_c.bytes, bytes.len() as u64);

        // Invalid UTF-8 bytes split across chunks should emit replacement chars cleanly
        let bad = [b'a', 0xFF, 0xFE, b'\n', 0xE4, 0xB8];
        let mut bad_wc = StreamingWc::default();
        for chunk in bad.chunks(2) {
            bad_wc.push_bytes(chunk);
        }
        let bc = bad_wc.finish();
        assert_eq!(bc.bytes, 6);
        assert_eq!(bc.lines, 1);
    }
}
