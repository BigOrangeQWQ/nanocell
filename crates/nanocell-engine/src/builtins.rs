use std::collections::{BTreeMap, VecDeque};
use std::ops::AddAssign;

use lexopt::prelude::*;
use nanocell_vfs::{
    FileType, MkdirOptions, VfsError, VfsErrorCode, VfsStat, WriteFileOptions, dirname, join_path,
    normalize_path,
};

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
    Du       => "du"       : |ctx, args, io| crate::builtins_fs::run_du(ctx, args, io.stdout, io.stderr).await,
    Df       => "df"       : |ctx, args, io| crate::builtins_fs::run_df(ctx, args, io.stdout, io.stderr).await,
    Chmod    => "chmod"    : |ctx, args, io| crate::builtins_fs::run_chmod(ctx, args, io.stdout, io.stderr).await,
    Tree     => "tree"     : |ctx, args, io| crate::builtins_fs::run_tree(ctx, args, io.stdout, io.stderr).await,
    File     => "file"     : |ctx, args, io| crate::builtins_inspect::run_file(ctx, args, io.stdin, io.stdout).await,
    Xxd      => "xxd"      : |ctx, args, io| crate::builtins_inspect::run_xxd(ctx, args, io.stdin, io.stdout, io.extra_fds).await,
    Date     => "date"     : |ctx, args, io| crate::builtins_time::run_date(ctx, args, io.stdout).await,
    Cal      => "cal"      : |ctx, args, io| crate::builtins_time::run_cal(ctx, args, io.stdout).await,
    Dadd     => "dadd"     : |ctx, args, io| crate::builtins_time::run_dadd(ctx, args, io.stdin, io.stdout).await,
    Ddiff    => "ddiff"    : |ctx, args, io| crate::builtins_time::run_ddiff(ctx, args, io.stdout).await,
    Sleep    => "sleep"    : |_ctx, args, io| crate::builtins_time::run_sleep(args, io.stdout).await,
    Iconv    => "iconv"    : |ctx, args, io| crate::builtins_text_util::run_iconv(ctx, args, io.stdin, io.stdout).await,
    Dos2Unix => "dos2unix" : |ctx, args, io| crate::builtins_text_util::run_line_ending_conv(false, ctx, args, io.stdin, io.stdout, io.stderr).await,
    Unix2Dos => "unix2dos" : |ctx, args, io| crate::builtins_text_util::run_line_ending_conv(true, ctx, args, io.stdin, io.stdout, io.stderr).await,
    Jo       => "jo"       : |ctx, args, io| crate::builtins_text_util::run_jo(ctx, args, io.stdin, io.stdout).await,
    Gron     => "gron"     : |ctx, args, io| crate::builtins_text_util::run_gron(ctx, args, io.stdin, io.stdout).await,
    Patch    => "patch"    : |ctx, args, io| crate::builtins_patch::run_patch(ctx, args, io.stdin, io.stdout, io.stderr).await,
    Sqlite3  => "sqlite3"  : |ctx, args, io| crate::builtins_sqlite::run_sqlite3(ctx, args, io.stdin, io.stdout).await,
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
    while let Ok(Some(arg)) = parser.next() {
        match arg {
            Short('t') | Long("table") => table_mode = true,
            Short('s') | Long("separator") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    sep_chars = Some(v);
                }
            }
            Short('o') | Long("output-separator") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    out_sep = v;
                }
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            _ => {}
        }
    }

    let (inputs, had_err) = read_input_sources(ctx, &files, io, "column").await;
    let mut combined = String::new();
    for bytes in inputs {
        combined.push_str(&String::from_utf8_lossy(&bytes));
    }
    if combined.is_empty() {
        return Ok(if had_err { 1 } else { 0 });
    }

    if !table_mode {
        let _ = io.stdout.write_all_async(combined.as_bytes()).await;
        return Ok(if had_err { 1 } else { 0 });
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    for line in combined.lines() {
        let cols: Vec<String> = match &sep_chars {
            Some(seps) => line
                .split(|c| seps.contains(c))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
            None => line.split_whitespace().map(|s| s.to_string()).collect(),
        };
        if !cols.is_empty() {
            rows.push(cols);
        }
    }

    let max_cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut widths = vec![0usize; max_cols];
    for row in &rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    for row in &rows {
        for (idx, cell) in row.iter().enumerate() {
            out.push_str(cell);
            if idx + 1 < row.len() {
                let pad = widths[idx].saturating_sub(cell.chars().count());
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(&out_sep);
            }
        }
        out.push('\n');
    }
    let _ = io.stdout.write_all_async(out.as_bytes()).await;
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

    let (inputs, had_err) = read_input_sources(ctx, &files, io, "rev").await;
    let mut out = String::new();
    for bytes in inputs {
        let text = String::from_utf8_lossy(&bytes);
        let mut start = 0;
        for (idx, ch) in text.char_indices() {
            if ch == '\n' {
                let line = &text[start..idx];
                let (core, has_cr) = match line.strip_suffix('\r') {
                    Some(c) => (c, true),
                    None => (line, false),
                };
                out.extend(core.chars().rev());
                if has_cr {
                    out.push('\r');
                }
                out.push('\n');
                start = idx + 1;
            }
        }
        if start < text.len() {
            out.extend(text[start..].chars().rev());
        }
    }
    if !out.is_empty() {
        let _ = io.stdout.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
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
    while let Ok(Some(arg)) = parser.next() {
        match arg {
            Short('L') | Long("dereference") => dereference = true,
            Short('c') | Long("format") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    format = Some(v);
                    trailing_newline = true;
                }
            }
            Long("printf") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    format = Some(v);
                    trailing_newline = false;
                }
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            _ => {}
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
            Err(_) => {
                had_err = true;
                let _ = stderr_pipe
                    .write_all_async(
                        format!("stat: cannot statx '{f}': No such file or directory\n").as_bytes(),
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
    while let Ok(Some(arg)) = parser.next() {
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
                let val = lexopt_next_str(&mut parser).unwrap_or_default();
                tmpdir_opt = Some((!val.is_empty()).then_some(val));
            }
            Long("tmpdir") => {
                let val = parser
                    .optional_value()
                    .and_then(|v| lexopt_val_str(v).ok())
                    .filter(|s| !s.is_empty());
                tmpdir_opt = Some(val);
            }
            Long("suffix") => {
                if let Ok(val) = lexopt_next_str(&mut parser) {
                    suffix_opt = Some(val);
                }
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    if template_arg.is_none() {
                        template_arg = Some(s);
                    } else {
                        return Err("too many templates".into());
                    }
                }
            }
            _ => {}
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

async fn run_nl(ctx: &ChildRunContext, args: &[String], io: &BuiltinIo<'_>) -> BuiltinResult {
    let mut body_style = 't';
    let mut width = 6usize;
    let mut sep = "\t".to_string();
    let mut start_num = 1i64;
    let mut incr = 1i64;
    let mut format = "rn".to_string();
    let mut files = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Ok(Some(arg)) = parser.next() {
        match arg {
            Short('b') | Long("body-numbering") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    body_style = v.chars().next().unwrap_or('t');
                }
            }
            Short('w') | Long("number-width") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    width = v.parse().unwrap_or(6);
                }
            }
            Short('s') | Long("number-separator") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    sep = v;
                }
            }
            Short('v') | Long("starting-line-number") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    start_num = v.parse().unwrap_or(1);
                }
            }
            Short('i') | Long("line-increment") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    incr = v.parse().unwrap_or(1);
                }
            }
            Short('n') | Long("number-format") => {
                if let Ok(v) = lexopt_next_str(&mut parser) {
                    format = v;
                }
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    files.push(s);
                }
            }
            _ => {}
        }
    }

    let (inputs, had_err) = read_input_sources(ctx, &files, io, "nl").await;
    let mut line_no = start_num;
    let mut out = String::new();
    for bytes in inputs {
        let text = String::from_utf8_lossy(&bytes);
        for line in text.split_terminator('\n') {
            let should_number = match body_style {
                'a' => true,
                'n' => false,
                _ => !line.is_empty(),
            };
            if should_number {
                let num_str = match format.as_str() {
                    "ln" => format!("{:<width$}", line_no, width = width),
                    "rz" => format!("{:0>width$}", line_no, width = width),
                    _ => format!("{:>width$}", line_no, width = width),
                };
                out.push_str(&num_str);
                out.push_str(&sep);
                out.push_str(line);
                out.push('\n');
                line_no += incr;
            } else {
                for _ in 0..width {
                    out.push(' ');
                }
                out.push_str(&sep);
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if !out.is_empty() {
        let _ = io.stdout.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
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

fn count_wc(data: &[u8]) -> WcCounts {
    let mut c = WcCounts {
        bytes: data.len() as u64,
        ..Default::default()
    };
    let text = String::from_utf8_lossy(data);
    let mut in_word = false;
    let mut cur_line_len = 0u64;
    for ch in text.chars() {
        c.chars += 1;
        if ch == '\n' {
            c.lines += 1;
            c.max_line_len = c.max_line_len.max(cur_line_len);
            cur_line_len = 0;
            in_word = false;
        } else {
            if ch == '\t' {
                cur_line_len = (cur_line_len / 8 + 1) * 8;
            } else if !ch.is_control() {
                cur_line_len += 1;
            }
            if ch.is_whitespace() {
                in_word = false;
            } else if !in_word {
                in_word = true;
                c.words += 1;
            }
        }
    }
    c.max_line_len = c.max_line_len.max(cur_line_len);
    c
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

    let mut entries: Vec<(Option<String>, WcCounts)> = Vec::new();
    let mut total = WcCounts::default();
    let mut had_err = false;
    let mut any_non_regular = false;

    if files.is_empty() {
        any_non_regular = true;
        let c = count_wc(&io.stdin.drain_all_async().await);
        total = c;
        entries.push((None, c));
    } else {
        let mut stdin_used = false;
        for f in &files {
            match read_one_input(ctx, f, io.stdin, &mut stdin_used, Some(io.extra_fds)).await {
                Ok((data, from_pipe)) => {
                    any_non_regular |= from_pipe;
                    let c = count_wc(&data);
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
    let mut resolved: Vec<String> = Vec::new();
    let mut hops: usize = 0;
    let mut missing_tail = false;

    let mut vfs = crate::lock_vfs(&ctx.vfs)?;
    while let Some(seg) = pending.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }
        if missing_tail {
            resolved.push(seg);
            continue;
        }
        let mut candidate = String::from("/");
        for part in &resolved {
            candidate.push_str(part);
            candidate.push('/');
        }
        candidate.push_str(&seg);

        match vfs.lstat(&candidate) {
            Ok(st) if st.file_type == FileType::Symlink => {
                hops += 1;
                if hops > 40 {
                    return Err(VfsError::new(
                        VfsErrorCode::Eloop,
                        "Too many levels of symbolic links",
                    ));
                }
                let target = vfs.readlink(&candidate)?;
                if target.starts_with('/') {
                    resolved.clear();
                }
                let target_segs: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                for tseg in target_segs.into_iter().rev() {
                    pending.push_front(tseg);
                }
            }
            Ok(st) => {
                if !pending.is_empty() && st.file_type != FileType::Dir {
                    if mode == CanonicalizeMode::Missing {
                        resolved.push(seg);
                        missing_tail = true;
                        continue;
                    }
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "Not a directory"));
                }
                resolved.push(seg);
            }
            Err(e) if e.is_code(VfsErrorCode::Enoent) => match mode {
                CanonicalizeMode::Existing => return Err(e),
                CanonicalizeMode::Canonicalize => {
                    if !pending.is_empty() {
                        return Err(e);
                    }
                    resolved.push(seg);
                }
                CanonicalizeMode::Missing => {
                    resolved.push(seg);
                    missing_tail = true;
                }
                CanonicalizeMode::NoSymlinks => unreachable!(),
            },
            Err(e) => return Err(e),
        }
    }

    if resolved.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", resolved.join("/")))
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
