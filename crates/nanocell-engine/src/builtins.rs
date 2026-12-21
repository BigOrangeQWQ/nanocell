use std::collections::{BTreeMap, VecDeque};

use nanocell_vfs::{
    FileType, MkdirOptions, VfsError, VfsErrorCode, VfsStat, WriteFileOptions, dirname, join_path,
    normalize_path,
};

use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeBuiltinKind {
    Column,
    Rev,
    Stat,
    Mktemp,
    Nl,
    Wc,
    Gzip,
    Gunzip,
    Zcat,
    Du,
    Df,
    Chmod,
    Tree,
    File,
    Xxd,
    Zip,
    Unzip,
    Pwd,
    Readlink,
    Realpath,
}

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

async fn read_input_sources(
    ctx: &ChildRunContext,
    files: &[String],
    stdin_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
    cmd_name: &str,
    stderr_pipe: &BytePipe,
) -> (Vec<Vec<u8>>, bool) {
    if files.is_empty() {
        return (vec![stdin_pipe.drain_all_async().await], false);
    }
    let mut outputs = Vec::with_capacity(files.len());
    let mut had_err = false;
    let mut stdin_used = false;
    for f in files {
        if f == "-" {
            if !stdin_used {
                stdin_used = true;
                outputs.push(stdin_pipe.drain_all_async().await);
            } else {
                outputs.push(Vec::new());
            }
            continue;
        }
        let full = resolve_path(&ctx.cwd, f);
        if let Some(rest) = full.strip_prefix("/dev/fd/") {
            if let Ok(fd_num) = rest.parse::<u32>() {
                if let Some((pipe, _)) = extra_fds.get(&fd_num) {
                    outputs.push(pipe.drain_all_async().await);
                    continue;
                }
            }
        }
        let read_res = ctx.vfs.lock().unwrap().read_file(&full);
        match read_res {
            Ok(bytes) => outputs.push(bytes),
            Err(e) => {
                had_err = true;
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd_name}: {f}: {}\n", e.message).as_bytes())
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
    match kind {
        NativeBuiltinKind::Column => {
            run_column(ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Rev => {
            run_rev(ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Stat => run_stat(ctx, args, &stdout_pipe, &stderr_pipe).await,
        NativeBuiltinKind::Mktemp => run_mktemp(ctx, args, &stdout_pipe, &stderr_pipe).await,
        NativeBuiltinKind::Nl => {
            run_nl(ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Wc => {
            run_wc(ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Gzip => {
            run_gzip_family(GzipFlavor::Gzip, ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Gunzip => {
            run_gzip_family(GzipFlavor::Gunzip, ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Zcat => {
            run_gzip_family(GzipFlavor::Zcat, ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe, &extra_fds).await
        }
        NativeBuiltinKind::Du => {
            crate::builtins_fs::run_du(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Df => {
            crate::builtins_fs::run_df(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Chmod => {
            crate::builtins_fs::run_chmod(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Tree => {
            crate::builtins_fs::run_tree(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::File => {
            crate::builtins_inspect::run_file(ctx, args, &stdin_pipe, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Xxd => {
            crate::builtins_inspect::run_xxd(
                ctx,
                args,
                &stdin_pipe,
                &stdout_pipe,
                &stderr_pipe,
                &extra_fds,
            )
            .await
        }
        NativeBuiltinKind::Zip => {
            crate::builtins_zip::run_zip(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Unzip => {
            crate::builtins_zip::run_unzip(ctx, args, &stdout_pipe, &stderr_pipe).await
        }
        NativeBuiltinKind::Pwd => run_pwd(ctx, args, &stdout_pipe, &stderr_pipe).await,
        NativeBuiltinKind::Readlink => run_readlink(ctx, args, &stdout_pipe, &stderr_pipe).await,
        NativeBuiltinKind::Realpath => run_realpath(ctx, args, &stdout_pipe, &stderr_pipe).await,
    }
}

// ==================== `column` ====================

async fn run_column(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut table_mode = false;
    let mut sep_chars: Option<String> = None;
    let mut out_sep = "  ".to_string();
    let mut files = Vec::new();
    let mut end_opts = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a == "-t" || a == "--table" {
                table_mode = true;
                i += 1;
                continue;
            }
            if a == "-s" || a == "--separator" {
                if i + 1 < args.len() {
                    i += 1;
                    sep_chars = Some(args[i].clone());
                }
                i += 1;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-s") {
                sep_chars = Some(rest.to_string());
                i += 1;
                continue;
            }
            if a == "-o" || a == "--output-separator" {
                if i + 1 < args.len() {
                    i += 1;
                    out_sep = args[i].clone();
                }
                i += 1;
                continue;
            }
            if let Some(rest) = a.strip_prefix("-o") {
                out_sep = rest.to_string();
                i += 1;
                continue;
            }
            // Combined short flags like `-ts,`
            if !a.starts_with("--") {
                let chars: Vec<char> = a[1..].chars().collect();
                let mut j = 0;
                while j < chars.len() {
                    match chars[j] {
                        't' => table_mode = true,
                        's' => {
                            let rest: String = chars[j + 1..].iter().collect();
                            if !rest.is_empty() {
                                sep_chars = Some(rest);
                            } else if i + 1 < args.len() {
                                i += 1;
                                sep_chars = Some(args[i].clone());
                            }
                            break;
                        }
                        'o' => {
                            let rest: String = chars[j + 1..].iter().collect();
                            if !rest.is_empty() {
                                out_sep = rest;
                            } else if i + 1 < args.len() {
                                i += 1;
                                out_sep = args[i].clone();
                            }
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                i += 1;
                continue;
            }
        }
        files.push(a.clone());
        i += 1;
    }

    let (inputs, had_err) =
        read_input_sources(ctx, &files, stdin_pipe, extra_fds, "column", stderr_pipe).await;
    let mut combined = String::new();
    for bytes in inputs {
        combined.push_str(&String::from_utf8_lossy(&bytes));
    }
    if combined.is_empty() {
        return if had_err { 1 } else { 0 };
    }

    if !table_mode {
        let _ = stdout_pipe.write_all_async(combined.as_bytes()).await;
        return if had_err { 1 } else { 0 };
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
    let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    if had_err { 1 } else { 0 }
}

// ==================== `rev` ====================

async fn run_rev(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut files = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        files.push(a.clone());
    }

    let (inputs, had_err) =
        read_input_sources(ctx, &files, stdin_pipe, extra_fds, "rev", stderr_pipe).await;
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
                for rc in core.chars().rev() {
                    out.push(rc);
                }
                if has_cr {
                    out.push('\r');
                }
                out.push('\n');
                start = idx + 1;
            }
        }
        if start < text.len() {
            for rc in text[start..].chars().rev() {
                out.push(rc);
            }
        }
    }
    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if had_err { 1 } else { 0 }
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
) -> i32 {
    let mut format: Option<String> = None;
    let mut dereference = false;
    let mut trailing_newline = true;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-L" || a == "--dereference" {
            dereference = true;
        } else if a == "-c" || a == "--format" {
            if i + 1 < args.len() {
                i += 1;
                format = Some(args[i].clone());
                trailing_newline = true;
            }
        } else if let Some(rest) = a.strip_prefix("--format=") {
            format = Some(rest.to_string());
            trailing_newline = true;
        } else if let Some(rest) = a.strip_prefix("-c") {
            format = Some(rest.to_string());
            trailing_newline = true;
        } else if a == "--printf" {
            if i + 1 < args.len() {
                i += 1;
                format = Some(args[i].clone());
                trailing_newline = false;
            }
        } else if let Some(rest) = a.strip_prefix("--printf=") {
            format = Some(rest.to_string());
            trailing_newline = false;
        } else if a == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        } else if !a.starts_with('-') {
            files.push(a.clone());
        }
        i += 1;
    }

    if files.is_empty() {
        let _ = stderr_pipe.write_all_async(b"stat: missing operand\n").await;
        return 1;
    }

    let mut had_err = false;
    let mut out = String::new();
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let st_res = {
            let mut g = ctx.vfs.lock().unwrap();
            if dereference {
                g.stat(&full)
            } else {
                g.lstat(&full)
            }
        };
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
    if had_err { 1 } else { 0 }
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
            let start = i;
            if end - start >= 3 {
                return Some((start, end));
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
) -> i32 {
    let mut make_dir = false;
    let mut dry_run = false;
    let mut quiet = false;
    let mut tmpdir_opt: Option<Option<String>> = None; // None = not specified; Some(None) = --tmpdir; Some(Some(dir)) = -p dir
    let mut suffix_opt: Option<String> = None;
    let mut template_arg: Option<String> = None;

    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            if a == "--directory" {
                make_dir = true;
            } else if a == "--dry-run" {
                dry_run = true;
            } else if a == "--quiet" {
                quiet = true;
            } else if a == "--tmpdir" {
                tmpdir_opt = Some(None);
            } else if let Some(val) = a.strip_prefix("--tmpdir=") {
                tmpdir_opt = Some(if val.is_empty() {
                    None
                } else {
                    Some(val.to_string())
                });
            } else if let Some(val) = a.strip_prefix("--suffix=") {
                suffix_opt = Some(val.to_string());
            } else if a == "--suffix" && i + 1 < args.len() {
                i += 1;
                suffix_opt = Some(args[i].clone());
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'd' => make_dir = true,
                    'u' => dry_run = true,
                    'q' => quiet = true,
                    't' => {
                        if tmpdir_opt.is_none() {
                            tmpdir_opt = Some(None);
                        }
                    }
                    'p' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            String::new()
                        };
                        tmpdir_opt = Some(if val.is_empty() { None } else { Some(val) });
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        if template_arg.is_none() {
            template_arg = Some(a.clone());
        } else {
            let _ = stderr_pipe.write_all_async(b"mktemp: too many templates\n").await;
            return 1;
        }
        i += 1;
    }

    let env_tmpdir = ctx
        .env
        .iter()
        .find(|(k, _)| k == "TMPDIR")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty());

    let (base_dir, raw_template) = match (template_arg, tmpdir_opt) {
        (None, None) => {
            let dir = env_tmpdir.unwrap_or("/tmp").to_string();
            (Some(dir), "tmp.XXXXXXXXXX".to_string())
        }
        (None, Some(None)) => {
            let dir = env_tmpdir.unwrap_or("/tmp").to_string();
            (Some(dir), "tmp.XXXXXXXXXX".to_string())
        }
        (None, Some(Some(dir))) => (Some(dir), "tmp.XXXXXXXXXX".to_string()),
        (Some(tmpl), None) => (None, tmpl),
        (Some(tmpl), Some(None)) => {
            if tmpl.starts_with('/') {
                (None, tmpl)
            } else {
                let dir = env_tmpdir.unwrap_or("/tmp").to_string();
                (Some(dir), tmpl)
            }
        }
        (Some(tmpl), Some(Some(dir))) => {
            if tmpl.starts_with('/') {
                (None, tmpl)
            } else {
                (Some(dir), tmpl)
            }
        }
    };

    let (prefix_part, x_len, suffix_part) = if let Some(suf) = &suffix_opt {
        if suf.contains('/') {
            let _ = stderr_pipe
                .write_all_async(format!("mktemp: invalid suffix '{suf}', contains directory separator\n").as_bytes())
                .await;
            return 1;
        }
        if !raw_template.ends_with("XXX") {
            let _ = stderr_pipe
                .write_all_async(
                    format!("mktemp: with --suffix, template '{raw_template}' must end in X\n")
                        .as_bytes(),
                )
                .await;
            return 1;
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
            None => {
                // GNU mktemp ALWAYS reports template error even with -q
                let _ = stderr_pipe
                    .write_all_async(
                        format!("mktemp: too few X's in template '{raw_template}'\n").as_bytes(),
                    )
                    .await;
                return 1;
            }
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
            let exists = ctx.vfs.lock().unwrap().exists(&full_vfs_path);
            if !exists {
                let _ = stdout_pipe
                    .write_all_async(format!("{display_path}\n").as_bytes())
                    .await;
                return 0;
            }
            continue;
        }

        enum CreateOutcome {
            Exists,
            MissingParent,
            Created,
            Err(String),
        }

        let outcome = {
            let mut g = ctx.vfs.lock().unwrap();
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
        };

        match outcome {
            CreateOutcome::Exists => continue,
            CreateOutcome::MissingParent => {
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!(
                                "mktemp: failed to create {} via template '{display_path}': No such file or directory\n",
                                if make_dir { "directory" } else { "file" }
                            )
                            .as_bytes(),
                        )
                        .await;
                }
                return 1;
            }
            CreateOutcome::Created => {
                let _ = stdout_pipe
                    .write_all_async(format!("{display_path}\n").as_bytes())
                    .await;
                return 0;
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
                return 1;
            }
        }
    }

    if !quiet {
        let _ = stderr_pipe
            .write_all_async(b"mktemp: too many retries creating temporary file\n")
            .await;
    }
    1
}

// ==================== `nl` (GNU `nl` blank-line tab parity) ====================

async fn run_nl(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut body_style = 't'; // 't' = non-empty, 'a' = all, 'n' = none
    let mut width = 6usize;
    let mut sep = "\t".to_string();
    let mut start_num = 1i64;
    let mut incr = 1i64;
    let mut format = "rn".to_string(); // rn, ln, rz
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-b" && i + 1 < args.len() {
            i += 1;
            body_style = args[i].chars().next().unwrap_or('t');
        } else if let Some(rest) = a.strip_prefix("-b") {
            body_style = rest.chars().next().unwrap_or('t');
        } else if a == "-w" && i + 1 < args.len() {
            i += 1;
            width = args[i].parse().unwrap_or(6);
        } else if let Some(rest) = a.strip_prefix("-w") {
            width = rest.parse().unwrap_or(6);
        } else if a == "-s" && i + 1 < args.len() {
            i += 1;
            sep = args[i].clone();
        } else if let Some(rest) = a.strip_prefix("-s") {
            sep = rest.to_string();
        } else if a == "-v" && i + 1 < args.len() {
            i += 1;
            start_num = args[i].parse().unwrap_or(1);
        } else if a == "-i" && i + 1 < args.len() {
            i += 1;
            incr = args[i].parse().unwrap_or(1);
        } else if a == "-n" && i + 1 < args.len() {
            i += 1;
            format = args[i].clone();
        } else if a == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        } else if !a.starts_with('-') || a == "-" {
            files.push(a.clone());
        }
        i += 1;
    }

    let (inputs, had_err) =
        read_input_sources(ctx, &files, stdin_pipe, extra_fds, "nl", stderr_pipe).await;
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
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if had_err { 1 } else { 0 }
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
            if cur_line_len > c.max_line_len {
                c.max_line_len = cur_line_len;
            }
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
    if cur_line_len > c.max_line_len {
        c.max_line_len = cur_line_len;
    }
    c
}

fn num_digits(n: u64) -> usize {
    if n == 0 {
        1
    } else {
        (n.ilog10() as usize) + 1
    }
}

async fn run_wc(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut show_lines = false;
    let mut show_words = false;
    let mut show_chars = false;
    let mut show_bytes = false;
    let mut show_max_len = false;
    let mut total_mode = "auto".to_string();
    let mut files = Vec::new();

    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--lines" => show_lines = true,
                "--words" => show_words = true,
                "--chars" => show_chars = true,
                "--bytes" => show_bytes = true,
                "--max-line-length" => show_max_len = true,
                _ if a.starts_with("--total=") => {
                    total_mode = a["--total=".len()..].to_string();
                }
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("wc: unrecognized option '{a}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'l' => show_lines = true,
                    'w' => show_words = true,
                    'm' => show_chars = true,
                    'c' => show_bytes = true,
                    'L' => show_max_len = true,
                    _ => {
                        let _ = stderr_pipe
                            .write_all_async(format!("wc: invalid option -- '{ch}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
            i += 1;
            continue;
        }
        files.push(a.clone());
        i += 1;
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
        let data = stdin_pipe.drain_all_async().await;
        let c = count_wc(&data);
        total = c;
        entries.push((None, c));
    } else {
        let mut stdin_used = false;
        for f in &files {
            if f == "-" {
                any_non_regular = true;
                let data = if !stdin_used {
                    stdin_used = true;
                    stdin_pipe.drain_all_async().await
                } else {
                    Vec::new()
                };
                let c = count_wc(&data);
                total.lines += c.lines;
                total.words += c.words;
                total.chars += c.chars;
                total.bytes += c.bytes;
                total.max_line_len = total.max_line_len.max(c.max_line_len);
                entries.push((Some(f.clone()), c));
                continue;
            }
            let full = resolve_path(&ctx.cwd, f);
            if let Some(rest) = full.strip_prefix("/dev/fd/") {
                if let Ok(fd_num) = rest.parse::<u32>() {
                    if let Some((pipe, _)) = extra_fds.get(&fd_num) {
                        any_non_regular = true;
                        let data = pipe.drain_all_async().await;
                        let c = count_wc(&data);
                        total.lines += c.lines;
                        total.words += c.words;
                        total.chars += c.chars;
                        total.bytes += c.bytes;
                        total.max_line_len = total.max_line_len.max(c.max_line_len);
                        entries.push((Some(f.clone()), c));
                        continue;
                    }
                }
            }
            let read_res = ctx.vfs.lock().unwrap().read_file(&full);
            match read_res {
                Ok(data) => {
                    let c = count_wc(&data);
                    total.lines += c.lines;
                    total.words += c.words;
                    total.chars += c.chars;
                    total.bytes += c.bytes;
                    total.max_line_len = total.max_line_len.max(c.max_line_len);
                    entries.push((Some(f.clone()), c));
                }
                Err(e) => {
                    had_err = true;
                    let _ = stderr_pipe
                        .write_all_async(format!("wc: {f}: {}\n", e.message).as_bytes())
                        .await;
                }
            }
        }
    }

    // GNU coreutils compute_number_width():
    // - single file (or stdin) with single column -> width 1 (no padding)
    // - stdin / pipe with multiple columns -> min width 7
    // - regular files with multiple columns or multiple files -> digits(total.bytes)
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
        let label = if total_mode == "only" {
            None
        } else {
            Some("total")
        };
        out.push_str(&format_row(&total, label));
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if had_err { 1 } else { 0 }
}

/// Format GNU `sort -c` disorder diagnostic when `uutils/sort` emits untranslated `sort-error-disorder`.
pub fn format_sort_disorder(ctx: &ChildRunContext, args: &[String]) -> Option<String> {
    let mut reverse = false;
    let mut numeric = false;
    let mut fold_case = false;
    let mut ignore_leading_blanks = false;
    let mut unique = false;
    let mut file_arg: Option<String> = None;

    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--reverse" => reverse = true,
                "--numeric-sort" => numeric = true,
                "--ignore-case" => fold_case = true,
                "--ignore-leading-blanks" => ignore_leading_blanks = true,
                "--unique" => unique = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' => reverse = true,
                    'n' => numeric = true,
                    'f' => fold_case = true,
                    'b' => ignore_leading_blanks = true,
                    'u' => unique = true,
                    't' | 'k' | 'o' => {
                        if i + 1 < args.len() && a.len() == 2 {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        if file_arg.is_none() {
            file_arg = Some(a.clone());
        }
        i += 1;
    }

    let f = file_arg?;
    if f == "-" {
        return None;
    }
    let full = resolve_path(&ctx.cwd, &f);
    let bytes = ctx.vfs.lock().unwrap().read_file(&full).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.split_terminator('\n').collect();

    let cmp_lines = |a: &str, b: &str| -> std::cmp::Ordering {
        let a = if ignore_leading_blanks { a.trim_start() } else { a };
        let b = if ignore_leading_blanks { b.trim_start() } else { b };
        let ord = if numeric {
            let pa = a.trim_start().parse::<f64>().unwrap_or(0.0);
            let pb = b.trim_start().parse::<f64>().unwrap_or(0.0);
            pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
        } else if fold_case {
            a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase())
        } else {
            a.cmp(b)
        };
        if reverse { ord.reverse() } else { ord }
    };

    for idx in 1..lines.len() {
        let ord = cmp_lines(lines[idx - 1], lines[idx]);
        let bad = if unique {
            ord != std::cmp::Ordering::Less
        } else {
            ord == std::cmp::Ordering::Greater
        };
        if bad {
            return Some(format!("sort: {f}:{}: disorder: {}\n", idx + 1, lines[idx]));
        }
    }
    None
}

// ==================== `gzip` / `gunzip` / `zcat` ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GzipFlavor {
    Gzip,
    Gunzip,
    Zcat,
}

fn gzip_compress(input: &[u8], level: u32) -> Result<Vec<u8>, String> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    let mut enc = GzEncoder::new(Vec::new(), Compression::new(level.min(9)));
    enc.write_all(input).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

fn gzip_decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::read::MultiGzDecoder;
    use std::io::Read as _;

    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut dec = MultiGzDecoder::new(input);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn strip_gzip_suffix(path: &str) -> Option<String> {
    if let Some(stem) = path.strip_suffix(".gz").or_else(|| path.strip_suffix(".GZ")) {
        if !stem.is_empty() {
            return Some(stem.to_string());
        }
    }
    if let Some(stem) = path.strip_suffix(".tgz").or_else(|| path.strip_suffix(".TGZ")) {
        if !stem.is_empty() {
            return Some(format!("{stem}.tar"));
        }
    }
    if let Some(stem) = path.strip_suffix(".z").or_else(|| path.strip_suffix(".Z")) {
        if !stem.is_empty() {
            return Some(stem.to_string());
        }
    }
    None
}

async fn run_gzip_family(
    flavor: GzipFlavor,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let cmd_name = match flavor {
        GzipFlavor::Gzip => "gzip",
        GzipFlavor::Gunzip => "gunzip",
        GzipFlavor::Zcat => "zcat",
    };

    let mut decompress = matches!(flavor, GzipFlavor::Gunzip | GzipFlavor::Zcat);
    let mut to_stdout = matches!(flavor, GzipFlavor::Zcat);
    let mut keep = false;
    let mut force = false;
    let mut quiet = false;
    let mut test_only = false;
    let mut level: u32 = 6;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--decompress" | "--uncompress" => decompress = true,
                "--stdout" | "--to-stdout" => to_stdout = true,
                "--keep" => keep = true,
                "--force" => force = true,
                "--quiet" => quiet = true,
                "--test" => {
                    test_only = true;
                    decompress = true;
                }
                "--fast" => level = 1,
                "--best" => level = 9,
                "--no-name" | "--name" | "--verbose" => {}
                other => {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd_name}: unrecognized option '{other}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'd' => decompress = true,
                    'c' => to_stdout = true,
                    'k' => keep = true,
                    'f' => force = true,
                    'q' => quiet = true,
                    't' => {
                        test_only = true;
                        decompress = true;
                    }
                    '1'..='9' => level = ch.to_digit(10).unwrap_or(6),
                    'n' | 'N' | 'v' => {}
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(format!("{cmd_name}: invalid option -- '{other}'\n").as_bytes())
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
        let input = stdin_pipe.drain_all_async().await;
        let res = if decompress {
            gzip_decompress(&input)
        } else {
            gzip_compress(&input, level)
        };
        return match res {
            Ok(out) => {
                if !test_only && !out.is_empty() {
                    let _ = stdout_pipe.write_all_async(&out).await;
                }
                0
            }
            Err(e) => {
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd_name}: stdin: {e}\n").as_bytes())
                        .await;
                }
                1
            }
        };
    }

    let mut exit_code = 0;
    let mut stdin_consumed = false;
    for f in &files {
        if f == "-" {
            let input = if !stdin_consumed {
                stdin_consumed = true;
                stdin_pipe.drain_all_async().await
            } else {
                Vec::new()
            };
            let res = if decompress {
                gzip_decompress(&input)
            } else {
                gzip_compress(&input, level)
            };
            match res {
                Ok(out) => {
                    if !test_only && !out.is_empty() {
                        let _ = stdout_pipe.write_all_async(&out).await;
                    }
                }
                Err(e) => {
                    exit_code = 1;
                    if !quiet {
                        let _ = stderr_pipe
                            .write_all_async(format!("{cmd_name}: stdin: {e}\n").as_bytes())
                            .await;
                    }
                }
            }
            continue;
        }

        let mut full = resolve_path(&ctx.cwd, f);
        let mut from_extra_fd = false;
        let input_res: Result<(Vec<u8>, Option<u32>), String> =
            if let Some(rest) = full.strip_prefix("/dev/fd/") {
                if let Ok(fd_num) = rest.parse::<u32>() {
                    if let Some((pipe, _)) = extra_fds.get(&fd_num) {
                        from_extra_fd = true;
                        Ok((pipe.drain_all_async().await, None))
                    } else {
                        Err("No such file or directory".to_string())
                    }
                } else {
                    Err("No such file or directory".to_string())
                }
            } else {
                let mut vfs = ctx.vfs.lock().unwrap();
                if decompress && !vfs.exists(&full) && !full.ends_with(".gz") {
                    let with_gz = format!("{full}.gz");
                    if vfs.exists(&with_gz) {
                        full = with_gz;
                    }
                }
                let mode = vfs.stat(&full).ok().map(|s| s.mode);
                vfs.read_file(&full)
                    .map(|b| (b, mode))
                    .map_err(|e| e.message)
            };

        let (input, src_mode) = match input_res {
            Ok(v) => v,
            Err(msg) => {
                exit_code = 1;
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd_name}: {f}: {msg}\n").as_bytes())
                        .await;
                }
                continue;
            }
        };

        let transformed = if decompress {
            gzip_decompress(&input)
        } else {
            gzip_compress(&input, level)
        };
        let out = match transformed {
            Ok(bytes) => bytes,
            Err(e) => {
                exit_code = 1;
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("{cmd_name}: {f}: {e}\n").as_bytes())
                        .await;
                }
                continue;
            }
        };

        if test_only {
            continue;
        }

        if to_stdout || from_extra_fd {
            if !out.is_empty() {
                let _ = stdout_pipe.write_all_async(&out).await;
            }
            continue;
        }

        let dst_path = if decompress {
            match strip_gzip_suffix(&full) {
                Some(p) => p,
                None => {
                    exit_code = 1;
                    if !quiet {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("{cmd_name}: {f}: unknown suffix -- ignored\n").as_bytes(),
                            )
                            .await;
                    }
                    continue;
                }
            }
        } else {
            format!("{full}.gz")
        };

        let write_res: Result<(), String> = {
            let mut vfs = ctx.vfs.lock().unwrap();
            if !force && vfs.exists(&dst_path) {
                Err(format!("{dst_path}: already exists"))
            } else {
                match vfs.write_file(
                    &dst_path,
                    &out,
                    WriteFileOptions {
                        mode: src_mode,
                        recursive: false,
                    },
                ) {
                    Ok(()) => {
                        if !keep {
                            let _ = vfs.unlink(&full);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e.message),
                }
            }
        };

        if let Err(msg) = write_res {
            exit_code = 1;
            if !quiet {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd_name}: {msg}\n").as_bytes())
                    .await;
            }
        }
    }

    exit_code
}

// ==================== pwd / readlink / realpath ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CanonicalizeMode {
    /// Every path component must exist (`-e` / `--canonicalize-existing`).
    Existing,
    /// All components except the last must exist (`-f` / `-E` / `--canonicalize`).
    Canonicalize,
    /// No components need exist (`-m` / `--canonicalize-missing`).
    Missing,
    /// Lexically normalize without expanding symlinks (`-s` / `--no-symlinks`).
    NoSymlinks,
}

fn canonicalize_vfs_path(
    ctx: &ChildRunContext,
    raw_path: &str,
    mode: CanonicalizeMode,
) -> Result<String, VfsError> {
    if raw_path.is_empty() {
        return Err(VfsError::new(VfsErrorCode::Enoent, "No such file or directory"));
    }
    if mode == CanonicalizeMode::NoSymlinks {
        let abs = resolve_path(&ctx.cwd, raw_path);
        return Ok(abs);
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

    let mut vfs = ctx.vfs.lock().unwrap();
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
    for &p in &t_parts[common..] {
        out.push(p);
    }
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
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut physical = false;
    for a in args {
        if a == "--" {
            break;
        }
        if a == "-P" || a == "--physical" {
            physical = true;
        } else if a == "-L" || a == "--logical" {
            physical = false;
        } else if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'P' => physical = true,
                    'L' => physical = false,
                    _ => {
                        let _ = stderr_pipe
                            .write_all_async(format!("pwd: invalid option -- '{ch}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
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
    0
}

async fn run_readlink(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut mode: Option<CanonicalizeMode> = None;
    let mut no_newline = false;
    let mut zero = false;
    let mut verbose = false;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--canonicalize" => mode = Some(CanonicalizeMode::Canonicalize),
                "--canonicalize-existing" => mode = Some(CanonicalizeMode::Existing),
                "--canonicalize-missing" => mode = Some(CanonicalizeMode::Missing),
                "--no-newline" => no_newline = true,
                "--zero" => zero = true,
                "--quiet" | "--silent" => verbose = false,
                "--verbose" => verbose = true,
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("readlink: unrecognized option '{a}'\n").as_bytes(),
                        )
                        .await;
                    return 1;
                }
            }
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'f' => mode = Some(CanonicalizeMode::Canonicalize),
                    'e' => mode = Some(CanonicalizeMode::Existing),
                    'm' => mode = Some(CanonicalizeMode::Missing),
                    'n' => no_newline = true,
                    'z' => zero = true,
                    'q' | 's' => verbose = false,
                    'v' => verbose = true,
                    _ => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("readlink: invalid option -- '{ch}'\n").as_bytes(),
                            )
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
            .write_all_async(b"readlink: missing operand\n")
            .await;
        return 1;
    }

    let suppress_delim = no_newline && files.len() == 1;
    let delim: &[u8] = if suppress_delim {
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
                ctx.vfs.lock().unwrap().readlink(&full)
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
    exit_code
}

async fn run_realpath(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut mode = CanonicalizeMode::Canonicalize;
    let mut quiet = false;
    let mut zero = false;
    let mut relative_to: Option<String> = None;
    let mut relative_base: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            if let Some(val) = a.strip_prefix("--relative-to=") {
                relative_to = Some(val.to_string());
                i += 1;
                continue;
            }
            if let Some(val) = a.strip_prefix("--relative-base=") {
                relative_base = Some(val.to_string());
                i += 1;
                continue;
            }
            match a.as_str() {
                "--canonicalize-existing" => mode = CanonicalizeMode::Existing,
                "--canonicalize-missing" => mode = CanonicalizeMode::Missing,
                "--logical" | "--physical" => {}
                "--strip" | "--no-symlinks" => mode = CanonicalizeMode::NoSymlinks,
                "--quiet" => quiet = true,
                "--zero" => zero = true,
                "--relative-to" if i + 1 < args.len() => {
                    i += 1;
                    relative_to = Some(args[i].clone());
                }
                "--relative-base" if i + 1 < args.len() => {
                    i += 1;
                    relative_base = Some(args[i].clone());
                }
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("realpath: unrecognized option '{a}'\n").as_bytes(),
                        )
                        .await;
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'e' => mode = CanonicalizeMode::Existing,
                    'E' => mode = CanonicalizeMode::Canonicalize,
                    'm' => mode = CanonicalizeMode::Missing,
                    's' => mode = CanonicalizeMode::NoSymlinks,
                    'L' | 'P' => {}
                    'q' => quiet = true,
                    'z' => zero = true,
                    _ => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("realpath: invalid option -- '{ch}'\n").as_bytes(),
                            )
                            .await;
                        return 1;
                    }
                }
            }
            i += 1;
            continue;
        }
        files.push(a.clone());
        i += 1;
    }

    if files.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"realpath: missing operand\n")
            .await;
        return 1;
    }

    let resolved_rel_to = match &relative_to {
        Some(dir) => match canonicalize_vfs_path(ctx, dir, mode) {
            Ok(p) => Some(p),
            Err(e) => {
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("realpath: {dir}: {}\n", e.message).as_bytes())
                        .await;
                }
                return 1;
            }
        },
        None => None,
    };
    let resolved_rel_base = match &relative_base {
        Some(dir) => match canonicalize_vfs_path(ctx, dir, mode) {
            Ok(p) => Some(p),
            Err(e) => {
                if !quiet {
                    let _ = stderr_pipe
                        .write_all_async(format!("realpath: {dir}: {}\n", e.message).as_bytes())
                        .await;
                }
                return 1;
            }
        },
        None => None,
    };

    let delim: &[u8] = if zero { b"\0" } else { b"\n" };
    let mut exit_code = 0;

    for f in &files {
        match canonicalize_vfs_path(ctx, f, mode) {
            Ok(canon) => {
                let mut out = canon.clone();
                if let Some(ref base) = resolved_rel_base {
                    let inside = canon == *base
                        || base == "/"
                        || canon.starts_with(&format!("{base}/"));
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
    exit_code
}
