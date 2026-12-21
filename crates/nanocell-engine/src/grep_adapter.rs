use std::collections::BTreeMap;

use crate::pipes::BytePipe;
use crate::registry::{ChildRunContext, ResolvedCommand, run_child_component};

struct ParsedGrepArgs {
    match_flags: Vec<String>,
    pattern_flags: Vec<String>,
    glob_flags: Vec<String>,
    operands: Vec<String>,
    is_recursive: bool,
    explicit_line_number: bool,
    is_count: bool,
    is_files_with_matches: bool,
    is_files_without_match: bool,
    is_quiet: bool,
    no_filename: bool,
    with_filename: bool,
    patterns_from_stdin: bool,
}

fn is_value_short_flag(ch: char) -> bool {
    matches!(ch, 'e' | 'f' | 'm' | 'A' | 'B' | 'C')
}

fn parse_grep_args(args: &[String]) -> ParsedGrepArgs {
    let mut match_flags = Vec::new();
    let mut pattern_flags = Vec::new();
    let mut glob_flags = Vec::new();
    let mut positionals = Vec::new();

    let mut end_of_flags = false;
    let mut is_recursive = false;
    let mut explicit_line_number = false;
    let mut is_count = false;
    let mut is_files_with_matches = false;
    let mut is_files_without_match = false;
    let mut is_quiet = false;
    let mut no_filename = false;
    let mut with_filename = false;
    let mut has_explicit_pattern_flag = false;
    let mut patterns_from_stdin = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }

        if !end_of_flags && arg.starts_with("--") {
            match arg.as_str() {
                "--extended-regexp" | "--basic-regexp" => {
                    i += 1;
                    continue;
                }
                "--recursive" | "--dereference-recursive" => {
                    is_recursive = true;
                    i += 1;
                    continue;
                }
                "--line-number" => {
                    explicit_line_number = true;
                    match_flags.push(arg.clone());
                    i += 1;
                    continue;
                }
                "--count" => {
                    is_count = true;
                    i += 1;
                    continue;
                }
                "--files-with-matches" => {
                    is_files_with_matches = true;
                    i += 1;
                    continue;
                }
                "--files-without-match" => {
                    is_files_without_match = true;
                    i += 1;
                    continue;
                }
                "--quiet" | "--silent" => {
                    is_quiet = true;
                    i += 1;
                    continue;
                }
                "--no-filename" => {
                    no_filename = true;
                    with_filename = false;
                    i += 1;
                    continue;
                }
                "--with-filename" => {
                    with_filename = true;
                    no_filename = false;
                    i += 1;
                    continue;
                }
                "--include" if i + 1 < args.len() => {
                    i += 1;
                    glob_flags.push("--glob".to_string());
                    glob_flags.push(args[i].clone());
                    i += 1;
                    continue;
                }
                "--exclude" if i + 1 < args.len() => {
                    i += 1;
                    glob_flags.push("--glob".to_string());
                    glob_flags.push(format!("!{}", args[i]));
                    i += 1;
                    continue;
                }
                "--exclude-dir" if i + 1 < args.len() => {
                    i += 1;
                    glob_flags.push("--glob".to_string());
                    glob_flags.push(format!("!{}/**", args[i]));
                    i += 1;
                    continue;
                }
                "--regexp" | "--file" if i + 1 < args.len() => {
                    let flag = arg.clone();
                    i += 1;
                    let val = args[i].clone();
                    has_explicit_pattern_flag = true;
                    if flag == "--file" && val == "-" {
                        patterns_from_stdin = true;
                    }
                    pattern_flags.push(flag);
                    pattern_flags.push(val);
                    i += 1;
                    continue;
                }
                "--max-count" | "--after-context" | "--before-context" | "--context"
                    if i + 1 < args.len() =>
                {
                    match_flags.push(arg.clone());
                    i += 1;
                    match_flags.push(args[i].clone());
                    i += 1;
                    continue;
                }
                _ => {}
            }

            if let Some(rest) = arg.strip_prefix("--include=") {
                glob_flags.push(format!("--glob={rest}"));
                i += 1;
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--exclude=") {
                glob_flags.push(format!("--glob=!{rest}"));
                i += 1;
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--exclude-dir=") {
                glob_flags.push(format!("--glob=!{rest}/**"));
                i += 1;
                continue;
            }
            if arg.starts_with("--regexp=") || arg.starts_with("--file=") {
                has_explicit_pattern_flag = true;
                if arg == "--file=-" {
                    patterns_from_stdin = true;
                }
                pattern_flags.push(arg.clone());
                i += 1;
                continue;
            }
            match_flags.push(arg.clone());
            i += 1;
            continue;
        }

        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg.chars().collect();
            let mut kept = String::new();
            let mut j = 1;
            while j < chars.len() {
                let ch = chars[j];
                match ch {
                    'r' | 'R' => {
                        is_recursive = true;
                    }
                    'E' | 'G' => {}
                    'h' => {
                        no_filename = true;
                        with_filename = false;
                    }
                    'H' => {
                        with_filename = true;
                        no_filename = false;
                    }
                    'n' => {
                        explicit_line_number = true;
                        kept.push(ch);
                    }
                    'c' => {
                        is_count = true;
                    }
                    'l' => {
                        is_files_with_matches = true;
                    }
                    'L' => {
                        is_files_without_match = true;
                    }
                    'q' => {
                        is_quiet = true;
                    }
                    c if is_value_short_flag(c) => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            String::new()
                        };
                        if c == 'e' || c == 'f' {
                            has_explicit_pattern_flag = true;
                            if c == 'f' && val == "-" {
                                patterns_from_stdin = true;
                            }
                            pattern_flags.push(format!("-{c}"));
                            pattern_flags.push(val);
                        } else {
                            match_flags.push(format!("-{c}"));
                            match_flags.push(val);
                        }
                        break;
                    }
                    other => kept.push(other),
                }
                j += 1;
            }
            if !kept.is_empty() {
                match_flags.push(format!("-{kept}"));
            }
            i += 1;
            continue;
        }

        positionals.push(arg.clone());
        i += 1;
    }

    let operands = if has_explicit_pattern_flag {
        positionals
    } else if !positionals.is_empty() {
        pattern_flags.push("-e".to_string());
        pattern_flags.push(positionals[0].clone());
        positionals[1..].to_vec()
    } else {
        Vec::new()
    };

    ParsedGrepArgs {
        match_flags,
        pattern_flags,
        glob_flags,
        operands,
        is_recursive,
        explicit_line_number,
        is_count,
        is_files_with_matches,
        is_files_without_match,
        is_quiet,
        no_filename,
        with_filename,
        patterns_from_stdin,
    }
}

fn has_rg_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("io error")
        || lower.contains("no such file or directory")
        || lower.contains("is a directory")
        || lower.contains("permission denied")
        || lower.contains("unrecognized flag")
        || lower.contains("regex parse error")
        || lower.contains("os error ")
}

fn normalize_stdin_labels(text: &str, file_list_only: bool) -> String {
    if !text.contains("<stdin>") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 32);
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if file_list_only {
            if line == "<stdin>" {
                out.push_str("(standard input)");
            } else {
                out.push_str(line);
            }
        } else if let Some(rest) = line.strip_prefix("<stdin>") {
            if rest.starts_with(':') || rest.starts_with('-') {
                out.push_str("(standard input)");
                out.push_str(rest);
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

fn strip_flags_for_files_without_match(flags: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < flags.len() {
        let f = &flags[i];
        if matches!(
            f.as_str(),
            "-m" | "--max-count"
                | "-A"
                | "--after-context"
                | "-B"
                | "--before-context"
                | "-C"
                | "--context"
        ) {
            i += 2;
            continue;
        }
        if f.starts_with("--max-count=")
            || f.starts_with("--after-context=")
            || f.starts_with("--before-context=")
            || f.starts_with("--context=")
            || f == "--line-number"
            || f == "--only-matching"
        {
            i += 1;
            continue;
        }
        if f.starts_with('-') && !f.starts_with("--") {
            let cleaned: String = f[1..].chars().filter(|&c| c != 'n' && c != 'o').collect();
            if !cleaned.is_empty() {
                out.push(format!("-{cleaned}"));
            }
            i += 1;
            continue;
        }
        out.push(f.clone());
        i += 1;
    }
    out
}

struct RgCallResult {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

async fn invoke_rg(
    rg_pre: &ResolvedCommand,
    ctx: &ChildRunContext,
    rg_args: &[String],
    stdin_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> RgCallResult {
    let out_pipe = BytePipe::with_capacity(2 * 1024 * 1024, None);
    let err_pipe = BytePipe::with_capacity(512 * 1024, None);

    let out_reader = out_pipe.clone();
    let err_reader = err_pipe.clone();
    let out_task = tokio::spawn(async move { out_reader.drain_all_async().await });
    let err_task = tokio::spawn(async move { err_reader.drain_all_async().await });

    let exit_code = run_child_component(
        rg_pre,
        ctx,
        rg_args,
        stdin_pipe,
        out_pipe.clone(),
        err_pipe.clone(),
        extra_fds,
    )
    .await;

    out_pipe.close_write();
    err_pipe.close_write();

    let out_bytes = out_task.await.unwrap_or_default();
    let err_bytes = err_task.await.unwrap_or_default();

    RgCallResult {
        exit_code,
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
    }
}

/// GNU-compatible `grep` powered 100% by Rust `ripgrep` (`rg.wasm`).
/// Direct port of `packages/runtime-brush/src/grep-adapter.ts`.
#[allow(clippy::too_many_arguments)]
pub async fn run_grep_adapter(
    rg_pre: &ResolvedCommand,
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut parsed = parse_grep_args(args);
    if parsed.operands.is_empty() && !parsed.patterns_from_stdin {
        if parsed.is_recursive {
            let stdin_readable =
                stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await);
            if stdin_readable {
                parsed.operands.push("-".to_string());
            } else {
                parsed.operands.push(".".to_string());
            }
        } else {
            parsed.operands.push("-".to_string());
        }
    }

    let base_prefix: Vec<String> = [
        "rg",
        "--no-config",
        "--color=never",
        "--no-heading",
        "--no-ignore",
        "--hidden",
        "-j",
        "1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let show_filename = if parsed.is_files_with_matches || parsed.is_files_without_match {
        true
    } else if parsed.no_filename {
        false
    } else if parsed.with_filename {
        true
    } else {
        parsed.operands.len() > 1
    };

    let stdin_operand_count = parsed.operands.iter().filter(|op| op.as_str() == "-").count();
    let needs_per_operand_loop = parsed.is_quiet
        || parsed.is_files_without_match
        || stdin_operand_count > 1
        || (stdin_operand_count > 0 && parsed.operands.len() > 1)
        || (stdin_operand_count > 0 && !parsed.glob_flags.is_empty());

    // Fast path: single `rg` invocation
    if !needs_per_operand_loop {
        let mut rg_args = base_prefix;
        if !parsed.explicit_line_number {
            rg_args.push("--no-line-number".to_string());
        }
        if parsed.is_files_with_matches {
            rg_args.push("--files-with-matches".to_string());
        } else {
            if parsed.is_count {
                rg_args.push("--count".to_string());
                rg_args.push("--include-zero".to_string());
            }
            if parsed.no_filename {
                rg_args.push("--no-filename".to_string());
            } else if parsed.with_filename || parsed.operands.len() > 1 {
                rg_args.push("--with-filename".to_string());
            } else if parsed.operands.len() == 1 && parsed.operands[0] == "-" {
                rg_args.push("--no-filename".to_string());
            }
        }
        rg_args.extend(parsed.glob_flags);
        rg_args.extend(parsed.match_flags);
        rg_args.extend(parsed.pattern_flags);
        if !parsed.operands.is_empty() {
            rg_args.push("--".to_string());
            rg_args.extend(parsed.operands);
        }

        let res = invoke_rg(rg_pre, ctx, &rg_args, stdin_pipe, extra_fds).await;
        let out = normalize_stdin_labels(&res.stdout, parsed.is_files_with_matches);
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        if !res.stderr.is_empty() {
            let _ = stderr_pipe.write_all_async(res.stderr.as_bytes()).await;
        }
        if res.exit_code != 0 && has_rg_error(&res.stderr) {
            return 2;
        }
        return res.exit_code;
    }

    // Multi-operand / -L / -q / repeated `-`: drain stdin once
    let stdin_bytes = if stdin_operand_count > 0 || parsed.patterns_from_stdin {
        stdin_pipe.drain_all_async().await
    } else {
        Vec::new()
    };
    let mut stdin_consumed = false;
    let mut next_stdin = |is_stdin_operand: bool| -> BytePipe {
        if !is_stdin_operand {
            return BytePipe::from_bytes(&[]);
        }
        if !stdin_consumed {
            stdin_consumed = true;
            BytePipe::from_bytes(&stdin_bytes)
        } else {
            BytePipe::from_bytes(&[])
        }
    };

    // Mode A: `-q` (`--quiet`)
    if parsed.is_quiet {
        let mut had_error = false;
        let quiet_flags = strip_flags_for_files_without_match(&parsed.match_flags);
        for op in &parsed.operands {
            let is_stdin = op == "-";
            let mut rg_args = base_prefix.clone();
            rg_args.push("-q".to_string());
            if !is_stdin {
                rg_args.extend(parsed.glob_flags.clone());
            }
            rg_args.extend(quiet_flags.clone());
            rg_args.extend(parsed.pattern_flags.clone());
            rg_args.push("--".to_string());
            rg_args.push(op.clone());

            let res = invoke_rg(rg_pre, ctx, &rg_args, next_stdin(is_stdin), extra_fds.clone()).await;
            if res.exit_code == 0 {
                return 0;
            }
            if has_rg_error(&res.stderr) {
                had_error = true;
                let _ = stderr_pipe.write_all_async(res.stderr.as_bytes()).await;
            }
        }
        return if had_error { 2 } else { 1 };
    }

    // Mode B: `-L` (`--files-without-match`)
    if parsed.is_files_without_match {
        let mut any_matched = false;
        let mut had_error = false;
        let clean_flags = strip_flags_for_files_without_match(&parsed.match_flags);

        for op in &parsed.operands {
            let is_stdin = op == "-";
            if is_stdin {
                let mut rg_args = base_prefix.clone();
                rg_args.push("-q".to_string());
                rg_args.extend(clean_flags.clone());
                rg_args.extend(parsed.pattern_flags.clone());
                rg_args.push("--".to_string());
                rg_args.push("-".to_string());

                let res = invoke_rg(rg_pre, ctx, &rg_args, next_stdin(true), extra_fds.clone()).await;
                if res.exit_code == 0 {
                    any_matched = true;
                } else if has_rg_error(&res.stderr) {
                    had_error = true;
                    let _ = stderr_pipe.write_all_async(res.stderr.as_bytes()).await;
                } else {
                    let _ = stdout_pipe.write_all_async(b"(standard input)\n").await;
                }
            } else {
                let mut rg_args = base_prefix.clone();
                rg_args.push("--with-filename".to_string());
                rg_args.push("--count".to_string());
                rg_args.push("--include-zero".to_string());
                rg_args.extend(parsed.glob_flags.clone());
                rg_args.extend(clean_flags.clone());
                rg_args.extend(parsed.pattern_flags.clone());
                rg_args.push("--".to_string());
                rg_args.push(op.clone());

                let res = invoke_rg(rg_pre, ctx, &rg_args, next_stdin(false), extra_fds.clone()).await;
                if !res.stderr.is_empty() {
                    let _ = stderr_pipe.write_all_async(res.stderr.as_bytes()).await;
                    if has_rg_error(&res.stderr) {
                        had_error = true;
                    }
                }
                if !res.stdout.is_empty() {
                    for line in res.stdout.split('\n') {
                        if line.is_empty() {
                            continue;
                        }
                        if let Some(colon) = line.rfind(':') {
                            if colon > 0 {
                                let file_path = &line[..colon];
                                if let Ok(count) = line[colon + 1..].parse::<u64>() {
                                    if count == 0 {
                                        let _ = stdout_pipe
                                            .write_all_async(format!("{file_path}\n").as_bytes())
                                            .await;
                                    } else {
                                        any_matched = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return if had_error {
            2
        } else if any_matched {
            0
        } else {
            1
        };
    }

    // Mode C: General multi-operand with `-` / repeated `-`
    let mut any_matched = false;
    let mut had_error = false;
    for op in &parsed.operands {
        let is_stdin = op == "-";
        let mut rg_args = base_prefix.clone();
        if !parsed.explicit_line_number {
            rg_args.push("--no-line-number".to_string());
        }
        if parsed.is_files_with_matches {
            rg_args.push("--files-with-matches".to_string());
        } else {
            if parsed.is_count {
                rg_args.push("--count".to_string());
                rg_args.push("--include-zero".to_string());
            }
            if show_filename {
                rg_args.push("--with-filename".to_string());
            } else if parsed.no_filename || is_stdin {
                rg_args.push("--no-filename".to_string());
            }
        }
        if !is_stdin {
            rg_args.extend(parsed.glob_flags.clone());
        }
        rg_args.extend(parsed.match_flags.clone());
        rg_args.extend(parsed.pattern_flags.clone());
        rg_args.push("--".to_string());
        rg_args.push(op.clone());

        let res = invoke_rg(rg_pre, ctx, &rg_args, next_stdin(is_stdin), extra_fds.clone()).await;
        let out = normalize_stdin_labels(&res.stdout, parsed.is_files_with_matches);
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        if !res.stderr.is_empty() {
            let _ = stderr_pipe.write_all_async(res.stderr.as_bytes()).await;
            if has_rg_error(&res.stderr) {
                had_error = true;
            }
        }
        if res.exit_code == 0 {
            any_matched = true;
        }
    }

    if had_error {
        2
    } else if any_matched {
        0
    } else {
        1
    }
}

fn is_rg_value_short_flag(ch: char) -> bool {
    matches!(
        ch,
        'A' | 'B' | 'C' | 'd' | 'e' | 'E' | 'f' | 'g' | 'j' | 'm' | 'M' | 'r' | 't' | 'T'
    )
}

fn is_rg_value_long_flag(name: &str) -> bool {
    matches!(
        name,
        "--after-context"
            | "--before-context"
            | "--color"
            | "--colors"
            | "--context"
            | "--context-separator"
            | "--dfa-size-limit"
            | "--encoding"
            | "--engine"
            | "--field-context-separator"
            | "--field-match-separator"
            | "--file"
            | "--generate"
            | "--glob"
            | "--hostname-bin"
            | "--hyperlink-format"
            | "--iglob"
            | "--ignore-file"
            | "--max-columns"
            | "--max-count"
            | "--max-depth"
            | "--max-filesize"
            | "--path-separator"
            | "--pre"
            | "--pre-glob"
            | "--regexp"
            | "--regex-size-limit"
            | "--replace"
            | "--sort"
            | "--sortr"
            | "--threads"
            | "--type"
            | "--type-add"
            | "--type-clear"
            | "--type-not"
    )
}

/// Determine whether a raw `rg` invocation has a search pattern and zero explicit path
/// operands, meaning upstream ripgrep would normally inspect `is_readable_stdin()`.
///
/// Under `wasm32-wasip3`, `grep-cli::is_readable_stdin()` unconditionally returns `false`
/// on non-{Unix,Windows} targets, causing `cmd | rg pattern` to ignore piped stdin and
/// search `./` instead. When this returns `true` and stdin is readable, the wrapper
/// explicitly appends `"-"` so ripgrep searches stdin just like on native Unix.
pub fn rg_args_need_stdin_fallback(args: &[String]) -> bool {
    let mut end_of_flags = false;
    let mut has_explicit_pattern = false;
    let mut stdin_consumed_by_file = false;
    let mut positional_count: usize = 0;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with("--") {
            let (flag_name, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg.as_str(), None),
            };
            if matches!(
                flag_name,
                "--help" | "--version" | "--pcre2-version" | "--type-list" | "--files" | "--generate"
            ) {
                return false;
            }
            if flag_name == "--regexp" {
                has_explicit_pattern = true;
                if inline_val.is_none() {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if flag_name == "--file" {
                has_explicit_pattern = true;
                let val = if let Some(v) = inline_val {
                    Some(v)
                } else {
                    i += 1;
                    args.get(i).map(String::as_str)
                };
                if val == Some("-") {
                    stdin_consumed_by_file = true;
                }
                i += 1;
                continue;
            }
            if is_rg_value_long_flag(flag_name) && inline_val.is_none() {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let ch = chars[j];
                if ch == 'h' || ch == 'V' {
                    return false;
                }
                if is_rg_value_short_flag(ch) {
                    let rest: String = chars[j + 1..].iter().collect();
                    if ch == 'e' || ch == 'f' {
                        has_explicit_pattern = true;
                    }
                    let val = if !rest.is_empty() {
                        Some(rest)
                    } else {
                        i += 1;
                        args.get(i).cloned()
                    };
                    if ch == 'f' && val.as_deref() == Some("-") {
                        stdin_consumed_by_file = true;
                    }
                    break;
                }
                j += 1;
            }
            i += 1;
            continue;
        }

        positional_count += 1;
        i += 1;
    }

    if stdin_consumed_by_file {
        return false;
    }
    if has_explicit_pattern {
        positional_count == 0
    } else {
        positional_count == 1
    }
}

/// Run `rg.wasm` with WASI-aware stdin fallback and ripgrep error-exit normalization.
#[allow(clippy::too_many_arguments)]
pub async fn run_rg_wrapper(
    rg_pre: &ResolvedCommand,
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut full_args = Vec::with_capacity(3 + args.len());
    full_args.push("rg".to_string());
    full_args.push("--no-config".to_string());
    full_args.extend(args.iter().cloned());

    if rg_args_need_stdin_fallback(args) {
        let stdin_readable = stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await);
        if stdin_readable {
            full_args.push("-".to_string());
        }
    }

    let cap_stderr = BytePipe::new(None);
    let cap_stderr_drain = cap_stderr.clone();
    let drain_handle = tokio::spawn(async move { cap_stderr_drain.drain_all_async().await });
    let raw_code = run_child_component(
        rg_pre,
        ctx,
        &full_args,
        stdin_pipe,
        stdout_pipe,
        cap_stderr.clone(),
        extra_fds,
    )
    .await;
    cap_stderr.close_write();
    let err_bytes = drain_handle.await.unwrap_or_default();
    if !err_bytes.is_empty() {
        let _ = stderr_pipe.write_all_async(&err_bytes).await;
    }
    if raw_code == 1 && !err_bytes.is_empty() {
        2
    } else {
        raw_code
    }
}

#[cfg(test)]
mod tests {
    use super::rg_args_need_stdin_fallback;

    fn sv(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn rg_stdin_fallback_detects_zero_path_searches() {
        assert!(rg_args_need_stdin_fallback(&sv(&["^keep:"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["-i", "-n", "-C", "2", "foo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["-e", "foo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["-ie", "foo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["-efoo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["--regexp=foo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["--", "-foo"])));
        assert!(rg_args_need_stdin_fallback(&sv(&["-t", "py", "--glob", "*.py", "def"])));
    }

    #[test]
    fn rg_stdin_fallback_skips_explicit_paths_and_non_search_modes() {
        assert!(!rg_args_need_stdin_fallback(&sv(&[])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["foo", "src/"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["foo", "-"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["-e", "foo", "bar.txt"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--", "-foo", "bar.txt"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["-f", "-"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--file=-"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--file", "-"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--files"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--type-list"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["-V"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--version"])));
        assert!(!rg_args_need_stdin_fallback(&sv(&["--help"])));
    }
}
