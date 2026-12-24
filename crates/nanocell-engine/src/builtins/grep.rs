use std::collections::{BTreeMap, HashSet, VecDeque};

use lexopt::prelude::*;
use nanocell_vfs::FileType;
use regex::bytes::{Regex, RegexBuilder};

use crate::builtins::{
    BuiltinErr, BuiltinResult, VfsChunkReader, drain_stdin_once, finish_builtin_result, lexopt_os,
    lexopt_str, resolve_path, try_read_pipe_source,
};
use super::fs::{glob_match_single as glob_match, join_child_path, read_sorted_dir};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PatternMode {
    #[default]
    Basic,
    Extended,
    Fixed,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum DirAction {
    #[default]
    Read,
    Recurse,
    Skip,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum BinaryMode {
    #[default]
    Binary,
    Text,
    WithoutMatch,
}

#[derive(Default)]
struct GrepOptions {
    mode: PatternMode,
    ignore_case: bool,
    invert_match: bool,
    word_regexp: bool,
    line_regexp: bool,
    count_only: bool,
    files_with_matches: bool,
    files_without_match: bool,
    quiet: bool,
    line_number: bool,
    byte_offset: bool,
    only_matching: bool,
    with_filename: Option<bool>,
    max_count: Option<usize>,
    after_context: usize,
    before_context: usize,
    no_group_separator: bool,
    no_messages: bool,
    null_after_filename: bool,
    label: Option<String>,
    binary_mode: BinaryMode,
    dir_action: DirAction,
    dereference_recursive: bool,
    includes: Vec<String>,
    excludes: Vec<String>,
    exclude_dirs: Vec<String>,
    patterns: Vec<String>,
    pattern_files: Vec<String>,
    operands: Vec<String>,
    show_help: bool,
    show_version: bool,
}

fn parse_grep_options(args: &[String]) -> Result<GrepOptions, BuiltinErr> {
    let mut opts = GrepOptions::default();
    let mut parser = lexopt::Parser::from_args(args.iter());
    let mut positionals: Vec<String> = Vec::new();
    let mut has_explicit_pattern = false;

    let next_usize = |p: &mut lexopt::Parser, err_msg: &str| -> Result<usize, BuiltinErr> {
        lexopt_str(p)?
            .parse::<usize>()
            .map_err(|_| BuiltinErr::code(2, err_msg))
    };

    while let Some(arg) = parser.next().map_err(|e| BuiltinErr::code(2, e.to_string()))? {
        match arg {
            Short('E') | Long("extended-regexp") => opts.mode = PatternMode::Extended,
            Short('G') | Long("basic-regexp") => opts.mode = PatternMode::Basic,
            Short('F') | Long("fixed-strings") => opts.mode = PatternMode::Fixed,
            Short('P') | Long("perl-regexp") => opts.mode = PatternMode::Extended,
            Short('e') | Long("regexp") => {
                let pat = lexopt_str(&mut parser).map_err(|e| e.with_code(2))?;
                has_explicit_pattern = true;
                opts.patterns.extend(pat.split('\n').map(str::to_string));
            }
            Short('f') | Long("file") => {
                let file = lexopt_str(&mut parser).map_err(|e| e.with_code(2))?;
                has_explicit_pattern = true;
                opts.pattern_files.push(file);
            }
            Short('i') | Long("ignore-case") => opts.ignore_case = true,
            Short('v') | Long("invert-match") => opts.invert_match = true,
            Short('w') | Long("word-regexp") => opts.word_regexp = true,
            Short('x') | Long("line-regexp") => opts.line_regexp = true,
            Short('c') | Long("count") => opts.count_only = true,
            Short('l') | Long("files-with-matches") => opts.files_with_matches = true,
            Short('L') | Long("files-without-match") => opts.files_without_match = true,
            Short('q') | Long("quiet") | Long("silent") => opts.quiet = true,
            Short('n') | Long("line-number") => opts.line_number = true,
            Short('b') | Long("byte-offset") => opts.byte_offset = true,
            Short('o') | Long("only-matching") => opts.only_matching = true,
            Short('H') | Long("with-filename") => opts.with_filename = Some(true),
            Short('h') | Long("no-filename") => opts.with_filename = Some(false),
            Short('s') | Long("no-messages") => opts.no_messages = true,
            Short('Z') | Long("null") => opts.null_after_filename = true,
            Short('a') | Long("text") => opts.binary_mode = BinaryMode::Text,
            Short('I') => opts.binary_mode = BinaryMode::WithoutMatch,
            Long("binary-files") => match lexopt_str(&mut parser).map_err(|e| e.with_code(2))?.as_str() {
                "binary" => opts.binary_mode = BinaryMode::Binary,
                "text" => opts.binary_mode = BinaryMode::Text,
                "without-match" => opts.binary_mode = BinaryMode::WithoutMatch,
                other => return Err(BuiltinErr::code(2, format!("unknown binary-files type '{other}'"))),
            },
            Short('m') | Long("max-count") => {
                opts.max_count = Some(next_usize(&mut parser, "invalid max count")?);
            }
            Short('A') | Long("after-context") => {
                opts.after_context = next_usize(&mut parser, "invalid context length argument")?;
            }
            Short('B') | Long("before-context") => {
                opts.before_context = next_usize(&mut parser, "invalid context length argument")?;
            }
            Short('C') | Long("context") => {
                let n = next_usize(&mut parser, "invalid context length argument")?;
                opts.before_context = n;
                opts.after_context = n;
            }
            Long("no-group-separator") => opts.no_group_separator = true,
            Long("color") | Long("colour") => {
                let _ = parser.optional_value();
            }
            Long("label") => {
                opts.label = Some(lexopt_str(&mut parser).map_err(|e| e.with_code(2))?);
            }
            Short('r') | Long("recursive") => {
                opts.dir_action = DirAction::Recurse;
                opts.dereference_recursive = false;
            }
            Short('R') | Long("dereference-recursive") => {
                opts.dir_action = DirAction::Recurse;
                opts.dereference_recursive = true;
            }
            Short('d') | Long("directories") => {
                match lexopt_str(&mut parser).map_err(|e| e.with_code(2))?.as_str() {
                    "read" => opts.dir_action = DirAction::Read,
                    "recurse" => opts.dir_action = DirAction::Recurse,
                    "skip" => opts.dir_action = DirAction::Skip,
                    other => {
                        return Err(BuiltinErr::code(
                            2,
                            format!("unknown directories method '{other}'"),
                        ));
                    }
                }
            }
            Long("include") => opts.includes.push(lexopt_str(&mut parser).map_err(|e| e.with_code(2))?),
            Long("exclude") => opts.excludes.push(lexopt_str(&mut parser).map_err(|e| e.with_code(2))?),
            Long("exclude-dir") => {
                opts.exclude_dirs
                    .push(lexopt_str(&mut parser).map_err(|e| e.with_code(2))?);
            }
            Long("line-buffered") => {}
            Short('V') | Long("version") => {
                opts.show_version = true;
                return Ok(opts);
            }
            Long("help") => {
                opts.show_help = true;
                return Ok(opts);
            }
            Value(val) => positionals.push(lexopt_os(val).map_err(|e| e.with_code(2))?),
            other => return Err(BuiltinErr::code(2, other.unexpected().to_string())),
        }
    }

    if !has_explicit_pattern {
        if positionals.is_empty() {
            return Err(BuiltinErr::code(2, "missing search pattern"));
        }
        let first = positionals.remove(0);
        opts.patterns.extend(first.split('\n').map(str::to_string));
    }
    opts.operands = positionals;
    Ok(opts)
}

/// Convert a POSIX/GNU Basic Regular Expression (BRE) into an Extended Regular Expression (ERE)
/// compatible with Rust's `regex` crate.
fn bre_to_ere(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0;

    while i < len {
        let ch = chars[i];
        if ch == '[' {
            // Copy character class `[...]` verbatim (handling leading `^`, `]`, and `[:class:]`).
            out.push('[');
            i += 1;
            if i < len && chars[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < len && chars[i] == ']' {
                out.push(']');
                i += 1;
            }
            while i < len {
                let c = chars[i];
                if c == '[' && i + 1 < len && matches!(chars[i + 1], ':' | '.' | '=') {
                    let delim = chars[i + 1];
                    out.push('[');
                    out.push(delim);
                    i += 2;
                    while i < len {
                        if chars[i] == delim && i + 1 < len && chars[i + 1] == ']' {
                            out.push(delim);
                            out.push(']');
                            i += 2;
                            break;
                        }
                        out.push(chars[i]);
                        i += 1;
                    }
                    continue;
                }
                out.push(c);
                i += 1;
                if c == ']' {
                    break;
                }
            }
            continue;
        }

        if ch == '\\' && i + 1 < len {
            let next = chars[i + 1];
            match next {
                '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                    out.push(next);
                }
                _ => {
                    out.push('\\');
                    out.push(next);
                }
            }
            i += 2;
            continue;
        }

        match ch {
            '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
        i += 1;
    }

    out
}

fn compile_patterns(opts: &GrepOptions) -> Result<Option<Regex>, BuiltinErr> {
    if opts.patterns.is_empty() {
        // Empty `-f` pattern file matches nothing.
        return Ok(None);
    }

    let mut parts = Vec::with_capacity(opts.patterns.len());
    for raw in &opts.patterns {
        let mut expr = match opts.mode {
            PatternMode::Fixed => regex::escape(raw),
            PatternMode::Basic => bre_to_ere(raw),
            PatternMode::Extended => raw.clone(),
        };
        if opts.line_regexp {
            expr = format!("^(?:{expr})$");
        }
        parts.push(format!("(?:{expr})"));
    }

    let combined = parts.join("|");
    let re = RegexBuilder::new(&combined)
        .case_insensitive(opts.ignore_case)
        .unicode(true)
        .build()
        .map_err(|e| BuiltinErr::code(2, format!("invalid pattern: {e}")))?;
    Ok(Some(re))
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_word_matches(re: &Regex, line: &[u8]) -> Vec<(usize, usize)> {
    let mut matches = Vec::new();
    let mut pos = 0;
    while pos <= line.len() {
        let Some(m) = re.find_at(line, pos) else {
            break;
        };
        let left_ok = m.start() == 0 || !is_word_byte(line[m.start() - 1]);
        let right_ok = m.end() == line.len() || !is_word_byte(line[m.end()]);
        if left_ok && right_ok {
            matches.push((m.start(), m.end()));
            pos = if m.end() > m.start() {
                m.end()
            } else {
                m.end() + 1
            };
        } else {
            pos = m.start() + 1;
        }
    }
    matches
}

fn line_matches(re: Option<&Regex>, line: &[u8], opts: &GrepOptions) -> bool {
    let raw_match = match re {
        None => false,
        Some(r) => {
            if opts.word_regexp {
                !find_word_matches(r, line).is_empty()
            } else {
                r.is_match(line)
            }
        }
    };
    if opts.invert_match {
        !raw_match
    } else {
        raw_match
    }
}

fn line_only_matches(re: Option<&Regex>, line: &[u8], opts: &GrepOptions) -> Vec<(usize, usize)> {
    let Some(r) = re else {
        return Vec::new();
    };
    if opts.word_regexp {
        find_word_matches(r, line)
            .into_iter()
            .filter(|(s, e)| e > s)
            .collect()
    } else {
        r.find_iter(line)
            .filter(|m| m.end() > m.start())
            .map(|m| (m.start(), m.end()))
            .collect()
    }
}

fn matches_file_filters(basename: &str, opts: &GrepOptions) -> bool {
    if !opts.includes.is_empty() && !opts.includes.iter().any(|g| glob_match(g, basename)) {
        return false;
    }
    if opts.excludes.iter().any(|g| glob_match(g, basename)) {
        return false;
    }
    true
}

fn basename_of(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

fn write_prefix(
    out: &mut Vec<u8>,
    display_name: &str,
    show_filename: bool,
    line_no: Option<usize>,
    byte_off: Option<usize>,
    sep: u8,
    null_after_filename: bool,
) {
    if show_filename {
        out.extend_from_slice(display_name.as_bytes());
        out.push(if null_after_filename { 0 } else { sep });
    }
    if let Some(n) = line_no {
        out.extend_from_slice(n.to_string().as_bytes());
        out.push(sep);
    }
    if let Some(off) = byte_off {
        out.extend_from_slice(off.to_string().as_bytes());
        out.push(sep);
    }
}

/// Split `data` into `(byte_offset, line_without_trailing_lf)` pairs.
/// Empty input produces 0 lines; trailing `\n` does not create an extra empty line.
fn iter_lines(data: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= data.len() {
            return None;
        }
        let start = pos;
        match memchr::memchr(b'\n', &data[pos..]) {
            Some(rel) => {
                let line = &data[start..start + rel];
                pos = start + rel + 1;
                Some((start, line))
            }
            None => {
                let line = &data[start..];
                pos = data.len();
                Some((start, line))
            }
        }
    })
}

fn is_probably_binary(data: &[u8]) -> bool {
    memchr::memchr(0, &data[..data.len().min(8192)]).is_some()
}

struct SearchState {
    any_matched: bool,
    had_error: bool,
    printed_any_line: bool,
}

fn search_buffer(
    data: &[u8],
    display_name: &str,
    re: Option<&Regex>,
    opts: &GrepOptions,
    show_filename: bool,
    state: &mut SearchState,
    out: &mut Vec<u8>,
) -> bool {
    let emit_filename = |out: &mut Vec<u8>| {
        out.extend_from_slice(display_name.as_bytes());
        out.push(if opts.null_after_filename { 0 } else { b'\n' });
    };
    let emit_count = |out: &mut Vec<u8>, n: usize| {
        write_prefix(
            out,
            display_name,
            show_filename,
            None,
            None,
            b':',
            opts.null_after_filename,
        );
        out.extend_from_slice(n.to_string().as_bytes());
        out.push(b'\n');
    };
    let emit_line = |out: &mut Vec<u8>,
                     state: &mut SearchState,
                     line_no: usize,
                     byte_off: usize,
                     sep: u8,
                     content: &[u8]| {
        write_prefix(
            out,
            display_name,
            show_filename,
            opts.line_number.then_some(line_no),
            opts.byte_offset.then_some(byte_off),
            sep,
            opts.null_after_filename,
        );
        out.extend_from_slice(content);
        out.push(b'\n');
        state.printed_any_line = true;
    };

    let binary = opts.max_count != Some(0)
        && opts.binary_mode != BinaryMode::Text
        && is_probably_binary(data);
    if opts.max_count == Some(0) || (binary && opts.binary_mode == BinaryMode::WithoutMatch) {
        if opts.files_without_match {
            emit_filename(out);
        } else if opts.count_only {
            emit_count(out, 0);
        }
        return false;
    }

    // Fast modes: -q, -l, -L, -c
    if opts.quiet || opts.files_with_matches || opts.files_without_match || opts.count_only {
        let mut match_count: usize = 0;
        for (_, line) in iter_lines(data) {
            if line_matches(re, line, opts) {
                match_count += 1;
                if opts.quiet {
                    state.any_matched = true;
                    return true;
                }
                if opts.files_with_matches || opts.files_without_match {
                    break;
                }
                if let Some(max) = opts.max_count
                    && match_count >= max
                {
                    break;
                }
            }
        }
        if match_count > 0 {
            state.any_matched = true;
        }
        if opts.files_with_matches {
            if match_count > 0 {
                emit_filename(out);
            }
        } else if opts.files_without_match {
            if match_count == 0 {
                emit_filename(out);
            }
        } else if opts.count_only {
            emit_count(out, match_count);
        }
        return false;
    }

    // Standard output mode (with optional -o, -n, -b, -A/-B/-C, -m)
    let has_context = opts.before_context > 0 || opts.after_context > 0;
    let mut before_buf: VecDeque<(usize, usize, &[u8])> =
        VecDeque::with_capacity(opts.before_context.min(4096));
    let mut after_remaining: usize = 0;
    let mut last_printed_line: Option<usize> = None;
    let mut match_count: usize = 0;

    for (idx, (byte_off, line)) in iter_lines(data).enumerate() {
        let line_no = idx + 1;
        let is_match = line_matches(re, line, opts);

        if is_match {
            match_count += 1;
            state.any_matched = true;

            if binary {
                out.extend_from_slice(
                    format!("grep: {display_name}: binary file matches\n").as_bytes(),
                );
                state.printed_any_line = true;
                return false;
            }

            // Emit `--` separator when context is active and there is a gap from the previous group.
            if has_context && !opts.no_group_separator && state.printed_any_line {
                let first_to_print = before_buf.front().map(|(n, _, _)| *n).unwrap_or(line_no);
                let contiguous = last_printed_line.is_some_and(|prev| first_to_print <= prev + 1);
                if !contiguous {
                    out.extend_from_slice(b"--\n");
                }
            }

            // Flush buffered `-B` context lines.
            while let Some((ctx_no, ctx_off, ctx_line)) = before_buf.pop_front() {
                if last_printed_line.is_some_and(|prev| ctx_no <= prev) {
                    continue;
                }
                emit_line(out, state, ctx_no, ctx_off, b'-', ctx_line);
                last_printed_line = Some(ctx_no);
            }

            if opts.only_matching && !opts.invert_match {
                for (ms, me) in line_only_matches(re, line, opts) {
                    emit_line(out, state, line_no, byte_off + ms, b':', &line[ms..me]);
                }
            } else {
                emit_line(out, state, line_no, byte_off, b':', line);
            }

            last_printed_line = Some(line_no);
            after_remaining = opts.after_context;

            if let Some(max) = opts.max_count
                && match_count >= max
            {
                break;
            }
        } else if after_remaining > 0 {
            after_remaining -= 1;
            emit_line(out, state, line_no, byte_off, b'-', line);
            last_printed_line = Some(line_no);
        } else if opts.before_context > 0 {
            if before_buf.len() == opts.before_context {
                before_buf.pop_front();
            }
            before_buf.push_back((line_no, byte_off, line));
        }
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamSearchOutcome {
    Continue,
    QuitZero,
    BrokenPipe,
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
async fn search_vfs_file(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_name: &str,
    re: Option<&Regex>,
    opts: &GrepOptions,
    show_filename: bool,
    state: &mut SearchState,
    out_buf: &mut Vec<u8>,
    err_buf: &mut Vec<u8>,
    stdout_pipe: &BytePipe,
) -> StreamSearchOutcome {
    let mut reader = match VfsChunkReader::open(ctx, vfs_path, 0, None) {
        Ok(r) => r,
        Err(e) => {
            state.had_error = true;
            if !opts.no_messages {
                err_buf
                    .extend_from_slice(format!("grep: {display_name}: {}\n", e.message).as_bytes());
            }
            return StreamSearchOutcome::Continue;
        }
    };

    let emit_filename = |out: &mut Vec<u8>| {
        out.extend_from_slice(display_name.as_bytes());
        out.push(if opts.null_after_filename { 0 } else { b'\n' });
    };
    let emit_count = |out: &mut Vec<u8>, count: usize| {
        write_prefix(
            out,
            display_name,
            show_filename,
            None,
            None,
            b':',
            opts.null_after_filename,
        );
        out.extend_from_slice(count.to_string().as_bytes());
        out.push(b'\n');
    };
    let emit_line = |out: &mut Vec<u8>,
                     state: &mut SearchState,
                     line_no: usize,
                     byte_off: usize,
                     sep: u8,
                     content: &[u8]| {
        write_prefix(
            out,
            display_name,
            show_filename,
            opts.line_number.then_some(line_no),
            opts.byte_offset.then_some(byte_off),
            sep,
            opts.null_after_filename,
        );
        out.extend_from_slice(content);
        out.push(b'\n');
        state.printed_any_line = true;
    };

    let mut buf = [0u8; 64 * 1024];
    let first_n = match reader.read_chunk(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            state.had_error = true;
            if !opts.no_messages {
                err_buf
                    .extend_from_slice(format!("grep: {display_name}: {}\n", e.message).as_bytes());
            }
            return StreamSearchOutcome::Continue;
        }
    };

    let binary = opts.max_count != Some(0)
        && opts.binary_mode != BinaryMode::Text
        && is_probably_binary(&buf[..first_n]);
    if opts.max_count == Some(0) || (binary && opts.binary_mode == BinaryMode::WithoutMatch) {
        if opts.files_without_match {
            emit_filename(out_buf);
        } else if opts.count_only {
            emit_count(out_buf, 0);
        }
        return StreamSearchOutcome::Continue;
    }

    let fast_mode =
        opts.quiet || opts.files_with_matches || opts.files_without_match || opts.count_only;
    let has_context = !fast_mode && (opts.before_context > 0 || opts.after_context > 0);
    let mut before_buf: VecDeque<(usize, usize, Vec<u8>)> = if !fast_mode && opts.before_context > 0
    {
        VecDeque::with_capacity(opts.before_context.min(4096))
    } else {
        VecDeque::new()
    };
    let mut after_remaining: usize = 0;
    let mut last_printed_line: Option<usize> = None;
    let mut match_count: usize = 0;
    let mut line_no: usize = 0;
    let mut byte_off: usize = 0;
    let mut pending: Vec<u8> = Vec::new();
    let mut first_chunk = Some(first_n);
    let mut stop_file = false;

    loop {
        if ctx.is_cancelled() {
            return StreamSearchOutcome::Cancelled;
        }
        if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
            return StreamSearchOutcome::BrokenPipe;
        }
        let n = match first_chunk.take() {
            Some(n) => n,
            None => match reader.read_chunk(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    state.had_error = true;
                    if !opts.no_messages {
                        err_buf.extend_from_slice(
                            format!("grep: {display_name}: {}\n", e.message).as_bytes(),
                        );
                    }
                    return StreamSearchOutcome::Continue;
                }
            },
        };
        if n > 0 {
            pending.extend_from_slice(&buf[..n]);
        }

        let mut consumed = 0usize;
        while let Some(rel) = memchr::memchr(b'\n', &pending[consumed..]) {
            let line = &pending[consumed..consumed + rel];
            let line_byte_off = byte_off;
            line_no += 1;
            byte_off += rel + 1;
            consumed += rel + 1;

            if fast_mode {
                if line_matches(re, line, opts) {
                    match_count += 1;
                    if opts.quiet {
                        state.any_matched = true;
                        return StreamSearchOutcome::QuitZero;
                    }
                    if opts.files_with_matches || opts.files_without_match {
                        stop_file = true;
                        break;
                    }
                    if let Some(max) = opts.max_count
                        && match_count >= max
                    {
                        stop_file = true;
                        break;
                    }
                }
            } else {
                let is_match = line_matches(re, line, opts);
                if is_match {
                    match_count += 1;
                    state.any_matched = true;
                    if binary {
                        out_buf.extend_from_slice(
                            format!("grep: {display_name}: binary file matches\n").as_bytes(),
                        );
                        state.printed_any_line = true;
                        stop_file = true;
                        break;
                    }
                    if has_context && !opts.no_group_separator && state.printed_any_line {
                        let first_to_print =
                            before_buf.front().map(|(ln, _, _)| *ln).unwrap_or(line_no);
                        let contiguous =
                            last_printed_line.is_some_and(|prev| first_to_print <= prev + 1);
                        if !contiguous {
                            out_buf.extend_from_slice(b"--\n");
                        }
                    }
                    while let Some((ctx_no, ctx_off, ctx_line)) = before_buf.pop_front() {
                        if last_printed_line.is_some_and(|prev| ctx_no <= prev) {
                            continue;
                        }
                        emit_line(out_buf, state, ctx_no, ctx_off, b'-', &ctx_line);
                        last_printed_line = Some(ctx_no);
                    }
                    if opts.only_matching && !opts.invert_match {
                        for (ms, me) in line_only_matches(re, line, opts) {
                            emit_line(
                                out_buf,
                                state,
                                line_no,
                                line_byte_off + ms,
                                b':',
                                &line[ms..me],
                            );
                        }
                    } else {
                        emit_line(out_buf, state, line_no, line_byte_off, b':', line);
                    }
                    last_printed_line = Some(line_no);
                    after_remaining = opts.after_context;
                    if let Some(max) = opts.max_count
                        && match_count >= max
                    {
                        stop_file = true;
                        break;
                    }
                } else if after_remaining > 0 {
                    after_remaining -= 1;
                    emit_line(out_buf, state, line_no, line_byte_off, b'-', line);
                    last_printed_line = Some(line_no);
                } else if opts.before_context > 0 {
                    if before_buf.len() == opts.before_context {
                        before_buf.pop_front();
                    }
                    before_buf.push_back((line_no, line_byte_off, line.to_vec()));
                }
            }
        }
        if consumed > 0 {
            pending.drain(..consumed);
        }
        if out_buf.len() >= 32 * 1024 {
            if !stdout_pipe.write_all_async(out_buf).await {
                out_buf.clear();
                return StreamSearchOutcome::BrokenPipe;
            }
            out_buf.clear();
        }
        if stop_file {
            break;
        }
        if n == 0 {
            if !pending.is_empty() {
                let line = &pending[..];
                let line_byte_off = byte_off;
                line_no += 1;
                if fast_mode {
                    if line_matches(re, line, opts) {
                        match_count += 1;
                        if opts.quiet {
                            state.any_matched = true;
                            return StreamSearchOutcome::QuitZero;
                        }
                    }
                } else {
                    let is_match = line_matches(re, line, opts);
                    if is_match {
                        state.any_matched = true;
                        if binary {
                            out_buf.extend_from_slice(
                                format!("grep: {display_name}: binary file matches\n").as_bytes(),
                            );
                            state.printed_any_line = true;
                        } else {
                            if has_context && !opts.no_group_separator && state.printed_any_line {
                                let first_to_print =
                                    before_buf.front().map(|(ln, _, _)| *ln).unwrap_or(line_no);
                                let contiguous = last_printed_line
                                    .is_some_and(|prev| first_to_print <= prev + 1);
                                if !contiguous {
                                    out_buf.extend_from_slice(b"--\n");
                                }
                            }
                            while let Some((ctx_no, ctx_off, ctx_line)) = before_buf.pop_front() {
                                if last_printed_line.is_some_and(|prev| ctx_no <= prev) {
                                    continue;
                                }
                                emit_line(out_buf, state, ctx_no, ctx_off, b'-', &ctx_line);
                                last_printed_line = Some(ctx_no);
                            }
                            if opts.only_matching && !opts.invert_match {
                                for (ms, me) in line_only_matches(re, line, opts) {
                                    emit_line(
                                        out_buf,
                                        state,
                                        line_no,
                                        line_byte_off + ms,
                                        b':',
                                        &line[ms..me],
                                    );
                                }
                            } else {
                                emit_line(out_buf, state, line_no, line_byte_off, b':', line);
                            }
                        }
                    } else if after_remaining > 0 {
                        emit_line(out_buf, state, line_no, line_byte_off, b'-', line);
                    }
                }
            }
            break;
        }
    }

    if fast_mode {
        if match_count > 0 {
            state.any_matched = true;
        }
        if opts.files_with_matches {
            if match_count > 0 {
                emit_filename(out_buf);
            }
        } else if opts.files_without_match {
            if match_count == 0 {
                emit_filename(out_buf);
            }
        } else if opts.count_only {
            emit_count(out_buf, match_count);
        }
    }
    StreamSearchOutcome::Continue
}

/// Engine-native GNU-compatible `grep` running directly on the VFS (0 Wasm instantiation overhead).
#[allow(clippy::too_many_arguments)]
pub async fn run_grep_builtin(
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let res = run_grep_inner(
        ctx,
        args,
        has_stdin,
        stdin_was_spliced,
        &stdin_pipe,
        &stdout_pipe,
        &stderr_pipe,
        &extra_fds,
    )
    .await;
    finish_builtin_result("grep", res, &stderr_pipe).await
}

#[allow(clippy::too_many_arguments)]
async fn run_grep_inner(
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
    extra_fds: &BTreeMap<u32, (BytePipe, bool)>,
) -> BuiltinResult {
    let mut opts = parse_grep_options(args)?;

    if opts.show_version {
        let _ = stdout_pipe
            .write_all_async(b"grep (nanocell native builtin) 1.0\n")
            .await;
        return Ok(0);
    }
    if opts.show_help {
        let _ = stdout_pipe
            .write_all_async(b"Usage: grep [OPTION]... PATTERNS [FILE]...\n")
            .await;
        return Ok(0);
    }

    // Track whether stdin has already been drained (e.g. by `-f -` or an earlier `-` operand).
    let mut stdin_consumed = false;

    // Load `-f FILE` pattern files.
    let pattern_files = std::mem::take(&mut opts.pattern_files);
    for pf in pattern_files {
        let bytes = if let Some(b) = try_read_pipe_source(
            &ctx.cwd,
            &pf,
            stdin_pipe,
            &mut stdin_consumed,
            Some(extra_fds),
        )
        .await
        {
            b
        } else {
            let full = resolve_path(&ctx.cwd, &pf);
            crate::lock_vfs(&ctx.vfs)
                .and_then(|mut g| g.read_file(&full))
                .map_err(|e| {
                    if opts.no_messages {
                        BuiltinErr::raw(2, "")
                    } else {
                        BuiltinErr::code(2, format!("{pf}: {}", e.message))
                    }
                })?
        };
        let text = String::from_utf8_lossy(&bytes);
        let trimmed = text.strip_suffix('\n').unwrap_or(&text);
        if !trimmed.is_empty() || text == "\n" {
            for line in trimmed.split('\n') {
                opts.patterns
                    .push(line.strip_suffix('\r').unwrap_or(line).to_string());
            }
        }
    }

    let regex = compile_patterns(&opts)?;

    // Resolve default operand when none supplied.
    if opts.operands.is_empty() {
        if opts.dir_action == DirAction::Recurse {
            let stdin_readable = !stdin_consumed
                && (stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await));
            opts.operands
                .push(if stdin_readable { "-" } else { "." }.to_string());
        } else {
            opts.operands.push("-".to_string());
        }
    }

    let show_filename = opts.with_filename.unwrap_or_else(|| {
        opts.operands.len() > 1
            || (opts.dir_action == DirAction::Recurse
                && opts.operands.first().map(String::as_str) != Some("-"))
    });
    let stdin_label = opts.label.as_deref().unwrap_or("(standard input)");

    let mut state = SearchState {
        any_matched: false,
        had_error: false,
        printed_any_line: false,
    };
    let mut out_buf: Vec<u8> = Vec::new();
    let mut err_buf: Vec<u8> = Vec::new();

    for op in &opts.operands {
        if ctx.is_cancelled() {
            return Ok(if ctx.abort_flag.load(std::sync::atomic::Ordering::Relaxed) {
                130
            } else {
                124
            });
        }
        if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
            return Ok(141);
        }

        if op == "-" {
            if !stdin_consumed
                && opts.before_context == 0
                && opts.after_context == 0
                && !opts.files_without_match
                && !opts.count_only
                && opts.binary_mode != BinaryMode::WithoutMatch
            {
                stdin_consumed = true;
                let mut buf = [0u8; 64 * 1024];
                let mut pending: Vec<u8> = Vec::new();
                let mut line_no = 0usize;
                let mut byte_off = 0usize;
                let mut match_count = 0usize;
                let mut broken_pipe = false;
                loop {
                    if ctx.is_cancelled() {
                        return Ok(if ctx.abort_flag.load(std::sync::atomic::Ordering::Relaxed) {
                            130
                        } else {
                            124
                        });
                    }
                    if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                        broken_pipe = true;
                        break;
                    }
                    let res =
                        std::future::poll_fn(|cx| stdin_pipe.poll_read_slice(cx, &mut buf)).await;
                    let n = match res {
                        Ok(0) | Err(_) => 0,
                        Ok(n) => n,
                    };
                    if n > 0 {
                        pending.extend_from_slice(&buf[..n]);
                    }
                    let mut consumed = 0usize;
                    while let Some(rel) = memchr::memchr(b'\n', &pending[consumed..]) {
                        let line = &pending[consumed..consumed + rel];
                        let line_byte_off = byte_off;
                        line_no += 1;
                        byte_off += rel + 1;
                        consumed += rel + 1;

                        if opts.max_count == Some(0) {
                            continue;
                        }
                        if line_matches(regex.as_ref(), line, &opts) {
                            match_count += 1;
                            state.any_matched = true;
                            if opts.quiet {
                                return Ok(0);
                            }
                            if opts.files_with_matches {
                                out_buf.extend_from_slice(stdin_label.as_bytes());
                                out_buf.push(if opts.null_after_filename { 0 } else { b'\n' });
                                let _ = stdout_pipe.write_all_async(&out_buf).await;
                                out_buf.clear();
                                return Ok(0);
                            }
                            if opts.only_matching && !opts.invert_match {
                                for (ms, me) in line_only_matches(regex.as_ref(), line, &opts) {
                                    write_prefix(
                                        &mut out_buf,
                                        stdin_label,
                                        show_filename,
                                        opts.line_number.then_some(line_no),
                                        opts.byte_offset.then_some(line_byte_off + ms),
                                        b':',
                                        opts.null_after_filename,
                                    );
                                    out_buf.extend_from_slice(&line[ms..me]);
                                    out_buf.push(b'\n');
                                }
                            } else {
                                write_prefix(
                                    &mut out_buf,
                                    stdin_label,
                                    show_filename,
                                    opts.line_number.then_some(line_no),
                                    opts.byte_offset.then_some(line_byte_off),
                                    b':',
                                    opts.null_after_filename,
                                );
                                out_buf.extend_from_slice(line);
                                out_buf.push(b'\n');
                            }
                            state.printed_any_line = true;
                            if let Some(max) = opts.max_count
                                && match_count >= max
                            {
                                break;
                            }
                        }
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                    if !out_buf.is_empty() {
                        if !stdout_pipe.write_all_async(&out_buf).await {
                            broken_pipe = true;
                            out_buf.clear();
                            break;
                        }
                        out_buf.clear();
                    }
                    if let Some(max) = opts.max_count
                        && match_count >= max
                    {
                        break;
                    }
                    if n == 0 {
                        if !pending.is_empty() && opts.max_count != Some(0) {
                            line_no += 1;
                            if line_matches(regex.as_ref(), &pending, &opts) {
                                state.any_matched = true;
                                if opts.quiet {
                                    return Ok(0);
                                }
                                if opts.files_with_matches {
                                    out_buf.extend_from_slice(stdin_label.as_bytes());
                                    out_buf.push(if opts.null_after_filename { 0 } else { b'\n' });
                                } else if opts.only_matching && !opts.invert_match {
                                    for (ms, me) in
                                        line_only_matches(regex.as_ref(), &pending, &opts)
                                    {
                                        write_prefix(
                                            &mut out_buf,
                                            stdin_label,
                                            show_filename,
                                            opts.line_number.then_some(line_no),
                                            opts.byte_offset.then_some(byte_off + ms),
                                            b':',
                                            opts.null_after_filename,
                                        );
                                        out_buf.extend_from_slice(&pending[ms..me]);
                                        out_buf.push(b'\n');
                                    }
                                } else {
                                    write_prefix(
                                        &mut out_buf,
                                        stdin_label,
                                        show_filename,
                                        opts.line_number.then_some(line_no),
                                        opts.byte_offset.then_some(byte_off),
                                        b':',
                                        opts.null_after_filename,
                                    );
                                    out_buf.extend_from_slice(&pending);
                                    out_buf.push(b'\n');
                                }
                                state.printed_any_line = true;
                            }
                        }
                        break;
                    }
                }
                if broken_pipe {
                    return Ok(141);
                }
                continue;
            }
            let data = drain_stdin_once(stdin_pipe, &mut stdin_consumed).await;
            if search_buffer(
                &data,
                stdin_label,
                regex.as_ref(),
                &opts,
                show_filename,
                &mut state,
                &mut out_buf,
            ) {
                return Ok(0);
            }
            continue;
        }

        if let Some(data) = try_read_pipe_source(
            &ctx.cwd,
            op,
            stdin_pipe,
            &mut stdin_consumed,
            Some(extra_fds),
        )
        .await
        {
            if search_buffer(
                &data,
                op,
                regex.as_ref(),
                &opts,
                show_filename,
                &mut state,
                &mut out_buf,
            ) {
                return Ok(0);
            }
            continue;
        }

        let full = resolve_path(&ctx.cwd, op);
        let stat_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.stat(&full));
        match stat_res {
            Err(e) => {
                state.had_error = true;
                if !opts.no_messages {
                    err_buf.extend_from_slice(format!("grep: {op}: {}\n", e.message).as_bytes());
                }
            }
            Ok(st) if st.file_type == FileType::Dir => match opts.dir_action {
                DirAction::Skip => {}
                DirAction::Read => {
                    state.had_error = true;
                    if !opts.no_messages {
                        err_buf
                            .extend_from_slice(format!("grep: {op}: Is a directory\n").as_bytes());
                    }
                }
                DirAction::Recurse => {
                    let mut visited_dirs: HashSet<String> = HashSet::new();
                    let mut stack: Vec<(String, String)> = vec![(full, op.clone())];
                    while let Some((dir_vfs, dir_disp)) = stack.pop() {
                        if ctx.is_cancelled() {
                            return Ok(if ctx.abort_flag.load(std::sync::atomic::Ordering::Relaxed) {
                                130
                            } else {
                                124
                            });
                        }
                        let visit_key = if opts.dereference_recursive {
                            crate::lock_vfs(&ctx.vfs)
                                .and_then(|mut g| g.realpath(&dir_vfs))
                                .unwrap_or_else(|_| dir_vfs.clone())
                        } else {
                            dir_vfs.clone()
                        };
                        if !visited_dirs.insert(visit_key) {
                            continue;
                        }
                        let entries = match read_sorted_dir(ctx, &dir_vfs) {
                            Ok(e) => e,
                            Err(e) => {
                                state.had_error = true;
                                if !opts.no_messages {
                                    err_buf.extend_from_slice(
                                        format!("grep: {dir_disp}: {}\n", e.message).as_bytes(),
                                    );
                                }
                                continue;
                            }
                        };

                        // Push subdirectories in reverse so lexicographical order is preserved on LIFO stack.
                        let mut subdirs = Vec::new();
                        for entry in entries {
                            if ctx.is_cancelled() {
                                return Ok(if ctx.abort_flag.load(std::sync::atomic::Ordering::Relaxed) {
                                    130
                                } else {
                                    124
                                });
                            }
                            let child_vfs = join_child_path(&dir_vfs, &entry.name);
                            let child_disp = join_child_path(&dir_disp, &entry.name);
                            let ftype = if entry.file_type == FileType::Symlink {
                                if opts.dereference_recursive {
                                    crate::lock_vfs(&ctx.vfs)
                                        .and_then(|mut g| g.stat(&child_vfs))
                                        .map(|s| s.file_type)
                                        .unwrap_or(FileType::Symlink)
                                } else {
                                    // `-r` does not follow symlinked directories, but follows symlinked files.
                                    match crate::lock_vfs(&ctx.vfs)
                                        .and_then(|mut g| g.stat(&child_vfs))
                                    {
                                        Ok(s) if s.file_type == FileType::File => FileType::File,
                                        _ => continue,
                                    }
                                }
                            } else {
                                entry.file_type
                            };

                            if ftype == FileType::Dir {
                                if opts
                                    .exclude_dirs
                                    .iter()
                                    .any(|g| glob_match(g, &entry.name))
                                {
                                    continue;
                                }
                                subdirs.push((child_vfs, child_disp));
                            } else if ftype == FileType::File
                                && matches_file_filters(&entry.name, &opts)
                            {
                                match search_vfs_file(
                                    ctx,
                                    &child_vfs,
                                    &child_disp,
                                    regex.as_ref(),
                                    &opts,
                                    show_filename,
                                    &mut state,
                                    &mut out_buf,
                                    &mut err_buf,
                                    stdout_pipe,
                                )
                                .await
                                {
                                    StreamSearchOutcome::QuitZero => return Ok(0),
                                    StreamSearchOutcome::BrokenPipe => return Ok(141),
                                    StreamSearchOutcome::Cancelled => {
                                        return Ok(if ctx
                                            .abort_flag
                                            .load(std::sync::atomic::Ordering::Relaxed)
                                        {
                                            130
                                        } else {
                                            124
                                        });
                                    }
                                    StreamSearchOutcome::Continue => {}
                                }
                                if !out_buf.is_empty() {
                                    if !stdout_pipe.write_all_async(&out_buf).await {
                                        return Ok(141);
                                    }
                                    out_buf.clear();
                                }
                            }
                        }
                        for sub in subdirs.into_iter().rev() {
                            stack.push(sub);
                        }
                    }
                }
            },
            Ok(_) => {
                if (!opts.includes.is_empty() || !opts.excludes.is_empty())
                    && !matches_file_filters(basename_of(op), &opts)
                {
                    continue;
                }
                match search_vfs_file(
                    ctx,
                    &full,
                    op,
                    regex.as_ref(),
                    &opts,
                    show_filename,
                    &mut state,
                    &mut out_buf,
                    &mut err_buf,
                    stdout_pipe,
                )
                .await
                {
                    StreamSearchOutcome::QuitZero => return Ok(0),
                    StreamSearchOutcome::BrokenPipe => return Ok(141),
                    StreamSearchOutcome::Cancelled => {
                        return Ok(if ctx.abort_flag.load(std::sync::atomic::Ordering::Relaxed) {
                            130
                        } else {
                            124
                        });
                    }
                    StreamSearchOutcome::Continue => {}
                }
                if !out_buf.is_empty() {
                    if !stdout_pipe.write_all_async(&out_buf).await {
                        return Ok(141);
                    }
                    out_buf.clear();
                }
            }
        }
    }

    if !out_buf.is_empty() {
        let _ = stdout_pipe.write_all_async(&out_buf).await;
    }
    if !err_buf.is_empty() {
        let _ = stderr_pipe.write_all_async(&err_buf).await;
    }

    Ok(if state.had_error {
        2
    } else if state.any_matched {
        0
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bre_to_ere_handles_gnu_bre_escapes_and_char_classes() {
        assert_eq!(bre_to_ere(r"foo\|bar"), "foo|bar");
        assert_eq!(bre_to_ere(r"\(ab\)\+"), "(ab)+");
        assert_eq!(bre_to_ere(r"a\{1,3\}"), "a{1,3}");
        assert_eq!(bre_to_ere("a(b)+c?d|e"), r"a\(b\)\+c\?d\|e");
        assert_eq!(bre_to_ere(r"^[[:alpha:]_]+$"), r"^[[:alpha:]_]\+$");
        assert_eq!(bre_to_ere(r"[a|b+c(d)]"), r"[a|b+c(d)]");
    }

    #[test]
    fn glob_match_supports_wildcards_and_classes() {
        assert!(glob_match("*.rs", "main.rs"));
        assert!(!glob_match("*.rs", "main.ts"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("file[0-9].txt", "file3.txt"));
        assert!(!glob_match("file[!0-9].txt", "file3.txt"));
        assert!(glob_match("node_modules", "node_modules"));
    }

    #[test]
    fn search_buffer_supports_context_word_and_only_matching() {
        let data = b"one\ntwo foo bar\nthree\nfour\nfive foobar\nsix foo\n";
        let args: Vec<String> = ["-n", "-w", "-C", "1", "foo"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts = parse_grep_options(&args).unwrap();
        let re = compile_patterns(&opts).unwrap();
        let mut state = SearchState {
            any_matched: false,
            had_error: false,
            printed_any_line: false,
        };
        let mut out = Vec::new();
        search_buffer(data, "f.txt", re.as_ref(), &opts, false, &mut state, &mut out);
        assert!(state.any_matched);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "1-one\n2:two foo bar\n3-three\n--\n5-five foobar\n6:six foo\n"
        );

        let args_o: Vec<String> = ["-n", "-o", "-w", "foo"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts_o = parse_grep_options(&args_o).unwrap();
        let re_o = compile_patterns(&opts_o).unwrap();
        let mut state_o = SearchState {
            any_matched: false,
            had_error: false,
            printed_any_line: false,
        };
        let mut out_o = Vec::new();
        search_buffer(data, "f.txt", re_o.as_ref(), &opts_o, false, &mut state_o, &mut out_o);
        assert_eq!(String::from_utf8(out_o).unwrap(), "2:foo\n6:foo\n");
    }
}
