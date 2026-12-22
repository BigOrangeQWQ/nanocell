use std::collections::{BTreeMap, HashSet, VecDeque};

use lexopt::prelude::*;
use nanocell_vfs::{FileType, join_path, normalize_path};
use regex::bytes::{Regex, RegexBuilder};

use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatternMode {
    Basic,
    Extended,
    Fixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirAction {
    Read,
    Recurse,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryMode {
    Binary,
    Text,
    WithoutMatch,
}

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
    label: String,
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

impl Default for GrepOptions {
    fn default() -> Self {
        Self {
            mode: PatternMode::Basic,
            ignore_case: false,
            invert_match: false,
            word_regexp: false,
            line_regexp: false,
            count_only: false,
            files_with_matches: false,
            files_without_match: false,
            quiet: false,
            line_number: false,
            byte_offset: false,
            only_matching: false,
            with_filename: None,
            max_count: None,
            after_context: 0,
            before_context: 0,
            no_group_separator: false,
            no_messages: false,
            null_after_filename: false,
            label: "(standard input)".to_string(),
            binary_mode: BinaryMode::Binary,
            dir_action: DirAction::Read,
            dereference_recursive: false,
            includes: Vec::new(),
            excludes: Vec::new(),
            exclude_dirs: Vec::new(),
            patterns: Vec::new(),
            pattern_files: Vec::new(),
            operands: Vec::new(),
            show_help: false,
            show_version: false,
        }
    }
}

fn parse_grep_options(args: &[String]) -> Result<GrepOptions, String> {
    let mut opts = GrepOptions::default();
    let mut parser = lexopt::Parser::from_args(args.iter());
    let mut positionals: Vec<String> = Vec::new();
    let mut has_explicit_pattern = false;

    while let Some(arg) = parser.next().map_err(|e| format!("grep: {e}"))? {
        match arg {
            Short('E') | Long("extended-regexp") => opts.mode = PatternMode::Extended,
            Short('G') | Long("basic-regexp") => opts.mode = PatternMode::Basic,
            Short('F') | Long("fixed-strings") => opts.mode = PatternMode::Fixed,
            Short('P') | Long("perl-regexp") => opts.mode = PatternMode::Extended,
            Short('e') | Long("regexp") => {
                let pat = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 pattern".to_string())?;
                has_explicit_pattern = true;
                opts.patterns.extend(pat.split('\n').map(str::to_string));
            }
            Short('f') | Long("file") => {
                let file = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 pattern file path".to_string())?;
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
            Long("binary-files") => {
                let val = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8".to_string())?;
                match val.as_str() {
                    "binary" => opts.binary_mode = BinaryMode::Binary,
                    "text" => opts.binary_mode = BinaryMode::Text,
                    "without-match" => opts.binary_mode = BinaryMode::WithoutMatch,
                    other => {
                        return Err(format!("grep: unknown binary-files type '{other}'"));
                    }
                }
            }
            Short('m') | Long("max-count") => {
                let n: usize = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .parse()
                    .map_err(|_| "grep: invalid max count".to_string())?;
                opts.max_count = Some(n);
            }
            Short('A') | Long("after-context") => {
                opts.after_context = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .parse()
                    .map_err(|_| "grep: invalid context length argument".to_string())?;
            }
            Short('B') | Long("before-context") => {
                opts.before_context = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .parse()
                    .map_err(|_| "grep: invalid context length argument".to_string())?;
            }
            Short('C') | Long("context") => {
                let n: usize = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .parse()
                    .map_err(|_| "grep: invalid context length argument".to_string())?;
                opts.before_context = n;
                opts.after_context = n;
            }
            Long("no-group-separator") => opts.no_group_separator = true,
            Long("color") | Long("colour") => {
                let _ = parser.optional_value();
            }
            Long("label") => {
                opts.label = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 label".to_string())?;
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
                let val = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8".to_string())?;
                match val.as_str() {
                    "read" => opts.dir_action = DirAction::Read,
                    "recurse" => opts.dir_action = DirAction::Recurse,
                    "skip" => opts.dir_action = DirAction::Skip,
                    other => return Err(format!("grep: unknown directories method '{other}'")),
                }
            }
            Long("include") => {
                let glob = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 glob".to_string())?;
                opts.includes.push(glob);
            }
            Long("exclude") => {
                let glob = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 glob".to_string())?;
                opts.excludes.push(glob);
            }
            Long("exclude-dir") => {
                let glob = parser
                    .value()
                    .map_err(|e| format!("grep: {e}"))?
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 glob".to_string())?;
                opts.exclude_dirs.push(glob);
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
            Value(val) => {
                let s = val
                    .string()
                    .map_err(|_| "grep: invalid UTF-8 operand".to_string())?;
                positionals.push(s);
            }
            other => return Err(format!("grep: {}", other.unexpected())),
        }
    }

    if !has_explicit_pattern {
        if positionals.is_empty() {
            return Err("grep: missing search pattern".to_string());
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

fn compile_patterns(opts: &GrepOptions) -> Result<Option<Regex>, String> {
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
        .map_err(|e| format!("grep: invalid pattern: {e}"))?;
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

/// Match a shell glob pattern (`*`, `?`, `[...]`) against a filename or path segment.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_pi, mut star_ti) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if t[ti] == '[' {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = matches!(p[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first_idx = i;
    while i < p.len() {
        if p[i] == ']' && i > first_idx {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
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

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

fn join_display(base: &str, child: &str) -> String {
    if base == "/" {
        format!("/{child}")
    } else {
        format!("{}/{child}", base.trim_end_matches('/'))
    }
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
        match data[pos..].iter().position(|&b| b == b'\n') {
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
    let check_len = data.len().min(8192);
    data[..check_len].contains(&0)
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
    if opts.max_count == Some(0) {
        if opts.files_without_match {
            out.extend_from_slice(display_name.as_bytes());
            out.push(if opts.null_after_filename { 0 } else { b'\n' });
        } else if opts.count_only {
            write_prefix(
                out,
                display_name,
                show_filename,
                None,
                None,
                b':',
                opts.null_after_filename,
            );
            out.extend_from_slice(b"0\n");
        }
        return false;
    }

    let binary = opts.binary_mode != BinaryMode::Text && is_probably_binary(data);
    if binary && opts.binary_mode == BinaryMode::WithoutMatch {
        if opts.files_without_match {
            out.extend_from_slice(display_name.as_bytes());
            out.push(if opts.null_after_filename { 0 } else { b'\n' });
        } else if opts.count_only {
            write_prefix(
                out,
                display_name,
                show_filename,
                None,
                None,
                b':',
                opts.null_after_filename,
            );
            out.extend_from_slice(b"0\n");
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
                out.extend_from_slice(display_name.as_bytes());
                out.push(if opts.null_after_filename { 0 } else { b'\n' });
            }
        } else if opts.files_without_match {
            if match_count == 0 {
                out.extend_from_slice(display_name.as_bytes());
                out.push(if opts.null_after_filename { 0 } else { b'\n' });
            }
        } else if opts.count_only {
            write_prefix(
                out,
                display_name,
                show_filename,
                None,
                None,
                b':',
                opts.null_after_filename,
            );
            out.extend_from_slice(match_count.to_string().as_bytes());
            out.push(b'\n');
        }
        return false;
    }

    // Standard output mode (with optional -o, -n, -b, -A/-B/-C, -m)
    let has_context = opts.before_context > 0 || opts.after_context > 0;
    let mut before_buf: VecDeque<(usize, usize, &[u8])> = VecDeque::with_capacity(opts.before_context);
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
                write_prefix(
                    out,
                    display_name,
                    show_filename,
                    opts.line_number.then_some(ctx_no),
                    opts.byte_offset.then_some(ctx_off),
                    b'-',
                    opts.null_after_filename,
                );
                out.extend_from_slice(ctx_line);
                out.push(b'\n');
                last_printed_line = Some(ctx_no);
                state.printed_any_line = true;
            }

            if opts.only_matching && !opts.invert_match {
                for (ms, me) in line_only_matches(re, line, opts) {
                    write_prefix(
                        out,
                        display_name,
                        show_filename,
                        opts.line_number.then_some(line_no),
                        opts.byte_offset.then_some(byte_off + ms),
                        b':',
                        opts.null_after_filename,
                    );
                    out.extend_from_slice(&line[ms..me]);
                    out.push(b'\n');
                    state.printed_any_line = true;
                }
            } else {
                write_prefix(
                    out,
                    display_name,
                    show_filename,
                    opts.line_number.then_some(line_no),
                    opts.byte_offset.then_some(byte_off),
                    b':',
                    opts.null_after_filename,
                );
                out.extend_from_slice(line);
                out.push(b'\n');
                state.printed_any_line = true;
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
            write_prefix(
                out,
                display_name,
                show_filename,
                opts.line_number.then_some(line_no),
                opts.byte_offset.then_some(byte_off),
                b'-',
                opts.null_after_filename,
            );
            out.extend_from_slice(line);
            out.push(b'\n');
            last_printed_line = Some(line_no);
            state.printed_any_line = true;
        } else if opts.before_context > 0 {
            if before_buf.len() == opts.before_context {
                before_buf.pop_front();
            }
            before_buf.push_back((line_no, byte_off, line));
        }
    }

    false
}

async fn drain_stdin_once(stdin_pipe: &BytePipe, consumed: &mut bool) -> Vec<u8> {
    if *consumed {
        Vec::new()
    } else {
        *consumed = true;
        stdin_pipe.drain_all_async().await
    }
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
    let mut opts = match parse_grep_options(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = stderr_pipe.write_all_async(format!("{msg}\n").as_bytes()).await;
            return 2;
        }
    };

    if opts.show_version {
        let _ = stdout_pipe
            .write_all_async(b"grep (nanocell native builtin) 1.0\n")
            .await;
        return 0;
    }
    if opts.show_help {
        let _ = stdout_pipe
            .write_all_async(b"Usage: grep [OPTION]... PATTERNS [FILE]...\n")
            .await;
        return 0;
    }

    // Track whether stdin has already been drained (e.g. by `-f -` or an earlier `-` operand).
    let mut stdin_consumed = false;

    // Load `-f FILE` pattern files.
    let pattern_files = std::mem::take(&mut opts.pattern_files);
    for pf in pattern_files {
        let bytes = if pf == "-" {
            drain_stdin_once(&stdin_pipe, &mut stdin_consumed).await
        } else {
            let full = resolve_path(&ctx.cwd, &pf);
            if let Some(rest) = full.strip_prefix("/dev/fd/")
                && let Ok(fd_num) = rest.parse::<u32>()
                && let Some((pipe, _)) = extra_fds.get(&fd_num)
            {
                pipe.drain_all_async().await
            } else {
                let read_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.read_file(&full));
                match read_res {
                    Ok(b) => b,
                    Err(e) => {
                        if !opts.no_messages {
                            let _ = stderr_pipe
                                .write_all_async(format!("grep: {pf}: {}\n", e.message).as_bytes())
                                .await;
                        }
                        return 2;
                    }
                }
            }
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

    let regex = match compile_patterns(&opts) {
        Ok(r) => r,
        Err(msg) => {
            let _ = stderr_pipe.write_all_async(format!("{msg}\n").as_bytes()).await;
            return 2;
        }
    };

    // Resolve default operand when none supplied.
    if opts.operands.is_empty() {
        if opts.dir_action == DirAction::Recurse {
            let stdin_readable =
                !stdin_consumed && (stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await));
            if stdin_readable {
                opts.operands.push("-".to_string());
            } else {
                opts.operands.push(".".to_string());
            }
        } else {
            opts.operands.push("-".to_string());
        }
    }

    let show_filename = match opts.with_filename {
        Some(v) => v,
        None => {
            opts.operands.len() > 1
                || (opts.dir_action == DirAction::Recurse
                    && opts.operands.first().map(String::as_str) != Some("-"))
        }
    };

    let mut state = SearchState {
        any_matched: false,
        had_error: false,
        printed_any_line: false,
    };
    let mut out_buf: Vec<u8> = Vec::new();
    let mut err_buf: Vec<u8> = Vec::new();

    for op in &opts.operands {
        if let Some(dl) = ctx.deadline
            && std::time::Instant::now() >= dl
        {
            return 124;
        }

        if op == "-" {
            let data = drain_stdin_once(&stdin_pipe, &mut stdin_consumed).await;
            let stop = search_buffer(
                &data,
                &opts.label,
                regex.as_ref(),
                &opts,
                show_filename,
                &mut state,
                &mut out_buf,
            );
            if stop {
                return 0;
            }
            continue;
        }

        let full = resolve_path(&ctx.cwd, op);
        if let Some(rest) = full.strip_prefix("/dev/fd/")
            && let Ok(fd_num) = rest.parse::<u32>()
            && let Some((pipe, _)) = extra_fds.get(&fd_num)
        {
            let data = pipe.drain_all_async().await;
            let stop = search_buffer(
                &data,
                op,
                regex.as_ref(),
                &opts,
                show_filename,
                &mut state,
                &mut out_buf,
            );
            if stop {
                return 0;
            }
            continue;
        }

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
                        if let Some(dl) = ctx.deadline
                            && std::time::Instant::now() >= dl
                        {
                            return 124;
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
                        let entries = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.readdir(&dir_vfs));
                        let mut entries = match entries {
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
                        entries.sort_by(|a, b| a.name.cmp(&b.name));

                        // Push subdirectories in reverse so lexicographical order is preserved on LIFO stack.
                        let mut subdirs = Vec::new();
                        for entry in entries {
                            let child_vfs = join_display(&dir_vfs, &entry.name);
                            let child_disp = join_display(&dir_disp, &entry.name);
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
                            } else if ftype == FileType::File {
                                if !matches_file_filters(&entry.name, &opts) {
                                    continue;
                                }
                                let read_res = crate::lock_vfs(&ctx.vfs)
                                    .and_then(|mut g| g.read_file(&child_vfs));
                                match read_res {
                                    Ok(data) => {
                                        let stop = search_buffer(
                                            &data,
                                            &child_disp,
                                            regex.as_ref(),
                                            &opts,
                                            show_filename,
                                            &mut state,
                                            &mut out_buf,
                                        );
                                        if stop {
                                            return 0;
                                        }
                                    }
                                    Err(e) => {
                                        state.had_error = true;
                                        if !opts.no_messages {
                                            err_buf.extend_from_slice(
                                                format!("grep: {child_disp}: {}\n", e.message)
                                                    .as_bytes(),
                                            );
                                        }
                                    }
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
                let read_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.read_file(&full));
                match read_res {
                    Ok(data) => {
                        let stop = search_buffer(
                            &data,
                            op,
                            regex.as_ref(),
                            &opts,
                            show_filename,
                            &mut state,
                            &mut out_buf,
                        );
                        if stop {
                            return 0;
                        }
                    }
                    Err(e) => {
                        state.had_error = true;
                        if !opts.no_messages {
                            err_buf.extend_from_slice(
                                format!("grep: {op}: {}\n", e.message).as_bytes(),
                            );
                        }
                    }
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

    if state.had_error {
        2
    } else if state.any_matched {
        0
    } else {
        1
    }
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
