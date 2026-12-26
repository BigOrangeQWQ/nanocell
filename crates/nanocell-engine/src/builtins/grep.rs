use std::collections::{BTreeMap, HashSet, VecDeque};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use lexopt::prelude::*;
use memchr::memmem;
use nanocell_vfs::FileType;
use regex::bytes::{Regex, RegexBuilder};

use crate::builtins::{
    BuiltinErr, BuiltinResult, VfsChunkReader, finish_builtin_result, lexopt_os, lexopt_str,
    resolve_path, try_read_pipe_source,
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

enum CompiledGrepRegex {
    /// Fast SIMD path for a single case-sensitive fixed literal without `-w`/`-x`.
    SingleLiteral {
        finder: memmem::Finder<'static>,
        pat_len: usize,
    },
    /// Exact full-line match for `-F -x` in O(|line|).
    FixedExactLines {
        exact: HashSet<Vec<u8>>,
        ignore_case: bool,
    },
    /// Multi-literal Aho-Corasick for `-F` (bypasses regex's 10 MiB DFA limit).
    MultiLiteral {
        ac: AhoCorasick,
    },
    /// Multi-literal Aho-Corasick with word-boundary filtering for `-F -w`.
    MultiLiteralWord {
        ac: AhoCorasick,
    },
    /// Full regex engine fallback for BRE/ERE and non-ASCII `-F -i`.
    Regex {
        re: Regex,
        /// Secondary `-ow` helper matching non-BOL word boundaries at offset `pos == 1`
        /// where `^` in `re` would otherwise re-match at offset 0.
        word_non_bol: Option<Regex>,
    },
}

fn compile_patterns(opts: &GrepOptions) -> Result<Option<CompiledGrepRegex>, BuiltinErr> {
    if opts.patterns.is_empty() {
        // Empty `-f` pattern file matches nothing.
        return Ok(None);
    }

    // Fast literal paths for `-F` (fixed strings): SIMD `memmem` or linear-compile `AhoCorasick`.
    if opts.mode == PatternMode::Fixed {
        let all_ascii_if_icase = !opts.ignore_case || opts.patterns.iter().all(|p| p.is_ascii());
        if all_ascii_if_icase {
            if opts.line_regexp {
                let exact: HashSet<Vec<u8>> = opts
                    .patterns
                    .iter()
                    .map(|p| {
                        if opts.ignore_case {
                            p.as_bytes().to_ascii_lowercase()
                        } else {
                            p.as_bytes().to_vec()
                        }
                    })
                    .collect();
                return Ok(Some(CompiledGrepRegex::FixedExactLines {
                    exact,
                    ignore_case: opts.ignore_case,
                }));
            }
            let all_non_empty = opts.patterns.iter().all(|p| !p.is_empty());
            if all_non_empty {
                if opts.patterns.len() == 1 && !opts.ignore_case && !opts.word_regexp {
                    let bytes = opts.patterns[0].as_bytes();
                    return Ok(Some(CompiledGrepRegex::SingleLiteral {
                        finder: memmem::Finder::new(bytes).into_owned(),
                        pat_len: bytes.len(),
                    }));
                }
                if opts.word_regexp {
                    let ac = AhoCorasickBuilder::new()
                        .ascii_case_insensitive(opts.ignore_case)
                        .match_kind(MatchKind::Standard)
                        .build(&opts.patterns)
                        .map_err(|e| BuiltinErr::code(2, format!("invalid pattern: {e}")))?;
                    return Ok(Some(CompiledGrepRegex::MultiLiteralWord { ac }));
                }
                let ac = AhoCorasickBuilder::new()
                    .ascii_case_insensitive(opts.ignore_case)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&opts.patterns)
                    .map_err(|e| BuiltinErr::code(2, format!("invalid pattern: {e}")))?;
                return Ok(Some(CompiledGrepRegex::MultiLiteral { ac }));
            }
        }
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
    let build = |pat: &str| {
        RegexBuilder::new(pat)
            .case_insensitive(opts.ignore_case)
            .unicode(true)
            .build()
            .map_err(|e| BuiltinErr::code(2, format!("invalid pattern: {e}")))
    };

    if opts.word_regexp && !opts.line_regexp {
        // Wrap with explicit non-word / line-boundary assertions so alternating patterns like
        // `grep -w 'fo|foo'` backtrack across alternatives at the same start offset instead of
        // letting a shorter prefix match fail the boundary check and skip the longer match.
        let word_pat = format!("(?:^|(?-u:[^0-9A-Za-z_]))((?:{combined}))(?:$|(?-u:[^0-9A-Za-z_]))");
        let re = build(&word_pat)?;
        let word_non_bol = if opts.only_matching {
            let non_bol_pat =
                format!("(?-u:[^0-9A-Za-z_])((?:{combined}))(?:$|(?-u:[^0-9A-Za-z_]))");
            Some(build(&non_bol_pat)?)
        } else {
            None
        };
        Ok(Some(CompiledGrepRegex::Regex { re, word_non_bol }))
    } else {
        Ok(Some(CompiledGrepRegex::Regex {
            re: build(&combined)?,
            word_non_bol: None,
        }))
    }
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn has_word_boundaries(line: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !is_word_byte(line[start - 1]);
    let right_ok = end == line.len() || !is_word_byte(line[end]);
    left_ok && right_ok
}

fn find_word_matches_regex(
    re: &Regex,
    word_non_bol: Option<&Regex>,
    line: &[u8],
) -> Vec<(usize, usize)> {
    let mut matches = Vec::new();
    let mut pos = 0usize;
    while pos <= line.len() {
        let caps = if pos == 0 {
            re.captures_at(line, 0)
        } else if is_word_byte(line[pos - 1]) {
            re.captures_at(line, pos)
        } else if pos == 1 {
            word_non_bol.unwrap_or(re).captures_at(line, 0)
        } else {
            // `pos >= 2` -> `search_from = pos - 1 >= 1`, so `^` cannot match and group 1
            // is guaranteed to start at `>= pos`.
            re.captures_at(line, pos - 1)
        };
        let Some(caps) = caps else {
            break;
        };
        let Some(m) = caps.get(1) else {
            break;
        };
        if m.end() > m.start() {
            matches.push((m.start(), m.end()));
            pos = m.end();
        } else {
            pos = m.end() + 1;
        }
    }
    matches
}

fn line_matches(re: Option<&CompiledGrepRegex>, line: &[u8], opts: &GrepOptions) -> bool {
    let raw_match = re.is_some_and(|r| match r {
        CompiledGrepRegex::SingleLiteral { finder, .. } => finder.find(line).is_some(),
        CompiledGrepRegex::FixedExactLines { exact, ignore_case } => {
            if *ignore_case {
                exact.contains(&line.to_ascii_lowercase())
            } else {
                exact.contains(line)
            }
        }
        CompiledGrepRegex::MultiLiteral { ac } => ac.is_match(line),
        CompiledGrepRegex::MultiLiteralWord { ac } => ac
            .find_overlapping_iter(line)
            .any(|m| has_word_boundaries(line, m.start(), m.end())),
        CompiledGrepRegex::Regex { re, .. } => re.is_match(line),
    });
    if opts.invert_match {
        !raw_match
    } else {
        raw_match
    }
}

fn line_only_matches(
    re: Option<&CompiledGrepRegex>,
    line: &[u8],
    opts: &GrepOptions,
) -> Vec<(usize, usize)> {
    let Some(r) = re else {
        return Vec::new();
    };
    match r {
        CompiledGrepRegex::SingleLiteral { finder, pat_len } => finder
            .find_iter(line)
            .map(|start| (start, start + *pat_len))
            .collect(),
        CompiledGrepRegex::FixedExactLines { exact, ignore_case } => {
            let matched = if *ignore_case {
                exact.contains(&line.to_ascii_lowercase())
            } else {
                exact.contains(line)
            };
            if matched && !line.is_empty() {
                vec![(0, line.len())]
            } else {
                Vec::new()
            }
        }
        CompiledGrepRegex::MultiLiteral { ac } => ac
            .find_iter(line)
            .filter(|m| m.end() > m.start())
            .map(|m| (m.start(), m.end()))
            .collect(),
        CompiledGrepRegex::MultiLiteralWord { ac } => {
            let mut candidates: Vec<(usize, usize)> = ac
                .find_overlapping_iter(line)
                .filter(|m| m.end() > m.start() && has_word_boundaries(line, m.start(), m.end()))
                .map(|m| (m.start(), m.end()))
                .collect();
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
            let mut out = Vec::new();
            let mut cur_end = 0usize;
            for (s, e) in candidates {
                if s >= cur_end {
                    out.push((s, e));
                    cur_end = e;
                }
            }
            out
        }
        CompiledGrepRegex::Regex { re, word_non_bol } => {
            if opts.word_regexp && !opts.line_regexp {
                find_word_matches_regex(re, word_non_bol.as_ref(), line)
            } else {
                re.find_iter(line)
                    .filter(|m| m.end() > m.start())
                    .map(|m| (m.start(), m.end()))
                    .collect()
            }
        }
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

#[inline]
fn push_usize_ascii(out: &mut Vec<u8>, mut n: usize) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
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
        push_usize_ascii(out, n);
        out.push(sep);
    }
    if let Some(off) = byte_off {
        push_usize_ascii(out, off);
        out.push(sep);
    }
}

/// Split `data` into `(byte_offset, line_without_trailing_lf, raw_line_len)` triples.
/// Empty input produces 0 lines; trailing `\n` does not create an extra empty line.
fn iter_lines(data: &[u8]) -> impl Iterator<Item = (&[u8], usize)> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= data.len() {
            return None;
        }
        let start = pos;
        match memchr::memchr(b'\n', &data[pos..]) {
            Some(rel) => {
                let line = &data[start..start + rel];
                let raw_len = rel + 1;
                pos = start + raw_len;
                Some((line, raw_len))
            }
            None => {
                let line = &data[start..];
                let raw_len = line.len();
                pos = data.len();
                Some((line, raw_len))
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

/// Unified per-file line scanner shared by in-memory buffer search, streaming VFS file search,
/// and streaming stdin search so binary handling, `-m`, `-l`/`-L`/`-c`/`-q`, `-o`, and `-A/-B/-C`
/// behave identically across every input source.
struct GrepFileScanner<'a> {
    display_name: &'a str,
    re: Option<&'a CompiledGrepRegex>,
    opts: &'a GrepOptions,
    show_filename: bool,
    fast_mode: bool,
    has_context: bool,
    binary: bool,
    suppressed_all: bool,
    stopped: bool,
    quit_zero: bool,
    match_count: usize,
    line_no: usize,
    byte_off: usize,
    before_buf: VecDeque<(usize, usize, Vec<u8>)>,
    after_remaining: usize,
    last_printed_line: Option<usize>,
}

impl<'a> GrepFileScanner<'a> {
    fn new(
        display_name: &'a str,
        re: Option<&'a CompiledGrepRegex>,
        opts: &'a GrepOptions,
        show_filename: bool,
        first_chunk: &[u8],
    ) -> Self {
        let binary = opts.max_count != Some(0)
            && opts.binary_mode != BinaryMode::Text
            && is_probably_binary(first_chunk);
        let suppressed_all =
            opts.max_count == Some(0) || (binary && opts.binary_mode == BinaryMode::WithoutMatch);
        let fast_mode =
            opts.quiet || opts.files_with_matches || opts.files_without_match || opts.count_only;
        let has_context = !fast_mode && (opts.before_context > 0 || opts.after_context > 0);
        let before_buf = if !fast_mode && opts.before_context > 0 {
            VecDeque::with_capacity(opts.before_context.min(4096))
        } else {
            VecDeque::new()
        };
        Self {
            display_name,
            re,
            opts,
            show_filename,
            fast_mode,
            has_context,
            binary,
            suppressed_all,
            stopped: suppressed_all,
            quit_zero: false,
            match_count: 0,
            line_no: 0,
            byte_off: 0,
            before_buf,
            after_remaining: 0,
            last_printed_line: None,
        }
    }

    #[inline]
    fn is_stopped(&self) -> bool {
        self.stopped
    }

    #[inline]
    fn quit_zero(&self) -> bool {
        self.quit_zero
    }

    fn emit_filename(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.display_name.as_bytes());
        out.push(if self.opts.null_after_filename {
            0
        } else {
            b'\n'
        });
    }

    fn emit_count(&self, out: &mut Vec<u8>, count: usize) {
        write_prefix(
            out,
            self.display_name,
            self.show_filename,
            None,
            None,
            b':',
            self.opts.null_after_filename,
        );
        push_usize_ascii(out, count);
        out.push(b'\n');
    }

    fn emit_line(
        &self,
        out: &mut Vec<u8>,
        state: &mut SearchState,
        line_no: usize,
        byte_off: usize,
        sep: u8,
        content: &[u8],
    ) {
        write_prefix(
            out,
            self.display_name,
            self.show_filename,
            self.opts.line_number.then_some(line_no),
            self.opts.byte_offset.then_some(byte_off),
            sep,
            self.opts.null_after_filename,
        );
        out.extend_from_slice(content);
        out.push(b'\n');
        state.printed_any_line = true;
    }

    fn feed_line(
        &mut self,
        line: &[u8],
        raw_byte_len: usize,
        state: &mut SearchState,
        out: &mut Vec<u8>,
    ) {
        if self.stopped {
            return;
        }
        let line_byte_off = self.byte_off;
        self.line_no += 1;
        self.byte_off += raw_byte_len;
        let line_no = self.line_no;

        if self.fast_mode {
            if line_matches(self.re, line, self.opts) {
                self.match_count += 1;
                if self.opts.quiet {
                    state.any_matched = true;
                    self.quit_zero = true;
                    self.stopped = true;
                    return;
                }
                if self.opts.files_with_matches || self.opts.files_without_match {
                    self.stopped = true;
                    return;
                }
                if let Some(max) = self.opts.max_count
                    && self.match_count >= max
                {
                    self.stopped = true;
                }
            }
            return;
        }

        if line_matches(self.re, line, self.opts) {
            self.match_count += 1;
            state.any_matched = true;
            if self.binary {
                out.extend_from_slice(
                    format!("grep: {}: binary file matches\n", self.display_name).as_bytes(),
                );
                state.printed_any_line = true;
                self.stopped = true;
                return;
            }
            if self.has_context && !self.opts.no_group_separator && state.printed_any_line {
                let first_to_print = self
                    .before_buf
                    .front()
                    .map(|(ln, _, _)| *ln)
                    .unwrap_or(line_no);
                let contiguous = self
                    .last_printed_line
                    .is_some_and(|prev| first_to_print <= prev + 1);
                if !contiguous {
                    out.extend_from_slice(b"--\n");
                }
            }
            while let Some((ctx_no, ctx_off, ctx_line)) = self.before_buf.pop_front() {
                if self.last_printed_line.is_some_and(|prev| ctx_no <= prev) {
                    continue;
                }
                self.emit_line(out, state, ctx_no, ctx_off, b'-', &ctx_line);
                self.last_printed_line = Some(ctx_no);
            }
            if self.opts.only_matching && !self.opts.invert_match {
                for (ms, me) in line_only_matches(self.re, line, self.opts) {
                    self.emit_line(out, state, line_no, line_byte_off + ms, b':', &line[ms..me]);
                }
            } else {
                self.emit_line(out, state, line_no, line_byte_off, b':', line);
            }
            self.last_printed_line = Some(line_no);
            self.after_remaining = self.opts.after_context;
            if let Some(max) = self.opts.max_count
                && self.match_count >= max
            {
                self.stopped = true;
            }
        } else if self.after_remaining > 0 {
            self.after_remaining -= 1;
            self.emit_line(out, state, line_no, line_byte_off, b'-', line);
            self.last_printed_line = Some(line_no);
        } else if self.opts.before_context > 0 {
            if self.before_buf.len() == self.opts.before_context {
                self.before_buf.pop_front();
            }
            self.before_buf
                .push_back((line_no, line_byte_off, line.to_vec()));
        }
    }

    fn finish(&self, state: &mut SearchState, out: &mut Vec<u8>) {
        if self.quit_zero {
            return;
        }
        if self.suppressed_all {
            if self.opts.files_without_match {
                self.emit_filename(out);
            } else if self.opts.count_only {
                self.emit_count(out, 0);
            }
            return;
        }
        if self.fast_mode {
            if self.match_count > 0 {
                state.any_matched = true;
            }
            if self.opts.files_with_matches {
                if self.match_count > 0 {
                    self.emit_filename(out);
                }
            } else if self.opts.files_without_match {
                if self.match_count == 0 {
                    self.emit_filename(out);
                }
            } else if self.opts.count_only {
                self.emit_count(out, self.match_count);
            }
        }
    }
}

fn search_buffer(
    data: &[u8],
    display_name: &str,
    re: Option<&CompiledGrepRegex>,
    opts: &GrepOptions,
    show_filename: bool,
    state: &mut SearchState,
    out: &mut Vec<u8>,
) -> bool {
    let mut scanner = GrepFileScanner::new(display_name, re, opts, show_filename, data);
    if !scanner.is_stopped() {
        for (line, raw_len) in iter_lines(data) {
            scanner.feed_line(line, raw_len, state, out);
            if scanner.is_stopped() {
                break;
            }
        }
    }
    scanner.finish(state, out);
    scanner.quit_zero()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamSearchOutcome {
    Continue,
    QuitZero,
    BrokenPipe,
    Cancelled,
}

enum GrepStreamSource<'a> {
    Pipe(&'a BytePipe),
    Vfs(VfsChunkReader),
}

impl GrepStreamSource<'_> {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, nanocell_vfs::VfsError> {
        match self {
            Self::Pipe(pipe) => {
                let res = std::future::poll_fn(|cx| pipe.poll_read_slice(cx, buf)).await;
                Ok(match res {
                    Ok(n) => n,
                    Err(_) => 0,
                })
            }
            Self::Vfs(reader) => reader.read_chunk(buf),
        }
    }

    fn flush_threshold(&self) -> usize {
        match self {
            Self::Pipe(_) => 1,
            Self::Vfs(_) => 32 * 1024,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn search_stream(
    ctx: &ChildRunContext,
    mut source: GrepStreamSource<'_>,
    display_name: &str,
    re: Option<&CompiledGrepRegex>,
    opts: &GrepOptions,
    show_filename: bool,
    state: &mut SearchState,
    read_buf: &mut [u8],
    pending: &mut Vec<u8>,
    out_buf: &mut Vec<u8>,
    err_buf: &mut Vec<u8>,
    stdout_pipe: &BytePipe,
) -> StreamSearchOutcome {
    pending.clear();
    let first_n = match source.read_chunk(read_buf).await {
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

    let mut scanner =
        GrepFileScanner::new(display_name, re, opts, show_filename, &read_buf[..first_n]);
    if scanner.is_stopped() {
        scanner.finish(state, out_buf);
        return StreamSearchOutcome::Continue;
    }

    let flush_threshold = source.flush_threshold();
    let mut scan_from = 0usize;
    let mut first_chunk = Some(first_n);

    loop {
        if ctx.is_cancelled() {
            return StreamSearchOutcome::Cancelled;
        }
        if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
            return StreamSearchOutcome::BrokenPipe;
        }
        let n = match first_chunk.take() {
            Some(n) => n,
            None => match source.read_chunk(read_buf).await {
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
            let chunk = &read_buf[..n];
            if pending.is_empty() {
                // Zero-copy fast path: scan complete lines directly in `read_buf[..n]` and only
                // copy the trailing partial line into `pending`.
                let mut consumed = 0usize;
                while let Some(rel) = memchr::memchr(b'\n', &chunk[consumed..]) {
                    let nl_pos = consumed + rel;
                    let line = &chunk[consumed..nl_pos];
                    let raw_len = nl_pos - consumed + 1;
                    consumed = nl_pos + 1;
                    scanner.feed_line(line, raw_len, state, out_buf);
                    if scanner.is_stopped() {
                        break;
                    }
                }
                if !scanner.is_stopped() && consumed < chunk.len() {
                    pending.extend_from_slice(&chunk[consumed..]);
                    scan_from = pending.len();
                } else {
                    scan_from = 0;
                }
            } else {
                pending.extend_from_slice(chunk);
                let mut consumed = 0usize;
                while let Some(rel) = memchr::memchr(b'\n', &pending[scan_from..]) {
                    let nl_pos = scan_from + rel;
                    let line = &pending[consumed..nl_pos];
                    let raw_len = nl_pos - consumed + 1;
                    consumed = nl_pos + 1;
                    scan_from = consumed;
                    scanner.feed_line(line, raw_len, state, out_buf);
                    if scanner.is_stopped() {
                        break;
                    }
                }
                if consumed > 0 {
                    pending.drain(..consumed);
                }
                scan_from = pending.len();
            }
        }
        if scanner.quit_zero() {
            return StreamSearchOutcome::QuitZero;
        }
        if out_buf.len() >= flush_threshold {
            if !stdout_pipe.write_all_async(out_buf).await {
                out_buf.clear();
                return StreamSearchOutcome::BrokenPipe;
            }
            out_buf.clear();
        }
        if scanner.is_stopped() {
            break;
        }
        if n == 0 {
            if !pending.is_empty() {
                let len = pending.len();
                scanner.feed_line(pending, len, state, out_buf);
                if scanner.quit_zero() {
                    return StreamSearchOutcome::QuitZero;
                }
            }
            break;
        }
    }

    scanner.finish(state, out_buf);
    StreamSearchOutcome::Continue
}

#[allow(clippy::too_many_arguments)]
async fn search_vfs_file(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_name: &str,
    re: Option<&CompiledGrepRegex>,
    opts: &GrepOptions,
    show_filename: bool,
    state: &mut SearchState,
    read_buf: &mut [u8],
    pending: &mut Vec<u8>,
    out_buf: &mut Vec<u8>,
    err_buf: &mut Vec<u8>,
    stdout_pipe: &BytePipe,
) -> StreamSearchOutcome {
    let reader = match VfsChunkReader::open(ctx, vfs_path, 0, None) {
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
    search_stream(
        ctx,
        GrepStreamSource::Vfs(reader),
        display_name,
        re,
        opts,
        show_filename,
        state,
        read_buf,
        pending,
        out_buf,
        err_buf,
        stdout_pipe,
    )
    .await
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
            crate::vfs_read_file(&ctx.vfs, &full).map_err(|e| {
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
    let mut read_buf = vec![0u8; 64 * 1024];
    let mut pending: Vec<u8> = Vec::new();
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
            if !stdin_consumed {
                stdin_consumed = true;
                match search_stream(
                    ctx,
                    GrepStreamSource::Pipe(stdin_pipe),
                    stdin_label,
                    regex.as_ref(),
                    &opts,
                    show_filename,
                    &mut state,
                    &mut read_buf,
                    &mut pending,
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
            } else if search_buffer(
                &[],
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

        // Stream `/dev/fd/<n>` pipes directly instead of draining all bytes into RAM first.
        let full = resolve_path(&ctx.cwd, op);
        if let Some(rest) = full.strip_prefix("/dev/fd/")
            && let Ok(fd_num) = rest.parse::<u32>()
            && let Some((pipe, _)) = extra_fds.get(&fd_num)
        {
            match search_stream(
                ctx,
                GrepStreamSource::Pipe(pipe),
                op,
                regex.as_ref(),
                &opts,
                show_filename,
                &mut state,
                &mut read_buf,
                &mut pending,
                &mut out_buf,
                &mut err_buf,
                stdout_pipe,
            )
            .await
            {
                StreamSearchOutcome::QuitZero => {
                    pipe.close_read();
                    return Ok(0);
                }
                StreamSearchOutcome::BrokenPipe | StreamSearchOutcome::Cancelled => {
                    pipe.close_read();
                    break;
                }
                StreamSearchOutcome::Continue => {}
            }
            continue;
        }

        let stat_res = crate::vfs_stat(&ctx.vfs, &full);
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
                                    crate::vfs_stat(&ctx.vfs, &child_vfs)
                                        .map(|s| s.file_type)
                                        .unwrap_or(FileType::Symlink)
                                } else {
                                    // `-r` does not follow symlinked directories, but follows symlinked files.
                                    match crate::vfs_stat(&ctx.vfs, &child_vfs) {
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
                                    &mut read_buf,
                                    &mut pending,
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
                    &mut read_buf,
                    &mut pending,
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

    #[test]
    fn word_regexp_handles_alternating_prefixes_and_repeated_punctuation() {
        let args: Vec<String> = ["-E", "-w", "fo|foo"].iter().map(|s| s.to_string()).collect();
        let opts = parse_grep_options(&args).unwrap();
        let re = compile_patterns(&opts).unwrap();
        assert!(line_matches(re.as_ref(), b"foo", &opts));
        assert!(line_matches(re.as_ref(), b"bar foo baz", &opts));
        assert!(!line_matches(re.as_ref(), b"foob", &opts));

        let args_ow: Vec<String> = ["-E", "-o", "-w", "fo|foo"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts_ow = parse_grep_options(&args_ow).unwrap();
        let re_ow = compile_patterns(&opts_ow).unwrap();
        assert_eq!(
            line_only_matches(re_ow.as_ref(), b"foo fo", &opts_ow),
            vec![(0, 3), (4, 6)]
        );

        let args_dash: Vec<String> = ["-o", "-w", "-"].iter().map(|s| s.to_string()).collect();
        let opts_dash = parse_grep_options(&args_dash).unwrap();
        let re_dash = compile_patterns(&opts_dash).unwrap();
        assert_eq!(
            line_only_matches(re_dash.as_ref(), b"---", &opts_dash),
            vec![(0, 1), (1, 2), (2, 3)]
        );
    }

    #[tokio::test]
    async fn grep_l_with_stdin_and_file_scans_both_operands() {
        use crate::fs_p3::DEFAULT_MAX_OPEN_HANDLES;
        use crate::net::{NetworkBlockTracker, NetworkPolicy};
        use crate::registry::DEFAULT_MEMORY_LIMIT_BYTES;
        use nanocell_vfs::{
            DefaultDevicesOptions, MemoryVfs, WriteFileOptions, create_default_device_registry,
        };
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let vfs: crate::fs_p3::SharedVfs = crate::fs_p3::new_shared_vfs(Box::new(MemoryVfs::new()));
        vfs.lock()
            .unwrap()
            .write_file("/file2.txt", b"hello foo world\n", WriteFileOptions::default())
            .unwrap();

        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        let engine = wasmtime::Engine::new(&config).unwrap();
        let ctx = ChildRunContext {
            engine,
            vfs,
            devices: Arc::new(create_default_device_registry(
                DefaultDevicesOptions::default(),
            )),
            device_policy: None,
            cwd: "/".to_string(),
            env: Vec::new(),
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_output_bytes: 256 * 1024,
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            memory_budget: None,
            deadline: None,
            abort_flag: Arc::new(AtomicBool::new(false)),
            network_policy: Arc::new(NetworkPolicy::from_legacy_allow(false)),
            network_blocks: Arc::new(NetworkBlockTracker::default()),
        };

        let stdin = BytePipe::from_bytes(b"foo in stdin\n");
        let stdout = BytePipe::new(None);
        let stderr = BytePipe::new(None);
        let code = run_grep_builtin(
            &ctx,
            &[
                "-l".into(),
                "foo".into(),
                "-".into(),
                "/file2.txt".into(),
            ],
            true,
            false,
            stdin,
            stdout.clone(),
            stderr,
            BTreeMap::new(),
        )
        .await;
        assert_eq!(code, 0);
        stdout.close_write();
        let out = String::from_utf8(stdout.drain_all_async().await).unwrap();
        assert_eq!(out, "(standard input)\n/file2.txt\n");
    }
}
