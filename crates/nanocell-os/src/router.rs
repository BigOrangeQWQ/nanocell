//! Shell routing, directive classification, and non-shell inline shebang wrapping shared
//! by pure-Rust `NanocellSession` and `nanocell-os` backends when coordinating **Core Sandbox**
//! (`bash`) and **OS Sandbox** (`os`).

use std::borrow::Cow;
use std::collections::HashSet;

/// Target shell layer selected by [`select_shell_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellRoute {
    Bash,
    Os,
}

/// Commands not provided by the Core Sandbox WASI toolbox that should route straight to the
/// OS Sandbox when invoked in command position under `runtime: "auto"`.
const OS_SANDBOX_COMMANDS: &[&str] = &[
    "ps", "free", "dmesg", "mount", "umount", "ip", "ifconfig", "ping", "vi", "ash", "apk", "apt",
    "apt-get", "make", "gcc", "cc", "uname",
];

/// Git write/network subcommands unsupported by Core Sandbox's read-only `gitoxide` WASI binary.
const OS_GIT_WRITE_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "apply",
    "archive",
    "bisect",
    "checkout",
    "cherry-pick",
    "clean",
    "clone",
    "commit",
    "daemon",
    "fetch",
    "gc",
    "init",
    "merge",
    "mv",
    "notes",
    "pull",
    "push",
    "rebase",
    "reflog",
    "reset",
    "restore",
    "revert",
    "rm",
    "sparse-checkout",
    "stash",
    "submodule",
    "switch",
    "worktree",
];

const OS_GIT_REMOTE_WRITE_SUBCOMMANDS: &[&str] = &[
    "add", "remove", "rm", "rename", "set-url", "prune", "update",
];

/// Git global flags that consume the following argument before the subcommand.
const GIT_FLAGS_WITH_ARG: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
];

/// Shell syntax keywords after which the next token is still in command position.
const SHELL_COMMAND_PREFIX_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "do", "while", "until", "!", "{",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixWrapper {
    Env,
    Exec,
    Sudo,
    Xargs,
    Time,
    Simple,
}

impl PrefixWrapper {
    fn from_command(base: &str) -> Option<Self> {
        match base {
            "env" => Some(Self::Env),
            "exec" => Some(Self::Exec),
            "sudo" => Some(Self::Sudo),
            "xargs" => Some(Self::Xargs),
            "time" => Some(Self::Time),
            "command" | "builtin" | "nohup" => Some(Self::Simple),
            _ => None,
        }
    }

    fn takes_flag_arg(self, flag: &str) -> bool {
        match self {
            Self::Env => matches!(flag, "-u" | "-C" | "--unset" | "--chdir"),
            Self::Exec => flag == "-a",
            Self::Sudo => matches!(
                flag,
                "-u" | "--user"
                    | "-g"
                    | "--group"
                    | "-h"
                    | "--host"
                    | "-p"
                    | "--prompt"
                    | "-r"
                    | "--role"
                    | "-t"
                    | "--type"
                    | "-C"
                    | "--close-from"
                    | "-D"
                    | "--chdir"
                    | "-R"
                    | "--chroot"
                    | "-T"
                    | "--command-timeout"
                    | "-U"
                    | "--other-user"
            ),
            Self::Xargs => matches!(
                flag,
                "-I" | "-J"
                    | "-L"
                    | "-l"
                    | "-n"
                    | "-P"
                    | "-s"
                    | "-d"
                    | "-E"
                    | "-e"
                    | "-a"
                    | "--replace"
                    | "--max-lines"
                    | "--max-args"
                    | "--max-procs"
                    | "--max-chars"
                    | "--delimiter"
                    | "--eof"
                    | "--arg-file"
                    | "--process-slot-var"
            ),
            Self::Time => matches!(flag, "-f" | "-o" | "--format" | "--output"),
            Self::Simple => false,
        }
    }
}

/// Built-in Core Sandbox `/dev/*` device names kept inside Core Sandbox.
const CORE_DEVFS_NAMES: &[&str] = &[
    "null", "zero", "full", "urandom", "random", "tty", "stdin", "stdout", "stderr",
];

/// Standard shell interpreters executed directly without inline shebang wrapping.
const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "brush", "nanocell",
];

/// Guard nested command substitutions against pathological recursion depth.
const MAX_SUBST_DEPTH: usize = 16;

fn matches_directive(script: &str, target: &str) -> bool {
    let trimmed = script.trim_start();
    let first_line = trimmed
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .trim_end_matches([' ', '\t']);

    if let Some(rest) = first_line.strip_prefix("#!") {
        return rest == target;
    }
    if let Some(rest) = first_line.strip_prefix('#') {
        let mut parts = rest.split_ascii_whitespace();
        if parts.next() == Some("@runtime")
            && parts.next() == Some(target)
            && parts.next().is_none()
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `script` starts with an explicit `#!os` or `# @runtime os` directive.
pub fn has_explicit_os_directive(script: &str) -> bool {
    matches_directive(script, "os")
}

/// Returns `true` when `script` starts with an explicit `#!core` or `# @runtime core` directive.
pub fn has_explicit_core_directive(script: &str) -> bool {
    matches_directive(script, "core")
}

fn command_basename(token: &str) -> &str {
    match token.rfind('/') {
        Some(idx) => &token[idx + 1..],
        None => token,
    }
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_dev_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_kernel_path_boundary_before(text: &str, idx: usize) -> bool {
    match text[..idx].chars().next_back() {
        None => true,
        Some(prev) => !(prev.is_alphanumeric() || matches!(prev, '.' | '_' | '-' | '/')),
    }
}

fn contains_kernel_prefix_at_boundary(text: &str, prefix: &str) -> bool {
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(prefix) {
        let abs = offset + rel;
        if is_kernel_path_boundary_before(text, abs) {
            return true;
        }
        offset = abs + 1;
    }
    false
}

fn references_os_kernel_path(text: &str, custom_devices: &HashSet<&str>) -> bool {
    if contains_kernel_prefix_at_boundary(text, "/proc/")
        || contains_kernel_prefix_at_boundary(text, "/sys/")
    {
        return true;
    }
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find("/dev/") {
        let abs = offset + rel;
        if !is_kernel_path_boundary_before(text, abs) {
            offset = abs + 1;
            continue;
        }
        let after = &text[abs + 5..];
        let bytes = after.as_bytes();
        let mut end = 0usize;
        while end < bytes.len() {
            let is_slash_sep = bytes[end] == b'/'
                && end > 0
                && end + 1 < bytes.len()
                && is_dev_path_char(bytes[end + 1]);
            if is_dev_path_char(bytes[end]) || is_slash_sep {
                end += 1;
            } else {
                break;
            }
        }
        if end > 0 {
            let sub = &after[..end];
            let first_seg = sub.split('/').next().unwrap_or("");
            if first_seg != "fd" && !CORE_DEVFS_NAMES.contains(&sub) {
                let full_dev = format!("/dev/{sub}");
                if !custom_devices.contains(full_dev.as_str()) {
                    return true;
                }
            }
            offset = abs + 5 + end;
        } else {
            offset = abs + 5;
        }
    }
    false
}

#[derive(Debug)]
enum ShellToken {
    Sep,
    Redir,
    Word {
        value: String,
        quoted: bool,
        env_assignable: bool,
    },
}

struct PendingHeredoc {
    delim: String,
    strip_tabs: bool,
}

fn is_heredoc_delim_stop(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
}

fn skip_pending_heredocs(bytes: &[u8], i: &mut usize, pending: &mut Vec<PendingHeredoc>) {
    let len = bytes.len();
    for hd in pending.drain(..) {
        while *i < len {
            let start = *i;
            while *i < len && bytes[*i] != b'\n' {
                *i += 1;
            }
            let line_end = *i;
            if *i < len && bytes[*i] == b'\n' {
                *i += 1;
            }
            let mut line = String::from_utf8_lossy(&bytes[start..line_end]);
            let mut s = line.as_ref();
            if let Some(stripped) = s.strip_suffix('\r') {
                s = stripped;
            }
            if hd.strip_tabs {
                s = s.trim_start_matches('\t');
            }
            let matched = s == hd.delim;
            // Release borrow before continuing loop
            let _ = &mut line;
            if matched {
                break;
            }
        }
    }
}

/// Quote-aware scanner for `$(...)` starting immediately after `$(`.
/// Returns `(sub_end, next_index)` where `bytes[start..sub_end]` is the inner command.
fn scan_command_substitution(bytes: &[u8], start: usize, depth: usize) -> (usize, usize) {
    let len = bytes.len();
    let mut i = start;
    let mut paren_depth = 1usize;
    let mut at_word_start = true;

    while i < len && paren_depth > 0 {
        let c = bytes[i];
        if c == b'\\' && i + 1 < len {
            i += 2;
            at_word_start = false;
            continue;
        }
        if c == b'\'' {
            i += 1;
            while i < len && bytes[i] != b'\'' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            at_word_start = false;
            continue;
        }
        if c == b'"' {
            i += 1;
            while i < len && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'$'
                    && bytes.get(i + 1) == Some(&b'(')
                    && bytes.get(i + 2) != Some(&b'(')
                    && depth < MAX_SUBST_DEPTH
                {
                    let (_, next_i) = scan_command_substitution(bytes, i + 2, depth + 1);
                    i = next_i;
                    continue;
                }
                if bytes[i] == b'`' {
                    let (_, next_i) = scan_backtick_substitution(bytes, i + 1);
                    i = next_i;
                    continue;
                }
                i += 1;
            }
            if i < len {
                i += 1;
            }
            at_word_start = false;
            continue;
        }
        if c == b'`' {
            let (_, next_i) = scan_backtick_substitution(bytes, i + 1);
            i = next_i;
            at_word_start = false;
            continue;
        }
        if c == b'#' && at_word_start {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'$'
            && bytes.get(i + 1) == Some(&b'(')
            && bytes.get(i + 2) != Some(&b'(')
            && depth < MAX_SUBST_DEPTH
        {
            let (_, next_i) = scan_command_substitution(bytes, i + 2, depth + 1);
            i = next_i;
            at_word_start = false;
            continue;
        }
        if c == b'(' {
            paren_depth += 1;
            at_word_start = true;
            i += 1;
            continue;
        }
        if c == b')' {
            paren_depth -= 1;
            if paren_depth == 0 {
                return (i, i + 1);
            }
            at_word_start = true;
            i += 1;
            continue;
        }
        at_word_start = matches!(
            c,
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>'
        );
        i += 1;
    }

    (len, len)
}

/// Scan a backtick command substitution starting immediately after the opening `` ` ``.
fn scan_backtick_substitution(bytes: &[u8], start: usize) -> (String, usize) {
    let len = bytes.len();
    let mut i = start;
    let mut out = Vec::new();
    while i < len && bytes[i] != b'`' {
        if bytes[i] == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if matches!(next, b'$' | b'`' | b'\\' | b'"') {
                out.push(next);
            } else {
                out.push(b'\\');
                out.push(next);
            }
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let next_i = if i < len { i + 1 } else { i };
    (String::from_utf8_lossy(&out).into_owned(), next_i)
}

/// Scan an arithmetic expansion `$((...))` or compound command `((...))` starting immediately
/// after `((`, inspecting any embedded command substitutions independently.
fn scan_arith_expr(
    bytes: &[u8],
    start: usize,
    custom_devices: &HashSet<&str>,
    depth: usize,
) -> (usize, bool) {
    let len = bytes.len();
    let mut i = start;
    let mut paren_depth = 0usize;
    let mut sub_requires_os = false;
    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') && depth < MAX_SUBST_DEPTH {
            if bytes.get(i + 2) == Some(&b'(') {
                let (next_i, req) = scan_arith_expr(bytes, i + 3, custom_devices, depth + 1);
                if req {
                    sub_requires_os = true;
                }
                i = next_i;
                continue;
            }
            let (sub_end, next_i) = scan_command_substitution(bytes, i + 2, depth + 1);
            let sub_src = String::from_utf8_lossy(&bytes[i + 2..sub_end]);
            if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                sub_requires_os = true;
            }
            i = next_i;
            continue;
        }
        if bytes[i] == b'`' && depth < MAX_SUBST_DEPTH {
            let (sub_src, next_i) = scan_backtick_substitution(bytes, i + 1);
            if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                sub_requires_os = true;
            }
            i = next_i;
            continue;
        }
        if bytes[i] == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            if paren_depth > 0 {
                paren_depth -= 1;
                i += 1;
                continue;
            }
            if bytes.get(i + 1) == Some(&b')') {
                return (i + 2, sub_requires_os);
            }
            return (i + 1, sub_requires_os);
        }
        i += 1;
    }
    (len, sub_requires_os)
}

/// Lightweight single-pass shell tokenizer skipping comments (`#...`), heredoc bodies,
/// arithmetic expressions, and distinguishing quoted strings from unquoted tokens while
/// recursively inspecting command substitutions (`$(...)`, `` `...` ``, `<(...)`, `>(...)`)
/// independently without leaking separators into the outer token stream.
fn tokenize_shell_for_routing(
    script: &str,
    custom_devices: &HashSet<&str>,
    depth: usize,
) -> (Vec<ShellToken>, bool) {
    let mut tokens = Vec::new();
    let mut requires_os = false;
    if depth > MAX_SUBST_DEPTH {
        return (tokens, false);
    }

    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();

    while i < len {
        let ch = bytes[i];

        if matches!(ch, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }

        if ch == b'\n' {
            tokens.push(ShellToken::Sep);
            i += 1;
            if !pending_heredocs.is_empty() {
                skip_pending_heredocs(bytes, &mut i, &mut pending_heredocs);
            }
            continue;
        }

        if ch == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Check for `[fd]<` / `[fd]>` redirections (including heredocs and process substitutions).
        let mut redir_pos = i;
        if ch.is_ascii_digit() {
            while redir_pos < len && bytes[redir_pos].is_ascii_digit() {
                redir_pos += 1;
            }
            if redir_pos >= len || !matches!(bytes[redir_pos], b'<' | b'>') {
                redir_pos = i;
            }
        }

        if matches!(bytes[redir_pos], b'<' | b'>') {
            // Process substitution `<(cmd)` / `>(cmd)`.
            if redir_pos == i && bytes.get(i + 1) == Some(&b'(') {
                let (sub_end, next_i) = scan_command_substitution(bytes, i + 2, depth + 1);
                let sub_src = String::from_utf8_lossy(&bytes[i + 2..sub_end]);
                if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                    requires_os = true;
                }
                tokens.push(ShellToken::Word {
                    value: String::new(),
                    quoted: false,
                    env_assignable: false,
                });
                i = next_i;
                continue;
            }

            // Heredoc `<<` / `<<-` (excluding `<<<` here-string).
            if bytes[redir_pos] == b'<'
                && bytes.get(redir_pos + 1) == Some(&b'<')
                && bytes.get(redir_pos + 2) != Some(&b'<')
            {
                i = redir_pos + 2;
                let mut strip_tabs = false;
                if bytes.get(i) == Some(&b'-') {
                    strip_tabs = true;
                    i += 1;
                }
                while i < len && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                let mut delim = String::new();
                while i < len && !is_heredoc_delim_stop(bytes[i]) {
                    let c = bytes[i];
                    if c == b'\'' || c == b'"' {
                        let q = c;
                        i += 1;
                        let seg_start = i;
                        while i < len && bytes[i] != q {
                            i += 1;
                        }
                        delim.push_str(&String::from_utf8_lossy(&bytes[seg_start..i]));
                        if i < len {
                            i += 1;
                        }
                    } else if c == b'\\' && i + 1 < len {
                        delim.push(bytes[i + 1] as char);
                        i += 2;
                    } else {
                        let start = i;
                        i += 1;
                        while i < len
                            && !is_heredoc_delim_stop(bytes[i])
                            && !matches!(bytes[i], b'\'' | b'"' | b'\\')
                        {
                            i += 1;
                        }
                        delim.push_str(&String::from_utf8_lossy(&bytes[start..i]));
                    }
                }
                if !delim.is_empty() {
                    pending_heredocs.push(PendingHeredoc { delim, strip_tabs });
                }
                continue;
            }

            let op = bytes[redir_pos];
            tokens.push(ShellToken::Redir);
            if op == b'<'
                && bytes.get(redir_pos + 1) == Some(&b'<')
                && bytes.get(redir_pos + 2) == Some(&b'<')
            {
                i = redir_pos + 3;
            } else if (op == b'<' && matches!(bytes.get(redir_pos + 1), Some(&b'&' | &b'>')))
                || (op == b'>' && matches!(bytes.get(redir_pos + 1), Some(&b'>' | &b'&' | &b'|')))
            {
                i = redir_pos + 2;
            } else {
                i = redir_pos + 1;
            }
            continue;
        }

        // Combined stdout+stderr redirection `&>` / `&>>`.
        if ch == b'&' && bytes.get(i + 1) == Some(&b'>') {
            tokens.push(ShellToken::Redir);
            i += if bytes.get(i + 2) == Some(&b'>') { 3 } else { 2 };
            continue;
        }

        // Arithmetic compound command `((...))`.
        if ch == b'(' && bytes.get(i + 1) == Some(&b'(') {
            let (next_i, sub_req) = scan_arith_expr(bytes, i + 2, custom_devices, depth + 1);
            if sub_req {
                requires_os = true;
            }
            tokens.push(ShellToken::Word {
                value: String::new(),
                quoted: false,
                env_assignable: false,
            });
            i = next_i;
            continue;
        }

        if matches!(ch, b';' | b'&' | b'|' | b'(' | b')') {
            tokens.push(ShellToken::Sep);
            if (matches!(ch, b'&' | b'|' | b';') && bytes.get(i + 1) == Some(&ch))
                || (ch == b'|' && bytes.get(i + 1) == Some(&b'&'))
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        let mut word = Vec::new();
        let mut had_quote = false;
        let mut only_quoted = true;
        let mut had_subst = false;
        let mut quoted_before_eq = false;
        let mut seen_eq = false;

        while i < len {
            let c = bytes[i];
            if matches!(
                c,
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
            ) {
                break;
            }
            if c == b'$' && bytes.get(i + 1) == Some(&b'(') {
                had_subst = true;
                only_quoted = false;
                if bytes.get(i + 2) == Some(&b'(') {
                    let (next_i, sub_req) =
                        scan_arith_expr(bytes, i + 3, custom_devices, depth + 1);
                    if sub_req {
                        requires_os = true;
                    }
                    i = next_i;
                } else {
                    let (sub_end, next_i) = scan_command_substitution(bytes, i + 2, depth + 1);
                    let sub_src = String::from_utf8_lossy(&bytes[i + 2..sub_end]);
                    if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                        requires_os = true;
                    }
                    i = next_i;
                }
                continue;
            }
            if c == b'`' {
                had_subst = true;
                only_quoted = false;
                let (sub_src, next_i) = scan_backtick_substitution(bytes, i + 1);
                if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                    requires_os = true;
                }
                i = next_i;
                continue;
            }
            if c == b'\'' {
                had_quote = true;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                i += 1;
                let start = i;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                word.extend_from_slice(&bytes[start..i]);
                if i < len {
                    i += 1;
                }
                continue;
            }
            if c == b'"' {
                had_quote = true;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                i += 1;
                while i < len && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < len {
                        word.push(bytes[i + 1]);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
                        had_subst = true;
                        if bytes.get(i + 2) == Some(&b'(') {
                            let (next_i, sub_req) =
                                scan_arith_expr(bytes, i + 3, custom_devices, depth + 1);
                            if sub_req {
                                requires_os = true;
                            }
                            i = next_i;
                        } else {
                            let (sub_end, next_i) =
                                scan_command_substitution(bytes, i + 2, depth + 1);
                            let sub_src = String::from_utf8_lossy(&bytes[i + 2..sub_end]);
                            if script_requires_os_sandbox_inner(
                                &sub_src,
                                custom_devices,
                                depth + 1,
                            ) {
                                requires_os = true;
                            }
                            i = next_i;
                        }
                        continue;
                    }
                    if bytes[i] == b'`' {
                        had_subst = true;
                        let (sub_src, next_i) = scan_backtick_substitution(bytes, i + 1);
                        if script_requires_os_sandbox_inner(&sub_src, custom_devices, depth + 1) {
                            requires_os = true;
                        }
                        i = next_i;
                        continue;
                    }
                    word.push(bytes[i]);
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
                continue;
            }
            if c == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
                only_quoted = false;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                word.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            only_quoted = false;
            if c == b'=' {
                seen_eq = true;
            }
            word.push(c);
            i += 1;
        }

        if !word.is_empty() || had_quote || had_subst {
            let value = String::from_utf8_lossy(&word).into_owned();
            let quoted_direct_kernel = only_quoted
                && had_quote
                && (value.starts_with("/proc/")
                    || value.starts_with("/sys/")
                    || value.starts_with("/dev/"));
            if (!only_quoted || quoted_direct_kernel)
                && references_os_kernel_path(&value, custom_devices)
            {
                requires_os = true;
            }
            tokens.push(ShellToken::Word {
                value,
                quoted: had_quote,
                env_assignable: !quoted_before_eq,
            });
        }
    }

    (tokens, requires_os)
}

fn skip_redir(tokens: &[ShellToken], i: usize) -> usize {
    if matches!(tokens.get(i + 1), Some(ShellToken::Word { .. })) {
        i + 2
    } else {
        i + 1
    }
}

fn next_non_redir_idx(tokens: &[ShellToken], mut i: usize) -> usize {
    while i < tokens.len() {
        if matches!(tokens[i], ShellToken::Redir) {
            i = skip_redir(tokens, i);
        } else {
            break;
        }
    }
    i
}

fn is_os_git_invocation(tokens: &[ShellToken], git_idx: usize) -> bool {
    let mut i = git_idx + 1;
    while i < tokens.len() {
        match &tokens[i] {
            ShellToken::Sep => return false,
            ShellToken::Redir => {
                i = skip_redir(tokens, i);
                continue;
            }
            ShellToken::Word { value, .. } => {
                let val = value.as_str();
                if GIT_FLAGS_WITH_ARG.contains(&val) {
                    let arg_idx = next_non_redir_idx(tokens, i + 1);
                    if matches!(tokens.get(arg_idx), Some(ShellToken::Word { .. })) {
                        i = arg_idx + 1;
                    } else {
                        return false;
                    }
                    continue;
                }
                if val.starts_with('-') {
                    i += 1;
                    continue;
                }
                if OS_GIT_WRITE_SUBCOMMANDS.contains(&val) {
                    return true;
                }
                if val == "remote" {
                    let next_idx = next_non_redir_idx(tokens, i + 1);
                    if let Some(ShellToken::Word { value: next, .. }) = tokens.get(next_idx)
                        && OS_GIT_REMOTE_WRITE_SUBCOMMANDS.contains(&next.as_str())
                    {
                        return true;
                    }
                }
                return false;
            }
        }
    }
    false
}

fn tokens_require_os_sandbox(tokens: &[ShellToken]) -> bool {
    let mut at_command_start = true;
    let mut active_wrapper: Option<PrefixWrapper> = None;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i] {
            ShellToken::Sep => {
                at_command_start = true;
                active_wrapper = None;
                i += 1;
                continue;
            }
            ShellToken::Redir => {
                i = skip_redir(tokens, i);
                continue;
            }
            ShellToken::Word {
                value,
                quoted,
                env_assignable,
            } => {
                if !at_command_start {
                    i += 1;
                    continue;
                }

                let val = value.as_str();

                if let Some(wrapper) = active_wrapper {
                    if val == "--" {
                        active_wrapper = None;
                        i += 1;
                        continue;
                    }
                    if wrapper.takes_flag_arg(val) {
                        let arg_idx = next_non_redir_idx(tokens, i + 1);
                        if matches!(tokens.get(arg_idx), Some(ShellToken::Word { .. })) {
                            i = arg_idx + 1;
                        } else {
                            i = arg_idx;
                        }
                        continue;
                    }
                    if val.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    if *env_assignable
                        && matches!(wrapper, PrefixWrapper::Env | PrefixWrapper::Sudo)
                        && is_env_assignment(val)
                    {
                        i += 1;
                        continue;
                    }
                    active_wrapper = None;
                }

                if *env_assignable && is_env_assignment(val) {
                    i += 1;
                    continue;
                }

                let base = command_basename(val);
                if !*quoted && SHELL_COMMAND_PREFIX_KEYWORDS.contains(&base) {
                    i += 1;
                    continue;
                }
                if !*quoted
                    && let Some(wrapper) = PrefixWrapper::from_command(base)
                {
                    active_wrapper = Some(wrapper);
                    i += 1;
                    continue;
                }

                if OS_SANDBOX_COMMANDS.contains(&base) {
                    return true;
                }
                if base == "git" && is_os_git_invocation(tokens, i) {
                    return true;
                }

                at_command_start = false;
                i += 1;
            }
        }
    }

    false
}

fn script_requires_os_sandbox_inner(
    script: &str,
    custom_devices: &HashSet<&str>,
    depth: usize,
) -> bool {
    if depth > MAX_SUBST_DEPTH {
        return false;
    }
    let (tokens, sub_requires_os) = tokenize_shell_for_routing(script, custom_devices, depth);
    if sub_requires_os {
        return true;
    }
    tokens_require_os_sandbox(&tokens)
}

fn script_requires_os_sandbox(script: &str, custom_device_paths: &[&str]) -> bool {
    let custom_devices: HashSet<&str> = custom_device_paths.iter().copied().collect();
    script_requires_os_sandbox_inner(script, &custom_devices, 0)
}

/// Decide whether an `auto`-routed shell script should start in the Core Sandbox (`Bash`)
/// or jump directly to the OS Sandbox (`Os`), while keeping any `custom_device_paths`
/// registered in Core Sandbox routed to `Bash`.
pub fn select_shell_route_with_devices(
    script: &str,
    posix_os_available: bool,
    custom_device_paths: &[&str],
) -> ShellRoute {
    let trimmed = script.trim();
    if has_explicit_os_directive(trimmed) {
        return ShellRoute::Os;
    }
    if has_explicit_core_directive(trimmed) {
        return ShellRoute::Bash;
    }
    if !posix_os_available {
        return ShellRoute::Bash;
    }
    if script_requires_os_sandbox(trimmed, custom_device_paths) {
        return ShellRoute::Os;
    }
    ShellRoute::Bash
}

/// Decide whether an `auto`-routed shell script should start in the Core Sandbox (`Bash`)
/// or jump directly to the OS Sandbox (`Os`).
///
/// - Explicit `#!os` / `# @runtime os` always returns `ShellRoute::Os` so callers receive a
///   clear `OS_SANDBOX_UNAVAILABLE` error when OS Sandbox is disabled.
/// - Explicit `#!core` / `# @runtime core` always stays on `ShellRoute::Bash`.
/// - Heuristic POSIX command matching only runs when `posix_os_available` is `true`
///   (i.e. an OS Sandbox backend is enabled and available).
pub fn select_shell_route(script: &str, posix_os_available: bool) -> ShellRoute {
    select_shell_route_with_devices(script, posix_os_available, &[])
}

/// Wrap a non-shell inline shebang script (such as `#!/usr/bin/env python3` or
/// `#!/usr/bin/node`) into a temporary executable POSIX wrapper script so POSIX OS Sandbox
/// shells (`bash`/`sh`) execute it identically to Core Sandbox.
///
/// Returns `None` when `script` has no shebang, uses a Nanocell routing directive (`#!os` /
/// `#!core`), or already targets a standard shell interpreter.
pub fn wrap_non_shell_shebang_script(script: &str) -> Option<String> {
    let rest = script.strip_prefix("#!")?;
    let first_line = rest
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .trim();
    if first_line.is_empty() || first_line == "core" || first_line == "os" {
        return None;
    }
    let tokens: Vec<&str> = first_line.split_ascii_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut cmd = command_basename(tokens[0]);
    if cmd == "env" {
        let mut idx = 1usize;
        let mut end_of_opts = false;
        while idx < tokens.len() {
            let tok = tokens[idx];
            if !end_of_opts {
                if tok == "--" {
                    end_of_opts = true;
                    idx += 1;
                    continue;
                }
                if matches!(tok, "-u" | "-C" | "--unset" | "--chdir") {
                    idx += 2;
                    continue;
                }
                if tok.starts_with('-') {
                    idx += 1;
                    continue;
                }
            }
            if is_env_assignment(tok) {
                idx += 1;
                continue;
            }
            break;
        }
        cmd = command_basename(tokens.get(idx)?);
    }
    if cmd.is_empty() || SHELL_INTERPRETERS.contains(&cmd) {
        return None;
    }

    // Strip trailing `\r` from the shebang line so Linux `execve` never sees `python3\r` (`ENOENT`).
    let normalized_script: Cow<'_, str> = match script.find('\n') {
        Some(nl_idx) => {
            if let Some(stripped) = script[..nl_idx].strip_suffix('\r') {
                Cow::Owned(format!("{stripped}{}", &script[nl_idx..]))
            } else {
                Cow::Borrowed(script)
            }
        }
        None => Cow::Borrowed(script.strip_suffix('\r').unwrap_or(script)),
    };

    let mut delim = "NANOCELL_SHEBANG_EOF".to_string();
    while normalized_script.contains(&delim) {
        delim.push_str("_X");
    }
    let trailing_nl = if normalized_script.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    Some(format!(
        "__nc_sb=$(mktemp \"${{TMPDIR:-/tmp}}/nanocell-sb-XXXXXX\" </dev/null 2>/dev/null || mktemp \"$PWD/.nanocell-sb-XXXXXX\" </dev/null) || exit 1\n\
cat > \"$__nc_sb\" <<'{delim}'\n\
{normalized_script}{trailing_nl}{delim}\n\
chmod +x \"$__nc_sb\" </dev/null\n\
\"$__nc_sb\" \"$@\"\n\
__nc_rc=$?\n\
rm -f \"$__nc_sb\" </dev/null\n\
exit $__nc_rc\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_directives_and_posix_os_patterns_accurately() {
        assert_eq!(select_shell_route("#!os\necho hi", false), ShellRoute::Os);
        assert_eq!(select_shell_route("# @runtime os\nls", false), ShellRoute::Os);
        assert_eq!(select_shell_route("#!core\napt-get update", true), ShellRoute::Bash);

        assert_eq!(select_shell_route("git status", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("git -C /work log --oneline", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("git commit -m hi", true), ShellRoute::Os);
        assert_eq!(select_shell_route("git -C /work remote add origin https://x", true), ShellRoute::Os);
        assert_eq!(select_shell_route("git commit -m hi", false), ShellRoute::Bash);
        assert_eq!(select_shell_route("apt-get update", true), ShellRoute::Os);
        assert_eq!(select_shell_route("uname -a", true), ShellRoute::Os);
        assert_eq!(select_shell_route("FOO=1 env -u BAR /usr/bin/make all", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat /proc/cpuinfo", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat /dev/null", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("cat /dev/urandom | head -c 4", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("ls /dev/loop0", true), ShellRoute::Os);
        assert!(!has_explicit_os_directive("#!os echo hi"));
        assert_eq!(select_shell_route("ps; echo ok", true), ShellRoute::Os);
        assert_eq!(select_shell_route("(free)", true), ShellRoute::Os);
        assert_eq!(select_shell_route("dmesg|head", true), ShellRoute::Os);
    }

    #[test]
    fn avoids_false_positives_in_quotes_comments_heredocs_and_arguments() {
        assert_eq!(select_shell_route("echo \"free memory\"", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("grep make README.md", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("# apt-get install git\necho ok", true), ShellRoute::Bash);
        assert_eq!(
            select_shell_route("cat <<'EOF'\napt-get update\n/proc/cpuinfo\nEOF\necho done", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("echo \"see /proc/meminfo for info\"", true),
            ShellRoute::Bash
        );
        // Command substitution inside double quotes still routes to OS.
        assert_eq!(
            select_shell_route("echo \"kernel=$(uname -s)\"", true),
            ShellRoute::Os
        );
        // Custom Core Sandbox device stays on Bash.
        assert_eq!(
            select_shell_route_with_devices("cat /dev/custom0", true, &["/dev/custom0"]),
            ShellRoute::Bash
        );
    }

    #[test]
    fn wraps_non_shell_shebang_and_ignores_shell_shebangs() {
        assert!(wrap_non_shell_shebang_script("echo hi").is_none());
        assert!(wrap_non_shell_shebang_script("#!/bin/sh\necho hi").is_none());
        assert!(wrap_non_shell_shebang_script("#!/usr/bin/env bash\necho hi").is_none());
        assert!(wrap_non_shell_shebang_script("#!os\necho hi").is_none());

        let wrapped = wrap_non_shell_shebang_script("#!/usr/bin/env python3\nprint('hi')").unwrap();
        assert!(wrapped.contains("mktemp"));
        assert!(wrapped.contains("#!/usr/bin/env python3"));
        assert!(wrapped.contains("\"$__nc_sb\" \"$@\""));
    }

    #[test]
    fn shebang_wrapper_strips_crlf_and_parses_env_flags_and_assignments() {
        // CRLF on shebang line must be stripped so Linux execve never sees `python3\r`.
        let wrapped =
            wrap_non_shell_shebang_script("#!/usr/bin/env python3\r\nprint('hi')\r\n").unwrap();
        assert!(wrapped.contains("#!/usr/bin/env python3\nprint('hi')"));
        assert!(!wrapped.contains("#!/usr/bin/env python3\r"));

        // env flags taking args (`-u`, `-C`, `--unset`, `--chdir`), other flags (`-S`, `-i`, `-0`),
        // and `VAR=val` assignments must be skipped before extracting the real interpreter.
        assert!(
            wrap_non_shell_shebang_script("#!/usr/bin/env -S -u FOO --unset BAR -C /tmp --chdir /work -i -0 BAZ=1 python3\nprint(1)")
                .is_some()
        );
        // If the real interpreter after env flags/assignments is a shell, do NOT wrap.
        assert!(
            wrap_non_shell_shebang_script("#!/usr/bin/env -S -u FOO BAR=1 bash\necho hi").is_none()
        );
        assert!(
            wrap_non_shell_shebang_script("#!/usr/bin/env --unset FOO --chdir /tmp sh\necho hi")
                .is_none()
        );
        // `-u bash` means unsetting variable named `bash` with no interpreter -> None.
        assert!(wrap_non_shell_shebang_script("#!/usr/bin/env -u bash\necho hi").is_none());
    }

    #[test]
    fn handles_prefix_and_mid_command_redirections_accurately() {
        // Prefix redirections keep command position intact.
        assert_eq!(select_shell_route("2>/dev/null ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route(">out.txt make", true), ShellRoute::Os);
        assert_eq!(select_shell_route("</etc/hosts free", true), ShellRoute::Os);
        assert_eq!(select_shell_route("2>&1 uname -a", true), ShellRoute::Os);
        assert_eq!(select_shell_route("&>/dev/null ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("&>>/tmp/log ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("<>file.txt ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("<<<\"hi\" ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("10>/tmp/x ps", true), ShellRoute::Os);

        // Redirect targets must not trigger OS routing when the actual command is Bash.
        assert_eq!(select_shell_route(">ps echo hi", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("echo hi > free", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("2>/dev/null echo ok", true), ShellRoute::Bash);

        // Mid-command redirections with git must not break subcommand detection or feed targets.
        assert_eq!(
            select_shell_route("git 2>/dev/null commit -m hi", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("git 2>&1 -C /work push origin main", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("git remote 2>/dev/null add origin https://x", true),
            ShellRoute::Os
        );
        assert_eq!(select_shell_route("git 2>/dev/null status", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("git >commit status", true), ShellRoute::Bash);
    }

    #[test]
    fn handles_command_substitutions_arithmetic_braces_and_nested_quotes() {
        // Command substitutions must not leak separators into outer command position.
        assert_eq!(
            select_shell_route("echo \"$(date)\" free", true),
            ShellRoute::Bash
        );
        assert_eq!(select_shell_route("echo $(date) free", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("echo `date` free", true), ShellRoute::Bash);
        assert_eq!(
            select_shell_route("echo \"`date`\" free", true),
            ShellRoute::Bash
        );

        // OS commands inside command substitutions still route to OS.
        assert_eq!(select_shell_route("echo $(uname -s) ok", true), ShellRoute::Os);
        assert_eq!(select_shell_route("echo `uname -s` ok", true), ShellRoute::Os);
        assert_eq!(
            select_shell_route("echo \"$(echo ')'; ps)\"", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("echo \"$(echo \")\"; ps)\"", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("echo \"$(echo \\); ps)\"", true),
            ShellRoute::Os
        );
        // Quoted `)` inside `$(...)` must not close prematurely and leak following words.
        assert_eq!(
            select_shell_route("echo \"$(echo ')')\" free", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("echo \"$(echo \")\")\" free", true),
            ShellRoute::Bash
        );

        // Arithmetic expressions `$((...))` and `((...))` are non-command expressions.
        assert_eq!(select_shell_route("echo $((free + 1))", true), ShellRoute::Bash);
        assert_eq!(
            select_shell_route("echo $(( (free + 1) * 2 )) ps", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("(( free = 1 + 2 )); echo ok", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("if (( free > 0 )); then echo ok; fi", true),
            ShellRoute::Bash
        );
        // Embedded command substitution inside arithmetic still routes to OS.
        assert_eq!(
            select_shell_route("echo $(( $(uname -r | wc -c) + 1 ))", true),
            ShellRoute::Os
        );

        // `{` is only a command-start separator at command start.
        assert_eq!(select_shell_route("echo { free }", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("echo {a,b} free", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("{ free; }", true), ShellRoute::Os);
        assert_eq!(select_shell_route("echo ok; { ps; }", true), ShellRoute::Os);
    }

    #[test]
    fn handles_prefix_wrapper_flags_sudo_xargs_and_kernel_path_boundaries() {
        // Wrapper flags and option arguments.
        assert_eq!(select_shell_route("command -p make", true), ShellRoute::Os);
        assert_eq!(select_shell_route("time -p uname -a", true), ShellRoute::Os);
        assert_eq!(select_shell_route("exec -a myps ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("exec -a ps echo hi", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("builtin -- echo hi", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("nohup -- dmesg", true), ShellRoute::Os);
        assert_eq!(
            select_shell_route("sudo -u root -E apt-get update", true),
            ShellRoute::Os
        );
        assert_eq!(select_shell_route("sudo -u ps echo hi", true), ShellRoute::Bash);
        assert_eq!(
            select_shell_route("printf 'a\\n' | xargs -I {} -n 1 -P 4 git commit -m {}", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("printf 'a\\n' | xargs -I {} -n 1 -P 4 echo {}", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("printf 'a\\n' | xargs -I ps echo ps", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("env --unset FOO --chdir /tmp BAR=1 make", true),
            ShellRoute::Os
        );

        // `/proc/`, `/sys/`, and `/dev/` must only match at path boundaries.
        assert_eq!(select_shell_route("cat /proc/cpuinfo", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat /sys/class/net/lo/mtu", true), ShellRoute::Os);
        assert_eq!(select_shell_route("grep x --file=/proc/1/status", true), ShellRoute::Os);
        assert_eq!(select_shell_route("FOO=/sys/kernel/osrelease echo hi", true), ShellRoute::Os);
        assert_eq!(
            select_shell_route("cat /work/src/sys/init.rs", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("cat /work/src/proc/handler.rs", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("echo https://example.com/sys/info", true),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route("echo https://example.com/proc/1", true),
            ShellRoute::Bash
        );
        assert_eq!(select_shell_route("cat ./sys/init.rs", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("cat ../proc/info", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("cat foo_bar-/sys/x", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("cat //sys/x", true), ShellRoute::Bash);
        assert_eq!(
            select_shell_route("cat /work/src/dev/driver.rs", true),
            ShellRoute::Bash
        );
    }
}
