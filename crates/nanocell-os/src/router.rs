//! Shell routing, directive classification, and non-shell inline shebang wrapping shared
//! by pure-Rust `NanocellSession` and `nanocell-os` backends when coordinating **Core Sandbox**
//! (`bash`) and **OS Sandbox** (`os`).

use std::borrow::Cow;

/// Target shell layer selected by [`select_shell_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellRoute {
    Bash,
    Os,
}

/// Commands not provided by the Core Sandbox WASI toolbox that should route straight to the
/// OS Sandbox when invoked in command position under `runtime: "auto"`.
#[inline]
fn is_os_sandbox_command(base: &str) -> bool {
    matches!(
        base,
        "ps" | "free"
            | "dmesg"
            | "mount"
            | "umount"
            | "ip"
            | "ifconfig"
            | "ping"
            | "vi"
            | "ash"
            | "apk"
            | "apt"
            | "apt-get"
            | "make"
            | "gcc"
            | "cc"
            | "uname"
    )
}

/// Git write/network subcommands unsupported by Core Sandbox's read-only `gitoxide` WASI binary.
#[inline]
fn is_os_git_write_subcommand(sub: &str) -> bool {
    matches!(
        sub,
        "add"
            | "am"
            | "apply"
            | "archive"
            | "bisect"
            | "checkout"
            | "cherry-pick"
            | "clean"
            | "clone"
            | "commit"
            | "daemon"
            | "fetch"
            | "gc"
            | "init"
            | "merge"
            | "mv"
            | "notes"
            | "pull"
            | "push"
            | "rebase"
            | "reflog"
            | "reset"
            | "restore"
            | "revert"
            | "rm"
            | "sparse-checkout"
            | "stash"
            | "submodule"
            | "switch"
            | "worktree"
    )
}

#[inline]
fn is_os_git_remote_write_subcommand(sub: &str) -> bool {
    matches!(
        sub,
        "add" | "remove" | "rm" | "rename" | "set-url" | "prune" | "update"
    )
}

/// Git global flags that consume the following argument before the subcommand.
#[inline]
fn is_git_flag_with_arg(flag: &str) -> bool {
    matches!(
        flag,
        "-C" | "-c"
            | "--git-dir"
            | "--work-tree"
            | "--namespace"
            | "--super-prefix"
            | "--config-env"
    )
}

/// Shell syntax keywords after which the next token is still in command position.
#[inline]
fn is_shell_command_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!" | "{"
    )
}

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
    #[inline]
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

    #[inline]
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
#[inline]
fn is_core_devfs_name(name: &str) -> bool {
    matches!(
        name,
        "null" | "zero" | "full" | "urandom" | "random" | "tty" | "stdin" | "stdout" | "stderr"
    )
}

/// Standard shell interpreters executed directly without inline shebang wrapping.
#[inline]
fn is_shell_interpreter(cmd: &str) -> bool {
    matches!(
        cmd,
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "brush" | "nanocell"
    )
}

/// Guard nested command substitutions against pathological recursion depth.
const MAX_SUBST_DEPTH: usize = 16;

#[inline]
fn parse_explicit_directive(trimmed: &str) -> Option<ShellRoute> {
    if !trimmed.starts_with('#') {
        return None;
    }
    let first_line = trimmed
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .trim_end_matches([' ', '\t']);

    if let Some(rest) = first_line.strip_prefix("#!") {
        return match rest {
            "os" => Some(ShellRoute::Os),
            "core" => Some(ShellRoute::Bash),
            _ => None,
        };
    }
    if let Some(rest) = first_line.strip_prefix('#') {
        let mut parts = rest.split_ascii_whitespace();
        if parts.next() == Some("@runtime") {
            let target = parts.next();
            if parts.next().is_none() {
                return match target {
                    Some("os") => Some(ShellRoute::Os),
                    Some("core") => Some(ShellRoute::Bash),
                    _ => None,
                };
            }
        }
    }
    None
}

/// Returns `true` when `script` starts with an explicit `#!os` or `# @runtime os` directive.
pub fn has_explicit_os_directive(script: &str) -> bool {
    parse_explicit_directive(script.trim_start()) == Some(ShellRoute::Os)
}

/// Returns `true` when `script` starts with an explicit `#!core` or `# @runtime core` directive.
pub fn has_explicit_core_directive(script: &str) -> bool {
    parse_explicit_directive(script.trim_start()) == Some(ShellRoute::Bash)
}

#[inline]
fn command_basename(token: &str) -> &str {
    match token.rfind('/') {
        Some(idx) => &token[idx + 1..],
        None => token,
    }
}

#[inline]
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

#[inline]
fn is_dev_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

#[inline]
fn is_kernel_path_boundary_before(text: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = text.as_bytes()[idx - 1];
    if prev.is_ascii() {
        !(prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'-' | b'/'))
    } else {
        !text[..idx]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
    }
}

#[inline]
fn is_custom_dev_subpath(sub: &str, custom_device_paths: &[&str]) -> bool {
    custom_device_paths
        .iter()
        .any(|dev| dev.strip_prefix("/dev/") == Some(sub))
}

fn references_os_kernel_path(text: &str, custom_device_paths: &[&str]) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    // Minimum kernel prefix is 5 bytes (`/sys/` or `/dev/`).
    if len < 5 {
        return false;
    }
    let mut i = 0usize;
    while i + 5 <= len {
        // Fast scan to the next '/'.
        let Some(rel) = bytes[i..].iter().position(|&b| b == b'/') else {
            return false;
        };
        let abs = i + rel;
        let rem = &bytes[abs..];
        if rem.len() < 5 {
            return false;
        }
        if is_kernel_path_boundary_before(text, abs) {
            if rem.starts_with(b"/proc/") || rem.starts_with(b"/sys/") {
                return true;
            }
            if rem.starts_with(b"/dev/") {
                let after = &text[abs + 5..];
                let after_bytes = after.as_bytes();
                let mut end = 0usize;
                while end < after_bytes.len() {
                    let is_slash_sep = after_bytes[end] == b'/'
                        && end > 0
                        && end + 1 < after_bytes.len()
                        && is_dev_path_char(after_bytes[end + 1]);
                    if is_dev_path_char(after_bytes[end]) || is_slash_sep {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > 0 {
                    let sub = &after[..end];
                    let first_seg = sub.split('/').next().unwrap_or("");
                    if first_seg != "fd"
                        && !is_core_devfs_name(sub)
                        && !is_custom_dev_subpath(sub, custom_device_paths)
                    {
                        return true;
                    }
                    i = abs + 5 + end;
                } else {
                    i = abs + 5;
                }
                continue;
            }
        }
        i = abs + 1;
    }
    false
}

struct PendingHeredoc<'a> {
    delim: Cow<'a, str>,
    strip_tabs: bool,
}

#[inline]
fn is_heredoc_delim_stop(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
}

#[inline]
fn is_word_stop(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
    )
}

fn skip_pending_heredocs(script: &str, i: &mut usize, pending: &mut Vec<PendingHeredoc<'_>>) {
    let bytes = script.as_bytes();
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
            let mut s = &script[start..line_end];
            if let Some(stripped) = s.strip_suffix('\r') {
                s = stripped;
            }
            if hd.strip_tabs {
                s = s.trim_start_matches('\t');
            }
            if s == hd.delim.as_ref() {
                break;
            }
        }
    }
}

/// Quote-aware scanner for `$(...)` starting immediately after `$(`.
/// Returns `(sub_end, next_index)` where `script[start..sub_end]` is the inner command.
fn scan_command_substitution(script: &str, start: usize, depth: usize) -> (usize, usize) {
    let bytes = script.as_bytes();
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
                    let (_, next_i) = scan_command_substitution(script, i + 2, depth + 1);
                    i = next_i;
                    continue;
                }
                if bytes[i] == b'`' {
                    i = skip_backtick_substitution(bytes, i + 1);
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
            i = skip_backtick_substitution(bytes, i + 1);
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
            let (_, next_i) = scan_command_substitution(script, i + 2, depth + 1);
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

/// Skip past a backtick command substitution starting immediately after the opening `` ` ``.
#[inline]
fn skip_backtick_substitution(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    while i < len && bytes[i] != b'`' {
        if bytes[i] == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        i += 1;
    }
    if i < len { i + 1 } else { i }
}

/// Scan a backtick command substitution starting immediately after the opening `` ` ``,
/// borrowing directly from `script` when no backslash escapes are present.
fn scan_backtick_substitution<'a>(script: &'a str, start: usize) -> (Cow<'a, str>, usize) {
    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut out: Option<Vec<u8>> = None;
    while i < len && bytes[i] != b'`' {
        if bytes[i] == b'\\' && i + 1 < len {
            let buf = out.get_or_insert_with(|| bytes[start..i].to_vec());
            let next = bytes[i + 1];
            if matches!(next, b'$' | b'`' | b'\\' | b'"') {
                buf.push(next);
            } else {
                buf.push(b'\\');
                buf.push(next);
            }
            i += 2;
            continue;
        }
        if let Some(buf) = out.as_mut() {
            buf.push(bytes[i]);
        }
        i += 1;
    }
    let next_i = if i < len { i + 1 } else { i };
    let content = match out {
        None => Cow::Borrowed(&script[start..i]),
        Some(buf) => match String::from_utf8(buf) {
            Ok(s) => Cow::Owned(s),
            Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        },
    };
    (content, next_i)
}

/// Scan an arithmetic expansion `$((...))` or compound command `((...))` starting immediately
/// after `((`, inspecting any embedded command substitutions independently and short-circuiting
/// as soon as one requires the OS Sandbox.
fn scan_arith_expr(
    script: &str,
    start: usize,
    custom_device_paths: &[&str],
    depth: usize,
) -> (usize, bool) {
    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut paren_depth = 0usize;
    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') && depth < MAX_SUBST_DEPTH {
            if bytes.get(i + 2) == Some(&b'(') {
                let (next_i, req) =
                    scan_arith_expr(script, i + 3, custom_device_paths, depth + 1);
                if req {
                    return (next_i, true);
                }
                i = next_i;
                continue;
            }
            let (sub_end, next_i) = scan_command_substitution(script, i + 2, depth + 1);
            if script_requires_os_sandbox_inner(
                &script[i + 2..sub_end],
                custom_device_paths,
                depth + 1,
            ) {
                return (next_i, true);
            }
            i = next_i;
            continue;
        }
        if bytes[i] == b'`' && depth < MAX_SUBST_DEPTH {
            let (sub_src, next_i) = scan_backtick_substitution(script, i + 1);
            if script_requires_os_sandbox_inner(&sub_src, custom_device_paths, depth + 1) {
                return (next_i, true);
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
                return (i + 2, false);
            }
            return (i + 1, false);
        }
        i += 1;
    }
    (len, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitParseState {
    None,
    Scanning,
    ExpectFlagArg,
    AfterRemote,
}

/// Streaming single-pass command-position state machine eliminating intermediate token vectors.
struct RouteScanState {
    at_command_start: bool,
    active_wrapper: Option<PrefixWrapper>,
    expect_wrapper_flag_arg: bool,
    skip_next_redir_target: bool,
    git_state: GitParseState,
}

impl RouteScanState {
    #[inline]
    fn new() -> Self {
        Self {
            at_command_start: true,
            active_wrapper: None,
            expect_wrapper_flag_arg: false,
            skip_next_redir_target: false,
            git_state: GitParseState::None,
        }
    }

    #[inline]
    fn on_sep(&mut self) {
        self.at_command_start = true;
        self.active_wrapper = None;
        self.expect_wrapper_flag_arg = false;
        self.skip_next_redir_target = false;
        self.git_state = GitParseState::None;
    }

    #[inline]
    fn on_redir(&mut self) {
        self.skip_next_redir_target = true;
    }

    /// Process a single parsed word token; returns `true` to short-circuit to [`ShellRoute::Os`].
    #[inline]
    fn on_word(
        &mut self,
        val: &str,
        quoted: bool,
        only_quoted: bool,
        env_assignable: bool,
        custom_device_paths: &[&str],
    ) -> bool {
        let quoted_direct_kernel = only_quoted
            && quoted
            && (val.starts_with("/proc/") || val.starts_with("/sys/") || val.starts_with("/dev/"));
        if (!only_quoted || quoted_direct_kernel)
            && references_os_kernel_path(val, custom_device_paths)
        {
            return true;
        }

        if self.skip_next_redir_target {
            self.skip_next_redir_target = false;
            return false;
        }

        match self.git_state {
            GitParseState::None => {}
            GitParseState::ExpectFlagArg => {
                self.git_state = GitParseState::Scanning;
                return false;
            }
            GitParseState::Scanning => {
                if is_git_flag_with_arg(val) {
                    self.git_state = GitParseState::ExpectFlagArg;
                    return false;
                }
                if val.starts_with('-') {
                    return false;
                }
                if is_os_git_write_subcommand(val) {
                    return true;
                }
                if val == "remote" {
                    self.git_state = GitParseState::AfterRemote;
                    return false;
                }
                self.git_state = GitParseState::None;
                return false;
            }
            GitParseState::AfterRemote => {
                self.git_state = GitParseState::None;
                return is_os_git_remote_write_subcommand(val);
            }
        }

        if !self.at_command_start {
            return false;
        }

        if self.expect_wrapper_flag_arg {
            self.expect_wrapper_flag_arg = false;
            return false;
        }

        if let Some(wrapper) = self.active_wrapper {
            if val == "--" {
                self.active_wrapper = None;
                return false;
            }
            if wrapper.takes_flag_arg(val) {
                self.expect_wrapper_flag_arg = true;
                return false;
            }
            if val.starts_with('-') {
                return false;
            }
            if env_assignable
                && matches!(wrapper, PrefixWrapper::Env | PrefixWrapper::Sudo)
                && is_env_assignment(val)
            {
                return false;
            }
            self.active_wrapper = None;
        }

        if env_assignable && is_env_assignment(val) {
            return false;
        }

        let base = command_basename(val);
        if !quoted && is_shell_command_prefix_keyword(base) {
            return false;
        }
        if !quoted
            && let Some(wrapper) = PrefixWrapper::from_command(base)
        {
            self.active_wrapper = Some(wrapper);
            return false;
        }

        if is_os_sandbox_command(base) {
            return true;
        }
        if base == "git" {
            self.at_command_start = false;
            self.git_state = GitParseState::Scanning;
            return false;
        }

        self.at_command_start = false;
        false
    }
}

/// Single-pass streaming shell router skipping comments (`#...`), heredoc bodies,
/// arithmetic expressions, and distinguishing quoted strings from unquoted tokens while
/// recursively inspecting command substitutions (`$(...)`, `` `...` ``, `<(...)`, `>(...)`)
/// independently with immediate short-circuit on the first OS trigger and zero heap allocations
/// on the common unquoted/simple-quoted path.
fn script_requires_os_sandbox_inner(
    script: &str,
    custom_device_paths: &[&str],
    depth: usize,
) -> bool {
    if depth > MAX_SUBST_DEPTH {
        return false;
    }

    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut state = RouteScanState::new();
    let mut pending_heredocs: Vec<PendingHeredoc<'_>> = Vec::new();
    let mut scratch: Vec<u8> = Vec::new();

    while i < len {
        let ch = bytes[i];

        if matches!(ch, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }

        if ch == b'\n' {
            state.on_sep();
            i += 1;
            if !pending_heredocs.is_empty() {
                skip_pending_heredocs(script, &mut i, &mut pending_heredocs);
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
                let (sub_end, next_i) = scan_command_substitution(script, i + 2, depth + 1);
                if script_requires_os_sandbox_inner(
                    &script[i + 2..sub_end],
                    custom_device_paths,
                    depth + 1,
                ) {
                    return true;
                }
                if state.on_word("", false, false, false, custom_device_paths) {
                    return true;
                }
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
                let delim_start = i;
                let mut delim_owned: Option<String> = None;
                // Fast path: plain unquoted delimiter or single-quoted `'DELIM'`.
                if i < len && bytes[i] == b'\'' {
                    let q_start = i + 1;
                    let mut q_end = q_start;
                    while q_end < len && bytes[q_end] != b'\'' {
                        q_end += 1;
                    }
                    let after_q = if q_end < len { q_end + 1 } else { q_end };
                    if after_q >= len || is_heredoc_delim_stop(bytes[after_q]) {
                        i = after_q;
                        if q_end > q_start {
                            pending_heredocs.push(PendingHeredoc {
                                delim: Cow::Borrowed(&script[q_start..q_end]),
                                strip_tabs,
                            });
                        }
                        continue;
                    }
                }
                while i < len && !is_heredoc_delim_stop(bytes[i]) {
                    let c = bytes[i];
                    if c == b'\'' || c == b'"' {
                        let buf =
                            delim_owned.get_or_insert_with(|| script[delim_start..i].to_string());
                        let q = c;
                        i += 1;
                        let seg_start = i;
                        while i < len && bytes[i] != q {
                            i += 1;
                        }
                        buf.push_str(&script[seg_start..i]);
                        if i < len {
                            i += 1;
                        }
                    } else if c == b'\\' && i + 1 < len {
                        let buf =
                            delim_owned.get_or_insert_with(|| script[delim_start..i].to_string());
                        buf.push(bytes[i + 1] as char);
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
                        if let Some(buf) = delim_owned.as_mut() {
                            buf.push_str(&script[start..i]);
                        }
                    }
                }
                let delim = match delim_owned {
                    None => Cow::Borrowed(&script[delim_start..i]),
                    Some(s) => Cow::Owned(s),
                };
                if !delim.is_empty() {
                    pending_heredocs.push(PendingHeredoc { delim, strip_tabs });
                }
                continue;
            }

            let op = bytes[redir_pos];
            state.on_redir();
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
            state.on_redir();
            i += if bytes.get(i + 2) == Some(&b'>') { 3 } else { 2 };
            continue;
        }

        // Arithmetic compound command `((...))`.
        if ch == b'(' && bytes.get(i + 1) == Some(&b'(') {
            let (next_i, sub_req) = scan_arith_expr(script, i + 2, custom_device_paths, depth + 1);
            if sub_req {
                return true;
            }
            if state.on_word("", false, false, false, custom_device_paths) {
                return true;
            }
            i = next_i;
            continue;
        }

        if matches!(ch, b';' | b'&' | b'|' | b'(' | b')') {
            state.on_sep();
            if (matches!(ch, b'&' | b'|' | b';') && bytes.get(i + 1) == Some(&ch))
                || (ch == b'|' && bytes.get(i + 1) == Some(&b'&'))
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // Fast path 1: pure single-quoted word `'...'` terminated by word boundary (zero copy).
        if ch == b'\'' {
            let content_start = i + 1;
            let mut j = content_start;
            while j < len && bytes[j] != b'\'' {
                j += 1;
            }
            let after = if j < len { j + 1 } else { j };
            if after >= len || is_word_stop(bytes[after]) {
                let val = &script[content_start..j];
                i = after;
                if state.on_word(val, true, true, false, custom_device_paths) {
                    return true;
                }
                continue;
            }
        }

        // Fast path 2: pure double-quoted word `"..."` with no escapes/substitutions (zero copy).
        if ch == b'"' {
            let content_start = i + 1;
            let mut j = content_start;
            let mut simple = true;
            while j < len && bytes[j] != b'"' {
                let b = bytes[j];
                if b == b'\\' || b == b'`' || (b == b'$' && bytes.get(j + 1) == Some(&b'(')) {
                    simple = false;
                    break;
                }
                j += 1;
            }
            if simple {
                let after = if j < len { j + 1 } else { j };
                if after >= len || is_word_stop(bytes[after]) {
                    let val = &script[content_start..j];
                    i = after;
                    if state.on_word(val, true, true, false, custom_device_paths) {
                        return true;
                    }
                    continue;
                }
            }
        }

        // Fast path 3: pure unquoted word with no quotes, escapes, or substitutions (zero copy).
        let word_start = i;
        while i < len {
            let c = bytes[i];
            if is_word_stop(c)
                || matches!(c, b'\'' | b'"' | b'\\' | b'`')
                || (c == b'$' && bytes.get(i + 1) == Some(&b'('))
            {
                break;
            }
            i += 1;
        }
        if i >= len || is_word_stop(bytes[i]) {
            if i > word_start {
                let val = &script[word_start..i];
                if state.on_word(val, false, false, true, custom_device_paths) {
                    return true;
                }
            }
            continue;
        }

        // General path: mixed quotes, escapes, or substitutions; reuse `scratch` buffer.
        scratch.clear();
        let mut had_quote = false;
        let mut only_quoted = i == word_start;
        let mut had_subst = false;
        let mut quoted_before_eq = false;
        let mut seen_eq = bytes[word_start..i].contains(&b'=');
        if i > word_start {
            scratch.extend_from_slice(&bytes[word_start..i]);
        }

        while i < len {
            let c = bytes[i];
            if is_word_stop(c) {
                break;
            }
            if c == b'$' && bytes.get(i + 1) == Some(&b'(') {
                had_subst = true;
                only_quoted = false;
                if bytes.get(i + 2) == Some(&b'(') {
                    let (next_i, sub_req) =
                        scan_arith_expr(script, i + 3, custom_device_paths, depth + 1);
                    if sub_req {
                        return true;
                    }
                    i = next_i;
                } else {
                    let (sub_end, next_i) = scan_command_substitution(script, i + 2, depth + 1);
                    if script_requires_os_sandbox_inner(
                        &script[i + 2..sub_end],
                        custom_device_paths,
                        depth + 1,
                    ) {
                        return true;
                    }
                    i = next_i;
                }
                continue;
            }
            if c == b'`' {
                had_subst = true;
                only_quoted = false;
                let (sub_src, next_i) = scan_backtick_substitution(script, i + 1);
                if script_requires_os_sandbox_inner(&sub_src, custom_device_paths, depth + 1) {
                    return true;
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
                scratch.extend_from_slice(&bytes[start..i]);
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
                        scratch.push(bytes[i + 1]);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
                        had_subst = true;
                        if bytes.get(i + 2) == Some(&b'(') {
                            let (next_i, sub_req) =
                                scan_arith_expr(script, i + 3, custom_device_paths, depth + 1);
                            if sub_req {
                                return true;
                            }
                            i = next_i;
                        } else {
                            let (sub_end, next_i) =
                                scan_command_substitution(script, i + 2, depth + 1);
                            if script_requires_os_sandbox_inner(
                                &script[i + 2..sub_end],
                                custom_device_paths,
                                depth + 1,
                            ) {
                                return true;
                            }
                            i = next_i;
                        }
                        continue;
                    }
                    if bytes[i] == b'`' {
                        had_subst = true;
                        let (sub_src, next_i) = scan_backtick_substitution(script, i + 1);
                        if script_requires_os_sandbox_inner(
                            &sub_src,
                            custom_device_paths,
                            depth + 1,
                        ) {
                            return true;
                        }
                        i = next_i;
                        continue;
                    }
                    scratch.push(bytes[i]);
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
                scratch.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            only_quoted = false;
            if c == b'=' {
                seen_eq = true;
            }
            scratch.push(c);
            i += 1;
        }

        if !scratch.is_empty() || had_quote || had_subst {
            let val: Cow<'_, str> = match std::str::from_utf8(&scratch) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => String::from_utf8_lossy(&scratch),
            };
            if state.on_word(
                val.as_ref(),
                had_quote,
                only_quoted,
                !quoted_before_eq,
                custom_device_paths,
            ) {
                return true;
            }
        }
    }

    false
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
    if let Some(explicit) = parse_explicit_directive(trimmed) {
        return explicit;
    }
    if !posix_os_available || trimmed.is_empty() {
        return ShellRoute::Bash;
    }
    if script_requires_os_sandbox_inner(trimmed, custom_device_paths, 0) {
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
    let mut iter = first_line.split_ascii_whitespace();
    let mut cmd = command_basename(iter.next()?);
    if cmd == "env" {
        let mut end_of_opts = false;
        let mut resolved = None;
        while let Some(tok) = iter.next() {
            if !end_of_opts {
                if tok == "--" {
                    end_of_opts = true;
                    continue;
                }
                if matches!(tok, "-u" | "-C" | "--unset" | "--chdir") {
                    let _ = iter.next();
                    continue;
                }
                if tok.starts_with('-') {
                    continue;
                }
            }
            if is_env_assignment(tok) {
                continue;
            }
            resolved = Some(command_basename(tok));
            break;
        }
        cmd = resolved?;
    }
    if cmd.is_empty() || is_shell_interpreter(cmd) {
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

    #[test]
    fn streaming_router_handles_quoted_paths_process_subst_heredocs_and_short_circuit() {
        // Direct quoted kernel paths route to OS; prose containing them stays on Bash.
        assert_eq!(select_shell_route("cat '/proc/cpuinfo'", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat \"/sys/kernel/osrelease\"", true), ShellRoute::Os);
        assert_eq!(select_shell_route("echo '/dev/null'", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("echo '/dev/loop0'", true), ShellRoute::Os);
        assert_eq!(select_shell_route("echo 'read /proc/cpuinfo'", true), ShellRoute::Bash);

        // Multiple custom devices + mixed /dev/ and /proc/ in one token.
        assert_eq!(
            select_shell_route_with_devices(
                "cat /dev/custom0 /dev/custom1",
                true,
                &["/dev/custom0", "/dev/custom1"]
            ),
            ShellRoute::Bash
        );
        assert_eq!(
            select_shell_route_with_devices(
                "echo /dev/custom0=/proc/1",
                true,
                &["/dev/custom0"]
            ),
            ShellRoute::Os
        );

        // Process substitutions `<(cmd)` and `>(cmd)`.
        assert_eq!(select_shell_route("diff <(ps) <(echo a)", true), ShellRoute::Os);
        assert_eq!(select_shell_route("diff <(ls) <(echo a) ps", true), ShellRoute::Bash);

        // Tab-stripped heredoc `<<-EOF` ignores OS commands inside body.
        assert_eq!(
            select_shell_route("cat <<-EOF\n\tapt-get update\n\t/proc/cpuinfo\n\tEOF\necho ok", true),
            ShellRoute::Bash
        );

        // Mid-command redirections between wrapper flags and target command.
        assert_eq!(
            select_shell_route("env -u 2>/dev/null FOO make", true),
            ShellRoute::Os
        );
        assert_eq!(
            select_shell_route("env -u 2>/dev/null ps echo ok", true),
            ShellRoute::Bash
        );

        // Separator immediately after `git -C` resets git state cleanly.
        assert_eq!(select_shell_route("git -C; ps", true), ShellRoute::Os);
        assert_eq!(select_shell_route("git -C; echo commit", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("git remote -v", true), ShellRoute::Bash);

        // Env assignment with quoted value still skips to command position.
        assert_eq!(select_shell_route("FOO=\"bar\" make all", true), ShellRoute::Os);
        assert_eq!(select_shell_route("FOO='bar' echo make", true), ShellRoute::Bash);

        // Redirect targeting an OS device still triggers OS routing.
        assert_eq!(select_shell_route("echo hi >/dev/loop0", true), ShellRoute::Os);
    }
}
