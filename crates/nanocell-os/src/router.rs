//! Shell routing, directive classification, and non-shell inline shebang wrapping shared
//! by pure-Rust `NanocellSession` and `nanocell-os` backends when coordinating **Core Sandbox**
//! (`bash`) and **OS Sandbox** (`os`).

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

/// Shell prefix keywords / wrapper commands after which the next token is still in command position.
const SHELL_COMMAND_PREFIX_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "do", "while", "until", "!", "time", "exec", "command",
    "builtin", "nohup",
];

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

fn references_os_kernel_path(text: &str, custom_devices: &HashSet<&str>) -> bool {
    if text.contains("/proc/") || text.contains("/sys/") {
        return true;
    }
    let mut rest = text;
    while let Some(idx) = rest.find("/dev/") {
        let after = &rest[idx + 5..];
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
            rest = &after[end..];
        } else {
            rest = after;
        }
    }
    false
}

#[derive(Debug)]
enum ShellToken {
    Sep,
    Word { value: String, quoted: bool },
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

/// Lightweight single-pass shell tokenizer skipping comments (`#...`), heredoc bodies,
/// and distinguishing quoted strings from unquoted tokens while still inspecting command
/// substitutions (`$(...)` and `` `...` ``) inside double quotes.
fn tokenize_shell_for_routing(
    script: &str,
    custom_devices: &HashSet<&str>,
    depth: usize,
) -> (Vec<ShellToken>, bool) {
    let mut tokens = Vec::new();
    let mut has_kernel_path = false;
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

        // Heredoc `<<` / `<<-` (excluding `<<<` here-string).
        if ch == b'<' && bytes.get(i + 1) == Some(&b'<') && bytes.get(i + 2) != Some(&b'<') {
            i += 2;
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
                    while i < len && !is_heredoc_delim_stop(bytes[i]) && !matches!(bytes[i], b'\'' | b'"' | b'\\') {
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

        if matches!(ch, b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}') {
            tokens.push(ShellToken::Sep);
            if matches!(ch, b'&' | b'|' | b';') && bytes.get(i + 1) == Some(&ch) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if ch == b'`' {
            tokens.push(ShellToken::Sep);
            i += 1;
            continue;
        }

        if ch == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) != Some(&b'(') {
            tokens.push(ShellToken::Sep);
            i += 2;
            continue;
        }

        if ch == b'<' || ch == b'>' {
            if bytes.get(i + 1) == Some(&ch) || bytes.get(i + 1) == Some(&b'&') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        let mut word = Vec::new();
        let mut had_quote = false;
        let mut only_quoted = true;

        while i < len {
            let c = bytes[i];
            if matches!(
                c,
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`'
            ) {
                break;
            }
            if c == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) != Some(&b'(') {
                break;
            }
            if c == b'\'' {
                had_quote = true;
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
                i += 1;
                while i < len && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < len {
                        word.push(bytes[i + 1]);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'$'
                        && bytes.get(i + 1) == Some(&b'(')
                        && bytes.get(i + 2) != Some(&b'(')
                    {
                        let mut paren_depth = 1usize;
                        let sub_start = i + 2;
                        i += 2;
                        while i < len && paren_depth > 0 {
                            if bytes[i] == b'\\' && i + 1 < len {
                                i += 2;
                                continue;
                            }
                            if bytes[i] == b'(' {
                                paren_depth += 1;
                            } else if bytes[i] == b')' {
                                paren_depth -= 1;
                            }
                            i += 1;
                        }
                        let sub_end = if paren_depth == 0 {
                            i.saturating_sub(1).max(sub_start)
                        } else {
                            i
                        };
                        let sub_src = String::from_utf8_lossy(&bytes[sub_start..sub_end]);
                        let (sub_tokens, sub_kp) =
                            tokenize_shell_for_routing(&sub_src, custom_devices, depth + 1);
                        if sub_kp {
                            has_kernel_path = true;
                        }
                        tokens.push(ShellToken::Sep);
                        tokens.extend(sub_tokens);
                        tokens.push(ShellToken::Sep);
                        continue;
                    }
                    if bytes[i] == b'`' {
                        let sub_start = i + 1;
                        i += 1;
                        while i < len && bytes[i] != b'`' {
                            if bytes[i] == b'\\' && i + 1 < len {
                                i += 2;
                                continue;
                            }
                            i += 1;
                        }
                        let sub_src = String::from_utf8_lossy(&bytes[sub_start..i]);
                        if i < len {
                            i += 1;
                        }
                        let (sub_tokens, sub_kp) =
                            tokenize_shell_for_routing(&sub_src, custom_devices, depth + 1);
                        if sub_kp {
                            has_kernel_path = true;
                        }
                        tokens.push(ShellToken::Sep);
                        tokens.extend(sub_tokens);
                        tokens.push(ShellToken::Sep);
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
                word.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            only_quoted = false;
            word.push(c);
            i += 1;
        }

        if !word.is_empty() {
            let value = String::from_utf8_lossy(&word).into_owned();
            let quoted_direct_kernel = only_quoted
                && had_quote
                && (value.starts_with("/proc/")
                    || value.starts_with("/sys/")
                    || value.starts_with("/dev/"));
            if (!only_quoted || quoted_direct_kernel)
                && references_os_kernel_path(&value, custom_devices)
            {
                has_kernel_path = true;
            }
            tokens.push(ShellToken::Word {
                value,
                quoted: had_quote,
            });
        }
    }

    (tokens, has_kernel_path)
}

fn is_os_git_invocation(tokens: &[ShellToken], git_idx: usize) -> bool {
    let mut i = git_idx + 1;
    while i < tokens.len() {
        let ShellToken::Word { value, .. } = &tokens[i] else {
            return false;
        };
        let val = value.as_str();
        if GIT_FLAGS_WITH_ARG.contains(&val) {
            i += 2;
            continue;
        }
        if val.starts_with('-') {
            i += 1;
            continue;
        }
        if OS_GIT_WRITE_SUBCOMMANDS.contains(&val) {
            return true;
        }
        if val == "remote"
            && let Some(ShellToken::Word { value: next, .. }) = tokens.get(i + 1)
            && OS_GIT_REMOTE_WRITE_SUBCOMMANDS.contains(&next.as_str())
        {
            return true;
        }
        return false;
    }
    false
}

fn script_requires_os_sandbox(script: &str, custom_device_paths: &[&str]) -> bool {
    let custom_devices: HashSet<&str> = custom_device_paths.iter().copied().collect();
    let (tokens, has_kernel_path) = tokenize_shell_for_routing(script, &custom_devices, 0);
    if has_kernel_path {
        return true;
    }

    let mut at_command_start = true;
    let mut in_env_wrapper = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let (val, quoted) = match &tokens[i] {
            ShellToken::Sep => {
                at_command_start = true;
                in_env_wrapper = false;
                i += 1;
                continue;
            }
            ShellToken::Word { value, quoted } => (value.as_str(), *quoted),
        };

        if !at_command_start {
            i += 1;
            continue;
        }

        if !quoted && is_env_assignment(val) {
            i += 1;
            continue;
        }

        if in_env_wrapper {
            if matches!(val, "-u" | "-C" | "--chdir") {
                i += 2;
                continue;
            }
            if val.starts_with('-') {
                i += 1;
                continue;
            }
            in_env_wrapper = false;
        }

        let base = command_basename(val);
        if !quoted && SHELL_COMMAND_PREFIX_KEYWORDS.contains(&base) {
            i += 1;
            continue;
        }
        if !quoted && base == "env" {
            in_env_wrapper = true;
            i += 1;
            continue;
        }

        if OS_SANDBOX_COMMANDS.contains(&base) {
            return true;
        }
        if base == "git" && is_os_git_invocation(&tokens, i) {
            return true;
        }

        at_command_start = false;
        i += 1;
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
///   (so Windows `native` AppContainer never intercepts Linux bash scripts).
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
        while idx < tokens.len() && (tokens[idx] == "-S" || tokens[idx].starts_with('-')) {
            idx += 1;
        }
        cmd = command_basename(tokens.get(idx)?);
    }
    if cmd.is_empty() || SHELL_INTERPRETERS.contains(&cmd) {
        return None;
    }

    let mut delim = "NANOCELL_SHEBANG_EOF".to_string();
    while script.contains(&delim) {
        delim.push_str("_X");
    }
    let trailing_nl = if script.ends_with('\n') { "" } else { "\n" };
    Some(format!(
        "__nc_sb=$(mktemp \"${{TMPDIR:-/tmp}}/nanocell-sb-XXXXXX\" </dev/null 2>/dev/null || mktemp \"$PWD/.nanocell-sb-XXXXXX\" </dev/null) || exit 1\n\
cat > \"$__nc_sb\" <<'{delim}'\n\
{script}{trailing_nl}{delim}\n\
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
}
