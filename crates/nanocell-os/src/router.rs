//! Shell routing and directive classification shared by pure-Rust `NanocellSession`
//! when deciding between **Core Sandbox** (`bash`) and **OS Sandbox** (`os`).

use std::sync::OnceLock;

use regex::Regex;

/// Target shell layer selected by [`select_shell_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellRoute {
    Bash,
    Os,
}

fn compile_regex(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

fn os_directive_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_regex(r"^(?:#!os|#\s*@runtime\s+os)[ \t]*(?:\r?\n|$)"))
        .as_ref()
}

fn core_directive_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_regex(r"^(?:#!core|#\s*@runtime\s+core)[ \t]*(?:\r?\n|$)"))
        .as_ref()
}

fn os_command_patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        let raw = [
            r"(?:^|[;&|(\s])(?:ps|free|dmesg|mount|umount|ip|ifconfig|ping|vi|ash|apk|apt|apt-get|make|gcc|cc)(?:$|[\s;&|)])",
            r"(?:^|[;&|(\s])git\s+(?:(?:-C|-c|--git-dir|--work-tree)\s+\S+\s+|(?:--git-dir|--work-tree|--no-pager|--bare)\S*\s+)*(?:add|am|apply|archive|bisect|checkout|cherry-pick|clean|clone|commit|daemon|fetch|gc|init|merge|mv|notes|pull|push|rebase|reflog|remote\s+(?:add|remove|rm|rename|set-url|prune|update)|reset|restore|revert|rm|sparse-checkout|stash|submodule|switch|worktree)(?:$|[\s;&|)])",
            r"(?:^|[;&|(\s])uname\b",
        ];
        raw.into_iter().filter_map(compile_regex).collect()
    })
}

/// Returns `true` when `script` references Linux kernel pseudo-filesystems (`/proc/`, `/sys/`,
/// or non-standard `/dev/*` devices outside Nanocell's built-in DevFS).
fn references_os_kernel_fs(script: &str) -> bool {
    if script.contains("/proc/") || script.contains("/sys/") {
        return true;
    }
    const CORE_DEV_PREFIXES: &[&str] = &[
        "null", "zero", "full", "urandom", "random", "tty", "stdin", "stdout", "stderr", "fd/",
    ];
    let mut rest = script;
    while let Some(idx) = rest.find("/dev/") {
        let after = &rest[idx + 5..];
        let matched_core = CORE_DEV_PREFIXES.iter().any(|allowed| {
            if allowed.ends_with('/') {
                after.starts_with(allowed)
            } else if let Some(tail) = after.strip_prefix(allowed) {
                tail.is_empty()
                    || !tail
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            } else {
                false
            }
        });
        if !matched_core {
            return true;
        }
        rest = after;
    }
    false
}

/// Returns `true` when `script` starts with an explicit `#!os` or `# @runtime os` directive.
pub fn has_explicit_os_directive(script: &str) -> bool {
    let trimmed = script.trim();
    os_directive_re().is_some_and(|re| re.is_match(trimmed))
}

/// Returns `true` when `script` starts with an explicit `#!core` or `# @runtime core` directive.
pub fn has_explicit_core_directive(script: &str) -> bool {
    let trimmed = script.trim();
    core_directive_re().is_some_and(|re| re.is_match(trimmed))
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
    if references_os_kernel_fs(trimmed) {
        return ShellRoute::Os;
    }
    if os_command_patterns().iter().any(|re| re.is_match(trimmed)) {
        return ShellRoute::Os;
    }
    ShellRoute::Bash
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
        assert_eq!(select_shell_route("git commit -m hi", true), ShellRoute::Os);
        assert_eq!(select_shell_route("git commit -m hi", false), ShellRoute::Bash);
        assert_eq!(select_shell_route("apt-get update", true), ShellRoute::Os);
        assert_eq!(select_shell_route("uname -a", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat /proc/cpuinfo", true), ShellRoute::Os);
        assert_eq!(select_shell_route("cat /dev/null", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("cat /dev/urandom | head -c 4", true), ShellRoute::Bash);
        assert_eq!(select_shell_route("ls /dev/loop0", true), ShellRoute::Os);
        assert!(!has_explicit_os_directive("#!os echo hi"));
        assert_eq!(select_shell_route("ps; echo ok", true), ShellRoute::Os);
        assert_eq!(select_shell_route("(free)", true), ShellRoute::Os);
        assert_eq!(select_shell_route("dmesg|head", true), ShellRoute::Os);
    }
}
