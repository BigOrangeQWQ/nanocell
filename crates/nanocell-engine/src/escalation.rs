use serde::{Deserialize, Serialize};

/// Structured Core Sandbox -> OS Sandbox escalation hint emitted directly by Rust execution
/// layers so host orchestrators (TypeScript, Rust, C-ABI FFI) do not need fragile `stderr` regexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EscalationHint {
    /// WASI shell exited 127 (`command not found`).
    CommandNotFound,
    /// Bash invoked an embedded interpreter (`python3`/`node`/`ts`) that hit an unsupported feature.
    InterpreterUnsupported,
    /// Pure-Rust WASI tool (`curl`/`git`) reported an unsupported flag, protocol, or write/network op.
    ToolUnsupported,
    /// QuickJS hit ESM module syntax or a Node.js global/module unavailable in QuickJS.
    QuickjsUnsupported,
    /// Monty hit `ModuleNotFoundError` / `NotImplementedError`.
    MontyUnsupported,
}

impl EscalationHint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommandNotFound => "command-not-found",
            Self::InterpreterUnsupported => "interpreter-unsupported",
            Self::ToolUnsupported => "tool-unsupported",
            Self::QuickjsUnsupported => "quickjs-unsupported",
            Self::MontyUnsupported => "monty-unsupported",
        }
    }
}

/// ASCII case-insensitive substring check without allocating lowercased copies.
pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Returns `true` when a WASI `nanocell-curl` error indicates an unsupported protocol or CLI
/// option that can automatically escalate to full `curl` in the OS Sandbox.
pub fn is_curl_unsupported_error(text: &str) -> bool {
    if text.is_empty() || !text.contains("curl:") {
        return false;
    }
    for line in text.lines() {
        let Some(pos) = line.find("curl:") else {
            continue;
        };
        let rest = line[pos + "curl:".len()..].trim_start();
        if let Some(after1) = rest.strip_prefix("(1)")
            && contains_ascii_ci(after1, "protocol")
            && contains_ascii_ci(after1, "not supported")
        {
            return true;
        }
        if let Some(after2) = rest.strip_prefix("(2)")
            && (contains_ascii_ci(after2, "is not supported")
                || contains_ascii_ci(after2, "are not supported")
                || (contains_ascii_ci(after2, "option -")
                    && contains_ascii_ci(after2, "is unknown")))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when a WASI `gitoxide` (`nanocell-git`) error indicates a write, network,
/// or unsupported read-only subcommand/flag that requires full `git` in the OS Sandbox.
pub fn is_git_unsupported_error(text: &str) -> bool {
    contains_ascii_ci(
        text,
        "nanocell-git: unsupported in read-only mode (requires os sandbox):",
    )
}

/// Detect whether a WASI shell / toolbox execution failure warrants automatic OS Sandbox escalation.
///
/// Embedded interpreter escalation (`InterpreterUnsupported` for Monty/QuickJS) is layered
/// on top by `nanocell-core::CoreExecutor` so `nanocell-engine` stays purely WASI/Wasmtime.
pub fn detect_shell_escalation_hint(exit_code: i32, stderr: &str) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    if exit_code == 127 && contains_ascii_ci(stderr, "command not found") {
        return Some(EscalationHint::CommandNotFound);
    }
    if is_curl_unsupported_error(stderr) || is_git_unsupported_error(stderr) {
        return Some(EscalationHint::ToolUnsupported);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_wasi_escalation_hints() {
        assert_eq!(
            detect_shell_escalation_hint(127, "brush: foo: command not found\n"),
            Some(EscalationHint::CommandNotFound)
        );
        assert_eq!(
            detect_shell_escalation_hint(
                1,
                "nanocell-git: unsupported in read-only mode (requires OS Sandbox): commit\n"
            ),
            Some(EscalationHint::ToolUnsupported)
        );
        assert_eq!(
            detect_shell_escalation_hint(2, "curl: (2) option --resolve: is unknown\n"),
            Some(EscalationHint::ToolUnsupported)
        );
        assert_eq!(detect_shell_escalation_hint(0, ""), None);
    }
}
