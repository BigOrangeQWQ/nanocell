use serde::{Deserialize, Serialize};

/// Structured L1/L2 -> L3 escalation hint emitted directly by the Rust execution engines
/// so host orchestrators (TypeScript, Rust, C-ABI FFI) do not need fragile `stderr` regexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EscalationHint {
    /// L2 shell exited 127 (`command not found`).
    CommandNotFound,
    /// L2 Bash invoked an embedded L1 interpreter (`python3`/`node`/`ts`) that hit an unsupported feature.
    InterpreterUnsupported,
    /// L2 pure-Rust WASI tool (`curl`/`git`) reported an unsupported flag, protocol, or write/network op.
    ToolUnsupported,
    /// L1 QuickJS hit ESM module syntax or a Node.js global/module unavailable in QuickJS.
    QuickjsUnsupported,
    /// L1 Monty hit `ModuleNotFoundError` / `NotImplementedError`.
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

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(word) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let right_idx = idx + wlen;
        let right_ok = right_idx == bytes.len() || !is_word_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Returns `true` when an L2 `nanocell-curl` error indicates an unsupported protocol or CLI option
/// that can automatically escalate to full `curl` on L3.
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

/// Returns `true` when an L2 `gitoxide` (`nanocell-git`) error indicates a write, network,
/// or unsupported read-only subcommand/flag that requires full `git` on L3.
pub fn is_git_unsupported_error(text: &str) -> bool {
    contains_ascii_ci(text, "nanocell-git: unsupported in l2 read-only mode (requires l3):")
}

/// Returns `true` when a Monty (L1/L2 Python) error indicates a missing module or unimplemented
/// Python feature that can escalate to full CPython on L3.
pub fn is_monty_unsupported_error(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    contains_word(text, "ModuleNotFoundError")
        || contains_word(text, "NoModule")
        || contains_ascii_ci(text, "no module named")
        || contains_word(text, "NotImplementedError")
        || contains_word(text, "NotImpl")
}

/// Returns `true` when a QuickJS (L1 JS/TS) error indicates ESM module syntax or a Node.js
/// runtime global/module not provided by L1 QuickJS that can escalate to full Node.js on L3.
pub fn is_quickjs_unsupported_error(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if contains_ascii_ci(text, "cannot be used outside of module code")
        || contains_ascii_ci(text, "could not load module")
    {
        return true;
    }
    if let Some(idx) = text.find("Cannot find module ") {
        let rest = &text[idx + "Cannot find module ".len()..];
        if let Some(quote) = rest.bytes().next()
            && (quote == b'\'' || quote == b'"')
        {
            let inner = &rest[1..];
            if !inner.starts_with('.') && !inner.starts_with('/') {
                return true;
            }
        }
    }
    const NODE_GLOBALS: &[&str] = &[
        "require",
        "process",
        "Buffer",
        "__dirname",
        "__filename",
        "module",
        "exports",
        "ReadableStream",
        "WebAssembly",
    ];
    if let Some(ref_idx) = text.find("ReferenceError:") {
        let after = &text[ref_idx..];
        if contains_ascii_ci(after, "is not defined") {
            for global in NODE_GLOBALS {
                if contains_word(after, global) {
                    return true;
                }
            }
        }
    }
    false
}

/// Detect whether an L2 Bash execution failure warrants automatic L3 escalation.
pub fn detect_l2_escalation_hint(exit_code: i32, stderr: &str) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    if exit_code == 127 && contains_ascii_ci(stderr, "command not found") {
        return Some(EscalationHint::CommandNotFound);
    }
    if is_monty_unsupported_error(stderr) || is_quickjs_unsupported_error(stderr) {
        return Some(EscalationHint::InterpreterUnsupported);
    }
    if is_curl_unsupported_error(stderr) || is_git_unsupported_error(stderr) {
        return Some(EscalationHint::ToolUnsupported);
    }
    None
}

/// Detect whether an L1 QuickJS execution failure warrants automatic L3 Node.js escalation.
pub fn detect_quickjs_escalation_hint(
    code: &str,
    exit_code: i32,
    error: Option<&str>,
    stderr: &str,
) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    let err_text = error.unwrap_or(stderr);
    let uses_esm = code.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("import ") || t.starts_with("export ")
    });
    if is_quickjs_unsupported_error(err_text)
        || (uses_esm && contains_ascii_ci(err_text, "syntaxerror"))
    {
        return Some(EscalationHint::QuickjsUnsupported);
    }
    None
}

/// Detect whether an L1 Monty execution failure warrants automatic L3 CPython escalation.
pub fn detect_monty_escalation_hint(
    exit_code: i32,
    error: Option<&str>,
    stderr: &str,
) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    let err_text = error.unwrap_or(stderr);
    if is_monty_unsupported_error(err_text) {
        return Some(EscalationHint::MontyUnsupported);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_l1_and_l2_escalation_hints() {
        assert_eq!(
            detect_l2_escalation_hint(127, "brush: foo: command not found\n"),
            Some(EscalationHint::CommandNotFound)
        );
        assert_eq!(
            detect_l2_escalation_hint(
                1,
                "nanocell-git: unsupported in L2 read-only mode (requires L3): commit\n"
            ),
            Some(EscalationHint::ToolUnsupported)
        );
        assert_eq!(
            detect_l2_escalation_hint(2, "curl: (2) option --resolve: is unknown\n"),
            Some(EscalationHint::ToolUnsupported)
        );
        assert_eq!(
            detect_l2_escalation_hint(1, "ModuleNotFoundError: No module named 'sqlite3'\n"),
            Some(EscalationHint::InterpreterUnsupported)
        );
        assert_eq!(
            detect_monty_escalation_hint(1, Some("NotImplementedError: yield"), ""),
            Some(EscalationHint::MontyUnsupported)
        );
        assert_eq!(
            detect_monty_escalation_hint(1, Some("ZeroDivisionError: division by zero"), ""),
            None
        );
        assert_eq!(
            detect_quickjs_escalation_hint(
                "require('fs')",
                1,
                Some("ReferenceError: 'require' is not defined"),
                ""
            ),
            Some(EscalationHint::QuickjsUnsupported)
        );
        assert_eq!(
            detect_quickjs_escalation_hint(
                "myTypo()",
                1,
                Some("ReferenceError: 'myTypo' is not defined"),
                ""
            ),
            None
        );
    }
}
