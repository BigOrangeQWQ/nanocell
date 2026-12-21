//! Feature-layer escalation detection for embedded JS/TS (QuickJS) and Python (Monty)
//! execution, plus Bash sub-interpreter (`python3`/`node`) escalation refinement.
//!
//! Kept in `nanocell-core` so `nanocell-engine` remains strictly WASI/Wasmtime-focused.

use nanocell_engine::EscalationHint;

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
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

/// Returns `true` when a Monty (Python) error indicates a missing module or unimplemented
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

/// Returns `true` when a QuickJS (JS/TS) error indicates ESM module syntax or a Node.js
/// runtime global/module not provided by QuickJS that can escalate to full Node.js on L3.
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

/// Detect whether a Bash execution invoked an embedded interpreter (`python3`/`node`/`ts`)
/// that hit an unsupported feature warranting automatic L3 escalation.
pub fn detect_interpreter_escalation_hint(exit_code: i32, stderr: &str) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    if is_monty_unsupported_error(stderr) || is_quickjs_unsupported_error(stderr) {
        return Some(EscalationHint::InterpreterUnsupported);
    }
    None
}

/// Detect whether a QuickJS execution failure warrants automatic L3 Node.js escalation.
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

/// Detect whether a Monty execution failure warrants automatic L3 CPython escalation.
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
    fn detects_interpreter_quickjs_and_monty_escalation_hints() {
        assert_eq!(
            detect_interpreter_escalation_hint(
                1,
                "ModuleNotFoundError: No module named 'sqlite3'\n"
            ),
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
