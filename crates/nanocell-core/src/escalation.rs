//! Feature-layer escalation detection for embedded JS/TS (QuickJS) and Python (Monty)
//! execution, plus Bash sub-interpreter (`python3`/`node`) escalation refinement.
//!
//! Kept in `nanocell-core` so `nanocell-engine` remains strictly WASI/Wasmtime-focused.

use nanocell_engine::EscalationHint;

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_left_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_word_byte(bytes[idx - 1])
}

#[inline]
fn is_right_boundary(bytes: &[u8], end_idx: usize) -> bool {
    end_idx == bytes.len() || !is_word_byte(bytes[end_idx])
}

/// SWAR scan for the next byte in `bytes[start..]` matching ASCII letter `lower_byte`
/// case-insensitively (`lower_byte` must be in `b'a'..=b'z'`).
#[inline]
fn find_next_ascii_letter_ci(bytes: &[u8], start: usize, lower_byte: u8) -> Option<usize> {
    debug_assert!(lower_byte.is_ascii_lowercase());
    let len = bytes.len();
    let mut i = start;
    if i >= len {
        return None;
    }

    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const CASE_BIT: u64 = 0x2020_2020_2020_2020;
    let needle_mask = u64::from_ne_bytes([lower_byte; 8]);

    while i + 8 <= len {
        let chunk = [
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ];
        let word = u64::from_ne_bytes(chunk);
        // For `lower_byte` in `b'a'..=b'z'`, `(b | 0x20) == lower_byte` holds iff
        // `b == lower_byte || b == lower_byte - 0x20`.
        let diff = (word | CASE_BIT) ^ needle_mask;
        let matches = diff.wrapping_sub(LO) & !diff & HI;
        if matches != 0 {
            #[cfg(target_endian = "little")]
            let offset = (matches.trailing_zeros() >> 3) as usize;
            #[cfg(target_endian = "big")]
            let offset = (matches.leading_zeros() >> 3) as usize;
            return Some(i + offset);
        }
        i += 8;
    }

    while i < len {
        if (bytes[i] | 0x20) == lower_byte {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Zero-allocation ASCII case-insensitive substring search returning the first matching byte offset.
fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return Some(0);
    }
    if n.len() > h.len() {
        return None;
    }
    let first = n[0];
    let limit = h.len() - n.len();
    let mut i = 0;
    if first.is_ascii_alphabetic() {
        let lower = first | 0x20;
        while let Some(pos) = find_next_ascii_letter_ci(&h[..=limit], i, lower) {
            if h[pos + 1..pos + n.len()].eq_ignore_ascii_case(&n[1..]) {
                return Some(pos);
            }
            i = pos + 1;
        }
    } else {
        while i <= limit {
            if h[i] == first && h[i + 1..i + n.len()].eq_ignore_ascii_case(&n[1..]) {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

/// Returns `true` when a Monty (Python) error indicates a missing module or unimplemented
/// Python feature that can escalate to full CPython in the OS Sandbox.
///
/// Single-pass SWAR scanner anchored on `No`/`no` (shared by all 5 patterns:
/// `ModuleNotFoundError`, `NoModule`, `no module named`, `NotImplementedError`, `NotImpl`).
pub fn is_monty_unsupported_error(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 7 {
        return false;
    }
    let mut pos = 0;
    while let Some(i) = find_next_ascii_letter_ci(bytes, pos, b'n') {
        if i + 1 >= len {
            break;
        }
        if (bytes[i + 1] | 0x20) == b'o' {
            if bytes[i] == b'N' && bytes[i + 1] == b'o' {
                if i >= 6
                    && i + 13 <= len
                    && &bytes[i - 6..i] == b"Module"
                    && &bytes[i + 2..i + 13] == b"tFoundError"
                    && is_left_boundary(bytes, i - 6)
                    && is_right_boundary(bytes, i + 13)
                {
                    return true;
                }
                if is_left_boundary(bytes, i) {
                    if i + 8 <= len
                        && &bytes[i + 2..i + 8] == b"Module"
                        && is_right_boundary(bytes, i + 8)
                    {
                        return true;
                    }
                    if i + 7 <= len && &bytes[i + 2..i + 7] == b"tImpl" {
                        if is_right_boundary(bytes, i + 7) {
                            return true;
                        }
                        if i + 19 <= len
                            && &bytes[i + 7..i + 19] == b"ementedError"
                            && is_right_boundary(bytes, i + 19)
                        {
                            return true;
                        }
                    }
                }
            }
            if i + 15 <= len && bytes[i + 2..i + 15].eq_ignore_ascii_case(b" module named") {
                return true;
            }
        }
        pos = i + 1;
    }
    false
}

#[inline]
fn is_node_global(ident: &str) -> bool {
    matches!(
        ident,
        "require"
            | "process"
            | "Buffer"
            | "__dirname"
            | "__filename"
            | "module"
            | "exports"
            | "ReadableStream"
            | "WebAssembly"
    )
}

/// Returns `true` when a QuickJS (JS/TS) error indicates ESM module syntax or a Node.js
/// runtime global/module not provided by QuickJS that can escalate to full Node.js in the OS Sandbox.
pub fn is_quickjs_unsupported_error(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 20 {
        return false;
    }

    // Pass 1: Single SWAR scan anchored on ASCII-CI `module`, covering:
    // - `Cannot find module '<bare>'`
    // - `could not load module`
    // - `cannot be used outside of module code`
    let mut pos = 0;
    while let Some(i) = find_next_ascii_letter_ci(bytes, pos, b'm') {
        if i + 6 > len {
            break;
        }
        if bytes[i + 1..i + 6].eq_ignore_ascii_case(b"odule") {
            if i >= 12
                && i + 7 <= len
                && &bytes[i - 12..i] == b"Cannot find "
                && &bytes[i..i + 7] == b"module "
                && matches!(bytes.get(i + 7), Some(b'\'' | b'"'))
                && !matches!(bytes.get(i + 8), Some(b'.' | b'/'))
            {
                return true;
            }
            if i >= 15 && bytes[i - 15..i].eq_ignore_ascii_case(b"could not load ") {
                return true;
            }
            if i >= 26
                && i + 11 <= len
                && bytes[i - 26..i].eq_ignore_ascii_case(b"cannot be used outside of ")
                && bytes[i + 6..i + 11].eq_ignore_ascii_case(b" code")
            {
                return true;
            }
        }
        pos = i + 1;
    }

    // Pass 2: Match `ReferenceError: '<global>' is not defined` (or unquoted) on the error line
    // only, so stack frames like `at /work/process.js:1:1` never trigger false OS Sandbox
    // escalation. Uses `str::find` directly without splitting every line or allocating lowercase copies.
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find("ReferenceError:") {
        let after_ref = search_from + rel + "ReferenceError:".len();
        let line_end = text[after_ref..]
            .find('\n')
            .map_or(len, |nl| after_ref + nl);
        let msg = text[after_ref..line_end].trim();
        if let Some(is_not_idx) = find_ascii_ci(msg, " is not defined") {
            let ident = msg[..is_not_idx]
                .trim()
                .trim_matches(|c| c == '\'' || c == '"');
            if is_node_global(ident) {
                return true;
            }
        }
        if line_end < len {
            search_from = line_end + 1;
        } else {
            break;
        }
    }
    false
}

/// Detect whether a Bash execution invoked an embedded interpreter (`python3`/`node`/`ts`)
/// that hit an unsupported feature warranting automatic OS Sandbox escalation.
pub fn detect_interpreter_escalation_hint(exit_code: i32, stderr: &str) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    if is_monty_unsupported_error(stderr) || is_quickjs_unsupported_error(stderr) {
        return Some(EscalationHint::InterpreterUnsupported);
    }
    None
}

/// Detect whether a QuickJS execution failure warrants automatic OS Sandbox Node.js escalation.
pub fn detect_quickjs_escalation_hint(
    exit_code: i32,
    error: Option<&str>,
    stderr: &str,
) -> Option<EscalationHint> {
    if exit_code == 0 {
        return None;
    }
    let err_text = error.unwrap_or(stderr);
    if is_quickjs_unsupported_error(err_text) {
        return Some(EscalationHint::QuickjsUnsupported);
    }
    None
}

/// Detect whether a Monty execution failure warrants automatic OS Sandbox CPython escalation.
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
                1,
                Some("ReferenceError: 'require' is not defined"),
                ""
            ),
            Some(EscalationHint::QuickjsUnsupported)
        );
        assert_eq!(
            detect_quickjs_escalation_hint(
                1,
                Some("ReferenceError: 'myTypo' is not defined"),
                ""
            ),
            None
        );
        // Stack frames mentioning `process.js` or `module.js` must NOT trigger false escalation.
        assert_eq!(
            detect_quickjs_escalation_hint(
                1,
                Some("ReferenceError: 'myTypo' is not defined\n    at /work/process.js:1:1"),
                ""
            ),
            None
        );
        // Plain SyntaxError in an ESM script must NOT falsely escalate now that QuickJS supports ESM.
        assert_eq!(
            detect_quickjs_escalation_hint(
                1,
                Some("SyntaxError: unexpected token"),
                ""
            ),
            None
        );
        // Second `Cannot find module` for a bare specifier is still detected after a relative miss.
        assert!(is_quickjs_unsupported_error(
            "Cannot find module './local'\nCannot find module 'node:crypto'"
        ));
    }

    #[test]
    fn swar_escalation_scanner_handles_boundaries_unicode_and_edge_cases() {
        // Word boundaries for Monty tokens
        assert!(is_monty_unsupported_error("NotImpl"));
        assert!(is_monty_unsupported_error("  NotImpl: feature"));
        assert!(!is_monty_unsupported_error("NotImpl2"));
        assert!(!is_monty_unsupported_error("MyNotImpl"));
        assert!(is_monty_unsupported_error("NoModule"));
        assert!(!is_monty_unsupported_error("NoModuleError"));
        assert!(is_monty_unsupported_error("ModuleNotFoundError"));
        assert!(!is_monty_unsupported_error("MyModuleNotFoundError"));
        assert!(!is_monty_unsupported_error("ModuleNotFoundErrorX"));
        assert!(is_monty_unsupported_error("NotImplementedError"));
        assert!(!is_monty_unsupported_error("NotImplementedError2"));
        // Case-insensitive "no module named" at arbitrary alignment + UTF-8 prefix
        assert!(is_monty_unsupported_error("错误：NO MODULE NAMED 'numpy'"));
        assert!(!is_monty_unsupported_error("short"));

        // QuickJS patterns across 8-byte boundaries and UTF-8
        assert!(is_quickjs_unsupported_error(
            "语法错误: SyntaxError: 'import' CANNOT BE USED OUTSIDE OF MODULE CODE"
        ));
        assert!(is_quickjs_unsupported_error(
            "prefix123 Could Not Load Module 'foo'"
        ));
        assert!(!is_quickjs_unsupported_error(
            "Cannot find module './rel.js'\nCannot find module '/abs.js'"
        ));
        assert!(is_quickjs_unsupported_error(
            "Cannot find module \"fs\""
        ));
        // Multi-line ReferenceError with mixed case `IS NOT DEFINED` and CRLF
        assert!(is_quickjs_unsupported_error(
            "ReferenceError: 'other' is not defined\r\nReferenceError: Buffer IS NOT DEFINED\r\n"
        ));
        // Stack frame mentioning `module` must not trigger false positive
        assert!(!is_quickjs_unsupported_error(
            "ReferenceError: foo is not defined\n    at /work/module.js:12:3"
        ));
    }
}
