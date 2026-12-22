use std::borrow::Cow;

use ruff_python_ast::{
    Expr, ModModule, Stmt,
    token::TokenKind,
    visitor::source_order::{SourceOrderVisitor, walk_body, walk_expr},
};
use ruff_python_parser::{Parsed, parse_module};
use ruff_text_size::Ranged;

/// Check whether `module` already defines or imports `name` at top level.
fn module_binds_top_level_name(module: &ModModule, name: &str) -> bool {
    module.body.iter().any(|stmt| match stmt {
        Stmt::ClassDef(c) => c.name.as_str() == name,
        Stmt::FunctionDef(f) => f.name.as_str() == name,
        Stmt::Import(imp) => imp
            .names
            .iter()
            .any(|a| a.asname.as_ref().unwrap_or(&a.name).as_str() == name),
        Stmt::ImportFrom(imp) => imp
            .names
            .iter()
            .any(|a| a.asname.as_ref().unwrap_or(&a.name).as_str() == name),
        _ => false,
    })
}

/// Check whether `module` contains any load reference to identifier `name`.
fn module_loads_name(module: &ModModule, name: &str) -> bool {
    struct NameLoadFinder<'a> {
        target: &'a str,
        found: bool,
    }

    impl<'a> SourceOrderVisitor<'a> for NameLoadFinder<'_> {
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.found {
                return;
            }
            if let Expr::Name(ident) = expr
                && ident.id.as_str() == self.target
                && ident.ctx.is_load()
            {
                self.found = true;
                return;
            }
            walk_expr(self, expr);
        }
    }

    let mut finder = NameLoadFinder {
        target: name,
        found: false,
    };
    walk_body(&mut finder, &module.body);
    finder.found
}

/// Find the byte offset right after leading comments/blank lines, an optional module docstring,
/// and any `from __future__ import ...` statements using the parsed Python AST and token stream.
///
/// Returns `(insert_offset, inline_semicolon)`: when `inline_semicolon` is `true`, the first
/// non-prelude statement shares a semicolon-separated line with the prelude (e.g.
/// `from __future__ import annotations; x = bytearray()`), so the caller should inject
/// `from ... import ...; ` inline instead of inserting a newline.
fn find_python_prelude_insert_point(parsed: &Parsed<ModModule>) -> Option<(usize, bool)> {
    let body = &parsed.syntax().body;
    let mut idx = 0;

    // 1. Optional leading module docstring.
    if let Some(Stmt::Expr(expr_stmt)) = body.first()
        && matches!(&*expr_stmt.value, Expr::StringLiteral(_))
    {
        idx = 1;
    }

    // 2. Any `from __future__ import ...` statements immediately following.
    while let Some(Stmt::ImportFrom(import_from)) = body.get(idx) {
        if import_from.level == 0 && import_from.module.as_deref() == Some("__future__") {
            idx += 1;
        } else {
            break;
        }
    }

    // No executable statements after the prelude.
    let first_stmt = body.get(idx)?;

    if idx == 0 {
        // Place right before the first non-trivia token (keeps BOM, shebang, encoding cookie,
        // and handles parenthesized leading expressions like `(bytearray())`).
        let first_tok = parsed.tokens().iter().find(|t| {
            !matches!(
                t.kind(),
                TokenKind::Comment | TokenKind::NonLogicalNewline | TokenKind::Newline
            )
        });
        let offset = first_tok
            .map(|t| t.start().to_usize())
            .unwrap_or_else(|| first_stmt.start().to_usize());
        return Some((offset, false));
    }

    // Advance past the last prelude statement's terminator (`Newline` or `;`).
    let prev_end = body[idx - 1].end();
    let mut tokens = parsed
        .tokens()
        .iter()
        .skip_while(|t| t.start() < prev_end)
        .peekable();

    while let Some(tok) = tokens.next() {
        match tok.kind() {
            TokenKind::Newline => {
                return Some((tok.end().to_usize(), false));
            }
            TokenKind::Semi => {
                // Skip trailing comments / non-logical newlines after `;`.
                while let Some(next) = tokens.peek() {
                    match next.kind() {
                        TokenKind::Comment | TokenKind::NonLogicalNewline => {
                            tokens.next();
                        }
                        TokenKind::Newline => {
                            if let Some(nl) = tokens.next() {
                                return Some((nl.end().to_usize(), false));
                            }
                        }
                        _ => {
                            return Some((next.start().to_usize(), true));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some((first_stmt.start().to_usize(), false))
}

/// Inject Nanocell's built-in Python polyfills (currently `bytearray`, absent from upstream Monty)
/// lazily into scripts and imported `.py` modules that reference them.
pub(super) fn inject_monty_builtin_polyfills<'a>(
    source: &'a str,
    module_name: Option<&str>,
) -> Cow<'a, str> {
    if module_name == Some("bytearray") || !source.contains("bytearray") {
        return Cow::Borrowed(source);
    }
    let Ok(parsed) = parse_module(source) else {
        return Cow::Borrowed(source);
    };
    let module = parsed.syntax();
    if module_binds_top_level_name(module, "bytearray") || !module_loads_name(module, "bytearray") {
        return Cow::Borrowed(source);
    }
    let Some((insert_at, inline_semi)) = find_python_prelude_insert_point(&parsed) else {
        return Cow::Borrowed(source);
    };

    let prelude = if inline_semi {
        "from bytearray import bytearray; "
    } else {
        "from bytearray import bytearray\n"
    };
    let mut out = String::with_capacity(source.len() + prelude.len());
    out.push_str(&source[..insert_at]);
    out.push_str(prelude);
    out.push_str(&source[insert_at..]);
    Cow::Owned(out)
}
