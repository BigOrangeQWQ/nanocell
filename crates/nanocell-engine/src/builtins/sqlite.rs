use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use lexopt::prelude::*;
use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use crate::builtins::sqlite_vfs_bridge::{NANOCELL_SQLITE_VFS_NAME, SqliteVfsSession};
use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, lexopt_os, lexopt_str, normalize_cli_args, resolve_path,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

/// Hard upper bound on a single SQLite DB file / in-memory journal (64 MiB default, capped by `memory_limit_bytes / 2`).
const MAX_SQLITE_DB_BYTES: u64 = 64 * 1024 * 1024;
/// Hard upper bound on a single SQLite string/blob value (`SQLITE_LIMIT_LENGTH`, 16 MiB default).
const MAX_SQLITE_VALUE_BYTES: i32 = 16 * 1024 * 1024;
const MAX_SQLITE_SQL_LENGTH: i32 = 1024 * 1024; // 1 MiB
const MAX_SQLITE_EXPR_DEPTH: i32 = 200;
const MAX_SQLITE_COMPOUND_SELECT: i32 = 100;
const MAX_SQLITE_COLUMN: i32 = 2_000;
const MAX_SQLITE_VARIABLE_NUMBER: i32 = 1_000;

fn effective_sqlite_db_limit(memory_limit_bytes: usize) -> u64 {
    let half_mem = (memory_limit_bytes as u64) / 2;
    if half_mem == 0 {
        MAX_SQLITE_DB_BYTES
    } else {
        half_mem.clamp(4 * 1024 * 1024, MAX_SQLITE_DB_BYTES)
    }
}

fn is_allowed_pragma(pragma_name: &str, pragma_value: Option<&str>) -> bool {
    let name = pragma_name.to_ascii_lowercase();
    // Safe read/write or parameterized inspection PRAGMAs (never touch host paths, WAL, or schema corruption).
    if matches!(
        name.as_str(),
        "table_info"
            | "table_xinfo"
            | "table_list"
            | "index_list"
            | "index_info"
            | "index_xinfo"
            | "foreign_key_list"
            | "foreign_key_check"
            | "integrity_check"
            | "quick_check"
            | "foreign_keys"
            | "user_version"
            | "application_id"
            | "busy_timeout"
            | "case_sensitive_like"
            | "recursive_triggers"
            | "defer_foreign_keys"
            | "ignore_check_constraints"
            | "legacy_alter_table"
            | "query_only"
            | "reverse_unordered_selects"
            | "automatic_index"
            | "encoding"
    ) {
        return true;
    }
    // Read-only introspection PRAGMAs: allow queries (`PRAGMA foo;`) but deny mutations (`PRAGMA foo = ...;`).
    pragma_value.is_none()
        && matches!(
            name.as_str(),
            "schema_version"
                | "data_version"
                | "page_size"
                | "page_count"
                | "freelist_count"
                | "max_page_count"
                | "compile_options"
                | "collation_list"
                | "function_list"
                | "module_list"
                | "pragma_list"
                | "journal_mode"
                | "synchronous"
                | "temp_store"
                | "cache_size"
                | "trusted_schema"
        )
}

/// Apply strict defense-in-depth SQLite configuration, resource limits, and PRAGMA/ATTACH authorizer.
fn apply_sqlite_hardening(conn: &Connection, max_db_bytes: u64, readonly: bool) {
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
    let val_limit = (max_db_bytes / 4)
        .clamp(1024 * 1024, MAX_SQLITE_VALUE_BYTES as u64) as i32;
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, val_limit);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, MAX_SQLITE_SQL_LENGTH);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, MAX_SQLITE_EXPR_DEPTH);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, MAX_SQLITE_COMPOUND_SELECT);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, MAX_SQLITE_COLUMN);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, MAX_SQLITE_VARIABLE_NUMBER);

    let max_pages = (max_db_bytes / 4096).max(256);
    if !readonly {
        let _ = conn.execute_batch(&format!(
            "PRAGMA journal_mode=DELETE; PRAGMA max_page_count={max_pages};"
        ));
    } else {
        let _ = conn.execute_batch("PRAGMA query_only=ON;");
    }

    conn.authorizer(Some(|auth: AuthContext<'_>| match auth.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            if is_allowed_pragma(pragma_name, pragma_value) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Allow,
    }));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    List,
    Csv,
    Json,
    Line,
    Column,
    Markdown,
}

struct SqliteOptions {
    mode: OutputMode,
    headers: bool,
    separator: String,
    null_value: String,
    readonly: bool,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            mode: OutputMode::List,
            headers: false,
            separator: "|".to_string(),
            null_value: String::new(),
            readonly: false,
        }
    }
}

impl SqliteOptions {
    fn set_mode(&mut self, mode: &str) -> Result<(), String> {
        match mode.to_ascii_lowercase().as_str() {
            "list" => self.mode = OutputMode::List,
            "csv" => self.mode = OutputMode::Csv,
            "tabs" => {
                self.mode = OutputMode::List;
                self.separator = "\t".to_string();
            }
            "json" => self.mode = OutputMode::Json,
            "line" => self.mode = OutputMode::Line,
            "column" => {
                self.mode = OutputMode::Column;
                self.headers = true;
            }
            "markdown" => {
                self.mode = OutputMode::Markdown;
                self.headers = true;
            }
            other => return Err(format!("unknown mode '{other}'")),
        }
        Ok(())
    }
}

fn value_ref_to_string(v: ValueRef<'_>, null_val: &str) -> String {
    match v {
        ValueRef::Null => null_val.to_string(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{f:.1}")
            } else {
                f.to_string()
            }
        }
        ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        ValueRef::Blob(bytes) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn value_ref_to_json(v: ValueRef<'_>) -> serde_json::Value {
    match v {
        ValueRef::Null => serde_json::Value::Null,
        ValueRef::Integer(i) => serde_json::Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        ValueRef::Text(bytes) => {
            serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned())
        }
        ValueRef::Blob(bytes) => {
            use base64::Engine as _;
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn parse_csv_rows(input: &str, delim: char) -> Vec<Vec<String>> {
    let delim_byte = if delim.is_ascii() { delim as u8 } else { b',' };
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delim_byte)
        .from_reader(input.as_bytes());
    let mut rows = Vec::new();
    for rec in rdr.records().flatten() {
        rows.push(rec.iter().map(|s| s.to_string()).collect());
    }
    rows
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn format_column_rows(
    col_names: &[String],
    rows_str: &[Vec<String>],
    headers: bool,
) -> String {
    if rows_str.is_empty() && !headers {
        return String::new();
    }
    let mut widths: Vec<usize> = col_names.iter().map(|c| c.len().max(1)).collect();
    for r in rows_str {
        for (ci, val) in r.iter().enumerate() {
            if ci < widths.len() {
                widths[ci] = widths[ci].max(val.len());
            }
        }
    }
    let mut out = String::new();
    if headers {
        for (ci, c) in col_names.iter().enumerate() {
            if ci > 0 {
                out.push_str("  ");
            }
            let _ = write!(out, "{c:<w$}", w = widths[ci]);
        }
        out.push('\n');
        for (ci, w) in widths.iter().enumerate() {
            if ci > 0 {
                out.push_str("  ");
            }
            for _ in 0..*w {
                out.push('-');
            }
        }
        out.push('\n');
    }
    for r in rows_str {
        for (ci, val) in r.iter().enumerate() {
            if ci > 0 {
                out.push_str("  ");
            }
            let w = *widths.get(ci).unwrap_or(&0);
            let _ = write!(out, "{val:<w$}");
        }
        out.push('\n');
    }
    out
}

fn output_limit_reached(ctx: &ChildRunContext, out: &str) -> bool {
    ctx.max_output_bytes > 0 && out.len() > ctx.max_output_bytes
}

fn execute_sql_batch(
    ctx: &ChildRunContext,
    conn: &Connection,
    sql: &str,
    opts: &SqliteOptions,
    out: &mut String,
) -> Result<(), String> {
    let mut rest = sql.trim();
    while !rest.is_empty() {
        if ctx.is_cancelled() {
            return Err("interrupted".to_string());
        }
        // Prepare one statement at a time using SQLite's own statement splitter via rusqlite
        // Split cleanly respecting quotes and comments
        let (stmt_sql, tail) = split_next_sql_stmt(rest);
        rest = tail.trim();
        let trimmed = stmt_sql.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut stmt = conn
            .prepare(trimmed)
            .map_err(|e| format!("Parse error: {e}"))?;
        let col_count = stmt.column_count();
        if col_count == 0 {
            stmt.execute([]).map_err(|e| format!("Runtime error: {e}"))?;
        } else {
            let col_names: Vec<String> = (0..col_count)
                .map(|i| stmt.column_name(i).unwrap_or("").to_string())
                .collect();
            let mut rows = stmt.query([]).map_err(|e| format!("Runtime error: {e}"))?;
            match opts.mode {
                OutputMode::Column => {
                    // Column mode needs full-column width calculation before formatting.
                    let mut rows_str = Vec::new();
                    let mut est_bytes = out.len();
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        let mut line = Vec::with_capacity(col_count);
                        for ci in 0..col_count {
                            let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                            let s = value_ref_to_string(v, &opts.null_value);
                            est_bytes = est_bytes.saturating_add(s.len() + 2);
                            line.push(s);
                        }
                        rows_str.push(line);
                        if ctx.max_output_bytes > 0 && est_bytes > ctx.max_output_bytes {
                            break;
                        }
                    }
                    out.push_str(&format_column_rows(&col_names, &rows_str, opts.headers));
                }
                OutputMode::Json => {
                    // Stream JSON objects directly into `out` without buffering `Vec<Map>` + `Vec<Value>`.
                    out.push('[');
                    let mut row_idx = 0usize;
                    let mut map = serde_json::Map::with_capacity(col_count);
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        if row_idx > 0 {
                            out.push(',');
                        }
                        map.clear();
                        for (ci, cname) in col_names.iter().enumerate() {
                            let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                            map.insert(cname.clone(), value_ref_to_json(v));
                        }
                        if let Ok(encoded) = serde_json::to_string(&map) {
                            out.push_str(&encoded);
                        }
                        row_idx += 1;
                        if output_limit_reached(ctx, out) {
                            break;
                        }
                    }
                    out.push_str("]\n");
                }
                OutputMode::List => {
                    if opts.headers && !col_names.is_empty() {
                        out.push_str(&col_names.join(&opts.separator));
                        out.push('\n');
                    }
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        for ci in 0..col_count {
                            if ci > 0 {
                                out.push_str(&opts.separator);
                            }
                            let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                            out.push_str(&value_ref_to_string(v, &opts.null_value));
                        }
                        out.push('\n');
                        if output_limit_reached(ctx, out) {
                            break;
                        }
                    }
                }
                OutputMode::Csv => {
                    if opts.headers && !col_names.is_empty() {
                        for (ci, c) in col_names.iter().enumerate() {
                            if ci > 0 {
                                out.push(',');
                            }
                            out.push_str(&csv_escape(c));
                        }
                        out.push('\n');
                    }
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        for ci in 0..col_count {
                            if ci > 0 {
                                out.push(',');
                            }
                            let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                            let s = value_ref_to_string(v, &opts.null_value);
                            out.push_str(&csv_escape(&s));
                        }
                        out.push('\n');
                        if output_limit_reached(ctx, out) {
                            break;
                        }
                    }
                }
                OutputMode::Line => {
                    let width = col_names.iter().map(|c| c.len()).max().unwrap_or(0);
                    let mut ri = 0usize;
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        if ri > 0 {
                            out.push('\n');
                        }
                        for (ci, cname) in col_names.iter().enumerate() {
                            let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                            let val = value_ref_to_string(v, &opts.null_value);
                            let _ = writeln!(out, "{cname:>width$} = {val}");
                        }
                        ri += 1;
                        if output_limit_reached(ctx, out) {
                            break;
                        }
                    }
                }
                OutputMode::Markdown => {
                    if !col_names.is_empty() {
                        out.push_str("| ");
                        out.push_str(&col_names.join(" | "));
                        out.push_str(" |\n| ");
                        for ci in 0..col_names.len() {
                            if ci > 0 {
                                out.push_str(" | ");
                            }
                            out.push_str("---");
                        }
                        out.push_str(" |\n");
                        while let Some(row) =
                            rows.next().map_err(|e| format!("Runtime error: {e}"))?
                        {
                            if ctx.is_cancelled() {
                                return Err("interrupted".to_string());
                            }
                            out.push_str("| ");
                            for ci in 0..col_count {
                                if ci > 0 {
                                    out.push_str(" | ");
                                }
                                let v = row
                                .get_ref(ci)
                                .map_err(|e| format!("Runtime error: {e}"))?;
                                let val = value_ref_to_string(v, &opts.null_value);
                                if val.contains('|') {
                                    out.push_str(&val.replace('|', "\\|"));
                                } else {
                                    out.push_str(&val);
                                }
                            }
                            out.push_str(" |\n");
                            if output_limit_reached(ctx, out) {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_sql_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Split the next complete SQL statement from `sql`, returning `(stmt, tail, ended_with_semicolon)`.
/// Handles quoted strings/identifiers, `--` and `/* */` comments, and multi-statement
/// `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ...; END;` blocks (including nested `CASE ... END`).
fn split_next_sql_stmt_inner(sql: &str) -> (&str, &str, bool) {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;

    // Detect `CREATE [TEMP|TEMPORARY] TRIGGER` from the first non-comment keywords.
    let mut leading_words: Vec<&str> = Vec::with_capacity(3);
    let mut is_trigger = false;
    let mut seen_begin = false;
    let mut block_depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }

        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            i += 1;
            continue;
        }
        if b == b'[' {
            in_bracket = true;
            i += 1;
            continue;
        }

        if is_sql_ident_byte(b) {
            let start = i;
            while i < bytes.len() && is_sql_ident_byte(bytes[i]) {
                i += 1;
            }
            let word = &sql[start..i];
            if leading_words.len() < 3 {
                leading_words.push(word);
                if leading_words.len() == 2
                    && leading_words[0].eq_ignore_ascii_case("CREATE")
                    && leading_words[1].eq_ignore_ascii_case("TRIGGER")
                {
                    is_trigger = true;
                } else if leading_words.len() == 3
                    && leading_words[0].eq_ignore_ascii_case("CREATE")
                    && (leading_words[1].eq_ignore_ascii_case("TEMP")
                        || leading_words[1].eq_ignore_ascii_case("TEMPORARY"))
                    && leading_words[2].eq_ignore_ascii_case("TRIGGER")
                {
                    is_trigger = true;
                }
            }
            if is_trigger {
                if word.eq_ignore_ascii_case("BEGIN") {
                    seen_begin = true;
                    block_depth += 1;
                } else if seen_begin && word.eq_ignore_ascii_case("CASE") {
                    block_depth += 1;
                } else if seen_begin && word.eq_ignore_ascii_case("END") {
                    block_depth = block_depth.saturating_sub(1);
                }
            }
            continue;
        }

        if b == b';' {
            if !is_trigger || (seen_begin && block_depth == 0) {
                return (&sql[..=i], &sql[i + 1..], true);
            }
        }
        i += 1;
    }
    (sql, "", false)
}

fn split_next_sql_stmt(sql: &str) -> (&str, &str) {
    let (stmt, tail, _) = split_next_sql_stmt_inner(sql);
    (stmt, tail)
}

/// Incremental O(B) SQL statement completeness scanner fed line-by-line by
/// `execute_script_lines`, eliminating O(L * B) full-buffer rescanning on multi-line statements.
#[derive(Default)]
struct SqlStmtScanner {
    in_single: bool,
    in_double: bool,
    in_backtick: bool,
    in_bracket: bool,
    in_block_comment: bool,
    leading_words: Vec<String>,
    is_trigger: bool,
    seen_begin: bool,
    block_depth: usize,
    saw_complete_stmt: bool,
    has_pending_tokens: bool,
}

impl SqlStmtScanner {
    fn reset(&mut self) {
        self.in_single = false;
        self.in_double = false;
        self.in_backtick = false;
        self.in_bracket = false;
        self.in_block_comment = false;
        self.leading_words.clear();
        self.is_trigger = false;
        self.seen_begin = false;
        self.block_depth = 0;
        self.saw_complete_stmt = false;
        self.has_pending_tokens = false;
    }

    #[inline]
    fn is_only_ws_or_comments(&self) -> bool {
        !self.saw_complete_stmt && !self.has_pending_tokens && !self.in_block_comment
    }

    #[inline]
    fn has_only_complete_stmts(&self) -> bool {
        self.saw_complete_stmt && !self.has_pending_tokens && !self.in_block_comment
    }

    fn feed_line(&mut self, line: &str) {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if self.in_block_comment {
                if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    self.in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if self.in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    self.in_single = false;
                }
                i += 1;
                continue;
            }
            if self.in_double {
                if b == b'"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    self.in_double = false;
                }
                i += 1;
                continue;
            }
            if self.in_backtick {
                if b == b'`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    self.in_backtick = false;
                }
                i += 1;
                continue;
            }
            if self.in_bracket {
                if b == b']' {
                    self.in_bracket = false;
                }
                i += 1;
                continue;
            }

            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                // Rest of this line is a line comment.
                break;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                self.in_block_comment = true;
                i += 2;
                continue;
            }

            self.has_pending_tokens = true;
            if b == b'\'' {
                self.in_single = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                self.in_double = true;
                i += 1;
                continue;
            }
            if b == b'`' {
                self.in_backtick = true;
                i += 1;
                continue;
            }
            if b == b'[' {
                self.in_bracket = true;
                i += 1;
                continue;
            }

            if is_sql_ident_byte(b) {
                let start = i;
                while i < bytes.len() && is_sql_ident_byte(bytes[i]) {
                    i += 1;
                }
                let word = &line[start..i];
                if self.leading_words.len() < 3 {
                    self.leading_words.push(word.to_string());
                    if self.leading_words.len() == 2
                        && self.leading_words[0].eq_ignore_ascii_case("CREATE")
                        && self.leading_words[1].eq_ignore_ascii_case("TRIGGER")
                    {
                        self.is_trigger = true;
                    } else if self.leading_words.len() == 3
                        && self.leading_words[0].eq_ignore_ascii_case("CREATE")
                        && (self.leading_words[1].eq_ignore_ascii_case("TEMP")
                            || self.leading_words[1].eq_ignore_ascii_case("TEMPORARY"))
                        && self.leading_words[2].eq_ignore_ascii_case("TRIGGER")
                    {
                        self.is_trigger = true;
                    }
                }
                if self.is_trigger {
                    if word.eq_ignore_ascii_case("BEGIN") {
                        self.seen_begin = true;
                        self.block_depth += 1;
                    } else if self.seen_begin && word.eq_ignore_ascii_case("CASE") {
                        self.block_depth += 1;
                    } else if self.seen_begin && word.eq_ignore_ascii_case("END") {
                        self.block_depth = self.block_depth.saturating_sub(1);
                    }
                }
                continue;
            }

            if b == b';' {
                if !self.is_trigger || (self.seen_begin && self.block_depth == 0) {
                    self.saw_complete_stmt = true;
                    self.has_pending_tokens = false;
                    self.leading_words.clear();
                    self.is_trigger = false;
                    self.seen_begin = false;
                    self.block_depth = 0;
                }
            }
            i += 1;
        }
    }
}

fn run_dot_command(
    ctx: &ChildRunContext,
    conn: &Connection,
    line: &str,
    opts: &mut SqliteOptions,
    out: &mut String,
    modified: &mut bool,
    depth: usize,
) -> Result<bool, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(false);
    }
    match parts[0] {
        ".quit" | ".exit" => return Ok(true),
        ".tables" => {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name")
                .map_err(|e| e.to_string())?;
            let names: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok())
                .collect();
            if !names.is_empty() {
                out.push_str(&names.join("  "));
                out.push('\n');
            }
        }
        ".schema" => {
            let defs: Vec<String> = if let Some(tbl) = parts.get(1) {
                let mut stmt = conn
                    .prepare(
                        "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name = ?1 ORDER BY tbl_name, type DESC",
                    )
                    .map_err(|e| e.to_string())?;
                stmt.query_map([*tbl], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .filter_map(|r| r.ok())
                    .collect()
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY tbl_name, type DESC",
                    )
                    .map_err(|e| e.to_string())?;
                stmt.query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .filter_map(|r| r.ok())
                    .collect()
            };
            for d in defs {
                out.push_str(&d);
                out.push_str(";\n");
            }
        }
        ".headers" | ".header" => {
            if let Some(v) = parts.get(1) {
                opts.headers = matches!(v.to_ascii_lowercase().as_str(), "on" | "1" | "true" | "yes");
            }
        }
        ".mode" => {
            if let Some(m) = parts.get(1) {
                opts.set_mode(m)?;
            }
        }
        ".separator" => {
            if let Some(sep) = parts.get(1) {
                opts.separator = sep.trim_matches('"').trim_matches('\'').to_string();
            }
        }
        ".nullvalue" => {
            if let Some(nv) = parts.get(1) {
                opts.null_value = nv.trim_matches('"').trim_matches('\'').to_string();
            }
        }
        ".import" => {
            if opts.readonly {
                return Err("attempt to write a readonly database".to_string());
            }
            if parts.len() < 3 {
                return Err("Usage: .import <FILE> <TABLE>".to_string());
            }
            let file_arg = parts[1];
            let table_name = parts[2];
            let full = resolve_path(&ctx.cwd, file_arg);
            let raw = crate::lock_vfs(&ctx.vfs)
                .and_then(|mut g| g.read_file(&full))
                .map_err(|e| format!("{file_arg}: {}", e.message))?;
            let text = String::from_utf8_lossy(&raw);
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            let delim = match opts.mode {
                OutputMode::Csv => ',',
                _ => opts.separator.chars().next().unwrap_or(','),
            };
            let table_exists: bool = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [table_name],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                > 0;

            if delim.is_ascii() {
                // Streaming CSV import: reads one `StringRecord` at a time into SQLite instead of
                // materializing the entire CSV into `Vec<Vec<String>>` (3x -> 1x RAM).
                let mut reader = csv::ReaderBuilder::new()
                    .has_headers(false)
                    .flexible(true)
                    .delimiter(delim as u8)
                    .from_reader(clean.as_bytes());
                let mut rec = csv::StringRecord::new();
                let mut first_row: Option<Vec<String>> = None;
                while reader.read_record(&mut rec).unwrap_or(false) {
                    if rec.len() == 1 && rec.get(0).is_some_and(str::is_empty) {
                        continue;
                    }
                    first_row = Some(rec.iter().map(str::to_string).collect());
                    break;
                }
                let Some(first) = first_row else {
                    return Ok(false);
                };
                let (col_count, insert_first) = if !table_exists {
                    let cols_ddl: Vec<String> = first
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            let cname = if c.trim().is_empty() {
                                format!("col{}", idx + 1)
                            } else {
                                c.trim().to_string()
                            };
                            format!("{} TEXT", quote_ident(&cname))
                        })
                        .collect();
                    let ddl = format!(
                        "CREATE TABLE {} ({})",
                        quote_ident(table_name),
                        cols_ddl.join(", ")
                    );
                    conn.execute(&ddl, []).map_err(|e| e.to_string())?;
                    (first.len(), false)
                } else {
                    (first.len(), true)
                };
                let placeholders: Vec<&str> = (0..col_count).map(|_| "?").collect();
                let ins_sql = format!(
                    "INSERT INTO {} VALUES ({})",
                    quote_ident(table_name),
                    placeholders.join(", ")
                );
                conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
                let import_res: Result<(), String> = (|| {
                    let mut stmt = conn.prepare(&ins_sql).map_err(|e| e.to_string())?;
                    if insert_first {
                        stmt.execute(rusqlite::params_from_iter(
                            (0..col_count).map(|ci| first.get(ci).map(String::as_str).unwrap_or("")),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    while reader.read_record(&mut rec).unwrap_or(false) {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        if rec.len() == 1 && rec.get(0).is_some_and(str::is_empty) && col_count > 1 {
                            continue;
                        }
                        stmt.execute(rusqlite::params_from_iter(
                            (0..col_count).map(|ci| rec.get(ci).unwrap_or("")),
                        ))
                        .map_err(|e| e.to_string())?;
                    }
                    Ok(())
                })();
                if let Err(e) = import_res {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
                conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            } else {
                let rows = parse_csv_rows(clean, delim);
                if rows.is_empty() {
                    return Ok(false);
                }
                let (col_count, data_rows): (usize, &[Vec<String>]) = if !table_exists {
                    let hdr = &rows[0];
                    let cols_ddl: Vec<String> = hdr
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            let cname = if c.trim().is_empty() {
                                format!("col{}", idx + 1)
                            } else {
                                c.trim().to_string()
                            };
                            format!("{} TEXT", quote_ident(&cname))
                        })
                        .collect();
                    let ddl = format!(
                        "CREATE TABLE {} ({})",
                        quote_ident(table_name),
                        cols_ddl.join(", ")
                    );
                    conn.execute(&ddl, []).map_err(|e| e.to_string())?;
                    (hdr.len(), &rows[1..])
                } else {
                    (rows[0].len(), &rows[..])
                };
                let placeholders: Vec<&str> = (0..col_count).map(|_| "?").collect();
                let ins_sql = format!(
                    "INSERT INTO {} VALUES ({})",
                    quote_ident(table_name),
                    placeholders.join(", ")
                );
                conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
                let import_res: Result<(), String> = (|| {
                    let mut stmt = conn.prepare(&ins_sql).map_err(|e| e.to_string())?;
                    for r in data_rows {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        if r.len() == 1 && r[0].is_empty() && col_count > 1 {
                            continue;
                        }
                        let mut vals: Vec<&str> = Vec::with_capacity(col_count);
                        for ci in 0..col_count {
                            vals.push(r.get(ci).map(|s| s.as_str()).unwrap_or(""));
                        }
                        stmt.execute(rusqlite::params_from_iter(vals))
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(())
                })();
                if let Err(e) = import_res {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
                conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            }
            *modified = true;
        }
        ".read" => {
            if parts.len() < 2 {
                return Err("Usage: .read <FILE>".to_string());
            }
            if depth >= MAX_SQLITE_READ_DEPTH {
                return Err(format!(
                    ".read recursion depth limit ({MAX_SQLITE_READ_DEPTH}) exceeded"
                ));
            }
            let full = resolve_path(&ctx.cwd, parts[1]);
            let raw = crate::lock_vfs(&ctx.vfs)
                .and_then(|mut g| g.read_file(&full))
                .map_err(|e| format!("{}: {}", parts[1], e.message))?;
            let text = String::from_utf8_lossy(&raw).into_owned();
            execute_script_lines(ctx, conn, &text, opts, out, modified, depth + 1)?;
        }
        other => return Err(format!("unknown command '{other}'")),
    }
    Ok(false)
}

const MAX_SQLITE_READ_DEPTH: usize = 32;

fn flush_sql_buf(
    ctx: &ChildRunContext,
    conn: &Connection,
    sql_buf: &mut String,
    opts: &SqliteOptions,
    out: &mut String,
    modified: &mut bool,
) -> Result<(), String> {
    if !sql_buf.trim().is_empty() {
        let before = conn.total_changes();
        execute_sql_batch(ctx, conn, sql_buf, opts, out)?;
        if conn.total_changes() != before || sql_looks_mutating(sql_buf) {
            *modified = true;
        }
    }
    sql_buf.clear();
    Ok(())
}

fn execute_script_lines(
    ctx: &ChildRunContext,
    conn: &Connection,
    script: &str,
    opts: &mut SqliteOptions,
    out: &mut String,
    modified: &mut bool,
    depth: usize,
) -> Result<(), String> {
    let mut sql_buf = String::new();
    let mut scanner = SqlStmtScanner::default();
    for raw_line in script.lines() {
        if ctx.is_cancelled() {
            return Err("interrupted".to_string());
        }
        let trimmed = raw_line.trim();
        if trimmed.starts_with('.')
            && (scanner.is_only_ws_or_comments() || scanner.has_only_complete_stmts())
        {
            flush_sql_buf(ctx, conn, &mut sql_buf, opts, out, modified)?;
            scanner.reset();
            if run_dot_command(ctx, conn, trimmed, opts, out, modified, depth)? {
                return Ok(());
            }
            continue;
        }
        sql_buf.push_str(raw_line);
        sql_buf.push('\n');
        scanner.feed_line(raw_line);
        if scanner.has_only_complete_stmts() {
            flush_sql_buf(ctx, conn, &mut sql_buf, opts, out, modified)?;
            scanner.reset();
        }
    }
    flush_sql_buf(ctx, conn, &mut sql_buf, opts, out, modified)?;
    Ok(())
}

fn sql_looks_mutating(sql: &str) -> bool {
    let mut rest = sql;
    while !rest.trim().is_empty() {
        let (stmt, tail) = split_next_sql_stmt(rest);
        rest = tail;
        // Skip leading whitespace and comments to inspect the statement's leading keyword.
        let bytes = stmt.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
            } else if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            } else {
                break;
            }
        }
        let kw_start = i;
        while i < bytes.len() && is_sql_ident_byte(bytes[i]) {
            i += 1;
        }
        let kw = &stmt[kw_start..i];
        if kw.eq_ignore_ascii_case("CREATE")
            || kw.eq_ignore_ascii_case("DROP")
            || kw.eq_ignore_ascii_case("ALTER")
            || kw.eq_ignore_ascii_case("INSERT")
            || kw.eq_ignore_ascii_case("UPDATE")
            || kw.eq_ignore_ascii_case("DELETE")
            || kw.eq_ignore_ascii_case("REPLACE")
            || kw.eq_ignore_ascii_case("VACUUM")
            || kw.eq_ignore_ascii_case("ATTACH")
            || kw.eq_ignore_ascii_case("REINDEX")
            || kw.eq_ignore_ascii_case("ANALYZE")
            || (kw.eq_ignore_ascii_case("PRAGMA") && stmt[i..].contains('='))
            || (kw.eq_ignore_ascii_case("WITH") && {
                // CTEs can lead into INSERT/UPDATE/DELETE/REPLACE.
                let upper = stmt[i..].to_ascii_uppercase();
                ["INSERT", "UPDATE", "DELETE", "REPLACE"].iter().any(|k| {
                    upper.match_indices(k).any(|(pos, _)| {
                        let before_ok = pos == 0 || !is_sql_ident_byte(upper.as_bytes()[pos - 1]);
                        let after = pos + k.len();
                        let after_ok =
                            after >= upper.len() || !is_sql_ident_byte(upper.as_bytes()[after]);
                        before_ok && after_ok
                    })
                })
            })
        {
            return true;
        }
    }
    false
}

const SQLITE_BOOL_FLAGS: &[&str] = &[
    "help",
    "json",
    "csv",
    "list",
    "tabs",
    "line",
    "column",
    "markdown",
    "header",
    "noheader",
    "readonly",
    "bail",
    "batch",
    "interactive",
    "noinit",
];
const SQLITE_VAL_FLAGS: &[&str] = &["separator", "nullvalue", "cmd"];

pub(crate) async fn run_sqlite3(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
) -> BuiltinResult {
    let mut opts = SqliteOptions::default();
    let mut init_cmds: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    // Normalize sqlite3's traditional single-dash long flags (`-json`, `-csv`, `-cmd`, ...)
    // to `--<flag>` before `--` so `lexopt` parses both `-flag` and `--flag` forms uniformly.
    let normalized = normalize_cli_args(args, |a| {
        if let Some(name) = a.strip_prefix("--").or_else(|| a.strip_prefix('-')) {
            if SQLITE_VAL_FLAGS.contains(&name) {
                return ArgAction::Replace(format!("--{name}"), true);
            }
            if !a.starts_with("--") && SQLITE_BOOL_FLAGS.contains(&name) {
                return ArgAction::Replace(format!("--{name}"), false);
            }
        }
        ArgAction::Pass
    });

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                let help = "Usage: sqlite3 [OPTIONS] [FILENAME [SQL...]]\n\n\
                    Options:\n\
                    \x20 -json             set output mode to JSON\n\
                    \x20 -csv              set output mode to CSV\n\
                    \x20 -list             set output mode to list (default)\n\
                    \x20 -tabs             set output mode to tab-separated\n\
                    \x20 -line             set output mode to one value per line\n\
                    \x20 -column           set output mode to aligned columns\n\
                    \x20 -markdown         set output mode to Markdown table\n\
                    \x20 -header           turn headers on\n\
                    \x20 -noheader         turn headers off\n\
                    \x20 -separator SEP    set output column separator\n\
                    \x20 -nullvalue TEXT   set text string for NULL values\n\
                    \x20 -cmd COMMAND      run COMMAND before reading SQL/stdin\n\
                    \x20 -readonly         open database read-only\n\
                    \x20 -bail             stop after hitting an error\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return Ok(0);
            }
            Long(m @ ("json" | "csv" | "list" | "tabs" | "line" | "column" | "markdown")) => {
                opts.set_mode(m)?;
            }
            Long("header") => opts.headers = true,
            Long("noheader") => opts.headers = false,
            Long("readonly") => opts.readonly = true,
            Long("bail" | "batch" | "interactive" | "noinit") => {}
            Long("separator") => opts.separator = lexopt_str(&mut parser)?,
            Long("nullvalue") => opts.null_value = lexopt_str(&mut parser)?,
            Long("cmd") => init_cmds.push(lexopt_str(&mut parser)?),
            Value(val) => positional.push(lexopt_os(val)?),
            other => return Err(other.unexpected().into()),
        }
    }

    let db_arg = positional
        .first()
        .cloned()
        .unwrap_or_else(|| ":memory:".to_string());
    let is_memory = db_arg == ":memory:" || db_arg.is_empty();
    let vfs_db_path = (!is_memory).then(|| resolve_path(&ctx.cwd, &db_arg));

    let main_script = if positional.len() > 1 {
        positional[1..].join("\n")
    } else {
        String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned()
    };

    let ctx_owned = ctx.clone();
    let (out, exec_err) = tokio::task::spawn_blocking(move || -> Result<(String, Option<String>), BuiltinErr> {
        let mut opts = opts;
        let max_db_bytes = effective_sqlite_db_limit(ctx_owned.memory_limit_bytes);
        let mut _vfs_session: Option<SqliteVfsSession> = None;

        let conn = if let Some(ref vfs_path) = vfs_db_path {
            if opts.readonly {
                let exists = crate::lock_vfs(&ctx_owned.vfs)
                    .map_err(|e| BuiltinErr::msg(format!("{db_arg}: {}", e.message)))?
                    .exists(vfs_path);
                if !exists {
                    return Err(format!("{db_arg}: No such file or directory").into());
                }
            }
            let session = SqliteVfsSession::register(
                Arc::clone(&ctx_owned.vfs),
                vfs_path,
                max_db_bytes,
            );
            let flags = if opts.readonly {
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
            } else {
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
            };
            let conn = Connection::open_with_flags_and_vfs(
                session.encoded_path(),
                flags,
                NANOCELL_SQLITE_VFS_NAME,
            )
            .map_err(|e| BuiltinErr::msg(format!("failed to open '{db_arg}': {e}")))?;
            _vfs_session = Some(session);
            conn
        } else {
            Connection::open_in_memory()
                .map_err(|e| BuiltinErr::msg(format!("failed to open memory db: {e}")))?
        };

        // Security hardening: defensive config, strict value/SQL/page limits, and PRAGMA/ATTACH allowlist.
        apply_sqlite_hardening(&conn, max_db_bytes, opts.readonly);

        // Cancellation hardening: interrupt long-running / infinite recursive CTE queries promptly.
        let abort_flag = Arc::clone(&ctx_owned.abort_flag);
        let deadline = ctx_owned.deadline;
        conn.progress_handler(
            1000,
            Some(move || {
                abort_flag.load(Ordering::Relaxed)
                    || deadline.is_some_and(|dl| std::time::Instant::now() >= dl)
            }),
        );

        let mut out = String::new();
        let mut modified = false;

        for cmd in &init_cmds {
            if let Err(e) =
                execute_script_lines(&ctx_owned, &conn, cmd, &mut opts, &mut out, &mut modified, 0)
            {
                drop(conn);
                return Ok((out, Some(e)));
            }
        }

        let exec_err = execute_script_lines(
            &ctx_owned,
            &conn,
            &main_script,
            &mut opts,
            &mut out,
            &mut modified,
            0,
        )
        .err();

        // Close connection explicitly before `_vfs_session` drops so VFS inode handles flush cleanly.
        drop(conn);
        drop(_vfs_session);

        Ok((out, exec_err))
    })
    .await
    .map_err(|e| BuiltinErr::msg(format!("sqlite3 worker task failed: {e}")))??;

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if let Some(e) = exec_err {
        return Err(e.into());
    }
    Ok(0)
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    #[test]
    fn sqlite_authorizer_blocks_attach_and_vacuum_into_host_escape() {
        let conn = Connection::open_in_memory().unwrap();
        let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
        conn.authorizer(Some(|auth: AuthContext<'_>| match auth.action {
            AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));

        // Normal queries still work
        conn.execute_batch("CREATE TABLE t(x INT); INSERT INTO t VALUES (42);")
            .unwrap();
        let v: i64 = conn.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 42);

        // ATTACH DATABASE must be blocked
        let attach_err = conn.execute_batch("ATTACH DATABASE '/tmp/nanocell_should_not_exist.db' AS x;");
        assert!(attach_err.is_err(), "ATTACH DATABASE must be denied");

        // VACUUM INTO must be blocked
        let vacuum_err = conn.execute_batch("VACUUM INTO '/tmp/nanocell_should_not_exist_vacuum.db';");
        assert!(vacuum_err.is_err(), "VACUUM INTO must be denied");
    }

    #[test]
    fn sqlite_progress_handler_interrupts_infinite_cte() {
        let conn = Connection::open_in_memory().unwrap();
        let abort_flag = Arc::new(AtomicBool::new(false));
        let deadline = Some(Instant::now() + Duration::from_millis(40));
        let flag_clone = Arc::clone(&abort_flag);
        conn.progress_handler(
            1000,
            Some(move || {
                flag_clone.load(Ordering::Relaxed)
                    || deadline.is_some_and(|dl| Instant::now() >= dl)
            }),
        );

        let started = Instant::now();
        let res: rusqlite::Result<i64> = conn.query_row(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c;",
            [],
            |r| r.get(0),
        );
        assert!(res.is_err(), "infinite recursive CTE must be interrupted");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn sql_looks_mutating_and_trigger_splitter_handle_edge_cases() {
        assert!(sql_looks_mutating("CREATE\nTABLE t(x INT);"));
        assert!(sql_looks_mutating("CREATE\tTABLE t(x INT);"));
        assert!(sql_looks_mutating("-- comment\nPRAGMA user_version = 2;"));
        assert!(sql_looks_mutating("ANALYZE;"));
        assert!(sql_looks_mutating("WITH c(x) AS (SELECT 1) INSERT INTO t SELECT x FROM c;"));
        assert!(!sql_looks_mutating("SELECT 1;"));
        assert!(!sql_looks_mutating("PRAGMA user_version;"));

        let trigger_sql = "CREATE TRIGGER tr AFTER INSERT ON t BEGIN \
            INSERT INTO log VALUES (CASE WHEN NEW.x > 0 THEN 1 ELSE 0 END); \
            UPDATE cnt SET n = n + 1; \
            END; SELECT 1;";
        let (stmt1, tail1) = split_next_sql_stmt(trigger_sql);
        assert!(stmt1.trim().ends_with("END;"), "got: {stmt1}");
        assert_eq!(tail1.trim(), "SELECT 1;");
    }

    #[tokio::test]
    async fn run_sqlite3_persists_pragma_multiline_ddl_mixed_dot_cmds_and_triggers() {
        use crate::fs_p3::DEFAULT_MAX_OPEN_HANDLES;
        use crate::net::{NetworkBlockTracker, NetworkPolicy};
        use crate::registry::DEFAULT_MEMORY_LIMIT_BYTES;
        use nanocell_vfs::{DefaultDevicesOptions, MemoryVfs, create_default_device_registry};
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;

        let vfs: crate::fs_p3::SharedVfs = Arc::new(Mutex::new(Box::new(MemoryVfs::new())));
        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        let engine = wasmtime::Engine::new(&config).unwrap();
        let ctx = ChildRunContext {
            engine,
            vfs: Arc::clone(&vfs),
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

        // 1. Create DB with newline after CREATE + trigger + PRAGMA user_version = 7 + mixed `.mode json`
        let script = "\
CREATE\nTABLE items(id INT, v INT);
CREATE TABLE log(msg TEXT);
CREATE TRIGGER tr_ins AFTER INSERT ON items BEGIN
    INSERT INTO log VALUES (CASE WHEN NEW.v > 0 THEN 'pos' ELSE 'neg' END);
    INSERT INTO log VALUES ('done');
END;
PRAGMA user_version = 7;
INSERT INTO items VALUES (1, 10);
.mode json
SELECT msg FROM log ORDER BY rowid;
";
        let stdin = BytePipe::from_bytes(script.as_bytes());
        let stdout = BytePipe::new(None);
        let code = run_sqlite3(&ctx, &["/app.db".to_string()], &stdin, &stdout)
            .await
            .unwrap();
        assert_eq!(code, 0);
        stdout.close_write();
        let out = String::from_utf8(stdout.drain_all_async().await).unwrap();
        assert_eq!(out.trim(), r#"[{"msg":"pos"},{"msg":"done"}]"#);

        // 2. Re-open `/app.db` from VFS and verify `PRAGMA user_version` persisted!
        let stdin2 = BytePipe::from_bytes(b"PRAGMA user_version;\n");
        let stdout2 = BytePipe::new(None);
        let code2 = run_sqlite3(&ctx, &["/app.db".to_string()], &stdin2, &stdout2)
            .await
            .unwrap();
        assert_eq!(code2, 0);
        stdout2.close_write();
        let out2 = String::from_utf8(stdout2.drain_all_async().await).unwrap();
        assert_eq!(out2.trim(), "7");

        // 3. Verify rollback journals work cleanly in-memory without polluting VFS with `-journal` files.
        let stdin3 = BytePipe::from_bytes(b"BEGIN; INSERT INTO items VALUES (99, 999); ROLLBACK; SELECT count(*) FROM items;\n");
        let stdout3 = BytePipe::new(None);
        let code3 = run_sqlite3(&ctx, &["/app.db".to_string()], &stdin3, &stdout3)
            .await
            .unwrap();
        assert_eq!(code3, 0);
        stdout3.close_write();
        let out3 = String::from_utf8(stdout3.drain_all_async().await).unwrap();
        assert_eq!(out3.trim(), "1");
        assert!(!vfs.lock().unwrap().exists("/app.db-journal"));

        // 4. Verify security hardening: `PRAGMA database_list`, `writable_schema`, `journal_mode = WAL`,
        //    `max_page_count` mutation, and oversized `zeroblob` are all blocked!
        for bad_sql in [
            "PRAGMA database_list;\n",
            "PRAGMA writable_schema = ON;\n",
            "PRAGMA journal_mode = WAL;\n",
            "PRAGMA max_page_count = 99999999;\n",
            "SELECT hex(zeroblob(500000000));\n",
        ] {
            let sin = BytePipe::from_bytes(bad_sql.as_bytes());
            let sout = BytePipe::new(None);
            let res = run_sqlite3(&ctx, &["/app.db".to_string()], &sin, &sout).await;
            assert!(res.is_err(), "expected hardening error for SQL: {bad_sql}");
        }

        // 5. Verify `-readonly` blocks `.import` and writes.
        let sin_ro = BytePipe::from_bytes(b"INSERT INTO items VALUES (2, 20);\n");
        let sout_ro = BytePipe::new(None);
        assert!(
            run_sqlite3(
                &ctx,
                &["-readonly".to_string(), "/app.db".to_string()],
                &sin_ro,
                &sout_ro
            )
            .await
            .is_err()
        );

        // 6. Verify large query output stops early near `max_output_bytes` instead of OOMing.
        let mut small_ctx = ctx.clone();
        small_ctx.max_output_bytes = 1024;
        let sin_big = BytePipe::from_bytes(
            b"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 100000) SELECT x, printf('%0100d', x) FROM c;\n",
        );
        let sout_big = BytePipe::new(None);
        let code_big = run_sqlite3(&small_ctx, &[":memory:".to_string()], &sin_big, &sout_big)
            .await
            .unwrap();
        assert_eq!(code_big, 0);
        sout_big.close_write();
        let out_big = sout_big.drain_all_async().await;
        assert!(
            out_big.len() < 4096,
            "expected output to stop early near 1024 bytes, got {} bytes",
            out_big.len()
        );
    }

    #[test]
    fn incremental_sql_stmt_scanner_handles_large_multiline_and_triggers_in_linear_time() {
        let mut scanner = SqlStmtScanner::default();
        scanner.feed_line("-- leading comment");
        assert!(scanner.is_only_ws_or_comments());
        scanner.feed_line("/* multi-line");
        assert!(!scanner.is_only_ws_or_comments());
        assert!(!scanner.has_only_complete_stmts());
        scanner.feed_line("   block comment */");
        assert!(scanner.is_only_ws_or_comments());

        scanner.feed_line("INSERT INTO t VALUES");
        for i in 0..5_000 {
            let line = if i + 1 == 5_000 {
                format!("({i});")
            } else {
                format!("({i}),")
            };
            scanner.feed_line(&line);
            assert_eq!(scanner.has_only_complete_stmts(), i + 1 == 5_000);
        }
        scanner.reset();

        // Trigger with nested CASE ... END; and string containing `.dot`
        scanner.feed_line("CREATE TEMP TRIGGER tr AFTER INSERT ON t BEGIN");
        assert!(!scanner.has_only_complete_stmts());
        scanner.feed_line("  INSERT INTO log VALUES (CASE WHEN NEW.v > 0 THEN '.dot' ELSE 'x' END);");
        assert!(!scanner.has_only_complete_stmts());
        scanner.feed_line("END;");
        assert!(scanner.has_only_complete_stmts());
    }
}
