use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lexopt::prelude::*;
use nanocell_vfs::{MkdirOptions, WriteFileOptions, dirname};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, lexopt_os, lexopt_str, normalize_cli_args, resolve_path,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

static TEMP_DB_SEQ: AtomicU64 = AtomicU64::new(1);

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

struct TempDbGuard {
    path: PathBuf,
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let wal = PathBuf::from(format!("{}-wal", self.path.display()));
        let shm = PathBuf::from(format!("{}-shm", self.path.display()));
        let _ = std::fs::remove_file(&wal);
        let _ = std::fs::remove_file(&shm);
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

fn format_query_rows(
    col_names: &[String],
    rows_str: &[Vec<String>],
    rows_json: &[serde_json::Map<String, serde_json::Value>],
    opts: &SqliteOptions,
) -> String {
    match opts.mode {
        OutputMode::Json => {
            if rows_json.is_empty() {
                "[]\n".to_string()
            } else {
                let arr: Vec<serde_json::Value> = rows_json
                    .iter()
                    .cloned()
                    .map(serde_json::Value::Object)
                    .collect();
                format!("{}\n", serde_json::to_string(&arr).unwrap_or_default())
            }
        }
        OutputMode::List => {
            let mut out = String::new();
            if opts.headers && !col_names.is_empty() {
                out.push_str(&col_names.join(&opts.separator));
                out.push('\n');
            }
            for r in rows_str {
                out.push_str(&r.join(&opts.separator));
                out.push('\n');
            }
            out
        }
        OutputMode::Csv => {
            let mut out = String::new();
            if opts.headers && !col_names.is_empty() {
                let hdr: Vec<String> = col_names.iter().map(|c| csv_escape(c)).collect();
                out.push_str(&hdr.join(","));
                out.push('\n');
            }
            for r in rows_str {
                let line: Vec<String> = r.iter().map(|c| csv_escape(c)).collect();
                out.push_str(&line.join(","));
                out.push('\n');
            }
            out
        }
        OutputMode::Line => {
            let mut out = String::new();
            let width = col_names.iter().map(|c| c.len()).max().unwrap_or(0);
            for (ri, r) in rows_str.iter().enumerate() {
                if ri > 0 {
                    out.push('\n');
                }
                for (ci, val) in r.iter().enumerate() {
                    let cname = col_names.get(ci).map(|s| s.as_str()).unwrap_or("");
                    let _ = writeln!(out, "{cname:>width$} = {val}");
                }
            }
            out
        }
        OutputMode::Column => {
            if rows_str.is_empty() && !opts.headers {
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
            if opts.headers {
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
        OutputMode::Markdown => {
            if col_names.is_empty() {
                return String::new();
            }
            let mut out = String::new();
            out.push_str("| ");
            out.push_str(&col_names.join(" | "));
            out.push_str(" |\n| ");
            let sep: Vec<&str> = col_names.iter().map(|_| "---").collect();
            out.push_str(&sep.join(" | "));
            out.push_str(" |\n");
            for r in rows_str {
                let escaped: Vec<String> = r.iter().map(|c| c.replace('|', "\\|")).collect();
                out.push_str("| ");
                out.push_str(&escaped.join(" | "));
                out.push_str(" |\n");
            }
            out
        }
    }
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
                    while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                        if ctx.is_cancelled() {
                            return Err("interrupted".to_string());
                        }
                        let mut line = Vec::with_capacity(col_count);
                        for ci in 0..col_count {
                            let v = row.get_ref_unwrap(ci);
                            line.push(value_ref_to_string(v, &opts.null_value));
                        }
                        rows_str.push(line);
                    }
                    out.push_str(&format_query_rows(&col_names, &rows_str, &[], opts));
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
                            let v = row.get_ref_unwrap(ci);
                            map.insert(cname.clone(), value_ref_to_json(v));
                        }
                        if let Ok(encoded) = serde_json::to_string(&map) {
                            out.push_str(&encoded);
                        }
                        row_idx += 1;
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
                            let v = row.get_ref_unwrap(ci);
                            out.push_str(&value_ref_to_string(v, &opts.null_value));
                        }
                        out.push('\n');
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
                            let v = row.get_ref_unwrap(ci);
                            let s = value_ref_to_string(v, &opts.null_value);
                            out.push_str(&csv_escape(&s));
                        }
                        out.push('\n');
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
                            let v = row.get_ref_unwrap(ci);
                            let val = value_ref_to_string(v, &opts.null_value);
                            let _ = writeln!(out, "{cname:>width$} = {val}");
                        }
                        ri += 1;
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
                                let v = row.get_ref_unwrap(ci);
                                let val = value_ref_to_string(v, &opts.null_value);
                                if val.contains('|') {
                                    out.push_str(&val.replace('|', "\\|"));
                                } else {
                                    out.push_str(&val);
                                }
                            }
                            out.push_str(" |\n");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn split_next_sql_stmt(sql: &str) -> (&str, &str) {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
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
        } else if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
        } else if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        } else if b == b';' {
            return (&sql[..=i], &sql[i + 1..]);
        }
        i += 1;
    }
    (sql, "")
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
            let sql = if let Some(tbl) = parts.get(1) {
                format!(
                    "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name = '{}' ORDER BY tbl_name, type DESC",
                    tbl.replace('\'', "''")
                )
            } else {
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY tbl_name, type DESC"
                    .to_string()
            };
            let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let defs: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok())
                .collect();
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
            let rows = parse_csv_rows(clean, delim);
            if rows.is_empty() {
                return Ok(false);
            }
            let table_exists: bool = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [table_name],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                > 0;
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
            {
                let mut stmt = conn.prepare(&ins_sql).map_err(|e| e.to_string())?;
                for r in data_rows {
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
            }
            conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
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
    for raw_line in script.lines() {
        if ctx.is_cancelled() {
            return Err("interrupted".to_string());
        }
        let trimmed = raw_line.trim();
        if sql_buf.trim().is_empty() && trimmed.starts_with('.') {
            if run_dot_command(ctx, conn, trimmed, opts, out, modified, depth)? {
                return Ok(());
            }
            continue;
        }
        sql_buf.push_str(raw_line);
        sql_buf.push('\n');
    }
    if !sql_buf.trim().is_empty() {
        let before = conn.total_changes();
        execute_sql_batch(ctx, conn, &sql_buf, opts, out)?;
        if conn.total_changes() != before || sql_looks_mutating(&sql_buf) {
            *modified = true;
        }
    }
    Ok(())
}

fn sql_looks_mutating(sql: &str) -> bool {
    let up = sql.to_ascii_uppercase();
    [
        "CREATE ", "DROP ", "ALTER ", "INSERT ", "UPDATE ", "DELETE ", "REPLACE ", "VACUUM",
        "ATTACH ", "REINDEX",
    ]
    .iter()
    .any(|kw| up.contains(kw))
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

    let db_arg = positional.first().map(|s| s.as_str()).unwrap_or(":memory:");
    let is_memory = db_arg == ":memory:" || db_arg.is_empty();
    let vfs_db_path = (!is_memory).then(|| resolve_path(&ctx.cwd, db_arg));

    let mut temp_guard: Option<TempDbGuard> = None;
    let mut db_existed = false;

    let conn = if let Some(ref vfs_path) = vfs_db_path {
        let existing_bytes = {
            let mut vfs = crate::lock_vfs(&ctx.vfs)
                .map_err(|e| BuiltinErr::msg(format!("{db_arg}: {}", e.message)))?;
            if vfs.exists(vfs_path) {
                db_existed = true;
                Some(vfs.read_file(vfs_path))
            } else {
                None
            }
        };

        let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = std::env::temp_dir().join(format!(
            "nanocell-sqlite3-{}-{seq}.db",
            std::process::id()
        ));
        if let Some(read_res) = existing_bytes {
            let bytes =
                read_res.map_err(|e| BuiltinErr::msg(format!("{db_arg}: {}", e.message)))?;
            std::fs::write(&tmp_path, &bytes)
                .map_err(|e| BuiltinErr::msg(format!("temp db write failed: {e}")))?;
        } else if opts.readonly {
            return Err(format!("{db_arg}: No such file or directory").into());
        }
        temp_guard = Some(TempDbGuard {
            path: tmp_path.clone(),
        });
        let flags = if opts.readonly {
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };
        Connection::open_with_flags(&tmp_path, flags)
            .map_err(|e| BuiltinErr::msg(format!("failed to open '{db_arg}': {e}")))?
    } else {
        Connection::open_in_memory()
            .map_err(|e| BuiltinErr::msg(format!("failed to open memory db: {e}")))?
    };

    // Keep journal in DELETE mode so all changes flush cleanly into the single `.db` file.
    if !opts.readonly {
        let _ = conn.execute_batch("PRAGMA journal_mode=DELETE;");
    }

    // Security hardening: block host filesystem escape via `ATTACH DATABASE` and `VACUUM INTO`.
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
    conn.authorizer(Some(|auth: AuthContext<'_>| match auth.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
        _ => Authorization::Allow,
    }));

    // Cancellation hardening: interrupt long-running / infinite recursive CTE queries promptly.
    let abort_flag = Arc::clone(&ctx.abort_flag);
    let deadline = ctx.deadline;
    conn.progress_handler(
        1000,
        Some(move || {
            abort_flag.load(Ordering::Relaxed)
                || deadline.is_some_and(|dl| std::time::Instant::now() >= dl)
        }),
    );

    let main_script = if positional.len() > 1 {
        positional[1..].join("\n")
    } else {
        String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned()
    };

    let mut out = String::new();
    let mut modified = false;

    for cmd in &init_cmds {
        execute_script_lines(ctx, &conn, cmd, &mut opts, &mut out, &mut modified, 0)?;
    }

    let exec_err =
        execute_script_lines(ctx, &conn, &main_script, &mut opts, &mut out, &mut modified, 0);

    // Close connection explicitly before reading temp file back into VFS
    drop(conn);

    if let Err(e) = exec_err {
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        return Err(e.into());
    }

    if let (Some(vfs_path), Some(guard)) = (vfs_db_path, temp_guard) {
        if !opts.readonly && (modified || !db_existed) && guard.path.exists() {
            let final_bytes = std::fs::read(&guard.path)
                .map_err(|e| BuiltinErr::msg(format!("temp db read failed: {e}")))?;
            let parent = dirname(&vfs_path).unwrap_or_else(|_| "/".to_string());
            let mut vfs = crate::lock_vfs(&ctx.vfs)
                .map_err(|e| BuiltinErr::msg(format!("{db_arg}: {}", e.message)))?;
            if parent != "/" {
                let _ = vfs.mkdir(
                    &parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                );
            }
            vfs.write_file(
                &vfs_path,
                &final_bytes,
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .map_err(|e| BuiltinErr::msg(format!("failed to save '{db_arg}': {}", e.message)))?;
        }
        drop(guard);
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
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
}
