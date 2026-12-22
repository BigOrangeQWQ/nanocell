use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use lexopt::prelude::*;
use nanocell_vfs::{MkdirOptions, WriteFileOptions, dirname, join_path, normalize_path};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use crate::builtins::{lexopt_next_str, lexopt_val_str};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

static TEMP_DB_SEQ: AtomicU64 = AtomicU64::new(1);

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    List,
    Csv,
    Tabs,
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
    bail: bool,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            mode: OutputMode::List,
            headers: false,
            separator: "|".to_string(),
            null_value: String::new(),
            readonly: false,
            bail: false,
        }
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
    let mut rows = Vec::new();
    let mut cur_row = Vec::new();
    let mut cur_field = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    cur_field.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                cur_field.push(ch);
            }
        } else if ch == '"' && cur_field.is_empty() {
            in_quotes = true;
        } else if ch == delim {
            cur_row.push(std::mem::take(&mut cur_field));
        } else if ch == '\r' {
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                i += 1;
            }
            cur_row.push(std::mem::take(&mut cur_field));
            rows.push(std::mem::take(&mut cur_row));
        } else if ch == '\n' {
            cur_row.push(std::mem::take(&mut cur_field));
            rows.push(std::mem::take(&mut cur_row));
        } else {
            cur_field.push(ch);
        }
        i += 1;
    }

    if !cur_field.is_empty() || !cur_row.is_empty() {
        cur_row.push(cur_field);
        rows.push(cur_row);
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
        OutputMode::Tabs => {
            let mut out = String::new();
            if opts.headers && !col_names.is_empty() {
                out.push_str(&col_names.join("\t"));
                out.push('\n');
            }
            for r in rows_str {
                out.push_str(&r.join("\t"));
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
    conn: &Connection,
    sql: &str,
    opts: &SqliteOptions,
    out: &mut String,
) -> Result<(), String> {
    let mut rest = sql.trim();
    while !rest.is_empty() {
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
            let mut rows_str = Vec::new();
            let mut rows_json = Vec::new();
            let mut rows = stmt.query([]).map_err(|e| format!("Runtime error: {e}"))?;
            while let Some(row) = rows.next().map_err(|e| format!("Runtime error: {e}"))? {
                if opts.mode == OutputMode::Json {
                    let mut map = serde_json::Map::new();
                    for (ci, cname) in col_names.iter().enumerate() {
                        let v = row.get_ref_unwrap(ci);
                        map.insert(cname.clone(), value_ref_to_json(v));
                    }
                    rows_json.push(map);
                } else {
                    let mut line = Vec::with_capacity(col_count);
                    for ci in 0..col_count {
                        let v = row.get_ref_unwrap(ci);
                        line.push(value_ref_to_string(v, &opts.null_value));
                    }
                    rows_str.push(line);
                }
            }
            out.push_str(&format_query_rows(&col_names, &rows_str, &rows_json, opts));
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
                match m.to_ascii_lowercase().as_str() {
                    "list" => opts.mode = OutputMode::List,
                    "csv" => opts.mode = OutputMode::Csv,
                    "tabs" => opts.mode = OutputMode::Tabs,
                    "json" => opts.mode = OutputMode::Json,
                    "line" => opts.mode = OutputMode::Line,
                    "column" => {
                        opts.mode = OutputMode::Column;
                        opts.headers = true;
                    }
                    "markdown" => {
                        opts.mode = OutputMode::Markdown;
                        opts.headers = true;
                    }
                    other => return Err(format!("unknown mode '{other}'")),
                }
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
            let raw = ctx
                .vfs
                .lock()
                .unwrap()
                .read_file(&full)
                .map_err(|e| format!("{file_arg}: {}", e.message))?;
            let text = String::from_utf8_lossy(&raw);
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            let delim = match opts.mode {
                OutputMode::Csv => ',',
                OutputMode::Tabs => '\t',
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
            let full = resolve_path(&ctx.cwd, parts[1]);
            let raw = ctx
                .vfs
                .lock()
                .unwrap()
                .read_file(&full)
                .map_err(|e| format!("{}: {}", parts[1], e.message))?;
            let text = String::from_utf8_lossy(&raw).into_owned();
            execute_script_lines(ctx, conn, &text, opts, out, modified)?;
        }
        other => return Err(format!("unknown command '{other}'")),
    }
    Ok(false)
}

fn execute_script_lines(
    ctx: &ChildRunContext,
    conn: &Connection,
    script: &str,
    opts: &mut SqliteOptions,
    out: &mut String,
    modified: &mut bool,
) -> Result<(), String> {
    let mut sql_buf = String::new();
    for raw_line in script.lines() {
        let trimmed = raw_line.trim();
        if sql_buf.trim().is_empty() && trimmed.starts_with('.') {
            if run_dot_command(ctx, conn, trimmed, opts, out, modified)? {
                return Ok(());
            }
            continue;
        }
        sql_buf.push_str(raw_line);
        sql_buf.push('\n');
    }
    if !sql_buf.trim().is_empty() {
        let before = conn.total_changes();
        execute_sql_batch(conn, &sql_buf, opts, out)?;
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

pub async fn run_sqlite3(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut opts = SqliteOptions::default();
    let mut init_cmds: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    // Normalize sqlite3's traditional single-dash long flags (`-json`, `-csv`, `-cmd`, ...)
    // to `--<flag>` before `--` so `lexopt` parses both `-flag` and `--flag` forms uniformly.
    let mut normalized: Vec<&str> = Vec::with_capacity(args.len());
    let mut past_dd = false;
    let mut expect_val = false;
    for a in args {
        if expect_val {
            expect_val = false;
            normalized.push(a.as_str());
            continue;
        }
        if !past_dd && a == "--" {
            past_dd = true;
            normalized.push(a.as_str());
        } else if !past_dd {
            match a.as_str() {
                "-help" => normalized.push("--help"),
                "-json" => normalized.push("--json"),
                "-csv" => normalized.push("--csv"),
                "-list" => normalized.push("--list"),
                "-tabs" => normalized.push("--tabs"),
                "-line" => normalized.push("--line"),
                "-column" => normalized.push("--column"),
                "-markdown" => normalized.push("--markdown"),
                "-header" => normalized.push("--header"),
                "-noheader" => normalized.push("--noheader"),
                "-readonly" => normalized.push("--readonly"),
                "-bail" => normalized.push("--bail"),
                "-batch" => normalized.push("--batch"),
                "-interactive" => normalized.push("--interactive"),
                "-noinit" => normalized.push("--noinit"),
                "-separator" | "--separator" => {
                    expect_val = true;
                    normalized.push("--separator");
                }
                "-nullvalue" | "--nullvalue" => {
                    expect_val = true;
                    normalized.push("--nullvalue");
                }
                "-cmd" | "--cmd" => {
                    expect_val = true;
                    normalized.push("--cmd");
                }
                other => normalized.push(other),
            }
        } else {
            normalized.push(a.as_str());
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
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
                return 0;
            }
            Ok(Some(Long("json"))) => opts.mode = OutputMode::Json,
            Ok(Some(Long("csv"))) => opts.mode = OutputMode::Csv,
            Ok(Some(Long("list"))) => opts.mode = OutputMode::List,
            Ok(Some(Long("tabs"))) => opts.mode = OutputMode::Tabs,
            Ok(Some(Long("line"))) => opts.mode = OutputMode::Line,
            Ok(Some(Long("column"))) => {
                opts.mode = OutputMode::Column;
                opts.headers = true;
            }
            Ok(Some(Long("markdown"))) => {
                opts.mode = OutputMode::Markdown;
                opts.headers = true;
            }
            Ok(Some(Long("header"))) => opts.headers = true,
            Ok(Some(Long("noheader"))) => opts.headers = false,
            Ok(Some(Long("readonly"))) => opts.readonly = true,
            Ok(Some(Long("bail"))) => opts.bail = true,
            Ok(Some(Long("batch") | Long("interactive") | Long("noinit"))) => {}
            Ok(Some(Long("separator"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => opts.separator = v,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("nullvalue"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => opts.null_value = v,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("cmd"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => init_cmds.push(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => positional.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("sqlite3: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let db_arg = positional.first().map(|s| s.as_str()).unwrap_or(":memory:");
    let is_memory = db_arg == ":memory:" || db_arg.is_empty();
    let vfs_db_path = if is_memory {
        None
    } else {
        Some(resolve_path(&ctx.cwd, db_arg))
    };

    let mut temp_guard: Option<TempDbGuard> = None;
    let mut db_existed = false;

    let conn = if let Some(ref vfs_path) = vfs_db_path {
        let existing_bytes = {
            let mut vfs = ctx.vfs.lock().unwrap();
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
            match read_res {
                Ok(bytes) => {
                    if let Err(e) = std::fs::write(&tmp_path, &bytes) {
                        let _ = stderr_pipe
                            .write_all_async(format!("sqlite3: temp db write failed: {e}\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: {db_arg}: {}\n", e.message).as_bytes())
                        .await;
                    return 1;
                }
            }
        } else if opts.readonly {
            let _ = stderr_pipe
                .write_all_async(format!("sqlite3: {db_arg}: No such file or directory\n").as_bytes())
                .await;
            return 1;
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
        match Connection::open_with_flags(&tmp_path, flags) {
            Ok(c) => c,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("sqlite3: failed to open '{db_arg}': {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    } else {
        match Connection::open_in_memory() {
            Ok(c) => c,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("sqlite3: failed to open memory db: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    };

    // Keep journal in DELETE mode so all changes flush cleanly into the single `.db` file.
    if !opts.readonly {
        let _ = conn.execute_batch("PRAGMA journal_mode=DELETE;");
    }

    let sql_args = if positional.len() > 1 {
        Some(positional[1..].join("\n"))
    } else {
        None
    };

    let stdin_script = if sql_args.is_none() {
        let raw = stdin_pipe.drain_all_async().await;
        Some(String::from_utf8_lossy(&raw).into_owned())
    } else {
        None
    };

    let mut out = String::new();
    let mut modified = false;

    for cmd in &init_cmds {
        if let Err(e) = execute_script_lines(ctx, &conn, cmd, &mut opts, &mut out, &mut modified) {
            let _ = stderr_pipe
                .write_all_async(format!("sqlite3: {e}\n").as_bytes())
                .await;
            return 1;
        }
    }

    let main_script = sql_args.or(stdin_script).unwrap_or_default();
    let exec_err = execute_script_lines(ctx, &conn, &main_script, &mut opts, &mut out, &mut modified);

    // Close connection explicitly before reading temp file back into VFS
    drop(conn);

    if let Err(e) = exec_err {
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        let _ = stderr_pipe
            .write_all_async(format!("sqlite3: {e}\n").as_bytes())
            .await;
        return 1;
    }

    if let (Some(vfs_path), Some(guard)) = (vfs_db_path, temp_guard) {
        if !opts.readonly && (modified || !db_existed) && guard.path.exists() {
            match std::fs::read(&guard.path) {
                Ok(final_bytes) => {
                    let parent = dirname(&vfs_path).unwrap_or_else(|_| "/".to_string());
                    let write_res = {
                        let mut vfs = ctx.vfs.lock().unwrap();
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
                    };
                    if let Err(e) = write_res {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("sqlite3: failed to save '{db_arg}': {}\n", e.message)
                                    .as_bytes(),
                            )
                            .await;
                        return 1;
                    }
                }
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("sqlite3: temp db read failed: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            }
        }
        drop(guard);
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    0
}
