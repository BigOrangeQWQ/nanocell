use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::common::{ExtractOptions, extract_archive, list_archive};

fn next_str(parser: &mut lexopt::Parser, missing_msg: &str) -> Result<String, String> {
    parser
        .value()
        .map_err(|_| missing_msg.to_string())?
        .string()
        .map_err(|e| e.to_string())
}

pub fn run_unar(args: &[String]) -> Result<i32, String> {
    let mut dest_dir = PathBuf::from(".");
    let mut encoding: Option<String> = None;
    let mut password: Option<String> = None;
    let mut overwrite = true;
    let mut quiet = false;
    let mut positional: Vec<String> = Vec::new();

    let mut normalized: Vec<String> = Vec::with_capacity(args.len());
    let mut seen_dd = false;
    let mut expect_val = false;
    for a in args {
        if expect_val {
            normalized.push(a.clone());
            expect_val = false;
            continue;
        }
        if seen_dd {
            normalized.push(a.clone());
            continue;
        }
        match a.as_str() {
            "--" => {
                seen_dd = true;
                normalized.push(a.clone());
            }
            "-output-directory" => {
                normalized.push("--output-directory".to_string());
                expect_val = true;
            }
            "-encoding" => {
                normalized.push("--encoding".to_string());
                expect_val = true;
            }
            "-password" => {
                normalized.push("--password".to_string());
                expect_val = true;
            }
            "-force-overwrite" => normalized.push("--force-overwrite".to_string()),
            "-force-skip" => normalized.push("--force-skip".to_string()),
            "-quiet" => normalized.push("--quiet".to_string()),
            "-no-directory" => normalized.push("--no-directory".to_string()),
            "-force-directory" => normalized.push("--force-directory".to_string()),
            "-o" | "-e" | "-p" | "--output-directory" | "--encoding" | "--password" => {
                normalized.push(a.clone());
                expect_val = true;
            }
            _ => normalized.push(a.clone()),
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: unar [-o <dir>] [-e <encoding>] [-p <password>] [-f|-s] [-q] <archive> [filters...]"
                );
                return Ok(0);
            }
            Short('o') | Long("output-directory") => {
                dest_dir = PathBuf::from(next_str(&mut parser, "-o requires a directory")?);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, "-e requires an encoding")?);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "-p requires a password")?);
            }
            Short('f') | Long("force-overwrite") => overwrite = true,
            Short('s') | Long("force-skip") => overwrite = false,
            Short('q') | Long("quiet") => quiet = true,
            Short('D') | Long("no-directory") | Short('d') | Long("force-directory") => {}
            Value(val) => positional.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if positional.is_empty() {
        return Err("missing archive filename".to_string());
    }
    let archive_path = &positional[0];
    let bytes = fs::read(archive_path).map_err(|e| format!("{archive_path}: {e}"))?;
    let opts = ExtractOptions {
        dest_dir,
        password,
        encoding,
        strip_components: 0,
        flatten: false,
        overwrite,
        verbose: !quiet,
        filters: positional[1..].to_vec(),
    };
    let count = extract_archive(&bytes, Some(archive_path), &opts)?;
    if !quiet {
        let _ = writeln!(io::stdout(), "Successfully extracted {count} file(s).");
    }
    Ok(0)
}

pub fn run_lsar(args: &[String]) -> Result<i32, String> {
    let mut encoding: Option<String> = None;
    let mut password: Option<String> = None;
    let mut long = false;
    let mut json = false;
    let mut archive_path: Option<String> = None;

    let mut normalized: Vec<String> = Vec::with_capacity(args.len());
    let mut seen_dd = false;
    let mut expect_val = false;
    for a in args {
        if expect_val {
            normalized.push(a.clone());
            expect_val = false;
            continue;
        }
        if seen_dd {
            normalized.push(a.clone());
            continue;
        }
        match a.as_str() {
            "--" => {
                seen_dd = true;
                normalized.push(a.clone());
            }
            "-encoding" => {
                normalized.push("--encoding".to_string());
                expect_val = true;
            }
            "-password" => {
                normalized.push("--password".to_string());
                expect_val = true;
            }
            "-long" => normalized.push("--long".to_string()),
            "-json" => normalized.push("--json".to_string()),
            "-e" | "-p" | "--encoding" | "--password" => {
                normalized.push(a.clone());
                expect_val = true;
            }
            _ => normalized.push(a.clone()),
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: lsar [-l] [-j|--json] [-e <encoding>] [-p <password>] <archive>"
                );
                return Ok(0);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, "-e requires an encoding")?);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "-p requires a password")?);
            }
            Short('l') | Long("long") => long = true,
            Short('j') | Long("json") => json = true,
            Value(val) => archive_path = Some(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    let path = archive_path.ok_or_else(|| "missing archive filename".to_string())?;
    let bytes = fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let (fmt, entries) =
        list_archive(&bytes, Some(&path), password.as_deref(), encoding.as_deref())?;
    let mut stdout = io::stdout().lock();
    if json {
        let obj = serde_json::json!({
            "archive": path,
            "format": fmt.as_str(),
            "entries": entries,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&obj).unwrap())
            .map_err(|e| e.to_string())?;
    } else if long {
        writeln!(stdout, "{path}: {}", fmt.as_str()).map_err(|e| e.to_string())?;
        for (idx, ent) in entries.iter().enumerate() {
            let flags = format!(
                "{}{}",
                if ent.is_dir { "D" } else { "-" },
                if ent.encrypted { "E" } else { "-" }
            );
            writeln!(
                stdout,
                "{:>4}  {flags}  {:>10}  [{}]  {}",
                idx,
                ent.size,
                ent.encoding.as_deref().unwrap_or("UTF-8"),
                ent.name
            )
            .map_err(|e| e.to_string())?;
        }
    } else {
        for ent in &entries {
            writeln!(stdout, "{}", ent.name).map_err(|e| e.to_string())?;
        }
    }
    stdout.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
