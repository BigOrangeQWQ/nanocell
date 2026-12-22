use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::common::{
    ArgNorm, ExtractOptions, extract_archive, list_archive, next_str, normalize_args,
    write_listing_json,
};

pub fn run_unar(args: &[String]) -> Result<i32, String> {
    let mut dest_dir = PathBuf::from(".");
    let mut encoding: Option<String> = None;
    let mut password: Option<String> = None;
    let mut overwrite = true;
    let mut quiet = false;
    let mut positional: Vec<String> = Vec::new();

    let normalized = normalize_args(args, |a| match a {
        "-output-directory" | "-encoding" | "-password" => ArgNorm::ReplaceNext(format!("-{a}")),
        "-force-overwrite" | "-force-skip" | "-quiet" | "-no-directory" | "-force-directory" => {
            ArgNorm::Replace(format!("-{a}"))
        }
        "-o" | "-e" | "-p" | "--output-directory" | "--encoding" | "--password" => {
            ArgNorm::PassNext
        }
        _ => ArgNorm::Pass,
    });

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
                dest_dir = PathBuf::from(next_str(&mut parser, Some("-o requires a directory"))?);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, Some("-e requires an encoding"))?);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, Some("-p requires a password"))?);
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
        to_stdout: false,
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

    let normalized = normalize_args(args, |a| match a {
        "-encoding" | "-password" => ArgNorm::ReplaceNext(format!("-{a}")),
        "-long" | "-json" => ArgNorm::Replace(format!("-{a}")),
        "-e" | "-p" | "--encoding" | "--password" => ArgNorm::PassNext,
        _ => ArgNorm::Pass,
    });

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
                encoding = Some(next_str(&mut parser, Some("-e requires an encoding"))?);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, Some("-p requires a password"))?);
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
        write_listing_json(&mut stdout, Some(&path), fmt, &entries)?;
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
