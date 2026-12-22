use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use crate::common::{ExtractOptions, extract_archive, list_archive};

pub fn run_unar(args: &[String]) -> Result<i32, String> {
    let mut dest_dir = PathBuf::from(".");
    let mut encoding: Option<String> = None;
    let mut password: Option<String> = None;
    let mut overwrite = true;
    let mut quiet = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: unar [-o <dir>] [-e <encoding>] [-p <password>] [-f|-s] [-q] <archive> [filters...]"
                );
                return Ok(0);
            }
            "-o" | "-output-directory" => {
                i += 1;
                dest_dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "-o requires a directory".to_string())?,
                );
            }
            "-e" | "-encoding" => {
                i += 1;
                encoding = Some(
                    args.get(i)
                        .ok_or_else(|| "-e requires an encoding".to_string())?
                        .clone(),
                );
            }
            "-p" | "-password" => {
                i += 1;
                password = Some(
                    args.get(i)
                        .ok_or_else(|| "-p requires a password".to_string())?
                        .clone(),
                );
            }
            "-f" | "-force-overwrite" => overwrite = true,
            "-s" | "-force-skip" => overwrite = false,
            "-q" | "-quiet" => quiet = true,
            "-D" | "-no-directory" | "-d" | "-force-directory" => {}
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            val => positional.push(val.to_string()),
        }
        i += 1;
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

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: lsar [-l] [-j|--json] [-e <encoding>] [-p <password>] <archive>"
                );
                return Ok(0);
            }
            "-e" | "-encoding" => {
                i += 1;
                encoding = Some(
                    args.get(i)
                        .ok_or_else(|| "-e requires an encoding".to_string())?
                        .clone(),
                );
            }
            "-p" | "-password" => {
                i += 1;
                password = Some(
                    args.get(i)
                        .ok_or_else(|| "-p requires a password".to_string())?
                        .clone(),
                );
            }
            "-l" | "-long" => long = true,
            "-j" | "-json" | "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            val => archive_path = Some(val.to_string()),
        }
        i += 1;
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
