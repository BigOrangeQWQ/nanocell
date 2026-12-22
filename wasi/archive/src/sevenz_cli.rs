use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::common::{ExtractOptions, create_archive, extract_archive, list_archive};

fn print_help(prog: &str) {
    let _ = writeln!(
        io::stdout(),
        "Usage: {prog} <command> [switches] <archive_name> [file_names...]\n\n\
         Commands:\n\
         \x20 a   Add files to archive (.7z, .zip, .tar.gz, .tar.zst, .tar.xz, .tar.bz2)\n\
         \x20 x   Extract files with full paths\n\
         \x20 e   Extract files without directory structure (flat)\n\
         \x20 l   List contents of archive\n\
         \x20 t   Test integrity of archive\n\n\
         Switches:\n\
         \x20 -o<dir>       Set output directory\n\
         \x20 -p<password>  Set password for encryption/decryption\n\
         \x20 -e<encoding>  Filename encoding (auto, gbk, utf8, shift-jis, big5)\n\
         \x20 -y            Assume Yes on overwrite queries\n\
         \x20 -x!<glob>     Exclude filenames matching glob\n\
         \x20 --json        Output list results as JSON"
    );
}

pub fn run(prog: &str, args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help(prog);
        return Ok(0);
    }

    let cmd = args[0].as_str();
    let mut dest_dir = PathBuf::from(".");
    let mut password: Option<String> = None;
    let mut encoding: Option<String> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut overwrite = true;
    let mut json = false;
    let mut positional: Vec<String> = Vec::new();

    let mut normalized: Vec<String> = Vec::with_capacity(args.len().saturating_sub(1));
    let mut seen_dd = false;
    let mut expect_val = false;
    for a in &args[1..] {
        if expect_val {
            normalized.push(a.clone());
            expect_val = false;
            continue;
        }
        if seen_dd {
            normalized.push(a.clone());
            continue;
        }
        if a == "--" {
            seen_dd = true;
            normalized.push(a.clone());
        } else if a == "-aoa" {
            normalized.push("--aoa".to_string());
        } else if a == "-aos" {
            normalized.push("--aos".to_string());
        } else if let Some(ex) = a.strip_prefix("-x!") {
            normalized.push(format!("--exclude={ex}"));
        } else if let Some(rest) = a.strip_prefix("-m") {
            normalized.push(format!("--method={rest}"));
        } else if let Some(rest) = a.strip_prefix("-t") {
            normalized.push(format!("--type={rest}"));
        } else {
            if matches!(a.as_str(), "-o" | "-p" | "-e") {
                expect_val = true;
            }
            normalized.push(a.clone());
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                print_help(prog);
                return Ok(0);
            }
            Short('y') | Long("aoa") => overwrite = true,
            Long("aos") => overwrite = false,
            Long("json") => json = true,
            Short('o') => {
                let v = parser
                    .value()
                    .map_err(|_| "-o requires a directory".to_string())?
                    .string()
                    .map_err(|e| e.to_string())?;
                dest_dir = PathBuf::from(v);
            }
            Short('p') => {
                let v = parser
                    .value()
                    .map_err(|_| "-p requires a password".to_string())?
                    .string()
                    .map_err(|e| e.to_string())?;
                password = Some(v);
            }
            Short('e') => {
                let v = parser
                    .value()
                    .map_err(|_| "-e requires an encoding".to_string())?
                    .string()
                    .map_err(|e| e.to_string())?;
                encoding = Some(v);
            }
            Long("exclude") => {
                let ex = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .string()
                    .map_err(|e| e.to_string())?;
                excludes.push(ex);
            }
            Long("method") | Long("type") => {
                // Accept common 7z switches like -mhe=on, -mx=9, -tzip, -t7z
                let _ = parser.value().map_err(|e| e.to_string())?;
            }
            Short('r') => {
                // Accept common 7z recursive switch
            }
            Value(val) => {
                positional.push(val.string().map_err(|e| e.to_string())?);
            }
            other => return Err(other.unexpected().to_string()),
        }
    }

    if positional.is_empty() {
        return Err("missing archive filename".to_string());
    }
    let archive_path = &positional[0];
    let rest = &positional[1..];

    match cmd {
        "a" => {
            if rest.is_empty() {
                return Err("missing input files to archive".to_string());
            }
            let inputs: Vec<(Option<PathBuf>, String)> =
                rest.iter().map(|p| (None, p.clone())).collect();
            create_archive(archive_path, &inputs, &excludes, password.as_deref(), None, false)?;
            Ok(0)
        }
        "x" | "e" => {
            let bytes =
                fs::read(archive_path).map_err(|e| format!("{archive_path}: {e}"))?;
            let opts = ExtractOptions {
                dest_dir,
                password,
                encoding,
                strip_components: 0,
                flatten: cmd == "e",
                overwrite,
                verbose: false,
                filters: rest.to_vec(),
            };
            extract_archive(&bytes, Some(archive_path), &opts)?;
            Ok(0)
        }
        "l" => {
            let bytes =
                fs::read(archive_path).map_err(|e| format!("{archive_path}: {e}"))?;
            let (fmt, entries) =
                list_archive(&bytes, Some(archive_path), password.as_deref(), encoding.as_deref())?;
            let mut stdout = io::stdout().lock();
            if json {
                let obj = serde_json::json!({
                    "format": fmt.as_str(),
                    "entries": entries,
                });
                writeln!(stdout, "{}", serde_json::to_string_pretty(&obj).unwrap())
                    .map_err(|e| e.to_string())?;
            } else {
                writeln!(stdout, "Archive: {archive_path} ({})", fmt.as_str())
                    .map_err(|e| e.to_string())?;
                writeln!(stdout, "{:>12}  {:>5}  Name", "Size", "Attr")
                    .map_err(|e| e.to_string())?;
                writeln!(stdout, "{}", "-".repeat(48)).map_err(|e| e.to_string())?;
                for e in &entries {
                    let attr = match (e.is_dir, e.encrypted) {
                        (true, _) => "D....",
                        (false, true) => "....E",
                        (false, false) => "....A",
                    };
                    writeln!(stdout, "{:>12}  {attr}  {}", e.size, e.name)
                        .map_err(|err| err.to_string())?;
                }
            }
            stdout.flush().map_err(|e| e.to_string())?;
            Ok(0)
        }
        "t" => {
            let bytes =
                fs::read(archive_path).map_err(|e| format!("{archive_path}: {e}"))?;
            let (_, entries) =
                list_archive(&bytes, Some(archive_path), password.as_deref(), encoding.as_deref())?;
            let _ = writeln!(
                io::stdout(),
                "Everything is Ok ({} entries)",
                entries.len()
            );
            Ok(0)
        }
        other => Err(format!("unsupported command '{other}' (expected a, x, e, l, t)")),
    }
}
