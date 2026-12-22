use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::common::{ExtractOptions, cat_member, create_archive, extract_archive, list_archive};

fn print_help() {
    let _ = writeln!(
        io::stdout(),
        "Usage: ouch <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 d, decompress <archive>... [-d <dir>] [-p <pwd>] [-e <encoding>] [--strip N] [-y] [-v]\n\
         \x20 c, compress   <files...> <output_archive> [-p <pwd>] [-x <glob>] [-l <level>] [-v]\n\
         \x20 l, list       <archive> [-p <pwd>] [-e <encoding>] [--json]\n\
         \x20 cat           <archive> <member> [-p <pwd>] [-e <encoding>]\n\n\
         Supported formats: zip, 7z, tar, tar.gz/tgz, tar.bz2/tbz2, tar.xz/txz, tar.zst/tzst, gz, bz2, xz, zst"
    );
}

pub fn run(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }

    let sub = args[0].as_str();
    let rest = &args[1..];

    match sub {
        "d" | "decompress" | "x" | "extract" => run_decompress(rest),
        "c" | "compress" | "create" => run_compress(rest),
        "l" | "list" | "ls" => run_list(rest),
        "cat" => run_cat(rest),
        other => Err(format!(
            "unknown subcommand '{other}' (expected decompress/d, compress/c, list/l, cat)"
        )),
    }
}

fn next_str(parser: &mut lexopt::Parser, missing_msg: &str) -> Result<String, String> {
    parser
        .value()
        .map_err(|_| missing_msg.to_string())?
        .string()
        .map_err(|e| e.to_string())
}

fn run_decompress(args: &[String]) -> Result<i32, String> {
    let mut dest_dir = PathBuf::from(".");
    let mut password: Option<String> = None;
    let mut encoding: Option<String> = None;
    let mut strip_components: usize = 0;
    let mut overwrite = true;
    let mut verbose = false;
    let mut filters: Vec<String> = Vec::new();
    let mut archives: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('d') | Long("dir") | Short('o') | Short('C') => {
                dest_dir = PathBuf::from(next_str(&mut parser, "--dir requires a directory")?);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "--password requires a value")?);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, "--encoding requires a value")?);
            }
            Long("strip") | Long("strip-components") => {
                let v = next_str(&mut parser, "--strip requires a number")?;
                strip_components = v
                    .parse()
                    .map_err(|_| format!("invalid --strip value: '{v}'"))?;
            }
            Long("only") => {
                filters.push(next_str(&mut parser, "--only requires a glob pattern")?);
            }
            Short('y') | Long("yes") => overwrite = true,
            Short('n') | Long("no") => overwrite = false,
            Short('v') | Long("verbose") => verbose = true,
            Short('q') | Long("quiet") => verbose = false,
            Value(val) => archives.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if archives.is_empty() {
        return Err("missing archive path to decompress".to_string());
    }

    for arch in &archives {
        let bytes = fs::read(arch).map_err(|e| format!("{arch}: {e}"))?;
        let opts = ExtractOptions {
            dest_dir: dest_dir.clone(),
            password: password.clone(),
            encoding: encoding.clone(),
            strip_components,
            flatten: false,
            overwrite,
            verbose,
            filters: filters.clone(),
        };
        extract_archive(&bytes, Some(arch), &opts)?;
    }
    Ok(0)
}

fn run_compress(args: &[String]) -> Result<i32, String> {
    let mut password: Option<String> = None;
    let mut level: Option<u32> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut verbose = false;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "--password requires a value")?);
            }
            Short('l') | Long("level") => {
                let v = next_str(&mut parser, "--level requires a number")?;
                level = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --level value: '{v}'"))?,
                );
            }
            Short('x') | Long("exclude") => {
                excludes.push(next_str(&mut parser, "--exclude requires a pattern")?);
            }
            Short('y') | Long("yes") | Short('q') | Long("quiet") => {}
            Short('v') | Long("verbose") => verbose = true,
            Value(val) => positional.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if positional.len() < 2 {
        return Err("compress requires at least one input path and an output archive".to_string());
    }
    let out_path = positional.pop().unwrap();
    let inputs: Vec<(Option<PathBuf>, String)> =
        positional.into_iter().map(|p| (None, p)).collect();
    create_archive(
        &out_path,
        &inputs,
        &excludes,
        password.as_deref(),
        level,
        verbose,
    )?;
    Ok(0)
}

fn run_list(args: &[String]) -> Result<i32, String> {
    let mut password: Option<String> = None;
    let mut encoding: Option<String> = None;
    let mut json = false;
    let mut archive_path: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "--password requires a value")?);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, "--encoding requires a value")?);
            }
            Long("json") | Short('j') => json = true,
            Short('t') | Long("tree") => {}
            Value(val) => archive_path = Some(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    let path = archive_path.ok_or_else(|| "missing archive path".to_string())?;
    let bytes = fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let (fmt, entries) = list_archive(&bytes, Some(&path), password.as_deref(), encoding.as_deref())?;
    let mut stdout = io::stdout().lock();
    if json {
        let obj = serde_json::json!({
            "archive": path,
            "format": fmt.as_str(),
            "entries": entries,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&obj).unwrap())
            .map_err(|e| e.to_string())?;
    } else {
        for ent in &entries {
            writeln!(stdout, "{}", ent.name).map_err(|e| e.to_string())?;
        }
    }
    stdout.flush().map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_cat(args: &[String]) -> Result<i32, String> {
    let mut password: Option<String> = None;
    let mut encoding: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('p') | Long("password") => {
                password = Some(next_str(&mut parser, "--password requires a value")?);
            }
            Short('e') | Long("encoding") => {
                encoding = Some(next_str(&mut parser, "--encoding requires a value")?);
            }
            Value(val) => positional.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if positional.len() != 2 {
        return Err("Usage: ouch cat <archive> <member> [-p <pwd>] [-e <encoding>]".to_string());
    }
    let bytes = fs::read(&positional[0]).map_err(|e| format!("{}: {e}", positional[0]))?;
    let data = cat_member(
        &bytes,
        Some(&positional[0]),
        &positional[1],
        password.as_deref(),
        encoding.as_deref(),
    )?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&data).map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())?;
    Ok(0)
}
