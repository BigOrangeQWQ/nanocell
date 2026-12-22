use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use lexopt::prelude::*;

use crate::common::{
    ArgNorm, StreamKind, compress_stream, decompress_stream, next_str, normalize_args,
    write_output_file_or_stdout, write_to_stdout,
};

pub fn run_stream(
    kind: StreamKind,
    default_decompress: bool,
    default_stdout: bool,
    args: &[String],
) -> Result<i32, String> {
    let mut decompress = default_decompress;
    let mut to_stdout = default_stdout;
    let mut keep = default_stdout || kind == StreamKind::Zstd;
    let mut force = false;
    let mut quiet = false;
    let mut test_only = false;
    let mut output_path: Option<String> = None;
    let mut level: Option<u32> = None;
    let mut files: Vec<String> = Vec::new();
    let name = kind.label();

    let normalized = normalize_args(args, |a| {
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            if a[1..].bytes().all(|b| b.is_ascii_digit()) {
                return ArgNorm::Replace(format!("--level={}", &a[1..]));
            }
            let mut chars = a[1..].chars();
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    return if chars.next().is_none() {
                        ArgNorm::PassNext
                    } else {
                        ArgNorm::Pass
                    };
                }
            }
        }
        ArgNorm::Pass
    });

    let mut parser = lexopt::Parser::from_args(normalized);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('d') | Long("decompress") | Long("uncompress") => decompress = true,
            Short('z') | Long("compress") => decompress = false,
            Short('c') | Long("stdout") | Long("to-stdout") => to_stdout = true,
            Short('k') | Long("keep") => keep = true,
            Long("rm") => keep = false,
            Short('f') | Long("force") => force = true,
            Short('q') | Long("quiet") => quiet = true,
            Short('v') | Long("verbose") | Short('n') | Long("no-name") | Short('N') | Long("name") => {}
            Long("fast") => level = Some(1),
            Long("best") => level = Some(9),
            Short('t') | Long("test") => {
                decompress = true;
                test_only = true;
            }
            Short(ch @ '0'..='9') => level = Some((ch as u8 - b'0') as u32),
            Long("level") => {
                let v = next_str(&mut parser, None)?;
                level = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("invalid compression level: '{v}'"))?,
                );
            }
            Short('o') => {
                output_path = Some(next_str(&mut parser, Some("option '-o' requires an argument"))?);
            }
            Short('h') | Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: {name} [-1..-9] [-d] [-c] [-k] [-f] [-q] [-t] [-o OUT] [FILE...]"
                );
                return Ok(0);
            }
            Value(val) => files.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut exit_code = 0;
    for f in &files {
        let input = if f == "-" {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
            buf
        } else {
            match fs::read(f) {
                Ok(b) => b,
                Err(e) => {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                    }
                    continue;
                }
            }
        };

        let transformed = if decompress {
            decompress_stream(&input, kind)
        } else {
            compress_stream(&input, kind, level)
        };

        let out_bytes = match transformed {
            Ok(b) => b,
            Err(e) => {
                exit_code = 1;
                if !quiet {
                    let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                }
                continue;
            }
        };

        if test_only {
            continue;
        }

        if let Some(ref explicit_out) = output_path {
            if explicit_out != "-" && !force && Path::new(explicit_out).exists() {
                exit_code = 1;
                if !quiet {
                    let _ = writeln!(io::stderr(), "{name}: {explicit_out}: already exists");
                }
                continue;
            }
            write_output_file_or_stdout(Some(explicit_out), &out_bytes)?;
            continue;
        }

        if to_stdout || f == "-" {
            write_to_stdout(&out_bytes)?;
            continue;
        }

        let dst = if decompress {
            match kind.strip_suffix(f) {
                Some(stripped) => stripped,
                None => {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {f}: unknown suffix -- ignored");
                    }
                    continue;
                }
            }
        } else {
            format!("{f}{}", kind.primary_ext())
        };

        if !force && Path::new(&dst).exists() {
            exit_code = 1;
            if !quiet {
                let _ = writeln!(io::stderr(), "{name}: {dst}: already exists");
            }
            continue;
        }
        write_output_file_or_stdout(Some(&dst), &out_bytes)?;
        if !keep {
            let _ = fs::remove_file(f);
        }
    }

    Ok(exit_code)
}
