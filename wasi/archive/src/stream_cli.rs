use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::common::{StreamKind, compress_stream, decompress_stream};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StreamTool {
    Zstd,
    Xz,
    Bzip2,
}

impl StreamTool {
    fn kind(self) -> StreamKind {
        match self {
            Self::Zstd => StreamKind::Zstd,
            Self::Xz => StreamKind::Xz,
            Self::Bzip2 => StreamKind::Bzip2,
        }
    }

    fn ext(self) -> &'static str {
        match self {
            Self::Zstd => ".zst",
            Self::Xz => ".xz",
            Self::Bzip2 => ".bz2",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
        }
    }

    fn strip_suffix(self, path: &str) -> Option<String> {
        let lower = path.to_ascii_lowercase();
        let suffixes: &[&str] = match self {
            Self::Zstd => &[".zst", ".zstd"],
            Self::Xz => &[".xz", ".lzma"],
            Self::Bzip2 => &[".bz2", ".bz"],
        };
        for sfx in suffixes {
            if lower.ends_with(sfx) {
                return Some(path[..path.len() - sfx.len()].to_string());
            }
        }
        None
    }
}

pub fn run_stream(
    tool: StreamTool,
    default_decompress: bool,
    default_stdout: bool,
    args: &[String],
) -> Result<i32, String> {
    let mut decompress = default_decompress;
    let mut to_stdout = default_stdout;
    let mut keep = default_stdout || tool == StreamTool::Zstd;
    let mut force = false;
    let mut quiet = false;
    let mut test_only = false;
    let mut output_path: Option<String> = None;
    let mut level: Option<u32> = None;
    let mut files: Vec<String> = Vec::new();

    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--decompress" | "--uncompress" => decompress = true,
                "--compress" => decompress = false,
                "--stdout" | "--to-stdout" => to_stdout = true,
                "--keep" => keep = true,
                "--rm" => keep = false,
                "--force" => force = true,
                "--quiet" => quiet = true,
                "--test" => {
                    decompress = true;
                    test_only = true;
                }
                "--help" => {
                    let _ = writeln!(
                        io::stdout(),
                        "Usage: {} [-d] [-c] [-k] [-f] [-q] [-t] [-o OUT] [FILE...]",
                        tool.name()
                    );
                    return Ok(0);
                }
                other => return Err(format!("unrecognized option '{other}'")),
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            // Numeric compression level like -1 .. -19
            if let Ok(n) = a[1..].parse::<u32>() {
                level = Some(n);
                i += 1;
                continue;
            }
            let mut chars = a[1..].chars();
            while let Some(ch) = chars.next() {
                match ch {
                    'd' => decompress = true,
                    'z' => decompress = false,
                    'c' => to_stdout = true,
                    'k' => keep = true,
                    'f' => force = true,
                    'q' => quiet = true,
                    'v' => {}
                    't' => {
                        decompress = true;
                        test_only = true;
                    }
                    '0'..='9' => level = Some((ch as u8 - b'0') as u32),
                    'o' => {
                        let rest: String = chars.collect();
                        if !rest.is_empty() {
                            output_path = Some(rest);
                        } else {
                            i += 1;
                            output_path = Some(
                                args.get(i)
                                    .ok_or_else(|| "option '-o' requires an argument".to_string())?
                                    .clone(),
                            );
                        }
                        break;
                    }
                    'h' => {
                        let _ = writeln!(
                            io::stdout(),
                            "Usage: {} [-d] [-c] [-k] [-f] [-q] [-t] [-o OUT] [FILE...]",
                            tool.name()
                        );
                        return Ok(0);
                    }
                    other => return Err(format!("invalid option -- '{other}'")),
                }
            }
            i += 1;
            continue;
        }
        files.push(a.clone());
        i += 1;
    }

    if files.is_empty() {
        files.push("-".to_string());
    }

    let kind = tool.kind();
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
                        let _ = writeln!(io::stderr(), "{}: {f}: {e}", tool.name());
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
                    let _ = writeln!(io::stderr(), "{}: {f}: {e}", tool.name());
                }
                continue;
            }
        };

        if test_only {
            continue;
        }

        if let Some(ref explicit_out) = output_path {
            if explicit_out == "-" {
                let mut stdout = io::stdout().lock();
                stdout.write_all(&out_bytes).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
            } else {
                if !force && Path::new(explicit_out).exists() {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(
                            io::stderr(),
                            "{}: {explicit_out}: already exists",
                            tool.name()
                        );
                    }
                    continue;
                }
                fs::write(explicit_out, &out_bytes)
                    .map_err(|e| format!("{explicit_out}: {e}"))?;
            }
            continue;
        }

        if to_stdout || f == "-" {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&out_bytes).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
            continue;
        }

        let dst = if decompress {
            match tool.strip_suffix(f) {
                Some(stripped) => stripped,
                None => {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(
                            io::stderr(),
                            "{}: {f}: unknown suffix -- ignored",
                            tool.name()
                        );
                    }
                    continue;
                }
            }
        } else {
            format!("{f}{}", tool.ext())
        };

        if !force && Path::new(&dst).exists() {
            exit_code = 1;
            if !quiet {
                let _ = writeln!(io::stderr(), "{}: {dst}: already exists", tool.name());
            }
            continue;
        }
        fs::write(&dst, &out_bytes).map_err(|e| format!("{dst}: {e}"))?;
        if !keep {
            let _ = fs::remove_file(f);
        }
    }

    Ok(exit_code)
}
