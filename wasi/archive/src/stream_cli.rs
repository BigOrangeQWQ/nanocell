use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use lexopt::prelude::*;

use crate::common::{
    ArgNorm, COPY_BUF_SIZE, StreamKind, compress_reader_to_writer, decompress_reader_to_writer,
    ensure_parent_dir, next_str, normalize_args,
};

fn run_codec<R: Read, W: Write + ?Sized>(
    mut reader: R,
    writer: &mut W,
    kind: StreamKind,
    decompress: bool,
    level: Option<u32>,
    ignore_broken_pipe: bool,
) -> Result<(), String> {
    if decompress {
        decompress_reader_to_writer(reader, kind, writer, ignore_broken_pipe)?;
        Ok(())
    } else {
        compress_reader_to_writer(&mut reader, writer, kind, level, ignore_broken_pipe)
    }
}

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

    enum Dest {
        Sink,
        Stdout,
        File { path: String, remove_input: bool },
    }

    let mut exit_code = 0;
    for f in &files {
        let input_file = if f == "-" {
            None
        } else {
            match File::open(f) {
                Ok(file) => Some(file),
                Err(e) => {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                    }
                    continue;
                }
            }
        };

        let dest = if test_only {
            Dest::Sink
        } else if let Some(ref explicit_out) = output_path {
            if explicit_out == "-" {
                Dest::Stdout
            } else {
                if !force && Path::new(explicit_out).exists() {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {explicit_out}: already exists");
                    }
                    continue;
                }
                Dest::File {
                    path: explicit_out.clone(),
                    remove_input: false,
                }
            }
        } else if to_stdout || f == "-" {
            Dest::Stdout
        } else {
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
            Dest::File {
                path: dst,
                remove_input: !keep,
            }
        };

        let run_with_writer = |writer: &mut dyn Write, ignore_broken_pipe: bool| -> Result<(), String> {
            match input_file {
                Some(file) => run_codec(
                    BufReader::with_capacity(COPY_BUF_SIZE, file),
                    writer,
                    kind,
                    decompress,
                    level,
                    ignore_broken_pipe,
                ),
                None => run_codec(
                    BufReader::with_capacity(COPY_BUF_SIZE, io::stdin().lock()),
                    writer,
                    kind,
                    decompress,
                    level,
                    ignore_broken_pipe,
                ),
            }
        };

        match dest {
            Dest::Sink => {
                let mut sink = io::sink();
                if let Err(e) = run_with_writer(&mut sink, false) {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                    }
                }
            }
            Dest::Stdout => {
                let mut stdout = BufWriter::with_capacity(COPY_BUF_SIZE, io::stdout().lock());
                if let Err(e) = run_with_writer(&mut stdout, true) {
                    exit_code = 1;
                    if !quiet {
                        let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                    }
                }
            }
            Dest::File { path, remove_input } => {
                ensure_parent_dir(Path::new(&path))?;
                let out_file = File::create(&path).map_err(|e| format!("{path}: {e}"))?;
                let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, out_file);
                let res = run_with_writer(&mut writer, false);
                drop(writer);
                match res {
                    Ok(()) => {
                        if remove_input {
                            let _ = fs::remove_file(f);
                        }
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&path);
                        exit_code = 1;
                        if !quiet {
                            let _ = writeln!(io::stderr(), "{name}: {f}: {e}");
                        }
                    }
                }
            }
        }
    }

    Ok(exit_code)
}
