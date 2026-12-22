#![cfg_attr(target_os = "wasi", feature(wasi_ext))]

mod common;
mod ouch_cli;
mod sevenz_cli;
mod stream_cli;
mod tar_cli;
mod unar_cli;
mod zip_cli;

use std::io::{self, Write};
use std::path::Path;
use std::process;

use common::StreamKind;

fn argv0_name(raw: &str) -> &str {
    Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw)
}

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let all_args: Vec<String> = std::env::args().collect();
    let prog = all_args.first().map(|s| argv0_name(s)).unwrap_or("archive");
    let args = if all_args.len() > 1 {
        &all_args[1..]
    } else {
        &[]
    };

    let result = match prog {
        "tar" => tar_cli::run(args),
        "zip" => zip_cli::run_zip(args),
        "unzip" => zip_cli::run_unzip(args),
        "gzip" => stream_cli::run_stream(StreamKind::Gzip, false, false, args),
        "gunzip" => stream_cli::run_stream(StreamKind::Gzip, true, false, args),
        "zcat" => stream_cli::run_stream(StreamKind::Gzip, true, true, args),
        "7z" | "7za" => sevenz_cli::run(prog, args),
        "zstd" => stream_cli::run_stream(StreamKind::Zstd, false, false, args),
        "unzstd" => stream_cli::run_stream(StreamKind::Zstd, true, false, args),
        "zstdcat" => stream_cli::run_stream(StreamKind::Zstd, true, true, args),
        "xz" => stream_cli::run_stream(StreamKind::Xz, false, false, args),
        "unxz" => stream_cli::run_stream(StreamKind::Xz, true, false, args),
        "xzcat" => stream_cli::run_stream(StreamKind::Xz, true, true, args),
        "bzip2" => stream_cli::run_stream(StreamKind::Bzip2, false, false, args),
        "bunzip2" => stream_cli::run_stream(StreamKind::Bzip2, true, false, args),
        "bzcat" => stream_cli::run_stream(StreamKind::Bzip2, true, true, args),
        "unar" => unar_cli::run_unar(args),
        "lsar" => unar_cli::run_lsar(args),
        "ouch" | "archive" => ouch_cli::run(args),
        _ => ouch_cli::run(args),
    };

    match result {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{prog}: {err}");
            process::exit(1);
        }
    }
}
