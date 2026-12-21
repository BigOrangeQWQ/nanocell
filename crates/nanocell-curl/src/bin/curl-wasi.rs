//! WASI 0.3 component frontend: the same CLI as the host binary, but all HTTP
//! traffic goes through `wasi:http/client`.
//!
//! Build with:
//! `cargo +nightly build -p nanocell-curl --bin curl-wasi --target wasm32-wasip3 --release --features wasi`

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    std::process::exit(run());
}

#[cfg(not(all(target_os = "wasi", feature = "wasi")))]
fn main() {
    eprintln!("curl-wasi must be built for wasm32-wasip3 with --features wasi");
    std::process::exit(2);
}

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn run() -> i32 {
    use std::fs::File;
    use std::io::{self, Write};

    use nanocell_curl::client::{help_text, run_with_io, version_text};
    use nanocell_curl::error::format_error;
    use nanocell_curl::options::parse_args;
    use nanocell_curl::wasi_transport::WasiTransport;

    let config = match parse_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(err) => {
            eprint!("{}", format_error(&err));
            return err.exit_code();
        }
    };
    if config.help {
        print!("{}", help_text());
        return 0;
    }
    if config.version {
        print!("{}", version_text());
        return 0;
    }
    if let Some(path) = &config.trace {
        let _ = std::fs::write(path, b"");
    }

    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    match &config.stderr_file {
        Some(path) if path.as_os_str() != "-" => match File::create(path) {
            Ok(mut file) => run_with_io(config, WasiTransport, &mut stdout, &mut file),
            Err(err) => {
                let _ = writeln!(stdout, "curl: (23) Failed writing stderr: {err}");
                23
            }
        },
        _ => {
            let stderr = io::stderr();
            let mut stderr = stderr.lock();
            run_with_io(config, WasiTransport, &mut stdout, &mut stderr)
        }
    }
}
