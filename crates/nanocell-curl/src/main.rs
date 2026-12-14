use std::fs::File;
use std::io::{self, Write};
use std::process;

use nanocell_curl::client::{help_text, run_with_io, version_text};
use nanocell_curl::error::format_error;
use nanocell_curl::options::parse_args;
use nanocell_curl::transport::StdTransport;

fn main() {
    process::exit(run());
}

fn run() -> i32 {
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
            Ok(mut file) => run_with_io(config, StdTransport, &mut stdout, &mut file),
            Err(err) => {
                let msg = format!("curl: (23) Failed writing stderr: {err}\n");
                let _ = stdout.write_all(msg.as_bytes());
                23
            }
        },
        _ => {
            let stderr = io::stderr();
            let mut stderr = stderr.lock();
            run_with_io(config, StdTransport, &mut stdout, &mut stderr)
        }
    }
}
