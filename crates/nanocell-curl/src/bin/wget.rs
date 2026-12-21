//! Host `wget` binary (plain HTTP over `std::net`), mainly for tests.
use std::io;

use nanocell_curl::transport::StdTransport;
use nanocell_curl::wget::{help_text, parse_wget_args, run_wget, version_text, Parsed};

fn main() {
    let code = match parse_wget_args(std::env::args().skip(1)) {
        Ok(Parsed::Help) => {
            print!("{}", help_text());
            0
        }
        Ok(Parsed::Version) => {
            print!("{}", version_text());
            0
        }
        Ok(Parsed::Run(opts)) => {
            let mut out = io::stdout().lock();
            let mut err = io::stderr().lock();
            run_wget(opts, || StdTransport, &mut out, &mut err)
        }
        Err(msg) => {
            eprintln!("wget: {msg}");
            2
        }
    };
    std::process::exit(code);
}
