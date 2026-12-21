//! Host build of `xh` over plain-HTTP `std::net` (test/parity harness only).
use std::io::{self, IsTerminal};

use nanocell_curl::transport::StdTransport;
use nanocell_xh::{run, Env};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut stdin = io::stdin();
    let mut env = Env {
        prog: args.first().cloned().unwrap_or_default(),
        stdin_tty: io::stdin().is_terminal(),
        stdout_tty: io::stdout().is_terminal(),
        stdin: &mut stdin,
    };
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    std::process::exit(run(&args[1..], &mut env, &StdTransport, &mut out, &mut err));
}
