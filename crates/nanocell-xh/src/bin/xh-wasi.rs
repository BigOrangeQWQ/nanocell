//! WASI 0.3 component frontend: all HTTP traffic goes through `wasi:http/client`.
//!
//! `cargo +nightly build -p nanocell-xh --bin xh-wasi --target wasm32-wasip3 --release --features wasi`

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn main() {
    use std::io::{self, IsTerminal};

    nanocell_wasi_init_cwd::init_cwd();

    use nanocell_curl::wasi_transport::WasiTransport;
    use nanocell_xh::{run, Env};

    let args: Vec<String> = std::env::args().collect();
    let mut stdin = io::stdin();
    let mut env = Env {
        prog: args.first().cloned().unwrap_or_default(),
        stdin_tty: io::stdin().is_terminal(),
        stdout_tty: io::stdout().is_terminal(),
        stdin: &mut stdin,
    };
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    std::process::exit(run(&args[1..], &mut env, &WasiTransport, &mut out, &mut err));
}

#[cfg(not(all(target_os = "wasi", feature = "wasi")))]
fn main() {
    eprintln!("xh-wasi must be built for wasm32-wasip3 with --features wasi");
    std::process::exit(2);
}
