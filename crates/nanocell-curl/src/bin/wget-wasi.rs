//! WASI 0.3 `wget` component: all HTTP traffic goes through `wasi:http/client`.
//!
//! Build: `cargo +nightly build -p nanocell-curl --bin wget-wasi --target wasm32-wasip3 --release --features wasi`

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn main() {
    use std::io;

    nanocell_wasi_init_cwd::init_cwd();

    use nanocell_curl::wasi_transport::WasiTransport;
    use nanocell_curl::wget::{help_text, parse_wget_args, run_wget, version_text, Parsed};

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
            run_wget(opts, || WasiTransport, &mut out, &mut err)
        }
        Err(msg) => {
            eprintln!("wget: {msg}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(not(all(target_os = "wasi", feature = "wasi")))]
fn main() {
    eprintln!("wget-wasi must be built for wasm32-wasip3 with --features wasi");
    std::process::exit(2);
}
