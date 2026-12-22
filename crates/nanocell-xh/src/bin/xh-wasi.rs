//! WASI 0.3 component frontend: all HTTP traffic goes through `wasi:http/client`.
//!
//! `cargo +nightly build -p nanocell-xh --bin xh-wasi --target wasm32-wasip3 --release --features wasi`

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    std::process::exit(nanocell_xh::cli_main(
        &nanocell_curl::wasi_transport::WasiTransport,
    ));
}

#[cfg(not(all(target_os = "wasi", feature = "wasi")))]
fn main() {
    eprintln!("xh-wasi must be built for wasm32-wasip3 with --features wasi");
    std::process::exit(2);
}
