//! WASI 0.3 component frontend: the same CLI as the host binary, but all HTTP
//! traffic goes through `wasi:http/client`.
//!
//! Build with:
//! `cargo +nightly build -p nanocell-curl --bin curl-wasi --target wasm32-wasip3 --release --features wasi`

#[cfg(all(target_os = "wasi", feature = "wasi"))]
fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    std::process::exit(nanocell_curl::client::cli_main(
        nanocell_curl::wasi_transport::WasiTransport,
    ));
}

#[cfg(not(all(target_os = "wasi", feature = "wasi")))]
fn main() {
    eprintln!("curl-wasi must be built for wasm32-wasip3 with --features wasi");
    std::process::exit(2);
}
