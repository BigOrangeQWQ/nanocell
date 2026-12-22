//! Host build of `xh` over plain-HTTP `std::net` (test/parity harness only).

fn main() {
    std::process::exit(nanocell_xh::cli_main(&nanocell_curl::transport::StdTransport));
}
