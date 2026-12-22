//! Host `wget` binary (plain HTTP over `std::net`), mainly for tests.

fn main() {
    std::process::exit(nanocell_curl::wget::cli_main(|| {
        nanocell_curl::transport::StdTransport
    }));
}
