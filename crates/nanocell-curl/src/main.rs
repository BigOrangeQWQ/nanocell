fn main() {
    std::process::exit(nanocell_curl::client::cli_main(
        nanocell_curl::transport::StdTransport,
    ));
}
