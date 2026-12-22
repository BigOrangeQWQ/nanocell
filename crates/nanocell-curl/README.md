# nanocell-curl

A deliberately small, curl-compatible HTTP client intended as a drop-in command
for nanocell's **Core Sandbox WASI 0.3 toolbox**. It is the moral equivalent of
`busybox wget` pretending to be `curl`: the common flags scripts actually use, a
tiny surface area, and no attempt to reimplement libcurl.

The crate ships `curl.wasm` and `wget.wasm` in `@nanocell/toolbox`
(`packages/toolbox/wasm/`), wired into `crates/nanocell-engine` with
`NetworkPolicy`-enforced `wasi:http/client` transport.

```sh
curl -sS -L -H 'Authorization: Bearer …' -o out.json https://example.com/api
curl -sS -d 'a=1&b=2' https://example.com/form
curl -sS -i http://127.0.0.1:8080/health
```

## Frontends, one client

| Target | Transport | Used by |
| --- | --- | --- |
| native `curl` / `wget` binaries | `std::net` HTTP/1.1 (plain HTTP) | host smoke tests, curl test-suite harness |
| `curl-wasi` / `wget-wasi` components (`wasm32-wasip3`) | [`wasi:http/client`](https://github.com/WebAssembly/wasi-http) | bundled in `@nanocell/toolbox` (`curl.wasm`, `wget.wasm`) as Core Sandbox WASI commands |

The CLI parser, URL handling, redirects, headers, auth, cookies, output
formatting, and exit codes live in the library and are shared by both
frontends. The WASI component has **no ambient network access**: the host grants
`wasi:http/client` explicitly when registering the component, and Wasmtime
performs DNS/TLS/socket I/O.

## Supported subset

- Methods: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, arbitrary `-X`.
- Request bodies: `-d/--data{,-raw,-binary,-urlencode}`, `--json`, `-T`, and
  `-F/--form/--form-string` (multipart/form-data).
- Headers: `-H`, `-A/--user-agent`, `-e/--referer`, `-b/--cookie`, `-c/--cookie-jar`.
- Auth: HTTP Basic (`-u`, URL userinfo), `.netrc` (`-n`, `--netrc-optional`,
  `--netrc-file`).
- Config files: `-K/--config`, default `.curlrc` (disabled by `-q`).
- Redirects: `-L`, `--max-redirs`, `--post301/302/303`, `--location-trusted`.
- Output: `-o`, `-O`, `--output-dir`, `--out-null`, `-i`, `-I`, `-D`, `-w/--write-out`.
- Errors: `-f/--fail`, `--fail-with-body`, `--fail-early`.
- Timeouts: `-m/--max-time`, `--connect-timeout`.
- Misc: `--compressed` (gzip/deflate/brotli/zstd), `--range`, `--url-query`,
  `--http1.0/1.1`, `-s/-S/-v`, `--trace/--trace-ascii`, `--stderr`.

Not supported by design (the CLI exits with a clear diagnostic): proxies,
`--resolve`/`--connect-to`, HTTP/2, digest/NTLM auth, `--retry`, FTP/SFTP and
other non-HTTP protocols, and host-native TLS. TLS is only available through the
WASI component, where the host owns the certificate store; `-k` is accepted but
has no effect.

## Build

```sh
# host binary (for tests)
cargo build -p nanocell-curl --bin curl

# WASI 0.3 component
cargo +nightly build -p nanocell-curl --bin curl-wasi \
  --target wasm32-wasip3 --release --features wasi
```

The resulting component can then be copied into a toolbox directory (for
example `packages/toolbox/wasm/curl.wasm`) and registered by the host.

## Tests

Unit tests cover the parser, URL/redirect logic, transport framing, write-out,
and error mapping:

```sh
cargo test -p nanocell-curl --lib
```

`tests/curl_suite.rs` runs a vendored subset of **curl's own `tests/data`
corpus** (HTTP/1.x tests from <https://github.com/curl/curl>, commit recorded in
`tests/curl/README.md`) against the native binary. The harness implements the
small part of `tests/runtests.pl` needed by these cases: macro expansion, a
local HTTP server for `<reply><data>`, default `-q --include`, output-file
verification, protocol dumps, postchecks, and exit-code checks. Unsupported
tests are skipped with a reason instead of failing.

Current suite: **247 vendored cases, 222 passed, 25 skipped, 0 failed**.

```sh
cargo test -p nanocell-curl --test curl_suite -- --nocapture
```

## Coverage

Acceptance coverage is **E2E coverage driven by curl's own test suite**, not the
supplementary unit tests:

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov
cargo llvm-cov -p nanocell-curl --test curl_suite --fail-under-lines 80
```

Current result: **81.09% line coverage** from the 247 vendored curl cases
(`--fail-under-lines 80` passes). Unit tests still exist for development, but
they are not the reported metric.

The WASI-only `wasi_transport.rs` glue is exercised by building the component
and running it against HTTP and HTTPS servers with Wasmtime 51 +
`wasmtime-wasi-http` (see the build command above); it is not part of the host
coverage run.

## Dependencies

The goal is to keep hand-written protocol/utility code small:

| Crate | Used for |
| --- | --- |
| `url` | URL parsing, relative redirects, percent-encoding |
| `lexopt` | curl-style argument tokenisation (`-sS`, `--opt=value`, values) |
| `base64` | HTTP Basic auth |
| `percent-encoding` | `--data-urlencode` / query escaping |
| `cookie` + `time` | `Set-Cookie`, expiry, date conditions (`-z`) |
| `brotli` | `Content-Encoding: br` |
| `ruzstd` | `Content-Encoding: zstd` |
| `netrc` | `.netrc` parsing |
| `shlex` | curlrc token/quote parsing |
| `mime` + `mime_guess` | multipart part content types |
| `serde_json` | `--write-out %{header_json}` |
| `flate2` | gzip/deflate response decoding |
| `regex` (dev) | curl `<strip>` / `<strippart>` harness support |

The native test transport is intentionally still a small HTTP/1.1 parser:
`ureq`/`http::HeaderMap` would not preserve the wire header order that
`curl -i` and curl's protocol-output tests require.

## Benchmark

Run:

```sh
python3 crates/nanocell-curl/scripts/bench.py
```

The script builds the release binary if needed, serves a tiny local HTTP
endpoint, and measures one process per request. It has no external benchmark
dependencies.

Reference run (Apple M5, macOS, 2026-12-14, 100 requests after 5 warmups;
numbers vary by machine):

| Artifact / case | Result |
| --- | ---: |
| native `curl` release | **1.33 MiB** (1,399,440 B) |
| `curl-wasi` wasm | **1.16 MiB** (1,217,221 B) |
| `curl-wasi` wasm + `gzip -9` | **436 KiB** (~446,700 B) |
| process startup (`curl --version`) | **2.43 ms mean**, 2.30 ms p50, 412 runs/s |
| sequential local HTTP GET | **2.64 ms mean**, 2.57 ms p50, 379 runs/s |

The GET case is end-to-end process spawn + TCP request, so it is dominated by
process startup; it is not a server throughput benchmark.

## TLS and HTTP/2

- TLS is owned by the **host** through `wasi:http`; the WASI component has no
  TLS implementation and `-k/--insecure` cannot disable host verification.
- **HTTP/2 is not supported**: the current Wasmtime `wasi:http` default sender
  uses `hyper::client::conn::http1`, and the `--http2` flag only selects
  HTTP/1.1. The native transport is HTTP/1.1 too.
- Multipart fields are ordered and boundary-shaped to match curl's `-F`
  output; the wire format is built locally because generic multipart build crates
  reorder stream fields and break curl's protocol dump expectations.
