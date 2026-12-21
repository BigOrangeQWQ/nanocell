//! A deliberately small, curl-compatible HTTP client.
//!
//! The crate is shared by two frontends:
//!
//! * [`curl`](https://github.com/curl/curl) users on the host, via the native
//!   `curl` binary which speaks plain HTTP/1.1 with `std::net`.
//! * nanocell's L2 WASI 0.3 toolbox, via the `curl-wasi` component which sends
//!   requests through the capability-based `wasi:http/client` interface.
//!
//! The CLI, URL handling, redirect logic, header handling and output formatting
//! all live in this crate and are independent of the transport. Only
//! [`transport::Transport`] implementations differ between the two frontends.
//!
//! # Scope
//!
//! This is not a full curl replacement. It intentionally covers the small,
//! commonly-used subset that a `busybox wget`-style tool is expected to cover:
//! GET/HEAD/POST/PUT/DELETE, request headers, basic auth, redirects, response
//! headers, output files, `--write-out`, failures, timeouts, and gzip decoding.
//! Options that need functionality WASI cannot express (proxies, DNS
//! overrides, multipart forms, HTTP/2) are rejected with a clear diagnostic.

pub mod client;
pub mod error;
pub mod options;
pub mod transport;
pub mod url;
pub mod wget;
pub mod util;
pub mod writeout;

#[cfg(all(target_os = "wasi", feature = "wasi"))]
pub mod wasi_transport;

pub use client::{run_with_io, Client, TransferOutcome};
pub use error::{CurlError, Result};
pub use options::{parse_args, Config};
pub use transport::{HttpRequest, HttpResponse, Transport};
pub use url::Url;

/// Version reported by `curl --version` and the default user agent.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) const DEFAULT_USER_AGENT: &str = concat!("curl/", env!("CARGO_PKG_VERSION"));

#[cfg(test)]
mod more_tests;
