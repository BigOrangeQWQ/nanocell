use std::fmt;

/// Errors produced while parsing arguments or performing a transfer.
///
/// Exit codes follow curl's documented `CURLE_*` values so scripts that check
/// `$?` keep working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurlError {
    /// Unsupported protocol (exit 1).
    UnsupportedProtocol(String),
    /// Failed to initialize / bad command line (exit 2).
    Usage(String),
    /// URL could not be parsed (exit 3).
    MalformedUrl(String),
    /// Could not resolve host (exit 6).
    Resolve(String),
    /// Could not connect (exit 7).
    Connect(String),
    /// Weird server reply / malformed response (exit 8).
    WeirdReply(String),
    /// HTTP status was >= 400 with `--fail` (exit 22).
    HttpError(u16),
    /// Writing local output failed (exit 23).
    Write(String),
    /// Reading local input failed (exit 26).
    Read(String),
    /// Operation timed out (exit 28).
    Timeout(String),
    /// TLS handshake/certificate problem (exit 35/60).
    Tls(String),
    /// Too many redirects (exit 47).
    TooManyRedirects(u32),
    /// Server closed the connection without a response (exit 52).
    EmptyReply,
    /// Sending the request failed (exit 55).
    Send(String),
    /// Receiving the response failed (exit 56).
    Recv(String),
    /// Content decoding failed (exit 61).
    BadEncoding(String),
    /// `--max-filesize` was exceeded (exit 63).
    FileSize(u64),
    /// Resuming an upload is not possible (exit 43).
    UploadResume,
    /// The server did not honor a requested byte range (exit 33).
    RangeError,
    /// A known curl feature this implementation intentionally does not support.
    UnsupportedFeature(String),
}

impl CurlError {
    pub fn exit_code(&self) -> i32 {
        match self {
            CurlError::UnsupportedProtocol(_) => 1,
            CurlError::Usage(_) => 2,
            CurlError::MalformedUrl(_) => 3,
            CurlError::Resolve(_) => 6,
            CurlError::Connect(_) => 7,
            CurlError::WeirdReply(_) => 8,
            CurlError::HttpError(_) => 22,
            CurlError::Write(_) => 23,
            CurlError::Read(_) => 26,
            CurlError::Timeout(_) => 28,
            CurlError::Tls(_) => 60,
            CurlError::TooManyRedirects(_) => 47,
            CurlError::EmptyReply => 52,
            CurlError::Send(_) => 55,
            CurlError::Recv(_) => 56,
            CurlError::BadEncoding(_) => 61,
            CurlError::FileSize(_) => 63,
            CurlError::UploadResume => 43,
            CurlError::RangeError => 33,
            CurlError::UnsupportedFeature(_) => 2,
        }
    }
}

impl fmt::Display for CurlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CurlError::UnsupportedProtocol(scheme) => {
                write!(f, "Protocol \"{scheme}\" not supported")
            }
            CurlError::Usage(msg) => f.write_str(msg),
            CurlError::MalformedUrl(msg) => write!(f, "URL rejected: {msg}"),
            CurlError::Resolve(host) => write!(f, "Could not resolve host: {host}"),
            CurlError::Connect(msg) => write!(f, "Failed to connect: {msg}"),
            CurlError::WeirdReply(msg) => write!(f, "Weird server reply: {msg}"),
            CurlError::HttpError(code) => {
                write!(f, "The requested URL returned error: {code}")
            }
            CurlError::Write(msg) => write!(f, "Failed writing body: {msg}"),
            CurlError::Read(msg) => write!(f, "Failed reading local file: {msg}"),
            CurlError::Timeout(msg) => write!(f, "Operation timed out: {msg}"),
            CurlError::Tls(msg) => write!(f, "SSL/TLS problem: {msg}"),
            CurlError::TooManyRedirects(n) => {
                write!(f, "Maximum ({n}) redirects followed")
            }
            CurlError::EmptyReply => f.write_str("Empty reply from server"),
            CurlError::Send(msg) => write!(f, "Send failure: {msg}"),
            CurlError::Recv(msg) => write!(f, "Recv failure: {msg}"),
            CurlError::BadEncoding(msg) => write!(f, "Error while processing content: {msg}"),
            CurlError::FileSize(limit) => {
                write!(f, "Maximum file size exceeded ({limit} bytes)")
            }
            CurlError::UploadResume => f.write_str("HTTP upload cannot be resumed"),
            CurlError::RangeError => f.write_str(
                "HTTP server doesn't seem to support byte ranges. Cannot resume.",
            ),
            CurlError::UnsupportedFeature(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CurlError {}

/// Formats an error the way curl prints it to stderr.
pub fn format_error(err: &CurlError) -> String {
    format!("curl: ({}) {err}\n", err.exit_code())
}

pub type Result<T> = std::result::Result<T, CurlError>;
