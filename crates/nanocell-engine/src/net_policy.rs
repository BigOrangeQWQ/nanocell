//! Outbound network policy enforcement for Nanocell runtimes.
//!
//! Provides CIDR / domain allow & deny rules, built-in reserved/private IP blocking
//! (SSRF mitigation), DNS-pinned TCP dialing (DNS rebinding mitigation), and optional
//! HTTP/HTTPS proxy tunneling for WASI HTTP outgoing requests.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::uri::Scheme;
use http::{Request, Response};
use http_body::Body;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody};

const MAX_TRACKED_BLOCKED_TARGETS: usize = 32;

/// Bounded, deduplicated collector recording destinations blocked by [`NetworkPolicy`]
/// during a single sandbox execution.
#[derive(Debug, Default)]
pub struct NetworkBlockTracker {
    count: AtomicUsize,
    targets: Mutex<Vec<String>>,
}

impl NetworkBlockTracker {
    pub fn record(&self, target: &str, reason: &NetworkDeniedReason) {
        self.count.fetch_add(1, Ordering::Relaxed);
        let entry = format!("{target} ({reason})");
        if let Ok(mut guard) = self.targets.lock()
            && guard.len() < MAX_TRACKED_BLOCKED_TARGETS
            && !guard.iter().any(|existing| existing == &entry)
        {
            guard.push(entry);
        }
    }

    pub fn snapshot(&self) -> (usize, Vec<String>) {
        let count = self.count.load(Ordering::Relaxed);
        let targets = self
            .targets
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        (count, targets)
    }
}

/// Parsed IPv4 or IPv6 CIDR network block (e.g. `192.0.2.0/24` or `2001:db8::/32`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { network: u32, mask: u32, prefix: u8 },
    V6 { network: u128, mask: u128, prefix: u8 },
}

impl IpCidr {
    /// Parse a CIDR string or bare IP literal (`a.b.c.d` -> `/32`, `addr` -> `/128`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CIDR entry cannot be empty".to_string());
        }
        let (ip_part, prefix_part) = match trimmed.split_once('/') {
            Some((ip, pfx)) => (ip.trim(), Some(pfx.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR '{trimmed}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_part {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv4 prefix in CIDR '{trimmed}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix out of range (0..=32) in '{trimmed}'"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = u32::from(v4) & mask;
                Ok(Self::V4 {
                    network,
                    mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_part {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv6 prefix in CIDR '{trimmed}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix out of range (0..=128) in '{trimmed}'"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                let network = u128::from(v6) & mask;
                Ok(Self::V6 {
                    network,
                    mask,
                    prefix,
                })
            }
        }
    }

    /// Test whether `ip` falls inside this CIDR block (unwrapping IPv4-mapped IPv6 addresses).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = unwrap_mapped_ip(ip);
        match (self, normalized) {
            (Self::V4 { network, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask, .. }, IpAddr::V6(v6)) => {
                (u128::from(v6) & *mask) == *network
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network, prefix, ..
            } => write!(f, "{}/{prefix}", Ipv4Addr::from(network)),
            Self::V6 {
                network, prefix, ..
            } => write!(f, "{}/{prefix}", Ipv6Addr::from(network)),
        }
    }
}

impl Serialize for IpCidr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Domain matcher supporting exact hosts (`example.com`) and wildcard suffixes (`*.example.com` or `.example.com`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainPattern {
    raw: String,
    suffix: String,
    wildcard: bool,
}

impl DomainPattern {
    /// Parse a domain rule. Leading `*.` or `.` matches the domain and any subdomain.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if cleaned.is_empty() {
            return Err("domain rule cannot be empty".to_string());
        }
        let (wildcard, core) = if let Some(rest) = cleaned.strip_prefix("*.") {
            (true, rest)
        } else if let Some(rest) = cleaned.strip_prefix('.') {
            (true, rest)
        } else {
            (false, cleaned.as_str())
        };
        if core.is_empty() || core.contains(char::is_whitespace) || core.contains('/') {
            return Err(format!("invalid domain rule '{raw}'"));
        }
        Ok(Self {
            raw: if wildcard {
                format!("*.{core}")
            } else {
                core.to_string()
            },
            suffix: core.to_string(),
            wildcard,
        })
    }

    /// Test whether `host` matches this domain rule (case-insensitive, trailing dot ignored).
    pub fn matches(&self, host: &str) -> bool {
        let normalized = host
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized == self.suffix {
            return true;
        }
        if self.wildcard
            && let Some(prefix) = normalized.strip_suffix(&self.suffix)
        {
            return prefix.ends_with('.');
        }
        false
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for DomainPattern {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for DomainPattern {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Outbound network access control configuration shared across WASI HTTP and in-process runtimes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPolicy {
    /// Master switch allowing outbound network access. Default: `true`.
    #[serde(default = "default_true")]
    pub allow_network: bool,
    /// Block built-in reserved & private IP ranges (loopback, link-local, RFC 1918, ULA, CGNAT, etc.).
    /// Default: `true`.
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    /// When `true`, reject any destination not explicitly matched by `allow_domains` or `allow_cidrs`
    /// (explicit `deny_*` rules still take highest priority). Default: `false`.
    #[serde(default)]
    pub default_deny: bool,
    /// Explicitly denied IP/CIDR blocks (highest priority, overrides allow rules).
    #[serde(default)]
    pub deny_cidrs: Vec<IpCidr>,
    /// Explicitly allowed IP/CIDR blocks (overrides `block_private_networks`, but not `deny_cidrs`).
    #[serde(default)]
    pub allow_cidrs: Vec<IpCidr>,
    /// Explicitly denied domain patterns (highest priority).
    #[serde(default)]
    pub deny_domains: Vec<DomainPattern>,
    /// Explicitly allowed domain patterns (overrides `block_private_networks`, but not `deny_cidrs`/`deny_domains`).
    #[serde(default)]
    pub allow_domains: Vec<DomainPattern>,
    /// Optional outbound HTTP/HTTPS proxy URL (e.g. `http://127.0.0.1:7890`).
    #[serde(default)]
    pub proxy_url: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allow_network: true,
            block_private_networks: true,
            default_deny: false,
            deny_cidrs: Vec::new(),
            allow_cidrs: Vec::new(),
            deny_domains: Vec::new(),
            allow_domains: Vec::new(),
            proxy_url: None,
        }
    }
}

/// Reason why a network destination was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkDeniedReason {
    NetworkDisabled,
    DeniedDomain(String),
    DeniedCidr(IpAddr),
    PrivateOrReservedIp(IpAddr),
    NotAllowlisted(String),
}

impl fmt::Display for NetworkDeniedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkDisabled => write!(f, "outbound network access is disabled"),
            Self::DeniedDomain(host) => write!(f, "domain '{host}' is denied by network policy"),
            Self::DeniedCidr(ip) => write!(f, "IP '{ip}' is denied by network policy"),
            Self::PrivateOrReservedIp(ip) => {
                write!(f, "private or reserved IP '{ip}' is blocked by network policy")
            }
            Self::NotAllowlisted(target) => {
                write!(f, "destination '{target}' is not in network policy allowlist")
            }
        }
    }
}

impl NetworkPolicy {
    /// Create a policy from a simple legacy `allow_network` boolean.
    ///
    /// When constructed via the legacy boolean flag, private networks are NOT blocked so
    /// existing local integration tests talking to loopback servers retain full backwards compatibility.
    pub fn from_legacy_allow(allow_network: bool) -> Self {
        Self {
            allow_network,
            block_private_networks: false,
            ..Self::default()
        }
    }

    /// Check host/domain rules before DNS resolution. Returns `Ok(true)` if the domain is
    /// explicitly allowlisted (can bypass built-in private IP blocks unless denied by CIDR).
    pub fn check_domain(&self, host: &str) -> Result<bool, NetworkDeniedReason> {
        if !self.allow_network {
            return Err(NetworkDeniedReason::NetworkDisabled);
        }
        let clean = strip_brackets(host);
        if self.deny_domains.iter().any(|p| p.matches(clean)) {
            return Err(NetworkDeniedReason::DeniedDomain(clean.to_string()));
        }
        let explicitly_allowed = self.allow_domains.iter().any(|p| p.matches(clean));
        Ok(explicitly_allowed)
    }

    /// Check a single resolved IP address against deny CIDRs, allow CIDRs, and built-in private blocks.
    pub fn check_ip(
        &self,
        ip: IpAddr,
        domain_explicitly_allowed: bool,
    ) -> Result<(), NetworkDeniedReason> {
        if !self.allow_network {
            return Err(NetworkDeniedReason::NetworkDisabled);
        }
        let normalized = unwrap_mapped_ip(ip);
        if self.deny_cidrs.iter().any(|c| c.contains(normalized)) {
            return Err(NetworkDeniedReason::DeniedCidr(normalized));
        }
        if domain_explicitly_allowed || self.allow_cidrs.iter().any(|c| c.contains(normalized)) {
            return Ok(());
        }
        if self.default_deny {
            return Err(NetworkDeniedReason::NotAllowlisted(normalized.to_string()));
        }
        if self.block_private_networks && is_private_or_reserved_ip(normalized) {
            return Err(NetworkDeniedReason::PrivateOrReservedIp(normalized));
        }
        Ok(())
    }

    /// Resolve `host:port` via system DNS and validate EVERY returned IP against this policy.
    /// Returns the validated `SocketAddr` list for DNS-pinned dialing.
    pub async fn resolve_and_validate(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, HttpError> {
        self.resolve_and_validate_tracked(host, port, None).await
    }

    async fn resolve_and_validate_tracked(
        &self,
        host: &str,
        port: u16,
        tracker: Option<&NetworkBlockTracker>,
    ) -> Result<Vec<SocketAddr>, HttpError> {
        let target = format_target_authority(host, port);
        let record_err = |reason: NetworkDeniedReason| -> HttpError {
            if let Some(t) = tracker {
                t.record(&target, &reason);
            }
            denied_to_http_error(reason)
        };
        let domain_allowed = self.check_domain(host).map_err(&record_err)?;
        let clean = strip_brackets(host);

        if let Ok(ip) = clean.parse::<IpAddr>() {
            self.check_ip(ip, domain_allowed).map_err(&record_err)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean, port))
            .await
            .map_err(|_| HttpError::DestinationNotFound)?
            .collect();
        if addrs.is_empty() {
            return Err(HttpError::DestinationNotFound);
        }
        for addr in &addrs {
            self.check_ip(addr.ip(), domain_allowed)
                .map_err(&record_err)?;
        }
        Ok(addrs)
    }
}

fn format_target_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn denied_to_http_error(reason: NetworkDeniedReason) -> HttpError {
    match reason {
        NetworkDeniedReason::NetworkDisabled
        | NetworkDeniedReason::DeniedDomain(_)
        | NetworkDeniedReason::NotAllowlisted(_) => HttpError::HttpRequestDenied,
        NetworkDeniedReason::DeniedCidr(_) | NetworkDeniedReason::PrivateOrReservedIp(_) => {
            HttpError::DestinationIpProhibited
        }
    }
}

fn strip_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into an IPv4 address so IPv4 CIDR rules apply uniformly.
pub fn unwrap_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` for loopback, private (RFC 1918 / ULA), link-local (including cloud metadata
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`), unspecified, multicast, broadcast, or reserved IPs.
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match unwrap_mapped_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // 0.0.0.0/8 ("this network")
                || a == 0
                // 100.64.0.0/10 (Carrier-Grade NAT / Tailscale / internal mesh)
                || (a == 100 && (64..=127).contains(&b))
                // 192.0.0.0/24 (IETF protocol assignments)
                || (a == 192 && b == 0 && c == 0)
                // 198.18.0.0/15 (benchmarking)
                || (a == 198 && (b == 18 || b == 19))
                // 240.0.0.0/4 (reserved for future use)
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let seg0 = segs[0];
            // Deprecated IPv4-compatible IPv6 (`::/96`), SIIT IPv4-translated (`::ffff:0:0:0/96`),
            // and Discard-Only (`100::/64`).
            let is_v4_compat = segs[..6].iter().all(|&s| s == 0);
            let is_siit_translated =
                segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
            let is_discard = seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            // Local-use NAT64 (`64:ff9b:1::/48`, RFC 8215).
            let is_nat64_local = seg0 == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            // Well-known NAT64 (`64:ff9b::/96`, RFC 6052): inspect embedded IPv4 in low 32 bits.
            let is_nat64_private = seg0 == 0x0064
                && segs[1] == 0xff9b
                && segs[2..6].iter().all(|&s| s == 0)
                && is_private_or_reserved_ip(IpAddr::V4(Ipv4Addr::from(
                    ((segs[6] as u32) << 16) | (segs[7] as u32),
                )));
            // 6to4 (`2002::/16`, RFC 3056): inspect embedded IPv4 in segments 1..=2.
            let is_6to4_private = seg0 == 0x2002
                && is_private_or_reserved_ip(IpAddr::V4(Ipv4Addr::from(
                    ((segs[1] as u32) << 16) | (segs[2] as u32),
                )));

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_v4_compat
                || is_siit_translated
                || is_discard
                || is_nat64_local
                || is_nat64_private
                || is_6to4_private
                // fc00::/7 (Unique Local Address)
                || (seg0 & 0xfe00) == 0xfc00
                // fe80::/10 (Link-Local)
                || (seg0 & 0xffc0) == 0xfe80
                // fec0::/10 (Deprecated Site-Local)
                || (seg0 & 0xffc0) == 0xfec0
                // 2001:db8::/32 (Documentation)
                || (seg0 == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

// ==================== Policy-Enforced Outgoing HTTP/HTTPS Client ====================

trait TokioStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {
    fn boxed(self) -> Box<dyn TokioStream>
    where
        Self: Sized,
    {
        Box::new(self)
    }
}
impl<T> TokioStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Minimal adapter bridging `tokio::io::{AsyncRead, AsyncWrite}` to `hyper::rt::{Read, Write}`.
struct HyperTokioIo<T> {
    inner: T,
}

impl<T> HyperTokioIo<T> {
    fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: AsyncRead + Unpin> hyper::rt::Read for HyperTokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // SAFETY: `buf.as_mut()` exposes the uninitialized tail of hyper's read buffer;
        // `tokio::io::ReadBuf::uninit` only writes into that slice and advances `filled`
        // strictly by the number of initialized bytes written by `poll_read`.
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.inner).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: `n` bytes were initialized by `AsyncRead::poll_read`.
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for HyperTokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ParsedProxy {
    host: String,
    port: u16,
    basic_auth: Option<String>,
}

fn parse_http_proxy(raw: &str) -> Result<ParsedProxy, HttpError> {
    let uri: http::Uri = raw.trim().parse().map_err(|_| HttpError::HttpRequestDenied)?;
    let scheme = uri.scheme().map(|s| s.as_str()).unwrap_or("http");
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(HttpError::HttpRequestDenied);
    }
    let authority = uri.authority().ok_or(HttpError::HttpRequestDenied)?;
    let auth_str = authority.as_str();
    let (userinfo, hostport) = match auth_str.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, auth_str),
    };
    let (host, port) = if hostport.starts_with('[') {
        if let Some(end) = hostport.find(']') {
            let h = &hostport[1..end];
            let p = hostport[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8080);
            (h.to_string(), p)
        } else {
            return Err(HttpError::HttpRequestDenied);
        }
    } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| HttpError::HttpRequestDenied)?;
        (h.to_string(), p)
    } else {
        (hostport.to_string(), 8080)
    };
    let basic_auth = userinfo
        .filter(|u| !u.is_empty())
        .map(|u| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(u)));
    Ok(ParsedProxy {
        host,
        port,
        basic_auth,
    })
}

async fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, HttpError> {
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(HttpError::Connect(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no address resolved")
    })))
}

async fn establish_http_connect_tunnel(
    proxy: &ParsedProxy,
    target_authority: &str,
) -> Result<TcpStream, HttpError> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(HttpError::Connect)?;
    let mut req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = &proxy.basic_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(HttpError::Connect)?;
    stream.flush().await.map_err(HttpError::Connect)?;

    const MAX_PROXY_HEADER_LINES: usize = 128;
    const MAX_PROXY_LINE_BYTES: usize = 8 * 1024;

    async fn read_bounded_line(
        reader: &mut BufReader<TcpStream>,
        max_bytes: usize,
    ) -> Result<String, HttpError> {
        let mut buf = Vec::new();
        loop {
            let available = reader.fill_buf().await.map_err(HttpError::Connect)?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len() + take > max_bytes {
                    return Err(HttpError::HttpProtocolError);
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            if buf.len() + available.len() > max_bytes {
                return Err(HttpError::HttpProtocolError);
            }
            buf.extend_from_slice(available);
            let consumed = available.len();
            reader.consume(consumed);
        }
        String::from_utf8(buf).map_err(|_| HttpError::HttpProtocolError)
    }

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES).await?;
    if status_line.is_empty() {
        return Err(HttpError::ConnectionTerminated);
    }
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    // Drain remaining response headers until empty line.
    let mut header_count = 0usize;
    loop {
        header_count += 1;
        if header_count > MAX_PROXY_HEADER_LINES {
            return Err(HttpError::HttpProtocolError);
        }
        let line = read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
    }
    if !(200..300).contains(&code) {
        return Err(HttpError::HttpRequestDenied);
    }
    Ok(reader.into_inner())
}

fn build_tls_connector() -> Result<tokio_rustls::TlsConnector, HttpError> {
    static TLS_CONNECTOR: OnceLock<Result<tokio_rustls::TlsConnector, ()>> = OnceLock::new();
    let cached = TLS_CONNECTOR.get_or_init(|| {
        let root_cert_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        };
        // `wasmtime-wasi-http` enables only the `ring` crypto provider in this workspace.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ())?
            .with_root_certificates(root_cert_store)
            .with_no_client_auth();
        Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
    });
    cached.clone().map_err(|_| HttpError::TlsProtocolError)
}

fn tls_server_name_from_host(
    host: &str,
) -> Result<rustls::pki_types::ServerName<'static>, HttpError> {
    let clean = strip_brackets(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::from(ip));
    }
    rustls::pki_types::ServerName::try_from(clean.to_string())
        .map_err(HttpError::InvalidDnsNameError)
}

/// Send an outgoing WASI HTTP request enforcing [`NetworkPolicy`] with DNS-pinned dialing
/// and optional HTTP proxy tunneling.
pub async fn send_request_with_policy(
    policy: Arc<NetworkPolicy>,
    req: Request<WasiBody>,
    options: Option<RequestOptions>,
) -> Result<
    (
        Response<WasiBody>,
        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ),
    HttpError,
> {
    send_request_with_policy_tracked(policy, None, req, options).await
}

/// Send an outgoing WASI HTTP request enforcing [`NetworkPolicy`] and recording any policy
/// denials into `tracker`.
pub async fn send_request_with_policy_tracked(
    policy: Arc<NetworkPolicy>,
    tracker: Option<Arc<NetworkBlockTracker>>,
    mut req: Request<WasiBody>,
    options: Option<RequestOptions>,
) -> Result<
    (
        Response<WasiBody>,
        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ),
    HttpError,
> {
    let uri = req.uri().clone();
    let scheme = uri.scheme().cloned().unwrap_or(Scheme::HTTPS);
    if scheme != Scheme::HTTP && scheme != Scheme::HTTPS {
        return Err(HttpError::HttpProtocolError);
    }
    let use_tls = scheme == Scheme::HTTPS;
    let authority = uri.authority().ok_or(HttpError::HttpRequestUriInvalid)?;
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let target_authority = format_target_authority(&host, port);

    if !policy.allow_network {
        if let Some(t) = tracker.as_deref() {
            t.record(&target_authority, &NetworkDeniedReason::NetworkDisabled);
        }
        return Err(HttpError::HttpRequestDenied);
    }

    let connect_timeout = options
        .and_then(|r| r.connect_timeout)
        .unwrap_or(Duration::from_secs(60));
    let first_byte_timeout = options
        .and_then(|r| r.first_byte_timeout)
        .unwrap_or(Duration::from_secs(60));
    let between_bytes_timeout = options
        .and_then(|r| r.between_bytes_timeout)
        .unwrap_or(Duration::from_secs(60));

    let proxy = match policy.proxy_url.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(parse_http_proxy(raw)?),
        _ => None,
    };

    let using_http_proxy_plaintext = proxy.is_some() && !use_tls;

    // DNS resolution + policy validation + TCP/TLS/HTTP handshake are all bounded by `connect_timeout`.
    let tracker_ref = tracker.as_deref();
    let connect_fut = async {
        let validated_addrs = match &proxy {
            None => {
                policy
                    .resolve_and_validate_tracked(&host, port, tracker_ref)
                    .await?
            }
            Some(_) => {
                let record_err = |reason: NetworkDeniedReason| -> HttpError {
                    if let Some(t) = tracker_ref {
                        t.record(&target_authority, &reason);
                    }
                    denied_to_http_error(reason)
                };
                let domain_allowed = policy.check_domain(&host).map_err(&record_err)?;
                let clean = strip_brackets(&host);
                if let Ok(ip) = clean.parse::<IpAddr>() {
                    policy.check_ip(ip, domain_allowed).map_err(&record_err)?;
                } else {
                    match tokio::net::lookup_host((clean, port)).await {
                        Ok(addrs) => {
                            for addr in addrs {
                                policy
                                    .check_ip(addr.ip(), domain_allowed)
                                    .map_err(&record_err)?;
                            }
                        }
                        Err(_) if policy.default_deny && !domain_allowed => {
                            return Err(record_err(NetworkDeniedReason::NotAllowlisted(
                                host.clone(),
                            )));
                        }
                        Err(_) => {
                            // shortcut: when using an upstream proxy, local DNS may not resolve
                            // external hosts; domain deny/allow rules above still apply, while
                            // proxy-side DNS resolution/SSRF isolation must be enforced by the proxy.
                        }
                    }
                }
                Vec::new()
            }
        };

        let stream: Box<dyn TokioStream> = match &proxy {
            None => {
                let tcp = connect_any(&validated_addrs).await?;
                if use_tls {
                    let connector = build_tls_connector()?;
                    let server_name = tls_server_name_from_host(&host)?;
                    connector
                        .connect(server_name, tcp)
                        .await
                        .map_err(HttpError::Tls)?
                        .boxed()
                } else {
                    tcp.boxed()
                }
            }
            Some(p) if use_tls => {
                let tunneled = establish_http_connect_tunnel(p, &target_authority).await?;
                let connector = build_tls_connector()?;
                let server_name = tls_server_name_from_host(&host)?;
                connector
                    .connect(server_name, tunneled)
                    .await
                    .map_err(HttpError::Tls)?
                    .boxed()
            }
            Some(p) => TcpStream::connect((p.host.as_str(), p.port))
                .await
                .map_err(HttpError::Connect)?
                .boxed(),
        };

        hyper::client::conn::http1::Builder::new()
            .handshake(HyperTokioIo::new(stream))
            .await
            .map_err(HttpError::from)
    };

    let (mut sender, conn) = tokio::time::timeout(connect_timeout, connect_fut)
        .await
        .map_err(|_| HttpError::ConnectionTimeout)??;

    if using_http_proxy_plaintext {
        if let Some(auth) = proxy.as_ref().and_then(|p| p.basic_auth.as_ref())
            && let Ok(hv) = http::header::HeaderValue::from_str(auth)
        {
            req.headers_mut()
                .insert(http::header::PROXY_AUTHORIZATION, hv);
        }
    } else {
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        if let Ok(relative) = http::Uri::builder().path_and_query(path_and_query).build() {
            *req.uri_mut() = relative;
        }
    }

    let send = async move {
        struct IncomingResponseBody {
            incoming: hyper::body::Incoming,
            timeout: tokio::time::Interval,
        }
        impl Body for IncomingResponseBody {
            type Data = Bytes;
            type Error = HttpError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                match Pin::new(&mut self.as_mut().incoming).poll_frame(cx) {
                    Poll::Ready(None) => Poll::Ready(None),
                    Poll::Ready(Some(Err(err))) => {
                        let mapped = if err.is_timeout() {
                            HttpError::HttpResponseTimeout
                        } else {
                            HttpError::from(err)
                        };
                        Poll::Ready(Some(Err(mapped)))
                    }
                    Poll::Ready(Some(Ok(frame))) => {
                        self.timeout.reset();
                        Poll::Ready(Some(Ok(frame)))
                    }
                    Poll::Pending => {
                        ready!(self.timeout.poll_tick(cx));
                        Poll::Ready(Some(Err(HttpError::ConnectionReadTimeout)))
                    }
                }
            }

            fn is_end_stream(&self) -> bool {
                self.incoming.is_end_stream()
            }

            fn size_hint(&self) -> http_body::SizeHint {
                self.incoming.size_hint()
            }
        }

        let res = tokio::time::timeout(first_byte_timeout, sender.send_request(req))
            .await
            .map_err(|_| HttpError::ConnectionReadTimeout)?
            .map_err(HttpError::from)?;
        let interval_dur = if between_bytes_timeout.is_zero() {
            Duration::from_nanos(1)
        } else {
            between_bytes_timeout
        };
        let mut timeout = tokio::time::interval(interval_dur);
        timeout.reset();
        Ok::<_, HttpError>(res.map(|incoming| IncomingResponseBody { incoming, timeout }))
    };

    let mut send = pin!(send);
    let mut conn = Some(conn);
    let res = core::future::poll_fn(|cx| match send.as_mut().poll(cx) {
        Poll::Ready(Ok(res)) => Poll::Ready(Ok(res)),
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Pending => {
            let Some(fut) = conn.as_mut() else {
                return Poll::Pending;
            };
            let res = ready!(Pin::new(fut).poll(cx));
            conn = None;
            match res {
                Ok(()) => send.as_mut().poll(cx),
                Err(err) => Poll::Ready(Err(HttpError::from(err))),
            }
        }
    })
    .await?;

    let io_fut: Box<dyn Future<Output = Result<(), HttpError>> + Send> = Box::new(async move {
        let Some(conn) = conn.take() else {
            return Ok(());
        };
        if let Err(err) = conn.await {
            if err.is_timeout() {
                return Err(HttpError::HttpResponseTimeout);
            }
            return Err(err.into());
        }
        Ok(())
    });

    Ok((res.map(BodyExt::boxed_unsync), io_fut))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_and_matching_v4_and_v6() {
        let v4 = IpCidr::parse("192.0.2.0/24").unwrap();
        assert!(v4.contains("192.0.2.1".parse().unwrap()));
        assert!(v4.contains("192.0.2.254".parse().unwrap()));
        assert!(!v4.contains("192.0.3.1".parse().unwrap()));
        // IPv4-mapped IPv6 unwraps cleanly to match IPv4 CIDR rules
        assert!(v4.contains("::ffff:192.0.2.42".parse().unwrap()));

        let single = IpCidr::parse("198.51.100.7").unwrap();
        assert!(single.contains("198.51.100.7".parse().unwrap()));
        assert!(!single.contains("198.51.100.8".parse().unwrap()));

        let v6 = IpCidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));

        assert!(IpCidr::parse("192.0.2.0/33").is_err());
        assert!(IpCidr::parse("not-an-ip").is_err());
    }

    #[test]
    fn domain_pattern_exact_and_wildcard() {
        let exact = DomainPattern::parse("Example.COM.").unwrap();
        assert!(exact.matches("example.com"));
        assert!(exact.matches("EXAMPLE.COM."));
        assert!(!exact.matches("api.example.com"));

        let wild = DomainPattern::parse("*.example.com").unwrap();
        assert!(wild.matches("example.com"));
        assert!(wild.matches("a.b.example.com"));
        assert!(!wild.matches("notexample.com"));
    }

    #[test]
    fn network_policy_precedence_rules() {
        let policy = NetworkPolicy {
            allow_network: true,
            block_private_networks: true,
            default_deny: false,
            deny_cidrs: vec![IpCidr::parse("198.51.100.0/24").unwrap()],
            allow_cidrs: vec![IpCidr::parse("127.0.0.1/32").unwrap()],
            deny_domains: vec![DomainPattern::parse("*.blocked.example").unwrap()],
            allow_domains: vec![DomainPattern::parse("internal.example").unwrap()],
            proxy_url: None,
        };

        // Public IP allowed by default
        assert!(policy.check_ip("8.8.8.8".parse().unwrap(), false).is_ok());
        // Private IP blocked by built-in rule
        assert_eq!(
            policy.check_ip("10.0.0.5".parse().unwrap(), false),
            Err(NetworkDeniedReason::PrivateOrReservedIp(
                "10.0.0.5".parse().unwrap()
            ))
        );
        // Cloud metadata IP blocked
        assert!(policy
            .check_ip("169.254.169.254".parse().unwrap(), false)
            .is_err());
        // Explicitly allowlisted IP bypasses built-in private block
        assert!(policy.check_ip("127.0.0.1".parse().unwrap(), false).is_ok());
        // Explicitly allowlisted domain bypasses built-in private block
        let dom_ok = policy.check_domain("internal.example").unwrap();
        assert!(dom_ok);
        assert!(policy.check_ip("10.0.0.5".parse().unwrap(), dom_ok).is_ok());
        // Explicit deny CIDR always wins even over allowlisted domain
        assert_eq!(
            policy.check_ip("198.51.100.9".parse().unwrap(), true),
            Err(NetworkDeniedReason::DeniedCidr(
                "198.51.100.9".parse().unwrap()
            ))
        );
        // Explicit deny domain always wins
        assert!(policy.check_domain("sub.blocked.example").is_err());
    }

    #[test]
    fn default_deny_and_ipv6_transition_ssrf_checks() {
        let allowlist_only = NetworkPolicy {
            allow_network: true,
            block_private_networks: true,
            default_deny: true,
            allow_domains: vec![DomainPattern::parse("*.allowed.example").unwrap()],
            allow_cidrs: vec![IpCidr::parse("203.0.113.10/32").unwrap()],
            deny_cidrs: vec![IpCidr::parse("203.0.113.10/32").unwrap()],
            ..NetworkPolicy::default()
        };
        assert_eq!(
            allowlist_only.check_ip("8.8.8.8".parse().unwrap(), false),
            Err(NetworkDeniedReason::NotAllowlisted("8.8.8.8".to_string()))
        );
        let dom_ok = allowlist_only.check_domain("api.allowed.example").unwrap();
        assert!(dom_ok);
        assert!(allowlist_only.check_ip("8.8.8.8".parse().unwrap(), dom_ok).is_ok());
        // Deny CIDR still overrides allow_cidrs in default_deny mode
        assert!(allowlist_only
            .check_ip("203.0.113.10".parse().unwrap(), false)
            .is_err());

        // IPv6 transition & embedded-IPv4 SSRF ranges are blocked
        assert!(is_private_or_reserved_ip("64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(is_private_or_reserved_ip("64:ff9b::10.0.0.1".parse().unwrap()));
        assert!(!is_private_or_reserved_ip("64:ff9b::8.8.8.8".parse().unwrap()));
        assert!(is_private_or_reserved_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("::ffff:0:127.0.0.1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("100::1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(!is_private_or_reserved_ip("2002:0808:0808::1".parse().unwrap()));
    }
}
