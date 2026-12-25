//! Outbound network policy enforcement for Nanocell runtimes.
//!
//! Provides CIDR / domain allow & deny rules, built-in reserved/private IP blocking
//! (SSRF mitigation), DNS-pinned TCP dialing (DNS rebinding mitigation), and optional
//! HTTP/HTTPS proxy tunneling for WASI HTTP outgoing requests.

use std::fmt;
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use wasmtime_wasi_http::io::TokioIo;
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
        let parse_prefix = |max: u8, label: &str| -> Result<u8, String> {
            let prefix = match prefix_part {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| format!("invalid {label} prefix in CIDR '{trimmed}'"))?,
                None => max,
            };
            if prefix > max {
                return Err(format!("{label} prefix out of range (0..={max}) in '{trimmed}'"));
            }
            Ok(prefix)
        };
        match ip {
            IpAddr::V4(v4) => {
                let prefix = parse_prefix(32, "IPv4")?;
                let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = parse_prefix(128, "IPv6")?;
                let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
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
            .trim_end_matches('.');
        if normalized.eq_ignore_ascii_case(&self.suffix) {
            return true;
        }
        if self.wildcard && normalized.len() > self.suffix.len() {
            let split = normalized.len() - self.suffix.len();
            if normalized.as_bytes()[split - 1] == b'.'
                && normalized[split..].eq_ignore_ascii_case(&self.suffix)
            {
                return true;
            }
        }
        false
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

macro_rules! impl_str_serde {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl Serialize for $ty {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    s.serialize_str(&self.to_string())
                }
            }

            impl<'de> Deserialize<'de> for $ty {
                fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                    let raw = String::deserialize(d)?;
                    Self::parse(&raw).map_err(serde::de::Error::custom)
                }
            }
        )+
    };
}

impl_str_serde!(IpCidr, DomainPattern);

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
        self.resolve_and_validate_tracked(host, port, None, false)
            .await
    }

    async fn resolve_and_validate_tracked(
        &self,
        host: &str,
        port: u16,
        tracker: Option<&NetworkBlockTracker>,
        allow_unresolved_dns: bool,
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

        let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((clean, port)).await {
            Ok(iter) => iter.collect(),
            Err(_) if allow_unresolved_dns => {
                if self.default_deny && !domain_allowed {
                    return Err(record_err(NetworkDeniedReason::NotAllowlisted(
                        host.to_string(),
                    )));
                }
                // When using an upstream proxy, local DNS may not resolve external hosts;
                // domain deny/allow rules above still apply, while proxy-side DNS/SSRF
                // isolation must be enforced by the proxy.
                return Ok(Vec::new());
            }
            Err(_) => return Err(HttpError::DestinationNotFound),
        };
        if addrs.is_empty() && !allow_unresolved_dns {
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

/// Strip surrounding IPv6 square brackets (e.g. `"[::1]"` -> `"::1"`).
pub fn strip_host_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

fn strip_brackets(host: &str) -> &str {
    strip_host_brackets(host)
}

/// Return a shared cached [`NetworkPolicy`] for legacy `allow_network: bool` callers.
pub(crate) fn legacy_network_policy(allow_network: bool) -> Arc<NetworkPolicy> {
    static ALLOW: OnceLock<Arc<NetworkPolicy>> = OnceLock::new();
    static DENY: OnceLock<Arc<NetworkPolicy>> = OnceLock::new();
    if allow_network {
        Arc::clone(ALLOW.get_or_init(|| Arc::new(NetworkPolicy::from_legacy_allow(true))))
    } else {
        Arc::clone(DENY.get_or_init(|| Arc::new(NetworkPolicy::from_legacy_allow(false))))
    }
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
            // Teredo (`2001::/32`, RFC 4380): block unconditionally as a reserved tunneling prefix
            // (also prevents obfuscated embedded IPv4 SSRF).
            let is_teredo = seg0 == 0x2001 && segs[1] == 0x0000;

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_v4_compat
                || is_siit_translated
                || is_discard
                || is_nat64_local
                || is_nat64_private
                || is_6to4_private
                || is_teredo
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

/// Parsed `http://` proxy endpoint with optional Basic auth header value.
#[derive(Debug, Clone)]
pub struct ParsedHttpProxy {
    pub host: String,
    pub port: u16,
    pub basic_auth: Option<String>,
}

/// Parse an `http://` proxy URL into host, port, and optional `Basic ...` authorization header.
pub fn parse_http_proxy(raw: &str) -> Result<ParsedHttpProxy, HttpError> {
    let uri: http::Uri = raw.trim().parse().map_err(|_| HttpError::HttpRequestDenied)?;
    let scheme = uri.scheme_str().unwrap_or("http");
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(HttpError::HttpRequestDenied);
    }
    let authority = uri.authority().ok_or(HttpError::HttpRequestDenied)?;
    let host = strip_brackets(authority.host()).to_string();
    if host.is_empty() {
        return Err(HttpError::HttpRequestDenied);
    }
    let port = authority.port_u16().unwrap_or(8080);
    let basic_auth = authority
        .as_str()
        .rsplit_once('@')
        .map(|(u, _)| u)
        .filter(|u| !u.is_empty())
        .map(|u| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(u)));
    Ok(ParsedHttpProxy {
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

const MAX_PROXY_HEADER_LINES: usize = 128;
const MAX_PROXY_LINE_BYTES: usize = 8 * 1024;

fn format_connect_request(proxy: &ParsedHttpProxy, target_authority: &str) -> String {
    let mut req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = &proxy.basic_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req
}

async fn read_bounded_line_exact_async(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<String, HttpError> {
    // Read one byte at a time so no post-header server-first bytes are buffered and dropped.
    let mut buf = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        let n = stream.read(&mut b).await.map_err(HttpError::Connect)?;
        if n == 0 {
            break;
        }
        buf.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
        if buf.len() >= max_bytes {
            return Err(HttpError::HttpProtocolError);
        }
    }
    String::from_utf8(buf).map_err(|_| HttpError::HttpProtocolError)
}

fn read_bounded_line_exact_sync(
    stream: &mut std::net::TcpStream,
    max_bytes: usize,
) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        match stream.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
                if buf.len() >= max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP proxy header line exceeded maximum length",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP proxy header contained invalid UTF-8",
        )
    })
}

/// Establish an async HTTP `CONNECT` tunnel through `proxy` without over-reading post-header bytes.
pub async fn establish_http_connect_tunnel(
    proxy: &ParsedHttpProxy,
    target_authority: &str,
) -> Result<TcpStream, HttpError> {
    if target_authority
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(HttpError::HttpRequestDenied);
    }
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(HttpError::Connect)?;
    let req = format_connect_request(proxy, target_authority);
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(HttpError::Connect)?;
    stream.flush().await.map_err(HttpError::Connect)?;

    let status_line = read_bounded_line_exact_async(&mut stream, MAX_PROXY_LINE_BYTES).await?;
    if status_line.is_empty() {
        return Err(HttpError::ConnectionTerminated);
    }
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut header_count = 0usize;
    loop {
        header_count += 1;
        if header_count > MAX_PROXY_HEADER_LINES {
            return Err(HttpError::HttpProtocolError);
        }
        let line = read_bounded_line_exact_async(&mut stream, MAX_PROXY_LINE_BYTES).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
    }
    if !(200..300).contains(&code) {
        return Err(HttpError::HttpRequestDenied);
    }
    Ok(stream)
}

/// Establish a blocking HTTP `CONNECT` tunnel through `proxy_raw` trying all resolved proxy
/// addresses and reading response headers without buffering past `\r\n\r\n`.
pub fn establish_http_connect_tunnel_sync(
    proxy_raw: &str,
    target_authority: &str,
    timeout: Duration,
) -> std::io::Result<std::net::TcpStream> {
    if target_authority
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid proxy CONNECT target authority",
        ));
    }
    let proxy = parse_http_proxy(proxy_raw).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "invalid or unsupported proxy_url (only http:// is supported)",
        )
    })?;
    let addrs: Vec<SocketAddr> = (proxy.host.as_str(), proxy.port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "proxy host unresolved",
        ));
    }
    let mut stream = None;
    let mut last_err = None;
    for addr in addrs {
        match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "proxy host unreachable")
        })
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format_connect_request(&proxy, target_authority);
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let status_line = read_bounded_line_exact_sync(&mut stream, MAX_PROXY_LINE_BYTES)?;
    if status_line.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "HTTP proxy closed connection before status line",
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut header_count = 0usize;
    loop {
        header_count += 1;
        if header_count > MAX_PROXY_HEADER_LINES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP proxy response exceeded maximum header lines",
            ));
        }
        let line = read_bounded_line_exact_sync(&mut stream, MAX_PROXY_LINE_BYTES)?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
    }
    if !(200..300).contains(&status) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("HTTP proxy CONNECT returned status {status}"),
        ));
    }
    Ok(stream)
}

/// Build (and cache process-wide) the shared `tokio_rustls::TlsConnector` using Mozilla roots.
pub fn build_tls_connector() -> Result<tokio_rustls::TlsConnector, HttpError> {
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

/// Convert a hostname or bracketed IPv4/IPv6 literal into a rustls `ServerName`.
pub fn tls_server_name_from_host(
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
        let validated_addrs = policy
            .resolve_and_validate_tracked(&host, port, tracker_ref, proxy.is_some())
            .await?;

        let tcp = match &proxy {
            None => connect_any(&validated_addrs).await?,
            Some(p) if use_tls => establish_http_connect_tunnel(p, &target_authority).await?,
            Some(p) => TcpStream::connect((p.host.as_str(), p.port))
                .await
                .map_err(HttpError::Connect)?,
        };
        let stream: Box<dyn TokioStream> = if use_tls {
            let connector = build_tls_connector()?;
            let server_name = tls_server_name_from_host(&host)?;
            connector
                .connect(server_name, tcp)
                .await
                .map_err(HttpError::Tls)?
                .boxed()
        } else {
            tcp.boxed()
        };

        hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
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
        // Teredo (`2001::/32`, RFC 4380) is unconditionally blocked as reserved tunneling prefix.
        assert!(is_private_or_reserved_ip(
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()
        ));
        assert!(is_private_or_reserved_ip("2001::1".parse().unwrap()));
        // Regular global IPv6 under 2001::/16 (non-Teredo, non-documentation) stays public.
        assert!(!is_private_or_reserved_ip("2001:4860:4860::8888".parse().unwrap()));
    }
}
