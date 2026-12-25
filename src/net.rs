pub mod circuit_breaker;
pub mod origins;
pub mod traffic;

use anyhow::Result;
use reqwest::{
    Client, ClientBuilder, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderMap, HeaderValue},
};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

pub const MINEPOA_PRIMARY_ORIGIN: &str = "https://minepoa.com";
pub const MINEPOA_MIRROR_ORIGIN: &str = "https://minepoa.org";
pub(crate) const DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS: u64 = 15;

#[derive(Debug)]
pub(crate) struct DestinationPolicyError {
    host: String,
}

impl fmt::Display for DestinationPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "destination policy refused non-public IP address for host {}",
            self.host
        )
    }
}

impl std::error::Error for DestinationPolicyError {}

/// Returns true when a `reqwest::Error` was caused by our post-resolution
/// destination-IP policy blocking non-public addresses on an official trust class.
pub(crate) fn is_destination_policy_error(error: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if err.downcast_ref::<DestinationPolicyError>().is_some() {
            return true;
        }
        if let Some(io_err) = err.downcast_ref::<io::Error>()
            && io_err
                .get_ref()
                .is_some_and(|inner| inner.downcast_ref::<DestinationPolicyError>().is_some())
        {
            return true;
        }
        current = err.source();
    }
    false
}

/// Fail-closed check blocking loopback, private, link-local/metadata, CGNAT,
/// benchmarking, documentation, multicast, broadcast, unspecified, reserved,
/// IPv6 ULA, site-local, discard, and local/embedded non-public NAT64 ranges.
/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) via `to_canonical()`.
pub(crate) fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _d] = v4.octets();
            a == 0 // 0.0.0.0/8 unspecified / this-network
                || v4.is_loopback() // 127.0.0.0/8
                || v4.is_private() // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local() // 169.254.0.0/16 (incl. cloud metadata 169.254.169.254)
                || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale
                || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
                || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 deprecated 6to4 relay anycast
                || v4.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
                || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking / fake-IP
                || v4.is_multicast() // 224.0.0.0/4
                || a >= 240 // 240.0.0.0/4 reserved + 255.255.255.255 broadcast
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0; // fec0::/10 deprecated
            let is_doc = (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32
                || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0); // 3fff::/20 RFC 9637
            let is_benchmark = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0; // 2001:2::/48
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 100::/64
            let is_dummy = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 1; // 100:0:0:1::/64
            let is_srv6 = seg[0] == 0x5f00; // 5f00::/16 RFC 9602
            let is_v4_compat = seg[0..6] == [0, 0, 0, 0, 0, 0]; // ::/96 (also covers :: and ::1)
            let is_local_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001; // 64:ff9b:1::/48
            let is_non_public_wk_nat64 =
                seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] && {
                    let embedded = Ipv4Addr::from((u32::from(seg[6]) << 16) | u32::from(seg[7]));
                    is_non_public_ip(IpAddr::V4(embedded))
                };
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_doc
                || is_benchmark
                || is_discard
                || is_dummy
                || is_srv6
                || is_v4_compat
                || is_local_nat64
                || is_non_public_wk_nat64
        }
    }
}

pub(crate) fn is_official_minepoa_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("minepoa.com") || trimmed.eq_ignore_ascii_case("minepoa.org")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsPinMode {
    /// Pin every host resolved through this client to public IPs only
    /// (PublicReports, Release, Advisory).
    AllHosts,
    /// Pin official MinePOA hosts (`minepoa.com`, `minepoa.org`) to public IPs
    /// while preserving existing resolution for custom/operator origins and local test fixtures.
    OfficialHostsOnly,
}

pub(crate) fn filter_resolved_addrs(
    host: &str,
    mode: DnsPinMode,
    addrs: Vec<SocketAddr>,
) -> io::Result<Vec<SocketAddr>> {
    let enforce_public = match mode {
        DnsPinMode::AllHosts => true,
        DnsPinMode::OfficialHostsOnly => is_official_minepoa_host(host),
    };
    if !enforce_public {
        return Ok(addrs);
    }
    let filtered: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| !is_non_public_ip(addr.ip()))
        .collect();
    if filtered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            DestinationPolicyError {
                host: host.to_owned(),
            },
        ));
    }
    Ok(filtered)
}

struct PublicDnsResolver {
    mode: DnsPinMode,
}

impl PublicDnsResolver {
    fn new(mode: DnsPinMode) -> Self {
        Self { mode }
    }
}

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let mode = self.mode;
        Box::pin(async move {
            let lookup_host = host.clone();
            let resolved =
                tokio::task::spawn_blocking(move || (lookup_host.as_str(), 0u16).to_socket_addrs())
                    .await
                    .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> {
                        Box::new(io::Error::other(format!("DNS resolver task failed: {err}")))
                    })?
                    .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
            let addrs: Vec<SocketAddr> = resolved.collect();
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no addresses resolved for host {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let allowed = filter_resolved_addrs(&host, mode, addrs)
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
            let iter: Addrs = Box::new(allowed.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientKind {
    Hosted,
    HostedWithConnectTimeout(Duration),
    Registration(Duration),
    RegistrationWithConnectTimeout(Duration, Duration),
    PublicReports,
    Release,
    Advisory,
    SpoolWebhook,
}

/// Install the `aws-lc-rs` rustls `CryptoProvider` once per process (enabling hybrid
/// post-quantum `X25519MLKEM768` TLS 1.3 key exchange with classical `X25519` fallback).
pub fn ensure_crypto_provider() {
    static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn base_builder() -> ClientBuilder {
    ensure_crypto_provider();
    let mut default_headers = HeaderMap::new();
    default_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    Client::builder()
        .default_headers(default_headers)
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .http1_only()
        .no_proxy()
        .pool_max_idle_per_host(2)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
}

/// Fail-closed check ensuring an HTTP response carries no non-identity `Content-Encoding`.
/// Absent headers or comma-separated `identity` tokens (case-insensitive) are accepted;
/// non-UTF-8, empty, or compressed/unknown encodings are rejected before reading body bytes.
pub(crate) fn content_encoding_is_identity(headers: &HeaderMap) -> bool {
    for raw in headers.get_all(CONTENT_ENCODING) {
        let Ok(text) = raw.to_str() else {
            return false;
        };
        let mut saw_token = false;
        for token in text.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() || !trimmed.eq_ignore_ascii_case("identity") {
                return false;
            }
            saw_token = true;
        }
        if !saw_token {
            return false;
        }
    }
    true
}

pub(crate) fn client(kind: ClientKind) -> Result<Client> {
    let builder = match kind {
        ClientKind::Hosted => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(
                DnsPinMode::OfficialHostsOnly,
            )))
            .connect_timeout(Duration::from_secs(DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS))
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .tcp_keepalive_retries(3)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::HostedWithConnectTimeout(connect_timeout) => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(
                DnsPinMode::OfficialHostsOnly,
            )))
            .connect_timeout(connect_timeout)
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .tcp_keepalive_retries(3)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::Registration(timeout) => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(
                DnsPinMode::OfficialHostsOnly,
            )))
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::RegistrationWithConnectTimeout(timeout, connect_timeout) => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(
                DnsPinMode::OfficialHostsOnly,
            )))
            .timeout(timeout)
            .connect_timeout(timeout.min(connect_timeout))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::PublicReports => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(DnsPinMode::AllHosts)))
            .https_only(true)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::Release => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(DnsPinMode::AllHosts)))
            .https_only(true)
            .user_agent("agmi-stable-update")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120)),
        ClientKind::Advisory => base_builder()
            .dns_resolver(Arc::new(PublicDnsResolver::new(DnsPinMode::AllHosts)))
            .https_only(true)
            .user_agent("agmi-stable-update")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5)),
        ClientKind::SpoolWebhook => base_builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
    };
    builder
        .build()
        .map_err(|_| anyhow::anyhow!("HTTP client initialization failed"))
}

pub(crate) fn is_mirror_failover_status(status: u16) -> bool {
    matches!(status, 502..=504 | 520..=530)
}

pub(crate) fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

pub(crate) fn hosted_url_allowed(url: &Url, fixture_allowed: bool) -> bool {
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
        || url.as_str().chars().any(char::is_control)
    {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => fixture_allowed && is_loopback(url),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) fn test_http_client(timeout: Duration) -> Result<Client> {
    base_builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| anyhow::anyhow!("HTTP client initialization failed"))
}

#[cfg(test)]
pub(crate) fn test_tls_client_with_root(pem: &[u8], timeout: Duration) -> Result<Client> {
    base_builder()
        .https_only(true)
        .add_root_certificate(reqwest::tls::Certificate::from_pem(pem)?)
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| anyhow::anyhow!("HTTP client initialization failed"))
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
