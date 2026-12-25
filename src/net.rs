pub mod circuit_breaker;
pub mod origins;
pub mod traffic;

use anyhow::Result;
use reqwest::{
    Client, ClientBuilder, Url,
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderMap, HeaderValue},
};
use std::time::Duration;

pub const MINEPOA_PRIMARY_ORIGIN: &str = "https://minepoa.com";
pub const MINEPOA_MIRROR_ORIGIN: &str = "https://minepoa.org";
pub(crate) const DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS: u64 = 15;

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

fn base_builder() -> ClientBuilder {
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
            .connect_timeout(Duration::from_secs(DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS))
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .tcp_keepalive_retries(3)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::HostedWithConnectTimeout(connect_timeout) => base_builder()
            .connect_timeout(connect_timeout)
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .tcp_keepalive_retries(3)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::Registration(timeout) => base_builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::RegistrationWithConnectTimeout(timeout, connect_timeout) => base_builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(connect_timeout))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::PublicReports => base_builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::Release => base_builder()
            .https_only(true)
            .user_agent("agmi-stable-update")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120)),
        ClientKind::Advisory => base_builder()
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
