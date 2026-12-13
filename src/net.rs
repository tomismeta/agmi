use anyhow::Result;
use reqwest::{Client, ClientBuilder, Url};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientKind {
    Hosted,
    Registration(Duration),
    PublicReports,
    Release,
    Advisory,
}

fn base_builder() -> ClientBuilder {
    Client::builder()
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
}

pub(crate) fn client(kind: ClientKind) -> Result<Client> {
    let builder = match kind {
        ClientKind::Hosted => base_builder()
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(10))
            .tcp_keepalive_retries(3)
            .pool_idle_timeout(Duration::from_secs(45))
            .user_agent(concat!("agmi/", env!("CARGO_PKG_VERSION"))),
        ClientKind::Registration(timeout) => base_builder()
            .timeout(timeout)
            .connect_timeout(timeout)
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
    };
    builder
        .build()
        .map_err(|_| anyhow::anyhow!("HTTP client initialization failed"))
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
