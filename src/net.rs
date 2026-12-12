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
mod tests {
    use super::*;

    #[test]
    fn hosted_url_policy_enforces_https_or_explicit_loopback_fixture() {
        let https = Url::parse("https://minepoa.com/chain/poa-mainnet-1/api/status").unwrap();
        assert!(hosted_url_allowed(&https, false));
        assert!(hosted_url_allowed(&https, true));

        let http_remote = Url::parse("http://minepoa.com/api/status").unwrap();
        assert!(!hosted_url_allowed(&http_remote, false));
        assert!(!hosted_url_allowed(&http_remote, true));

        let http_loopback = Url::parse("http://127.0.0.1:8080/api/status").unwrap();
        assert!(!hosted_url_allowed(&http_loopback, false));
        assert!(hosted_url_allowed(&http_loopback, true));

        let http_v6 = Url::parse("http://[::1]:8080/api/status").unwrap();
        assert!(!hosted_url_allowed(&http_v6, false));
        assert!(hosted_url_allowed(&http_v6, true));

        let creds = Url::parse("https://user:pass@minepoa.com/api/status").unwrap();
        assert!(!hosted_url_allowed(&creds, true));

        let frag = Url::parse("https://minepoa.com/api/status#x").unwrap();
        assert!(!hosted_url_allowed(&frag, true));

        let ftp = Url::parse("ftp://127.0.0.1/x").unwrap();
        assert!(!hosted_url_allowed(&ftp, true));
    }

    #[test]
    fn all_production_client_profiles_build() {
        for kind in [
            ClientKind::Hosted,
            ClientKind::Registration(Duration::from_secs(30)),
            ClientKind::PublicReports,
            ClientKind::Release,
            ClientKind::Advisory,
        ] {
            assert!(client(kind).is_ok());
        }
    }

    #[tokio::test]
    async fn tls_client_accepts_tls12_and_tls13_with_test_ca_and_rejects_untrusted() {
        use std::process::{Command, Stdio};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let ca_key = dir.path().join("ca.key");
        let ca_pem = dir.path().join("ca.pem");
        let srv_key = dir.path().join("srv.key");
        let srv_csr = dir.path().join("srv.csr");
        let srv_pem = dir.path().join("srv.pem");
        let ext_cnf = dir.path().join("ext.cnf");
        std::fs::write(&ext_cnf, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();

        let run_openssl = |args: &[&str]| {
            let status = Command::new("openssl")
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("openssl available");
            assert!(status.success(), "openssl failed: {args:?}");
        };
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=agmi-test-ca",
        ]);
        run_openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_cnf.to_str().unwrap(),
        ]);

        let wrong_key = dir.path().join("wrong.key");
        let wrong_csr = dir.path().join("wrong.csr");
        let wrong_pem = dir.path().join("wrong.pem");
        let wrong_ext = dir.path().join("wrong.cnf");
        std::fs::write(&wrong_ext, "subjectAltName=DNS:wrong.example.invalid\n").unwrap();
        run_openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            wrong_key.to_str().unwrap(),
            "-out",
            wrong_csr.to_str().unwrap(),
            "-subj",
            "/CN=wrong.example.invalid",
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            wrong_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            wrong_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            wrong_ext.to_str().unwrap(),
        ]);

        let ca_bytes = std::fs::read(&ca_pem).unwrap();
        let trusted = test_tls_client_with_root(&ca_bytes, Duration::from_secs(5)).unwrap();
        let prod = client(ClientKind::PublicReports).unwrap();

        let assert_tls_error = |err: &reqwest::Error, context: &str, require_cert: bool| {
            let mut causes = Vec::new();
            let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
            while let Some(cause) = current {
                if let Some(io) = cause.downcast_ref::<std::io::Error>() {
                    assert_ne!(
                        io.kind(),
                        std::io::ErrorKind::ConnectionRefused,
                        "{context}: hit connection refused instead of TLS rejection: {err:?}"
                    );
                }
                causes.push(cause.to_string().to_ascii_lowercase());
                current = cause.source();
            }
            let full = causes.join(" | ");
            assert!(
                !full.contains("connection refused"),
                "{context}: hit connection refused instead of TLS rejection: {full}"
            );
            if require_cert {
                assert!(
                    full.contains("certificate")
                        || full.contains("unknownissuer")
                        || full.contains("notvalidforname")
                        || full.contains("invalid peer"),
                    "{context}: expected certificate/hostname TLS rejection, got: {full}"
                );
            } else {
                assert!(
                    full.contains("tls")
                        || full.contains("ssl")
                        || full.contains("protocol")
                        || full.contains("handshake")
                        || full.contains("alert")
                        || full.contains("inappropriate")
                        || full.contains("invalid"),
                    "{context}: expected TLS protocol rejection, got: {full}"
                );
            }
        };

        for tls_flag in ["-tls1_2", "-tls1_3"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let mut child = Command::new("openssl")
                .args([
                    "s_server",
                    "-accept",
                    &format!("127.0.0.1:{port}"),
                    "-cert",
                    srv_pem.to_str().unwrap(),
                    "-key",
                    srv_key.to_str().unwrap(),
                    tls_flag,
                    "-www",
                    "-naccept",
                    "3",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            let mut ready = false;
            for _ in 0..50 {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if !ready {
                let _ = child.kill();
                let _ = child.wait();
                panic!("openssl s_server failed to start for {tls_flag}");
            }

            let url = format!("https://127.0.0.1:{port}/");
            let resp = trusted
                .get(&url)
                .header(reqwest::header::CONNECTION, "close")
                .send()
                .await
                .unwrap_or_else(|e| panic!("trusted CA should accept {tls_flag}: {e}"));
            let _ = resp.bytes().await;
            assert!(
                child.try_wait().unwrap().is_none(),
                "openssl s_server exited before untrusted handshake test for {tls_flag}"
            );
            let prod_err = prod
                .get(&url)
                .header(reqwest::header::CONNECTION, "close")
                .send()
                .await;
            let _ = child.kill();
            let _ = child.wait();
            let prod_err = prod_err.expect_err("production client must reject untrusted test CA");
            assert_tls_error(&prod_err, tls_flag, true);
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let wrong_port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut wrong_srv = Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{wrong_port}"),
                "-cert",
                wrong_pem.to_str().unwrap(),
                "-key",
                wrong_key.to_str().unwrap(),
                "-tls1_2",
                "-www",
                "-naccept",
                "2",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut wrong_ready = false;
        for _ in 0..50 {
            if tokio::net::TcpStream::connect(("127.0.0.1", wrong_port))
                .await
                .is_ok()
            {
                wrong_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !wrong_ready {
            let _ = wrong_srv.kill();
            let _ = wrong_srv.wait();
            panic!("openssl s_server failed to start for wrong-host test");
        }
        assert!(
            wrong_srv.try_wait().unwrap().is_none(),
            "openssl s_server exited before wrong-hostname handshake test"
        );
        let wrong_host_res = trusted
            .get(format!("https://127.0.0.1:{wrong_port}/"))
            .send()
            .await;
        let _ = wrong_srv.kill();
        let _ = wrong_srv.wait();
        let wrong_host_err = wrong_host_res.expect_err("client must reject mismatched hostname");
        assert_tls_error(&wrong_host_err, "wrong-host", true);

        let tls11_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls11_addr = tls11_listener.local_addr().unwrap();
        let tls11_server = tokio::spawn(async move {
            let (mut stream, _) = tls11_listener.accept().await.unwrap();
            let mut hello = [0u8; 1024];
            let _ = stream.read(&mut hello).await;
            let server_hello: [u8; 47] = [
                0x16, 0x03, 0x02, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x02, 0, 1, 2, 3, 4, 5,
                6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
                28, 29, 30, 31, 0x00, 0x00, 0x2f, 0x00,
            ];
            let _ = stream.write_all(&server_hello).await;
            let _ = stream.flush().await;
            let mut resp = [0u8; 64];
            let _ = stream.read(&mut resp).await;
        });
        let tls11_err = trusted
            .get(format!("https://{tls11_addr}/"))
            .send()
            .await
            .expect_err("client must reject TLS 1.1");
        assert_tls_error(&tls11_err, "tls11", false);
        tls11_server.await.unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let http_client = test_http_client(Duration::from_secs(5)).unwrap();
        let resp = http_client
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 302);
        server.await.unwrap();
    }
}
