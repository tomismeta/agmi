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
        ClientKind::HostedWithConnectTimeout(Duration::from_secs(5)),
        ClientKind::Registration(Duration::from_secs(30)),
        ClientKind::RegistrationWithConnectTimeout(Duration::from_secs(30), Duration::from_secs(5)),
        ClientKind::PublicReports,
        ClientKind::Release,
        ClientKind::Advisory,
        ClientKind::SpoolWebhook,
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
            0x16, 0x03, 0x02, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x02, 0, 1, 2, 3, 4, 5, 6,
            7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            29, 30, 31, 0x00, 0x00, 0x2f, 0x00,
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
            .write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n",
            )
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

#[test]
fn content_encoding_policy_accepts_only_absent_or_identity() {
    use reqwest::header::{CONTENT_ENCODING, HeaderMap, HeaderValue};

    let empty = HeaderMap::new();
    assert!(content_encoding_is_identity(&empty));

    for ok in ["identity", "IDENTITY", "identity, Identity"] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_str(ok).unwrap());
        assert!(content_encoding_is_identity(&headers), "expected ok: {ok}");
    }

    for bad in ["gzip", "br", "deflate", "zstd", "identity, gzip", "", " , "] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_str(bad).unwrap());
        assert!(
            !content_encoding_is_identity(&headers),
            "expected rejection: {bad:?}"
        );
    }

    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(
        CONTENT_ENCODING,
        HeaderValue::from_bytes(b"identity\xff").unwrap(),
    );
    assert!(!content_encoding_is_identity(&non_utf8));

    let mut multi = HeaderMap::new();
    multi.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
    multi.append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert!(!content_encoding_is_identity(&multi));
}

#[tokio::test]
async fn outbound_clients_send_accept_encoding_identity_by_default() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = stream.read(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        raw
    });
    let client = client(ClientKind::Hosted).unwrap();
    let resp = client
        .get(format!("http://{addr}/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let request_raw = server.await.unwrap();
    assert!(
        request_raw.contains("accept-encoding: identity\r\n"),
        "expected Accept-Encoding: identity on wire, got:\n{request_raw}"
    );
}

#[test]
fn non_public_ip_classifier_blocks_private_loopback_metadata_cgnat_ula_and_v4_mapped_v6() {
    use std::net::IpAddr;

    let blocked = [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.169.254",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.2",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "2001:2::1",
        "3fff::1",
        "3fff:0fff:ffff::1",
        "100::1",
        "100:0:0:1::1",
        "5f00::1",
        "::ffff:127.0.0.1",
        "::ffff:192.88.99.2",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "::ffff:100.64.1.2",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::1",
    ];
    for raw in blocked {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(
            is_non_public_ip(ip),
            "expected non-public refusal for {raw}"
        );
    }

    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "2606:4700:4700::1111",
        "2001:2:1::1",
        "3fff:1000::1",
        "192.88.98.1",
        "192.88.100.1",
        "::ffff:1.1.1.1",
        "64:ff9b::1.1.1.1",
    ];
    for raw in allowed {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(
            !is_non_public_ip(ip),
            "expected public IP allowed for {raw}"
        );
    }
}

#[test]
fn dns_pin_mode_blocks_official_hosts_while_preserving_custom_and_loopback_origins() {
    let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let metadata_v6: SocketAddr = "[::ffff:169.254.169.254]:443".parse().unwrap();
    let public_ip: SocketAddr = "1.1.1.1:443".parse().unwrap();

    // Official MinePOA hosts under OfficialHostsOnly filter non-public IPs and refuse when none remain.
    for host in ["minepoa.com", "MINEPOA.ORG", "minepoa.com."] {
        let err = filter_resolved_addrs(
            host,
            DnsPinMode::OfficialHostsOnly,
            vec![loopback, metadata_v6],
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<DestinationPolicyError>())
                .is_some()
        );

        // Mixed DNS responses retain only verified public IPs.
        let kept = filter_resolved_addrs(
            host,
            DnsPinMode::OfficialHostsOnly,
            vec![loopback, public_ip, metadata_v6],
        )
        .unwrap();
        assert_eq!(kept, vec![public_ip]);
    }

    // Custom / loopback origins keep v0.7.1 behavior under OfficialHostsOnly.
    assert_eq!(
        filter_resolved_addrs(
            "relay.internal",
            DnsPinMode::OfficialHostsOnly,
            vec![loopback],
        )
        .unwrap(),
        vec![loopback]
    );

    // AllHosts (Release, Advisory, PublicReports) refuses non-public IPs for every host.
    let err = filter_resolved_addrs(
        "release-assets.githubusercontent.com",
        DnsPinMode::AllHosts,
        vec![metadata_v6],
    )
    .unwrap_err();
    assert!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<DestinationPolicyError>())
            .is_some()
    );
}

#[tokio::test]
async fn reqwest_dns_policy_refusal_is_classified_as_policy_not_outage_retry() {
    struct PoisonedResolver;
    impl Resolve for PoisonedResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let host = name.as_str().to_owned();
            Box::pin(async move {
                let allowed = filter_resolved_addrs(
                    &host,
                    DnsPinMode::OfficialHostsOnly,
                    vec!["[::ffff:169.254.169.254]:443".parse().unwrap()],
                )
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
                Ok(Box::new(allowed.into_iter()) as Addrs)
            })
        }
    }

    let client = base_builder()
        .dns_resolver(Arc::new(PoisonedResolver))
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let err = client
        .get("https://minepoa.com/api/status")
        .send()
        .await
        .unwrap_err();
    assert!(
        is_destination_policy_error(&err),
        "expected DestinationPolicyError in reqwest error chain, got: {err:?}"
    );
    assert!(
        !crate::net::origins::is_effect_preconnect_failure(&err),
        "destination policy refusal must not trigger effect preconnect failover"
    );
    assert!(
        crate::net::origins::classify_read_transport_failure(&err).is_none(),
        "destination policy refusal must not be misclassified as transient connect outage"
    );
}

#[test]
fn aws_lc_rs_tls13_negotiates_x25519mlkem768_and_falls_back_to_x25519() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    };

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    // Minimal Ed25519 CA + end-entity X.509 v3 leaf certificate for DNS "localhost" (zero extra dev-deps).
    let rng = SystemRandom::new();
    let ed25519_alg = der_seq(&[vec![0x06, 0x03, 0x2b, 0x65, 0x70]]); // OID 1.3.101.112
    let make_cn = |name: &[u8]| {
        der_seq(&[der_tlv(
            0x31,
            &der_seq(&[vec![0x06, 0x03, 0x55, 0x04, 0x03], der_tlv(0x0c, name)]),
        )])
    };
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"),
        der_tlv(0x17, b"491231235959Z"),
    ]);
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();
    let ca_name = make_cn(b"agmi-test-ca");
    let ca_spki = der_seq(&[
        ed25519_alg.clone(),
        der_bit_string(ca_kp.public_key().as_ref()),
    ]);
    let ca_bc = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1d, 0x13],
        vec![0x01, 0x01, 0xff],
        der_tlv(0x04, &der_seq(&[vec![0x01, 0x01, 0xff]])),
    ]);
    let ca_tbs = der_seq(&[
        der_tlv(0xa0, &[0x02, 0x01, 0x02]),
        vec![0x02, 0x01, 0x01],
        ed25519_alg.clone(),
        ca_name.clone(),
        validity.clone(),
        ca_name.clone(),
        ca_spki,
        der_tlv(0xa3, &der_seq(&[ca_bc])),
    ]);
    let ca_sig = ca_kp.sign(&ca_tbs);
    let ca_cert_der = der_seq(&[ca_tbs, ed25519_alg.clone(), der_bit_string(ca_sig.as_ref())]);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let leaf_name = make_cn(b"localhost");
    let leaf_spki = der_seq(&[
        ed25519_alg.clone(),
        der_bit_string(kp.public_key().as_ref()),
    ]);
    let ext_bc_leaf = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1d, 0x13],
        vec![0x01, 0x01, 0xff],
        der_tlv(0x04, &der_seq(&[])),
    ]);
    let ext_san = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x1d, 0x11],
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, b"localhost")])),
    ]);
    let extensions = der_tlv(0xa3, &der_seq(&[ext_bc_leaf, ext_san]));
    let tbs = der_seq(&[
        der_tlv(0xa0, &[0x02, 0x01, 0x02]), // v3
        vec![0x02, 0x01, 0x02],             // serial 2
        ed25519_alg.clone(),
        ca_name,
        validity,
        leaf_name,
        leaf_spki,
        extensions,
    ]);
    let sig = ca_kp.sign(&tbs);
    let cert_der = der_seq(&[tbs, ed25519_alg, der_bit_string(sig.as_ref())]);

    ensure_crypto_provider();
    let default_provider = rustls::crypto::aws_lc_rs::default_provider();
    assert!(
        default_provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519MLKEM768),
        "default aws-lc-rs provider must advertise X25519MLKEM768 hybrid PQ key exchange"
    );
    assert!(
        default_provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519),
        "default aws-lc-rs provider must retain X25519 classical fallback"
    );

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_cert_der)).unwrap();
    // Exercise the process-wide installed default provider on the client (W5-09).
    let installed_provider = rustls::crypto::CryptoProvider::get_default()
        .expect("ensure_crypto_provider must install process-default CryptoProvider")
        .clone();
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(installed_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let run_handshake = |server_cfg: Arc<ServerConfig>| -> NamedGroup {
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                client.read_tls(&mut cursor).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let client_kx = client.negotiated_key_exchange_group().unwrap().name();
        let server_kx = server.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(client_kx, server_kx);
        client_kx
    };

    // 1. Both peers on default aws-lc-rs provider -> negotiates hybrid PQ X25519MLKEM768.
    let pq_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        )
        .unwrap(),
    );
    assert_eq!(run_handshake(pq_server_cfg), NamedGroup::X25519MLKEM768);

    // 2. Classical-only server (X25519 only) -> client gracefully falls back to X25519.
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
            )
            .unwrap(),
    );
    assert_eq!(run_handshake(classical_server_cfg), NamedGroup::X25519);
}
