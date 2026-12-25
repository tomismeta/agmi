use super::*;

fn options() -> CreateOptions {
    CreateOptions {
        label: "fixture".into(),
        chain: "fixture-chain".into(),
        base_url: "http://127.0.0.1:1".into(),
        invited_by: None,
        pow_seconds: 30,
        http_seconds: 30,
        max_pow_bits: 24,
        max_pow_hashes: 67_108_864,
        expected_pow_algo: Some("fixture-sha256-bits".into()),
        retry_rejected: false,
        api: ApiEndpoints::default(),
        trusted_origins: NetworkConfig::default().trusted_origins,
        fallback_origins: Vec::new(),
        default_minepoa_mirror: false,
        emit_failover_notice: false,
        connect_timeout_seconds: None,
        read_attempt_seconds: None,
        portable_root: false,
    }
}
fn fixture(paths: &Paths, body: Value, status: u16, header_delay: Option<u64>) -> Saved {
    let intent = Intent {
        schema: 1,
        attempt: 1,
        created_at: 100,
        binding: binding(
            paths,
            &options(),
            crate::config::default_state_dir_for_config(&paths.config),
        )
        .unwrap(),
        challenge: "fixture".into(),
        nonce: "1".into(),
        bits: 3,
        expires_ts: 200,
        algo: "fixture-sha256-bits".into(),
    };
    let intent_hash = digest(&serde_json::to_vec(&intent).unwrap());
    let body = serde_json::to_vec(&body).unwrap();
    let capture = Capture {
        schema: 1,
        intent_sha256: intent_hash.clone(),
        status,
        received_at: 100,
        retry_after_seconds: header_delay,
        retry_after_invalid: false,
        body_sha256: digest(&body),
        body_len: body.len(),
        body,
        complete: true,
    };
    Saved {
        intent,
        intent_hash,
        capture: Some(capture),
        capture_staged: false,
    }
}
fn private_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}
fn write_saved(paths: &Paths, saved: &Saved) {
    publish(
        &paths.intent(1),
        &serde_json::to_vec(&saved.intent).unwrap(),
    )
    .unwrap();
    publish(
        &paths.capture(1),
        &serde_json::to_vec(saved.capture.as_ref().unwrap()).unwrap(),
    )
    .unwrap();
}
#[test]
fn exact_sha256_decimal_and_bit_boundaries() {
    assert_eq!(
        digest(b"fixture:1"),
        "185ec7f262f0e81d4c419661f74a60947364a28ae0d024d68570db34fe5995ed"
    );
    let hash = Sha256::digest(b"fixture:1");
    assert!(leading_zero_bits(&hash, 3));
    assert!(!leading_zero_bits(&hash, 4));
    for bits in [0, 1, 7, 8, 9, 255, 256] {
        assert!(leading_zero_bits(&[0; 32], bits));
    }
    let mut hash = [0; 32];
    hash[1] = 0x40;
    assert!(leading_zero_bits(&hash, 9));
    assert!(!leading_zero_bits(&hash, 10));
    let mut bytes = [0; 20];
    for number in [0, 9, 10, 42, u64::MAX] {
        assert_eq!(decimal(number, &mut bytes), number.to_string().as_bytes());
    }
}
#[tokio::test]
async fn mining_bounds_and_expiry() {
    let mut options = options();
    let mut proof = Proof {
        challenge: "fixture".into(),
        bits: 3,
        expires_ts: now().unwrap() + 60,
        algo: "fixture-sha256-bits".into(),
    };
    options.max_pow_hashes = 2;
    assert_eq!(mine(&proof, &options).await.unwrap(), "1");
    options.max_pow_hashes = 1;
    assert_eq!(
        error_details(&mine(&proof, &options).await.unwrap_err())
            .unwrap()
            .0,
        "registration_pow_exhausted"
    );
    proof.expires_ts = 0;
    assert_eq!(
        error_details(&mine(&proof, &options).await.unwrap_err())
            .unwrap()
            .0,
        "registration_pow_deadline"
    );
}
#[test]
fn algorithm_requires_explicit_exact_binding() {
    let mut options = options();
    let body = json!({"challenge":"fixture","bits":3,"expires_ts":now().unwrap()+60,"algo":"fixture-sha256-bits"});
    let bytes = serde_json::to_vec(&body).unwrap();
    assert!(proof(&bytes, &options).is_ok());
    options.expected_pow_algo = None;
    assert_eq!(
        error_details(&proof(&bytes, &options).err().unwrap())
            .unwrap()
            .0,
        "registration_pow_algorithm_unbound"
    );
    options.expected_pow_algo = Some("different".into());
    assert!(proof(&bytes, &options).is_err());
    options.expected_pow_algo = Some("fixture-sha256-bits".into());
    options.max_pow_bits = 2;
    assert_eq!(
        error_details(&proof(&bytes, &options).err().unwrap())
            .unwrap()
            .0,
        "registration_pow_difficulty"
    );
    for bits in [json!(-1), json!(257), json!("3"), json!(3.5)] {
        let mut malformed = body.clone();
        malformed["bits"] = bits;
        assert!(proof(&serde_json::to_vec(&malformed).unwrap(), &options).is_err());
    }
}
#[test]
fn rejection_requires_documented_shape_and_retains_larger_floor() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    for (header, body, expected) in [(Some(20), 10, 121), (Some(5), 30, 131)] {
        let saved = fixture(
            &paths,
            json!({"ok":false,"retry_after_seconds":body}),
            429,
            header,
        );
        assert!(
            matches!(classify(&saved), Outcome::Rejected { retry_not_before, .. } if retry_not_before == expected)
        );
    }
    for (status, body) in [
        (500, json!({"ok":false})),
        (429, json!({"ok":false})),
        (
            429,
            json!({"ok":false,"state":"processing","status":"included","retry_after_seconds":0}),
        ),
        (
            429,
            json!({"ok":false,"checkpoint_covered":true,"retry_after_seconds":0}),
        ),
        (
            429,
            json!({"ok":false,"valid_in_open_window":true,"retry_after_seconds":0}),
        ),
        (
            429,
            json!({"ok":false,"error":"duplicate_in_flight","retry_after_seconds":0}),
        ),
        (
            429,
            json!({"ok":false,"error":{"code":"a","error":"b"},"retry_after_seconds":0}),
        ),
        (403, json!({"error":"forbidden"})),
        (
            403,
            json!({"ok":false,"required_bits":3,"get_challenge":"/api/join-pow","api_key":"pk_untrusted"}),
        ),
    ] {
        assert!(matches!(
            classify(&fixture(&paths, body, status, None)),
            Outcome::Unknown { .. }
        ));
    }
    assert!(matches!(
        classify(&fixture(
            &paths,
            json!({"ok":false,"required_bits":3,"get_challenge":"/api/join-pow"}),
            403,
            None
        )),
        Outcome::Rejected { .. }
    ));
}
#[test]
fn capture_binding_partial_capture_and_local_publication() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let saved = fixture(
        &paths,
        json!({"ok":true,"address":format!("poa1{}", "1".repeat(32)),"api_key":"pk_registration_fixture"}),
        200,
        None,
    );
    write_saved(&paths, &saved);
    let loaded = last_attempt(&paths).unwrap().unwrap();
    assert_eq!(
        summary(&paths, &loaded, classify(&loaded), false, false, None).unwrap()["stage"],
        "response_captured"
    );
    assert!(!paths.credential.exists());
    let output = summary(&paths, &loaded, classify(&loaded), true, false, None).unwrap();
    assert_eq!(output["stage"], "created");
    assert!(!output.to_string().contains("pk_registration_fixture"));
    assert_eq!(
        fs::read(&paths.credential).unwrap(),
        b"pk_registration_fixture"
    );
    assert_eq!(
        summary(&paths, &loaded, classify(&loaded), true, false, None).unwrap(),
        output
    );
    fs::write(paths.capture(1), b"{\"partial\":").unwrap();
    assert_eq!(
        error_details(&last_attempt(&paths).err().unwrap())
            .unwrap()
            .0,
        "registration_outcome_unknown"
    );
}
#[test]
fn intent_without_capture_fences_reentry() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let saved = fixture(&paths, json!({}), 500, None);
    publish(
        &paths.intent(1),
        &serde_json::to_vec(&saved.intent).unwrap(),
    )
    .unwrap();
    assert_eq!(status(&paths.config).unwrap()["stage"], "outcome_unknown");
    assert!(publish(&paths.intent(1), b"replace").is_err());
}
#[cfg(unix)]
#[test]
fn registration_conflicts_report_only_the_mismatched_artifact() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let saved = fixture(
        &paths,
        json!({"ok":true,"address":format!("poa1{}", "1".repeat(32)),"api_key":"pk_registration_fixture"}),
        200,
        None,
    );
    write_saved(&paths, &saved);
    for (path, cause) in [
        (&paths.credential, "credential_mismatch"),
        (&paths.metadata, "metadata_mismatch"),
        (&paths.network, "network_mismatch"),
        (&paths.config, "config_mismatch"),
    ] {
        publish(path, b"private-content").unwrap();
        let err = resume(&paths.config, false).unwrap_err();
        let (code, message, details) = error_details(&err).unwrap();
        assert_eq!(code, "registration_conflict");
        assert_eq!(details, json!({"cause":cause}));
        assert!(!message.contains("private-content"));
        assert!(!message.contains("pk_registration_fixture"));
        assert!(!message.contains(root.path().to_str().unwrap()));
        fs::remove_file(path).unwrap();
    }
    let mut opts = options();
    opts.fallback_origins.push("https://invalid/private".into());
    let err = prepare_registration_plan(&paths, &opts, None)
        .err()
        .unwrap();
    assert_eq!(
        error_details(&err).unwrap().2,
        json!({"cause":"invalid_origin"})
    );
}

#[cfg(unix)]
#[test]
fn unsafe_files_and_conflicting_key_never_overwrite() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = private_root();
    let target = root.path().join("private");
    publish(&target, b"original").unwrap();
    let alias = root.path().join("alias");
    symlink(&target, &alias).unwrap();
    assert!(read_private(&alias, 100).is_err());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&target, &alias).unwrap();
    assert!(read_private(&target, 100).is_err());
    fs::remove_file(&alias).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_private(&target, 100).is_err());
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(publish_matching(&target, b"replacement").is_err());
    assert_eq!(fs::read(&target).unwrap(), b"original");
}

#[test]
fn journal_gate_preserves_populated_roots_and_refuses_authority() {
    let root = private_root();
    let root = root.path().canonicalize().unwrap();
    let paths = Paths::new(&root.join("config.toml")).unwrap();
    let state = root.join("agmi");
    fs::create_dir(&state).unwrap();
    fs::create_dir(state.join("releases")).unwrap();
    fs::create_dir(state.join("update-advisory")).unwrap();
    publish(&state.join("releases/retained"), b"immutable release").unwrap();
    ensure_new_install(&paths, &state, false).unwrap();
    for name in ["state.sqlite3", "state.sqlite3-wal", "state.sqlite3-shm"] {
        let artifact = state.join(name);
        publish(&artifact, b"existing authority").unwrap();
        assert!(ensure_new_install(&paths, &state, false).is_err());
        assert_eq!(fs::read(&artifact).unwrap(), b"existing authority");
        fs::remove_file(artifact).unwrap();
    }
    assert_eq!(
        fs::read(state.join("releases/retained")).unwrap(),
        b"immutable release"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(root.join("missing"), state.join("state.sqlite3-wal")).unwrap();
        assert!(ensure_new_install(&paths, &state, false).is_err());
        fs::remove_file(state.join("state.sqlite3-wal")).unwrap();
        symlink(&state, root.join("state-alias")).unwrap();
        assert!(ensure_new_install(&paths, &root.join("state-alias"), false).is_err());
    }
}

#[test]
fn legacy_binding_is_retained_and_sequence_rebinding_is_refused() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let mut saved = fixture(
        &paths,
        json!({"ok":false,"retry_after_seconds":1}),
        429,
        None,
    );
    saved.intent.binding.state_dir = paths.parent.join("state");
    let bytes = serde_json::to_vec(&saved.intent).unwrap();
    saved.intent_hash = digest(&bytes);
    saved.capture.as_mut().unwrap().intent_sha256 = saved.intent_hash.clone();
    write_saved(&paths, &saved);
    let loaded = last_attempt(&paths).unwrap().unwrap();
    assert_eq!(loaded.intent.binding.state_dir, paths.parent.join("state"));
    assert_eq!(fs::read(paths.intent(1)).unwrap(), bytes);
    let mut second = saved.intent;
    second.attempt = 2;
    second.binding.state_dir = paths.parent.join("another-state");
    publish(&paths.intent(2), &serde_json::to_vec(&second).unwrap()).unwrap();
    assert!(last_attempt(&paths).is_err());
}

#[test]
fn duplicate_key_challenge_and_ambiguous_pending_capture_fail_closed() {
    let options = options();
    let dup_challenge = format!(
        r#"{{"challenge":"a","challen\u0067e":"b","bits":3,"expires_ts":{},"algo":"fixture-sha256-bits"}}"#,
        now().unwrap() + 60
    );
    assert_eq!(
        error_details(&proof(dup_challenge.as_bytes(), &options).err().unwrap())
            .unwrap()
            .0,
        "registration_invalid_challenge"
    );

    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let mut saved = fixture(
        &paths,
        json!({"ok":true,"address":format!("poa1{}", "1".repeat(32)),"api_key":"pk_registration_fixture"}),
        200,
        None,
    );
    let dup_body = format!(
        r#"{{"ok":true,"ok":false,"address":"poa1{}","api_key":"pk_registration_fixture"}}"#,
        "1".repeat(32)
    )
    .into_bytes();
    let capture = saved.capture.as_mut().unwrap();
    capture.body_sha256 = digest(&dup_body);
    capture.body_len = dup_body.len();
    capture.body = dup_body;
    publish(
        &paths.intent(1),
        &serde_json::to_vec(&saved.intent).unwrap(),
    )
    .unwrap();
    publish_derived(
        &paths.pending_capture(1),
        &serde_json::to_vec(saved.capture.as_ref().unwrap()).unwrap(),
    )
    .unwrap();

    let st = status(&paths.config).unwrap();
    assert_eq!(st["stage"], "outcome_unknown");
    assert!(paths.pending_capture(1).exists());
    assert!(!paths.capture(1).exists());
    assert_eq!(
        error_details(&resume(&paths.config, true).unwrap_err())
            .unwrap()
            .0,
        "registration_outcome_unknown"
    );
    assert!(paths.pending_capture(1).exists());
    assert!(!paths.capture(1).exists());
}

#[test]
fn staged_clean_capture_is_read_only_until_confirmed_resume_and_pair_fails_closed() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let saved = fixture(
        &paths,
        json!({"ok":true,"address":format!("poa1{}", "1".repeat(32)),"api_key":"pk_staged_fixture"}),
        200,
        None,
    );
    publish(
        &paths.intent(1),
        &serde_json::to_vec(&saved.intent).unwrap(),
    )
    .unwrap();
    publish_derived(
        &paths.pending_capture(1),
        &serde_json::to_vec(saved.capture.as_ref().unwrap()).unwrap(),
    )
    .unwrap();

    let st = status(&paths.config).unwrap();
    assert_eq!(st["stage"], "response_captured");
    assert!(paths.pending_capture(1).exists());
    assert!(!paths.capture(1).exists());

    let plan = resume(&paths.config, false).unwrap();
    assert_eq!(plan["confirmed"], false);
    assert!(paths.pending_capture(1).exists());
    assert!(!paths.capture(1).exists());

    let done = resume(&paths.config, true).unwrap();
    assert_eq!(done["stage"], "created");
    assert!(!paths.pending_capture(1).exists());
    assert!(paths.capture(1).exists());
    assert_eq!(fs::read(&paths.credential).unwrap(), b"pk_staged_fixture");

    publish_derived(
        &paths.pending_capture(1),
        &serde_json::to_vec(saved.capture.as_ref().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        error_details(&last_attempt(&paths).err().unwrap())
            .unwrap()
            .0,
        "registration_outcome_unknown"
    );
}

#[tokio::test]
async fn predecessor_ambiguous_canonical_capture_enforces_rollback_hold_without_mutation() {
    let root = private_root();
    let paths = Paths::new(&root.path().join("config.toml")).unwrap();
    let mut saved = fixture(
        &paths,
        json!({"ok":false,"retry_after_seconds":0}),
        429,
        None,
    );
    let dup_body = br#"{"ok":true,"ok":false,"retry_after_seconds":0}"#.to_vec();
    let capture = saved.capture.as_mut().unwrap();
    capture.body_sha256 = digest(&dup_body);
    capture.body_len = dup_body.len();
    capture.body = dup_body;
    let canonical_bytes = serde_json::to_vec(saved.capture.as_ref().unwrap()).unwrap();
    publish(
        &paths.intent(1),
        &serde_json::to_vec(&saved.intent).unwrap(),
    )
    .unwrap();
    publish(&paths.capture(1), &canonical_bytes).unwrap();

    let st = status(&paths.config).unwrap();
    assert_eq!(st["stage"], "outcome_unknown");
    assert_eq!(st["retry_allowed"], false);
    assert_eq!(st["rollback_hold"], true);
    assert_eq!(
        st["rollback_hold_reason"],
        "ambiguous_canonical_registration_capture"
    );
    assert!(
        st["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "rollback_hold_ambiguous_canonical_registration_capture")
    );

    let resume_err = resume(&paths.config, true).unwrap_err();
    let (code, _, details) = error_details(&resume_err).unwrap();
    assert_eq!(code, "registration_rollback_hold");
    assert_eq!(details["rollback_hold"], true);
    assert_eq!(
        details["rollback_hold_reason"],
        "ambiguous_canonical_registration_capture"
    );

    let mut retry_opts = options();
    retry_opts.retry_rejected = true;
    let create_err = create(&paths.config, retry_opts, true).await.unwrap_err();
    let (code, _, details) = error_details(&create_err).unwrap();
    assert_eq!(code, "registration_rollback_hold");
    assert_eq!(details["rollback_hold"], true);

    assert_eq!(fs::read(paths.capture(1)).unwrap(), canonical_bytes);
    assert!(!paths.intent(2).exists());
    assert!(!paths.pending_capture(1).exists());
}

#[tokio::test]
async fn registration_challenge_failover_pins_register_to_challenge_origin_and_rejects_origins_filename()
 {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    // Reject `.origins.toml` as a registration config path.
    assert!(Paths::new(&dir.path().join("config.toml.origins.toml")).is_err());

    // Primary returns 502 Bad Gateway (no Retry-After); mirror serves challenge AND receives pinned POST /register.
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_url = format!("http://{}", primary.local_addr().unwrap());
    let mirror_url = format!("http://{}", mirror.local_addr().unwrap());

    let primary_hits = Arc::new(AtomicUsize::new(0));
    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&primary_hits);
    let p_task = tokio::spawn(async move {
        let (mut sock, _) = primary.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).await;
        ph.fetch_add(1, Ordering::SeqCst);
        sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway")
            .await
            .unwrap();
        // Primary must NOT receive the POST /register after challenge succeeded on mirror.
        let extra = tokio::time::timeout(Duration::from_millis(250), primary.accept()).await;
        assert!(
            extra.is_err(),
            "primary must not receive POST after mirror issued challenge"
        );
    });

    let mh = Arc::clone(&mirror_hits);
    let m_task = tokio::spawn(async move {
        let expires = now().unwrap() + 120;
        let pow_body = serde_json::to_vec(&json!({
            "challenge": "mirror-challenge-1",
            "bits": 1,
            "expires_ts": expires,
            "algo": "fixture-sha256-bits"
        }))
        .unwrap();
        let (mut s1, _) = mirror.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s1.read(&mut buf).await;
        mh.fetch_add(1, Ordering::SeqCst);
        s1.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                pow_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s1.write_all(&pow_body).await.unwrap();

        let (mut s2, _) = mirror.accept().await.unwrap();
        let mut req_bytes = Vec::new();
        while !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s2.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req_bytes.extend_from_slice(&buf[..n]);
        }
        let header_end = req_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head_str = String::from_utf8_lossy(&req_bytes[..header_end]).to_string();
        assert!(head_str.starts_with("POST "));
        let content_len = head_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while req_bytes.len() < header_end + content_len {
            let n = s2.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req_bytes.extend_from_slice(&buf[..n]);
        }
        mh.fetch_add(1, Ordering::SeqCst);
        let addr = format!("poa1{}", "1".repeat(32));
        let reg_body = serde_json::to_vec(&json!({
            "ok": true,
            "address": addr,
            "api_key": "pk_mirror_registered_key_123456"
        }))
        .unwrap();
        s2.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reg_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s2.write_all(&reg_body).await.unwrap();
        let _ = s2.shutdown().await;
    });

    let cfg_path = dir.path().join("acct").join("config.toml");
    let mut opts = options();
    opts.base_url = primary_url.clone();
    opts.trusted_origins = vec![primary_url.clone(), mirror_url.clone()];
    opts.fallback_origins = vec![mirror_url];
    opts.connect_timeout_seconds = Some(2);
    opts.read_attempt_seconds = Some(3);

    let out = create(&cfg_path, opts, true).await.unwrap();
    assert_eq!(out["created"], true);
    assert_eq!(out["base_url"], primary_url);
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(mirror_hits.load(Ordering::SeqCst), 2);
    p_task.await.unwrap();
    m_task.await.unwrap();
}

#[tokio::test]
async fn registration_challenge_does_not_failover_on_retry_after_503() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_url = format!("http://{}", primary.local_addr().unwrap());
    let mirror_url = format!("http://{}", mirror.local_addr().unwrap());
    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let mh = Arc::clone(&mirror_hits);

    let p_task = tokio::spawn(async move {
        let (mut sock, _) = primary.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).await;
        sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 45\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let m_task = tokio::spawn(async move {
        if let Ok(Ok((mut s, _))) =
            tokio::time::timeout(Duration::from_millis(250), mirror.accept()).await
        {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            mh.fetch_add(1, Ordering::SeqCst);
        }
    });

    let cfg_path = dir.path().join("acct").join("config.toml");
    let mut opts = options();
    opts.base_url = primary_url.clone();
    opts.trusted_origins = vec![primary_url, mirror_url.clone()];
    opts.fallback_origins = vec![mirror_url];

    let err = create(&cfg_path, opts, true).await.unwrap_err();
    let (code, _, details) = error_details(&err).unwrap();
    assert_eq!(code, "registration_challenge_unavailable");
    assert_eq!(details["http_status"], 503);
    assert_eq!(details["retry_after_seconds"], 45);
    p_task.await.unwrap();
    m_task.await.unwrap();
    assert_eq!(mirror_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn registration_challenge_preserves_restriction_headers_on_slow_and_stalled_bodies() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Case 1: Slow body exceeding `read_attempt_seconds` (1s) but finishing within `http_seconds` (5s).
    {
        let dir = tempfile::tempdir().unwrap();
        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_url = format!("http://{}", primary.local_addr().unwrap());
        let mirror_url = format!("http://{}", mirror.local_addr().unwrap());
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let p_task = tokio::spawn(async move {
            let (mut sock, _) = primary.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 45\r\nContent-Length: 32\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1600)).await;
            let _ = sock
                .write_all(b"{\"error\":\"service_unavailable!\"}")
                .await;
            let _ = sock.shutdown().await;
        });
        let m_task = tokio::spawn(async move {
            tokio::select! {
                res = mirror.accept() => {
                    if let Ok((mut s, _)) = res {
                        let mut buf = [0u8; 256];
                        let _ = s.read(&mut buf).await;
                        mh.fetch_add(1, Ordering::SeqCst);
                    }
                }
                _ = &mut stop_rx => {}
            }
        });

        let cfg_path = dir.path().join("acct").join("config.toml");
        let mut opts = options();
        opts.base_url = primary_url.clone();
        opts.trusted_origins = vec![primary_url, mirror_url.clone()];
        opts.fallback_origins = vec![mirror_url];
        opts.read_attempt_seconds = Some(1);
        opts.http_seconds = 5;

        let err = create(&cfg_path, opts, true).await.unwrap_err();
        let _ = stop_tx.send(());
        let (code, _, details) = error_details(&err).unwrap();
        assert_eq!(code, "registration_challenge_unavailable");
        assert_eq!(details["http_status"], 503);
        assert_eq!(details["retry_after_seconds"], 45);
        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 0);
    }

    // Case 2: Slow body stalling past overall `http_seconds` (2s) after restriction headers arrived.
    {
        let dir = tempfile::tempdir().unwrap();
        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_url = format!("http://{}", primary.local_addr().unwrap());
        let mirror_url = format!("http://{}", mirror.local_addr().unwrap());
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mirror_hits);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (p_stop_tx, mut p_stop_rx) = tokio::sync::oneshot::channel::<()>();

        let p_task = tokio::spawn(async move {
            let (mut sock, _) = primary.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 32\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(4)) => {}
                _ = &mut p_stop_rx => {}
            }
        });
        let m_task = tokio::spawn(async move {
            tokio::select! {
                res = mirror.accept() => {
                    if let Ok((mut s, _)) = res {
                        let mut buf = [0u8; 256];
                        let _ = s.read(&mut buf).await;
                        mh.fetch_add(1, Ordering::SeqCst);
                    }
                }
                _ = &mut stop_rx => {}
            }
        });

        let cfg_path = dir.path().join("acct").join("config.toml");
        let mut opts = options();
        opts.base_url = primary_url.clone();
        opts.trusted_origins = vec![primary_url, mirror_url.clone()];
        opts.fallback_origins = vec![mirror_url];
        opts.read_attempt_seconds = Some(1);
        opts.http_seconds = 2;

        let err = create(&cfg_path, opts, true).await.unwrap_err();
        let _ = stop_tx.send(());
        let _ = p_stop_tx.send(());
        let (code, _, details) = error_details(&err).unwrap();
        assert_eq!(code, "registration_challenge_unavailable");
        assert_eq!(details["http_status"], 429);
        assert_eq!(details["retry_after_seconds"], 45);
        p_task.await.unwrap();
        m_task.await.unwrap();
        assert_eq!(mirror_hits.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn registration_default_mirror_preserves_n_minus_1_retained_binding_and_keeps_explicit_conflicts()
 {
    let shipped = NetworkConfig::default();
    let make_minepoa_opts = |default_minepoa_mirror: bool, retry_rejected: bool| CreateOptions {
        label: "retained-node".into(),
        chain: shipped.chain.clone(),
        base_url: shipped.base_url.clone(),
        invited_by: None,
        pow_seconds: 30,
        http_seconds: 30,
        max_pow_bits: 24,
        max_pow_hashes: 67_108_864,
        expected_pow_algo: Some("fixture-sha256-bits".into()),
        retry_rejected,
        api: shipped.api.clone(),
        trusted_origins: shipped.trusted_origins.clone(),
        fallback_origins: Vec::new(),
        default_minepoa_mirror,
        emit_failover_notice: false,
        connect_timeout_seconds: None,
        read_attempt_seconds: None,
        portable_root: false,
    };

    // 1. Fresh MinePOA registration applies the new dual-origin default.
    let fresh_root = private_root();
    let fresh_cfg = fresh_root.path().join("config.toml");
    let fresh_plan = create(&fresh_cfg, make_minepoa_opts(true, false), false)
        .await
        .unwrap();
    assert_eq!(
        fresh_plan["trusted_origins"],
        json!([
            crate::net::MINEPOA_PRIMARY_ORIGIN,
            crate::net::MINEPOA_MIRROR_ORIGIN,
        ])
    );
    assert_eq!(
        fresh_plan["fallback_origins"],
        json!([crate::net::MINEPOA_MIRROR_ORIGIN])
    );

    // 2. N-1 retained rejected registration (primary-only trust) preserves single-origin binding
    //    under default candidate options, while explicit conflicting --network-config still rejects.
    let n1_root = private_root();
    let n1_paths = Paths::new(&n1_root.path().join("config.toml")).unwrap();
    let n1_opts = make_minepoa_opts(false, false);
    let n1_binding = binding(
        &n1_paths,
        &n1_opts,
        crate::config::default_state_dir_for_config(&n1_paths.config),
    )
    .unwrap();
    let n1_intent = Intent {
        schema: 1,
        attempt: 1,
        created_at: now().unwrap(),
        binding: n1_binding,
        challenge: "n1-challenge".into(),
        nonce: "1".into(),
        bits: 3,
        expires_ts: now().unwrap() + 120,
        algo: "fixture-sha256-bits".into(),
    };
    let n1_intent_hash = digest(&serde_json::to_vec(&n1_intent).unwrap());
    let n1_body = serde_json::to_vec(&json!({"ok":false,"retry_after_seconds":3600})).unwrap();
    let n1_capture = Capture {
        schema: 1,
        intent_sha256: n1_intent_hash.clone(),
        status: 429,
        received_at: now().unwrap(),
        retry_after_seconds: Some(3600),
        retry_after_invalid: false,
        body_sha256: digest(&n1_body),
        body_len: n1_body.len(),
        body: n1_body,
        complete: true,
    };
    let n1_saved = Saved {
        intent: n1_intent,
        intent_hash: n1_intent_hash,
        capture: Some(n1_capture),
        capture_staged: false,
    };
    write_saved(&n1_paths, &n1_saved);

    // Plan preserves single-origin binding with no fallback.
    let plan = create(&n1_paths.config, make_minepoa_opts(true, true), false)
        .await
        .unwrap();
    assert_eq!(
        plan["trusted_origins"],
        json!([crate::net::MINEPOA_PRIMARY_ORIGIN])
    );
    assert_eq!(plan["fallback_origins"], json!([]));

    // Confirmed call without --retry-rejected returns retained rejection (no conflict).
    let summary_out = create(&n1_paths.config, make_minepoa_opts(true, false), true)
        .await
        .unwrap();
    assert_eq!(summary_out["stage"], "rejected");

    // Confirmed call with --retry-rejected passes binding equality and reaches the retry floor
    // gate (not registration_conflict), keeping single-origin delivery.
    let floor_err = create(&n1_paths.config, make_minepoa_opts(true, true), true)
        .await
        .unwrap_err();
    assert_eq!(
        error_details(&floor_err).unwrap().0,
        "registration_retry_floor"
    );
    let (resolved_trust, resolved_fb) =
        resolve_effective_origins(&make_minepoa_opts(true, true), Some(&n1_saved));
    assert_eq!(
        resolved_trust,
        vec![crate::net::MINEPOA_PRIMARY_ORIGIN.to_owned()]
    );
    assert!(resolved_fb.is_empty());

    // Explicit conflicting --network-config (dual-origin without default_minepoa_mirror) MUST still conflict.
    let mut explicit_dual = make_minepoa_opts(false, true);
    explicit_dual.trusted_origins = vec![
        crate::net::MINEPOA_PRIMARY_ORIGIN.into(),
        crate::net::MINEPOA_MIRROR_ORIGIN.into(),
    ];
    explicit_dual.fallback_origins = vec![crate::net::MINEPOA_MIRROR_ORIGIN.into()];
    let conflict_err = create(&n1_paths.config, explicit_dual, true)
        .await
        .unwrap_err();
    assert_eq!(
        error_details(&conflict_err).unwrap().0,
        "registration_conflict"
    );

    // 3. Retained N-1 single-origin Created capture succeeds cleanly on confirmed `create` with default mirror enabled.
    let created_root = private_root();
    let created_paths = Paths::new(&created_root.path().join("config.toml")).unwrap();
    let created_binding = binding(
        &created_paths,
        &n1_opts,
        crate::config::default_state_dir_for_config(&created_paths.config),
    )
    .unwrap();
    let created_intent = Intent {
        schema: 1,
        attempt: 1,
        created_at: now().unwrap(),
        binding: created_binding,
        challenge: "n1-created-challenge".into(),
        nonce: "1".into(),
        bits: 3,
        expires_ts: now().unwrap() + 120,
        algo: "fixture-sha256-bits".into(),
    };
    let created_intent_hash = digest(&serde_json::to_vec(&created_intent).unwrap());
    let created_body = serde_json::to_vec(&json!({
        "ok": true,
        "address": format!("poa1{}", "1".repeat(32)),
        "api_key": "pk_n1_retained_created_key"
    }))
    .unwrap();
    let created_capture = Capture {
        schema: 1,
        intent_sha256: created_intent_hash.clone(),
        status: 200,
        received_at: now().unwrap(),
        retry_after_seconds: None,
        retry_after_invalid: false,
        body_sha256: digest(&created_body),
        body_len: created_body.len(),
        body: created_body,
        complete: true,
    };
    write_saved(
        &created_paths,
        &Saved {
            intent: created_intent,
            intent_hash: created_intent_hash,
            capture: Some(created_capture),
            capture_staged: false,
        },
    );
    let created_out = create(&created_paths.config, make_minepoa_opts(true, false), true)
        .await
        .unwrap();
    assert_eq!(created_out["stage"], "created");
    assert_eq!(
        fs::read(&created_paths.credential).unwrap(),
        b"pk_n1_retained_created_key"
    );

    // 4. Retained dual-origin binding still rejects explicit `--no-mirror` (`default_minepoa_mirror = false`).
    let dual_root = private_root();
    let dual_paths = Paths::new(&dual_root.path().join("config.toml")).unwrap();
    let mut dual_init_opts = make_minepoa_opts(false, false);
    dual_init_opts.trusted_origins = vec![
        crate::net::MINEPOA_PRIMARY_ORIGIN.into(),
        crate::net::MINEPOA_MIRROR_ORIGIN.into(),
    ];
    let dual_binding = binding(
        &dual_paths,
        &dual_init_opts,
        crate::config::default_state_dir_for_config(&dual_paths.config),
    )
    .unwrap();
    let dual_intent = Intent {
        schema: 1,
        attempt: 1,
        created_at: now().unwrap(),
        binding: dual_binding,
        challenge: "dual-origin-challenge".into(),
        nonce: "1".into(),
        bits: 3,
        expires_ts: now().unwrap() + 120,
        algo: "fixture-sha256-bits".into(),
    };
    let dual_intent_hash = digest(&serde_json::to_vec(&dual_intent).unwrap());
    let dual_body = serde_json::to_vec(&json!({"ok":false,"retry_after_seconds":3600})).unwrap();
    let dual_capture = Capture {
        schema: 1,
        intent_sha256: dual_intent_hash.clone(),
        status: 429,
        received_at: now().unwrap(),
        retry_after_seconds: Some(3600),
        retry_after_invalid: false,
        body_sha256: digest(&dual_body),
        body_len: dual_body.len(),
        body: dual_body,
        complete: true,
    };
    write_saved(
        &dual_paths,
        &Saved {
            intent: dual_intent,
            intent_hash: dual_intent_hash,
            capture: Some(dual_capture),
            capture_staged: false,
        },
    );

    // Default mirror options match the dual-origin retained binding.
    let dual_floor = create(&dual_paths.config, make_minepoa_opts(true, true), true)
        .await
        .unwrap_err();
    assert_eq!(
        error_details(&dual_floor).unwrap().0,
        "registration_retry_floor"
    );

    // Explicit `--no-mirror` against dual-origin retained binding MUST still reject.
    let no_mirror_conflict = create(&dual_paths.config, make_minepoa_opts(false, true), true)
        .await
        .unwrap_err();
    assert_eq!(
        error_details(&no_mirror_conflict).unwrap().0,
        "registration_conflict"
    );
}

#[tokio::test]
async fn w5e_r1_portable_root_registration_normalizes_state_and_preserves_root_continuations() {
    let dir = private_root();
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let non_norm_cfg = sub.join("../box/config.toml");
    let mut opts = options();
    opts.portable_root = true;

    // 1. Fresh plan under non-normalized path `sub/../box/config.toml` binds canonical `.../box/state`.
    let paths = Paths::new(&non_norm_cfg).unwrap();
    let plan = prepare_registration_plan(&paths, &opts, None).unwrap();
    let expected_state = paths.parent.join("state");
    assert_eq!(plan.binding.state_dir, expected_state);
    assert!(
        !plan
            .binding
            .state_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    );

    // 2. Both `init_action` and `resume_action` preserve `--root <parent>` for portable bindings.
    let addr = format!("poa1{}", "1".repeat(32));
    let saved = Saved {
        intent: Intent {
            schema: 1,
            attempt: 1,
            created_at: 100,
            binding: plan.binding,
            challenge: "c".into(),
            nonce: "1".into(),
            bits: 3,
            expires_ts: 200,
            algo: "fixture-sha256-bits".into(),
        },
        intent_hash: "a".repeat(64),
        capture: None,
        capture_staged: false,
    };
    let init_act = init_action(&saved, &addr, true);
    assert_eq!(init_act["argv"][1], "--root");
    assert_eq!(init_act["argv"][2], json!(paths.parent));
    assert_eq!(init_act["argv"][3], "init");
    let resume_act = resume_action(&paths, &saved, true);
    assert_eq!(resume_act["argv"][1], "--root");
    assert_eq!(resume_act["argv"][2], json!(paths.parent));
    assert_eq!(resume_act["argv"][3], "identity");
    // Non-portable (`--config`) callers retain `--config` + `--state-dir` even when state_dir is `<parent>/state`.
    let legacy_init_act = init_action(&saved, &addr, false);
    assert_eq!(legacy_init_act["argv"][1], "--config");
    assert!(
        legacy_init_act["argv"]
            .as_array()
            .unwrap()
            .contains(&json!("--state-dir"))
    );
    let legacy_resume_act = resume_action(&paths, &saved, false);
    assert_eq!(legacy_resume_act["argv"][1], "--config");

    // 3. Unconfirmed `identity resume` under portable root checks `<root>/state` for existing journals.
    let box_dir = dir.path().join("existing-box");
    let box_state = box_dir.join("state");
    fs::create_dir_all(&box_state).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&box_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(box_state.join("state.sqlite3"), b"sqlite-placeholder").unwrap();
    let box_cfg = box_dir.join("config.toml");
    let status_err = status_with_portable_root(&box_cfg, true).unwrap_err();
    assert_eq!(
        error_details(&status_err).unwrap().2,
        json!({"cause":"existing_install_without_attempt"})
    );
    assert_eq!(
        error_details(&status_err).unwrap().0,
        "registration_conflict"
    );
    let resume_err = resume_with_guard_and_root(&box_cfg, false, true, None).unwrap_err();
    assert_eq!(
        error_details(&resume_err).unwrap().0,
        "registration_conflict"
    );
}

#[tokio::test]
async fn registration_challenge_does_not_failover_on_destination_policy_refusal() {
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let secondary_hits = Arc::new(AtomicUsize::new(0));
    let secondary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secondary_addr = secondary_listener.local_addr().unwrap();
    let hits_clone = Arc::clone(&secondary_hits);
    let _server = tokio::spawn(async move {
        if let Ok((_stream, _)) = secondary_listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    struct PrimaryPoisonedResolver {
        secondary: std::net::SocketAddr,
    }
    impl Resolve for PrimaryPoisonedResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let host = name.as_str().to_owned();
            let secondary = self.secondary;
            Box::pin(async move {
                let addrs = if host.eq_ignore_ascii_case("minepoa.com") {
                    crate::net::filter_resolved_addrs(
                        &host,
                        crate::net::DnsPinMode::OfficialHostsOnly,
                        vec!["127.0.0.1:443".parse().unwrap()],
                    )
                    .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?
                } else {
                    vec![secondary]
                };
                Ok(Box::new(addrs.into_iter()) as Addrs)
            })
        }
    }

    crate::net::ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .dns_resolver(Arc::new(PrimaryPoisonedResolver {
            secondary: secondary_addr,
        }))
        .build()
        .unwrap();
    let urls = vec![
        reqwest::Url::parse("https://minepoa.com/api/join/pow").unwrap(),
        reqwest::Url::parse(&format!(
            "http://secondary.test:{}/api/join/pow",
            secondary_addr.port()
        ))
        .unwrap(),
    ];
    let err = fetch_registration_challenge(
        &client,
        &urls,
        Duration::from_secs(5),
        Duration::from_secs(2),
    )
    .await
    .err()
    .expect("primary destination-policy refusal must fail closed without mirror failover");
    assert_eq!(
        error_details(&err).unwrap().0,
        "registration_challenge_unavailable"
    );
    assert_eq!(
        secondary_hits.load(Ordering::SeqCst),
        0,
        "registration must not advance to secondary origin after DestinationPolicyError"
    );
}
