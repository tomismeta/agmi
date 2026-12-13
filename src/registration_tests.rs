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
        summary(&paths, &loaded, classify(&loaded), false, None).unwrap()["stage"],
        "response_captured"
    );
    assert!(!paths.credential.exists());
    let output = summary(&paths, &loaded, classify(&loaded), true, None).unwrap();
    assert_eq!(output["stage"], "created");
    assert!(!output.to_string().contains("pk_registration_fixture"));
    assert_eq!(
        fs::read(&paths.credential).unwrap(),
        b"pk_registration_fixture"
    );
    assert_eq!(
        summary(&paths, &loaded, classify(&loaded), true, None).unwrap(),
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
    let state = root.join("agmi");
    fs::create_dir(&state).unwrap();
    fs::create_dir(state.join("releases")).unwrap();
    fs::create_dir(state.join("update-advisory")).unwrap();
    publish(&state.join("releases/retained"), b"immutable release").unwrap();
    ensure_no_journal(&state).unwrap();
    for name in ["state.sqlite3", "state.sqlite3-wal", "state.sqlite3-shm"] {
        let artifact = state.join(name);
        publish(&artifact, b"existing authority").unwrap();
        assert!(ensure_no_journal(&state).is_err());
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
        assert!(ensure_no_journal(&state).is_err());
        fs::remove_file(state.join("state.sqlite3-wal")).unwrap();
        symlink(&state, root.join("state-alias")).unwrap();
        assert!(ensure_no_journal(&root.join("state-alias")).is_err());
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
