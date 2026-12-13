use super::*;

fn catalog_entry(
    provider: &str,
    id: &str,
    kind: Option<&str>,
    reasoning: Option<bool>,
    efforts: Option<&[&str]>,
    max_tokens: Option<u64>,
) -> Value {
    json!({
        "provider": provider,
        "id": id,
        "kind": kind,
        "reasoning": reasoning,
        "thinking": efforts.map(|e| json!({"efforts": e})),
        "maxTokens": max_tokens,
    })
}

fn verify_message(
    body: &Value,
    (provider, model_id, invocation_id, reasoning): (&str, &str, &str, &str),
    reported: &mut NativeReportedEvidence,
) -> Result<String> {
    ReceivedTerminal {
        body: body.clone(),
        provider: provider.into(),
        model_id: model_id.into(),
        invocation_id: invocation_id.into(),
        reasoning: reasoning.into(),
    }
    .verify_message(reported)
}

fn base_message(content: Value) -> Value {
    json!({
        "message": {
            "role": "assistant",
            "provider": "opencode-go",
            "model": "glm-5.3",
            "stopReason": "stop",
            "content": content,
        }
    })
}

#[test]
fn catalog_qualification_checks_uniqueness_kind_and_reasoning() {
    let models = vec![
        catalog_entry(
            "google",
            "gemini-2.5-flash",
            None,
            Some(true),
            Some(&["low", "medium", "high"]),
            Some(8192),
        ),
        catalog_entry(
            "google",
            "gemini-2.5-flash-image",
            Some("image"),
            Some(false),
            None,
            None,
        ),
        catalog_entry("custom", "dup", Some("chat"), Some(false), None, None),
        catalog_entry("custom", "dup", Some("chat"), Some(false), None, None),
        catalog_entry(
            "openrouter",
            "z-ai/glm-5.3",
            Some("chat"),
            Some(true),
            Some(&["low", "high"]),
            Some(16384),
        ),
    ];

    assert_eq!(
        qualify_catalog_model(&models, "google", "gemini-2.5-flash", "off").unwrap(),
        8192
    );
    // OpenRouter dynamic routing suffixes resolve against the base catalog model;
    // unknown suffixes on an authenticated base model report unsupported (not missing auth).
    assert_eq!(
        qualify_catalog_model(&models, "openrouter", "z-ai/glm-5.3:nitro", "high").unwrap(),
        16384
    );
    assert_eq!(
        qualify_catalog_model(&models, "openrouter", "z-ai/glm-5.3:floor", "off").unwrap(),
        16384
    );
    assert_eq!(
        qualify_catalog_model(&models, "openrouter", "z-ai/glm-5.3:exacto", "low").unwrap(),
        16384
    );
    let bogus_variant =
        qualify_catalog_model(&models, "openrouter", "z-ai/glm-5.3:bogus", "off").unwrap_err();
    assert_eq!(failure_code(&bogus_variant), "native_api_unsupported");
    assert!(!execution_may_have_started(&bogus_variant));
    assert_eq!(
        qualify_catalog_model(&models, "google", "gemini-2.5-flash", "high").unwrap(),
        8192
    );
    let err = qualify_catalog_model(&models, "google", "gemini-2.5-flash", "max").unwrap_err();
    assert_eq!(failure_code(&err), "native_api_unsupported");
    assert!(!execution_may_have_started(&err));
    let err =
        qualify_catalog_model(&models, "google", "gemini-2.5-flash-image", "off").unwrap_err();
    assert_eq!(failure_code(&err), "native_api_unsupported");
    assert!(!execution_may_have_started(&err));
    let err = qualify_catalog_model(&models, "google", "missing", "off").unwrap_err();
    assert_eq!(failure_code(&err), "native_api_unsupported");
    assert!(!execution_may_have_started(&err));
    let err =
        qualify_catalog_model(&models, "openrouter", "missing/model:nitro", "off").unwrap_err();
    assert_eq!(failure_code(&err), "native_api_unsupported");
    assert!(!execution_may_have_started(&err));
    let err = qualify_catalog_model(&models, "unauthenticated", "missing", "off").unwrap_err();
    assert_eq!(failure_code(&err), "native_auth_unavailable");
    assert!(!execution_may_have_started(&err));
    let err = qualify_catalog_model(&models, "custom", "dup", "off").unwrap_err();
    assert_eq!(failure_code(&err), "native_api_unsupported");
    assert!(!execution_may_have_started(&err));
}

#[test]
fn verifies_honest_provenance_and_upstream_fields() {
    let mut body = base_message(json!([{"type": "text", "text": "{\"answer\":\"ok\"}"}]));
    body["message"]["upstreamProvider"] = json!("upstream-prov");
    body["message"]["upstreamModel"] = json!("claude-sonnet-4-5");
    let mut reported = NativeReportedEvidence::default();
    let output = verify_message(
        &body,
        ("opencode-go", "glm-5.3", "inv-1", "high"),
        &mut reported,
    )
    .unwrap();
    assert_eq!(output, "{\"answer\":\"ok\"}");
    assert_eq!(reported.provider.as_ref().unwrap().value, "opencode-go");
    assert_eq!(
        reported.provider.as_ref().unwrap().source,
        EvidenceSource::AdapterContract
    );
    assert!(reported.model.is_none());
    assert_eq!(
        reported.winner_provider.as_ref().unwrap().value,
        "upstream-prov"
    );
    assert_eq!(
        reported.winner_provider.as_ref().unwrap().source,
        EvidenceSource::NativeEnvelope
    );
    assert_eq!(
        reported.winner_model.as_ref().unwrap().value,
        "claude-sonnet-4-5"
    );
    assert_eq!(reported.run_id.as_ref().unwrap().value, "inv-1");
    assert_eq!(reported.reasoning_effort.as_ref().unwrap().value, "high");

    let mut wrong = base_message(json!([{"type": "text", "text": "x"}]));
    wrong["message"]["provider"] = json!("fallback-provider");
    let mut mismatch_rep = NativeReportedEvidence::default();
    let err = verify_message(
        &wrong,
        ("opencode-go", "glm-5.3", "inv-2", "high"),
        &mut mismatch_rep,
    )
    .unwrap_err();
    assert_eq!(failure_code(&err), "native_provenance_mismatch");
    assert_eq!(
        mismatch_rep.provider.as_ref().unwrap().value,
        "fallback-provider"
    );
    assert_eq!(
        mismatch_rep.provider.as_ref().unwrap().source,
        EvidenceSource::NativeEnvelope
    );

    let mut bad_upstream = base_message(json!([{"type": "text", "text": "x"}]));
    bad_upstream["message"]["upstreamModel"] = json!("bad model with spaces!");
    let err = verify_message(
        &bad_upstream,
        ("opencode-go", "glm-5.3", "inv-3", "high"),
        &mut Default::default(),
    )
    .unwrap_err();
    assert_eq!(failure_code(&err), "native_envelope_invalid");
}

#[test]
fn enforces_phase_and_content_variant_rules() {
    let sig = |id: &str, phase: &str| {
        serde_json::to_string(&json!({"v": 1, "id": id, "phase": phase})).unwrap()
    };
    let good = base_message(json!([
        {"type": "thinking", "thinking": "scratchpad"},
        {"type": "redactedThinking", "data": "opaque-encrypted-blob"},
        {"type": "text", "text": "let me think", "textSignature": sig("m1", "commentary")},
        {"type": "text", "text": "{\"ans", "textSignature": sig("m2", "final_answer")},
        {"type": "text", "text": "wer\":\"ok\"}", "textSignature": sig("m2", "final_answer")},
    ]));
    let output = verify_message(
        &good,
        ("opencode-go", "glm-5.3", "inv-1", "high"),
        &mut Default::default(),
    )
    .unwrap();
    assert_eq!(output, "{\"answer\":\"ok\"}");

    let commentary_only = base_message(json!([
        {"type": "text", "text": "still thinking", "textSignature": sig("m1", "commentary")},
    ]));
    assert_eq!(
        failure_code(
            &verify_message(
                &commentary_only,
                ("opencode-go", "glm-5.3", "inv-2", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_envelope_invalid"
    );

    let mixed = base_message(json!([
        {"type": "text", "text": "stray"},
        {"type": "text", "text": "final", "textSignature": sig("m1", "final_answer")},
    ]));
    assert_eq!(
        failure_code(
            &verify_message(
                &mixed,
                ("opencode-go", "glm-5.3", "inv-3", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_envelope_invalid"
    );

    let missing_data = base_message(json!([
        {"type": "redactedThinking"},
        {"type": "text", "text": "ok"},
    ]));
    assert_eq!(
        failure_code(
            &verify_message(
                &missing_data,
                ("opencode-go", "glm-5.3", "inv-4", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_envelope_invalid"
    );
    let huge_redacted = base_message(json!([
        {"type": "redactedThinking", "data": "x".repeat(MAX_OUTPUT + 1)},
        {"type": "text", "text": "ok"},
    ]));
    assert_eq!(
        failure_code(
            &verify_message(
                &huge_redacted,
                ("opencode-go", "glm-5.3", "inv-5", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_output_limit"
    );

    let tool_call = base_message(json!([{"type": "toolCall", "name": "bash"}]));
    assert_eq!(
        failure_code(
            &verify_message(
                &tool_call,
                ("opencode-go", "glm-5.3", "inv-6", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_api_unsupported"
    );
    let mut pause_turn = base_message(json!([{"type": "text", "text": "ok"}]));
    pause_turn["message"]["stopDetails"] = json!({"type": "pause_turn"});
    assert_eq!(
        failure_code(
            &verify_message(
                &pause_turn,
                ("opencode-go", "glm-5.3", "inv-7", "high"),
                &mut Default::default(),
            )
            .unwrap_err()
        ),
        "native_envelope_invalid"
    );
}

#[test]
fn missing_configured_env_fails_closed_before_launch() {
    let dir = tempfile::tempdir().unwrap();
    let route = OmpConfig {
        env: vec!["AGMI_DEFINITELY_MISSING_TEST_BROKER_VAR".into()],
        ..Default::default()
    };
    let err = spawn(Path::new("/bin/true"), dir.path(), &route)
        .err()
        .unwrap();
    assert_eq!(failure_code(&err), "invalid_solver_setup");
    assert!(!execution_may_have_started(&err));
}

#[cfg(unix)]
#[test]
fn broker_account_pool_file_stages_exact_0400_copy_and_rejects_unsafe_inputs() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let fresh_scratch = || {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        scratch
    };

    let good = dir.path().join("pool.json");
    let payload = br#"{"openai-codex":["acct-1"]}"#;
    std::fs::write(&good, payload).unwrap();
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
    let good_scratch = fresh_scratch();
    let staged = stage_broker_pool_file(good.as_os_str(), good_scratch.path()).unwrap();
    assert_eq!(staged, good_scratch.path().join("omp-account-pool.json"));
    assert_eq!(std::fs::read(&staged).unwrap(), payload);
    assert_eq!(
        std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
        0o400
    );

    let assert_rejected = |path: &Path| {
        let scratch = fresh_scratch();
        assert!(
            stage_broker_pool_file(path.as_os_str(), scratch.path()).is_err(),
            "expected broker pool rejection for {}",
            path.display()
        );
        assert!(
            !scratch.path().join("omp-account-pool.json").exists(),
            "rejected broker pool must not create scratch copy"
        );
    };

    // World/group-readable 0o644 must fail closed (strictly private 0o077 == 0).
    let world_readable = dir.path().join("pool-644.json");
    std::fs::write(&world_readable, payload).unwrap();
    std::fs::set_permissions(&world_readable, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_rejected(&world_readable);

    // Trailing-space pathname (which omp trims!) must be rejected before open.
    let spaced = dir.path().join("pool.json ");
    std::fs::write(&spaced, br#"{"openai-codex":["acct-2"]}"#).unwrap();
    std::fs::set_permissions(&spaced, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_rejected(&spaced);

    // Non-object JSON, oversized (>256 KiB), symlink, and writerless FIFO must all fail closed.
    let array_json = dir.path().join("array.json");
    std::fs::write(&array_json, r#"["acct-1"]"#).unwrap();
    std::fs::set_permissions(&array_json, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_rejected(&array_json);

    let huge = dir.path().join("huge.json");
    std::fs::write(&huge, format!("{{\"k\":\"{}\"}}", "x".repeat(256 * 1024))).unwrap();
    std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_rejected(&huge);

    let symlink = dir.path().join("pool-link.json");
    std::os::unix::fs::symlink(&good, &symlink).unwrap();
    assert_rejected(&symlink);

    let fifo = dir.path().join("pool.fifo");
    crate::os::files::mkfifo(&fifo, 0o600).unwrap();
    assert_rejected(&fifo);
}

#[tokio::test]
async fn stderr_overflow_latches_deterministically_before_accepting_200() {
    let flag = Arc::new(AtomicU8::new(STDERR_OK));
    let overflow = vec![b'E'; 256 * 1024 + 1];
    let err = drain_stderr(overflow.as_slice(), Arc::clone(&flag))
        .await
        .unwrap_err();
    assert_eq!(failure_code(&err), "native_output_limit");
    assert_eq!(flag.load(Ordering::Acquire), STDERR_OUTPUT_LIMIT);
}

#[test]
fn unverified_thinking_dialect_is_refused_when_reasoning_enabled_and_allowed_when_off() {
    let models = vec![json!({
        "provider": "custom-openai",
        "id": "unverified-r",
        "api": "openai-completions",
        "reasoning": true,
        "maxTokens": 1024,
        "thinking": {
            "mode": "effort",
            "efforts": ["low", "medium", "high"],
            "dialectUnverified": true
        }
    })];
    let err = qualify_catalog_model(&models, "custom-openai", "unverified-r", "high").unwrap_err();
    assert_eq!(failure_code(&err), API_UNSUPPORTED);
    assert!(qualify_catalog_model(&models, "custom-openai", "unverified-r", "off").is_ok());
}

#[test]
fn omp_records_valid_usage_even_when_optional_upstream_metadata_is_malformed() {
    let resp = ReceivedTerminal {
        body: json!({
            "message": {
                "role": "assistant",
                "provider": "opencode-go",
                "model": "deepseek-v4.1-flash",
                "upstreamModel": 7,
                "usage": {"input": 9, "output": 4},
                "stopReason": "stop",
                "content": [{"type": "text", "text": "{}"}]
            }
        }),
        provider: "opencode-go".into(),
        model_id: "deepseek-v4.1-flash".into(),
        reasoning: "high".into(),
        invocation_id: "inv-omp-usage".into(),
    };
    let mut reported = NativeReportedEvidence::default();
    let err = resp.verify_message(&mut reported).unwrap_err();
    assert_eq!(failure_code(&err), INVALID_ENVELOPE);
    assert_eq!(
        reported.usage.as_ref().and_then(|u| u.input_tokens),
        Some(9)
    );
    assert_eq!(
        reported.usage.as_ref().and_then(|u| u.output_tokens),
        Some(4)
    );
}

#[test]
fn parse_phase_rejects_duplicate_keys_and_trailing_data_in_text_signature() {
    let valid = json!(r#"{"v":1,"id":"msg-1","phase":"final_answer"}"#);
    assert_eq!(
        parse_phase(Some(&valid)).unwrap(),
        Some(("msg-1".into(), "final_answer".into()))
    );
    let spaced = json!(r#"  {"v":1,"id":"msg-2","phase":"final_answer"}"#);
    assert_eq!(
        parse_phase(Some(&spaced)).unwrap(),
        Some(("msg-2".into(), "final_answer".into()))
    );
    let opaque = json!("opaque-non-json-signature");
    assert_eq!(parse_phase(Some(&opaque)).unwrap(), None);
    for malformed in [
        json!(r#"{"v":1,"id":"a","id":"b","phase":"final_answer"}"#),
        json!(r#"{"v":1,"id":"a","\u0069d":"b","phase":"final_answer"}"#),
        json!(r#"{"v":1,"id":"a","phase":"final_answer"} trailing"#),
        json!(r#" {"v":1,"id":"a","phase":"commentary","phase":"final_answer"}"#),
    ] {
        let err = parse_phase(Some(&malformed)).unwrap_err();
        assert_eq!(failure_code(&err), INVALID_ENVELOPE);
        assert!(execution_may_have_started(&err));
    }
}
