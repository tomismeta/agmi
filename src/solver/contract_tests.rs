use super::*;

#[test]
fn historical_selection_identity_survives_launch_recipe_round_trip() {
    let recorded = r#"{"harness":"openclaw","provider":"openai","model":"fixture","reasoning_effort":"high","native_route":"/native/fixture","hermes_api_url":"https://example.invalid"}"#;
    let selection: ModelSelection = serde_json::from_str(recorded).unwrap();
    let reconstructed = ModelSelection::new(&selection.config()).unwrap();
    assert_eq!(serde_json::to_string(&reconstructed).unwrap(), recorded);
}

#[test]
fn omp_selection_and_config_share_route_grammar_and_effort_vocabulary() {
    let mut config = crate::config::Config::default();
    let route = &mut config.capabilities.answer.model;
    route.harness = Harness::Omp;
    route.executable = "omp".into();
    route.model = "openrouter/z-ai/glm-5.3:nitro".into();
    for effort in ["off", "minimal", "low", "medium", "high", "xhigh", "max"] {
        config.capabilities.answer.model.reasoning = effort.into();
        config.validate().unwrap();
        let selected = ModelSelection::new(&config.capabilities.answer.model).unwrap();
        assert_eq!(selected.provider(), "openrouter");
        assert_eq!(selected.model(), "z-ai/glm-5.3:nitro");
        assert_eq!(selected.reasoning_effort(), effort);
        assert_eq!(ModelSelection::new(&selected.config()).unwrap(), selected);
    }
    for (model, effort) in [
        ("glm-5.3", "max"),
        ("/glm-5.3", "max"),
        ("fixture/", "max"),
        ("fixture//glm-5.3", "max"),
        ("fixture/namespace/model/", "max"),
        ("fixture:alternate/glm-5.3", "max"),
        ("fixture/glm 5.3", "max"),
        ("fixture/glm-5.3?token=private-canary", "max"),
        ("fixture/glm-5.3", "ultra"),
        ("fixture/glm-5.3", "MAX"),
    ] {
        config.capabilities.answer.model.model = model.into();
        config.capabilities.answer.model.reasoning = effort.into();
        assert!(config.validate().is_err());
        let error = ModelSelection::new(&config.capabilities.answer.model).unwrap_err();
        assert_eq!(
            NativeReasonCode::from_error(&error),
            NativeReasonCode::InvalidSolverSetup
        );
        assert!(!format!("{error:?}").contains("private-canary"));
    }
}

#[test]
fn grade_and_stream_failures_map_to_distinct_codes() {
    for (code, expected) in [
        (
            "artifact_json_invalid",
            NativeReasonCode::ArtifactJsonInvalid,
        ),
        (
            "artifact_grade_invalid",
            NativeReasonCode::ArtifactGradeInvalid,
        ),
        ("answer_too_short", NativeReasonCode::AnswerTooShort),
        ("answer_too_long", NativeReasonCode::AnswerTooLong),
        (
            "answer_missing_required_word",
            NativeReasonCode::AnswerMissingRequiredWord,
        ),
        (
            "answer_duplicate_history",
            NativeReasonCode::AnswerDuplicateHistory,
        ),
        ("native_stream_failed", NativeReasonCode::NativeStreamFailed),
        (
            "native_process_failed",
            NativeReasonCode::NativeProcessFailed,
        ),
        (
            "native_envelope_invalid",
            NativeReasonCode::NativeEnvelopeInvalid,
        ),
    ] {
        let error = anyhow::Error::new(NativeFailure(code));
        assert_eq!(NativeReasonCode::from_error(&error), expected);
        assert_eq!(expected.as_str(), code);
        assert_eq!(
            serde_json::from_str::<NativeReasonCode>(&serde_json::to_string(&expected).unwrap())
                .unwrap(),
            expected
        );
    }
}

#[test]
fn sharpen_and_select_tasks_validate_redact_debug_and_fit_prompt_budgets() {
    let sharpen_req = SharpenRequest {
        id: "sharpen-op-1-slot-2".into(),
        epoch: 42,
        words: vec!["state".into(), "journal".into()],
        min_chars: 10,
        max_chars: 500,
        history: vec!["old history answer with state and journal".into()],
        incumbent_draft: "incumbent-canary state and journal text".into(),
        round: 1,
        rubric: "rubric-canary evaluate precision".into(),
        guidance: "user-canary concise voice".into(),
        core_guidance: "core-canary answer the task".into(),
        sharpen_guidance: "sharpen-canary fix one weakness".into(),
        critique_context: "critique-canary fix triplet wording".into(),
    };
    let sharpen_task = SharpenTask::new(sharpen_req.clone()).unwrap();
    let sharpen_dbg = format!("{sharpen_task:?}");
    for secret in [
        "incumbent-canary",
        "rubric-canary",
        "user-canary",
        "core-canary",
        "sharpen-canary",
        "critique-canary",
    ] {
        assert!(!sharpen_dbg.contains(secret), "leaked {secret}");
    }
    assert_eq!(sharpen_task.request().id, "sharpen-op-1-slot-2");
    let native_sharpen = NativeRequest::Sharpen(sharpen_task);
    assert!(native_sharpen.digest().unwrap().len() == 64);
    let sharpen_env = native_sharpen.prompt_envelope_for(true).unwrap();
    assert!(sharpen_env.contains("\"kind\":\"sharpen\""));
    assert!(
        sharpen_env.find("\"request\":").unwrap()
            < sharpen_env.find("\"output_requirement\":").unwrap(),
        "output_requirement must serialize after request"
    );

    let mut tight_req = sharpen_req.clone();
    tight_req.critique_context.clear();
    tight_req.history.clear();
    let empty_len = encode_sharpen_request_view(&tight_req, 0)
        .expect("empty-history sharpen request must fit")
        .len();
    let guidance_excluded = (json_size(&tight_req.guidance).unwrap() - 2)
        + (json_size(&tight_req.core_guidance).unwrap() - 2)
        + (json_size(&tight_req.rubric).unwrap() - 2)
        + (json_size(&tight_req.sharpen_guidance).unwrap() - 2);
    let empty_task_len = empty_len.saturating_sub(guidance_excluded);
    let pad_len = MAX_TASK_INPUT
        .saturating_sub(empty_task_len)
        .saturating_sub(260);
    tight_req.history.push("a".repeat(pad_len));
    let tight_base =
        SharpenTask::new(tight_req.clone()).expect("adjusted near-budget sharpen request must fit");
    assert_eq!(tight_base.prompt_history().len(), 1);
    tight_req.critique_context = "x".repeat(1000);
    let fitted = SharpenTask::new(tight_req).expect("optional critique overflow must drop cleanly");
    assert!(fitted.request().critique_context.is_empty());
    assert_eq!(fitted.prompt_history().len(), 1);

    // Rejects identical-to-incumbent as Completed/Invalid (`sharpen_identical_to_incumbent`).
    let identical_out = json!({
        "answer": sharpen_req.incumbent_draft,
        "score": null,
        "reasoning": null
    })
    .to_string();
    let err = validate_sharpen_artifact(&identical_out, &sharpen_req)
        .err()
        .unwrap();
    assert!(completed_artifact_invalid(&err));
    assert_eq!(
        NativeReasonCode::from_error(&err),
        NativeReasonCode::SharpenIdenticalToIncumbent
    );

    // Valid sharpened draft passes.
    let improved_out = json!({
        "answer": "improved state and journal mechanism explanation",
        "score": null,
        "reasoning": null
    })
    .to_string();
    let parsed = validate_sharpen_artifact(&improved_out, &sharpen_req).unwrap();
    assert_eq!(
        parsed.answer.as_deref(),
        Some("improved state and journal mechanism explanation")
    );

    // SelectTask validation + Debug redaction + SelectArtifact strict parsing.
    let select_req = SelectRequest {
        id: "select-op-1-slot-3".into(),
        epoch: 42,
        words: vec!["state".into(), "journal".into()],
        min_chars: 10,
        max_chars: 500,
        history: vec!["history-canary prior epoch answer".into()],
        candidate_a: "cand-a-canary state and journal".into(),
        candidate_b: "cand-b-canary state and journal".into(),
        rubric: "rubric-canary compare blindly".into(),
        guidance: "user-guidance-canary avoid cliches".into(),
        core_guidance: "core-canary instructions".into(),
        select_guidance: "select-canary pairwise".into(),
    };
    let select_task = SelectTask::new(select_req).unwrap();
    let select_dbg = format!("{select_task:?}");
    for secret in [
        "history-canary",
        "cand-a-canary",
        "cand-b-canary",
        "rubric-canary",
        "user-guidance-canary",
        "core-canary",
        "select-canary",
    ] {
        assert!(!select_dbg.contains(secret), "leaked {secret}");
    }
    assert_eq!(select_task.request().id, "select-op-1-slot-3");
    let native_select = NativeRequest::Select(select_task);
    let select_env = native_select.prompt_envelope_for(true).unwrap();
    assert!(select_env.contains("\"kind\":\"select\""));
    assert!(select_env.contains("history-canary prior epoch answer"));
    assert!(select_env.contains("user-guidance-canary avoid cliches"));
    assert!(
        select_env.find("\"request\":").unwrap()
            < select_env.find("\"output_requirement\":").unwrap(),
        "output_requirement must serialize after request"
    );
    assert!(
        !native_select
            .prompt_envelope_for(false)
            .unwrap()
            .contains("\"output_requirement\":")
    );

    let valid_select = json!({
        "choice": "B",
        "reason_code": "stronger_mechanism",
        "grade_a": 2,
        "grade_b": 3,
        "preserves_rules_a": true,
        "preserves_rules_b": true,
        "rationale": "Candidate B explains the concrete causal mechanism clearly."
    })
    .to_string();
    let sel = validate_select_artifact(&valid_select).unwrap();
    assert_eq!(sel.choice, crate::answerloop::SelectChoice::B);
    assert_eq!(
        sel.reason_code,
        crate::answerloop::SelectReasonCode::StrongerMechanism
    );
    assert_eq!((sel.grade_a, sel.grade_b), (2, 3));
    assert!(sel.preserves_rules_a && sel.preserves_rules_b);

    // High #2: Eligibility-first verdicts — grade-2 compliant draft beats grade-3 rule violation,
    // and two rule-violating drafts legally tie even with differing numeric grades.
    for legal in [
        r#"{"choice":"B","reason_code":"better_constraint_fit","grade_a":3,"grade_b":2,"preserves_rules_a":false,"preserves_rules_b":true,"rationale":"Candidate A violates hard rules; B complies."}"#,
        r#"{"choice":"A","reason_code":"better_constraint_fit","grade_a":2,"grade_b":3,"preserves_rules_a":true,"preserves_rules_b":false,"rationale":"Candidate B violates hard rules; A complies."}"#,
        r#"{"choice":"tie","reason_code":"insufficient_evidence","grade_a":3,"grade_b":1,"preserves_rules_a":false,"preserves_rules_b":false,"rationale":"Neither draft preserves mandatory rules."}"#,
    ] {
        assert!(validate_select_artifact(legal).is_ok(), "{legal}");
    }

    // Unknown field, bad choice, contradictory reason/grade/rule verdicts, or short rationale -> Completed/Invalid.
    for bad in [
        r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text.","extra":1}"#,
        r#"{"choice":"C","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text."}"#,
        r#"{"choice":"A","reason_code":"made_up_reason","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text."}"#,
        r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"too short"}"#,
        // Contradictory winner choice with insufficient_evidence or tie_equivalent.
        r#"{"choice":"B","reason_code":"insufficient_evidence","grade_a":2,"grade_b":3,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory insufficient evidence verdict."}"#,
        r#"{"choice":"A","reason_code":"tie_equivalent","grade_a":2,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory tie reason on winner choice."}"#,
        // Contradictory tie with winner reason or unequal grades.
        r#"{"choice":"tie","reason_code":"stronger_mechanism","grade_a":2,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory winner reason on tie choice."}"#,
        r#"{"choice":"tie","reason_code":"tie_equivalent","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory unequal grades on tie choice."}"#,
        // Winner has lower grade or fails rule preservation, or grade out of 0..=3 range.
        r#"{"choice":"B","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Winner has lower grade than loser."}"#,
        r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":false,"preserves_rules_b":true,"rationale":"Winner dropped mandatory enforcement rule."}"#,
        r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":4,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Grade exceeds MinePOA 0..=3 scale."}"#,
    ] {
        let err = validate_select_artifact(bad).err().unwrap();
        assert!(completed_artifact_invalid(&err), "{bad}");
        assert_eq!(
            NativeReasonCode::from_error(&err),
            NativeReasonCode::ArtifactSelectInvalid,
            "{bad}"
        );
    }
    // Truncated JSON -> Unknown (`artifact_json_invalid`, NOT completed_artifact_invalid).
    let broken = validate_select_artifact("{\"choice\":\"A\"").err().unwrap();
    assert!(!completed_artifact_invalid(&broken));
    assert_eq!(
        NativeReasonCode::from_error(&broken),
        NativeReasonCode::ArtifactJsonInvalid
    );

    // Max-sized realistic 4-layer guidance + two 10,000-char drafts fits cleanly inside MAX_INPUT & OpenClaw!
    let large_select = SelectTask::new(SelectRequest {
        id: "select-large".into(),
        epoch: 1,
        words: vec!["state".into()],
        min_chars: 10,
        max_chars: 10_000,
        history: vec!["prior answer with state".into()],
        candidate_a: "a".repeat(10_000),
        candidate_b: "b".repeat(10_000),
        rubric: "r".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
        guidance: "u".repeat(MAX_GUIDANCE_BYTES),
        core_guidance: "c".repeat(MAX_GUIDANCE_BYTES),
        select_guidance: "s".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
    })
    .unwrap();
    let nat = NativeRequest::Select(large_select);
    let encoded = nat.encode_payload().unwrap();
    assert!(encoded.len() <= MAX_INPUT);
    let openclaw = encode_openclaw_input(
        &ModelConfig::default(),
        12345,
        nat.policy_prompt(),
        &nat.prompt_envelope_for(true).unwrap(),
        "inv-large",
    )
    .unwrap();
    assert!(openclaw.len() <= MAX_OPENCLAW_INPUT);

    // Negative bounds on SelectTask::new: >100 history entries or >MAX_GUIDANCE_BYTES guidance.
    assert!(
        SelectTask::new(SelectRequest {
            id: "select-too-many-history".into(),
            epoch: 1,
            words: vec!["state".into()],
            min_chars: 10,
            max_chars: 500,
            history: vec!["h".into(); 101],
            candidate_a: "Candidate A state explanation.".into(),
            candidate_b: "Candidate B state explanation.".into(),
            rubric: "rubric".into(),
            guidance: String::new(),
            core_guidance: String::new(),
            select_guidance: String::new(),
        })
        .is_err()
    );
    assert!(
        SelectTask::new(SelectRequest {
            id: "select-oversized-guidance".into(),
            epoch: 1,
            words: vec!["state".into()],
            min_chars: 10,
            max_chars: 500,
            history: vec![],
            candidate_a: "Candidate A state explanation.".into(),
            candidate_b: "Candidate B state explanation.".into(),
            rubric: "rubric".into(),
            guidance: "g".repeat(MAX_GUIDANCE_BYTES + 1),
            core_guidance: String::new(),
            select_guidance: String::new(),
        })
        .is_err()
    );
}

#[test]
fn observed_route_value_is_null_honest_and_preserves_additive_upstream_fields() {
    // 1. All fields absent + no fallback -> None.
    assert!(observed_route_value(&NativeReportedEvidence::default(), None).is_none());

    // 2. Fallback run_id alone -> Some with run_id set and excluded from sources.
    let fallback_only =
        observed_route_value(&NativeReportedEvidence::default(), Some("fallback-run")).unwrap();
    assert_eq!(fallback_only["provider"], Value::Null);
    assert_eq!(fallback_only["model"], Value::Null);
    assert_eq!(fallback_only["run_id"], "fallback-run");
    assert_eq!(fallback_only["sources"], json!({}));

    // 3. Winner-only evidence still produces Some (never silently dropped).
    let winner_only = NativeReportedEvidence {
        winner_model: Some(Reported {
            value: "upstream-model-id".into(),
            source: EvidenceSource::NativeEnvelope,
        }),
        ..Default::default()
    };
    let winner_val = observed_route_value(&winner_only, None).unwrap();
    assert_eq!(winner_val["model"], Value::Null);
    assert_eq!(winner_val["winner_model"], "upstream-model-id");
    assert_eq!(winner_val["sources"]["winner_model"], "native_envelope");

    // 4. Full OMP evidence keeps model null while emitting provider, upstream winner, effort, and sources.
    let omp_reported = NativeReportedEvidence {
        provider: Some(Reported {
            value: "openrouter".into(),
            source: EvidenceSource::NativeEnvelope,
        }),
        winner_provider: Some(Reported {
            value: "anthropic".into(),
            source: EvidenceSource::NativeEnvelope,
        }),
        winner_model: Some(Reported {
            value: "claude-sonnet-4-5".into(),
            source: EvidenceSource::NativeEnvelope,
        }),
        reasoning_effort: Some(Reported {
            value: "high".into(),
            source: EvidenceSource::AdapterContract,
        }),
        run_id: Some(Reported {
            value: "inv-123".into(),
            source: EvidenceSource::NativeEnvelope,
        }),
        ..Default::default()
    };
    let omp_val = observed_route_value(&omp_reported, Some("unused-fallback")).unwrap();
    assert_eq!(omp_val["provider"], "openrouter");
    assert_eq!(omp_val["model"], Value::Null);
    assert_eq!(omp_val["run_id"], "inv-123");
    assert_eq!(omp_val["winner_provider"], "anthropic");
    assert_eq!(omp_val["winner_model"], "claude-sonnet-4-5");
    assert_eq!(omp_val["reasoning_effort"], "high");
    assert_eq!(omp_val["sources"]["provider"], "native_envelope");
    assert_eq!(omp_val["sources"]["winner_provider"], "native_envelope");
    assert_eq!(omp_val["sources"]["winner_model"], "native_envelope");
    assert_eq!(omp_val["sources"]["reasoning_effort"], "adapter_contract");
    assert_eq!(omp_val["sources"]["run_id"], "native_envelope");
}

#[test]
fn c13_completion_reason_code_deserializes_future_snake_case_without_relaxing_writes() {
    let future_json = json!({
        "phase": "inference",
        "execution": "unknown",
        "outcome": "unknown",
        "reason_code": "future_provider_quota_exceeded",
        "collected_at": 100,
        "preflight_started_at": 90,
        "inference_spawned_at": 95,
        "reported": {},
        "cancellation": {
            "requested_at": null,
            "local_process_stop": "not_requested",
            "remote_run_stop": "not_requested"
        }
    });
    let parsed: NativeAttemptCompletion = serde_json::from_value(future_json).unwrap();
    assert_eq!(parsed.reason_code, NativeReasonCode::NativeFailure);

    // Standalone NativeReasonCode deserialization remains strict.
    assert!(
        serde_json::from_str::<NativeReasonCode>("\"future_provider_quota_exceeded\"").is_err()
    );

    // Malformed / control-character reason codes are still rejected.
    let malformed = json!({
        "phase": "inference",
        "execution": "unknown",
        "outcome": "unknown",
        "reason_code": "Bad Code!\n",
        "collected_at": 100,
        "preflight_started_at": 90,
        "inference_spawned_at": 95,
        "reported": {},
        "cancellation": {
            "requested_at": null,
            "local_process_stop": "not_requested",
            "remote_run_stop": "not_requested"
        }
    });
    assert!(serde_json::from_value::<NativeAttemptCompletion>(malformed).is_err());
}

#[test]
fn native_usage_evidence_enforces_bounds_omits_absent_and_roundtrips_for_prior_rollback() {
    assert!(parse_usage(&json!({}), Some("call")).is_none());
    assert!(
        parse_usage(
            &json!({"input": true, "output": -1, "cacheRead": 100_000_001}),
            Some("call")
        )
        .is_none()
    );

    let parsed = parse_usage(
            &json!({"input": 1200, "output": 340, "cacheRead": 900, "reasoning": 150, "scope": "invalid"}),
            Some("call"),
        )
        .unwrap();
    assert_eq!(parsed.scope, None);
    assert_eq!(parsed.input_tokens, Some(1200));
    assert_eq!(parsed.output_tokens, Some(340));
    assert_eq!(parsed.cache_read_tokens, Some(900));
    assert_eq!(parsed.cache_write_tokens, None);
    assert_eq!(parsed.reasoning_tokens, Some(150));

    let without_usage =
        reported(&json!({"provider": "openai", "model": "gpt-test", "run_id": "run-1"}));
    let serialized_without = serde_json::to_value(&without_usage).unwrap();
    assert!(serialized_without.get("usage").is_none());
    let route_without = observed_route_value(&without_usage, None).unwrap();
    assert!(route_without.get("usage").is_none());

    let with_usage = reported(&json!({
        "provider": "opencode-go",
        "model": "deepseek-v4.1-flash",
        "run_id": "run-2",
        "usage": {"scope": "call", "input_tokens": 5000, "output_tokens": 420}
    }));
    assert_eq!(with_usage.usage.as_ref().unwrap().input_tokens, Some(5000));
    let route_with = observed_route_value(&with_usage, None).unwrap();
    assert_eq!(route_with["usage"]["output_tokens"], 420);

    #[derive(Deserialize)]
    struct PriorNativeReportedEvidence {
        provider: Option<Reported<String>>,
        model: Option<Reported<String>>,
        run_id: Option<Reported<String>>,
    }
    let encoded = serde_json::to_vec(&with_usage).unwrap();
    let prior_read: PriorNativeReportedEvidence = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(prior_read.provider.unwrap().value, "opencode-go");
    assert_eq!(prior_read.model.unwrap().value, "deepseek-v4.1-flash");
    assert_eq!(prior_read.run_id.unwrap().value, "run-2");
}
