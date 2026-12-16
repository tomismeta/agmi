use super::*;

// Explicit retained legacy minima for repair/admission fixtures only.
impl Store {
    fn record_retry_minimum(&self, id: i64, seconds: u64) -> Result<()> {
        self.record_retry_deadline(id, not_before(seconds))
    }
    fn record_retry_deadline(&self, id: i64, deadline: i64) -> Result<()> {
        self.db.execute("INSERT INTO operation_timing(operation_id,retry_not_before) VALUES(?1,?2)
            ON CONFLICT(operation_id) DO UPDATE SET retry_not_before=MAX(retry_not_before,excluded.retry_not_before)",
            params![id,deadline])?;
        Ok(())
    }
}

fn refusal_evidence(kind: LaneId, status: u16, category: Option<&str>) -> Value {
    json!({
        "stage":"submit","route":kind.as_str(),"status":status,
        "reason":"route_result_unknown","retry_after_seconds":3600,
        "shape":"object","error_category":category
    })
}

fn doctor_fixture() -> (tempfile::TempDir, Config, PathBuf) {
    let (temp, mut config) = fixture();
    config.network.chain = format!(
        "test-{}",
        temp.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = temp.path().join("unused-credential");
    let path = temp.path().join("config.toml");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    (temp, config, path)
}

#[test]
fn doctor_batch_preserves_partial_progress_and_fences_configuration_and_writer() {
    let (_temp, config, path) = doctor_fixture();
    let (account, mut store) = AccountLock::acquire(&config).unwrap();
    store
        .set_paused(false, &AccountAdmissionGuard::acquire(&config).unwrap())
        .unwrap();
    for epoch in 1..=3 {
        let op = prepared_epoch(&mut store, LaneId::Judge, epoch, "historical");
        // Seed legacy retained outcomes; do not ask today's dispatcher to
        // reproduce historical concurrent writes or ignore refusal floors.
        store
            .db
            .execute("UPDATE operations SET state='unknown' WHERE id=?1", [op.id])
            .unwrap();
        store
            .record_evidence(op.id, &refusal_evidence(op.kind, 429, Some("rate_limited")))
            .unwrap();
        age_refusal_evidence(&store, op.id);
    }
    store
        .set_paused(true, &AccountAdmissionGuard::acquire(&config).unwrap())
        .unwrap();
    let preview = doctor_repairs(&path, None).unwrap();
    assert!(doctor_repairs(&path, Some(&preview)).is_err());
    drop(account);
    assert!(
        doctor_repairs(
            &path,
            Some(&json!({"config_revision":"stale-configuration"}))
        )
        .is_err()
    );
    assert_eq!(store.operation(1).unwrap().unwrap().state, "unknown");
    store
        .db
        .execute_batch(
            "CREATE TRIGGER reject_second_audit BEFORE INSERT ON events
         WHEN NEW.code='historical_refusal_retired' AND NEW.operation_id=2
         BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;",
        )
        .unwrap();
    drop(store);
    let result = doctor_repairs(&path, Some(&preview)).unwrap();
    assert_eq!(result["failure"], "refusal_recovery_failed");
    assert_eq!(result["applied"][0]["operation_id"], 1);
    assert_eq!(result["skipped"][0]["operation_id"], 2);
    assert_eq!(result["skipped"][1]["operation_id"], 3);
    let store = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(store.operation(1).unwrap().unwrap().state, "refused");
    assert_eq!(store.operation(2).unwrap().unwrap().state, "unknown");
    assert_eq!(store.operation(3).unwrap().unwrap().state, "unknown");
    assert!(store.control().unwrap().paused);
}

#[test]
fn doctor_apply_revalidates_the_frozen_candidates_without_substituting_new_work() {
    let (_temp, config, path) = doctor_fixture();
    let (account, mut store) = AccountLock::acquire(&config).unwrap();
    store
        .set_paused(false, &AccountAdmissionGuard::acquire(&config).unwrap())
        .unwrap();
    for epoch in 1..=4 {
        let op = prepared_epoch(&mut store, LaneId::Judge, epoch, "historical");
        store
            .db
            .execute("UPDATE operations SET state='unknown' WHERE id=?1", [op.id])
            .unwrap();
        if epoch != 4 {
            store
                .record_evidence(op.id, &refusal_evidence(op.kind, 429, Some("rate_limited")))
                .unwrap();
            age_refusal_evidence(&store, op.id);
        }
    }
    let preview = doctor_repairs(&path, None).unwrap();
    assert_eq!(preview["eligible"].as_array().unwrap().len(), 3);
    assert_eq!(preview["ineligible"][0]["operation_id"], 4);
    store
        .db
        .execute_batch(
            "UPDATE operations SET result='{}' WHERE id=1;
         UPDATE operations SET job_id='fixture-job' WHERE id=2;",
        )
        .unwrap();
    store
        .record_evidence(
            4,
            &refusal_evidence(LaneId::Judge, 429, Some("rate_limited")),
        )
        .unwrap();
    age_refusal_evidence(&store, 4);
    drop(store);
    drop(account);

    let result = doctor_repairs(&path, Some(&preview)).unwrap();
    assert_eq!(result["failure"], Value::Null);
    assert_eq!(result["applied"].as_array().unwrap().len(), 1);
    assert_eq!(result["applied"][0]["operation_id"], 3);
    assert_eq!(result["skipped"].as_array().unwrap().len(), 2);
    assert_eq!(result["skipped"][0]["reason"], "refusal_recovery_conflict");
    assert_eq!(
        result["skipped"][1]["reason"],
        "refusal_recovery_ineligible"
    );
    let store = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(store.operation(4).unwrap().unwrap().state, "unknown");
    drop(store);
    let repeat = doctor_repairs(&path, Some(&preview)).unwrap();
    assert_eq!(repeat["applied"], json!([]));
    assert_eq!(repeat["skipped"][2]["reason"], "already_resolved");
}

#[test]
fn work_diagnostics_preserve_bound_recovery_and_effective_model_budget() {
    let (_temp, mut config, mut store) = participation_fixture();
    let mut judge = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    judge.job_id = Some("private-job-canary".into());
    store.save(&judge, "dispatch_outcome_unknown").unwrap();
    observe(&store, 2, false).unwrap();
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    config.capabilities.answer.preparation.retry_uncertain = true;
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(1);
    let mut model = store
        .begin(
            LaneId::Answer,
            "2:words",
            "generating",
            &json!({"solver":{"epoch":2}}),
            store.control().unwrap(),
            "fixture",
        )
        .unwrap();
    model.state = "model_unknown".into();
    store.save(&model, "model_launch_unknown").unwrap();
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["pending_work"][0]["reconciliation_scope"], "job");
    assert_eq!(status["pending_work"][0]["capacity_counted"], true);
    assert!(!status.to_string().contains("private-job-canary"));
    assert_eq!(status["work"]["answer"]["model"]["retry_eligible"], false);
    assert_eq!(status["work"]["answer"]["model"]["budget_used"], 1);
    assert_eq!(status["work"]["answer"]["manual_authorized"], false);
    assert_eq!(
        status["work"]["answer"]["admission"]["reason"],
        "manual_authorization_required"
    );
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(2);
    // Desired configuration alone must not make the old loaded budget larger.
    assert_eq!(
        store.status(&config).unwrap()["work"]["answer"]["model"]["retry_eligible"],
        false
    );
    store.runtime_state(&config, false).unwrap();
    store.authorize(&config, 2, LaneId::Answer).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["answer"]["model"]["retry_eligible"], true);
    assert_eq!(status["work"]["answer"]["manual_authorized"], true);
}

#[test]
fn refusal_recovery_excludes_actual_contradictory_response_diagnostics_without_candidates() {
    use crate::protocol::{
        Outcome, Response, ResponseSource, classify_source, response_candidates, response_evidence,
    };
    for (kind, status) in [
        (LaneId::Answer, 429),
        (LaneId::Judge, 429),
        (LaneId::Mine, 429),
        (LaneId::Answer, 503),
        (LaneId::Judge, 503),
    ] {
        for (field, value) in [
            ("state", json!("done")),
            ("state", Value::Null),
            ("txid", Value::Null),
            ("id", Value::Null),
            ("challenge_txid", Value::Null),
        ] {
            let (_temp, config, mut store) = participation_fixture();
            let op = dispatched_unknown(&mut store, &config, kind, 1);
            let mut body = if status == 503 {
                json!({"error":"endpoint temporarily halted — API hardening in progress"})
            } else {
                json!({})
            };
            body[field] = value;
            let response = Response {
                status,
                body,
                retry_after_seconds: None,
                read_failure: None,
            };
            assert!(matches!(
                classify_source(kind, &response, ResponseSource::Submit),
                Outcome::Unknown { .. },
            ));
            let diagnostic = response_evidence(kind, ResponseSource::Submit, Some(&response));
            assert!(!matches!(
                diagnostic.reason.as_str(),
                "route_result_unknown" | "proven_not_accepted",
            ));
            let candidates = response_candidates(&response);
            assert!(candidates.job_id.is_none());
            assert!(candidates.transaction_ids.is_empty());
            store
                .record_candidates(op.id, &serde_json::to_value(candidates).unwrap())
                .unwrap();
            store
                .record_evidence(op.id, &serde_json::to_value(diagnostic).unwrap())
                .unwrap();
            let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
            assert_eq!(preview["eligible"], false, "{kind:?} {status} {field}");
            assert_eq!(preview["reason"], "retained_refusal_not_proven");
            assert!(preview["preview_token"].is_null());
            assert!(
                store
                    .resolve_refusal(op.id, "revision", "unapproved")
                    .is_err()
            );
            assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
        }
    }
    for kind in [LaneId::Answer, LaneId::Judge, LaneId::Mine] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, kind, 1);
        let response = Response {
            status: 429,
            body: json!({"error": "duplicate_in_flight", "state": "processing"}),
            retry_after_seconds: None,
            read_failure: None,
        };
        assert!(matches!(
            classify_source(kind, &response, ResponseSource::Submit),
            Outcome::Unknown { .. },
        ));
        let diagnostic = response_evidence(kind, ResponseSource::Submit, Some(&response));
        assert!(!matches!(
            diagnostic.reason.as_str(),
            "route_result_unknown" | "proven_not_accepted",
        ));
        let candidates = response_candidates(&response);
        assert!(candidates.job_id.is_none());
        assert!(candidates.transaction_ids.is_empty());
        store
            .record_candidates(op.id, &serde_json::to_value(candidates).unwrap())
            .unwrap();
        store
            .record_evidence(op.id, &serde_json::to_value(diagnostic).unwrap())
            .unwrap();
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(
            preview["eligible"], false,
            "{kind:?} 429 duplicate_in_flight"
        );
        assert_eq!(preview["reason"], "retained_refusal_not_proven");
        assert!(preview["preview_token"].is_null());
        assert!(
            store
                .resolve_refusal(op.id, "revision", "unapproved")
                .is_err()
        );
        assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    }
}

fn age_refusal_evidence(store: &Store, id: i64) {
    // Historical fixtures advertise a one-hour delay. Their observations
    // must actually predate that floor rather than relying on missing timing.
    store
        .db
        .execute(
            "UPDATE operation_evidence SET observed_at=?1 WHERE operation_id=?2",
            params![now() - 7200, id],
        )
        .unwrap();
}

#[test]
fn refusal_preview_preserves_retry_after_across_diagnostic_before_timing_crash() {
    use crate::protocol::{Response, ResponseSource, response_evidence};
    for missing_timing in [false, true] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        let response = Response {
            status: 429,
            body: json!({"error":"accept queue full"}),
            retry_after_seconds: Some(3600),
            read_failure: None,
        };
        let diagnostic = response_evidence(op.kind, ResponseSource::Submit, Some(&response));
        assert_eq!(diagnostic.reason, "proven_not_accepted");
        let mut evidence = serde_json::to_value(diagnostic).unwrap();
        store.record_evidence(op.id, &evidence).unwrap();
        if missing_timing {
            store
                .db
                .execute(
                    "DELETE FROM operation_timing WHERE operation_id=?1",
                    [op.id],
                )
                .unwrap();
        }
        let observed_at: i64 = store
            .db
            .query_row(
                "SELECT observed_at FROM operation_evidence WHERE operation_id=?1",
                [op.id],
                |row| row.get(0),
            )
            .unwrap();
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], false);
        assert_eq!(preview["reason"], "retry_after_pending");
        assert_eq!(preview["retry_not_before"], observed_at + 3601);
        assert!(
            store
                .resolve_refusal(op.id, "revision", "unapproved")
                .is_err()
        );
        age_refusal_evidence(&store, op.id);
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], true);
        let expired_token = preview["preview_token"].as_str().unwrap();
        store
            .db
            .execute(
                "UPDATE operation_evidence SET observed_at=NULL WHERE operation_id=?1",
                [op.id],
            )
            .unwrap();
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], false);
        assert_eq!(preview["retry_not_before"], i64::MAX);
        assert!(
            store
                .resolve_refusal(op.id, "revision", expired_token)
                .is_err()
        );
        evidence["retry_after_seconds"] = json!(u64::MAX);
        store.record_evidence(op.id, &evidence).unwrap();
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], false);
        assert_eq!(preview["retry_not_before"], i64::MAX);
        assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    }
}

#[test]
fn retained_refusal_preview_requires_exact_authority_and_no_contradictions() {
    for (status, category, eligible) in [
        (429, Some("rate_limited"), true),
        (429, Some("grade_queue_full"), true),
        (429, Some("answer_global_ceiling"), true),
        (429, None, false),
        (503, Some("halt_middleware"), false),
        (503, Some("endpoint_halted"), false),
        (503, Some("service_unavailable"), false),
        (503, None, false),
        (502, Some("bad_gateway"), false),
        (504, Some("gateway_timeout"), false),
        (400, Some("request_rejected"), false),
    ] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        store
            .record_evidence(op.id, &refusal_evidence(op.kind, status, category))
            .unwrap();
        age_refusal_evidence(&store, op.id);
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], eligible, "{status} {category:?}");
        assert_eq!(preview["preview_token"].is_string(), eligible);
        assert_eq!(preview["resolved"], false);
        assert!(!preview.to_string().contains("captured answer"));
        assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    }
    for (status, category, reason, classification) in [
        (
            429,
            "rate_limited",
            "route_result_unknown",
            "legacy_429_policy_refusal",
        ),
        (
            429,
            "rate_limited",
            "proven_not_accepted",
            "submit_429_pre_enqueue",
        ),
        (
            503,
            "halt_middleware",
            "proven_not_accepted",
            "submit_503_halt_middleware",
        ),
    ] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        let mut evidence = refusal_evidence(op.kind, status, Some(category));
        evidence["reason"] = json!(reason);
        store.record_evidence(op.id, &evidence).unwrap();
        age_refusal_evidence(&store, op.id);
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], true);
        assert_eq!(preview["classification"], classification);
        if reason == "route_result_unknown" {
            let limit = preview["evidence_limit"].as_str().unwrap();
            assert!(limit.contains("all-429 pre-enqueue refusal contract"));
            assert!(limit.contains("hidden body contradictions cannot be ruled out"));
        } else {
            assert!(
                preview["evidence_limit"]
                    .as_str()
                    .unwrap()
                    .contains("positive submit-refusal")
            );
        }
        let token = preview["preview_token"].as_str().unwrap();
        store.resolve_refusal(op.id, "revision", token).unwrap();
        let (_, audit) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        let audit = audit.unwrap();
        assert_eq!(audit["classification"], classification);
        assert_eq!(audit["evidence_limit"], preview["evidence_limit"]);
    }
    {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Mine, 1);
        let mut evidence = refusal_evidence(op.kind, 503, Some("halt_middleware"));
        evidence["reason"] = json!("proven_not_accepted");
        store.record_evidence(op.id, &evidence).unwrap();
        age_refusal_evidence(&store, op.id);
        assert_eq!(
            Store::refusal_preview(&store.db, op.id, "revision")
                .unwrap()
                .0["eligible"],
            false
        );
    }
    for (field, value) in [
        ("stage", json!("bound_job")),
        ("route", json!("answer")),
        ("shape", json!("unavailable")),
        ("reason", json!("contradictory_acceptance")),
        ("reason", json!("conflicting_error_codes")),
        ("reason", json!("job_state_unknown")),
        ("reason", json!("route_transaction_missing")),
        ("reason", json!("transport_unknown")),
        ("accepted", json!(true)),
    ] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        let mut evidence = refusal_evidence(op.kind, 429, Some("rate_limited"));
        evidence[field] = value;
        store.record_evidence(op.id, &evidence).unwrap();
        age_refusal_evidence(&store, op.id);
        assert_eq!(
            Store::refusal_preview(&store.db, op.id, "revision")
                .unwrap()
                .0["eligible"],
            false
        );
    }
    for contradiction in [
        "UPDATE operations SET job_id='private-job' WHERE id=?1",
        "UPDATE operations SET txid='private-tx' WHERE id=?1",
        "UPDATE operations SET state='queued' WHERE id=?1",
        "UPDATE operation_evidence SET resolution='{}' WHERE operation_id=?1",
        "INSERT INTO operation_candidates VALUES(?1,'{}',1)",
        "INSERT INTO operation_links VALUES(?1,?1,0)",
        "INSERT INTO events(at,code,kind,operation_id) VALUES(1,'submission_queued','judge',?1)",
        "INSERT INTO events(at,code,kind,operation_id) VALUES(1,'processed_submission_rejected','judge',?1)",
    ] {
        let (_temp, config, mut store) = participation_fixture();
        let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        store
            .record_evidence(op.id, &refusal_evidence(op.kind, 429, Some("rate_limited")))
            .unwrap();
        age_refusal_evidence(&store, op.id);
        store.db.execute(contradiction, [op.id]).unwrap();
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], false, "{contradiction}");
        assert!(!preview.to_string().contains("private-"));
        assert!(
            store
                .resolve_refusal(op.id, "revision", "unapproved")
                .is_err()
        );
    }
}

#[test]
fn historical_refusal_retirement_is_atomic_audited_idempotent_and_never_replays() {
    for kind in [LaneId::Answer, LaneId::Judge, LaneId::Mine] {
        for payload in [None, Some(json!({"private":"historical-payload-canary"}))] {
            let (_temp, config, mut store) = participation_fixture();
            let mut op = dispatched_unknown(&mut store, &config, kind, 1);
            op.payload = payload;
            op.result = Some(json!({"private":"historical-model-canary"}));
            op.next_at = now() - 1;
            store.save(&op, "dispatch_outcome_unknown").unwrap();
            store.record_retry_deadline(op.id, now() - 1).unwrap();
            let evidence = refusal_evidence(kind, 429, Some("rate_limited"));
            store.record_evidence(op.id, &evidence).unwrap();
            age_refusal_evidence(&store, op.id);
            let timing = store.operation_poll_timing(op.id).unwrap();
            let control = store.control().unwrap();
            let identity = store.database_identity().unwrap();
            let budget = store.model_budget_used(kind, &op.key).unwrap();
            let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
            let token = preview["preview_token"].as_str().unwrap();
            let applied = store.resolve_refusal(op.id, "revision", token).unwrap();
            assert_eq!(applied["state"], "refused");
            assert_eq!(applied["resolved"], true);
            assert_eq!(applied["applied"], true);
            let repeated = store.resolve_refusal(op.id, "revision", token).unwrap();
            assert_eq!(repeated["already_resolved"], true);
            assert_eq!(repeated["applied"], false);
            assert!(
                store
                    .resolve_refusal(op.id, "revision", "different-token")
                    .is_err()
            );
            store.retry_models(&config).unwrap();
            let retired = store.operation(op.id).unwrap().unwrap();
            assert_eq!(retired.state, "refused");
            assert_eq!(retired.request, op.request);
            assert_eq!(retired.payload, op.payload);
            assert_eq!(retired.result, op.result);
            assert_eq!(retired.next_at, op.next_at);
            assert_eq!(retired.generation, op.generation);
            assert_eq!(store.operation_poll_timing(op.id).unwrap(), timing);
            assert_eq!(store.control().unwrap(), control);
            assert_eq!(store.database_identity().unwrap(), identity);
            assert_eq!(store.model_budget_used(kind, &op.key).unwrap(), budget);
            assert!(store.attempted(kind, &op.key).unwrap());
            assert!(store.preparation(kind).unwrap().is_none());
            assert!(store.effect().unwrap().is_none());
            assert!(
                store
                    .reconciliation_batch(&config, kind, &mut Default::default())
                    .unwrap()
                    .is_empty()
            );
            assert!(store.uncertain_answer(1).unwrap().is_none());
            assert!(!store.routing_busy(&config).unwrap());
            if kind == LaneId::Answer {
                assert!(store.answer_epoch_attempted(1).unwrap());
            }
            if kind == LaneId::Mine {
                assert!(store.mine_epoch_attempted(1).unwrap());
            }
            assert_eq!(
                store
                    .operations_list(&config, None, Some("refused"), None, 10)
                    .unwrap()["operations"][0]["state"],
                "refused"
            );
            let (retained, audit): (String, String) = store
                .db
                .query_row(
                    "SELECT evidence,resolution FROM operation_evidence WHERE operation_id=?1",
                    [op.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(serde_json::from_str::<Value>(&retained).unwrap(), evidence);
            let audit: Value = serde_json::from_str(&audit).unwrap();
            assert_eq!(audit["source"], "operator_retained_refusal");
            assert_eq!(audit["preview_token"], token);
            assert!(!audit.to_string().contains("canary"));
            let events: i64 = store.db.query_row(
                "SELECT COUNT(*) FROM events WHERE operation_id=?1 AND code='historical_refusal_retired'",
                [op.id], |r| r.get(0),
            ).unwrap();
            assert_eq!(events, 1);
            // Retirement does not grant stale work a retry; ordinary new
            // work is still eligible under the unchanged control policy.
            let next = prepared_epoch(&mut store, kind, 2, "fresh");
            assert!(store.admission_allowed(&config, &next).unwrap());
        }
    }
}

#[test]
fn historical_refusal_preview_tokens_detect_changes_and_audit_failure_rolls_back() {
    let (_temp, config, mut store) = participation_fixture();
    let op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    store
        .record_evidence(op.id, &refusal_evidence(op.kind, 429, Some("rate_limited")))
        .unwrap();
    age_refusal_evidence(&store, op.id);
    let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
    let token = preview["preview_token"].as_str().unwrap();
    assert!(
        store
            .resolve_refusal(op.id, "changed-config", token)
            .is_err()
    );
    store.record_retry_deadline(op.id, now() - 1).unwrap();
    assert!(store.resolve_refusal(op.id, "revision", token).is_err());
    let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
    let token = preview["preview_token"].as_str().unwrap();
    store.set_paused_unbound(true).unwrap();
    assert!(store.resolve_refusal(op.id, "revision", token).is_err());
    let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
    let token = preview["preview_token"].as_str().unwrap();
    store
        .db
        .execute_batch(
            "CREATE TRIGGER refusal_audit_failure BEFORE INSERT ON events
         WHEN NEW.code='historical_refusal_retired'
         BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;",
        )
        .unwrap();
    assert!(store.resolve_refusal(op.id, "revision", token).is_err());
    assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    let resolution: Option<String> = store
        .db
        .query_row(
            "SELECT resolution FROM operation_evidence WHERE operation_id=?1",
            [op.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(resolution.is_none());
    store
        .db
        .execute_batch("DROP TRIGGER refusal_audit_failure")
        .unwrap();
    assert_eq!(
        store.resolve_refusal(op.id, "revision", token).unwrap()["resolved"],
        true
    );
}

#[test]
fn historical_refusal_cannot_retire_an_unexpired_server_or_legacy_floor() {
    for legacy in [false, true] {
        let (_temp, config, mut store) = participation_fixture();
        let mut op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
        store
            .record_evidence(op.id, &refusal_evidence(op.kind, 429, Some("rate_limited")))
            .unwrap();
        age_refusal_evidence(&store, op.id);
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        let token = preview["preview_token"].as_str().unwrap();
        if legacy {
            op.next_at = not_before(3600);
            store.save(&op, "dispatch_outcome_unknown").unwrap();
            store
                .db
                .execute(
                    "DELETE FROM operation_timing WHERE operation_id=?1",
                    [op.id],
                )
                .unwrap();
        } else {
            store.record_retry_minimum(op.id, 3600).unwrap();
        }
        let (preview, _) = Store::refusal_preview(&store.db, op.id, "revision").unwrap();
        assert_eq!(preview["eligible"], false);
        assert_eq!(preview["reason"], "retry_after_pending");
        assert!(preview["preview_token"].is_null());
        assert!(store.resolve_refusal(op.id, "revision", token).is_err());
        assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    }
}

#[test]
fn non_refusal_terminal_diagnostics_do_not_create_refusal_floor_authority() {
    let (_temp, config, mut store) = participation_fixture();
    let mut old = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    old.state = "discarded".into();
    store.save(&old, "request_no_longer_current").unwrap();
    store
        .record_evidence(
            old.id,
            &refusal_evidence(old.kind, 503, Some("service_unavailable")),
        )
        .unwrap();
    store.record_retry_minimum(old.id, 3600).unwrap();
    let accounting =
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, true)
            .unwrap();
    assert_eq!(accounting.total, 0);
    assert_eq!(accounting.retry_not_before, 0);
}

#[test]
fn retry_dispatch_honors_own_retained_server_floor_even_if_local_due_time_changes() {
    let (_temp, config, mut store) = participation_fixture();
    let mut op = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    op.state = "retry".into();
    op.next_at = 0;
    store.save(&op, "submission_backoff").unwrap();
    store.record_retry_minimum(op.id, 3600).unwrap();
    assert!(!store.admission_allowed(&config, &op).unwrap());
    assert!(!store.dispatch_intent(&mut op, &config).unwrap());
    // Also guard the transactional entry point against stale prechecks.
    op.state = "dispatching".into();
    assert!(
        store
            .save_admitted(&op, "dispatch_intent", Some(&config))
            .is_err()
    );
    assert_eq!(store.operation(op.id).unwrap().unwrap().state, "retry");
}

fn fixture() -> (tempfile::TempDir, Config) {
    let temp = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: temp.path().join("state"),
        ..Config::default()
    };
    (temp, config)
}

#[cfg(unix)]
#[test]
fn journal_identity_fails_closed_on_swapped_clone_with_matching_id() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (_temp, config) = fixture();
    let db_path = config.state_dir.join("state.sqlite3");
    // Initialized journal; the read handle stays open across the swap.
    drop(Store::open(&config).unwrap());
    let store = Store::read_only(&config).unwrap().unwrap();
    let (database_id, _) = store.database_identity().unwrap();
    let identity = store.journal_identity().unwrap();
    assert_eq!(identity["database_id"].as_str(), Some(database_id.as_str()));
    let pinned = identity["inode"].as_u64().unwrap();
    assert_eq!(
        pinned,
        fs::symlink_metadata(&db_path).unwrap().ino(),
        "identity must describe the file actually opened"
    );
    // Byte-identical clone with a tweaked non-authority row: the swap
    // keeps the same authority content id on a different file object.
    let clone_path = fs::canonicalize(&config.state_dir)
        .unwrap()
        .join("state.clone.sqlite3");
    fs::copy(&db_path, &clone_path).unwrap();
    {
        let clone = Connection::open_with_flags(
            &clone_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        clone
            .execute("INSERT INTO events(at,code) VALUES(1,'identity_probe')", [])
            .unwrap();
        let clone_id: String = clone
            .query_row(
                "SELECT database_id FROM authority WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(clone_id, database_id);
    }
    fs::set_permissions(&clone_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&clone_path, &db_path).unwrap();
    // The open handle still reads the original snapshot, but the live
    // path resolves elsewhere: attribution must fail closed, never claim
    // the clone under the original identity.
    assert!(store.journal_identity().is_err());
    // A fresh open pins the replacement instead of inheriting the pin.
    drop(store);
    let reopened = Store::read_only(&config).unwrap().unwrap();
    let identity = reopened.journal_identity().unwrap();
    assert_eq!(identity["database_id"].as_str(), Some(database_id.as_str()));
    assert_ne!(identity["inode"].as_u64().unwrap(), pinned);
}

fn append_follow_events(store: &Store, count: i64) {
    store
        .db
        .execute(
            "WITH RECURSIVE n(i) AS (
                VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?1)
             INSERT INTO events(at,code,kind)
             SELECT 123,'poll_completed','answer' FROM n",
            [count],
        )
        .unwrap();
}

#[test]
fn follow_tail_and_bursts_drain_ascending_pages_without_timestamp_cursors() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    append_follow_events(&store, 2505);
    let snapshot = store.events(5000).unwrap();
    assert_eq!(snapshot.as_array().unwrap().len(), 1000);
    assert!(snapshot[0].get("id").is_none());

    let first = Store::follow_events(&config, None, 1500).unwrap();
    assert_eq!(first.events.len(), 1000);
    assert_eq!(first.events.first().unwrap().id, 1007);
    assert_eq!(first.events.last().unwrap().id, 2006);
    assert!(first.more);
    // Writers can append between pages without changing the initial tail
    // boundary. All timestamps deliberately collide.
    append_follow_events(&store, 1505);
    let mut ids: Vec<_> = first.events.iter().map(|event| event.id).collect();
    let mut cursor = first.cursor;
    loop {
        let page = Store::follow_events(&config, Some(&cursor), 1500).unwrap();
        assert!(page.events.len() <= 1000);
        assert!(page.events.iter().all(|event| event.at == 123));
        ids.extend(page.events.iter().map(|event| event.id));
        cursor = page.cursor;
        if !page.more {
            break;
        }
    }
    assert_eq!(ids, (1007..=4011).collect::<Vec<_>>());
    assert!(
        Store::follow_events(&config, Some(&cursor), 1500)
            .unwrap()
            .events
            .is_empty()
    );
    // The reader has not pinned a WAL snapshot between pages.
    let busy: i64 = store
        .db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0);
}

#[test]
fn follow_missing_journal_cursor_does_not_retail_or_initialize_state() {
    let (_temp, config) = fixture();
    let absent = Store::follow_events(&config, None, 0).unwrap();
    assert!(absent.events.is_empty());
    assert!(absent.cursor.journal.is_none());
    assert!(!config.state_dir.exists());
    let still_absent = Store::follow_events(&config, Some(&absent.cursor), 0).unwrap();
    assert!(!config.state_dir.exists());

    let store = Store::open(&config).unwrap();
    append_follow_events(&store, 1205);
    let first = Store::follow_events(&config, Some(&still_absent.cursor), 0).unwrap();
    assert_eq!(first.events.len(), 1000);
    assert_eq!(first.events[0].id, 1);
    let rest = Store::follow_events(&config, Some(&first.cursor), 0).unwrap();
    assert_eq!(
        rest.events.iter().map(|event| event.id).collect::<Vec<_>>(),
        (1001..=1206).collect::<Vec<_>>()
    );
    assert!(!rest.more);
}

#[test]
fn follow_zero_limit_captures_boundary_and_empty_journal_keeps_authority() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    append_follow_events(&store, 5);
    let tail = Store::follow_events(&config, None, 0).unwrap();
    assert!(tail.events.is_empty());
    assert_eq!(tail.cursor.after, 6);
    append_follow_events(&store, 2);
    let next = Store::follow_events(&config, Some(&tail.cursor), 0).unwrap();
    assert_eq!(
        next.events.iter().map(|event| event.id).collect::<Vec<_>>(),
        [7, 8]
    );

    store.db.execute("DELETE FROM events", []).unwrap();
    let empty = Store::follow_events(&config, None, 100).unwrap();
    assert!(empty.events.is_empty());
    assert!(empty.cursor.journal.is_some());
    append_follow_events(&store, 1);
    let next = Store::follow_events(&config, Some(&empty.cursor), 100).unwrap();
    assert_eq!(next.events[0].id, 1);
    store
        .db
        .execute(
            "UPDATE authority SET database_id=lower(hex(randomblob(16)))",
            [],
        )
        .unwrap();
    let error = Store::follow_events(&config, Some(&empty.cursor), 100).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Replaced)
    ));
}

#[test]
fn follow_rejects_regression_of_unprinted_high_water_and_dispatch_witness() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    append_follow_events(&store, 2000);
    let first = Store::follow_events(&config, None, 2001).unwrap();
    assert_eq!(first.cursor.after, 1000);
    assert_eq!(first.cursor.observed_through, 2001);
    store
        .db
        .execute("DELETE FROM events WHERE id>1000", [])
        .unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 2001).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Regressed)
    ));

    store
        .db
        .execute("UPDATE authority SET dispatch_sequence=2", [])
        .unwrap();
    let first = Store::follow_events(&config, None, 0).unwrap();
    store
        .db
        .execute("UPDATE authority SET dispatch_sequence=1", [])
        .unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 0).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Regressed)
    ));
}

#[test]
fn follow_rejects_pruned_and_interior_gaps_instead_of_silently_skipping() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    let first = Store::follow_events(&config, None, 0).unwrap();
    append_follow_events(&store, 2000);
    store.event("poll_completed", None).unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 0).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Gap)
    ));

    let first = Store::follow_events(&config, None, 0).unwrap();
    append_follow_events(&store, 3);
    store
        .db
        .execute("DELETE FROM events WHERE id=?1", [first.cursor.after + 2])
        .unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 0).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Gap)
    ));
}

#[cfg(unix)]
#[test]
fn follow_rejects_file_replacement_even_with_the_same_database_authority() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    let first = Store::follow_events(&config, None, 0).unwrap();
    drop(store);
    let path = config.state_dir.join("state.sqlite3");
    let saved = config.state_dir.join("saved.sqlite3");
    fs::rename(&path, &saved).unwrap();
    fs::copy(&saved, &path).unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 0).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Replaced)
    ));
    fs::remove_file(&path).unwrap();
    let error = Store::follow_events(&config, Some(&first.cursor), 0).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<EventCursorError>(),
        Some(EventCursorError::Replaced)
    ));
    assert!(!path.exists());
}

fn begin(store: &mut Store, kind: LaneId, key: &str, state: &str) -> Operation {
    let control = store.control().unwrap();
    let initial = if state == "generating" {
        "generating"
    } else {
        "prepared"
    };
    let mut op = store
        .begin(
            kind,
            key,
            initial,
            &json!({"private":"request-canary"}),
            control,
            "revision",
        )
        .unwrap();
    if matches!(
        state,
        "queued" | "unknown" | "included_pending" | "confirmed" | "final"
    ) {
        op.state = "dispatching".into();
        store.save(&op, "dispatch_intent").unwrap();
    }
    if state != initial {
        op.state = state.into();
        store.save(&op, "test_transition").unwrap();
    }
    op
}

fn participation_fixture() -> (tempfile::TempDir, Config, Store) {
    let (temp, mut config) = fixture();
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .mine
        .participation
        .uncertainty_grace_seconds = 0;
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    (temp, config, store)
}

fn observe(store: &Store, epoch: u64, answered: bool) -> Result<()> {
    store.set_authority_epoch(1)?;
    let sequence = store
        .lane_observation(LaneId::Answer)?
        .and_then(|value| value["request_sequence"].as_u64())
        .unwrap_or(0)
        + 1;
    store.seed_lane_observation_for_test(
        LaneId::Answer,
        LaneObservationStamp {
            authority_epoch: 1,
            generation: store.control()?.generation,
            request_sequence: sequence,
            started_at: now(),
            completed_at: now(),
        },
        LaneObservation {
            epoch,
            answered,
            fingerprint: "test",
            challenge: &json!({}),
        },
    )?;
    // Tests of historical identity repair explicitly retain legacy evidence.
    store.db.execute(
        "INSERT OR IGNORE INTO health_evidence(singleton) VALUES (1)",
        [],
    )?;
    Ok(())
}

fn observe_read_only_lanes(store: &Store) -> Result<()> {
    for (lane, source) in [
        (LaneId::Judge, DiscoverySource::Assignments),
        (LaneId::Mine, DiscoverySource::Challenge),
    ] {
        let key = ReadKey::Discovery { lane, source };
        assert!(store.read_started(&key)?);
        store.read_finished(&key, Some(200), None)?;
        store.reset_read(&key)?;
    }
    Ok(())
}

fn shared_floor(store: &Store, config: &Config, deadline: i64) {
    store.db.execute("INSERT INTO request_restrictions VALUES
        (?1,?2,'account_authenticated','*','server_retry_after',?3,?4,'test','job',1,1,3600,NULL)
        ON CONFLICT(authority,origin,scope,target,basis) DO UPDATE SET not_before=excluded.not_before",
        params![format!("{}\n{}",config.network.chain,config.network.address),
            reqwest::Url::parse(&config.network.base_url).unwrap().origin().ascii_serialization(),deadline,now()]).unwrap();
}

fn prepared_epoch(store: &mut Store, kind: LaneId, epoch: u64, fingerprint: &str) -> Operation {
    let mut op = store
        .begin(
            kind,
            &format!("{epoch}:{fingerprint}"),
            "prepared",
            &json!({"solver":{"epoch":epoch},"challenge_fingerprint":fingerprint}),
            store.control().unwrap(),
            "prepared_revision",
        )
        .unwrap();
    op.payload = Some(json!({"answer":"captured answer"}));
    store.save(&op, "prepared").unwrap();
    op
}

fn dispatched_unknown(store: &mut Store, config: &Config, kind: LaneId, epoch: u64) -> Operation {
    let mut op = prepared_epoch(store, kind, epoch, "fingerprint");
    assert!(store.dispatch_intent(&mut op, config).unwrap());
    op.state = "unknown".into();
    store.save(&op, "dispatch_outcome_unknown").unwrap();
    op
}

fn accepted_linked_answer(store: &mut Store, config: &Config, original: &Operation) -> Operation {
    let mut accepted = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "linked_revision",
            Some((original, true)),
        )
        .unwrap();
    assert!(store.dispatch_intent(&mut accepted, config).unwrap());
    accepted.txid = Some("b".repeat(64));
    accepted.state = "confirmed".into();
    store.save(&accepted, "receipt_included").unwrap();
    accepted
}

#[test]
fn accepted_linked_capacity_and_witness_growth_survive_restart_and_tightening() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .historical_unknown_answer_capacity = HistoricalAnswerCapacity::AcceptedLinked;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(2);
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    let mut originals = Vec::new();
    let mut accepted = Vec::new();
    for epoch in 1..=24 {
        let original = dispatched_unknown(&mut store, &config, LaneId::Answer, epoch);
        assert!(store.answer_retry_allowed(&config, &original).unwrap());
        accepted.push(accepted_linked_answer(&mut store, &config, &original));
        originals.push(original);
        drop(store);
        store = Store::open(&config).unwrap();
        let accounting =
            Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
                .unwrap();
        assert_eq!(
            (
                accounting.total,
                accounting.eligible,
                accounting.exempt,
                accounting.active()
            ),
            (epoch, epoch, epoch, 0)
        );
    }
    let mut next = prepared_epoch(&mut store, LaneId::Answer, 25, "next");
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    assert!(store.admission_allowed(&config, &next).unwrap());
    for mode in [ParticipationMode::Strict, ParticipationMode::Manual] {
        config.capabilities.answer.participation.mode = mode;
        assert!(!store.admission_allowed(&config, &next).unwrap());
        let accounting =
            Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
                .unwrap();
        assert_eq!(
            (accounting.eligible, accounting.exempt, accounting.active()),
            (24, 0, 24)
        );
    }
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .historical_unknown_answer_capacity = HistoricalAnswerCapacity::Bounded;
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 2;
    assert!(!store.admission_allowed(&config, &next).unwrap());
    config
        .capabilities
        .answer
        .participation
        .historical_unknown_answer_capacity = HistoricalAnswerCapacity::AcceptedLinked;
    shared_floor(&store, &config, now() + 3600);
    drop(store);
    store = Store::open(&config).unwrap();
    assert!(!store.admission_allowed(&config, &next).unwrap());
    assert!(
        !store
            .uncertainty_open(&config, LaneId::Answer, Some(25), None)
            .unwrap()
    );
    // Expire only the fixture's wall-clock floor; no operation is retired.
    store
        .db
        .execute("UPDATE request_restrictions SET not_before=0", [])
        .unwrap();
    assert!(store.dispatch_intent(&mut next, &config).unwrap());
    next.state = "unknown".into();
    store.save(&next, "dispatch_outcome_unknown").unwrap();
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["participation"]["unresolved_count"], 25);
    assert_eq!(
        status["participation"]["lanes"]["answer"]["historical_eligible_count"],
        24
    );
    assert_eq!(
        status["participation"]["lanes"]["answer"]["capacity_exempt_count"],
        24
    );
    assert_eq!(status["participation"]["lanes"]["answer"]["own_count"], 1);
    assert_eq!(
        status["participation"]["lanes"]["answer"]["historical_unknown_answers"]
            .as_array()
            .unwrap()
            .len(),
        20
    );
    assert_eq!(
        status["participation"]["lanes"]["answer"]["historical_unknown_answers_truncated"],
        true
    );
    let inspection = store.inspect(next.id).unwrap();
    let risk = &inspection["risk_admissions"][0];
    assert_eq!(risk["accounting"]["capacity_exempt_count"], 24);
    assert_eq!(
        serde_json::from_str::<Vec<i64>>(risk["blocker_ids"].as_str().unwrap())
            .unwrap()
            .len(),
        HISTORICAL_EXAMPLE_LIMIT
    );
    assert_eq!(risk["historical_unknown_answers_truncated"], true);
    let counts: (u64, u64, u64) = store
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM historical_answer_accounting_events),
            (SELECT COUNT(*) FROM risk_accounting_snapshots),
            (SELECT COUNT(*) FROM risk_historical_answers)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(counts, (24, 48, 0));
    let blocker_count: u64 = store
        .db
        .query_row(
            "SELECT SUM(json_array_length(blocker_ids)) FROM risk_admissions",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(blocker_count >= 24);
    for original in &originals {
        assert_eq!(
            store.operation(original.id).unwrap().unwrap().state,
            "unknown"
        );
    }
    assert!(
        !store
            .uncertainty_open(&config, LaneId::Answer, Some(26), None)
            .unwrap()
    );
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(3);
    accepted[0].state = "rejected".into();
    store.save(&accepted[0], "receipt_rejected").unwrap();
    let accounting =
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap();
    assert_eq!((accounting.exempt, accounting.active()), (23, 2));
    let mut later = prepared_epoch(&mut store, LaneId::Answer, 26, "later");
    assert!(store.dispatch_intent(&mut later, &config).unwrap());
    let revoked: u64 = store.db.query_row(
        "SELECT COUNT(*) FROM historical_answer_accounting_events WHERE accepted_answer_id IS NULL",
        [], |r| r.get(0),
    ).unwrap();
    assert_eq!(revoked, 1);
    // A historical snapshot remains reconstructable after its witness is revoked.
    assert_eq!(
        store.inspect(next.id).unwrap()["risk_admissions"][0]["accounting"]["capacity_exempt_count"],
        24
    );
}

#[test]
fn unbounded_first_admits_fresh_work_without_measuring_history() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(4);
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 3600;
    // Thousands of recent unknowns block every bounded policy by count
    // and by account-wide grace alike.
    for epoch in 1..=1500u64 {
        store
            .db
            .execute(
                "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at)
                 VALUES('answer',?1,'unknown',?2,1,'bulk',?3,?3)",
                params![
                    format!("{epoch}:bulk"),
                    json!({"solver":{"epoch":epoch}}).to_string(),
                    now()
                ],
            )
            .unwrap();
    }
    let mut fresh = prepared_epoch(&mut store, LaneId::Answer, 999_999, "fresh");
    assert!(!store.dispatch_intent(&mut fresh, &config).unwrap());
    // Explicit unbounded participation-first skips the cumulative count
    // and the account-wide grace for distinct new work.
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    let skipped =
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap();
    assert!(!skipped.history_evaluated);
    assert_eq!(skipped.total, 0);
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["participation"]["lanes"]["answer"]["allowed"], true);
    assert_eq!(
        status["participation"]["lanes"]["answer"]["own_count"],
        1500
    );
    assert_eq!(status["work"]["answer"]["admission"]["allowed"], true);
    assert!(store.dispatch_intent(&mut fresh, &config).unwrap());
    let policy: Value = serde_json::from_str(
        store.inspect(fresh.id).unwrap()["risk_admissions"][0]["policy"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(policy["history_evaluated"], false);
    assert!(policy["own_count"].is_null());
    assert!(policy["account_unresolved"].is_null());
    assert_eq!(policy["own_limit"], "unbounded");
    // No zero-count snapshot may fabricate absence of historical exposure.
    let snapshots: u64 = store
        .db
        .query_row("SELECT COUNT(*) FROM risk_accounting_snapshots", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(snapshots, 0);
    // Same-work and epoch fences still bind under the skip.
    fresh.state = "unknown".into();
    store.save(&fresh, "dispatch_outcome_unknown").unwrap();
    let mut same_epoch = prepared_epoch(&mut store, LaneId::Answer, 999_999, "second");
    assert!(!store.dispatch_intent(&mut same_epoch, &config).unwrap());
}

#[test]
fn unbounded_first_preserves_effect_floor_and_retry_ceiling() {
    let (_temp, mut config, store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    let policy = config.participation(LaneId::Answer);
    let cutoff = AdmissionCutoff::current();
    let evaluate = |store: &Store| {
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap()
    };
    // One locally dispatching effect still blocks distinct fresh work.
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES('answer','1:effect','dispatching','{}',1,'bulk',0,0)",
            [],
        )
        .unwrap();
    let accounting = evaluate(&store);
    assert!(!accounting.history_evaluated);
    assert!(accounting.writing);
    assert_eq!(
        Store::account_blocker_at(policy, &accounting, false, cutoff),
        Some(("effect_in_flight", None))
    );
    store
        .db
        .execute("DELETE FROM operations WHERE state='dispatching'", [])
        .unwrap();
    // A retained server floor still binds.
    shared_floor(&store, &config, now() + 300);
    let accounting = evaluate(&store);
    assert!(accounting.retry_not_before > cutoff.at);
    assert_eq!(
        Store::account_blocker_at(policy, &accounting, false, cutoff),
        Some((
            "shared_server_restriction",
            Some(accounting.retry_not_before)
        ))
    );
    // The same-work retry ceiling binds even though history was not
    // evaluated: the skipped scan reports total zero.
    let mut ceiling = UncertaintyAccounting::default();
    assert!(!ceiling.history_evaluated);
    ceiling.retry_grace_until = now() + 60;
    assert_eq!(
        Store::account_blocker_at(policy, &ceiling, false, cutoff),
        Some((
            "uncertain_answer_retry_delay",
            Some(ceiling.retry_grace_until)
        ))
    );
    ceiling.retry_grace_until = now() - 60;
    assert_eq!(
        Store::account_blocker_at(policy, &ceiling, false, cutoff),
        None
    );
}

#[test]
fn accepted_linked_requires_direct_same_epoch_dispatched_identifierless_unknown() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .historical_unknown_answer_capacity = HistoricalAnswerCapacity::AcceptedLinked;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    let accepted = accepted_linked_answer(&mut store, &config, &original);
    for (change, restore) in [
        (
            "UPDATE operations SET job_id='job' WHERE id=?1",
            "UPDATE operations SET job_id=NULL WHERE id=?1",
        ),
        (
            "UPDATE operations SET txid='tx' WHERE id=?1",
            "UPDATE operations SET txid=NULL WHERE id=?1",
        ),
        (
            "UPDATE operations SET state='queued' WHERE id=?1",
            "UPDATE operations SET state='unknown' WHERE id=?1",
        ),
        (
            "UPDATE operations SET kind='judge' WHERE id=?1",
            "UPDATE operations SET kind='answer' WHERE id=?1",
        ),
        (
            "UPDATE operations SET kind='mine' WHERE id=?1",
            "UPDATE operations SET kind='answer' WHERE id=?1",
        ),
        (
            "UPDATE operations SET request=json_set(request,'$.solver.epoch',8) WHERE id=?1",
            "UPDATE operations SET request=json_set(request,'$.solver.epoch',7) WHERE id=?1",
        ),
        (
            "UPDATE operation_evidence SET dispatch_sequence=NULL WHERE operation_id=?1",
            "UPDATE operation_evidence SET dispatch_sequence=1 WHERE operation_id=?1",
        ),
    ] {
        store.db.execute(change, [original.id]).unwrap();
        let owner = store.operation(original.id).unwrap().unwrap().kind;
        let accounting =
            Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
                .unwrap();
        assert_eq!(
            (accounting.eligible, accounting.exempt, accounting.active()),
            (0, 0, u64::from(owner == LaneId::Answer)),
            "{change}"
        );
        assert_eq!(accounting.total, 1, "{change}");
        if owner != LaneId::Answer {
            let owning_lane =
                Store::uncertainty_accounting(&store.db, &config, owner, None, None, true).unwrap();
            assert_eq!(
                (
                    owning_lane.eligible,
                    owning_lane.exempt,
                    owning_lane.active()
                ),
                (0, 0, 1),
                "{change}"
            );
            assert_eq!(owning_lane.own_blockers, vec![original.id], "{change}");
        }
        store.db.execute(restore, [original.id]).unwrap();
    }
    for (state, active, eligible) in [
        ("included_pending", 1, 1),
        ("confirmed", 0, 1),
        ("final", 0, 1),
        ("unknown", 2, 0),
        ("queued", 2, 0),
        ("rejected", 1, 0),
    ] {
        store
            .db
            .execute(
                "UPDATE operations SET state=?1 WHERE id=?2",
                params![state, accepted.id],
            )
            .unwrap();
        let accounting =
            Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
                .unwrap();
        assert_eq!(
            (accounting.active(), accounting.eligible),
            (active, eligible),
            "{state}"
        );
    }
    store
        .db
        .execute(
            "UPDATE operations SET state='confirmed',txid=NULL WHERE id=?1",
            [accepted.id],
        )
        .unwrap();
    assert_eq!(
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap()
            .eligible,
        0
    );
    store
        .db
        .execute(
            "UPDATE operations SET txid=?1 WHERE id=?2",
            params!["b".repeat(64), accepted.id],
        )
        .unwrap();
    store
        .db
        .execute(
            "DELETE FROM operation_links WHERE operation_id=?1",
            [accepted.id],
        )
        .unwrap();
    assert_eq!(
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap()
            .eligible,
        0
    );
    // An accepted grandchild does not qualify an ancestor without a direct accepted retry.
    let mut retry = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "retry",
            Some((&original, true)),
        )
        .unwrap();
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 4;
    store
        .db
        .execute(
            "UPDATE operations SET state='rejected',txid=NULL WHERE id=?1",
            [accepted.id],
        )
        .unwrap();
    assert!(store.dispatch_intent(&mut retry, &config).unwrap());
    retry.state = "unknown".into();
    store.save(&retry, "dispatch_outcome_unknown").unwrap();
    accepted_linked_answer(&mut store, &config, &retry);
    let accounting =
        Store::uncertainty_accounting(&store.db, &config, LaneId::Answer, None, None, false)
            .unwrap();
    assert_eq!(
        (
            accounting.total,
            accounting.eligible,
            accounting.exempt,
            accounting.active()
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(accounting.historical[0].operation_id, retry.id);
}

#[test]
fn required_routing_profile_table_fails_instead_of_using_default_profile() {
    let (_temp, config, store) = participation_fixture();
    assert!(store.routing_profile().unwrap().is_none());
    assert_eq!(
        store.routing_status(&config).unwrap()["matches_config"],
        true
    );
    store
        .db
        .execute_batch("DROP TABLE routing_profile")
        .unwrap();
    drop(store);
    let store = Store::read_only(&config).unwrap().unwrap();
    assert!(store.routing_profile().is_err());
    assert!(store.routing_status(&config).is_err());
    assert!(store.routing_change_allowed(&config).is_err());
}

#[test]
fn required_operation_links_table_fails_routing_retry_assessment_when_missing() {
    let (_temp, mut config, mut store) = participation_fixture();
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(1);
    begin(&mut store, LaneId::Answer, "7:retry", "rejected");
    assert!(!store.routing_busy(&config).unwrap());
    store
        .db
        .execute_batch("DROP TABLE operation_links")
        .unwrap();
    drop(store);
    let store = Store::read_only(&config).unwrap().unwrap();
    let mut changed = config.clone();
    changed.network.api.routes.insert(
        crate::endpoints::Endpoint::Challenge,
        "/different-challenge".into(),
    );
    assert!(store.routing_busy(&changed).is_err());
    assert!(store.routing_status(&changed).is_err());
    assert!(store.routing_change_allowed(&changed).is_err());
}

#[test]
fn pending_routes_bind_only_legacy_defaults_and_survive_restart() {
    for state in ["generating", "prepared", "unknown"] {
        let (_temp, config, mut store) = participation_fixture();
        let op = begin(&mut store, LaneId::Answer, "7:pending", state);
        let mut changed = config.clone();
        changed.network.api.routes.insert(
            crate::endpoints::Endpoint::Challenge,
            "/new-challenge".into(),
        );
        assert!(
            store
                .bind_routing(&changed)
                .unwrap_err()
                .is::<RoutingProfileError>()
        );
        assert!(store.routing_profile().unwrap().is_none());
        store.bind_routing(&config).unwrap();
        drop(store);
        let mut store = Store::open(&config).unwrap();
        assert!(
            store
                .bind_routing(&changed)
                .unwrap_err()
                .is::<RoutingProfileError>()
        );
        assert_eq!(store.operation(op.id).unwrap().unwrap().state, state);
        assert!(
            !store.routing_status(&changed).unwrap()["matches_config"]
                .as_bool()
                .unwrap()
        );
        store.bind_routing(&config).unwrap();
    }
}

#[test]
fn confirmed_receipts_keep_the_original_routing_profile_until_final() {
    let (_temp, config, mut store) = participation_fixture();
    store.bind_routing(&config).unwrap();
    let mut op = begin(&mut store, LaneId::Answer, "7:included", "confirmed");
    op.txid = Some("a".repeat(64));
    store.save(&op, "receipt_included").unwrap();
    let mut changed = config.clone();
    changed.network.api.routes.insert(
        crate::endpoints::Endpoint::Receipt,
        "/different-receipts/{id}".into(),
    );
    drop(store);
    let mut store = Store::open(&config).unwrap();
    assert!(
        store
            .bind_routing(&changed)
            .unwrap_err()
            .is::<RoutingProfileError>()
    );
    assert!(
        store
            .reconciliation_batch(&config, LaneId::Answer, &mut Default::default())
            .unwrap()
            .iter()
            .any(|pending| pending.id == op.id)
    );
    op.state = "final".into();
    store.save(&op, "node_reported_final").unwrap();
    store.bind_routing(&changed).unwrap();
    assert_eq!(store.operation(op.id).unwrap().unwrap().state, "final");
}

#[test]
fn first_custom_binding_revokes_legacy_grants_and_observations() {
    let (_temp, mut config, mut store) = participation_fixture();
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    observe(&store, 9, false).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    let grant = store.authorize(&config, 9, LaneId::Answer).unwrap();
    config.network.api.routes.insert(
        crate::endpoints::Endpoint::Challenge,
        "/different-challenge".into(),
    );
    store.bind_routing(&config).unwrap();
    assert!(store.control().unwrap().generation > grant["generation"].as_i64().unwrap());
    let observations: i64 = store
        .db
        .query_row("SELECT COUNT(*) FROM lane_observations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(observations, 0);
    let identity: Option<bool> = store
        .db
        .query_row(
            "SELECT hosted_identity_verified FROM health_evidence WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(identity, None);
    assert_eq!(
        store.status(&config).unwrap()["hosted_identity"],
        json!({"status":"unobserved","observed_at":null,"last_verified_at":null,
            "rejection":null,"legacy_failure":false})
    );
    dispatched_unknown(&mut store, &config, LaneId::Judge, 8);
    let mut answer = prepared_epoch(&mut store, LaneId::Answer, 9, "fresh");
    assert!(!store.dispatch_intent(&mut answer, &config).unwrap());
}

#[test]
fn reusable_model_attempts_hold_routing_until_their_budget_is_exhausted() {
    for initial in ["rejected", "model_unknown"] {
        for convert in [false, true] {
            let (_temp, mut config, mut store) = participation_fixture();
            config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(2);
            config.capabilities.answer.preparation.retry_uncertain = true;
            store.bind_routing(&config).unwrap();
            let op = begin(&mut store, LaneId::Answer, "7:retry", initial);
            if convert {
                store.retry_models(&config).unwrap();
            }
            let mut changed = config.clone();
            changed.network.api.routes.insert(
                crate::endpoints::Endpoint::Challenge,
                "/different-challenge".into(),
            );
            assert!(
                store
                    .bind_routing(&changed)
                    .unwrap_err()
                    .is::<RoutingProfileError>()
            );
            // A still-unknown model invocation is never a drained lane.
            if initial == "model_unknown" && !convert {
                continue;
            }
            changed
                .capabilities
                .answer
                .preparation
                .max_attempts_per_work = CountLimit::Bounded(1);
            store.bind_routing(&changed).unwrap();
            assert_eq!(store.model_budget_used(LaneId::Answer, &op.key).unwrap(), 1);
        }
    }
}

#[test]
fn historical_allowance_preserves_unknowns_and_records_dispatch_witnesses() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    let accepted = accepted_linked_answer(&mut store, &config, &original);
    observe(&store, 7, true).unwrap();
    store.runtime_state(&config, false).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["participation"]["lanes"]["answer"]["allowed"],
        true
    );
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    let mut next = prepared_epoch(&mut store, LaneId::Answer, 8, "next");
    assert!(!store.dispatch_intent(&mut next, &config).unwrap());
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 1;
    assert!(store.dispatch_intent(&mut next, &config).unwrap());
    next.state = "unknown".into();
    store.save(&next, "dispatch_outcome_unknown").unwrap();
    let risk = store.inspect(next.id).unwrap();
    assert_eq!(
        risk["risk_admissions"][0]["historical_unknown_answers"],
        json!([{"operation_id":original.id,"accepted_answer_id":accepted.id}])
    );
    let blockers: Vec<i64> =
        serde_json::from_str(risk["risk_admissions"][0]["blocker_ids"].as_str().unwrap()).unwrap();
    assert_eq!(blockers, vec![original.id]);
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["participation"]["unresolved_count"], 2);
    assert_eq!(status["participation"]["lanes"]["answer"]["own_count"], 1);
    assert_eq!(
        store.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
    let mut third = prepared_epoch(&mut store, LaneId::Answer, 9, "third");
    assert!(!store.dispatch_intent(&mut third, &config).unwrap());
}

#[test]
fn historical_allowance_never_weakens_policy_floors_or_binding_evidence() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    let mut accepted = accepted_linked_answer(&mut store, &config, &original);
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 1;
    let next = prepared_epoch(&mut store, LaneId::Answer, 8, "next");
    assert!(store.admission_allowed(&config, &next).unwrap());
    for mode in [ParticipationMode::Strict, ParticipationMode::Manual] {
        config.capabilities.answer.participation.mode = mode;
        assert!(!store.admission_allowed(&config, &next).unwrap());
    }
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 0;
    assert!(!store.admission_allowed(&config, &next).unwrap());
    config
        .capabilities
        .answer
        .participation
        .max_historical_unknown_answers = 1;
    accepted.state = "rejected".into();
    store.save(&accepted, "receipt_rejected").unwrap();
    assert!(!store.admission_allowed(&config, &next).unwrap());
    accepted.state = "confirmed".into();
    store.save(&accepted, "receipt_included").unwrap();
    let mut bound = store.operation(original.id).unwrap().unwrap();
    bound.job_id = Some("a".repeat(32));
    store.save(&bound, "job_bound").unwrap();
    assert!(!store.admission_allowed(&config, &next).unwrap());
    bound.job_id = None;
    store.save(&bound, "fixture_unbound").unwrap();
    assert!(store.admission_allowed(&config, &next).unwrap());
    shared_floor(&store, &config, now() + 3600);
    assert!(!store.admission_allowed(&config, &next).unwrap());
    assert_eq!(
        store.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
}

#[test]
fn read_diagnostics_distinguish_http_success_from_usable_evidence_and_bound_codes() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    store
        .read_started(&ReadKey::Discovery {
            lane: LaneId::Answer,
            source: DiscoverySource::Challenge,
        })
        .unwrap();
    assert_eq!(
        store.reads_projection().unwrap()["reads"][0]["state"],
        "in_flight"
    );
    store
        .read_finished(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            Some(200),
            Some("invalid_json"),
        )
        .unwrap();
    store
        .fail_read(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            10,
            30,
            0,
            None,
        )
        .unwrap();
    let failed = store.reads_projection().unwrap()["reads"].take();
    assert!(failed[0]["last_http_success_at"].is_i64());
    assert!(failed[0]["last_success_at"].is_null());
    assert_eq!(failed[0]["failure_category"], "invalid_json");
    store
        .db
        .execute(
            "UPDATE read_state SET failure_category='https://private.invalid/secret'",
            [],
        )
        .unwrap();
    assert_eq!(
        store.reads_projection().unwrap()["reads"][0]["failure_category"],
        "unusable_response"
    );
    store
        .reset_read(&ReadKey::Discovery {
            lane: LaneId::Answer,
            source: DiscoverySource::Challenge,
        })
        .unwrap();
    let recovered = store.reads_projection().unwrap()["reads"].take();
    assert!(recovered[0]["last_success_at"].is_i64());
    assert_eq!(
        recovered[0]["last_failure_at"],
        failed[0]["last_failure_at"]
    );
    assert_eq!(recovered[0]["failures"], 0);
}

#[test]
fn risk_history_rolls_back_with_stale_cas_and_closed_capabilities() {
    let (_temp, mut config, mut store) = participation_fixture();
    dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    let mut next = prepared_epoch(&mut store, LaneId::Answer, 2, "new");
    for mode in [Mode::Off, Mode::ReadOnly] {
        config.capabilities.answer.mode = mode;
        assert!(!store.dispatch_intent(&mut next, &config).unwrap());
    }
    config.capabilities.answer.mode = Mode::Active;
    let mut stale = next.clone();
    assert!(store.dispatch_intent(&mut next, &config).unwrap());
    next.state = "unknown".into();
    store.save(&next, "dispatch_outcome_unknown").unwrap();
    assert!(store.dispatch_intent(&mut stale, &config).is_err());
    assert_eq!(
        store.inspect(next.id).unwrap()["risk_admissions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(store.operation(next.id).unwrap().unwrap().state, "unknown");
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(2);
    assert!(store.authorize(&config, 3, LaneId::Mine).is_err());
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(4);
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 1;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    assert!(store.authorize(&config, 2, LaneId::Answer).is_err());
}

#[test]
fn manual_grants_are_one_dispatch_and_generation_and_epoch_scoped() {
    let (_temp, mut config, mut store) = participation_fixture();
    dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    config.capabilities.mine.participation.mode = ParticipationMode::Manual;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 600;
    let mut next = prepared_epoch(&mut store, LaneId::Answer, 2, "new");
    assert!(!store.dispatch_intent(&mut next, &config).unwrap());
    store.authorize(&config, 3, LaneId::Answer).unwrap();
    assert!(!store.dispatch_intent(&mut next, &config).unwrap());
    let grant = store.authorize(&config, 2, LaneId::Answer).unwrap();
    assert!(store.dispatch_intent(&mut next, &config).unwrap());
    next.state = "unknown".into();
    store.save(&next, "dispatch_outcome_unknown").unwrap();
    assert_eq!(
        store.inspect(next.id).unwrap()["risk_admissions"][0]["manual_grant_id"],
        grant["grant_id"]
    );
    let mut another = prepared_epoch(&mut store, LaneId::Mine, 2, "new");
    assert!(!store.dispatch_intent(&mut another, &config).unwrap());
    store.authorize(&config, 2, LaneId::Mine).unwrap();
    store.set_paused_unbound(true).unwrap();
    assert!(store.authorize(&config, 2, LaneId::Mine).is_err());
    store.set_paused_unbound(false).unwrap();
    assert!(!store.dispatch_intent(&mut another, &config).unwrap());
    another.state = "discarded".into();
    store.save(&another, "unsent_admission_closed").unwrap();
    let mut after_resume = prepared_epoch(&mut store, LaneId::Mine, 2, "new");
    assert!(!store.dispatch_intent(&mut after_resume, &config).unwrap());
    store.authorize(&config, 2, LaneId::Mine).unwrap();
    assert!(store.dispatch_intent(&mut after_resume, &config).unwrap());
}

#[test]
fn captured_retry_validates_canonical_input_and_copies_canonical_artifacts() {
    let (_temp, config, mut store) = participation_fixture();
    let mut original = store
        .begin(
            LaneId::Answer,
            "7:original",
            "prepared",
            &json!({"solver":{"id":"captured-request","epoch":7,"words":["burn"],
                "min_chars":4,"max_chars":100},"challenge_fingerprint":"original"}),
            store.control().unwrap(),
            "original_revision",
        )
        .unwrap();
    original.payload = Some(json!({"answer":"captured burning"}));
    original.result = Some(json!({"answer":"captured burning","model":"original-model"}));
    assert!(store.dispatch_intent(&mut original, &config).unwrap());
    original.state = "unknown".into();
    store.save(&original, "dispatch_outcome_unknown").unwrap();
    let original = store.operation(original.id).unwrap().unwrap();

    for changed in [
        "request",
        "fingerprint",
        "words",
        "constraints",
        "key",
        "all",
    ] {
        let mut detached = original.clone();
        if matches!(changed, "request" | "all") {
            detached.request["solver"]["id"] = json!("changed-request");
        }
        if matches!(changed, "fingerprint" | "all") {
            detached.request["challenge_fingerprint"] = json!("changed");
        }
        if matches!(changed, "words" | "all") {
            detached.request["solver"]["words"] = json!(["water"]);
        }
        if matches!(changed, "constraints" | "all") {
            detached.request["solver"]["min_chars"] = json!(5);
            detached.request["solver"]["max_chars"] = json!(80);
        }
        if matches!(changed, "key" | "all") {
            detached.key = "7:changed".into();
        }
        assert_eq!(detached.request["solver"]["epoch"], 7);
        let error = store
            .begin_linked(
                LaneId::Answer,
                &detached.key,
                ("prepared", &detached.request),
                store.control().unwrap(),
                "retry_revision",
                Some((&detached, true)),
            )
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("captured retry requires matching complete answer"),
            "{changed}: {error}"
        );
        assert!(store.preparation(LaneId::Answer).unwrap().is_none());
        let counts: (i64, i64) = store
            .db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM operations),(SELECT COUNT(*) FROM operation_links)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 0), "{changed}");
    }

    let mut detached = original.clone();
    detached.request["solver"]["words"] = json!(["water"]);
    detached.key = "7:changed".into();
    detached.payload = None;
    detached.result = Some(json!({"answer":"detached result"}));
    let retry = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "retry_revision",
            Some((&detached, true)),
        )
        .unwrap();
    assert_ne!(retry.id, original.id);
    assert_eq!(retry.key, original.key);
    assert_eq!(retry.request, original.request);
    assert_eq!(retry.payload, original.payload);
    assert_eq!(retry.result, original.result);
    let inspection = store.inspect(retry.id).unwrap();
    assert_eq!(inspection["retry_of"], original.id);
    assert_eq!(inspection["payload_reused"], true);
}

#[test]
fn uncertain_answer_reuses_payload_with_distinct_bounded_durable_attempts() {
    let (_temp, mut config, mut store) = participation_fixture();
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    assert!(!store.answer_retry_allowed(&config, &original).unwrap());
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 600;
    assert!(!store.answer_retry_allowed(&config, &original).unwrap());
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;
    assert!(store.answer_retry_allowed(&config, &original).unwrap());
    let retry = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "retry_revision",
            Some((&original, true)),
        )
        .unwrap();
    assert_ne!(retry.id, original.id);
    assert_eq!(retry.payload, original.payload);
    assert_eq!(
        store
            .model_budget_used(LaneId::Answer, &original.key)
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&config).unwrap();
    let mut retry = store.operation(retry.id).unwrap().unwrap();
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    assert!(!store.dispatch_intent(&mut retry, &config).unwrap());
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = false;
    assert!(!store.dispatch_intent(&mut retry, &config).unwrap());
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    assert!(store.dispatch_intent(&mut retry, &config).unwrap());
    retry.state = "unknown".into();
    store.save(&retry, "dispatch_outcome_unknown").unwrap();
    assert!(!store.answer_retry_allowed(&config, &retry).unwrap());
    assert_eq!(
        store.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
    let inspection = store.inspect(retry.id).unwrap();
    assert_eq!(inspection["retry_of"], original.id);
    assert_eq!(inspection["payload_reused"], true);
    let mut rotated = store
        .begin_linked(
            LaneId::Answer,
            "7:rotated",
            ("prepared", &original.request),
            store.control().unwrap(),
            "rotated_revision",
            Some((&retry, false)),
        )
        .unwrap();
    assert!(!store.dispatch_intent(&mut rotated, &config).unwrap());
}

#[test]
fn uncertain_answer_retry_projection_separates_floors_freshness_and_budget() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 62);
    observe(&store, 62, false).unwrap();
    store.runtime_state(&config, false).unwrap();
    let floor = now() + 3600;
    store.record_retry_deadline(original.id, floor).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["answer"]["phase"], "unknown");
    assert_eq!(
        status["work"]["answer"]["next_action"],
        "authoritative_recovery"
    );
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "operation_retry_minimum"
    );
    assert_eq!(status["work"]["answer"]["retry"]["next_at"], floor);
    assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], false);
    assert!(!store.answer_retry_allowed(&config, &original).unwrap());

    store
        .db
        .execute(
            "UPDATE operation_timing SET retry_not_before=0 WHERE operation_id=?1",
            [original.id],
        )
        .unwrap();
    let status = store.status(&config).unwrap();
    assert!(store.answer_retry_allowed(&config, &original).unwrap());
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "fresh_evidence_required"
    );
    assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], true);
    assert_eq!(
        status["work"]["answer"]["retry"]["requires_fresh_eligibility"],
        true
    );
    store
        .fail_read(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            90,
            300,
            0,
            None,
        )
        .unwrap();
    drop(store);
    let readonly = Store::read_only(&config).unwrap().unwrap();
    let status = readonly.status(&config).unwrap();
    assert_eq!(status["work"]["answer"]["retry"]["reason"], "read_backoff");
    assert_eq!(
        status["work"]["answer"]["retry"]["next_at"],
        readonly
            .read_backoff(&ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge
            })
            .unwrap()
            .next_at
    );
    assert_eq!(
        readonly.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
    assert_eq!(
        readonly
            .attempt_count(LaneId::Answer, &original.key)
            .unwrap(),
        1
    );
    drop(readonly);
    let mut store = Store::open(&config).unwrap();
    let discovery = ReadKey::Discovery {
        lane: LaneId::Answer,
        source: DiscoverySource::Challenge,
    };
    assert!(!store.read_started(&discovery).unwrap());
    store
        .db
        .execute(
            "UPDATE read_state SET local_next_at=0 WHERE owner='answer' AND purpose='discovery'",
            [],
        )
        .unwrap();
    assert!(store.read_started(&discovery).unwrap());
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "freshness_in_flight"
    );
    assert!(status["work"]["answer"]["retry"]["next_at"].is_null());
    store
        .read_finished(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            Some(200),
            None,
        )
        .unwrap();
    store
        .reset_read(&ReadKey::Discovery {
            lane: LaneId::Answer,
            source: DiscoverySource::Challenge,
        })
        .unwrap();

    observe(&store, 62, true).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "hosted_answer_observed"
    );
    assert_eq!(
        store.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
    observe(&store, 62, false).unwrap();
    let mut retry = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "retry_revision",
            Some((&original, true)),
        )
        .unwrap();
    // A prepared linked retry must not hide the original's newly retained
    // server floor or replace its identity with the unsent operation.
    store.record_retry_deadline(original.id, floor).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["answer"]["operation_id"], retry.id);
    assert_eq!(
        status["work"]["answer"]["retry"]["original_operation_id"],
        original.id
    );
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "operation_retry_minimum"
    );
    assert_eq!(status["work"]["answer"]["retry"]["next_at"], floor);
    assert!(!store.dispatch_intent(&mut retry, &config).unwrap());
    store
        .db
        .execute(
            "UPDATE operation_timing SET retry_not_before=0 WHERE operation_id=?1",
            [original.id],
        )
        .unwrap();
    assert!(store.dispatch_intent(&mut retry, &config).unwrap());
    retry.state = "unknown".into();
    store.save(&retry, "dispatch_outcome_unknown").unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "answer_attempt_budget_exhausted"
    );
    assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], false);
    assert!(!store.answer_retry_allowed(&config, &retry).unwrap());
    observe(&store, 62, true).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "answer_attempt_budget_exhausted"
    );
    assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], false);
    assert_eq!(
        store.operation(original.id).unwrap().unwrap().state,
        "unknown"
    );
    assert!(!status.to_string().contains("captured answer"));
}

#[test]
fn uncertain_answer_retry_projection_uses_effective_policy_and_preserves_fences() {
    let (_temp, mut config, mut store) = participation_fixture();
    let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 62);
    observe(&store, 62, false).unwrap();
    for (mode, enabled, capacity, delay, expected) in [
        (ParticipationMode::Strict, true, 8, 0, "account_uncertainty"),
        (
            ParticipationMode::ParticipationFirst,
            false,
            8,
            0,
            "uncertain_retry_disabled",
        ),
        (
            ParticipationMode::ParticipationFirst,
            true,
            1,
            0,
            "lane_unresolved_capacity",
        ),
        (
            ParticipationMode::ParticipationFirst,
            true,
            8,
            3600,
            "uncertain_answer_retry_delay",
        ),
        (
            ParticipationMode::Manual,
            true,
            8,
            0,
            "manual_authorization_required",
        ),
    ] {
        config.capabilities.answer.participation.mode = mode;
        config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers = enabled;
        config
            .capabilities
            .answer
            .participation
            .max_unresolved_operations = CountLimit::from(capacity);
        config
            .capabilities
            .answer
            .participation
            .uncertain_answer_retry_seconds = delay;
        store.runtime_state(&config, false).unwrap();
        let status = store.status(&Config::default()).unwrap();
        assert_eq!(status["work"]["answer"]["retry"]["reason"], expected);
        assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], false);
        assert!(!store.answer_retry_allowed(&config, &original).unwrap());
        assert_eq!(
            store.operation(original.id).unwrap().unwrap().state,
            "unknown"
        );
    }
}

#[test]
fn accepted_answer_blocks_every_same_epoch_duplicate_even_prepared_retry() {
    for state in ["included_pending", "confirmed", "final"] {
        let (_temp, mut config, mut store) = participation_fixture();
        config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers = true;
        let mut original = dispatched_unknown(&mut store, &config, LaneId::Answer, 9);
        let mut retry = store
            .begin_linked(
                LaneId::Answer,
                &original.key,
                ("prepared", &original.request),
                store.control().unwrap(),
                "revision",
                Some((&original, true)),
            )
            .unwrap();
        original.state = state.into();
        original.txid = Some("a".repeat(64));
        store.save(&original, "receipt_included").unwrap();
        assert!(!store.answer_retry_allowed(&config, &original).unwrap());
        assert!(!store.dispatch_intent(&mut retry, &config).unwrap());
    }
}

#[test]
fn completed_mining_health_requires_current_idle_work() {
    use crate::health::{self, Options};
    let (_temp, mut config, mut store) = participation_fixture();
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.schedule.each_epoch = true;
    let observe_mine = |store: &Store, epoch| {
        store.set_authority_epoch(1).unwrap();
        store
            .seed_lane_observation_for_test(
                LaneId::Mine,
                LaneObservationStamp {
                    authority_epoch: 1,
                    generation: store.control().unwrap().generation,
                    request_sequence: epoch,
                    started_at: now(),
                    completed_at: now(),
                },
                LaneObservation {
                    epoch,
                    answered: false,
                    fingerprint: "fingerprint",
                    challenge: &json!({}),
                },
            )
            .unwrap();
    };
    observe_mine(&store, 10);
    observe_read_only_lanes(&store).unwrap();
    let mut mine = dispatched_unknown(&mut store, &config, LaneId::Mine, 10);
    mine.state = "completed".into();
    store.save(&mine, "mine_completed").unwrap();
    store.runtime_state(&config, false).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    let changes = store.db.total_changes();
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["mine"]["phase"], "completed");
    assert_eq!(status["work"]["mine"]["operation_id"], mine.id);
    assert_eq!(status["work"]["mine"]["operation_epoch"], 10);
    let options = Options {
        min_free_mib: 0,
        ..Options::default()
    };
    let health = health::check(&config.state_dir.join("config.toml"), &config, options).unwrap();
    assert_eq!(health["components"]["mine"]["state"], "ok", "{health}");
    assert_eq!(store.db.total_changes(), changes);

    config.capabilities.mine.schedule.each_epoch = false;
    store
        .db
        .execute(
            "INSERT INTO schedule(kind,next_at) VALUES ('mine:participation',?1)",
            [now() + 3600],
        )
        .unwrap();
    store.runtime_state(&config, false).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["work"]["mine"]["phase"],
        "completed"
    );
    store
        .db
        .execute(
            "UPDATE schedule SET next_at=0 WHERE kind='mine:participation'",
            [],
        )
        .unwrap();
    // Completion expires, but a viable scheduled path need not be unhealthy.
    assert_ne!(
        store.status(&config).unwrap()["work"]["mine"]["phase"],
        "completed"
    );

    let mut rejected = dispatched_unknown(&mut store, &config, LaneId::Mine, 10);
    rejected.state = "rejected".into();
    store.save(&rejected, "submission_rejected").unwrap();
    assert!(store.participation_next_at(LaneId::Mine).unwrap() > now());
    assert_ne!(
        store.status(&config).unwrap()["work"]["mine"]["phase"],
        "completed"
    );

    config.capabilities.mine.schedule.each_epoch = true;
    store.runtime_state(&config, false).unwrap();
    observe_mine(&store, 11);
    assert_ne!(
        store.status(&config).unwrap()["work"]["mine"]["phase"],
        "completed"
    );
    let current = dispatched_unknown(&mut store, &config, LaneId::Mine, 11);
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["mine"]["operation_id"], current.id);
    assert_eq!(status["work"]["mine"]["phase"], "unknown");
}

#[test]
fn mine_each_epoch_and_safe_same_operation_retry_are_distinct() {
    let (_temp, mut config, mut store) = participation_fixture();
    config.capabilities.mine.schedule.each_epoch = true;
    let mut mine = dispatched_unknown(&mut store, &config, LaneId::Mine, 10);
    mine.state = "retry".into();
    store.save(&mine, "submission_backoff").unwrap();
    assert!(store.dispatch_intent(&mut mine, &config).unwrap());
    mine.state = "completed".into();
    store.save(&mine, "mine_completed").unwrap();
    assert!(store.mine_epoch_attempted(10).unwrap());
    let mut duplicate = prepared_epoch(&mut store, LaneId::Mine, 10, "rotated");
    assert!(!store.dispatch_intent(&mut duplicate, &config).unwrap());
    duplicate.state = "discarded".into();
    store.save(&duplicate, "request_no_longer_current").unwrap();
    let mut next = prepared_epoch(&mut store, LaneId::Mine, 11, "new");
    assert!(store.dispatch_intent(&mut next, &config).unwrap());
}

#[test]
fn status_requires_effective_lane_policy_without_desired_fallback() {
    let (_temp, mut config, mut store) = participation_fixture();
    dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    store.runtime_state(&config, false).unwrap();
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    assert_eq!(
        store.status(&config).unwrap()["participation"]["lanes"]["answer"]["allowed"],
        true
    );
    // Retained applied policy remains usable without interpreting its old label.
    store
        .db
        .execute(
            "UPDATE runtime_policy SET policy=json_set(policy,'$.schema_version',2)",
            [],
        )
        .unwrap();
    assert_eq!(
        store.status(&config).unwrap()["participation"]["lanes"]["answer"]["allowed"],
        true
    );
    store.db.execute("DELETE FROM runtime_policy", []).unwrap();
    let changes = store.db.total_changes();
    let status = store.status(&config).unwrap();
    assert_eq!(status["participation"]["policy_source"], "unavailable");
    assert!(status["participation"]["lanes"]["answer"].is_null());
    assert_eq!(store.db.total_changes(), changes);
    for (pointer, replacement) in [
        ("/identity", Value::Null),
        ("/runtime", Value::Null),
        ("/capabilities/answer", Value::Null),
        ("/capabilities/judge/mode", Value::Null),
        ("/capabilities/mine/participation", Value::Null),
        ("/capabilities/answer/participation", json!({})),
        ("/capabilities/judge/timeouts", json!({})),
        ("/capabilities/mine/schedule", json!({})),
        ("/identity", json!({})),
        ("/runtime", json!({})),
        ("/lane_revisions", Value::Null),
        ("/lane_revisions/answer", Value::Null),
        ("/lane_revisions/judge", json!("")),
    ] {
        store.runtime_state(&config, false).unwrap();
        let raw: String = store
            .db
            .query_row("SELECT policy FROM runtime_policy", [], |row| row.get(0))
            .unwrap();
        let mut policy: Value = serde_json::from_str(&raw).unwrap();
        *policy.pointer_mut(pointer).unwrap() = replacement;
        store
            .db
            .execute("UPDATE runtime_policy SET policy=?1", [policy.to_string()])
            .unwrap();
        let changes = store.db.total_changes();
        let status = store.status(&config).unwrap();
        assert_eq!(status["participation"]["policy_source"], "unavailable");
        assert!(status["participation"]["lanes"]["answer"].is_null());
        assert_eq!(store.db.total_changes(), changes);
    }
}

#[test]
fn proven_nonacceptance_allows_new_fingerprint_within_distinct_attempt_budget() {
    let (_temp, mut config, mut store) = participation_fixture();
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    let mut old = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    old.state = "retry".into();
    store.save(&old, "submission_backoff").unwrap();
    old.state = "discarded".into();
    store.save(&old, "request_no_longer_current").unwrap();
    assert!(!store.answer_epoch_attempted(7).unwrap());
    let mut current = prepared_epoch(&mut store, LaneId::Answer, 7, "rotated");
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 1;
    assert!(!store.dispatch_intent(&mut current, &config).unwrap());
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    assert!(store.dispatch_intent(&mut current, &config).unwrap());
    assert!(
        store.inspect(current.id).unwrap()["risk_admissions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.operation(old.id).unwrap().unwrap().state, "discarded");
}

#[test]
fn bound_legacy_stale_answer_retains_epoch_dispatch_budget() {
    let (_temp, mut config, mut store) = participation_fixture();
    let mut old = dispatched_unknown(&mut store, &config, LaneId::Answer, 7);
    old.job_id = Some("legacy-bound-job".into());
    old.state = "stale".into();
    store.save(&old, "processed_submission_rejected").unwrap();
    // Adopted schema-v1 operations have no per-operation dispatch witness.
    store
        .db
        .execute(
            "UPDATE operation_evidence SET dispatch_sequence=NULL WHERE operation_id=?1",
            [old.id],
        )
        .unwrap();
    store.db.execute("DELETE FROM events", []).unwrap();
    drop(store);
    let mut store = Store::open(&config).unwrap();
    let mut current = prepared_epoch(&mut store, LaneId::Answer, 7, "rotated");
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 1;
    assert!(!store.dispatch_intent(&mut current, &config).unwrap());
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    assert!(store.dispatch_intent(&mut current, &config).unwrap());
}

#[test]
fn oldest_unresolved_is_not_the_current_grace_blocker() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Bounded(4);
    let old = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    let old_since = now() - 86400;
    store
        .db
        .execute(
            "UPDATE operation_evidence SET blocked_since=?1 WHERE operation_id=?2",
            params![old_since, old.id],
        )
        .unwrap();
    let recent = dispatched_unknown(&mut store, &config, LaneId::Mine, 2);
    let prepared = prepared_epoch(&mut store, LaneId::Answer, 3, "current");
    observe(&store, 3, false).unwrap();
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 300;
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["oldest_unresolved_operation"], old.id);
    assert_eq!(status["oldest_unresolved_since"], old_since);
    assert_eq!(status["admission_blocked"], true);
    assert_eq!(
        status["work"]["answer"]["reason"],
        "account_uncertainty_grace"
    );
    assert!(status["work"]["answer"]["next_at"].as_i64().unwrap() >= now() + 299);
    assert!(!store.admission_allowed(&config, &prepared).unwrap());
    assert!(status.get("blocking_operation").is_none());
    assert!(status.get("blocked_since").is_none());

    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    store.runtime_state(&config, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["admission_blocked"], false);
    assert_eq!(status["oldest_unresolved_operation"], old.id);
    assert_eq!(
        store.operation(recent.id).unwrap().unwrap().state,
        "unknown"
    );
    assert!(store.admission_allowed(&config, &prepared).unwrap());
}

#[test]
fn inventory_selection_is_durable_bounded_evidence_not_admission_or_global_absence() {
    let (_temp, mut config, store) = participation_fixture();
    store.runtime_state(&config, false).unwrap();
    let revision = config.lane_revision(LaneId::Judge).unwrap();
    let generation = store.control().unwrap().generation;
    store
        .record_assignment_selection(&revision, generation, 2, false, false)
        .unwrap();
    store.defer(LaneId::Judge, 120).unwrap();
    drop(store);
    let mut store = Store::open(&config).unwrap();
    let work = store.status(&config).unwrap()["work"]["judge"].clone();
    assert_eq!(work["phase"], "observing");
    assert_eq!(work["reason"], "cadence");
    assert_eq!(work["assessment"]["observed_opportunities"], 2);
    assert_eq!(work["assessment"]["completeness"], "bounded_partial");
    assert!(work["next_at"].as_i64().unwrap() > now());
    store
        .fail_read(
            &ReadKey::Discovery {
                lane: LaneId::Judge,
                source: DiscoverySource::Assignments,
            },
            600,
            900,
            0,
            None,
        )
        .unwrap();
    let floor = store
        .read_backoff(&ReadKey::Discovery {
            lane: LaneId::Judge,
            source: DiscoverySource::Assignments,
        })
        .unwrap()
        .next_at;
    let work = store.status(&config).unwrap()["work"]["judge"].clone();
    assert_eq!(work["reason"], "read_backoff");
    assert!(work["next_at"].as_i64().unwrap() >= floor);
    assert!(
        !store
            .read_started(&ReadKey::Discovery {
                lane: LaneId::Judge,
                source: DiscoverySource::Assignments
            })
            .unwrap()
    );
    assert_eq!(
        store.status(&config).unwrap()["work"]["judge"]["assessment"]["observed_opportunities"],
        2
    );
    store
        .cancel_read(&ReadKey::Discovery {
            lane: LaneId::Judge,
            source: DiscoverySource::Assignments,
        })
        .unwrap();
    assert_eq!(
        store
            .read_backoff(&ReadKey::Discovery {
                lane: LaneId::Judge,
                source: DiscoverySource::Assignments
            })
            .unwrap()
            .next_at,
        floor
    );
    store
        .record_assignment_selection(&revision, generation, 0, true, false)
        .unwrap();
    config.capabilities.answer.preparation.max_attempts_per_work = config
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work
        .finite()
        .map(|limit| CountLimit::Bounded(limit + 1))
        .unwrap_or(CountLimit::Unbounded);
    store.runtime_state(&config, false).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["work"]["judge"]["assessment"]["observed_opportunities"],
        0
    );
    store.set_paused_unbound(true).unwrap();
    store.set_paused_unbound(false).unwrap();
    let revision = config.lane_revision(LaneId::Judge).unwrap();
    store
        .record_assignment_selection(
            &revision,
            store.control().unwrap().generation,
            1,
            true,
            true,
        )
        .unwrap();
    store
        .record_assignment_selection(&revision, generation, 0, true, false)
        .unwrap();
    let assessment = store.status(&config).unwrap()["work"]["judge"]["assessment"].clone();
    assert_eq!(assessment["observed_opportunities"], 1);
    assert_eq!(assessment["locally_judgeable"], true);
}

#[test]
fn submission_evidence_is_atomic_without_reconstructing_request_minima() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    let mut op = prepared_epoch(&mut store, LaneId::Judge, 1, "limited");
    assert!(store.dispatch_intent(&mut op, &config).unwrap());
    let before: Option<String> = store
        .db
        .query_row(
            "SELECT evidence FROM operation_evidence WHERE operation_id=?1",
            [op.id],
            |row| row.get(0),
        )
        .unwrap();
    let evidence = refusal_evidence(LaneId::Judge, 429, Some("rate_limited"));
    store
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER deny_response_floor BEFORE UPDATE ON operation_evidence
         BEGIN SELECT RAISE(ABORT,'synthetic evidence failure'); END;",
        )
        .unwrap();
    assert!(
        store
            .record_submission_evidence(op.id, &evidence, &json!({"job_id":"candidate"}))
            .is_err()
    );
    let after: Option<String> = store
        .db
        .query_row(
            "SELECT evidence FROM operation_evidence WHERE operation_id=?1",
            [op.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        after, before,
        "diagnostic committed despite failed evidence capture"
    );
    store
        .db
        .execute_batch("DROP TRIGGER deny_response_floor")
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT COUNT(*) FROM operation_candidates WHERE operation_id=?1",
                [op.id],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    store
        .record_submission_evidence(op.id, &evidence, &json!({"job_id":"candidate"}))
        .unwrap();
    let floor = store.operation_poll_timing(op.id).unwrap().1;
    assert_eq!(floor, 0);
    // Simulate stopping after response capture, before outcome() saves retry.
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.recover().unwrap();
    assert_eq!(store.operation(op.id).unwrap().unwrap().state, "unknown");
    assert_eq!(store.operation_poll_timing(op.id).unwrap().1, floor);
    let mut answer = prepared_epoch(&mut store, LaneId::Answer, 2, "fresh");
    assert!(store.admission_allowed(&config, &answer).unwrap());
    store
        .db
        .execute(
            "UPDATE operation_timing SET retry_not_before=0 WHERE operation_id=?1",
            [op.id],
        )
        .unwrap();
    assert!(store.dispatch_intent(&mut answer, &config).unwrap());
}

#[test]
fn safe_retry_redispatch_restarts_uncertainty_grace_without_resetting_work_age() {
    let (_temp, mut config, mut store) = participation_fixture();
    let mut old = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    old.state = "retry".into();
    store.save(&old, "submission_backoff").unwrap();
    store
        .db
        .execute(
            "UPDATE operation_evidence SET blocked_since=?1 WHERE operation_id=?2",
            params![now() - 3600, old.id],
        )
        .unwrap();
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 300;
    assert!(store.dispatch_intent(&mut old, &config).unwrap());
    old.state = "unknown".into();
    store.save(&old, "dispatch_outcome_unknown").unwrap();
    let mut answer = prepared_epoch(&mut store, LaneId::Answer, 2, "new");
    assert!(!store.dispatch_intent(&mut answer, &config).unwrap());
    let blocked_since = store.inspect(old.id).unwrap()["details"]["blocked_since"]
        .as_i64()
        .unwrap();
    assert!(blocked_since >= now() - 1);
    drop(store);
    let mut store = Store::open(&config).unwrap();
    assert!(!store.dispatch_intent(&mut answer, &config).unwrap());
}

#[test]
fn wait_ages_are_state_scoped_and_reject_future_or_missing_evidence() {
    let evidence = WaitEvidence {
        generating: Some(10),
        captured: Some(30),
        queued: Some(50),
        dispatch: Some(40),
    };
    let generating = evidence.projection("generating", None, 100);
    assert_eq!(generating["generation_age_seconds"], 90);
    assert!(generating["unsent_since_capture_seconds"].is_null());
    let unsent = WaitEvidence {
        captured: Some(30),
        ..WaitEvidence::default()
    };
    for state in ["generated", "prepared"] {
        let wait = unsent.projection(state, None, 100);
        assert_eq!(wait["unsent_since_capture_seconds"], 70);
        assert!(wait["generation_age_seconds"].is_null());
        assert!(wait["effect_age_seconds"].is_null());
    }
    for state in ["generated", "prepared", "retry"] {
        assert!(
            evidence.projection(state, Some(40), 100)["unsent_since_capture_seconds"].is_null()
        );
    }
    assert!(unsent.projection("retry", None, 100)["unsent_since_capture_seconds"].is_null());
    let queued = evidence.projection("queued", Some(45), 100);
    assert_eq!(queued["queued_age_seconds"], 50);
    assert_eq!(queued["effect_age_seconds"], 55);
    assert!(queued["unsent_since_capture_seconds"].is_null());
    for state in ["unknown", "included_pending", "dispatching"] {
        let wait = evidence.projection(state, None, 100);
        assert_eq!(wait["effect_age_seconds"], 60);
        assert!(wait["queued_age_seconds"].is_null());
    }
    for state in [
        "confirmed",
        "final",
        "completed",
        "discarded",
        "model_unknown",
    ] {
        let wait = evidence.projection(state, Some(40), 100);
        for field in [
            "generation_age_seconds",
            "unsent_since_capture_seconds",
            "queued_age_seconds",
            "effect_age_seconds",
        ] {
            assert!(wait[field].is_null(), "{state}: {field}");
        }
    }
    assert_eq!(
        evidence.projection("queued", None, 50)["queued_age_seconds"],
        0
    );
    assert!(evidence.projection("queued", None, 49)["queued_age_seconds"].is_null());
    assert!(
        WaitEvidence::default().projection("generated", None, 100)["unsent_since_capture_seconds"]
            .is_null()
    );
    assert!(
        WaitEvidence {
            generating: Some(-1),
            ..WaitEvidence::default()
        }
        .projection("generating", None, 100)["generation_age_seconds"]
            .is_null()
    );
    assert_eq!(
        WaitEvidence {
            generating: Some(0),
            ..WaitEvidence::default()
        }
        .projection("generating", None, i64::MAX)["generation_age_seconds"],
        i64::MAX
    );
}

#[test]
fn wait_reporting_reuses_current_effective_cause_without_attributing_elapsed_age() {
    let (_temp, mut config, mut store) = participation_fixture();
    store.runtime_state(&config, false).unwrap();
    dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    let mut answer = begin(&mut store, LaneId::Answer, "2:wait", "generating");
    let started = now() - 120;
    store
        .db
        .execute(
            "UPDATE operation_timing SET generation_started_at=?1 WHERE operation_id=?2",
            params![started, answer.id],
        )
        .unwrap();
    let generating = store.status(&config).unwrap();
    assert_eq!(
        generating["work"]["answer"]["wait"]["generation_started_at"],
        started
    );
    answer.state = "generated".into();
    answer.payload = Some(json!({"answer":"private-wait-canary"}));
    store.save(&answer, "model_result_captured").unwrap();
    let captured = now() - 80;
    store
        .db
        .execute(
            "UPDATE operation_timing SET model_captured_at=?1 WHERE operation_id=?2",
            params![captured, answer.id],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET updated_at=1 WHERE id=?1",
            [answer.id],
        )
        .unwrap();
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    store.runtime_state(&config, false).unwrap();
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    let status = store.status(&config).unwrap();
    assert_eq!(status["work"]["answer"]["reason"], "account_uncertainty");
    assert!(status["work"]["answer"]["next_at"].is_null());
    assert_eq!(
        status["work"]["answer"]["next_at"],
        status["work"]["answer"]["admission"]["next_at"]
    );
    assert_eq!(
        status["work"]["answer"]["next_action"],
        "await_reconciliation"
    );
    assert_eq!(
        status["work"]["answer"]["wait"]["model_captured_at"],
        captured
    );
    assert!(
        status["work"]["answer"]["wait"]["unsent_since_capture_seconds"]
            .as_i64()
            .unwrap()
            >= 80
    );
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 600;
    store.runtime_state(&config, false).unwrap();
    let grace = store.status(&config).unwrap();
    assert_eq!(
        grace["work"]["answer"]["reason"],
        "account_uncertainty_grace"
    );
    assert_eq!(
        grace["work"]["answer"]["next_at"],
        grace["work"]["answer"]["admission"]["not_before"]
    );
    assert!(grace["work"]["answer"]["next_at"].as_i64().unwrap() > now());
    assert_eq!(
        grace["work"]["answer"]["wait"]["model_captured_at"],
        captured
    );
    assert!(
        grace["work"]["answer"]["wait"]
            .get("blocked_seconds")
            .is_none()
    );
    drop(store);
    let store = Store::read_only(&config).unwrap().unwrap();
    let inventory = store
        .operations_list(&config, Some(LaneId::Answer), None, None, 1)
        .unwrap();
    assert_eq!(
        inventory["operations"][0]["wait"]["model_captured_at"],
        captured
    );
    assert!(inventory["operations"][0]["wait"]["generation_age_seconds"].is_null());
    assert!(!inventory.to_string().contains("private-wait-canary"));
    assert!(
        inventory["operations"][0]["wait"]
            .get("blocked_seconds")
            .is_none()
    );
}

#[test]
fn durable_wait_evidence_survives_event_pruning_without_mutable_timestamp_fallback() {
    let (_temp, config, mut store) = participation_fixture();
    let mut op = begin(&mut store, LaneId::Answer, "1:wait", "generating");
    op.state = "generated".into();
    store.save(&op, "model_result_captured").unwrap();
    let before = store.operations_list(&config, None, None, None, 1).unwrap()["operations"][0]
        ["wait"]["model_captured_at"]
        .clone();
    store
        .db
        .execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2000)
         INSERT INTO events(at,code) SELECT 1,'diagnostic' FROM n;",
        )
        .unwrap();
    store.event("diagnostic", None).unwrap();
    store
        .db
        .execute("UPDATE operations SET updated_at=1 WHERE id=?1", [op.id])
        .unwrap();
    let inventory = store.operations_list(&config, None, None, None, 1).unwrap();
    assert_eq!(
        inventory["operations"][0]["wait"]["model_captured_at"],
        before
    );
    store.db.execute("DELETE FROM events", []).unwrap();
    store
        .db
        .execute(
            "UPDATE operation_timing SET model_captured_at=NULL WHERE operation_id=?1",
            [op.id],
        )
        .unwrap();
    let missing = store.operations_list(&config, None, None, None, 1).unwrap();
    assert!(missing["operations"][0]["wait"]["model_captured_at"].is_null());
    assert!(missing["operations"][0]["wait"]["unsent_since_capture_seconds"].is_null());
}

#[test]
fn prepared_mining_has_no_model_capture_timestamp() {
    let (_temp, _config, mut store) = participation_fixture();
    let mine = begin(&mut store, LaneId::Mine, "model-free", "prepared");
    let captured: Option<i64> = store
        .db
        .query_row(
            "SELECT model_captured_at FROM operation_timing WHERE operation_id=?1",
            [mine.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(captured, None);
}

#[test]
fn queued_transition_timing_survives_polling_and_preserves_retry_minima() {
    let (_temp, config, mut store) = participation_fixture();
    let mut op = prepared_epoch(&mut store, LaneId::Mine, 1, "queued");
    assert!(store.dispatch_intent(&mut op, &config).unwrap());
    op.state = "queued".into();
    op.next_at = now() + 300;
    store.save(&op, "submission_queued").unwrap();
    let queued = now() - 120;
    store
        .db
        .execute(
            "UPDATE operation_timing SET queued_since=?1 WHERE operation_id=?2",
            params![queued, op.id],
        )
        .unwrap();
    store.save(&op, "job_pending").unwrap();
    assert_eq!(
        store.operation_poll_timing(op.id).unwrap(),
        (Some(queued), 0)
    );
    store
        .db
        .execute("UPDATE operations SET updated_at=1 WHERE id=?1", [op.id])
        .unwrap();
    let inventory = store.operations_list(&config, None, None, None, 1).unwrap();
    assert_eq!(inventory["operations"][0]["wait"]["queued_since"], queued);
    assert!(
        inventory["operations"][0]["wait"]["queued_age_seconds"]
            .as_i64()
            .unwrap()
            >= 120
    );
    op.state = "unknown".into();
    store.save(&op, "dispatch_outcome_unknown").unwrap();
    assert_eq!(store.operation_poll_timing(op.id).unwrap().0, None);
    op.state = "queued".into();
    store.save(&op, "job_pending").unwrap();
    let requeued = store.operation_poll_timing(op.id).unwrap().0.unwrap();
    assert!(requeued > queued);
    store
        .db
        .execute(
            "DELETE FROM operation_timing WHERE operation_id=?1",
            [op.id],
        )
        .unwrap();
    assert_eq!(store.operation_poll_timing(op.id).unwrap().1, op.next_at);
    store
        .db
        .execute("DELETE FROM events WHERE operation_id=?1", [op.id])
        .unwrap();
    assert_eq!(
        store.operation_poll_timing(op.id).unwrap(),
        (None, op.next_at)
    );
    let pruned = store.operations_list(&config, None, None, None, 1).unwrap();
    assert!(pruned["operations"][0]["wait"]["queued_since"].is_null());
    assert!(pruned["operations"][0]["wait"]["effect_since"].is_i64());
}

#[test]
fn captured_retry_preserves_original_model_capture_time_or_unknown() {
    for captured in [Some(1234_i64), None] {
        let (_temp, config, mut store) = participation_fixture();
        let original = dispatched_unknown(&mut store, &config, LaneId::Answer, 2);
        store
            .db
            .execute(
                "UPDATE operation_timing SET model_captured_at=?1 WHERE operation_id=?2",
                params![captured, original.id],
            )
            .unwrap();
        let retry = store
            .begin_linked(
                LaneId::Answer,
                &original.key,
                ("prepared", &original.request),
                store.control().unwrap(),
                "revision",
                Some((&original, true)),
            )
            .unwrap();
        let retained: Option<i64> = store
            .db
            .query_row(
                "SELECT model_captured_at FROM operation_timing WHERE operation_id=?1",
                [retry.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, captured);
    }
}

#[test]
fn operation_inventory_is_sanitized_filtered_and_completely_paginated() {
    let (_temp, config, mut store) = participation_fixture();
    let mut old = dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    old.job_id = Some("private-bearer-job-canary".into());
    old.txid = Some("private-bound-tx-canary".into());
    store.save(&old, "bound_identifiers").unwrap();
    let answer = dispatched_unknown(&mut store, &config, LaneId::Answer, 2);
    dispatched_unknown(&mut store, &config, LaneId::Mine, 3);
    let retry = store
        .begin_linked(
            LaneId::Answer,
            &answer.key,
            ("prepared", &answer.request),
            store.control().unwrap(),
            "revision",
            Some((&answer, true)),
        )
        .unwrap();
    let first = store.operations_list(&config, None, None, None, 2).unwrap();
    assert_eq!(first["operations"].as_array().unwrap().len(), 2);
    assert_eq!(first["operations"][0]["operation_id"], retry.id);
    assert_eq!(first["operations"][0]["retry_of"], answer.id);
    assert_eq!(first["operations"][0]["payload_reused"], true);
    drop(store);
    let store = Store::read_only(&config).unwrap().unwrap();
    let second = store
        .operations_list(&config, None, None, first["next_before"].as_i64(), 2)
        .unwrap();
    assert_eq!(second["operations"].as_array().unwrap().len(), 2);
    assert!(second["next_before"].is_null());
    assert_eq!(second["operations"][1]["operation_id"], old.id);
    assert_eq!(second["operations"][1]["has_job_id"], true);
    assert_eq!(second["operations"][1]["has_txid"], true);
    assert_eq!(second["operations"][1]["epoch"], 1);
    let serialized = format!("{first}{second}");
    for secret in [
        "private-bearer-job-canary",
        "private-bound-tx-canary",
        "captured answer",
        "fingerprint",
    ] {
        assert!(!serialized.contains(secret));
    }
    let filtered = store
        .operations_list(&config, Some(LaneId::Answer), Some("unknown"), None, 100)
        .unwrap();
    assert_eq!(filtered["operations"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["operations"][0]["operation_id"], answer.id);
    assert!(
        store
            .operations_list(&config, None, None, None, 1001)
            .is_err()
    );
    assert!(
        store
            .operations_list(&config, None, None, Some(0), 1)
            .is_err()
    );
    assert!(
        store
            .operations_list(&config, None, Some("unknown' OR 1"), None, 1)
            .is_err()
    );
}

#[test]
fn required_grant_tables_fail_inventory_and_authorization_when_missing() {
    for table in ["manual_grants", "manual_grant_revocations"] {
        let (_temp, config, store) = participation_fixture();
        assert_eq!(store.grants(None, 10).unwrap()["grants"], json!([]));
        assert_eq!(store.manual_authorized(LaneId::Answer, None).unwrap(), None);
        assert_eq!(
            store.manual_authorized(LaneId::Answer, Some(7)).unwrap(),
            Some(false)
        );
        store
            .db
            .execute_batch(&format!("DROP TABLE {table}"))
            .unwrap();
        drop(store);
        let store = Store::read_only(&config).unwrap().unwrap();
        assert!(store.grants(None, 10).is_err(), "{table}");
        assert!(
            store.manual_authorized(LaneId::Answer, Some(7)).is_err(),
            "{table}"
        );
        assert_eq!(store.manual_authorized(LaneId::Answer, None).unwrap(), None);
    }
}

#[test]
fn grant_inventory_and_revocation_preserve_history_without_authority() {
    let (_temp, mut config, mut store) = participation_fixture();
    dispatched_unknown(&mut store, &config, LaneId::Judge, 1);
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 600;
    let older = store.authorize(&config, 2, LaneId::Answer).unwrap()["grant_id"]
        .as_i64()
        .unwrap();
    let revoked = store.authorize(&config, 3, LaneId::Answer).unwrap()["grant_id"]
        .as_i64()
        .unwrap();
    assert!(store.authorize(&config, 4, LaneId::Mine).is_err());
    config.capabilities.mine.participation.mode = ParticipationMode::Manual;
    let newest = store.authorize(&config, 4, LaneId::Mine).unwrap()["grant_id"]
        .as_i64()
        .unwrap();
    let first = store.grants(None, 1).unwrap();
    assert_eq!(first["grants"][0]["grant_id"], newest);
    assert_eq!(first["next_before"], newest);
    let second = store.grants(first["next_before"].as_i64(), 1).unwrap();
    assert_eq!(second["grants"][0]["grant_id"], revoked);
    let third = store.grants(second["next_before"].as_i64(), 1).unwrap();
    assert_eq!(third["grants"][0]["grant_id"], older);
    assert!(third["next_before"].is_null());
    let result = store.revoke_grant(revoked).unwrap();
    assert_eq!(store.revoke_grant(revoked).unwrap(), result);
    let mut answer = prepared_epoch(&mut store, LaneId::Answer, 3, "new");
    assert!(!store.dispatch_intent(&mut answer, &config).unwrap());
    let replacement = store.authorize(&config, 3, LaneId::Answer).unwrap()["grant_id"]
        .as_i64()
        .unwrap();
    assert_ne!(replacement, revoked);
    assert!(store.dispatch_intent(&mut answer, &config).unwrap());
    assert!(store.revoke_grant(replacement).is_err());
    store.set_paused_unbound(true).unwrap();
    store.set_paused_unbound(false).unwrap();
    drop(store);
    let store = Store::read_only(&config).unwrap().unwrap();
    let grants = store.grants(None, 100).unwrap();
    let grants = grants["grants"].as_array().unwrap();
    assert_eq!(
        grants.iter().find(|g| g["grant_id"] == revoked).unwrap()["state"],
        "revoked"
    );
    assert_eq!(
        grants
            .iter()
            .find(|g| g["grant_id"] == replacement)
            .unwrap()["state"],
        "consumed"
    );
    assert_eq!(
        grants.iter().find(|g| g["grant_id"] == older).unwrap()["state"],
        "expired"
    );
    assert!(store.grants(None, 0).is_err());
}

#[test]
fn administration_initialization_probe_never_initializes_state() {
    let (_temp, config) = fixture();
    assert!(!config.state_dir.exists());
    assert!(!admin_identity_initialized(&config).unwrap());
    assert!(!config.state_dir.exists());
    let store = Store::open(&config).unwrap();
    assert!(admin_identity_initialized(&config).unwrap());
    drop(store);
}

#[test]
fn prepared_mining_survives_restart_before_any_followup_save() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let op = begin(&mut store, LaneId::Mine, "epoch:8", "prepared");
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.recover().unwrap();
    let recovered = store.operation(op.id).unwrap().unwrap();
    assert_eq!(recovered.state, "prepared");
    assert_eq!(recovered.payload, Some(json!({})));
    assert!(recovered.job_id.is_none() && recovered.txid.is_none());
}

#[test]
fn read_backoff_is_capped_durable_and_independent_of_work_schedule() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.defer(LaneId::Answer, 300).unwrap();
    let work_at = store.next_at(LaneId::Answer).unwrap();
    for (failures, seconds) in [(1, 12), (2, 22), (3, 27), (4, 27)] {
        let before = now();
        let state = store
            .fail_read(
                &ReadKey::Discovery {
                    lane: LaneId::Answer,
                    source: DiscoverySource::Challenge,
                },
                10,
                25,
                2,
                None,
            )
            .unwrap();
        assert_eq!(state.failures, failures);
        assert!(state.next_at > before + seconds);
        assert!(state.next_at <= now() + seconds + 1);
        assert_eq!(store.next_at(LaneId::Answer).unwrap(), work_at);
        drop(store);
        store = Store::open(&config).unwrap();
        assert_eq!(
            store
                .read_backoff(&ReadKey::Discovery {
                    lane: LaneId::Answer,
                    source: DiscoverySource::Challenge
                })
                .unwrap(),
            state
        );
    }
    let before = now();
    let state = store
        .fail_read(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            10,
            25,
            2,
            None,
        )
        .unwrap();
    assert!(state.next_at >= before + 27);
    store
        .fail_read(&ReadKey::Identity, 10, 25, 2, None)
        .unwrap();
    store.reset_read(&ReadKey::Identity).unwrap();
    assert_eq!(
        store
            .read_backoff(&ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge
            })
            .unwrap(),
        state
    );
    store
        .reset_read(&ReadKey::Discovery {
            lane: LaneId::Answer,
            source: DiscoverySource::Challenge,
        })
        .unwrap();
    drop(store);
    let store = Store::open(&config).unwrap();
    assert_eq!(
        store
            .read_backoff(&ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge
            })
            .unwrap(),
        ReadBackoff::default()
    );
    let restarted = store
        .fail_read(
            &ReadKey::Discovery {
                lane: LaneId::Answer,
                source: DiscoverySource::Challenge,
            },
            10,
            25,
            2,
            None,
        )
        .unwrap();
    assert_eq!(restarted.failures, 1);
    assert!(restarted.next_at >= now() + 12);
}

#[test]
fn read_backoff_cap_never_shortens_configured_base_delay() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    for failures in 1..=3 {
        let before = now();
        let state = store
            .fail_read(
                &ReadKey::Discovery {
                    lane: LaneId::Mine,
                    source: DiscoverySource::Challenge,
                },
                900,
                100,
                30,
                None,
            )
            .unwrap();
        assert_eq!(state.failures, failures);
        assert!(state.next_at >= before + 931);
        assert!(state.next_at <= now() + 931);
    }
}

#[test]
fn account_state_binding_survives_writer_shutdown() {
    let (_temp, mut config) = fixture();
    config.network.address = digest(config.state_dir.as_os_str().as_encoded_bytes());
    config.network.credential_file = config.state_dir.with_file_name("key");
    let owner = AccountLock::acquire(&config).unwrap();
    let mut alternate = config.clone();
    alternate.state_dir = config.state_dir.with_file_name("other");
    {
        let gate = AccountAdmissionGuard::acquire(&config).unwrap();
        AccountLock::control_store(&config, &gate).unwrap();
        assert!(AccountLock::control_store(&alternate, &gate).is_err());
    }
    drop(owner);
    assert!(AccountLock::acquire(&alternate).is_err());
    assert!(AccountAdmissionGuard::acquire(&alternate).is_err());
    let gate = AccountAdmissionGuard::acquire(&config).unwrap();
    assert!(AccountLock::control_store(&alternate, &gate).is_err());
    AccountLock::control_store(&config, &gate).unwrap();
}

#[test]
fn failed_initial_state_open_does_not_reserve_the_account() {
    let (temp, mut config) = fixture();
    config.network.address = digest(temp.path().as_os_str().as_encoded_bytes());
    config.network.credential_file = temp.path().join("key");
    fs::write(&config.state_dir, "not a directory").unwrap();
    assert!(AccountLock::acquire(&config).is_err());
    config.state_dir = temp.path().join("valid-state");
    let (_owner, store) = AccountLock::acquire(&config).unwrap();
    assert!(store.control().unwrap().paused);
}

#[test]
fn fresh_state_is_paused_and_control_survives_reopen() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    assert_eq!(
        store.control().unwrap(),
        Control {
            paused: true,
            generation: 0
        }
    );
    store.set_paused_unbound(false).unwrap();
    drop(store);
    let mut store = Store::open(&config).unwrap();
    assert_eq!(
        store.control().unwrap(),
        Control {
            paused: false,
            generation: 1
        }
    );
    store.set_paused_unbound(true).unwrap();
    drop(store);
    assert_eq!(
        Store::open(&config).unwrap().control().unwrap(),
        Control {
            paused: true,
            generation: 2
        }
    );
}

#[test]
fn readonly_absent_state_does_not_create_anything() {
    let (_temp, config) = fixture();
    assert!(Store::read_only(&config).unwrap().is_none());
    assert!(!config.state_dir.exists());
}

#[test]
fn identity_completion_rolls_back_read_evidence_and_retry_floor_together() {
    for (fail_at, outcome, http) in [
        (
            "BEFORE INSERT ON hosted_identity_evidence",
            HostedIdentityOutcome::AuthenticationFailed,
            401,
        ),
        (
            "BEFORE UPDATE OF failures ON read_state",
            HostedIdentityOutcome::AuthenticationFailed,
            403,
        ),
        (
            "BEFORE UPDATE OF local_next_at ON read_state",
            HostedIdentityOutcome::Verified,
            200,
        ),
    ] {
        let (_temp, config) = fixture();
        let store = Store::open(&config).unwrap();
        store.read_started(&ReadKey::Identity).unwrap();
        let prior = if outcome == HostedIdentityOutcome::Verified {
            HostedIdentityOutcome::AuthenticationFailed
        } else {
            HostedIdentityOutcome::Verified
        };
        store
            .complete_identity_read(
                Some(if prior == HostedIdentityOutcome::Verified {
                    200
                } else {
                    401
                }),
                None,
                prior,
                (10, 60, 0),
                None,
            )
            .unwrap();
        store.read_started(&ReadKey::Identity).unwrap();
        let before = store.status(&config).unwrap()["hosted_identity"].clone();
        let reads = store.reads_projection().unwrap()["reads"].take();
        let before_read = reads
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["purpose"] == "identity")
            .unwrap()
            .clone();
        store
            .db
            .execute_batch(&format!(
                "CREATE TRIGGER reject_identity_write {fail_at}
             BEGIN SELECT RAISE(ABORT,'injected identity write failure'); END;"
            ))
            .unwrap();
        assert!(
            store
                .complete_identity_read(
                    Some(http),
                    Some("http_status"),
                    outcome,
                    (10, 60, 0),
                    None,
                )
                .is_err()
        );
        drop(store);
        let reader = Store::read_only(&config).unwrap().unwrap();
        assert_eq!(reader.status(&config).unwrap()["hosted_identity"], before);
        let reads = reader.reads_projection().unwrap()["reads"].take();
        let after_read = reads
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["purpose"] == "identity")
            .unwrap();
        for field in [
            "state",
            "status",
            "failure_category",
            "failures",
            "next_at",
            "last_failure_at",
            "last_success_at",
            "server_not_before",
        ] {
            assert_eq!(after_read[field], before_read[field], "{fail_at}: {field}");
        }
        drop(reader);
        let store = Store::open(&config).unwrap();
        store
            .db
            .execute_batch("DROP TRIGGER reject_identity_write;")
            .unwrap();
        let started = now();
        store
            .complete_identity_read(Some(http), Some("http_status"), outcome, (10, 60, 0), None)
            .unwrap();
        drop(store);
        let reader = Store::read_only(&config).unwrap().unwrap();
        let status = reader.status(&config).unwrap();
        assert_eq!(status["hosted_identity"]["status"], outcome.as_str());
        assert_eq!(
            status["hosted_identity_verified"],
            outcome == HostedIdentityOutcome::Verified
        );
        let backoff = reader.read_backoff(&ReadKey::Identity).unwrap();
        if outcome == HostedIdentityOutcome::Verified {
            assert_eq!(backoff.failures, 0);
        } else {
            assert!(backoff.next_at >= started + 10);
            assert_eq!(
                status["hosted_identity"]["rejection"],
                "authentication_failed"
            );
        }
    }
}

#[test]
fn identity_rejection_and_last_verification_survive_transient_outcomes_and_reopen() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    let verified = store.status(&config).unwrap()["hosted_identity"].clone();
    for rejection in [
        HostedIdentityOutcome::AuthenticationFailed,
        HostedIdentityOutcome::IdentityMismatch,
    ] {
        store.record_identity_outcome(rejection).unwrap();
        for outcome in [
            HostedIdentityOutcome::Unavailable,
            HostedIdentityOutcome::InvalidResponse,
        ] {
            store.record_identity_outcome(outcome).unwrap();
            let reader = Store::read_only(&config).unwrap().unwrap();
            let status = reader.status(&config).unwrap();
            assert_eq!(status["hosted_identity"]["status"], outcome.as_str());
            assert_eq!(status["hosted_identity"]["rejection"], rejection.as_str());
            assert_eq!(
                status["hosted_identity"]["last_verified_at"],
                verified["last_verified_at"]
            );
            assert_eq!(status["hosted_identity_verified"], false);
        }
    }
    drop(store);
    let store = Store::open(&config).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["hosted_identity"]["rejection"],
        "identity_mismatch"
    );
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["hosted_identity_verified"], true);
    assert!(status["hosted_identity"]["rejection"].is_null());
    assert_eq!(status["hosted_identity"]["legacy_failure"], false);
}

#[test]
fn legacy_identity_normalization_is_audited_idempotent_and_preserves_other_evidence() {
    let (_temp, config, mut store) = participation_fixture();
    observe(&store, 42, false).unwrap();
    store
        .db
        .execute("UPDATE health_evidence SET hosted_identity_verified=0", [])
        .unwrap();
    store.read_started(&ReadKey::Identity).unwrap();
    store
        .read_finished(&ReadKey::Identity, None, Some("timeout"))
        .unwrap();
    store
        .fail_read(&ReadKey::Identity, 30, 120, 0, None)
        .unwrap();
    let op = prepared_epoch(&mut store, LaneId::Judge, 42, "captured");
    let control = store.control().unwrap();
    let operation = store.inspect(op.id).unwrap();
    let reads = store.reads_projection().unwrap()["reads"].take();
    let before = store.status(&config).unwrap();
    let (preview, captured) = Store::identity_normalization_preview(&store.db, "config").unwrap();
    assert!(preview.get("operation_id").is_none());
    assert_eq!(preview["kind"], "identity");
    assert_eq!(preview["eligible"], true);
    let token = preview["preview_token"].as_str().unwrap();
    let applied = store.normalize_legacy_identity("config", token).unwrap();
    assert_eq!(applied["applied"], true);
    assert_eq!(store.control().unwrap(), control);
    assert_eq!(store.inspect(op.id).unwrap(), operation);
    assert_eq!(store.reads_projection().unwrap()["reads"], reads);
    let after = store.status(&config).unwrap();
    assert_eq!(before["hosted_identity"], after["hosted_identity"]);
    assert_eq!(before["epoch_evidence"], after["epoch_evidence"]);
    assert!(after["hosted_identity_verified"].is_null());
    let audit: String = store
        .db
        .query_row("SELECT audit FROM identity_normalizations", [], |row| {
            row.get(0)
        })
        .unwrap();
    let audit: Value = serde_json::from_str(&audit).unwrap();
    assert_eq!(audit["previous_evidence"], captured);
    assert_eq!(audit["normalized_evidence"], after["hosted_identity"]);
    let changes = store.db.total_changes();
    assert_eq!(
        store.normalize_legacy_identity("config", token).unwrap()["already_resolved"],
        true
    );
    assert_eq!(store.db.total_changes(), changes);
    assert_eq!(
        Store::identity_normalization_preview(&store.db, "config")
            .unwrap()
            .0["eligible"],
        false
    );
    store
        .record_identity_outcome(HostedIdentityOutcome::Unavailable)
        .unwrap();
    assert_eq!(
        store.status(&config).unwrap()["hosted_identity"]["legacy_failure"],
        true
    );
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    assert_eq!(
        store.status(&config).unwrap()["hosted_identity"]["legacy_failure"],
        false
    );
    assert!(store.normalize_legacy_identity("config", token).is_err());
    drop(store);
    let reader = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        reader
            .db
            .query_row("SELECT COUNT(*) FROM identity_normalizations", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
}

#[test]
fn legacy_identity_normalization_refuses_changed_evidence_and_rolls_back_failed_audit() {
    for outcome in [
        None,
        Some(HostedIdentityOutcome::AuthenticationFailed),
        Some(HostedIdentityOutcome::Verified),
    ] {
        let (_temp, config) = fixture();
        let mut store = Store::open(&config).unwrap();
        store
            .db
            .execute(
                "INSERT INTO health_evidence(singleton,hosted_identity_verified) VALUES(1,0)",
                [],
            )
            .unwrap();
        let (preview, _) = Store::identity_normalization_preview(&store.db, "config").unwrap();
        if let Some(outcome) = outcome {
            store.record_identity_outcome(outcome).unwrap();
        } else {
            store.read_started(&ReadKey::Identity).unwrap();
        }
        let before = store.status(&config).unwrap()["hosted_identity"].clone();
        let error = store
            .normalize_legacy_identity("config", preview["preview_token"].as_str().unwrap())
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<RefusalRecoveryError>().unwrap().0,
            "identity_evidence_changed"
        );
        assert_eq!(store.status(&config).unwrap()["hosted_identity"], before);
        assert_eq!(
            store
                .db
                .query_row("SELECT COUNT(*) FROM identity_normalizations", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store
        .db
        .execute(
            "INSERT INTO health_evidence(singleton,hosted_identity_verified) VALUES(1,0)",
            [],
        )
        .unwrap();
    let (preview, _) = Store::identity_normalization_preview(&store.db, "config").unwrap();
    store
        .db
        .execute_batch(
            "CREATE TRIGGER reject_identity_audit BEFORE INSERT ON events
        WHEN NEW.code='legacy_identity_evidence_normalized'
        BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;",
        )
        .unwrap();
    assert!(
        store
            .normalize_legacy_identity("config", preview["preview_token"].as_str().unwrap())
            .is_err()
    );
    assert_eq!(
        Store::identity_normalization_preview(&store.db, "config")
            .unwrap()
            .0,
        preview
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT COUNT(*) FROM identity_normalizations", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
}

#[test]
fn hosted_identity_failure_survives_event_pruning_and_reopen_until_verified() {
    use crate::health::{self, Options};
    let (_temp, mut config) = fixture();
    config.capabilities.answer.mode = crate::config::Mode::Active;
    let mut store = Store::open(&config).unwrap();
    assert!(store.status(&config).unwrap()["hosted_identity_verified"].is_null());
    store.set_paused_unbound(false).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::IdentityMismatch)
        .unwrap();
    store.event("identity_mismatch", None).unwrap();
    store
        .db
        .execute(
            "WITH RECURSIVE sequence(n) AS (
             SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<2000)
             INSERT INTO events(at,code) SELECT ?1,'poll_completed' FROM sequence",
            [now()],
        )
        .unwrap();
    store.event("poll_completed", None).unwrap();
    let mismatch_event: bool = store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE code='identity_mismatch')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!mismatch_event);
    drop(store);
    let reader = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        reader.status(&config).unwrap()["hosted_identity_verified"],
        false
    );
    drop(reader);
    let store = Store::open(&config).unwrap();
    store.runtime_state(&config, false).unwrap();
    observe(&store, 54, true).unwrap();
    observe_read_only_lanes(&store).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["identity_matches_config"],
        true
    );
    let options = Options {
        min_free_mib: 0,
        ..Options::default()
    };
    let health = health::check(&config.state_dir.join("config.toml"), &config, options).unwrap();
    assert_eq!(health["healthy"], false);
    assert_eq!(health["hosted_identity"]["rejection"], "identity_mismatch");
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    assert_eq!(
        health::check(&config.state_dir.join("config.toml"), &config, options).unwrap()["healthy"],
        true
    );
    drop(store);
    let reader = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        reader.status(&config).unwrap()["hosted_identity_verified"],
        true
    );
}

#[test]
fn pause_generation_closes_admission_even_after_resume() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    assert!(
        store
            .begin(
                LaneId::Answer,
                "1:word",
                "generating",
                &json!({}),
                store.control().unwrap(),
                "rev"
            )
            .is_err()
    );
    store.set_paused_unbound(false).unwrap();
    let stale = store.control().unwrap();
    store.set_paused_unbound(true).unwrap();
    store.set_paused_unbound(false).unwrap();
    assert!(
        store
            .begin(
                LaneId::Answer,
                "1:word",
                "generating",
                &json!({}),
                stale,
                "rev"
            )
            .is_err()
    );
}

#[test]
fn crash_after_model_intent_never_automatically_relaunches() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    begin(&mut store, LaneId::Answer, "1:word", "generating");
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.recover().unwrap();
    assert!(store.pending().unwrap().is_none());
    assert!(store.answer_epoch_attempted(1).unwrap());
    assert!(store.attempted(LaneId::Answer, "1:word").unwrap());
    // A model cannot submit on its own; unrelated protocol work remains live.
    let op = begin(&mut store, LaneId::Mine, "2:word", "dispatching");
    store.recover().unwrap();
    assert_eq!(store.abandon_models().unwrap(), 1);
    assert!(!store.answer_epoch_attempted(1).unwrap());
    let pending = store.pending().unwrap().unwrap();
    assert_eq!(pending.id, op.id);
    assert_eq!(pending.state, "unknown");
    assert_eq!(store.abandon_models().unwrap(), 0);
}

#[test]
fn crash_after_http_intent_retains_unknown_payload_and_boundary() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Answer, "1:word", "prepared");
    op.payload = Some(json!({"answer":"answer-canary"}));
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.recover().unwrap();
    let pending = store.pending().unwrap().unwrap();
    assert_eq!(pending.state, "unknown");
    assert_eq!(pending.payload.unwrap()["answer"], "answer-canary");
    assert!(store.answer_epoch_attempted(1).unwrap());
}

#[test]
fn queue_receipt_and_captured_output_survive_restart_privately() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Answer, "2:word", "generated");
    op.result = Some(json!({"answer":"result-canary"}));
    op.payload = Some(json!({"answer":"payload-canary"}));
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    op.job_id = Some("job-bearer-canary".into());
    op.state = "queued".into();
    op.next_at = now() + 100;
    store.save(&op, "submission_queued").unwrap();
    drop(store);
    let mut store = Store::open(&config).unwrap();
    store.recover().unwrap();
    let recovered = store.pending().unwrap().unwrap();
    assert_eq!(recovered.job_id, op.job_id);
    assert_eq!(recovered.next_at, op.next_at);
    assert_eq!(recovered.result, op.result);
    let public = format!(
        "{}{}",
        store.status(&config).unwrap(),
        store.events(100).unwrap()
    );
    for private in [
        "request-canary",
        "result-canary",
        "payload-canary",
        "job-bearer-canary",
    ] {
        assert!(!public.contains(private));
    }
}

#[test]
fn included_receipt_releases_lane_before_finality() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Answer, "3:word", "prepared");
    op.payload = Some(json!({"answer":"verified-history"}));
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    op.state = "included_pending".into();
    op.txid = Some("a".repeat(64));
    store.save(&op, "transaction_included_unconfirmed").unwrap();
    assert_eq!(store.history().unwrap(), vec!["verified-history"]);
    assert!(store.effect().unwrap().is_some());
    let included = store
        .admission_projection(&config, LaneId::Answer, Some(3), None)
        .unwrap();
    assert_eq!(included["own_count"], 1);
    assert_eq!(included["account_unresolved"], 1);
    op.state = "confirmed".into();
    store.save(&op, "receipt_included").unwrap();
    assert!(store.pending().unwrap().is_none());
    assert_eq!(store.history().unwrap(), vec!["verified-history"]);
    let confirmed = store
        .admission_projection(&config, LaneId::Answer, Some(3), None)
        .unwrap();
    assert_eq!(confirmed["own_count"], 0);
    assert_eq!(confirmed["account_unresolved"], 0);
    assert!(
        store
            .reconciliation_batch(&config, LaneId::Answer, &mut Default::default())
            .unwrap()
            .iter()
            .any(|pending| pending.id == op.id)
    );
    op.state = "final".into();
    store.save(&op, "receipt_final").unwrap();
    assert!(
        store
            .reconciliation_batch(&config, LaneId::Answer, &mut Default::default())
            .unwrap()
            .is_empty()
    );
    begin(&mut store, LaneId::Judge, "assignment", "generating");
    assert!(store.answer_epoch_attempted(3).unwrap());
}

#[test]
fn proven_prelaunch_failure_is_retryable_but_unknown_is_not() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Answer, "4:word", "generating");
    op.state = "prelaunch_failed".into();
    store.save(&op, "executable_unavailable").unwrap();
    assert!(!store.answer_epoch_attempted(4).unwrap());
    let mut next = begin(&mut store, LaneId::Answer, "4:word", "generating");
    next.state = "model_unknown".into();
    store.save(&next, "model_launch_unknown").unwrap();
    assert!(store.answer_epoch_attempted(4).unwrap());
}

#[test]
fn normalized_assignment_attempt_survives_restart() {
    let (_temp, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Judge, &"A".repeat(64), "prepared");
    op.state = "abstained".into();
    store.save(&op, "assignment_evidence_insufficient").unwrap();
    drop(store);
    let store = Store::open(&config).unwrap();
    assert!(store.attempted(LaneId::Judge, &"a".repeat(64)).unwrap());
    assert!(!store.attempted(LaneId::Judge, &"b".repeat(64)).unwrap());
}

#[test]
fn identity_is_case_sensitive_and_existing_state_cannot_be_rebound() {
    let (_temp, mut config) = fixture();
    config.network.address = "CaseSensitiveAccount".into();
    drop(Store::open(&config).unwrap());
    config.network.address = "casesensitiveaccount".into();
    assert!(Store::open(&config).is_err());
    let status = Store::read_only(&config)
        .unwrap()
        .unwrap()
        .status(&config)
        .unwrap();
    assert_eq!(status["identity_matches_config"], false);
}

#[test]
fn account_lock_is_independent_of_database_and_endpoint() {
    let (temp, mut config) = fixture();
    config.network.address = digest(temp.path().to_string_lossy().as_bytes());
    config.network.credential_file = temp.path().join("key");
    let path = lock_path(&config, "writer").unwrap();
    let first = AccountLock::acquire(&config).unwrap();
    let mut other = config.clone();
    other.state_dir = temp.path().join("different");
    other.network.base_url = "https://different.invalid".into();
    assert_eq!(path, lock_path(&other, "writer").unwrap());
    assert!(AccountLock::acquire(&other).is_err());
    drop(first);
    assert!(AccountLock::acquire(&other).is_err());
    drop(AccountLock::acquire(&config).unwrap());
    fs::remove_file(path).unwrap();
}

#[test]
fn epoch_evidence_survives_polls_and_resets_only_on_transition() {
    let (_temp, config) = fixture();
    let store = Store::open(&config).unwrap();
    observe(&store, 54, false).unwrap();
    store
        .db
        .execute("UPDATE lane_observations SET first_observed_at=1", [])
        .unwrap();
    observe(&store, 54, false).unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(status["epoch_evidence"]["first_observed_at"], 1);
    assert_eq!(status["epoch_evidence"]["answered"], false);
    observe(&store, 54, true).unwrap();
    assert_eq!(
        store.status(&config).unwrap()["epoch_evidence"]["answered"],
        true
    );
    observe(&store, 55, false).unwrap();
    let status = store.status(&config).unwrap();
    assert!(
        status["epoch_evidence"]["first_observed_at"]
            .as_i64()
            .unwrap()
            > 1
    );
    assert_eq!(status["epoch_evidence"]["answered"], false);
    assert_eq!(status["observation"]["epoch"], 55);
}

#[test]
fn epoch_grace_and_answer_state_survive_log_rotation_and_reopen() {
    use crate::health::{self, Options};
    let (_temp, mut config) = fixture();
    config.capabilities.answer.mode = crate::config::Mode::Active;
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Unavailable)
        .unwrap();
    observe(&store, 54, false).unwrap();
    store
        .db
        .execute("UPDATE lane_observations SET first_observed_at=1", [])
        .unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    let options = Options {
        min_free_mib: 0,
        ..Options::default()
    };
    for answered in [false, true] {
        observe(&store, 54, answered).unwrap();
        store
            .db
            .execute(
                "WITH RECURSIVE sequence(n) AS (
                 SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<2001)
                 INSERT INTO events(at,code) SELECT ?1,'poll_completed' FROM sequence",
                [now()],
            )
            .unwrap();
        store.event("poll_completed", None).unwrap();
        let epoch_events: i64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM events WHERE code IN
                 ('epoch_observed','challenge_answered','challenge_unanswered')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(epoch_events, 0);
        drop(store);
        let reader = Store::read_only(&config).unwrap().unwrap();
        assert_eq!(
            reader.status(&config).unwrap()["epoch_evidence"],
            json!({"first_observed_at":1,"answered":answered})
        );
        drop(reader);
        store = Store::open(&config).unwrap();
        store.runtime_state(&config, false).unwrap();
        observe(&store, 54, answered).unwrap();
        observe_read_only_lanes(&store).unwrap();
        let status = store.status(&config).unwrap();
        assert_eq!(
            status["epoch_evidence"],
            json!({"first_observed_at":1,"answered":answered})
        );
        assert_eq!(status["hosted_identity_verified"], true);
        let health =
            health::check(&config.state_dir.join("config.toml"), &config, options).unwrap();
        assert_eq!(health["healthy"], answered);
        assert_eq!(
            health["issues"],
            if answered {
                json!([])
            } else {
                json!(["current_epoch_unanswered"])
            }
        );
    }
    observe(&store, 55, false).unwrap();
    observe_read_only_lanes(&store).unwrap();
    prepared_epoch(&mut store, LaneId::Answer, 55, "current_challenge");
    let status = store.status(&config).unwrap();
    assert!(
        status["epoch_evidence"]["first_observed_at"]
            .as_i64()
            .unwrap()
            > 1
    );
    assert_eq!(status["epoch_evidence"]["answered"], false);
    assert_eq!(status["observation"]["epoch"], 55);
    assert_eq!(status["hosted_identity_verified"], true);
    let report = health::check(&config.state_dir.join("config.toml"), &config, options).unwrap();
    assert_eq!(report["healthy"], true, "{report}");
}

#[test]
fn health_is_read_only_and_current_lifecycle_overrides_old_stop() {
    use crate::health::{self, Options};
    let (_temp, mut config) = fixture();
    config.capabilities.answer.mode = crate::config::Mode::Active;
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    store.runtime_state(&config, false).unwrap();
    store
        .record_identity_outcome(HostedIdentityOutcome::Verified)
        .unwrap();
    observe(&store, 54, true).unwrap();
    observe_read_only_lanes(&store).unwrap();
    store.event("runtime_stopped", None).unwrap();
    assert_eq!(store.status(&config).unwrap()["controller_stopped"], true);
    store.runtime_state(&config, false).unwrap();
    assert_eq!(store.status(&config).unwrap()["controller_stopped"], false);
    let before = store.events(1000).unwrap();
    let changes = store.db.total_changes();
    let options = Options {
        min_free_mib: 0,
        ..Options::default()
    };
    let report = health::check(&config.state_dir.join("config.toml"), &config, options).unwrap();
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(store.events(1000).unwrap(), before);
    assert_eq!(store.db.total_changes(), changes);
    let read_only = Store::read_only(&config).unwrap().unwrap();
    assert!(read_only.db.execute("DELETE FROM events", []).is_err());
}

#[cfg(unix)]
#[test]
fn unsafe_state_permissions_are_rejected_without_repair() {
    use std::os::unix::fs::PermissionsExt;
    let (_temp, config) = fixture();
    fs::create_dir(&config.state_dir).unwrap();
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(&config).is_err());
    assert_eq!(
        fs::metadata(&config.state_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

pub(super) fn bound_fixture() -> (tempfile::TempDir, Config) {
    let (dir, mut config) = fixture();
    config.network.address = digest(dir.path().as_os_str().as_encoded_bytes());
    config.network.credential_file = dir.path().join("key");
    (dir, config)
}

fn remove_anchors(config: &Config) {
    for suffix in ["writer", "admission", "binding", "binding-next"] {
        let _ = fs::remove_file(lock_path(config, suffix).unwrap());
    }
}

#[test]
fn preparation_is_not_an_effect_and_stale_transitions_cannot_win() {
    let (_dir, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut answer = begin(&mut store, LaneId::Answer, "1:words", "prepared");
    let mut judge = begin(&mut store, LaneId::Judge, &"a".repeat(64), "prepared");
    assert!(store.effect().unwrap().is_none());
    let stale = answer.clone();
    answer.state = "dispatching".into();
    store.save(&answer, "dispatch_intent").unwrap();
    judge.state = "dispatching".into();
    assert!(store.save(&judge, "dispatch_intent").is_err());
    assert!(store.save(&stale, "stale_transition").is_err());
    assert_eq!(store.effect().unwrap().unwrap().id, answer.id);
}

#[test]
fn bound_missing_and_replaced_journals_fail_closed_everywhere() {
    let (_dir, config) = bound_fixture();
    let (lock, store) = AccountLock::acquire(&config).unwrap();
    store
        .db
        .execute("UPDATE authority SET database_id='replacement'", [])
        .unwrap();
    drop(store);
    drop(lock);
    assert!(AccountLock::acquire(&config).is_err());
    assert!(Store::read_only(&config).is_err());
    fs::remove_file(config.state_dir.join("state.sqlite3")).unwrap();
    assert!(crate::runtime::pause(&config).is_err());
    assert!(
        AccountAdmissionGuard::for_control(&config)
            .and_then(|gate| AccountLock::control_store(&config, &gate))
            .is_err()
    );
    assert!(Store::open(&config).is_err());
    assert!(Store::read_only(&config).is_err());
    assert!(!config.state_dir.join("state.sqlite3").exists());
    remove_anchors(&config);
}

#[test]
fn independent_dispatch_witness_detects_database_only_rollback() {
    let (dir, config) = bound_fixture();
    let (lock, mut store) = AccountLock::acquire(&config).unwrap();
    store
        .set_paused(false, &AccountAdmissionGuard::acquire(&config).unwrap())
        .unwrap();
    let backup = fs::canonicalize(dir.path()).unwrap().join("before.sqlite3");
    store
        .db
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    let mut op = begin(&mut store, LaneId::Mine, "1", "prepared");
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    let binding = read_binding(&config).unwrap().unwrap();
    assert_eq!(binding.dispatch_sequence, 1);
    drop(store);
    drop(lock);
    fs::copy(backup, config.state_dir.join("state.sqlite3")).unwrap();
    assert!(AccountLock::acquire(&config).is_err());
    assert!(
        AccountAdmissionGuard::for_control(&config)
            .and_then(|gate| AccountLock::control_store(&config, &gate))
            .is_err()
    );
    remove_anchors(&config);
}

#[test]
fn journal_ahead_crash_gap_preserves_unknown_and_advances_witness() {
    let (_dir, config) = bound_fixture();
    drop(AccountLock::acquire(&config).unwrap());
    // A Store without attached binding simulates death after SQLite commit,
    // before witness advancement; production dispatch cannot cross that gap.
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Mine, "1", "prepared");
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    assert_eq!(read_binding(&config).unwrap().unwrap().dispatch_sequence, 0);
    drop(store);
    let (lock, mut adopted) = AccountLock::acquire(&config).unwrap();
    adopted.recover().unwrap();
    assert_eq!(adopted.effect().unwrap().unwrap().state, "unknown");
    assert_eq!(read_binding(&config).unwrap().unwrap().dispatch_sequence, 1);
    drop(adopted);
    drop(lock);
    remove_anchors(&config);
}

#[test]
fn adoption_requires_an_existing_initialized_journal() {
    let (_dir, config) = bound_fixture();
    let adopted = AccountLock::adopt(&config).is_ok();
    let initialized = config.state_dir.join("state.sqlite3").exists();
    remove_anchors(&config);
    assert!(!adopted);
    assert!(!initialized);
}

#[test]
fn unanchored_schema3_requires_explicit_adoption() {
    let (_dir, config) = bound_fixture();
    let store = Store::open(&config).unwrap();
    let identity = store.database_identity().unwrap();
    drop(store);
    let acquired = AccountLock::acquire(&config).is_ok();
    let controlled = AccountAdmissionGuard::for_control(&config)
        .and_then(|gate| AccountLock::control_store(&config, &gate))
        .is_ok();
    remove_anchors(&config);
    assert!(!acquired && !controlled);
    let (lock, adopted) = AccountLock::adopt(&config).unwrap();
    assert_eq!(adopted.database_identity().unwrap(), identity);
    drop(adopted);
    drop(lock);
    remove_anchors(&config);
}

#[test]
fn missing_schema3_authority_is_not_recreated() {
    for explicit in [false, true] {
        let (_dir, config) = bound_fixture();
        let store = Store::open(&config).unwrap();
        store.db.execute("DROP TABLE authority", []).unwrap();
        let accepted = if explicit {
            AccountLock::adopt(&config).is_ok()
        } else {
            AccountLock::acquire(&config).is_ok()
        };
        let recreated: bool = store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='authority')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        drop(store);
        remove_anchors(&config);
        assert!(!accepted);
        assert!(!recreated);
    }
}

#[test]
fn bounded_model_retry_never_changes_effect_uncertainty() {
    let (_dir, mut config) = fixture();
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(2);
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut model = begin(&mut store, LaneId::Answer, "1:word", "generating");
    model.state = "model_unknown".into();
    store.save(&model, "model_launch_unknown").unwrap();
    let mut effect = begin(&mut store, LaneId::Judge, &"A".repeat(64), "prepared");
    effect.state = "dispatching".into();
    store.save(&effect, "dispatch_intent").unwrap();
    effect.state = "unknown".into();
    store.save(&effect, "dispatch_outcome_unknown").unwrap();
    store.retry_models(&config).unwrap();
    assert_eq!(
        store.operation(model.id).unwrap().unwrap().state,
        "model_unknown"
    );
    config.capabilities.answer.preparation.retry_uncertain = true;
    store.retry_models(&config).unwrap();
    assert_eq!(
        store.operation(model.id).unwrap().unwrap().state,
        "superseded_model_unknown"
    );
    assert_eq!(store.effect().unwrap().unwrap().id, effect.id);
    assert!(store.attempted(LaneId::Judge, &"a".repeat(64)).unwrap());
    let mut retry = begin(&mut store, LaneId::Answer, "1:word", "generating");
    retry.state = "model_unknown".into();
    store.save(&retry, "model_launch_unknown").unwrap();
    store.retry_models(&config).unwrap();
    assert_eq!(
        store.operation(retry.id).unwrap().unwrap().state,
        "model_unknown"
    );
}

#[test]
fn missing_independent_binding_is_not_silently_readopted() {
    let (_dir, config) = bound_fixture();
    drop(AccountLock::acquire(&config).unwrap());
    fs::remove_file(lock_path(&config, "binding").unwrap()).unwrap();
    assert!(AccountLock::acquire(&config).is_err());
    assert!(
        AccountAdmissionGuard::for_control(&config)
            .and_then(|gate| AccountLock::control_store(&config, &gate))
            .is_err()
    );
    assert!(Store::read_only(&config).is_err());
    remove_anchors(&config);
}

#[test]
fn unchanged_observation_retains_transition_age_and_private_candidates() {
    let (_dir, config) = fixture();
    let mut store = Store::open(&config).unwrap();
    store.set_paused_unbound(false).unwrap();
    let mut op = begin(&mut store, LaneId::Mine, "1", "prepared");
    op.state = "dispatching".into();
    store.save(&op, "dispatch_intent").unwrap();
    op.state = "unknown".into();
    store.save(&op, "dispatch_outcome_unknown").unwrap();
    store
        .record_candidates(
            op.id,
            &json!({"job_id":"private-job-canary","transaction_ids":[]}),
        )
        .unwrap();
    let before = store.events(100).unwrap();
    store.save(&op, "receipt_unresolved").unwrap();
    assert_eq!(store.events(100).unwrap(), before);
    store
        .record_candidates(op.id, &json!({"job_id":null,"transaction_ids":[]}))
        .unwrap();
    for _ in 0..2010 {
        store.event("test_ring_rotation", None).unwrap();
    }
    assert!(
        store
            .inspect(op.id)
            .unwrap()
            .to_string()
            .contains("private-job-canary")
    );
    assert!(
        !store
            .status(&config)
            .unwrap()
            .to_string()
            .contains("private-job-canary")
    );
    assert!(
        !store
            .events(1000)
            .unwrap()
            .to_string()
            .contains("private-job-canary")
    );
}

#[test]
fn c11_c12_c3_read_time_projections_and_operator_ack_preserve_immutable_ledger() {
    let (_temp, config, mut store) = participation_fixture();
    store.set_authority_epoch(1).unwrap();
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
    };
    // Observe epoch 100 on Answer lane.
    assert!(
        store
            .seed_lane_observation_for_test(
                LaneId::Answer,
                LaneObservationStamp {
                    authority_epoch: 1,
                    generation: stamp.account_generation,
                    request_sequence: 1,
                    started_at: now(),
                    completed_at: now(),
                },
                LaneObservation {
                    epoch: 100,
                    answered: false,
                    fingerprint: "fp-100",
                    challenge: &json!({"epoch": 100, "answered": false}),
                },
            )
            .unwrap()
    );

    // 1. C11: Ancient unbound Judge 'unknown' from epoch 80 does NOT keep routing_busy wedged.
    let ancient_judge = store
        .seed_operation_for_test(
            LaneId::Judge,
            "assign-old",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    // Backdate updated_at by 48h so it is also strictly aged historical uncertainty.
    let old_ts = now() - 48 * 3600;
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![ancient_judge.id, old_ts],
        )
        .unwrap();
    // 1a. Without assignment-specific Judge inventory proof, even an answer_epoch=80 Judge
    //     unbound unknown keeps routing_busy = true (answer_epoch is NOT assignment expiry!).
    assert!(
        store.routing_busy(&config).unwrap(),
        "Judge unbound unknown without positive assignment absence proof must keep routing_busy = true"
    );
    // 1b. Record a fresh, complete, stamp-matched Judge inventory proving `assign-old` absent.
    store.runtime_state(&config, false).unwrap();
    let judge_stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Judge).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let judge_at = now();
    store
        .record_lane_participation(
            LaneId::Judge,
            &judge_stamp,
            &json!({
                "source": "assignments",
                "observed_at": judge_at,
                "valid_until": judge_at + 300,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 0,
                "eligible_candidates": 0,
                "exclusions": {},
                "locally_judgeable": false,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    assert!(
        !store.routing_busy(&config).unwrap(),
        "C11: historical unbound Judge unknown proven absent by complete inventory must not wedge routing changes"
    );

    // 2. C12: Audited operator ack keeps ledger state='unknown' immutable, emits audit event,
    //    clears pending_outcome_uncertain warning & risk_attention without permitting replay.
    let status_before = store.status(&config).unwrap();
    let health_before = crate::health::evaluate(
        &config,
        crate::health::Options::default(),
        &status_before,
        now(),
    );
    assert!(
        health_before["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "historical_outcome_uncertain" || w == "pending_outcome_uncertain")
    );
    let ack = store
        .acknowledge_uncertain_operation(ancient_judge.id)
        .unwrap();
    assert_eq!(ack["state"], "unknown");
    assert_eq!(ack["ledger_mutated"], false);
    assert_eq!(ack["replay_authorized"], false);
    assert_eq!(ack["already_acknowledged"], false);
    assert_eq!(
        store.operation(ancient_judge.id).unwrap().unwrap().state,
        "unknown",
        "ledger state must remain strictly immutable 'unknown'"
    );
    // Idempotent second ack preserves original timestamp.
    let ack2 = store
        .acknowledge_uncertain_operation(ancient_judge.id)
        .unwrap();
    assert_eq!(ack2["already_acknowledged"], true);
    assert_eq!(
        ack2["operator_acknowledged_at"],
        ack["operator_acknowledged_at"]
    );
    let status_after = store.status(&config).unwrap();
    let health_after = crate::health::evaluate(
        &config,
        crate::health::Options::default(),
        &status_after,
        now(),
    );
    assert!(
        !health_after["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "pending_outcome_uncertain" || w == "historical_outcome_uncertain"),
        "acknowledged unknown should no longer trigger pending/historical_outcome_uncertain"
    );
    assert!(
        health_after["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "acknowledged_historical_uncertainty")
    );

    // 2b. Verify ack preserves prior operation_evidence.observed_at and refuses malformed policy.
    let prior_observed = now() - 7200;
    let ack_obs_op = store
        .seed_operation_for_test(
            LaneId::Judge,
            "assign-old-obs",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![ack_obs_op.id, old_ts],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id, policy, observed_at) VALUES (?1, ?2, ?3)",
            params![
                ack_obs_op.id,
                r#"{"retry_after_seconds":60}"#,
                prior_observed
            ],
        )
        .unwrap();
    store
        .acknowledge_uncertain_operation(ack_obs_op.id)
        .unwrap();
    let obs_after: Option<i64> = store
        .db
        .query_row(
            "SELECT observed_at FROM operation_evidence WHERE operation_id=?1",
            [ack_obs_op.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        obs_after,
        Some(prior_observed),
        "recover ack must never overwrite operation_evidence.observed_at"
    );
    // Malformed existing policy fails closed rather than silently overwriting.
    let bad_policy_op = store
        .seed_operation_for_test(
            LaneId::Judge,
            "assign-bad-policy",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![bad_policy_op.id, old_ts],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id, policy) VALUES (?1, 'not-json')",
            [bad_policy_op.id],
        )
        .unwrap();
    assert!(
        store
            .acknowledge_uncertain_operation(bad_policy_op.id)
            .is_err(),
        "malformed existing operation_evidence.policy must fail closed on ack"
    );
    store
        .db
        .execute(
            "DELETE FROM operation_evidence WHERE operation_id=?1",
            [bad_policy_op.id],
        )
        .unwrap();

    // 2c. Judge assignment STILL present in current inventory (or unverified without inventory)
    //     MUST keep routing_busy = true even if unbound and acknowledged (ack is a note, never a
    //     live-routing waiver).
    let live_judge_e_minus_1 = store
        .seed_operation_for_test(
            LaneId::Judge,
            "assign-live-e-1",
            "prepared",
            &json!({"solver":{"epoch":99,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown' WHERE id=?1",
            [live_judge_e_minus_1.id],
        )
        .unwrap();
    // Update Judge inventory so `assign-live-e-1` is actively present in excluded_work!
    let judge_at_live = now();
    store
        .record_lane_participation(
            LaneId::Judge,
            &judge_stamp,
            &json!({
                "source": "assignments",
                "observed_at": judge_at_live,
                "valid_until": judge_at_live + 300,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 1,
                "eligible_candidates": 0,
                "exclusions": {"already_attempted": 1},
                "locally_judgeable": false,
                "excluded_work": [{"work_key": "assign-live-e-1", "reason": "already_attempted"}],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    assert!(
        store.routing_busy(&config).unwrap(),
        "Judge unbound unknown present in current inventory must block routing changes"
    );
    store
        .acknowledge_uncertain_operation(live_judge_e_minus_1.id)
        .unwrap();
    assert!(
        store.routing_busy(&config).unwrap(),
        "acknowledging a live Judge unknown must NEVER waive routing_busy"
    );
    let status_live_ack = store.status(&config).unwrap();
    let health_live_ack = crate::health::evaluate(
        &config,
        crate::health::Options::default(),
        &status_live_ack,
        now(),
    );
    assert!(
        health_live_ack["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "pending_outcome_uncertain"),
        "acknowledging a live unknown must keep pending_outcome_uncertain visible"
    );
    // Retire live_judge_e_minus_1 back to final and restore idle Judge inventory for C3 checks.
    store
        .db
        .execute(
            "UPDATE operations SET state='final' WHERE id=?1",
            [live_judge_e_minus_1.id],
        )
        .unwrap();
    let judge_at_idle = now();
    store
        .record_lane_participation(
            LaneId::Judge,
            &judge_stamp,
            &json!({
                "source": "assignments",
                "observed_at": judge_at_idle,
                "valid_until": judge_at_idle + 300,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 0,
                "eligible_candidates": 0,
                "exclusions": {},
                "locally_judgeable": false,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();

    let mut old_confirmed = store
        .seed_operation_for_test(
            LaneId::Answer,
            "90:fp-90",
            "prepared",
            &json!({"solver":{"epoch":90,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    old_confirmed.txid = Some("0xdeadbeef01".into());
    let closed_at = now() - 8 * 3600;
    store
        .db
        .execute(
            "UPDATE operations SET state='confirmed', txid=?2, created_at=?3, updated_at=?3, next_at=0 WHERE id=?1",
            params![old_confirmed.id, "0xdeadbeef01", closed_at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('answer','receipt',?1,?2,?3,'0xdeadbeef01',0,0,0,?4,?4,200,0,0,0)",
            params![
                format!("{}:{}", old_confirmed.id, old_confirmed.binding_revision),
                old_confirmed.id,
                old_confirmed.binding_revision,
                closed_at
            ],
        )
        .unwrap();
    assert!(
        store.routing_busy(&config).unwrap(),
        "C3/H1: bound confirmed op must stay a routing blocker until authoritative terminal evidence"
    );
    let mut pass = ReconciliationPass::default();
    let batch = store
        .reconciliation_batch(&config, LaneId::Answer, &mut pass)
        .unwrap();
    assert!(
        !batch.iter().any(|op| op.id == old_confirmed.id),
        "C3: closed-window confirmed op must stop indefinite receipt polling"
    );
    let insp_c3 = store
        .operation_inspection(&config, &[old_confirmed.id], now())
        .unwrap();
    assert_eq!(insp_c3[0].reconciliation["settlement_window_closed"], true);
    assert_eq!(insp_c3[0].reconciliation["automatic_eligible"], false);
    assert!(insp_c3[0].reconciliation["next_eligible_at"].is_null());
    assert_eq!(
        insp_c3[0].reconciliation["cadence_reason"],
        "settlement_window_closed"
    );
    assert_eq!(
        insp_c3[0].reconciliation["safe_next_action"],
        "inspect_authoritative_recovery"
    );
    assert_eq!(insp_c3[0].reconciliation["floors"]["operation"], 0);
    let reads_c3 = store.reads_projection().unwrap();
    let read_row_c3 = reads_c3["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation_id"] == old_confirmed.id)
        .expect("closed confirmed receipt read row");
    assert_eq!(read_row_c3["settlement_window_closed"], true);
    assert_eq!(read_row_c3["automatic_eligible"], false);
    assert!(read_row_c3["next_eligible_at"].is_null());
    assert!(read_row_c3["effective_next_at"].is_null());
    assert_eq!(read_row_c3["cadence_reason"], "settlement_window_closed");
    assert!(read_row_c3["next_at"].is_i64());
    let status_c3 = store.status(&config).unwrap();
    let row_c3 = status_c3["pending_work"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation_id"] == old_confirmed.id)
        .unwrap();
    assert_eq!(row_c3["state"], "confirmed", "never fabricate 'final'");
    assert_eq!(row_c3["settlement_status"], "settlement_window_closed");
    assert_eq!(row_c3["settlement_window_closed"], true);
    assert_eq!(row_c3["automatic_eligible"], false);
    assert!(row_c3["next_eligible_at"].is_null());
    assert_eq!(
        row_c3["bound_observation"]["settlement_window_closed"],
        true
    );
    assert_eq!(row_c3["bound_observation"]["automatic_eligible"], false);
    assert!(row_c3["bound_observation"]["next_eligible_at"].is_null());
    assert_eq!(
        row_c3["bound_observation"]["status"],
        "settlement_window_closed"
    );
    let triage_c3 = store.uncertainty_triage(&config).unwrap();
    let bucket_c3 = &triage_c3["buckets"]["settlement_window_closed"];
    assert_eq!(bucket_c3["settlement_window_closed"], true);
    assert_eq!(bucket_c3["automatic_eligible"], false);
    assert!(bucket_c3["next_eligible_at"].is_null());
    assert_eq!(bucket_c3["reconcilable"], true);
    assert_eq!(bucket_c3["sample_items"][0]["state"], "confirmed");
    assert_eq!(bucket_c3["sample_items"][0]["automatic_eligible"], false);
    assert!(bucket_c3["sample_items"][0]["next_eligible_at"].is_null());
    let health_c3 = crate::health::evaluate(
        &config,
        crate::health::Options::default(),
        &status_c3,
        now(),
    );
    assert!(
        health_c3["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "settlement_window_closed")
    );

    // 4. Non-unknown operations are refused by acknowledge_uncertain_operation.
    assert!(
        store
            .acknowledge_uncertain_operation(old_confirmed.id)
            .is_err()
    );

    // 4a. Authoritative late 'final' receipt on the original route unlocks routing_busy
    //     ONLY AFTER the receipt transitions `confirmed -> final`.
    assert!(
        store.routing_busy(&config).unwrap(),
        "routing must remain blocked while old_confirmed is still confirmed"
    );
    store
        .db
        .execute(
            "UPDATE operations SET state='final' WHERE id=?1",
            [old_confirmed.id],
        )
        .unwrap();
    assert!(
        !store.routing_busy(&config).unwrap(),
        "routing must open once authoritative late final receipt settles old_confirmed"
    );

    // 4b. Out-of-range operations list --epoch fails closed rather than dropping the filter.
    assert!(
        store
            .operations_list_filtered(&config, None, None, Some(u64::MAX), None, 20)
            .is_err()
    );

    // 5. Bound 'unknown' (with job_id) STILL keeps routing_busy = true!
    let bound_unknown = store
        .seed_operation_for_test(
            LaneId::Judge,
            "assign-bound",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["burn"],"min_chars":4,"max_chars":100}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', job_id='job-123' WHERE id=?1",
            [bound_unknown.id],
        )
        .unwrap();
    assert!(
        store.routing_busy(&config).unwrap(),
        "bound unknown with job_id must always remain routing_busy"
    );
}

#[test]
fn parse_human_duration_and_since_validate_strictly() {
    assert_eq!(parse_human_duration_seconds("30s").unwrap(), 30);
    assert_eq!(parse_human_duration_seconds("90").unwrap(), 90);
    assert_eq!(parse_human_duration_seconds("15m").unwrap(), 900);
    assert_eq!(parse_human_duration_seconds("6h").unwrap(), 21_600);
    assert_eq!(parse_human_duration_seconds("7d").unwrap(), 604_800);
    assert_eq!(parse_human_duration_seconds("2H").unwrap(), 7_200);
    for bad in [
        "",
        "0",
        "0s",
        "-5m",
        "+5m",
        "10w",
        "abc",
        "4000d",
        "9999999999999999999999s",
    ] {
        assert!(
            parse_human_duration_seconds(bad).is_err(),
            "expected duration '{bad}' to fail"
        );
    }
    assert_eq!(
        parse_since_timestamp("1700000000", 1_700_050_000).unwrap(),
        1_700_000_000
    );
    assert_eq!(
        parse_since_timestamp("6h", 1_700_050_000).unwrap(),
        1_700_028_400
    );
    assert!(parse_since_timestamp("-10", 1_700_050_000).is_err());
    assert!(parse_since_timestamp("0h", 1_700_050_000).is_err());
}

#[test]
fn bulk_ack_operations_filters_triage_history_and_prelaunch_storms() {
    let (_temp, config, mut store) = participation_fixture();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();

    // Seed observed epoch = 100 and a fresh complete judge inventory proving old judge assignments absent.
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
    };
    assert!(
        store
            .seed_lane_observation_for_test(
                LaneId::Answer,
                LaneObservationStamp {
                    authority_epoch: 1,
                    generation: stamp.account_generation,
                    request_sequence: 1,
                    started_at: now(),
                    completed_at: now(),
                },
                LaneObservation {
                    epoch: 100,
                    answered: false,
                    fingerprint: "fp-100",
                    challenge: &json!({"epoch": 100, "answered": false}),
                },
            )
            .unwrap()
    );
    let judge_stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Judge).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Judge).unwrap(),
    };
    let judge_at = now();
    store
        .record_lane_participation(
            LaneId::Judge,
            &judge_stamp,
            &json!({
                "source": "assignments",
                "observed_at": judge_at,
                "valid_until": judge_at + 3600,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 0,
                "eligible_candidates": 0,
                "exclusions": {},
                "locally_judgeable": false,
                "excluded_work": [],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();

    let t_now = now();
    let old_ts = t_now - 7_200; // 2 hours old
    let recent_ts = t_now - 60; // 1 minute old
    let control = store.control().unwrap();

    // 1. Historical unbound unknown (judge, old) with existing observed_at that must be preserved.
    let hist_judge_old = store
        .seed_operation_for_test(
            LaneId::Judge,
            "absent-assign-old",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}),
            control,
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![hist_judge_old.id, old_ts],
        )
        .unwrap();
    let preserved_obs_at = old_ts + 5;
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id, policy, observed_at, evidence)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                hist_judge_old.id,
                json!({"lane_revision": "rev-1"}).to_string(),
                preserved_obs_at,
                json!({"status": 404, "error_category": "not_found", "reason": "not_found"})
                    .to_string(),
            ],
        )
        .unwrap();
    // Add a later 503 read_state row with a real observation timestamp postdating evidence,
    // plus an earlier failure vs newer success check (service_unavailable closed label).
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,failures,status,failure_category,last_failure_at)
             VALUES ('judge','job','res-old',?1,1,1,503,'service_unavailable',?2)",
            params![hist_judge_old.id, old_ts + 30],
        )
        .unwrap();

    // 2. Historical unbound unknown (mine, recent — excluded by --older-than 1h, included without it).
    let hist_mine_recent = store
        .seed_operation_for_test(
            LaneId::Mine,
            "mine-old-ep",
            "prepared",
            &json!({"solver":{"epoch":85}}),
            control,
            &config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![hist_mine_recent.id, recent_ts],
        )
        .unwrap();

    // 3. Current unbound unknown (epoch 100 — MUST NEVER be touched by bulk ack!).
    let current_unbound = store
        .seed_operation_for_test(
            LaneId::Mine,
            "mine-cur-ep",
            "prepared",
            &json!({"solver":{"epoch":100}}),
            control,
            &config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![current_unbound.id, old_ts],
        )
        .unwrap();

    // 4. Historical bound unknown (has job_id — MUST NEVER be touched by bulk ack!).
    let hist_bound = store
        .seed_operation_for_test(
            LaneId::Judge,
            "absent-assign-bound",
            "prepared",
            &json!({"solver":{"epoch":80}}),
            control,
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', job_id='job-99', created_at=?2, updated_at=?2 WHERE id=?1",
            params![hist_bound.id, old_ts],
        )
        .unwrap();

    // Triage filtering + category_history: undated non-2xx read_state (`503:service_unavailable`)
    // is retained in `category_history` without outranking dated `operation_evidence` (`404:not_found`).
    let triage_judge = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Judge),
                epoch: Some(80),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    assert_eq!(triage_judge["total_unresolved"], 2);
    assert_eq!(
        triage_judge["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    let sample_item =
        &triage_judge["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(sample_item["operation_id"], hist_judge_old.id);
    assert_eq!(sample_item["last_http_status"], 404);
    assert_eq!(sample_item["last_error_category"], "not_found");
    assert_eq!(
        sample_item["category_history"],
        json!(["503:service_unavailable", "404:not_found"])
    );

    // 4a. Unacknowledged row with a NON-NULL `e.policy` (lacking `operator_acknowledged_at`)
    //     MUST survive `operations list --unacknowledged` across a page boundary!
    let page1 = store
        .operations_list_query(
            &config,
            OperationsFilter {
                unacknowledged: true,
                limit: 2,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    let page1_ops = page1["operations"].as_array().unwrap();
    assert_eq!(page1_ops.len(), 2);
    let next_before = page1["next_before"].as_i64().unwrap();
    let page2 = store
        .operations_list_query(
            &config,
            OperationsFilter {
                unacknowledged: true,
                before: Some(next_before),
                limit: 2,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    let mut all_paged_unack: Vec<i64> = page1_ops
        .iter()
        .chain(page2["operations"].as_array().unwrap().iter())
        .filter_map(|row| row["operation_id"].as_i64())
        .collect();
    all_paged_unack.sort();
    assert!(
        all_paged_unack.contains(&hist_judge_old.id),
        "non-null policy without operator_acknowledged_at must not be dropped by --unacknowledged: {all_paged_unack:?}"
    );

    // 4b. Judge op at lag=1 (epoch 99 vs latest 100) and Judge op whose updated_at > inventory
    //     observed_at MUST be excluded from strict bulk ack!
    let judge_lag1 = store
        .seed_operation_for_test(
            LaneId::Judge,
            "absent-assign-lag1",
            "prepared",
            &json!({"solver":{"epoch":99,"words":["a"],"min_chars":1,"max_chars":10}}),
            control,
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![judge_lag1.id, old_ts],
        )
        .unwrap();
    // Same-second Judge inventory (`observed_at == updated_at`) MUST NOT prove historical absence!
    let judge_same_sec = store
        .seed_operation_for_test(
            LaneId::Judge,
            "absent-assign-same-second",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}),
            control,
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?3 WHERE id=?1",
            params![judge_same_sec.id, old_ts, judge_at],
        )
        .unwrap();
    let judge_newer_update = store
        .seed_operation_for_test(
            LaneId::Judge,
            "absent-assign-newer",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}),
            control,
            &config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?3 WHERE id=?1",
            params![judge_newer_update.id, old_ts, judge_at + 10],
        )
        .unwrap();

    // Legacy un-discriminated Judge assessment (`completeness="complete"` WITHOUT
    // `negative_proof="single_page_request_start"`) MUST be rejected as inconclusive for
    // historical Judge absence and bulk ack!
    let legacy_judge_assessment = json!({
        "source": "assignments",
        "observed_at": judge_at,
        "valid_until": judge_at + 3600,
        "completeness": "complete",
        "observed_opportunities": 0,
        "eligible_candidates": 0,
        "exclusions": {},
        "locally_judgeable": false,
        "excluded_work": [],
        "excluded_work_truncated": false
    });
    assert!(
        !crate::store::is_strictly_historical_unbound_unknown(
            "judge",
            "absent-assign-1",
            Some(80),
            old_ts,
            Some(100),
            &legacy_judge_assessment,
            judge_at,
        ),
        "retained pre-discriminator Judge assessment without negative_proof must be inconclusive"
    );

    // `judging_model_scope` must require `assessment.observed_at > op.updated_at` before
    // classifying a Judge `model_unknown` operation as `historical_assignment`.
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('judge','model-unk-after-inv','model_unknown',?1,?2,1,1,0,?3,?4)",
            params![
                json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}).to_string(),
                config.lane_revision(LaneId::Judge).unwrap(),
                old_ts,
                judge_at,
            ],
        )
        .unwrap();
    let model_unk_newer_id = store.db.last_insert_rowid();
    let status_model_unk = store.status(&config).unwrap();
    assert_ne!(
        status_model_unk["work"]["judge"]["model"]["scope"], "historical_assignment",
        "Judge model_unknown updated at/after inventory observed_at must stay unassessed"
    );
    store
        .db
        .execute("DELETE FROM operations WHERE id=?1", [model_unk_newer_id])
        .unwrap();

    // 4c. Dry-run preview refuses BOTH identity mismatch and API routing mismatch just like live apply!
    let mut mismatched_identity = config.clone();
    mismatched_identity.network.base_url = "https://other-host.example".into();
    assert!(
        store
            .preview_acknowledge_historical_batch(&mismatched_identity, None, None)
            .is_err(),
        "bulk ack dry-run must refuse mismatched account identity"
    );
    let mut mismatched_route = config.clone();
    mismatched_route.network.api.chain_path = "/v9-mismatch".into();
    assert!(
        store
            .preview_acknowledge_historical_batch(&mismatched_route, None, None)
            .is_err(),
        "bulk ack dry-run must refuse mismatched API routing"
    );

    // Bulk ack dry-run preview with --older-than 1h matches ONLY hist_judge_old, zero mutations.
    let preview = store
        .preview_acknowledge_historical_batch(&config, None, Some(3_600))
        .unwrap();
    assert_eq!(preview["batch"], true);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["applied"], 0);
    assert_eq!(preview["operation_ids"], json!([hist_judge_old.id]));
    assert_eq!(preview["ledger_mutated"], false);
    assert_eq!(preview["replay_authorized"], false);

    // Bulk ack live with --lane judge acknowledges hist_judge_old only, preserves observed_at,
    // emits audited batch event, and leaves hist_mine_recent, current_unbound, hist_bound untouched.
    let live = store
        .acknowledge_historical_batch(&config, Some(LaneId::Judge), None)
        .unwrap();
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["applied"], 1);
    assert_eq!(live["operation_ids"], json!([hist_judge_old.id]));
    assert!(live["operator_acknowledged_at"].as_i64().is_some());
    let (obs_after, pol_after): (Option<i64>, Option<String>) = store
        .db
        .query_row(
            "SELECT observed_at, policy FROM operation_evidence WHERE operation_id=?1",
            [hist_judge_old.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        obs_after,
        Some(preserved_obs_at),
        "observed_at must not be clobbered"
    );
    let pol_json: Value = serde_json::from_str(pol_after.as_deref().unwrap()).unwrap();
    assert_eq!(pol_json["lane_revision"], "rev-1");
    assert!(pol_json["operator_acknowledged_at"].as_i64().is_some());
    let batch_events: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM events WHERE code='operator_uncertainty_acknowledged_batch'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(batch_events, 1);

    // Bulk ack without filters now picks up ONLY hist_mine_recent (never current_unbound or hist_bound).
    let live_rest = store
        .acknowledge_historical_batch(&config, None, None)
        .unwrap();
    assert_eq!(live_rest["applied"], 1);
    assert_eq!(live_rest["operation_ids"], json!([hist_mine_recent.id]));

    // operations list --since and --unacknowledged filter BEFORE LIMIT and expose additive fields.
    let list_all = store
        .operations_list_query(
            &config,
            OperationsFilter {
                limit: 100,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    let ops_all = list_all["operations"].as_array().unwrap();
    let row_acked = ops_all
        .iter()
        .find(|row| row["operation_id"] == hist_judge_old.id)
        .unwrap();
    assert_eq!(row_acked["acknowledged"], true);
    assert!(row_acked["operator_acknowledged_at"].as_i64().is_some());
    let row_unacked = ops_all
        .iter()
        .find(|row| row["operation_id"] == current_unbound.id)
        .unwrap();
    assert_eq!(row_unacked["acknowledged"], false);
    assert!(row_unacked["operator_acknowledged_at"].is_null());

    let list_unack = store
        .operations_list_query(
            &config,
            OperationsFilter {
                unacknowledged: true,
                limit: 100,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    let unack_ids: Vec<i64> = list_unack["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["operation_id"].as_i64())
        .collect();
    assert!(!unack_ids.contains(&hist_judge_old.id));
    assert!(!unack_ids.contains(&hist_mine_recent.id));
    assert!(unack_ids.contains(&current_unbound.id));
    assert!(unack_ids.contains(&hist_bound.id));

    let list_since = store
        .operations_list_query(
            &config,
            OperationsFilter {
                since: Some(t_now - 300),
                limit: 100,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    let since_ids: Vec<i64> = list_since["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["operation_id"].as_i64())
        .collect();
    assert_eq!(since_ids, vec![hist_mine_recent.id]);

    // Malformed policy JSON on a historical candidate fails closed!
    let bad_hist = store
        .seed_operation_for_test(
            LaneId::Mine,
            "mine-bad-pol",
            "prepared",
            &json!({"solver":{"epoch":70}}),
            control,
            &config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2 WHERE id=?1",
            params![bad_hist.id, old_ts],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id, policy) VALUES (?1, '{not-json')",
            [bad_hist.id],
        )
        .unwrap();
    assert!(
        store
            .preview_acknowledge_historical_batch(&config, Some(LaneId::Mine), None)
            .is_err()
    );
    assert!(
        store
            .acknowledge_historical_batch(&config, Some(LaneId::Mine), None)
            .is_err()
    );

    // Malformed policy JSON must NEVER crash `operations_list_query` (guarded reconciliation extract)
    // OR `status` projection!
    let malformed_list = store
        .operations_list_query(
            &config,
            OperationsFilter {
                kind: Some(LaneId::Mine),
                limit: 20,
                ..OperationsFilter::default()
            },
        )
        .expect("malformed operation_evidence.policy must not crash operations_list_query");
    assert!(
        malformed_list["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["operation_id"] == bad_hist.id && r["acknowledged"] == false)
    );
    let _ = store
        .status(&config)
        .expect("malformed operation_evidence.policy must not crash status");

    // Wrong-typed, present JSON null, and oversized-integer policies MUST agree across ALL
    // operator surfaces: operations_list, status, uncertainty_triage, single-op ack, and bulk ack!
    for (label, bad_policy) in [
        (
            "string",
            json!({"operator_acknowledged_at": "not-an-integer"}).to_string(),
        ),
        (
            "json_null",
            json!({"operator_acknowledged_at": null}).to_string(),
        ),
        (
            "oversized_int",
            r#"{"operator_acknowledged_at":99999999999999999999}"#.to_owned(),
        ),
    ] {
        store
            .db
            .execute(
                "UPDATE operation_evidence SET policy=?2 WHERE operation_id=?1",
                params![bad_hist.id, bad_policy],
            )
            .unwrap();
        assert!(
            store.acknowledge_uncertain_operation(bad_hist.id).is_err(),
            "single-op ack must refuse {label} operator_acknowledged_at"
        );
        assert!(
            store
                .preview_acknowledge_historical_batch(&config, Some(LaneId::Mine), None)
                .is_err(),
            "bulk ack preview must refuse {label} operator_acknowledged_at"
        );
        assert!(
            store
                .acknowledge_historical_batch(&config, Some(LaneId::Mine), None)
                .is_err(),
            "bulk ack apply must refuse {label} operator_acknowledged_at"
        );
        if label == "oversized_int" {
            let unack_list = store
                .operations_list_query(
                    &config,
                    OperationsFilter {
                        kind: Some(LaneId::Mine),
                        epoch: Some(70),
                        unacknowledged: true,
                        limit: 10,
                        ..OperationsFilter::default()
                    },
                )
                .unwrap();
            let row = unack_list["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["operation_id"] == bad_hist.id)
                .unwrap_or_else(|| {
                    panic!("{label} ack must appear unacknowledged in SQLite operations_list_query")
                });
            assert_eq!(row["acknowledged"], false);
            assert!(row["operator_acknowledged_at"].is_null());

            let status_view = store.status(&config).unwrap();
            let status_entry = status_view["captured_work"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(status_view["pending_work"].as_array().into_iter().flatten())
                .find(|e| e["operation_id"] == bad_hist.id);
            if let Some(entry) = status_entry {
                assert!(
                    entry["operator_acknowledged_at"].is_null(),
                    "status must reject {label} policy and never report acknowledged"
                );
            }
            let triage_view = store
                .uncertainty_triage_filtered(
                    &config,
                    TriageFilter {
                        lane: Some(LaneId::Mine),
                        epoch: Some(70),
                        unacknowledged: true,
                        hide_retired: false,
                    },
                )
                .unwrap();
            assert_eq!(
                triage_view["buckets"]["historical_unbound_unacknowledged"]["count"], 1,
                "triage must treat {label} policy as unacknowledged"
            );
        }
    }

    // Valid JSON object policy with numeric `reconciliation` (`{"reconciliation": 42}`) must NOT
    // crash `operations_list_query` / `operation_inspection` via SQLite INTEGER->String failure!
    store
        .db
        .execute(
            "UPDATE operation_evidence SET policy='{\"reconciliation\":42}' WHERE operation_id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let num_recon_list = store
        .operations_list_query(
            &config,
            OperationsFilter {
                kind: Some(LaneId::Mine),
                limit: 20,
                ..OperationsFilter::default()
            },
        )
        .expect("numeric policy.reconciliation must not crash operations_list_query");
    assert!(
        num_recon_list["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["operation_id"] == bad_hist.id)
    );

    // Oversized JSON solver.epoch (`2^63` = `i64::MAX + 1`, plus `> u64::MAX`) MUST agree
    // identically (null epoch) across parse_strict_solver_epoch, operations_list_query,
    // Operation.strict_epoch, routing_busy (in an ISOLATED fixture with zero other blocking ops!),
    // and status!
    let (_iso_dir, iso_config, iso_store) = {
        let (dir, cfg, st) = participation_fixture();
        st.set_authority_epoch(1).unwrap();
        st.runtime_state(&cfg, false).unwrap();
        let now_ts = now();
        st.db
            .execute(
                "INSERT INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('mine',1,1,1,?1,?1,100,?1,0,'fp-iso','{}')",
                [now_ts],
            )
            .unwrap();
        (dir, cfg, st)
    };
    assert!(
        !iso_store.routing_busy(&iso_config).unwrap(),
        "isolated routing fixture must start with routing_busy=false before ambiguous inserts"
    );
    for (label, raw_req) in [
        (
            "above_u64_max",
            r#"{"solver":{"kind":"mine","epoch":99999999999999999999}}"#,
        ),
        (
            "i64_max_plus_one",
            r#"{"solver":{"kind":"mine","epoch":9223372036854775808}}"#,
        ),
    ] {
        assert_eq!(
            parse_strict_solver_epoch(raw_req),
            None,
            "{label} must fail strict Rust solver.epoch decode"
        );
        // Verify in isolated store that ONLY this unbound unknown row flips routing_busy true!
        iso_store
            .db
            .execute(
                "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('mine',?1,'unknown',?2,?3,1,1,0,?4,?4)",
                params![
                    format!("iso-edge-{label}"),
                    raw_req,
                    iso_config.lane_revision(LaneId::Mine).unwrap(),
                    old_ts
                ],
            )
            .unwrap();
        let iso_id = iso_store.db.last_insert_rowid();
        assert_eq!(
            iso_store.operation(iso_id).unwrap().unwrap().strict_epoch,
            None,
            "{label} Operation.strict_epoch must be None"
        );
        assert!(
            iso_store.routing_busy(&iso_config).unwrap(),
            "{label} unbound unknown alone must keep routing_busy=true in isolated fixture"
        );
        iso_store
            .db
            .execute("DELETE FROM operations WHERE id=?1", [iso_id])
            .unwrap();
        assert!(
            !iso_store.routing_busy(&iso_config).unwrap(),
            "deleting {label} row must return isolated fixture to routing_busy=false"
        );

        store
            .db
            .execute(
                "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('mine',?1,'unknown',?2,?3,1,1,0,?4,?4)",
                params![
                    format!("edge-ep-{label}"),
                    raw_req,
                    config.lane_revision(LaneId::Mine).unwrap(),
                    old_ts
                ],
            )
            .unwrap();
        let edge_ep_id = store.db.last_insert_rowid();
        assert_eq!(
            store.operation_strict_solver_epoch(edge_ep_id).unwrap(),
            None,
            "{label} must project null in operation_strict_solver_epoch"
        );
        let edge_page = store
            .operations_list_query(
                &config,
                OperationsFilter {
                    kind: Some(LaneId::Mine),
                    limit: 20,
                    ..OperationsFilter::default()
                },
            )
            .unwrap();
        let edge_row = edge_page["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation_id"] == edge_ep_id)
            .unwrap_or_else(|| panic!("{label} row must be returned cleanly without failing page"));
        assert!(
            edge_row["epoch"].is_null(),
            "{label} must project null epoch in operations_list_query"
        );
        let st = store
            .status(&config)
            .expect("edge solver.epoch must not crash status work selection");
        if st["work"]["mine"]["operation_id"] == edge_ep_id {
            assert!(
                st["work"]["mine"]["operation_epoch"].is_null(),
                "{label} must project null operation_epoch in status"
            );
        }
        store
            .db
            .execute("DELETE FROM operations WHERE id=?1", [edge_ep_id])
            .unwrap();
    }

    // Overdue unbound `dispatching` (updated days ago) MUST stay actionable in `current_unbound`
    // (NOT falsely marked live_dispatching or historical_unbound_unacknowledged)!
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('mine','65:inflight-disp','dispatching','{\"solver\":{\"epoch\":65}}',?1,1,1,0,?2,?2)",
            params![config.lane_revision(LaneId::Mine).unwrap(), old_ts],
        )
        .unwrap();
    let disp_id = store.db.last_insert_rowid();
    let triage_disp = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(65),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    assert_eq!(triage_disp["buckets"]["live_dispatching"]["count"], 0);
    assert_eq!(triage_disp["in_flight_count"], 0);
    assert_eq!(triage_disp["buckets"]["current_unbound"]["count"], 1);
    assert_eq!(
        triage_disp["buckets"]["historical_unbound_unacknowledged"]["count"], 0,
        "unbound dispatching must never enter historical_unbound_unacknowledged"
    );
    store
        .db
        .execute("DELETE FROM operations WHERE id=?1", [disp_id])
        .unwrap();

    // Closed allowlist + chronology check:
    // - Unrecognized strings in evidence/read_state/model_attempt NEVER leak raw.
    // - A newer read `started_at`/`finished_at` without a newer `last_failure_at` NEVER outranks
    //   newer attributable evidence.
    store
        .db
        .execute(
            "UPDATE operation_evidence SET policy='{}', evidence=?2, observed_at=?3 WHERE operation_id=?1",
            params![
                bad_hist.id,
                json!({"status": 500, "error_category": "secret_private_id_999"}).to_string(),
                old_ts + 80
            ],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,status,failure_category,last_failure_at,started_at,finished_at)
             VALUES ('mine','job','res-bad',?1,1,502,'leaked_token_label',?2,?3,?4)",
            params![bad_hist.id, old_ts + 40, old_ts + 200, old_ts + 210],
        )
        .unwrap();
    let triage_closed = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let triage_dump = triage_closed.to_string();
    assert!(!triage_dump.contains("secret_private_id_999"));
    assert!(!triage_dump.contains("leaked_token_label"));
    assert!(triage_dump.contains("unrecognized_reason"));
    assert!(triage_dump.contains("unusable_response"));
    let closed_item =
        &triage_closed["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(
        closed_item["last_observed_at"],
        old_ts + 80,
        "read started_at/finished_at must not outrank attributable evidence observed_at"
    );
    assert_eq!(
        closed_item["last_http_status"], 500,
        "older read failure must not outrank newer 500 evidence even with newer started_at/finished_at"
    );
    // Real producer sequence: `read_started` -> `read_finished(503)` -> `read_failed` ->
    // `read_finished(200)` (intermediate state BEFORE `reset_read`) -> `reset_read` -> regressed clock.
    store
        .db
        .execute(
            "DELETE FROM read_state WHERE operation_id=?1",
            [bad_hist.id],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET job_id='job-read-test', binding_revision=1 WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let op_read_key = ReadKey::Operation {
        operation_id: bad_hist.id,
        binding_revision: 1,
        phase: crate::store::reads::ReadPhase::Job,
    };
    assert!(store.read_started(&op_read_key).unwrap());
    store
        .read_finished(&op_read_key, Some(503), Some("http_5xx"))
        .unwrap();
    store.fail_read(&op_read_key, 10, 60, 0, None).unwrap();
    // Backdate the recorded failure and clear backoff so the subsequent live 200 starts immediately.
    let prior_fail_at = now() - 600;
    store
        .db
        .execute(
            "UPDATE read_state SET last_failure_at=?2, finished_at=?2, local_next_at=0 WHERE operation_id=?1",
            params![bad_hist.id, prior_fail_at],
        )
        .unwrap();
    // Drop job_id back to NULL so bad_hist stays in `historical_unbound_unacknowledged` while
    // testing the `read_state` attribution query.
    // Intermediate state: `read_finished(200)` committed, `reset_read` NOT YET committed!
    assert!(store.read_started(&op_read_key).unwrap());
    store.read_finished(&op_read_key, Some(200), None).unwrap();
    let http_200_at: i64 = store
        .db
        .query_row(
            "SELECT last_http_success_at FROM read_state WHERE operation_id=?1",
            [bad_hist.id],
            |r| r.get(0),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET job_id=NULL WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let triage_intermediate = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let mid_item =
        &triage_intermediate["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(mid_item["last_http_status"], 200);
    assert_eq!(
        mid_item["last_observed_at"].as_i64(),
        Some(http_200_at),
        "intermediate 200 before reset_read must carry last_http_success_at, NEVER prior last_failure_at"
    );
    assert!(
        !mid_item["category_history"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "200:http_5xx"),
        "intermediate 200 must never be conflated into 200:http_5xx"
    );

    // Complete producer reset via actual `reset_read`, force an exact same-second tie
    // (`last_failure_at == last_http_success_at == last_success_at`), verify clean 200 without
    // stale failure category, then verify regressed wall clock (`last_failure_at > last_success_at`),
    // missing `last_http_success_at`, and the reverse transition (`read_finished(503)` BEFORE `fail_read`)!
    store
        .db
        .execute(
            "UPDATE operations SET job_id='job-read-test' WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    store.reset_read(&op_read_key).unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET last_failure_at=?2, last_success_at=?2, last_http_success_at=?2 WHERE operation_id=?1",
            params![bad_hist.id, http_200_at],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET job_id=NULL WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let triage_after_reset = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let reset_item =
        &triage_after_reset["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(reset_item["last_http_status"], 200);
    assert_eq!(reset_item["last_observed_at"].as_i64(), Some(http_200_at));

    // Wall-clock regression after reset (`last_failure_at` newer than `last_success_at` and
    // `last_http_success_at`, yet `failures=0` and `failure_category IS NULL`): MUST NEVER pick
    // `last_failure_at`!
    let regressed_fail_at = http_200_at + 500;
    store
        .db
        .execute(
            "UPDATE read_state SET last_failure_at=?2 WHERE operation_id=?1",
            params![bad_hist.id, regressed_fail_at],
        )
        .unwrap();
    let triage_regressed = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let regressed_item =
        &triage_regressed["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(regressed_item["last_http_status"], 200);
    assert_eq!(
        regressed_item["last_observed_at"].as_i64(),
        Some(http_200_at),
        "cleared read_state must never fall back to last_failure_at even on wall-clock regression"
    );

    // Reverse transition: `read_finished(503, Some("http_5xx"))` commits BEFORE `fail_read`
    // (while `failures=0` and `last_success_at` / old `last_failure_at` still reflect earlier
    // reads): triage MUST NOT misdate the new 503 to the old `last_failure_at` or `last_success_at`!
    store
        .db
        .execute(
            "UPDATE operation_evidence SET observed_at=NULL WHERE operation_id=?1",
            [bad_hist.id],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET job_id='job-read-test' WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    assert!(store.read_started(&op_read_key).unwrap());
    store
        .read_finished(&op_read_key, Some(503), Some("http_5xx"))
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET job_id=NULL WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let triage_reverse = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let rev_item =
        &triage_reverse["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(rev_item["last_http_status"], 503);
    assert!(
        rev_item["last_observed_at"].is_null(),
        "read_finished(503) before fail_read must leave clock unknown instead of attaching old failure/success clock"
    );

    // Non-2xx HTTP status and `failure_category` in `read_state` have NO independent per-attempt
    // persisted timestamp (matching `health::api::project`), so an unevaluated `read_finished(503)`
    // before `fail_read` MUST NEVER inherit `last_failure_at` under forward, regressed, OR exact
    // same-second (`finished_at == last_failure_at`) clocks!
    store
        .db
        .execute(
            "UPDATE operations SET job_id='job-read-test' WHERE id=?1",
            [bad_hist.id],
        )
        .unwrap();
    store.fail_read(&op_read_key, 10, 60, 0, None).unwrap();
    let prior_fail_at: i64 = store
        .db
        .query_row(
            "SELECT last_failure_at FROM read_state WHERE operation_id=?1",
            [bad_hist.id],
            |r| r.get(0),
        )
        .unwrap();
    for (case, forced_fail_at) in [
        ("regressed_clock", prior_fail_at + 600),
        ("same_second_tie", now()),
    ] {
        store
            .db
            .execute(
                "UPDATE operations SET job_id='job-read-test' WHERE id=?1",
                [bad_hist.id],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE read_state SET last_failure_at=?2, finished_at=?2, local_next_at=0 WHERE operation_id=?1",
                params![bad_hist.id, forced_fail_at],
            )
            .unwrap();
        assert!(store.read_started(&op_read_key).unwrap());
        store
            .read_finished(&op_read_key, Some(503), Some("service_unavailable"))
            .unwrap();
        if case == "same_second_tie" {
            // Pin exact `last_failure_at == finished_at` tie on the unevaluated 503 row.
            store
                .db
                .execute(
                    "UPDATE read_state SET last_failure_at=finished_at WHERE operation_id=?1",
                    [bad_hist.id],
                )
                .unwrap();
        }
        store
            .db
            .execute(
                "UPDATE operations SET job_id=NULL WHERE id=?1",
                [bad_hist.id],
            )
            .unwrap();
        let triage_case = store
            .uncertainty_triage_filtered(
                &config,
                TriageFilter {
                    lane: Some(LaneId::Mine),
                    epoch: Some(70),
                    unacknowledged: true,
                    hide_retired: false,
                },
            )
            .unwrap();
        let item = &triage_case["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
        assert_eq!(item["last_http_status"], 503, "{case}");
        assert!(
            item["last_observed_at"].is_null(),
            "{case}: non-2xx read_state status must never inherit last_failure_at"
        );
    }

    // Missing `last_http_success_at` on a 2xx row must NOT fabricate `last_success_at` as HTTP clock!
    store
        .db
        .execute(
            "UPDATE read_state SET status=200, failures=0, failure_category=NULL, last_http_success_at=NULL, last_success_at=?2 WHERE operation_id=?1",
            params![bad_hist.id, http_200_at],
        )
        .unwrap();
    let triage_missing_http_ts = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    let missing_ts_item =
        &triage_missing_http_ts["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0];
    assert_eq!(missing_ts_item["last_http_status"], 200);
    assert!(
        missing_ts_item["last_observed_at"].is_null(),
        "2xx status without last_http_success_at must keep HTTP timestamp unknown"
    );

    // Undated evidence preserves unknown timing (`last_observed_at: null`) instead of inventing created_at.
    store
        .db
        .execute(
            "UPDATE read_state SET last_failure_at=NULL, last_success_at=NULL, last_http_success_at=NULL WHERE operation_id=?1",
            [bad_hist.id],
        )
        .unwrap();
    let triage_undated = store
        .uncertainty_triage_filtered(
            &config,
            TriageFilter {
                lane: Some(LaneId::Mine),
                epoch: Some(70),
                unacknowledged: true,
                hide_retired: false,
            },
        )
        .unwrap();
    assert!(
        triage_undated["buckets"]["historical_unbound_unacknowledged"]["sample_items"][0]
            ["last_observed_at"]
            .is_null(),
        "missing observation timestamps must remain null instead of synthesizing created_at/updated_at"
    );

    // prelaunch_storms groups >= 5 recent (last 24h) repeated failures by closed (kind, reason)
    // using retained failure timestamps (`cutoff <= failure_at <= checked_at`), excluding >24h
    // old rows, future-dated rows, rows missing retained failure timestamps, and < 5 counts.
    for i in 0..6 {
        let op = store
            .seed_operation_for_test(
                LaneId::Judge,
                &format!("storm-j-{i}"),
                "prepared",
                &json!({"solver":{"epoch":90}}),
                control,
                &config.lane_revision(LaneId::Judge).unwrap(),
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE operations SET state='prelaunch_failed', created_at=?2 WHERE id=?1",
                params![op.id, old_ts - 10_000],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id, model_attempt) VALUES (?1, ?2)",
                params![
                    op.id,
                    json!({
                        "completion": {
                            "reason_code": "native_api_unsupported",
                            "collected_at": old_ts + i
                        }
                    })
                    .to_string()
                ],
            )
            .unwrap();
    }
    // Ancient (> 24h ago), future-dated (> checked_at), and missing-timestamp rows must NOT count.
    let ancient_ts = t_now - 3 * 86_400;
    for i in 0..6 {
        let op = store
            .seed_operation_for_test(
                LaneId::Answer,
                &format!("ancient-storm-a-{i}"),
                "prepared",
                &json!({"solver":{"epoch":40}}),
                control,
                &config.lane_revision(LaneId::Answer).unwrap(),
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE operations SET state='prelaunch_failed', created_at=?2 WHERE id=?1",
                params![op.id, t_now - 60],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id, model_attempt) VALUES (?1, ?2)",
                params![
                    op.id,
                    json!({
                        "completion": {
                            "reason_code": "leaked_unrecognized_code",
                            "collected_at": ancient_ts + i
                        }
                    })
                    .to_string()
                ],
            )
            .unwrap();
    }
    for i in 0..6 {
        let op = store
            .seed_operation_for_test(
                LaneId::Mine,
                &format!("future-storm-m-{i}"),
                "prepared",
                &json!({"solver":{"epoch":95}}),
                control,
                &config.lane_revision(LaneId::Mine).unwrap(),
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE operations SET state='prelaunch_failed', created_at=?2 WHERE id=?1",
                params![op.id, t_now - 60],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id, model_attempt) VALUES (?1, ?2)",
                params![
                    op.id,
                    json!({
                        "completion": {
                            "reason_code": "native_auth_unavailable",
                            "collected_at": t_now + 600 + i
                        }
                    })
                    .to_string()
                ],
            )
            .unwrap();
    }
    for i in 0..6 {
        let op = store
            .seed_operation_for_test(
                LaneId::Answer,
                &format!("missing-ts-storm-a-{i}"),
                "prepared",
                &json!({"solver":{"epoch":91}}),
                control,
                &config.lane_revision(LaneId::Answer).unwrap(),
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE operations SET state='prelaunch_failed', created_at=?2 WHERE id=?1",
                params![op.id, t_now - 60],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id, model_attempt) VALUES (?1, ?2)",
                params![
                    op.id,
                    json!({"completion": {"reason_code": "native_auth_unavailable"}}).to_string()
                ],
            )
            .unwrap();
    }
    let storms = store.prelaunch_storms().unwrap();
    assert_eq!(storms.len(), 1);
    assert_eq!(storms[0]["kind"], "judge");
    assert_eq!(storms[0]["reason"], "native_api_unsupported");
    assert_eq!(storms[0]["attempts"], 6);
    assert_eq!(storms[0]["first_at"], old_ts);
    assert_eq!(storms[0]["last_at"], old_ts + 5);
    assert_eq!(storms[0]["window_seconds"], 86_400);
}

#[test]
fn non_rebinding_ack_opener_refuses_routing_mismatch_without_side_effects() {
    let (_temp, config, _path) = doctor_fixture();
    // Fresh/uninitialized account must be refused WITHOUT creating state.sqlite3 OR any
    // authority lock files (.admission, .writer, .binding).
    let admission_path = lock_path(&config, "admission").unwrap();
    let writer_path = lock_path(&config, "writer").unwrap();
    let binding_path = lock_path(&config, "binding").unwrap();
    assert!(!admission_path.exists());
    assert!(!writer_path.exists());
    assert!(!binding_path.exists());
    assert!(
        AccountLock::acquire_existing_matching_routing(&config).is_err(),
        "non-rebinding opener must refuse uninitialized journal"
    );
    assert!(
        !config.state_dir.join("state.sqlite3").exists(),
        "refused uninitialized open must not create state.sqlite3"
    );
    assert!(
        !admission_path.exists() && !writer_path.exists() && !binding_path.exists(),
        "refused uninitialized ack opener must never create .admission, .writer, or .binding"
    );

    let (account, store) = AccountLock::acquire(&config).unwrap();
    observe(&store, 42, false).unwrap();
    let gen_before = store.control().unwrap().generation;
    let routing_before = store.routing_status(&config).unwrap();
    let obs_before = store.lane_observation(LaneId::Answer).unwrap();
    assert!(obs_before.is_some());
    drop(store);
    drop(account);

    let mut mismatched = config.clone();
    mismatched.network.api.chain_path = "/v9-mismatch".into();
    let err = match AccountLock::acquire_existing_matching_routing(&mismatched) {
        Ok(_) => panic!("non-rebinding opener must refuse mismatched API routing"),
        Err(err) => err,
    };
    assert!(
        format!("{err:#}").contains("configured API routing does not match"),
        "unexpected routing mismatch error: {err:#}"
    );

    let verify_store = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        verify_store.control().unwrap().generation,
        gen_before,
        "refused routing match must never advance generation"
    );
    assert_eq!(
        verify_store.routing_status(&config).unwrap(),
        routing_before,
        "refused routing match must never rebind routing_profile"
    );
    assert_eq!(
        verify_store.lane_observation(LaneId::Answer).unwrap(),
        obs_before,
        "refused routing match must never clear lane_observations"
    );
    drop(verify_store);

    // Matching routing succeeds cleanly without changing generation or observations.
    let (_account, _gate, matched_store) =
        AccountLock::acquire_existing_matching_routing(&config).unwrap();
    assert_eq!(matched_store.control().unwrap().generation, gen_before);
    assert_eq!(
        matched_store.lane_observation(LaneId::Answer).unwrap(),
        obs_before
    );
}

#[cfg(unix)]
#[test]
fn binding_at_handles_absent_parent_retries_atomic_rename_and_fails_closed_on_hardlink() {
    // 1. Pristine absent parent directory (first-use OS account without `.agmi-account-locks`)
    //    must cleanly return Ok(None) WITHOUT creating the parent directory!
    let pristine = tempfile::tempdir().unwrap();
    let absent_parent = pristine.path().join("absent-locks");
    let absent_binding = absent_parent.join("acct.binding");
    assert!(
        binding_at(&absent_binding).unwrap().is_none(),
        "missing lock parent must cleanly report no binding on first use"
    );
    assert!(
        !absent_parent.exists(),
        "read-only binding probe must never create missing lock parent directory"
    );
    // Unsafe existing parent (0755) MUST still fail closed (never suppressed as NotFound).
    fs::create_dir(&absent_parent).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&absent_parent, fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        binding_at(&absent_binding).is_err(),
        "world/group-readable lock parent must still fail closed"
    );

    // 2. Concurrent atomic renames (`write_binding`) against concurrent readers (`binding_at`)
    //    with RAII StopOnDrop so any writer panic immediately wakes the reader instead of hanging.
    let (_temp, config, _path) = doctor_fixture();
    let (account, store) = AccountLock::acquire(&config).unwrap();
    drop(store);
    drop(account);

    let binding_path = lock_path(&config, "binding").unwrap();
    let initial = binding_at(&binding_path)
        .unwrap()
        .expect("bound account must have binding");

    struct StopOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    let start_barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let writer_barrier = start_barrier.clone();
    let first_rename_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_first_done = first_rename_done.clone();
    let reader_in_window = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_reader_in_window = reader_in_window.clone();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_stop = stop.clone();
    let writer_path = binding_path.clone();
    let writer_binding = initial.clone();
    let writer = std::thread::spawn(move || {
        let _guard = StopOnDrop(writer_stop);
        writer_barrier.wait();
        let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for seq in 1..=200 {
            let mut next = writer_binding.clone();
            next.dispatch_sequence = writer_binding.dispatch_sequence + seq;
            write_binding(&writer_path, &next).unwrap();
            // Two-way overlap handshake: signal rename #1 completion, then require the reader to
            // complete at least one `binding_at()` AFTER rename #1 BEFORE running renames 2..=200.
            if seq == 1 {
                writer_first_done.store(true, std::sync::atomic::Ordering::Release);
                while !writer_reader_in_window.load(std::sync::atomic::Ordering::Acquire)
                    && std::time::Instant::now() < wait_deadline
                {
                    std::thread::yield_now();
                }
                assert!(
                    writer_reader_in_window.load(std::sync::atomic::Ordering::Acquire),
                    "reader failed to acknowledge active rename window between rename #1 and #2..=200"
                );
            }
        }
    });
    start_barrier.wait();
    let mut ok_reads = 0usize;
    let mut continuity_exhaustions = 0usize;
    let mut window_reads = 0usize;
    let mut iterations = 0usize;
    let concurrent_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    // Bound concurrent observation phase independently of `ok_reads` so a persistent
    // Continuity regression always reaches `writer.join()` and fails the quiescent check
    // instead of hanging!
    while !stop.load(std::sync::atomic::Ordering::Acquire)
        && iterations < 50_000
        && std::time::Instant::now() < concurrent_deadline
    {
        let after_first_rename = first_rename_done.load(std::sync::atomic::Ordering::Acquire);
        match binding_at(&binding_path) {
            Ok(Some(observed)) => {
                assert_eq!(observed.database_id, initial.database_id);
                ok_reads += 1;
            }
            Ok(None) => panic!("atomic rename must never observe missing binding"),
            Err(err)
                if matches!(
                    err.downcast_ref::<LaneControlError>(),
                    Some(LaneControlError::Continuity)
                ) =>
            {
                // Bounded 4-read fail-closed ceiling may trigger under unrestricted tight-loop
                // churn; never allow non-Continuity/privacy errors.
                continuity_exhaustions += 1;
            }
            Err(err) => panic!("unexpected non-Continuity error during atomic rename: {err:#}"),
        }
        if after_first_rename {
            window_reads += 1;
            reader_in_window.store(true, std::sync::atomic::Ordering::Release);
        }
        iterations += 1;
    }
    writer.join().unwrap();
    assert!(
        ok_reads + continuity_exhaustions > 0,
        "reader must observe at least one concurrent read during writer burst"
    );
    assert!(
        window_reads > 0,
        "reader must observe at least one read strictly between rename #1 and rename #200"
    );
    // Mandatory quiescent reads after churn MUST succeed with final dispatch_sequence and
    // zero Continuity errors!
    for _ in 0..20 {
        let final_observed = binding_at(&binding_path)
            .expect("quiescent read after atomic rename burst must succeed")
            .expect("binding must remain present");
        assert_eq!(
            final_observed.dispatch_sequence,
            initial.dispatch_sequence + 200
        );
    }

    // 3. Hardlinked `.binding` MUST still fail closed (never treated as benign rename).
    let hardlink = binding_path.with_extension("hardlink-test");
    fs::hard_link(&binding_path, &hardlink).unwrap();
    let hardlink_res = binding_at(&binding_path);
    let _ = fs::remove_file(&hardlink);
    assert!(
        hardlink_res.is_err(),
        "hardlinked binding file must fail closed"
    );
}

#[test]
fn bulk_ack_triage_and_routing_agree_under_global_pause_and_sparse_history() {
    let (_temp, mut config, _path) = doctor_fixture();
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 3;
    let (account, mut store) = AccountLock::acquire(&config).unwrap();
    let gate = AccountAdmissionGuard::acquire(&config).unwrap();
    store.set_paused(false, &gate).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
    };
    assert!(
        store
            .seed_lane_observation_for_test(
                LaneId::Answer,
                LaneObservationStamp {
                    authority_epoch: 1,
                    generation: stamp.account_generation,
                    request_sequence: 1,
                    started_at: now(),
                    completed_at: now(),
                },
                LaneObservation {
                    epoch: 100,
                    answered: false,
                    fingerprint: "fp-100",
                    challenge: &json!({"epoch": 100, "answered": false}),
                },
            )
            .unwrap()
    );
    let old_answer = store
        .seed_operation_for_test(
            LaneId::Answer,
            "80:fp-old",
            "prepared",
            &json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}),
            store.control().unwrap(),
            &config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown', created_at=?2, updated_at=?2 WHERE id=?1",
            params![old_answer.id, now() - 7200],
        )
        .unwrap();

    // 1. Pause globally (temporary blocker `admission_paused`): bulk ack, triage, AND routing_busy
    //    MUST all agree that a temporarily-paused retryable Answer is NOT permanently historical!
    store.set_paused(true, &gate).unwrap();
    let preview_paused = store
        .preview_acknowledge_historical_batch(&config, Some(LaneId::Answer), None)
        .unwrap();
    assert_eq!(preview_paused["selected_count"], 0);
    let triage_paused = store.uncertainty_triage(&config).unwrap();
    assert_eq!(
        triage_paused["buckets"]["historical_unbound_unacknowledged"]["count"],
        0
    );
    assert_eq!(triage_paused["buckets"]["current_unbound"]["count"], 1);
    assert!(store.routing_busy(&config).unwrap());

    // 2. Global pause must NOT mask a genuine permanent blocker (`answer_already_accepted`):
    //    insert an accepted sibling answer for epoch 80 while STILL globally paused!
    let ts_old = now() - 7200;
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,txid,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','80:fp-accepted','final','0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',?1,?2,1,1,0,?3,?3)",
            params![
                json!({"solver":{"epoch":80,"words":["a"],"min_chars":1,"max_chars":10}}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
                ts_old,
            ],
        )
        .unwrap();
    let preview_accepted_while_paused = store
        .preview_acknowledge_historical_batch(&config, Some(LaneId::Answer), None)
        .unwrap();
    assert_eq!(
        preview_accepted_while_paused["operation_ids"],
        json!([old_answer.id]),
        "global pause must not mask permanent answer_already_accepted ineligibility"
    );
    let triage_accepted = store.uncertainty_triage(&config).unwrap();
    assert_eq!(
        triage_accepted["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    assert!(!store.routing_busy(&config).unwrap());

    // 3. Sparse live bulk ack: add 40 current-epoch non-matching unknown rows + 1 eligible
    //    historical Mine row, preselect outside writer lock, and revalidate strictly the
    //    bounded candidate set under BEGIN IMMEDIATE!
    let mine_rev = config.lane_revision(LaneId::Mine).unwrap();
    let ts_recent = now() - 60;
    for i in 0..40 {
        store
            .db
            .execute(
                "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('mine',?1,'unknown',?2,?3,1,1,0,?4,?4)",
                params![
                    format!("100:cur-{i}"),
                    json!({"solver":{"epoch":100}}).to_string(),
                    mine_rev,
                    ts_recent,
                ],
            )
            .unwrap();
    }
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('mine','75:old-mine','unknown',?1,?2,1,1,0,?3,?3)",
            params![json!({"solver":{"epoch":75}}).to_string(), mine_rev, ts_old],
        )
        .unwrap();
    let old_mine_id = store.db.last_insert_rowid();
    // 3a. Eventless in-place write to a SEPARATE BOUND SIBLING outside the frozen candidate
    //     PK set (`state='unknown', job_id='job-sib-81', txid=NULL`) in epoch 81 where NO
    //     accepted sibling exists: initially `unbound_ep81` is NOT eligible; mutating ONLY the
    //     bound sibling's `bound_job_expiry_conflict_revision` with ZERO `events` row inserted
    //     changes epoch 81 Answer eligibility and MUST be caught by `PRAGMA data_version`!
    let ans_rev = config.lane_revision(LaneId::Answer).unwrap();
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','81:fp-unbound','unknown',?1,?2,1,1,0,?3,?3)",
            params![
                json!({"solver":{"epoch":81,"words":["a"],"min_chars":1,"max_chars":10}}).to_string(),
                ans_rev,
                ts_old,
            ],
        )
        .unwrap();
    let unbound_ep81_id = store.db.last_insert_rowid();
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,job_id,request,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','81:fp-bound-sib','unknown','job-sib-81',?1,?2,1,1,0,?3,?3)",
            params![
                json!({"solver":{"epoch":81,"words":["a"],"min_chars":1,"max_chars":10}}).to_string(),
                ans_rev,
                ts_old,
            ],
        )
        .unwrap();
    let bound_sib_ep81_id = store.db.last_insert_rowid();
    // Pre-seed an existing `operation_evidence` row BEFORE preselection so the post-preselection
    // write exercises an in-place `UPDATE` (not an `INSERT`) outside the frozen PK set!
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (?1,'{\"lane_revision\":\"rev-1\"}')",
            [bound_sib_ep81_id],
        )
        .unwrap();
    // Before conflict, `unbound_ep81_id` is NOT eligible (only `old_answer` and `old_mine_id`).
    let eventless_plan = store
        .preselect_historical_ack_plan(&config, None, None)
        .unwrap();
    // Mutate ONLY the separate bound sibling via in-place UPDATE (NOT in frozen PK set, ZERO events)!
    store
        .db
        .execute(
            "UPDATE operation_evidence
             SET policy=json_set(COALESCE(policy,'{}'), '$.bound_job_expiry_conflict_revision', 1)
             WHERE operation_id=?1",
            [bound_sib_ep81_id],
        )
        .unwrap();
    let eventless_err = store
        .acknowledge_historical_batch_with_plan(&config, None, None, eventless_plan)
        .expect_err("eventless in-place bound-sibling evidence write outside frozen PK set must fail closed");
    assert!(
        format!("{eventless_err:#}").contains("journal state changed"),
        "unexpected eventless sibling drift error: {eventless_err:#}"
    );
    // Clean up epoch-81 sibling fixture before event drift and file-replacement checks.
    store
        .db
        .execute(
            "DELETE FROM operation_evidence WHERE operation_id IN (?1,?2)",
            params![unbound_ep81_id, bound_sib_ep81_id],
        )
        .unwrap();
    store
        .db
        .execute(
            "DELETE FROM operations WHERE id IN (?1,?2)",
            params![unbound_ep81_id, bound_sib_ep81_id],
        )
        .unwrap();

    // 3b. Event insertion drift MUST also fail closed with zero mutations!
    let event_drift_plan = store
        .preselect_historical_ack_plan(&config, None, None)
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'test_drift','mine',NULL)",
            [now()],
        )
        .unwrap();
    let drift_err = store
        .acknowledge_historical_batch_with_plan(&config, None, None, event_drift_plan)
        .expect_err("journal drift between preselect and apply must refuse cleanly");
    assert!(
        format!("{drift_err:#}").contains("journal state changed"),
        "unexpected drift error: {drift_err:#}"
    );

    // 3c. Same-`database_id` cloned file replacement (INCLUDING an ahead `dispatch_sequence`)
    //     MUST fail closed with ZERO mutation to independent `.binding` authority AND zero
    //     ack mutations!
    #[cfg(unix)]
    {
        let db_path = config.state_dir.join("state.sqlite3");
        let clone_tmp = config.state_dir.join("state.sqlite3.clone");
        let backup_orig = config.state_dir.join("state.sqlite3.orig");
        let binding_path = lock_path(&config, "binding").unwrap();
        let binding_bytes_before = fs::read(&binding_path).unwrap();
        let _ = store.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        drop(store);
        drop(gate);
        drop(account);
        let cloned_plan_ahead =
            Store::preselect_historical_ack_plan_for_config(&config, None, None).unwrap();
        // Backup original, create clone with same `database_id` AND higher `dispatch_sequence`,
        // replace `state.sqlite3`!
        fs::copy(&db_path, &backup_orig).unwrap();
        fs::copy(&db_path, &clone_tmp).unwrap();
        {
            let clone_conn = Connection::open(&clone_tmp).unwrap();
            clone_conn
                .execute(
                    "UPDATE authority SET dispatch_sequence = dispatch_sequence + 5 WHERE singleton=1",
                    [],
                )
                .unwrap();
        }
        fs::rename(&clone_tmp, &db_path).unwrap();
        // Preview, preselect, AND bounded apply must all agree and refuse the ahead-witness clone.
        let ahead_preview_err = Store::read_only(&config)
            .unwrap()
            .unwrap()
            .preview_acknowledge_historical_batch(&config, None, None)
            .expect_err("ahead dispatch_sequence clone must refuse preview");
        assert!(
            format!("{ahead_preview_err:#}").contains("dispatch witness changed"),
            "unexpected ahead-sequence preview error: {ahead_preview_err:#}"
        );
        let ahead_preselect_err =
            Store::preselect_historical_ack_plan_for_config(&config, None, None)
                .err()
                .expect("ahead dispatch_sequence clone must refuse preselection");
        assert!(
            format!("{ahead_preselect_err:#}").contains("dispatch witness changed"),
            "unexpected ahead-sequence preselect error: {ahead_preselect_err:#}"
        );
        let ahead_open_err = AccountLock::acquire_existing_matching_routing(&config)
            .err()
            .expect("ahead dispatch_sequence replacement must refuse before mutating .binding");
        assert!(
            format!("{ahead_open_err:#}").contains("dispatch witness changed"),
            "unexpected ahead-sequence error: {ahead_open_err:#}"
        );
        drop(cloned_plan_ahead);
        assert_eq!(
            fs::read(&binding_path).unwrap(),
            binding_bytes_before,
            "refused bulk ack must NEVER advance or modify independent .binding file!"
        );
        // Directly inspect the refused clone BEFORE restoring original: zero acks, zero batch events!
        {
            let clone_inspect = Connection::open(&db_path).unwrap();
            let ack_policies: i64 = clone_inspect
                .query_row(
                    "SELECT COUNT(*) FROM operation_evidence WHERE policy LIKE '%operator_acknowledged_at%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let batch_events: i64 = clone_inspect
                .query_row(
                    "SELECT COUNT(*) FROM events WHERE code='operator_uncertainty_acknowledged_batch'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                ack_policies, 0,
                "refused ahead clone must contain zero ack policies"
            );
            assert_eq!(
                batch_events, 0,
                "refused ahead clone must contain zero batch ack events"
            );
        }
        // Restore original journal so the equal-sequence same-ID clone replacement test runs next.
        fs::rename(&backup_orig, &db_path).unwrap();

        let cloned_plan =
            Store::preselect_historical_ack_plan_for_config(&config, None, None).unwrap();
        fs::copy(&db_path, &clone_tmp).unwrap();
        fs::rename(&clone_tmp, &db_path).unwrap();
        let (_a, _g, mut reopened) =
            AccountLock::acquire_existing_matching_routing(&config).unwrap();
        let clone_err = reopened
            .acknowledge_historical_batch_with_plan(&config, None, None, cloned_plan)
            .expect_err("same-database_id cloned file replacement must fail closed");
        assert!(
            format!("{clone_err:#}").contains("journal state changed"),
            "unexpected clone replacement error: {clone_err:#}"
        );
        assert_eq!(
            fs::read(&binding_path).unwrap(),
            binding_bytes_before,
            "refused same-ID clone ack must leave .binding untouched"
        );
        // 3d. Bounded existing-only opener MUST NOT rebuild dropped query indexes under lock,
        //     and bounded ack MUST NOT prune unrelated pre-existing event rows under lock.
        reopened
            .db
            .execute_batch("DROP INDEX IF EXISTS operations_reconciliation;")
            .unwrap();
        assert!(!schema::query_indexes_present(&reopened.db).unwrap());
        {
            let tx = reopened.db.unchecked_transaction().unwrap();
            for i in 0..1_050i64 {
                tx.execute(
                    "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'test_backlog','mine',NULL)",
                    [ts_old + i],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let events_before_ack: i64 = reopened
            .db
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        drop(reopened);
        drop(_a);
        drop(_g);
        let fresh_plan =
            Store::preselect_historical_ack_plan_for_config(&config, None, None).unwrap();
        let (_a2, _g2, mut bounded_store) =
            AccountLock::acquire_existing_matching_routing(&config).unwrap();
        assert!(
            !schema::query_indexes_present(&bounded_store.db).unwrap(),
            "acquire_existing_matching_routing must not rebuild missing query indexes under lock"
        );
        let applied = bounded_store
            .acknowledge_historical_batch_with_plan(&config, None, None, fresh_plan)
            .unwrap();
        assert_eq!(applied["applied"], 2);
        assert_eq!(
            applied["operation_ids"],
            json!([old_answer.id, old_mine_id])
        );
        let events_after_ack: i64 = bounded_store
            .db
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            events_after_ack,
            events_before_ack + 1,
            "bounded ack must append exactly one audit event without pruning pre-existing event backlog"
        );
    }
    #[cfg(not(unix))]
    {
        let fresh_plan = store
            .preselect_historical_ack_plan(&config, None, None)
            .unwrap();
        let applied = store
            .acknowledge_historical_batch_with_plan(&config, None, None, fresh_plan)
            .unwrap();
        assert_eq!(applied["applied"], 2);
        assert_eq!(
            applied["operation_ids"],
            json!([old_answer.id, old_mine_id])
        );
    }
}

#[test]
fn b4_u3_status_answerloop_preserves_original_op_with_linked_retry_and_terminal_slot_retention() {
    let (_temp, mut config, store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    observe(&store, 199, false).unwrap();
    store.runtime_state(&config, false).unwrap();

    let at = now();
    let req = json!({
        "solver": {
            "kind": "answer",
            "epoch": 199,
            "words": ["amber", "harbor", "compass"]
        }
    });
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at)
             VALUES (2607,'answer','199:fp','unknown',?1,'{\"answer\":\"valid winner\"}',0,'rev',?2,?2)",
            params![req.to_string(), at - 600],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,incumbent_slot_id,winner_slot_id,created_at,updated_at)
             VALUES (2607,'db1','199:fp',199,'rev','pdig','rdig','{\"max_calls_per_run\":5,\"pitch_count\":2,\"max_sharpen_rounds\":1}',?1,'completed_winner','plan_completed',NULL,NULL,?2,?3)",
            params![at + 1800, at - 600, at - 500],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,2607,0,'pitch',0,'{}','inv-b4-0',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
                    (2,2607,1,'sharpen',1,'{}','inv-b4-1',?2,?3,'completed','invalid','candidate_invalid','answer_too_long',?2,?3)",
            params![at - 590, at - 550, at - 500],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_run SET incumbent_slot_id=1, winner_slot_id=1 WHERE operation_id=2607",
            [],
        )
        .unwrap();
    let tx = "c".repeat(64);
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,txid,generation,revision,created_at,updated_at)
             VALUES (2622,'answer','199:fp','confirmed',?1,'{\"answer\":\"valid winner\"}',?2,0,'rev',?3,?3)",
            params![req.to_string(), tx, at - 120],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (2622,2607,1)",
            [],
        )
        .unwrap();

    let status = store.status(&config).unwrap();
    assert!(status["sampled_at"].is_i64());
    assert_eq!(status["participation"]["linked_answer_retry_enabled"], true);
    assert_eq!(
        status["participation"]["linked_answer_retry_mode"],
        "automatic"
    );
    assert_eq!(
        status["participation"]["lanes"]["answer"]["linked_answer_retry_enabled"],
        true
    );
    assert_eq!(
        status["participation"]["lanes"]["answer"]["linked_answer_retry_mode"],
        "automatic"
    );
    let al = &status["work"]["answer"]["answerloop"];
    assert_eq!(
        al["operation_id"], 2607,
        "AnswerLoop headline must preserve original operation_id #2607"
    );
    assert_eq!(al["operation_state"], "unknown");
    assert_eq!(al["linked_retry_operation_id"], 2622);
    assert_eq!(al["linked_retry_state"], "confirmed");
    assert_eq!(al["linked_retry_txid_present"], true);
    assert_eq!(al["linked_retry_payload_reused"], true);
    assert_eq!(al["executed_slots"], 2);
    assert_eq!(al["planned_slots"], 5);
    assert_eq!(al["terminal_slot_stage"], "sharpen");
    assert_eq!(al["terminal_slot_outcome"], "invalid");
    assert_eq!(al["winner_retained"], true);
}

#[test]
fn b6_u6_u8_reads_projection_aligns_operation_and_reconciliation_service_floors_and_judge_progress()
{
    let (_temp, mut config, store) = participation_fixture();
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    let at = now();
    observe(&store, 199, false).unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 30],
        )
        .unwrap();
    store.runtime_state(&config, false).unwrap();

    // 1. B6: Read floors expired (`at - 100`), but `operations.next_at` is `at + 180`.
    let op_floor = at + 180;
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,binding_revision,next_at,created_at,updated_at,generation,revision)
             VALUES (272,'judge','asgn-272','queued','job-272','{\"solver\":{\"kind\":\"judge\",\"epoch\":199}}',1,?1,?2,?2,0,'r')",
            params![op_floor, at - 60],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('judge','job','272:1',272,1,'job-272',0,1,0,?1,?1,NULL,202,?2,0,0)",
            params![at - 120, at - 100],
        )
        .unwrap();

    let reads1 = store.reads_projection().unwrap();
    assert!(reads1["sampled_at"].is_i64());
    let row272_op = reads1["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 272)
        .expect("op 272 read row");
    assert_eq!(row272_op["next_at"], at - 100);
    assert_eq!(row272_op["effective_next_at"], op_floor);
    assert_eq!(row272_op["next_eligible_at"], op_floor);
    assert_eq!(row272_op["floor_source"], "operation_cadence");
    assert!(row272_op["effective_due_in_seconds"].as_i64().unwrap() > 0);

    // 2. B6: Reconciliation service schedule floor (`at + 600`) dominates `operations.next_at`.
    let svc_floor = at + 600;
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO schedule(kind,next_at,served_in_round) VALUES ('reconciliation:judge',?1,0),('reconciliation:fair:judge',?1,0)",
            [svc_floor],
        )
        .unwrap();
    let reads2 = store.reads_projection().unwrap();
    let row272_svc = reads2["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 272)
        .expect("op 272 read row with service floor");
    assert_eq!(row272_svc["effective_next_at"], svc_floor);
    assert_eq!(row272_svc["next_eligible_at"], svc_floor);
    assert_eq!(row272_svc["reconciliation_service_not_before"], svc_floor);
    assert_eq!(row272_svc["floor_source"], "reconciliation_service");

    // 3. U6 (#919): 14d-404 retired job whose latest read failure is a transient timeout
    //    must expose BOTH latest failure_category="timeout" AND retirement_basis="14d_404_streak".
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,binding_revision,next_at,created_at,updated_at,generation,revision)
             VALUES (919,'judge','asgn-919','unknown','job-919','{\"solver\":{\"kind\":\"judge\",\"epoch\":140}}',1,0,?1,?1,0,'r')",
            [at - 15 * 86_400],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_failure_at,failure_category,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('judge','job','919:1',919,1,'job-919',0,80,0,?1,?1,NULL,?2,'timeout',NULL,?3,0,0)",
            params![at - 10 * 86_400, at - 30, at - 100],
        )
        .unwrap();
    let mut p919 = store.binding_provenance_at(919, 1, at).unwrap();
    p919.bound_since = Some(at - 15 * 86_400);
    p919.first_observed_at = at - 15 * 86_400;
    p919.consecutive_404 = 2;
    p919.observer_authority_epoch = Some(1);
    p919.last_status = Some(404);
    p919.last_result_at = Some(at - 60);
    store.save_reconciliation_provenance(919, &p919).unwrap();

    let reads3 = store.reads_projection().unwrap();
    let row919 = reads3["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation_id"] == 919)
        .expect("op 919 retired read row");
    assert_eq!(row919["failure_category"], "timeout");
    assert_eq!(row919["cadence_reason"], "missing_job_retired");
    assert_eq!(row919["floor_source"], "missing_job_retired");
    assert_eq!(row919["retirement_basis"], "14d_404_streak");
    assert!(row919["effective_next_at"].is_null());

    // 4. U8: Judge lane surfaces `queue_oldest_pending_at` and `last_progress_at`.
    let pending_created = at - 120;
    let progress_at = at - 45;
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (920,'judge','asgn-920','generating','{\"solver\":{\"kind\":\"judge\",\"epoch\":199}}',?1,?1,0,'r')",
            [pending_created],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'submission_queued','judge',272)",
            [progress_at],
        )
        .unwrap();
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["judge"]["queue_oldest_pending_at"],
        pending_created
    );
    assert_eq!(status["work"]["judge"]["last_progress_at"], progress_at);
}

#[test]
fn c2_origin_delivery_validator_accepts_legacy_and_extended_snapshots_and_rejects_invariants() {
    let (_temp, config, store) = participation_fixture();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
            [],
        )
        .unwrap();
    store
        .runtime_state_for_instance(&config, false, false, Some("inst-c2"), None)
        .unwrap();
    let rev = "a".repeat(64);
    let inject = |raw: Value| {
        let mut policy: Value = serde_json::from_str(
            &store
                .db
                .query_row(
                    "SELECT policy FROM runtime_policy WHERE singleton=1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .unwrap(),
        )
        .unwrap();
        policy["origin_delivery"] = raw;
        store
            .db
            .execute(
                "UPDATE runtime_policy SET policy=?1 WHERE singleton=1",
                [policy.to_string()],
            )
            .unwrap();
    };

    // 1. Legacy 8-field snapshot validates cleanly on both `status` and `reads_projection`.
    let legacy = json!({
        "enabled": true,
        "policy_revision": rev,
        "configured_origins": 2,
        "preferred_index": 1,
        "last_switch_at": 1_700_000_000,
        "preference_until": 1_700_000_300,
        "last_switch_reason": "header_timeout",
        "failover_count": 3
    });
    inject(legacy.clone());
    assert_eq!(store.status(&config).unwrap()["origin_delivery"], legacy);
    assert_eq!(store.reads_projection().unwrap()["origin_delivery"], legacy);

    // 2. Full C2 snapshot with additive counters + per-origin status validates cleanly.
    let full = serde_json::to_value(crate::net::origins::OriginDeliverySnapshot {
        enabled: true,
        policy_revision: rev.clone(),
        configured_origins: 2,
        preferred_index: 1,
        last_switch_at: Some(1_700_000_000),
        preference_until: Some(1_700_000_300),
        last_switch_reason: Some("header_timeout".into()),
        failover_count: 3,
        last_failover_at: Some(1_700_000_000),
        logical_requests_attempting_fallback: 5,
        usable_fallback_completions: 4,
        origins: vec![
            crate::net::origins::OriginEndpointStatus {
                index: 0,
                role: crate::net::origins::OriginRole::Primary,
                last_success_at: Some(1_699_999_900),
                last_failure_at: Some(1_700_000_000),
                last_failure_reason: Some("header_timeout".into()),
                last_endpoint_class: Some(crate::net::origins::OriginEndpointClass::Read),
                usable_completions: 10,
            },
            crate::net::origins::OriginEndpointStatus {
                index: 1,
                role: crate::net::origins::OriginRole::Fallback,
                last_success_at: Some(1_700_000_002),
                last_failure_at: None,
                last_failure_reason: None,
                last_endpoint_class: Some(crate::net::origins::OriginEndpointClass::Read),
                usable_completions: 4,
            },
        ],
    })
    .unwrap();
    inject(full.clone());
    assert_eq!(store.status(&config).unwrap()["origin_delivery"], full);

    // 3. Reject `usable_fallback_completions > logical_requests_attempting_fallback`.
    let mut bad_usable = full.clone();
    bad_usable["usable_fallback_completions"] = json!(6);
    inject(bad_usable);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );

    // 4. Reject `origins.len() > MAX_CANDIDATE_ORIGINS` (5 entries).
    let mut bad_len = full.clone();
    bad_len["configured_origins"] = json!(4);
    bad_len["origins"] = json!([
        {"index": 0, "role": "primary"},
        {"index": 1, "role": "fallback"},
        {"index": 2, "role": "fallback"},
        {"index": 3, "role": "fallback"},
        {"index": 4, "role": "fallback"}
    ]);
    inject(bad_len);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );

    // 5. Reject duplicate origin indices, out-of-range index, invalid failure reason, negative ts, unknown key.
    let mut bad_dup = full.clone();
    bad_dup["origins"] = json!([
        {"index": 0, "role": "primary"},
        {"index": 0, "role": "primary"}
    ]);
    inject(bad_dup);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );

    let mut bad_reason = full.clone();
    bad_reason["origins"][0]["last_failure_reason"] = json!("raw_error_text");
    inject(bad_reason);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );

    let mut bad_neg_ts = full.clone();
    bad_neg_ts["last_failover_at"] = json!(-1);
    inject(bad_neg_ts);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );

    let mut bad_extra = legacy.clone();
    bad_extra["raw_url"] = json!("https://secret.invalid");
    inject(bad_extra);
    assert!(
        store
            .status(&config)
            .unwrap()
            .get("origin_delivery")
            .is_none()
    );
}

#[test]
fn c4_late_job_binding_and_retry_budget_enforcement_preserve_original_unknown_and_lineage() {
    let (_temp, mut config, mut store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;

    let mut original = dispatched_unknown(&mut store, &config, LaneId::Answer, 77);
    assert!(store.answer_retry_allowed(&config, &original).unwrap());

    let mut retry = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "retry_rev",
            Some((&original, true)),
        )
        .unwrap();
    assert!(store.dispatch_intent(&mut retry, &config).unwrap());
    retry.state = "unknown".into();
    store.save(&retry, "dispatch_outcome_unknown").unwrap();

    // Late remote job binding arrives on the original operation; both operations remain
    // distinct, retry budget (2/2) blocks any third attempt, and lineage is preserved.
    original.job_id = Some("late-job-77".into());
    original.state = "queued".into();
    store.save(&original, "submission_queued").unwrap();

    assert!(!store.answer_retry_allowed(&config, &retry).unwrap());
    let mut third = store
        .begin_linked(
            LaneId::Answer,
            &original.key,
            ("prepared", &original.request),
            store.control().unwrap(),
            "third_rev",
            Some((&retry, true)),
        )
        .unwrap();
    assert!(
        !store.dispatch_intent(&mut third, &config).unwrap(),
        "exhausted max_answer_attempts_per_epoch=2 must block third dispatch"
    );

    let orig_inspect = store.inspect(original.id).unwrap();
    assert_eq!(orig_inspect["job_id"], "late-job-77");
    assert_eq!(orig_inspect["linked_retries"][0]["operation_id"], retry.id);
    assert_eq!(orig_inspect["linked_retries"][0]["state"], "unknown");
    assert_eq!(orig_inspect["linked_retries"][0]["payload_reused"], true);

    let retry_inspect = store.inspect(retry.id).unwrap();
    assert_eq!(retry_inspect["retry_of"], original.id);
    assert_eq!(retry_inspect["payload_reused"], true);
}

#[test]
fn r1_5_aborted_unknown_answerloop_with_incumbent_only_sets_winner_retained_false() {
    let (_temp, config, store) = participation_fixture();
    let at = now();
    observe(&store, 201, false).unwrap();
    store.runtime_state(&config, false).unwrap();

    let req = json!({"solver":{"kind":"answer","epoch":201,"words":["amber"]}});
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES (2701,'answer','201:fp','model_unknown',?1,0,'rev',?2,?3)",
            params![req.to_string(), at - 600, at - 500],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,incumbent_slot_id,winner_slot_id,created_at,updated_at)
             VALUES (2701,'db1','201:fp',201,'rev','pdig','rdig','{\"max_calls_per_run\":5,\"pitch_count\":2,\"max_sharpen_rounds\":1}',?1,'aborted_unknown','interrupted_recovery',NULL,NULL,?2,?3)",
            params![at + 1800, at - 600, at - 500],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,2701,0,'pitch',0,'{}','inv-r1-5-0',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
                    (2,2701,1,'sharpen',1,'{}','inv-r1-5-1',?2,?3,'unknown','unknown',NULL,'interrupted',?2,?3)",
            params![at - 590, at - 550, at - 500],
        )
        .unwrap();
    // Interrupted run had an incumbent slot (1) but NEVER committed a winner (winner_slot_id IS NULL).
    store
        .db
        .execute(
            "UPDATE answerloop_run SET incumbent_slot_id=1, winner_slot_id=NULL WHERE operation_id=2701",
            [],
        )
        .unwrap();

    let status = store.status(&config).unwrap();
    let al = &status["work"]["answer"]["answerloop"];
    assert_eq!(al["operation_id"], 2701);
    assert_eq!(al["status"], "aborted_unknown");
    assert_eq!(al["has_incumbent"], true);
    assert_eq!(
        al["winner_retained"], false,
        "aborted_unknown run without a committed winner_slot_id must report winner_retained=false"
    );
}

#[test]
fn r1_7_bound_unknown_job_ignores_effect_only_restriction_and_attaches_matching_read_restriction() {
    let (_temp, _config, store) = participation_fixture();
    let at = now();
    let (_, identity) = store.diagnostic_journal_identity().unwrap();
    let authority = format!(
        "{}\n{}",
        identity["chain"].as_str().unwrap(),
        identity["address"].as_str().unwrap()
    );
    let origin = canonical_origin(identity["base_url"].as_str().unwrap()).unwrap();
    let req = json!({"solver":{"kind":"answer","epoch":202,"words":["amber"]}}).to_string();

    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,next_at,generation,revision,created_at,updated_at)
             VALUES (2801,'answer','202:bound','unknown',?1,'job-bound-7',0,0,'rev',?2,?2),
                    (2802,'answer','202:unbound','unknown',?1,NULL,?3,0,'rev',?2,?2),
                    (2803,'answer','202:prep','prepared',?1,NULL,0,0,'rev',?2,?2)",
            params![req, at - 60, at + 500],
        )
        .unwrap();

    // 1. Effect-only halt-middleware restriction (`answer_judge_effects`) must apply to `prepared`
    // Answer dispatch (#2803), NOT to bound `unknown` Answer job poll (#2801) or unbound `unknown` (#2802).
    let effect_until = at + 900;
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES (?1,?2,'answer_judge_effects','','server_retry_after',?3,?4,'req-eff','test',0,1)",
            params![authority, origin, effect_until, at],
        )
        .unwrap();

    let insp_prep = store.inspect(2803).unwrap();
    assert_eq!(insp_prep["active_restriction_reason"], "server_restriction");
    assert_eq!(insp_prep["active_restriction_not_before"], effect_until);

    let insp_bound_1 = store.inspect(2801).unwrap();
    assert!(
        insp_bound_1.get("active_restriction_reason").is_none(),
        "effect-only answer_judge_effects restriction must not attach to bound unknown job poll"
    );

    let insp_unbound_1 = store.inspect(2802).unwrap();
    assert!(
        insp_unbound_1.get("active_restriction_reason").is_none(),
        "unbound unknown operation has no scheduled next request"
    );

    // 2. Matching resource read restriction (`job:job-bound-7`) DOES attach to bound job #2801.
    let resource_until = at + 600;
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES (?1,?2,'resource','job:job-bound-7','server_retry_after',?3,?4,'req-res','test',1,0)",
            params![authority, origin, resource_until, at],
        )
        .unwrap();

    let insp_bound_2 = store.inspect(2801).unwrap();
    assert_eq!(
        insp_bound_2["active_restriction_reason"],
        "server_restriction"
    );
    assert_eq!(
        insp_bound_2["active_restriction_not_before"],
        resource_until
    );

    // 3. Higher `account_authenticated` read restriction also attaches to bound job #2801,
    // while unbound `unknown` #2802 still reports no scheduled restriction.
    let acct_read_until = at + 750;
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES (?1,?2,'account_authenticated','','server_retry_after',?3,?4,'req-acct','test',1,0)",
            params![authority, origin, acct_read_until, at],
        )
        .unwrap();

    let insp_bound_3 = store.inspect(2801).unwrap();
    assert_eq!(
        insp_bound_3["active_restriction_reason"],
        "server_restriction"
    );
    assert_eq!(
        insp_bound_3["active_restriction_not_before"],
        acct_read_until
    );
    assert!(
        store
            .inspect(2802)
            .unwrap()
            .get("active_restriction_reason")
            .is_none()
    );
}

#[test]
fn r1_9_answerloop_status_summary_traverses_multihop_linked_retry_chain() {
    let (_temp, mut config, store) = participation_fixture();
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 3;
    let at = now();
    observe(&store, 199, false).unwrap();
    store.runtime_state(&config, false).unwrap();

    let req = json!({"solver":{"kind":"answer","epoch":199,"words":["amber"]}});
    let tx = "d".repeat(64);
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,txid,generation,revision,created_at,updated_at)
             VALUES (2607,'answer','199:fp','unknown',?1,'{\"answer\":\"valid winner\"}',NULL,0,'rev',?2,?3),
                    (2615,'answer','199:fp','unknown',?1,'{\"answer\":\"valid winner\"}',NULL,0,'rev',?4,?4),
                    (2622,'answer','199:fp','confirmed',?1,'{\"answer\":\"valid winner\"}',?5,0,'rev',?6,?6)",
            params![req.to_string(), at - 600, at - 500, at - 300, tx, at - 120],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,incumbent_slot_id,winner_slot_id,created_at,updated_at)
             VALUES (2607,'db1','199:fp',199,'rev','pdig','rdig','{\"max_calls_per_run\":5,\"pitch_count\":2,\"max_sharpen_rounds\":1}',?1,'completed_winner','plan_completed',NULL,NULL,?2,?3)",
            params![at + 1800, at - 600, at - 500],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,2607,0,'pitch',0,'{}','inv-r1-9-0',?1,?2,'completed','captured','candidate_valid','captured',?1,?2)",
            params![at - 590, at - 550],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_run SET incumbent_slot_id=1, winner_slot_id=1 WHERE operation_id=2607",
            [],
        )
        .unwrap();
    // Multi-hop chain: #2607 (unknown) -> #2615 (unknown, reused) -> #2622 (confirmed, reused).
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused)
             VALUES (2615,2607,1),(2622,2615,1)",
            [],
        )
        .unwrap();

    let status = store.status(&config).unwrap();
    let al = &status["work"]["answer"]["answerloop"];
    assert_eq!(
        al["operation_id"], 2607,
        "AnswerLoop summary must preserve root operation_id #2607"
    );
    assert_eq!(al["operation_state"], "unknown");
    assert_eq!(
        al["linked_retry_operation_id"], 2622,
        "multi-hop traversal must attribute terminal confirmed retry #2622"
    );
    assert_eq!(al["linked_retry_state"], "confirmed");
    assert_eq!(al["linked_retry_txid_present"], true);
    assert_eq!(al["linked_retry_payload_reused"], true);

    // Cross-payload boundary: if #2615 was a fresh (payload_reused=0) retry of #2607
    // and #2622 reused #2615's fresh payload, traversal must NOT cross the fresh boundary
    // or attribute #2622 as [payload reused] against #2607.
    store
        .db
        .execute(
            "UPDATE operation_links SET payload_reused=0 WHERE operation_id=2615",
            [],
        )
        .unwrap();
    let status_fresh = store.status(&config).unwrap();
    let al_fresh = &status_fresh["work"]["answer"]["answerloop"];
    assert_eq!(al_fresh["operation_id"], 2607);
    assert_eq!(al_fresh["linked_retry_operation_id"], 2615);
    assert_eq!(al_fresh["linked_retry_payload_reused"], false);
}

#[test]
fn wave5_status_evidence_reads_finality_and_triage_unordered_outcome_separation() {
    let (_temp, config, mut store) = participation_fixture();
    store.set_authority_epoch(1).unwrap();
    let at = now();
    observe(&store, 207, false).unwrap();
    store.runtime_state(&config, false).unwrap();

    // Seed:
    // - #7001 confirmed answer with receipt read in flight (previous HTTP 200 + later timeout)
    // - #7002 unknown judge op with dated 503:invalid_json evidence + undated read timeout
    // - #7003 confirmed judge op with dated 200:included evidence + undated read timeout
    // - #7004 confirmed judge op with ONLY dated 200:included evidence (no errors at all)
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,txid,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES
             (7001,'answer','207:ans','confirmed','job-7001','tx-7001','{\"solver\":{\"kind\":\"answer\",\"epoch\":207}}',1,'rev',1,?1,?1),
             (7002,'judge','207:j1','unknown','job-7002',NULL,'{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1),
             (7003,'judge','207:j2','confirmed','job-7003','tx-7003','{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1),
             (7004,'judge','207:j3','confirmed','job-7004','tx-7004','{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1)",
            [at - 120],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,evidence,observed_at)
             VALUES
             (7002,'{\"status\":503,\"error_category\":\"invalid_json\"}',?1),
             (7003,'{\"status\":200,\"reason\":\"included\"}',?1),
             (7004,'{\"status\":200,\"reason\":\"included\"}',?1)",
            [at - 90],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,in_flight,started_at,finished_at,last_http_success_at,last_failure_at,failures,status,failure_category,local_next_at,server_not_before,retained_conservative_floor,retired)
             VALUES
             ('account','identity','identity',NULL,NULL,0,NULL,?1,?1,NULL,0,200,NULL,?1,0,0,0),
             ('answer','receipt','tx-7001',7001,1,1,?2,?1,?1,?1,1,200,'timeout',?1,0,0,0),
             ('judge','job','job-7002',7002,1,0,NULL,?2,NULL,?2,3,503,'timeout',?2,0,0,0),
             ('judge','receipt','tx-7003',7003,1,0,NULL,?2,?1,?2,2,200,'timeout',?2,0,0,0)",
            params![at - 60, at - 10],
        )
        .unwrap();

    // 1. Status JSON reports evidence == "local_only" and qualified operational_disposition.scope.
    let status = store.status(&config).unwrap();
    assert_eq!(status["evidence"], "local_only");
    assert_eq!(
        status["operational_disposition"]["scope"],
        "tracked_operations"
    );

    // 2. Reads JSON distinguishes receipt_confirmed vs checkpoint_finality_recorded, timing_authority, and status_scope.
    let reads = crate::health::reads_projection(&config).unwrap();
    let rows = reads["reads"].as_array().unwrap();
    let id_row = rows
        .iter()
        .find(|r| r["purpose"] == "identity")
        .expect("identity read row");
    assert_eq!(id_row["timing_authority"], "next_at");
    assert!(id_row.get("status_scope").is_none());

    let rx_row = rows
        .iter()
        .find(|r| r["operation_id"] == 7001)
        .expect("op #7001 receipt read row");
    assert_eq!(rx_row["timing_authority"], "effective_next_at");
    assert_eq!(rx_row["confirmed_finality"], true);
    assert_eq!(rx_row["receipt_confirmed"], true);
    assert_eq!(rx_row["checkpoint_finality_recorded"], false);
    assert_eq!(rx_row["status_scope"], "last_completed_attempt");

    // 3. Triage marks mixed dated + undated observations as unordered and never places "included" into last_error_category.
    let triage = store.uncertainty_triage(&config).unwrap();
    let current_bound = triage["buckets"]["current_bound"]["sample_items"]
        .as_array()
        .unwrap();
    let item_7002 = current_bound
        .iter()
        .find(|i| i["operation_id"] == 7002)
        .expect("op #7002 triage item");
    assert_eq!(item_7002["observations_ordered"], false);
    assert_eq!(item_7002["last_error_category"], "invalid_json");
    assert_eq!(item_7002["last_error_source"], "operation_evidence");
    assert!(item_7002.get("last_outcome_reason").is_none());

    let awaiting = triage["buckets"]["awaiting_checkpoint"]["sample_items"]
        .as_array()
        .unwrap();
    let item_7003 = awaiting
        .iter()
        .find(|i| i["operation_id"] == 7003)
        .expect("op #7003 triage item");
    assert_eq!(item_7003["observations_ordered"], false);
    assert_eq!(item_7003["last_error_category"], "timeout");
    assert_eq!(item_7003["last_error_source"], "read_state");
    assert_eq!(item_7003["last_outcome_reason"], "included");
    assert_eq!(item_7003["last_outcome_source"], "operation_evidence");

    let item_7004 = awaiting
        .iter()
        .find(|i| i["operation_id"] == 7004)
        .expect("op #7004 triage item");
    assert_eq!(item_7004["observations_ordered"], true);
    assert!(
        item_7004["last_error_category"].is_null(),
        "successful 200:included must never set last_error_category: {item_7004}"
    );
    assert_eq!(item_7004["last_outcome_reason"], "included");
    assert_eq!(item_7004["last_outcome_source"], "operation_evidence");

    // 4. W5-05 (same-second receipt collapse vs distinct same-second tie) & W5-06 (`checkpoint_reported` positive outcome).
    let same_ts = at - 30;
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,txid,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES
             (7005,'judge','207:j4','confirmed','job-7005','tx-7005','{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1),
             (7006,'judge','207:j5','confirmed','job-7006','tx-7006','{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1),
             (7007,'judge','207:j6','unknown','job-7007',NULL,'{\"solver\":{\"kind\":\"judge\",\"epoch\":207}}',1,'rev',1,?1,?1)",
            [at - 120],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,evidence,observed_at)
             VALUES
             (7005,'{\"status\":200,\"reason\":\"included\"}',?1),
             (7006,'{\"status\":200,\"reason\":\"checkpoint_reported\"}',?1),
             (7007,'{\"status\":503,\"error_category\":\"http_5xx\"}',?1)",
            [same_ts],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,in_flight,started_at,finished_at,last_http_success_at,last_failure_at,failures,status,failure_category,local_next_at,server_not_before,retained_conservative_floor,retired)
             VALUES
             ('judge','receipt','tx-7005',7005,1,0,NULL,?1,?1,NULL,0,200,NULL,?1,0,0,0),
             ('judge','job','job-7007',7007,1,0,NULL,?1,?1,NULL,0,200,NULL,?1,0,0,0)",
            [same_ts],
        )
        .unwrap();

    let triage2 = store.uncertainty_triage(&config).unwrap();
    let awaiting2 = triage2["buckets"]["awaiting_checkpoint"]["sample_items"]
        .as_array()
        .unwrap();
    // #7005: same-second `200:included` + bare read `200` collapses cleanly into `["200:included"]` (no `200:included -> 200`).
    let item_7005 = awaiting2
        .iter()
        .find(|i| i["operation_id"] == 7005)
        .expect("op #7005");
    assert_eq!(item_7005["category_history"], json!(["200:included"]));
    assert_eq!(item_7005["observations_ordered"], true);
    assert!(item_7005["last_error_category"].is_null());

    // #7006: `checkpoint_reported` recorded before `final` transition is a positive outcome, never an error.
    let item_7006 = awaiting2
        .iter()
        .find(|i| i["operation_id"] == 7006)
        .expect("op #7006");
    assert!(
        item_7006["last_error_category"].is_null(),
        "checkpoint_reported must not populate last_error_category: {item_7006}"
    );
    assert_eq!(item_7006["last_outcome_reason"], "checkpoint_reported");
    assert_eq!(item_7006["last_outcome_source"], "operation_evidence");

    // #7007: two distinct dated observations in the exact same Unix second (`503:http_5xx` + `200`) -> `observations_ordered: false`.
    let current_bound2 = triage2["buckets"]["current_bound"]["sample_items"]
        .as_array()
        .unwrap();
    let item_7007 = current_bound2
        .iter()
        .find(|i| i["operation_id"] == 7007)
        .expect("op #7007");
    assert_eq!(item_7007["observations_ordered"], false);

    // 5. W5-11: advancing #7001 from `confirmed` to `final` via the real store finalization
    //    transition retires the bound read automatically and removes #7001 from active `reads`.
    let mut op_7001 = store.operation(7001).unwrap().expect("op #7001");
    let binding_7001 = store.operation_binding(&op_7001).unwrap();
    op_7001.state = "final".to_owned();
    store
        .complete_reconciliation(&binding_7001, &op_7001, "checkpoint_coverage_reported")
        .unwrap();
    let reads_after_final = crate::health::reads_projection(&config).unwrap();
    assert!(
        !reads_after_final["reads"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["operation_id"] == 7001),
        "finalized operation must leave active reads projection via real store transition"
    );
}
