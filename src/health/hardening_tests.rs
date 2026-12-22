use super::*;

#[test]
fn completed_same_lane_refresh_keeps_only_original_evidence_window() {
    for (index, lane) in LANES.into_iter().enumerate() {
        let (config, options, mut status) = super::tests::fixture();
        status["reads"][index]["last_failure_at"] = json!(10001);
        status["reads"][index]["failures"] = json!(1);
        status["reads"][index]["failure_category"] = json!("transport");
        status["reads"][index]["status"] = json!(503);
        status["lane_participation"][lane]["assessment"] =
            json!({"observed_at":10000,"valid_until":10002});
        if lane == "judge" {
            status["work"][lane]["assessment"]["valid_until"] = json!(10002);
        }
        let transient = evaluate(&config, options, &status, 10001);
        assert_eq!(transient["healthy"], true, "{lane}: {transient}");
        assert_eq!(transient["work"][lane]["refresh"]["state"], "transient");
        assert_eq!(transient["work"][lane]["refresh"]["observed_at"], 10000);
        assert_eq!(transient["work"][lane]["refresh"]["valid_until"], 10002);
        // The raw failure is never relabelled as a successful API read.
        assert_eq!(
            transient["components"]["api"]["lanes"][lane]["state"],
            "degraded"
        );
        status["reads"][index]["in_flight"] = json!(true);
        let refreshing = evaluate(&config, options, &status, 10001);
        assert_eq!(refreshing["work"][lane]["refresh"]["state"], "refreshing");
        assert_eq!(refreshing["work"][lane]["refresh"]["valid_until"], 10002);
        let expired = evaluate(&config, options, &status, 10002);
        assert_eq!(expired["healthy"], false, "{lane}: {expired}");
        assert_eq!(expired["work"][lane]["refresh"]["state"], "blocked");
    }
}

#[test]
fn refreshing_never_borrows_completion_or_hides_auth_stamp_and_deadline_failures() {
    for edge in ["missing", "auth", "stamp", "deadline", "admission"] {
        let (config, options, mut status) = super::tests::fixture();
        status["reads"][0]["last_failure_at"] = json!(10001);
        status["reads"][0]["failures"] = json!(1);
        status["reads"][0]["failure_category"] = json!("transport");
        status["reads"][0]["status"] = json!(503);
        match edge {
            "missing" => status["observations"]["answer"]["answered"] = json!(false),
            "auth" => status["reads"][0]["status"] = json!(401),
            "stamp" => status["lane_participation"]["answer"]["freshness"] = json!("stale"),
            "deadline" => {
                status["pending_work"] = json!([{
                    "kind":"answer","state":"dispatching","created_at":1,"updated_at":1,
                    "http_deadline":1
                }])
            }
            "admission" => {
                status["work"]["answer"]["admission"] = json!({
                    "allowed":false,"reason":"account_uncertainty","scope":"account"
                });
                status["participation"]["lanes"]["answer"] =
                    status["work"]["answer"]["admission"].clone();
            }
            _ => unreachable!(),
        }
        let report = evaluate(&config, options, &status, 10001);
        assert_eq!(report["healthy"], false, "{edge}: {report}");
        assert_eq!(
            report["work"]["answer"]["refresh"]["state"], "blocked",
            "{edge}"
        );
        assert_ne!(report["components"]["answer"]["state"], "ok", "{edge}");
    }
}

#[test]
fn observation_negatives_are_conclusive_but_release_notice_is_passive() {
    for state in [
        "not_assessed",
        "unavailable",
        "observed_match",
        "mismatch",
        "stopped",
    ] {
        let (config, options, mut status) = super::tests::fixture();
        status["process_identity"] = json!(state);
        let baseline = evaluate(&config, options, &status, 10000);
        status["release_advisory"] = json!({"availability":"available","latest_version":"9.9.9"});
        let advisory = evaluate(&config, options, &status, 10000);
        for key in [
            "healthy",
            "issues",
            "warnings",
            "intervention",
            "severity",
            "operator_action_required",
        ] {
            assert_eq!(baseline[key], advisory[key], "{state}/{key}");
        }
        assert_eq!(
            advisory["healthy"],
            !matches!(state, "mismatch" | "stopped")
        );
        assert_eq!(advisory["process_identity"], state);
        if state == "mismatch" {
            assert_eq!(
                advisory["intervention"]["next_action"],
                "inspect_managed_service"
            );
        }
    }
}

#[test]
fn compact_evidence_is_bounded_private_and_never_recalculates_risk() {
    let (config, options, mut status) = super::tests::fixture();
    status["participation"]["unresolved_count"] = json!(2500);
    status["participation"]["lanes"]["answer"]["historical_eligible_count"] = json!(2000);
    status["pending_work"] = json!(
        (0..256)
            .map(|id| json!({
                "kind":"answer","state":"unknown","nonblocking_for_fresh_work":true,
                "historical":true,"operation_id":id,"binding_revision":1,"private":"private-work-canary"
            }))
            .collect::<Vec<_>>()
    );
    status["reads"]
        .as_array_mut()
        .unwrap()
        .extend((0..256).map(|id| {
            json!({
                "owner":"answer","purpose":"job","resource":format!("private-job-canary-{id}"),
                "operation_id":id,"binding_revision":1,"last_failure_at":10000,"status":503,
                "failure_category":"transport"
            })
        }));
    let full = evaluate(&config, options, &status, 10000);
    let mut compact = full.clone();
    compact_diagnostics(&mut compact);
    let envelope = json!({"schema":"agmi.cli.v1","ok":false,"type":"health","data":compact});
    let bytes = serde_json::to_vec(&envelope).unwrap();
    assert!(bytes.len() <= 16 * 1024, "{}", bytes.len());
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains("private-work-canary"));
    assert!(!text.contains("private-job-canary"));
    assert_eq!(envelope["data"]["risk"]["unresolved_effects"], 2500);
    assert_eq!(
        envelope["data"]["historical_uncertainty"]["historical_eligible_answers"],
        2000
    );
    assert_eq!(envelope["data"]["pending_work_count"], 256);
    assert_eq!(envelope["data"]["healthy"], full["healthy"]);
    assert_eq!(
        envelope["data"]["components"]["api"]["background_resources"]["count"],
        256
    );
    assert_eq!(full["pending_work"].as_array().unwrap().len(), 256);
}

fn evaluate_managed(config: &Config, options: Options, status: &Value, at: i64) -> Value {
    let mut status = status.clone();
    if status["process_observation"].is_null() {
        status["process_observation"] =
            json!({"state":"observed_match","owner":"managed","run_mode":"continuous"});
    }
    let mut report = evaluate(config, options, &status, at);
    assessment::attach(&mut report, &status);
    report
}

#[test]
fn managed_health_wait_bounds_transient_upstream_outages_and_rejects_sustained_outages() {
    let at = 10_000_i64;
    let make_report = |last_success_at: Option<i64>, next_at: i64| {
        let mut status = super::tests::fixture().2;
        status["observations"]["answer"]["observed_at"] = json!(last_success_at);
        status["reads"][0]["last_success_at"] = json!(last_success_at);
        status["reads"][0]["last_failure_at"] = json!(at - 5);
        status["reads"][0]["failures"] = json!(2);
        status["reads"][0]["failure_category"] = json!("transport");
        status["reads"][0]["status"] = json!(503);
        status["reads"][0]["next_at"] = json!(next_at);
        let (config, options, _) = super::tests::fixture();
        evaluate_managed(&config, options, &status, at)
    };
    // Transient blip (last success 240s ago <= 2 * 180s, next retry in 60s <= 180s): accepted as managed wait (exit 3).
    let transient = make_report(Some(at - 240), at + 60);
    assert!(managed_health_wait(&transient), "{transient}");
    // Sustained outage (last success 900s ago > 2 * 180s, despite recent failure 5s ago): must NOT be masked as exit 3.
    let sustained = make_report(Some(at - 900), at + 60);
    assert!(!managed_health_wait(&sustained), "{sustained}");
    // Never-observed outage (last_success_at = null, despite recent failure 5s ago): must NOT be masked as exit 3.
    let never_observed = make_report(None, at + 60);
    assert!(!managed_health_wait(&never_observed), "{never_observed}");

    // Verify judge/mine also reject sustained and never-observed outages even when
    // api::project sets component.observed_at to the recent last_failure_at.
    for (index, lane) in [(1usize, "judge"), (2usize, "mine")] {
        for last_success_at in [Some(at - 900), None] {
            let (config, options, mut status) = super::tests::fixture();
            if lane == "judge" {
                status["work"]["judge"]["assessment"]["observed_at"] = json!(last_success_at);
            } else {
                status["observations"][lane]["observed_at"] = json!(last_success_at);
            }
            status["reads"][index]["last_success_at"] = json!(last_success_at);
            status["reads"][index]["last_failure_at"] = json!(at - 5);
            status["reads"][index]["failures"] = json!(3);
            status["reads"][index]["failure_category"] = json!("transport");
            status["reads"][index]["status"] = json!(503);
            status["reads"][index]["next_at"] = json!(at + 60);
            let report = evaluate(&config, options, &status, at);
            assert!(
                !managed_health_wait(&report),
                "{lane} {last_success_at:?} must not exit 3: {report}"
            );
        }
    }

    // Exercise BOTH positive and negative paths of Judge assignment hydration `candidate_wait`
    // using the REAL producer shape (`work.judge.read_key` + `work.judge.assessment.candidate_wait`
    // + `reads`, no invented `candidate_wait.read_key`!).
    for (label, last_success_at, expected_exit_3) in [
        ("fresh_assignment_read", Some(at - 30), true),
        ("never_succeeded_assignment_read", None, false),
        ("stale_assignment_read", Some(at - 5_000), false),
    ] {
        let (config, options, mut status) = super::tests::fixture();
        status["work"]["judge"]["read_key"] = json!({
            "owner": "judge",
            "purpose": "assignment",
            "resource": "assign-hydration"
        });
        status["work"]["judge"]["assessment"] = json!({
            "completeness": "complete",
            "negative_proof": "single_page_request_start",
            "eligible_candidates": 0,
            "locally_judgeable": false,
            "observed_at": at - 5,
            "observed_opportunities": 1,
            "valid_until": at + 180,
            "candidate_wait": {
                "target": "discovery",
                "dependency": "public_assignment_read",
                "reason": "read_backoff",
                "not_before": at + 30,
                "operation_id": null
            }
        });
        status["reads"].as_array_mut().unwrap().push(json!({
            "owner": "judge",
            "purpose": "assignment",
            "resource": "assign-hydration",
            "state": "degraded",
            "failures": 3,
            "status": 503,
            "failure_category": "transport",
            "last_success_at": last_success_at,
            "last_failure_at": at - 5,
            "next_at": at + 30
        }));
        let report = evaluate_managed(&config, options, &status, at);
        assert_eq!(
            managed_health_wait(&report),
            expected_exit_3,
            "{label}: expected managed_health_wait={expected_exit_3}, got report={report}"
        );
    }

    // summary_report preserves unknown/null on unreadable state, intentionally_inactive when paused,
    // read_only when all enabled lanes are read_only, and exact reload_blocked even with expect_participation=false.
    {
        let unknown_report = json!({
            "healthy": false,
            "attention_required": true,
            "checked_at": at,
            "components": {"controller": {"state": "unknown"}},
            "risk": {"unresolved_effects": null, "unresolved_model_attempts": null, "background_remote_work": null, "attention_required": null},
            "issues": ["journal_unreadable"],
            "warnings": []
        });
        let summary = summary_report(&unknown_report);
        assert_eq!(summary["historical_reconciliation"]["status"], "unknown");
        assert!(summary["historical_reconciliation"]["unresolved_effects"].is_null());
        assert_eq!(summary["participation"]["status"], "unknown");
        assert!(summary["controller"]["reload_blocked"].is_null());

        let (config, mut options, mut status) = super::tests::fixture();
        status["paused"] = json!(true);
        options.expect_participation = false;
        let paused_report = evaluate(&config, options, &status, at);
        let paused_summary = summary_report(&paused_report);
        assert_eq!(
            paused_summary["participation"]["status"],
            "intentionally_inactive"
        );

        let (config_ro, mut options_ro, mut status_ro) = super::tests::fixture();
        for lane in ["answer", "judge", "mine"] {
            status_ro["effective_runtime"]["policy"]["capabilities"][lane]["mode"] =
                json!("read_only");
        }
        status_ro["effective_runtime"]["reload_blocked"] = json!(true);
        options_ro.expect_participation = false;
        let ro_report = evaluate(&config_ro, options_ro, &status_ro, at);
        let ro_summary = summary_report(&ro_report);
        assert_eq!(ro_summary["participation"]["status"], "read_only");
        assert_eq!(ro_summary["controller"]["reload_blocked"], true);

        // Active healthy host with expect_participation=false AND reload_blocked=true must NOT say operational!
        let (config_rb, mut options_rb, mut status_rb) = super::tests::fixture();
        status_rb["effective_runtime"]["reload_blocked"] = json!(true);
        options_rb.expect_participation = false;
        let rb_report = evaluate(&config_rb, options_rb, &status_rb, at);
        let rb_summary = summary_report(&rb_report);
        assert_eq!(rb_summary["participation"]["status"], "degraded");
        assert_eq!(rb_summary["controller"]["reload_blocked"], true);
    }

    // Ordinary in-flight discovery reads ("challenge" on Answer, "assignments" on Judge) after
    // a transient failure must match the shared discovery-dependency vocabulary and exit 3!
    for (lane, purpose, dep_label) in [
        ("answer", "discovery", "challenge"),
        ("judge", "discovery", "assignments"),
    ] {
        let (config, options, mut status) = super::tests::fixture();
        status["work"][lane]["phase"] = json!("observing");
        status["work"][lane]["reason"] = json!("read_in_flight");
        status["work"][lane]["next_at"] = json!(null);
        if lane == "judge" {
            status["work"]["judge"]["assessment"]["observed_at"] = json!(at - 30);
            status["work"]["judge"]["assessment"]["valid_until"] = json!(at - 1);
        } else {
            status["observations"]["answer"]["observed_at"] = json!(at - 30);
            status["observations"]["answer"]["answered"] = json!(false);
        }
        let idx = status["reads"]
            .as_array()
            .unwrap()
            .iter()
            .position(|r| r["owner"] == lane && r["purpose"] == purpose)
            .unwrap();
        status["reads"][idx]["state"] = json!("in_flight");
        status["reads"][idx]["started_at"] = json!(at - 2);
        status["reads"][idx]["last_success_at"] = json!(at - 30);
        status["reads"][idx]["last_failure_at"] = json!(at - 10);
        status["reads"][idx]["failures"] = json!(1);
        status["reads"][idx]["status"] = json!(503);
        status["reads"][idx]["failure_category"] = json!("transport");
        let report = evaluate_managed(&config, options, &status, at);
        assert_eq!(
            report["healthy"], false,
            "{lane}: transient read failure should fail healthy"
        );
        assert_eq!(
            report["work"][lane]["intervention"]["read_dependency"], dep_label,
            "expected read_dependency={dep_label} on {lane} in-flight discovery: {report}"
        );
        assert!(
            managed_health_wait(&report),
            "{lane} in-flight discovery read ({dep_label}) must classify as managed wait (exit 3): {report}"
        );
    }
}

#[test]
fn two_judge_assignments_select_one_canonical_witness_through_store_status_and_health() {
    use crate::capability::LaneId;
    use crate::config::{Config, Mode};
    use crate::store::{AccountAdmissionGuard, AccountLock, AdmissionStampSnapshot};

    let dir = tempfile::tempdir().unwrap();
    let cred = dir.path().join("cred.txt");
    std::fs::write(&cred, "pk_test_judge_witness\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-judge-witness-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "7".repeat(32));
    cfg.network.credential_file = cred;
    cfg.capabilities.answer.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.model.core_guidance = "Judge fairly.".into();

    let (_lock, mut store) = AccountLock::acquire(&cfg).unwrap();
    let gate = AccountAdmissionGuard::acquire(&cfg).unwrap();
    store.set_paused(false, &gate).unwrap();
    drop(gate);
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();

    let now_ts = crate::store::now();
    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Judge).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: cfg.lane_revision(LaneId::Judge).unwrap(),
    };
    let assign_a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let assign_b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    // Assignment A has an ELAPSED backoff and never succeeded; Assignment B has a FUTURE backoff
    // and a recent success. Store::status must select B for BOTH work.judge.read_key AND
    // assessment.candidate_wait (never pairing B's deadline with A's failed history!).
    store
        .record_lane_participation(
            LaneId::Judge,
            &stamp,
            &json!({
                "source": "assignments",
                "observed_at": now_ts - 5,
                "valid_until": now_ts + 180,
                "completeness": "complete",
                "negative_proof": "single_page_request_start",
                "observed_opportunities": 2,
                "eligible_candidates": 0,
                "exclusions": {"assignment_read_backoff": 2},
                "locally_judgeable": false,
                "excluded_work": [
                    {"work_key": assign_a, "reason": "assignment_read_backoff"},
                    {"work_key": assign_b, "reason": "assignment_read_backoff"}
                ],
                "excluded_work_truncated": false
            }),
        )
        .unwrap();
    let conn = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
         VALUES (1,'verified',?1,?1,NULL,0)",
        [now_ts - 5],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,remote_resource,in_flight,failures,status,failure_category,last_success_at,last_failure_at,local_next_at,server_not_before,retained_conservative_floor,retired)
         VALUES ('judge','discovery','assignments',NULL,0,0,200,NULL,?1,NULL,0,0,0,0)",
        [now_ts - 5],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,remote_resource,in_flight,failures,status,failure_category,last_success_at,last_failure_at,local_next_at,server_not_before,retained_conservative_floor,retired)
         VALUES ('judge','assignment',?1,?1,0,5,503,'transport',NULL,?2,?3,0,0,0)",
        rusqlite::params![assign_a, now_ts - 40, now_ts - 10],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,remote_resource,in_flight,failures,status,failure_category,last_success_at,last_failure_at,local_next_at,server_not_before,retained_conservative_floor,retired)
         VALUES ('judge','assignment',?1,?1,0,2,503,'transport',?2,?3,?4,0,0,0)",
        rusqlite::params![assign_b, now_ts - 20, now_ts - 5, now_ts + 30],
    )
    .unwrap();

    let status_b_fresh = store.status(&cfg).unwrap();
    assert_eq!(
        status_b_fresh["work"]["judge"]["read_key"]["resource"], assign_b,
        "Store::status must pick future wait B, not elapsed wait A"
    );
    let eval_fresh_at = crate::store::now().max(now_ts);
    let report_b_fresh = evaluate_managed(&cfg, Options::default(), &status_b_fresh, eval_fresh_at);
    assert!(
        managed_health_wait(&report_b_fresh),
        "fresh assignment B through real Store::status -> health::evaluate must exit 3: {report_b_fresh}"
    );

    // Now clear B's last_success_at -> must immediately flip to exit 1 (false).
    conn.execute(
        "UPDATE read_state SET last_success_at=NULL WHERE owner='judge' AND purpose='assignment' AND resource=?1",
        [assign_b],
    )
    .unwrap();
    let status_b_never = store.status(&cfg).unwrap();
    let eval_never_at = crate::store::now().max(now_ts);
    let report_b_never = evaluate(&cfg, Options::default(), &status_b_never, eval_never_at);
    assert!(
        !managed_health_wait(&report_b_never),
        "never-succeeded assignment B through real Store::status -> health::evaluate must exit 1: {report_b_never}"
    );
}

#[test]
fn health_intervention_vocabulary_matches_shared_updater_allowlist() {
    let (config, options, mut status) = super::tests::fixture();
    let cases: Vec<(&str, Value)> = vec![
        ("healthy", evaluate(&config, options, &status, 10_000)),
        ("mismatch", {
            status["process_identity"] = json!("mismatch");
            evaluate(&config, options, &status, 10_000)
        }),
        ("degraded_api", {
            let mut s = super::tests::fixture().2;
            s["reads"][0]["last_failure_at"] = json!(10_005);
            s["reads"][0]["failures"] = json!(2);
            s["reads"][0]["failure_category"] = json!("transport");
            s["reads"][0]["status"] = json!(503);
            s["reads"][0]["next_at"] = json!(10_060);
            evaluate(&config, options, &s, 10_010)
        }),
    ];
    for (label, report) in cases {
        if let Some(reason) = report["intervention"]["reason"].as_str() {
            assert!(
                vocabulary::DIAGNOSTIC_REASONS.contains(&reason),
                "{label}: intervention.reason {reason:?} missing from vocabulary::DIAGNOSTIC_REASONS"
            );
        }
        if let Some(action) = report["intervention"]["next_action"].as_str() {
            assert!(
                vocabulary::NEXT_ACTIONS.contains(&action),
                "{label}: intervention.next_action {action:?} missing from vocabulary::NEXT_ACTIONS"
            );
        }
    }
}

#[test]
fn managed_health_wait_handles_bounded_judge_assessment_pending_and_transient_identity() {
    let at = 10_000_i64;
    // 1. Real `health::evaluate` end-to-end: fresh judge `assessment_pending` exits 3
    //    (even though `intervention.unattended` reduces to null); expired `valid_until` exits 1.
    let (config, options, mut status) = super::tests::fixture();
    status["work"]["judge"]["assessment"] = json!({
        "observed_at": at - 25,
        "valid_until": at + 90,
        "observed_opportunities": 1,
        "completeness": "complete",
        "locally_judgeable": null,
        "assessment_reason": "assessment_pending"
    });
    let report = evaluate_managed(&config, options, &status, at);
    assert_eq!(report["healthy"], false, "{report}");
    assert_eq!(
        report["intervention"]["unattended"],
        Value::Null,
        "{report}"
    );
    assert!(
        managed_health_wait(&report),
        "fresh real-evaluate judge assessment_pending must exit 3: {report}"
    );
    assert_eq!(
        summary_report(&report)["participation"]["status"],
        "degraded_waiting_automatically"
    );
    status["work"]["judge"]["assessment"]["valid_until"] = json!(at - 1);
    let expired = evaluate_managed(&config, options, &status, at);
    assert!(
        !managed_health_wait(&expired),
        "expired assessment_pending must exit 1: {expired}"
    );

    // 2. Real `health::evaluate` end-to-end: transient 503 on `/identity` (no rejection,
    //    recent last_verified_at, bounded identity read retry_at) exits 3 and projects
    //    `degraded_waiting_automatically`; rejection, stale verification, or stale controller exits 1.
    let (config2, options2, mut id_status) = super::tests::fixture();
    id_status["hosted_identity"] = json!({
        "status": "unavailable",
        "observed_at": at - 5,
        "last_verified_at": at - 600,
        "rejection": null,
        "legacy_failure": false
    });
    id_status["reads"].as_array_mut().unwrap().push(json!({
        "owner": "account",
        "purpose": "identity",
        "resource": "identity",
        "state": "idle",
        "last_success_at": at - 600,
        "last_failure_at": at - 5,
        "failures": 2,
        "failure_category": "server_error",
        "status": 503,
        "next_at": at + 60
    }));
    let id_report = evaluate_managed(&config2, options2, &id_status, at);
    assert_eq!(id_report["healthy"], false, "{id_report}");
    assert_eq!(
        id_report["components"]["controller"]["state"], "unknown",
        "{id_report}"
    );
    assert!(
        managed_health_wait(&id_report),
        "transient real-evaluate hosted_identity_unavailable must exit 3: {id_report}"
    );
    assert_eq!(
        summary_report(&id_report)["participation"]["status"],
        "degraded_waiting_automatically"
    );

    let mut id_rejected = id_status.clone();
    id_rejected["hosted_identity"]["rejection"] = json!("authentication_failed");
    assert!(!managed_health_wait(&evaluate(
        &config2,
        options2,
        &id_rejected,
        at
    )));

    let mut id_stale_ctrl = id_status.clone();
    id_stale_ctrl["effective_runtime"]["observed_at"] = json!(at - 5_000);
    assert!(
        !managed_health_wait(&evaluate(&config2, options2, &id_stale_ctrl, at)),
        "stale controller must never be masked by transient identity wait"
    );

    id_status["hosted_identity"]["last_verified_at"] = json!(at - 90_000);
    assert!(!managed_health_wait(&evaluate(
        &config2, options2, &id_status, at
    )));

    // 3. Real `health::evaluate` end-to-end: in-flight `/identity` refresh (retry_at=null,
    //    stale previous identity read, recent last_verified_at) exits 3; auth rejection or
    //    never-verified still exits 1.
    let (config3, options3, mut id_inflight_status) = super::tests::fixture();
    id_inflight_status["hosted_identity"] = json!({
        "status": "unavailable",
        "observed_at": at - 5,
        "last_verified_at": at - 3_600,
        "rejection": null,
        "legacy_failure": false
    });
    id_inflight_status["reads"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "owner": "account",
            "purpose": "identity",
            "resource": "identity",
            "state": "in_flight",
            "started_at": at - 5,
            "last_success_at": at - 3_600,
            "failures": 0,
            "status": 200
        }));
    let id_inflight_report = evaluate_managed(&config3, options3, &id_inflight_status, at);
    assert!(
        managed_health_wait(&id_inflight_report),
        "in-flight real-evaluate hosted_identity_unavailable must exit 3: {id_inflight_report}"
    );
    let mut id_inflight_rejected = id_inflight_status.clone();
    id_inflight_rejected["hosted_identity"]["rejection"] = json!("authentication_failed");
    assert!(
        !managed_health_wait(&evaluate(&config3, options3, &id_inflight_rejected, at)),
        "auth rejection must never be masked by in-flight identity refresh"
    );

    // 4. Real `health::evaluate` end-to-end: mine observation just expired while discovery
    //    refresh is actively in_flight (`component.state == "unknown"`, `read_in_flight`)
    //    exits 3 when recently succeeded, and exits 1 when never succeeded / sustained outage.
    let (config4, options4, mut mine_inflight_status) = super::tests::fixture();
    let mine_stale = options4.stale_seconds as i64;
    mine_inflight_status["observations"]["mine"]["observed_at"] = json!(at - mine_stale - 5);
    if let Some(reads) = mine_inflight_status["reads"].as_array_mut() {
        for r in reads.iter_mut() {
            if r["owner"] == "mine" && r["purpose"] == "discovery" {
                r["state"] = json!("in_flight");
                r["started_at"] = json!(at - 3);
                r["last_success_at"] = json!(at - mine_stale - 5);
            }
        }
    }
    let mine_inflight_report = evaluate_managed(&config4, options4, &mine_inflight_status, at);
    assert_eq!(
        mine_inflight_report["components"]["mine"]["state"], "unknown",
        "{mine_inflight_report}"
    );
    assert!(
        managed_health_wait(&mine_inflight_report),
        "fresh in-flight mine discovery refresh with state=unknown must exit 3: {mine_inflight_report}"
    );
    mine_inflight_status["observations"]["mine"]["observed_at"] = json!(at - mine_stale * 4);
    if let Some(reads) = mine_inflight_status["reads"].as_array_mut() {
        for r in reads.iter_mut() {
            if r["owner"] == "mine" && r["purpose"] == "discovery" {
                r["last_success_at"] = json!(at - mine_stale * 4);
            }
        }
    }
    assert!(
        !managed_health_wait(&evaluate(&config4, options4, &mine_inflight_status, at)),
        "sustained stale mine discovery must exit 1 even if in_flight"
    );
}

#[test]
fn in_flight_identity_discovery_and_effect_waits_fail_closed_past_timeout() {
    let at = 10_000_i64;

    // 1. Hung identity_in_flight past identity_read_http_seconds (120s) must fail closed.
    let (config, options, mut id_status) = super::tests::fixture();
    id_status["hosted_identity"] = json!({
        "status": "unavailable",
        "observed_at": at - 5,
        "last_verified_at": at - 600,
        "rejection": null,
        "legacy_failure": false
    });
    id_status["reads"].as_array_mut().unwrap().push(json!({
        "owner": "account",
        "purpose": "identity",
        "resource": "identity",
        "state": "in_flight",
        "started_at": at - 10,
        "last_success_at": at - 600,
        "failures": 0,
        "status": 200
    }));
    let fresh_id = evaluate_managed(&config, options, &id_status, at);
    assert_eq!(classify_managed_wait(&fresh_id), WaitClass::ActiveInFlight);
    assert_eq!(
        summary_report(&fresh_id)["participation"]["wait_kind"],
        "active_in_flight"
    );

    // Move started_at beyond read_http_seconds (120s): hung probe must NOT mask health.
    let last_idx = id_status["reads"].as_array().unwrap().len() - 1;
    id_status["reads"][last_idx]["started_at"] = json!(at - 121);
    let hung_id = evaluate(&config, options, &id_status, at);
    assert_eq!(
        classify_managed_wait(&hung_id),
        WaitClass::None,
        "hung identity probe past timeout must fail closed: {hung_id}"
    );
    // Missing started_at must also fail closed.
    id_status["reads"][last_idx]["started_at"] = json!(null);
    let no_start_id = evaluate(&config, options, &id_status, at);
    assert_eq!(classify_managed_wait(&no_start_id), WaitClass::None);

    // 2. Hung discovery in_flight past lane read_http_seconds (120s) must fail closed.
    let (config2, options2, mut disc_status) = super::tests::fixture();
    let stale = options2.stale_seconds as i64;
    disc_status["observations"]["mine"]["observed_at"] = json!(at - stale - 5);
    for r in disc_status["reads"].as_array_mut().unwrap().iter_mut() {
        if r["owner"] == "mine" && r["purpose"] == "discovery" {
            r["state"] = json!("in_flight");
            r["started_at"] = json!(at - 200);
            r["last_success_at"] = json!(at - stale - 5);
        }
    }
    let hung_disc = evaluate(&config2, options2, &disc_status, at);
    assert_eq!(
        classify_managed_wait(&hung_disc),
        WaitClass::None,
        "hung discovery probe past read_http_seconds must fail closed: {hung_disc}"
    );

    // 3. Bounded effect_in_flight uses this lane's dispatching row (`http_deadline` or
    //    `updated_at` vs write_http_seconds), never global `pending.created_at`.
    let (config3, options3, mut eff_status) = super::tests::fixture();
    eff_status["admission_blocked"] = json!(true);
    eff_status["observations"]["answer"]["answered"] = json!(false);
    eff_status["pending"] =
        json!({"id": 77, "kind": "answer", "state": "dispatching", "created_at": at - 180});
    eff_status["pending_work"] = json!([{
        "operation_id": 77,
        "kind": "answer",
        "state": "dispatching",
        "created_at": at - 180,
        "updated_at": at - 5,
        "http_deadline": at + 85,
    }]);
    eff_status["work"]["answer"]["operation_id"] = json!(77);
    eff_status["work"]["answer"]["phase"] = json!("submitting");
    eff_status["work"]["answer"]["progress"] = json!("waiting");
    eff_status["work"]["answer"]["reason"] = json!("effect_in_flight");
    eff_status["participation"]["lanes"]["answer"]["allowed"] = json!(false);
    eff_status["participation"]["lanes"]["answer"]["reason"] = json!("effect_in_flight");
    eff_status["participation"]["lanes"]["answer"]["state"] = json!("fenced");
    eff_status["work"]["answer"]["admission"]["allowed"] = json!(false);
    eff_status["work"]["answer"]["admission"]["reason"] = json!("effect_in_flight");
    eff_status["work"]["answer"]["admission"]["state"] = json!("fenced");
    let active_eff = evaluate_managed(&config3, options3, &eff_status, at);
    assert_eq!(
        classify_managed_wait(&active_eff),
        WaitClass::ActiveInFlight,
        "fresh dispatch with old created_at (180s prep) and valid http_deadline must be ActiveInFlight: {active_eff}"
    );
    eff_status["pending_work"][0]["http_deadline"] = json!(at - 5);
    let overdue_deadline = evaluate_managed(&config3, options3, &eff_status, at);
    assert_eq!(
        classify_managed_wait(&overdue_deadline),
        WaitClass::None,
        "overdue effect_in_flight past http_deadline must fail closed: {overdue_deadline}"
    );
    eff_status["pending_work"][0]["http_deadline"] = Value::Null;
    eff_status["pending_work"][0]["updated_at"] = json!(at - 10);
    assert_eq!(
        classify_managed_wait(&evaluate_managed(&config3, options3, &eff_status, at)),
        WaitClass::ActiveInFlight
    );
    eff_status["pending_work"][0]["updated_at"] = json!(at - 95);
    assert_eq!(
        classify_managed_wait(&evaluate(&config3, options3, &eff_status, at)),
        WaitClass::None
    );
    eff_status["pending_work"] = json!([]);
    assert_eq!(
        classify_managed_wait(&evaluate(&config3, options3, &eff_status, at)),
        WaitClass::None,
        "missing lane dispatching row must fail closed"
    );
}

#[test]
fn effect_in_flight_end_to_end_uses_dispatch_deadline_not_creation_age() {
    use crate::config::{Config, Mode};
    use crate::store::Store;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-eff-e2e-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "9".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    let store = Store::open(&cfg).unwrap();
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute("UPDATE control SET paused=0 WHERE singleton=1", [])
            .unwrap();
    }
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();
    let at = crate::store::now();
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
             VALUES (1,'verified',?1,?1,NULL,0)",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status)
             VALUES ('account','identity','hosted_me',0,0,?1,?1,?1,?1,200),
                    ('answer','discovery','challenge',0,0,?1,?1,?1,?1,200)",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,0,1,?1,?1,200,?1,0,'fp','{}')",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES (77,'answer','200:fp','dispatching','{\"solver\":{\"kind\":\"answer\",\"epoch\":200}}',0,'rev',?1,?2)",
            rusqlite::params![at - 180, at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,http_deadline,blocked_since,observed_at)
             VALUES (77,?1,?2,?2)",
            rusqlite::params![at + 85, at - 5],
        )
        .unwrap();
    }
    let status = store.status(&cfg).unwrap();
    let eval_at = crate::store::now().max(at);
    let health_ok = evaluate_managed(&cfg, Options::default(), &status, eval_at);
    assert_eq!(
        classify_managed_wait(&health_ok),
        WaitClass::ActiveInFlight,
        "real Store::status + evaluate with 180s prep + fresh http_deadline must be ActiveInFlight: {health_ok}"
    );
    // Past http_deadline (even while discovery & identity are still fresh): must fail closed.
    let mut overdue_status = status.clone();
    overdue_status["pending_work"][0]["http_deadline"] = json!(eval_at - 1);
    let health_expired = evaluate(&cfg, Options::default(), &overdue_status, eval_at);
    assert_eq!(
        classify_managed_wait(&health_expired),
        WaitClass::None,
        "real Store::status + evaluate past http_deadline must fail closed: {health_expired}"
    );
}

#[test]
fn canonical_uncertainty_summary_matches_across_status_health_summary_and_triage() {
    use crate::config::Config;
    use crate::store::Store;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-uncertainty-parity-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "8".repeat(32));
    let store = Store::open(&cfg).unwrap();
    let at = 1_796_700_000_i64;
    let rows = [
        (1, "answer", "unknown", Some("job-1"), None),
        (2, "answer", "unknown", None, None),
        (3, "judge", "queued", Some("job-3"), None),
        (4, "judge", "model_unknown", None, None),
        (5, "answer", "superseded_model_unknown", None, None),
        (
            6,
            "answer",
            "confirmed",
            Some("job-6"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ),
        (
            7,
            "answer",
            "final",
            Some("job-7"),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ),
    ];
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        for (id, kind, state, job, tx) in rows {
            let req = json!({"solver":{"kind":kind,"epoch":100}});
            db.execute(
                "INSERT INTO operations(id,kind,work_key,state,request,job_id,txid,generation,revision,created_at,updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,0,'rev',?8,?8)",
                rusqlite::params![id, kind, format!("100:k{id}"), state, req.to_string(), job, tx, at - 60],
            )
            .unwrap();
        }
    }
    let status = store.status(&cfg).unwrap();
    let health = evaluate(&cfg, Options::default(), &status, at);
    let summary = summary_report(&health);
    let triage = store.uncertainty_triage(&cfg).unwrap();

    let expected = json!({
        "unresolved_effects": 3,
        "unresolved_model_attempts": 2,
        "awaiting_checkpoint_finality": 1,
        "active_awaiting_checkpoint": 1,
        "settlement_window_closed": 0,
        "total_tracked": 6,
    });
    assert_eq!(status["uncertainty_summary"], expected);
    assert_eq!(health["risk"]["uncertainty_summary"], expected);
    assert_eq!(
        summary["historical_reconciliation"]["uncertainty_summary"],
        expected
    );
    assert_eq!(triage["uncertainty_summary"], expected);
    let mut compact_status = status.clone();
    compact_diagnostics(&mut compact_status);
    assert_eq!(
        compact_status["uncertainty_summary"], expected,
        "compact status --json must preserve uncertainty_summary"
    );
    let mut compact_health = health.clone();
    compact_diagnostics(&mut compact_health);
    assert_eq!(
        compact_health["risk"]["uncertainty_summary"], expected,
        "compact health --json must preserve risk.uncertainty_summary"
    );
    assert_eq!(triage["total_unresolved"], 6);
    assert_eq!(
        triage["actionable_count"].as_u64().unwrap() + triage["retained_count"].as_u64().unwrap(),
        6
    );
}

#[test]
fn managed_health_wait_rejects_unattributed_or_rollover_controller_on_every_wait_path() {
    let at = 10_000_i64;
    let bad_observations = [
        ("missing", Value::Null),
        (
            "rollover",
            json!({"state":"unavailable","reason":"snapshot_rollover","owner":"unknown","run_mode":"unknown"}),
        ),
        (
            "unavailable",
            json!({"state":"unavailable","reason":"observation_budget_exceeded","owner":"unknown","run_mode":"unknown"}),
        ),
        (
            "foreground_continuous",
            json!({"state":"observed_match","owner":"foreground","run_mode":"continuous"}),
        ),
        (
            "managed_once",
            json!({"state":"observed_match","owner":"managed","run_mode":"once"}),
        ),
        (
            "unknown_owner",
            json!({"state":"observed_match","owner":"unknown","run_mode":"continuous"}),
        ),
    ];

    let (config, options, mut judge_pending) = super::tests::fixture();
    judge_pending["work"]["judge"]["assessment"] = json!({
        "observed_at": at - 20,
        "valid_until": at + 90,
        "observed_opportunities": 1,
        "completeness": "complete",
        "locally_judgeable": null,
        "assessment_reason": "assessment_pending"
    });
    assert!(managed_health_wait(&evaluate_managed(
        &config,
        options,
        &judge_pending,
        at
    )));

    let (config_id, options_id, mut id_transient) = super::tests::fixture();
    id_transient["hosted_identity"] = json!({
        "status": "unavailable",
        "observed_at": at - 5,
        "last_verified_at": at - 600,
        "rejection": null,
        "legacy_failure": false
    });
    id_transient["reads"].as_array_mut().unwrap().push(json!({
        "owner": "account",
        "purpose": "identity",
        "resource": "identity",
        "state": "idle",
        "last_success_at": at - 600,
        "last_failure_at": at - 5,
        "failures": 2,
        "failure_category": "server_error",
        "status": 503,
        "next_at": at + 60
    }));
    assert!(managed_health_wait(&evaluate_managed(
        &config_id,
        options_id,
        &id_transient,
        at
    )));

    for (label, obs) in bad_observations {
        for (case, cfg, opts, base) in [
            ("judge_assessment_pending", &config, options, &judge_pending),
            ("transient_identity", &config_id, options_id, &id_transient),
        ] {
            let mut status = base.clone();
            status["process_observation"] = obs.clone();
            let mut report = evaluate(cfg, opts, &status, at);
            assessment::attach(&mut report, &status);
            assert!(
                !managed_health_wait(&report),
                "{case}/{label} must never exit 3: {report}"
            );
        }
    }

    let mut missing_counts = super::tests::fixture().2;
    missing_counts
        .as_object_mut()
        .unwrap()
        .remove("pending_work");
    missing_counts.as_object_mut().unwrap().remove("operations");
    let evaluated = evaluate(&config, options, &missing_counts, at);
    assert!(evaluated["risk"]["background_remote_work"].is_null());
    assert!(evaluated["risk"]["unresolved_model_attempts"].is_null());
    let summary = summary_report(&evaluated);
    assert!(summary["historical_reconciliation"]["background_remote_work"].is_null());
    assert!(summary["historical_reconciliation"]["unresolved_model_attempts"].is_null());

    let mut reads = json!([
        {"owner": "answer", "purpose": "job", "resource": "1:1", "operation_id": 1, "binding_revision": 1},
        {"owner": "answer", "purpose": "job", "resource": "1:2", "operation_id": 1, "binding_revision": 2},
        {"owner": "answer", "purpose": "job", "resource": "2:1", "operation_id": 2},
        {"owner": "judge", "purpose": "job", "resource": "3:1", "operation_id": 3, "binding_revision": 1},
        {"owner": "judge", "purpose": "job", "resource": "4:1", "operation_id": 4, "binding_revision": 1, "nonblocking_for_fresh_work": true, "historical": true},
        {"owner": "judge", "purpose": "job", "resource": "5:1", "operation_id": 5, "binding_revision": 1, "nonblocking_for_fresh_work": true, "historical": false}
    ]);
    api::annotate_read_dependencies(
        &mut reads,
        &json!({
            "pending_work": [
                {"operation_id": 1, "binding_revision": 1, "nonblocking_for_fresh_work": true, "historical": true},
                {"operation_id": 1, "binding_revision": 2, "nonblocking_for_fresh_work": false, "historical": false},
                {"operation_id": 2, "binding_revision": 1, "nonblocking_for_fresh_work": true, "historical": true},
                {"operation_id": 3, "binding_revision": 1, "nonblocking_for_fresh_work": true, "historical": false}
            ]
        }),
    );
    assert_eq!(reads[0]["dependency"], "background_remote_work");
    assert_eq!(reads[1]["dependency"], "current_or_unclassified");
    assert_eq!(reads[2]["dependency"], "current_or_unclassified");
    assert_eq!(reads[3]["dependency"], "current_or_unclassified");
    assert_eq!(reads[4]["dependency"], "background_remote_work");
    assert_eq!(reads[5]["dependency"], "current_or_unclassified");
}

#[test]
fn cross_lane_effect_in_flight_classifies_active_in_flight_and_fails_closed_when_overdue() {
    use crate::config::{Config, Mode};
    use crate::store::Store;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-cross-lane-eff-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "8".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.mine.mode = Mode::Active;
    let store = Store::open(&cfg).unwrap();
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute("UPDATE control SET paused=0 WHERE singleton=1", [])
            .unwrap();
    }
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();
    let at = crate::store::now();
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
             VALUES (1,'verified',?1,?1,NULL,0)",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status)
             VALUES ('account','identity','hosted_me',0,0,?1,?1,?1,?1,200),
                    ('answer','discovery','challenge',0,0,?1,?1,?1,?1,200),
                    ('judge','discovery','assignments',0,0,?1,?1,?1,?1,200),
                    ('mine','discovery','challenge',0,0,?1,?1,?1,?1,200)",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,0,1,?1,?1,205,?1,1,'fp205','{}'),
                    ('mine',1,0,1,?1,?1,205,?1,1,'fp205','{}')",
            [at - 5],
        )
        .unwrap();
        // Judge owns the single account-wide dispatching write (2s old), while Answer & Mine are blocked cross-lane.
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES (2098,'judge','204:j-live','dispatching','{\"solver\":{\"kind\":\"judge\",\"epoch\":204}}',0,'rev',?1,?2)",
            rusqlite::params![at - 10, at - 2],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,http_deadline,blocked_since,observed_at)
             VALUES (2098,?1,?2,?2)",
            rusqlite::params![at + 85, at - 2],
        )
        .unwrap();
    }
    let status = store.status(&cfg).unwrap();
    let eval_at = crate::store::now().max(at);
    let health_ok = evaluate_managed(&cfg, Options::default(), &status, eval_at);
    assert_eq!(
        classify_managed_wait(&health_ok),
        WaitClass::ActiveInFlight,
        "cross-lane account-wide judge dispatch within deadline must classify ActiveInFlight: {health_ok}"
    );
    // Negative control 1 (W1-09): overdue judge dispatch under managed controller must fail closed.
    let mut overdue = status.clone();
    overdue["pending_work"][0]["http_deadline"] = json!(eval_at - 1);
    let health_overdue = evaluate_managed(&cfg, Options::default(), &overdue, eval_at);
    assert!(
        assessment::managed_controller_ready(&health_overdue),
        "managed controller must stay ready so WaitClass::None is due to overdue deadline"
    );
    assert_eq!(
        classify_managed_wait(&health_overdue),
        WaitClass::None,
        "overdue cross-lane dispatch must fail closed: {health_overdue}"
    );
    // Negative control 2: truncated unobserved dispatching row must fail closed.
    let mut truncated = status.clone();
    truncated["pending_work_totals"]["by_status"]["dispatching"] = json!(2);
    let health_trunc = evaluate_managed(&cfg, Options::default(), &truncated, eval_at);
    assert!(assessment::managed_controller_ready(&health_trunc));
    assert_eq!(
        classify_managed_wait(&health_trunc),
        WaitClass::None,
        "unobserved truncated dispatching row must fail closed: {health_trunc}"
    );
    // Negative control 3 (W1-01): cross-lane judge dispatch must NEVER mask independent Mine discovery 503 outage.
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute("DELETE FROM lane_observations WHERE lane='mine'", [])
            .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,last_failure_at,status,failure_category)
             VALUES ('mine','discovery','challenge',3,0,?1,?1,NULL,NULL,?1,503,'service_unavailable')",
            [eval_at - 5],
        )
        .unwrap();
    }
    let outage_status = store.status(&cfg).unwrap();
    let outage_eval_at = crate::store::now().max(eval_at);
    let health_outage = evaluate_managed(&cfg, Options::default(), &outage_status, outage_eval_at);
    assert!(assessment::managed_controller_ready(&health_outage));
    assert_eq!(
        health_outage["components"]["api"]["lanes"]["mine"]["state"],
        "degraded"
    );
    assert_eq!(
        classify_managed_wait(&health_outage),
        WaitClass::None,
        "cross-lane judge dispatch must never mask independent Mine discovery 503 outage: {health_outage}"
    );
    // Negative control 4 (W1-02): cross-lane judge dispatch must NEVER conceal exhausted finite Mine capacity.
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status)
             VALUES ('mine','discovery','challenge',0,0,?1,?1,?1,?1,200)",
            [eval_at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('mine',1,0,1,?1,?1,205,?1,1,'fp205','{}')",
            [eval_at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES (2099,'mine','205:m-unk','unknown','{\"solver\":{\"kind\":\"mine\",\"epoch\":205}}',0,'rev',?1,?1)",
            [eval_at - 30],
        )
        .unwrap();
    }
    let mut finite_cfg = cfg.clone();
    finite_cfg.capabilities.mine.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    finite_cfg
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(1);
    store.runtime_state(&finite_cfg, false).unwrap();
    let cap_status = store.status(&finite_cfg).unwrap();
    assert_eq!(
        cap_status["participation"]["lanes"]["mine"]["own_remaining"],
        0
    );
    assert_eq!(
        cap_status["participation"]["lanes"]["mine"]["structural_blocker"],
        "lane_unresolved_capacity"
    );
    let cap_eval_at = crate::store::now().max(eval_at);
    let health_cap = evaluate_managed(&finite_cfg, Options::default(), &cap_status, cap_eval_at);
    assert!(assessment::managed_controller_ready(&health_cap));
    assert_eq!(
        classify_managed_wait(&health_cap),
        WaitClass::None,
        "cross-lane judge dispatch must never conceal exhausted independent Mine capacity: {health_cap}"
    );
    // W1-02 R2 check: under finite capacity with spare slot + an OLD expired-grace op, the live
    // judge dispatch's own fresh grace_until must NOT fabricate a false independent grace blocker.
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE operations SET created_at=?1, updated_at=?1 WHERE id=2099",
            [eval_at - 3600],
        )
        .unwrap();
    }
    let mut spare_cap_cfg = finite_cfg.clone();
    spare_cap_cfg
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(4);
    spare_cap_cfg
        .capabilities
        .mine
        .participation
        .uncertainty_grace_seconds = 60;
    store.runtime_state(&spare_cap_cfg, false).unwrap();
    let spare_status = store.status(&spare_cap_cfg).unwrap();
    assert!(
        spare_status["participation"]["lanes"]["mine"]["structural_blocker"].is_null(),
        "live write's own fresh grace must not produce a false independent grace blocker: {}",
        spare_status["participation"]["lanes"]["mine"]
    );
}

#[test]
fn wave4_operational_disposition_reconciles_across_status_health_summary_reads_triage_and_compact()
{
    use crate::config::{Config, Mode};
    use crate::store::Store;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-wave4-disp-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "9".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .judge
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.mine.mode = Mode::Active;
    cfg.capabilities.mine.participation.mode = crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    let store = Store::open(&cfg).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();
    let mine_rev = cfg.lane_revision(crate::capability::LaneId::Mine).unwrap();
    let ans_rev = cfg
        .lane_revision(crate::capability::LaneId::Answer)
        .unwrap();
    let at = crate::store::now();

    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE control SET paused=0, generation=1 WHERE singleton=1",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE lane_control SET paused=0, control_revision=1 WHERE lane IN ('answer','mine')",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE runtime_state SET lane_participation=?1 WHERE singleton=1",
            [json!({
                "challenge_provenance": {
                    "answer": {
                        "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": ans_rev},
                        "request_sequence": 1
                    },
                    "mine": {
                        "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": mine_rev},
                        "request_sequence": 1
                    }
                }
            })
            .to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,?1,?1,200,?1,0,'fp200','{}'),
                    ('mine',1,1,1,?1,?1,200,?1,0,'fp200','{}')",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 10],
        )
        .unwrap();
        // 1. Live in-flight dispatching (within deadline) -> in_flight
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4001,'answer','200:live','dispatching','{\"solver\":{\"kind\":\"answer\",\"epoch\":200}}',1,'rev',1,?1,?2)",
            rusqlite::params![at - 10, at - 2],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,http_deadline,observed_at) VALUES (4001,?1,?2)",
            rusqlite::params![at + 85, at - 2],
        )
        .unwrap();
        // 2. Overdue bound dispatching -> blocker (NOT in_flight!)
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4002,'judge','200:overdue','dispatching','job-overdue','{\"solver\":{\"kind\":\"judge\",\"epoch\":200}}',1,'rev',1,?1,?2)",
            rusqlite::params![at - 300, at - 200],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,http_deadline,observed_at) VALUES (4002,?1,?2)",
            rusqlite::params![at - 120, at - 200],
        )
        .unwrap();
        // 3. Current unbound unknown -> blocker
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4003,'answer','200:unk','unknown','{\"solver\":{\"kind\":\"answer\",\"epoch\":200}}',1,'rev',1,?1,?1)",
            [at - 60],
        )
        .unwrap();
        // 4. Active bound unknown (not retired) -> auto_wait
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4004,'judge','199:bound','unknown','job-active','{\"solver\":{\"kind\":\"judge\",\"epoch\":199}}',1,'rev',1,?1,?1)",
            [at - 120],
        )
        .unwrap();
        // 5. Confirmed awaiting checkpoint finality -> auto_wait
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,txid,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4005,'answer','199:conf','confirmed','1111111111111111111111111111111111111111111111111111111111111111','{\"solver\":{\"kind\":\"answer\",\"epoch\":199}}',1,'rev',1,?1,?1)",
            [at - 60],
        )
        .unwrap();
        // 6. Retired 404 bound unknown -> retained_risk
        let retired_pol = json!({
            "reconciliation": {
                "binding_revision": 1,
                "bound_since": at - 15 * 86_400,
                "first_observed_at": at - 15 * 86_400,
                "consecutive_404": 2,
                "last_result_at": at - 60,
                "last_status": 404,
                "observer_authority_epoch": 1,
                "active_request_sequence": null
            }
        })
        .to_string();
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4006,'mine','150:ret','unknown','job-ret-404','{\"solver\":{\"kind\":\"mine\",\"epoch\":150}}',1,?2,1,?1,?1)",
            rusqlite::params![at - 15 * 86_400, &mine_rev],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy,observed_at) VALUES (4006,?1,?2)",
            rusqlite::params![retired_pol, at - 60],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('mine','job','4006:1',4006,1,0,4,0,?1,?1,404,?2,0,0)",
            rusqlite::params![at - 60, at + 60],
        )
        .unwrap();
        // 7. Acknowledged historical unbound -> retained_risk
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (4007,'mine','140:acked','unknown','{\"solver\":{\"kind\":\"mine\",\"epoch\":140}}',1,'rev',1,?1,?1)",
            [at - 10 * 86_400],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy,observed_at) VALUES (4007,?1,?2)",
            rusqlite::params![
                json!({"operator_acknowledged_at": at - 100}).to_string(),
                at - 100
            ],
        )
        .unwrap();
    }

    let status = store.status(&cfg).unwrap();
    let health = evaluate(&cfg, Options::default(), &status, at);
    let summary = summary_report(&health);
    let triage = store.uncertainty_triage(&cfg).unwrap();
    let reads = reads_projection(&cfg).unwrap();

    let expected = json!({
        "scope": "tracked_operations",
        "in_flight": 1,
        "blocker": 2,
        "auto_wait": 2,
        "retained_risk": 2,
        "unassessed": 0,
        "total": 7,
    });
    assert_eq!(
        status["operational_disposition"], expected,
        "status: {status}"
    );
    assert_eq!(
        health["operational_disposition"], expected,
        "health: {health}"
    );
    assert_eq!(
        health["risk"]["operational_disposition"], expected,
        "health risk: {health}"
    );
    assert_eq!(
        summary["historical_reconciliation"]["operational_disposition"], expected,
        "summary: {summary}"
    );
    assert_eq!(
        triage["operational_disposition"], expected,
        "triage: {triage}"
    );
    assert_eq!(reads["operational_disposition"], expected, "reads: {reads}");
    assert_eq!(triage["actionable_count"], 2, "overdue and unbound only");
    assert_eq!(triage["retained_count"], 5);
    assert_eq!(triage["active_background_bound_count"], 2);
    assert_eq!(
        expected["total"], status["uncertainty_summary"]["total_tracked"],
        "operational_disposition.total must match uncertainty_summary.total_tracked"
    );

    let mut compact_status = status.clone();
    compact_diagnostics(&mut compact_status);
    assert_eq!(compact_status["operational_disposition"], expected);
    let mut compact_health = health.clone();
    compact_diagnostics(&mut compact_health);
    assert_eq!(compact_health["operational_disposition"], expected);
    assert_eq!(compact_health["risk"]["operational_disposition"], expected);
}

#[test]
fn wave4_r1_w4_04_disposition_classifies_capacity_and_strict_admission_blockers() {
    use crate::config::{Config, CountLimit, Mode, ParticipationMode};
    use crate::store::Store;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.network.chain = format!(
        "test-w404-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    cfg.network.address = format!("poa1{}", "7".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Off;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Active;
    cfg.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Bounded(1);
    let store = Store::open(&cfg).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();
    let at = crate::store::now();
    {
        let db = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE control SET paused=0, generation=1 WHERE singleton=1",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (5101,'mine','190:cap','unknown','job-cap-5101','{\"solver\":{\"kind\":\"mine\",\"epoch\":190}}',1,'rev',1,?1,?1)",
            [at - 120],
        )
        .unwrap();
    }

    // Case A: Bounded(1) Mine lane at capacity with 1 pollable bound job -> blocker=1, auto_wait=0 across ALL surfaces!
    let expected = json!({
        "scope": "tracked_operations",
        "in_flight": 0,
        "blocker": 1,
        "auto_wait": 0,
        "retained_risk": 0,
        "unassessed": 0,
        "total": 1,
    });
    let st_a = store.status(&cfg).unwrap();
    let h_a = evaluate(&cfg, Options::default(), &st_a, at);
    let hs_a = summary_report(&h_a);
    let tr_a = store.uncertainty_triage(&cfg).unwrap();
    let rd_a = reads_projection(&cfg).unwrap();
    assert_eq!(
        st_a["operational_disposition"], expected,
        "cap status: {st_a}"
    );
    assert_eq!(h_a["operational_disposition"], expected);
    assert_eq!(
        hs_a["historical_reconciliation"]["operational_disposition"],
        expected
    );
    assert_eq!(
        tr_a["operational_disposition"], expected,
        "cap triage: {tr_a}"
    );
    assert_eq!(
        rd_a["operational_disposition"], expected,
        "cap reads: {rd_a}"
    );

    // Case B: Unbounded Mine + Strict active Answer lane blocked by foreign Mine bound job -> blocker=1, auto_wait=0 across ALL surfaces!
    cfg.capabilities
        .mine
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.answer.participation.mode = ParticipationMode::Strict;
    store.runtime_state(&cfg, false).unwrap();
    let st_b = store.status(&cfg).unwrap();
    let h_b = evaluate(&cfg, Options::default(), &st_b, at);
    let hs_b = summary_report(&h_b);
    let tr_b = store.uncertainty_triage(&cfg).unwrap();
    let rd_b = reads_projection(&cfg).unwrap();
    assert_eq!(
        st_b["operational_disposition"], expected,
        "strict status: {st_b}"
    );
    assert_eq!(h_b["operational_disposition"], expected);
    assert_eq!(
        hs_b["historical_reconciliation"]["operational_disposition"],
        expected
    );
    assert_eq!(
        tr_b["operational_disposition"], expected,
        "strict triage: {tr_b}"
    );
    assert_eq!(
        rd_b["operational_disposition"], expected,
        "strict reads: {rd_b}"
    );
}

#[test]
fn wave5_compact_diagnostics_preserves_hosted_identity_and_api_identity_within_15kib_and_cleans_stale_omission()
 {
    // Use real allowlisted fields (including valid `origin_delivery_windows` and `resources_truncated: true`)
    // sized > 15 KiB so deep compaction (`work_detail_and_api`, `origin_delivery_windows`,
    // `origin_delivery_endpoints`, `hosted_identity`, `extended_details`, and doctor secondary trimming)
    // all execute and can be asserted explicitly.
    let pad = "r".repeat(155);
    let pad_reasons = vec![pad.clone(); 8];
    let closure = json!({
        "state": "not_closed", "status": pad, "reason": pad, "progress": pad,
        "next_action": pad, "evidence": pad, "failure_category": pad,
        "resolution": pad, "retry_floor": pad, "reasons": pad_reasons
    });
    let policy_rev = "a".repeat(64);
    let win_row = |idx: usize, role: &str| {
        json!({
            "index": idx,
            "role": role,
            "requests": 50,
            "successes": 40,
            "failures": 10,
            "failures_by_reason": {"edge_unavailable": 5, "header_timeout": 5},
            "latency_ms_histogram": {"le_250": 20, "le_1000": 20, "le_3000": 10}
        })
    };
    let mut big = json!({
        "healthy": true,
        "checked_at": 1_797_379_000_i64,
        "sampled_at": 1_797_379_000_i64,
        "hosted_identity_verified": false,
        "hosted_identity": {
            "status": "authentication_failed",
            "rejection": "authentication_failed",
            "observed_at": 1_797_378_038_i64,
            "last_verified_at": null,
            "reason": pad
        },
        "authorization": {
            "required": true,
            "source": "explicit_command",
            "dry_run": false,
            "applies_to": "mutation_request"
        },
        "components": {
            "controller": {"state": "ok", "reasons": pad_reasons},
            "database": {"state": "ok", "reasons": pad_reasons},
            "answer": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "judge": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "mine": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "api": {
                "state": "ok",
                "resources_truncated": true,
                "identity": {
                    "state": "unknown",
                    "reasons": ["stale_read_evidence", "extra_reason_2", "extra_reason_3"],
                    "observed_at": 1_797_378_038_i64,
                    "age_seconds": 962,
                    "read_availability": "unknown",
                    "credential_validity": "authentication_failed",
                    "credential_checked_at": 1_797_378_038_i64,
                    "credential_age_seconds": 962
                },
                "lanes": {
                    "answer": {"state": "ok", "reasons": pad_reasons},
                    "judge": {"state": "ok", "reasons": pad_reasons},
                    "mine": {"state": "ok", "reasons": pad_reasons}
                },
                "resources": (0..40).map(|i| json!({
                    "owner": "judge",
                    "purpose": "job",
                    "resource": format!("res-{i}-{}", "z".repeat(120)),
                    "status": 503,
                    "failure_category": "http_5xx",
                    "operation_id": i
                })).collect::<Vec<_>>()
            }
        },
        "lane_controls": {
            "answer": {"paused": false, "authoritative_closure": closure},
            "judge": {"paused": false, "authoritative_closure": closure},
            "mine": {"paused": false, "authoritative_closure": closure}
        },
        "migration": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
        "legacy_observation": null,
        "desired_capabilities": {"answer": pad, "judge": pad, "mine": pad, "reason": pad, "issues": pad_reasons},
        "origin_delivery": {
            "enabled": true,
            "policy_revision": policy_rev,
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 1_797_378_900_i64,
            "preference_until": null,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 2,
            "last_failover_at": 1_797_378_500_i64,
            "logical_requests_attempting_fallback": 10,
            "usable_fallback_completions": 8,
            "origins": [
                {"index": 0, "role": "primary", "last_success_at": 1_797_378_990_i64, "last_endpoint_class": "read", "usable_completions": 30},
                {"index": 1, "role": "fallback", "last_success_at": 1_797_378_600_i64, "last_endpoint_class": "read", "usable_completions": 8}
            ]
        },
        "origin_delivery_windows": {
            "policy_revision": policy_rev,
            "configured_origins": 2,
            "sampled_at": 1_797_379_000_i64,
            "preference_explanation": "primary_preferred",
            "window_15m": {"window_seconds": 900, "origins": [win_row(0, "primary"), win_row(1, "fallback")]},
            "window_1h": {"window_seconds": 3600, "origins": [win_row(0, "primary"), win_row(1, "fallback")]}
        },
        "operational_disposition": {
            "scope": "tracked_operations",
            "in_flight": 0,
            "blocker": 2,
            "auto_wait": 3,
            "retained_risk": 4,
            "unassessed": 0,
            "total": 9
        }
    });
    // Also verify uninitialized `enrich_status` copies top-level `evidence == "local_only"` (W5-10).
    let mut uninit_status = json!({"initialized": false, "checked_at": 1_797_379_000_i64});
    enrich_status(&mut uninit_status, Options::default(), 1_797_379_000);
    assert_eq!(uninit_status["evidence"], "local_only");

    let runtime = json!({
        "revision": "a".repeat(64), "reload_blocked": false,
        "observed_at": 1_797_378_990_i64, "authority_epoch": 17
    });
    big["effective_runtime"] = runtime.clone();
    let mut doctor_copy = big.clone();
    compact_diagnostics(&mut big);
    assert_eq!(big["effective_runtime"], runtime);
    assert_eq!(big.get("legacy_observation"), Some(&Value::Null));
    let compact_bytes = serde_json::to_vec(&big).unwrap().len();
    assert!(
        compact_bytes <= 15 * 1024,
        "compact payload exceeded 15 KiB: {compact_bytes}"
    );
    let omitted = big["presentation"]["omitted_sections"]
        .as_array()
        .expect("omitted_sections");
    assert!(
        omitted.iter().any(|v| v == "work_detail_and_api")
            && omitted.iter().any(|v| v == "origin_delivery_windows")
            && omitted.iter().any(|v| v == "origin_delivery_endpoints")
            && omitted.iter().any(|v| v == "extended_details"),
        "fixture must exercise work_detail_and_api, origin_delivery_windows, origin_delivery_endpoints, and extended_details: {omitted:?}"
    );
    assert_eq!(big["hosted_identity"]["status"], "authentication_failed");
    assert_eq!(big["hosted_identity"]["rejection"], "authentication_failed");
    assert_eq!(big["components"]["api"]["resources_truncated"], true);
    assert_eq!(big["components"]["api"]["identity"]["state"], "unknown");
    let account = &big["components"]["api"]["identity"];
    assert_eq!(account["read_availability"], "unknown");
    assert_eq!(account["credential_validity"], "authentication_failed");
    assert_eq!(account["credential_checked_at"], 1_797_378_038_i64);
    assert_eq!(account["credential_age_seconds"], 962);
    assert_eq!(
        big["components"]["api"]["identity"]["reasons"],
        json!(["stale_read_evidence", "extra_reason_2"])
    );
    assert_eq!(big["components"]["api"]["lanes"]["judge"]["state"], "ok");
    assert_eq!(
        big["operational_disposition"]["scope"],
        "tracked_operations"
    );
    assert_eq!(big["authorization"]["applies_to"], "mutation_request");

    crate::doctor::compact_diagnostics_with_release_advisory(&mut doctor_copy);
    assert_eq!(doctor_copy["effective_runtime"], runtime);
    assert_eq!(doctor_copy.get("legacy_observation"), Some(&Value::Null));
    let doc_bytes = serde_json::to_vec(&doctor_copy).unwrap().len();
    assert!(
        doc_bytes <= 15 * 1024,
        "doctor compact exceeded 15 KiB: {doc_bytes}"
    );
    assert_eq!(
        doctor_copy["hosted_identity"]["status"],
        "authentication_failed"
    );
    assert_eq!(
        doctor_copy["hosted_identity"]["rejection"],
        "authentication_failed"
    );
    assert_eq!(
        doctor_copy["authorization"]["applies_to"],
        "mutation_request"
    );
    assert!(
        doctor_copy["origin_delivery"].get("origins").is_some(),
        "doctor compact must restore origin_delivery.origins: {}",
        doctor_copy["origin_delivery"]
    );
    let doc_omitted = doctor_copy["presentation"]["omitted_sections"]
        .as_array()
        .unwrap();
    assert!(
        !doc_omitted.iter().any(|v| v == "origin_delivery_endpoints"),
        "restored origin_delivery.origins must clear stale origin_delivery_endpoints omission: {doc_omitted:?}"
    );
}
