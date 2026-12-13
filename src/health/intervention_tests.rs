use super::*;

fn fixture() -> Value {
    let (_, _, mut status) = crate::health::tests::fixture();
    status["observations"]["answer"]["answered"] = json!(false);
    status["work"]["answer"]["phase"] = json!("observing");
    status["work"]["judge"]["assessment"]["locally_judgeable"] = json!(true);
    status["work"]["mine"]["phase"] = json!("observing");
    status
}

fn projection(status: &Value) -> (Value, Value) {
    project(status, Options::default(), 10000)
}

fn queued(id: i64, lane: &str) -> Value {
    json!({"operation_id":id,"kind":lane,"state":"queued","binding_revision":1,"next_at":10020,
            "read_key":{"owner":lane,"purpose":"job","resource":format!("{id}:1")},
            "bound_observation":{"owner":lane,"purpose":"job","operation_id":id,"binding_revision":1,
                "status":"waiting","not_before":10020,"floor_kind":"operation_poll"}})
}

fn direct_poll(status: &mut Value, id: i64, at: i64) {
    let work = &mut status["work"]["answer"];
    let projected = queued(id, "answer");
    for key in [
        "read_key",
        "binding_revision",
        "operation_id",
        "bound_observation",
    ] {
        work[key] = projected[key].clone();
    }
    work["bound_observation"]["not_before"] = json!(at);
}

fn block(status: &mut Value, lane: &str, reason: &str, scope: &str, ids: &[i64], required: u64) {
    status["work"][lane]["admission"] = json!({"allowed":false,"reason":reason,
            "scope":scope,"blocker_ids":ids,"required_release":required,"not_before":null});
}

#[test]
fn truncated_blocker_evidence_never_proves_recovery_impossible() {
    let mut status = fixture();
    block(
        &mut status,
        "answer",
        "account_uncertainty",
        "account",
        &[1],
        2,
    );
    status["work"]["answer"]["admission"]["blocker_ids_truncated"] = json!(true);
    status["pending_work"] =
        json!([{"operation_id":1,"kind":"judge","state":"unknown","read_key":null}]);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
}

#[test]
fn truncated_read_history_does_not_hide_a_possible_authentication_block() {
    let mut status = fixture();
    block(
        &mut status,
        "answer",
        "account_uncertainty",
        "account",
        &[1],
        1,
    );
    status["pending_work"] = json!([queued(1, "judge")]);
    status["reads_truncated"] = json!(true);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
    status["work"]["answer"]["next_action"] = json!("read_job");
    status["work"]["answer"]["read_key"] = queued(2, "answer")["read_key"].clone();
    status["work"]["answer"]["binding_revision"] = json!(1);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "reconciliation_evidence_truncated"
    );
}

#[test]
fn release_requirement_and_blocker_membership_come_only_from_store() {
    let mut status = fixture();
    status["pending_work"] = json!([queued(1,"answer"),queued(2,"judge"),
            {"operation_id":3,"kind":"answer","state":"unknown","read_key":null}]);
    block(
        &mut status,
        "answer",
        "lane_unresolved_capacity",
        "lane",
        &[1, 3],
        2,
    );
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "no_automatic_capacity_release"
    );
    status["work"]["answer"]["admission"]["required_release"] = json!(1);
    let recovery = projection(&status).0["answer"]["intervention"].clone();
    assert_eq!(recovery["status"], "automatic_recovery");
    assert_eq!(recovery["evidence"], "local_only_not_a_success_guarantee");
    block(
        &mut status,
        "answer",
        "lane_unresolved_capacity",
        "lane",
        &[2],
        1,
    );
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
}

#[test]
fn strict_account_uncertainty_spans_lanes_without_consuming_their_allowance() {
    let mut status = fixture();
    status["pending_work"] = json!([queued(1, "judge")]);
    status["pending_work"][0]["retry_not_before"] = json!(15000);
    status["pending_work"][0]["bound_observation"]["not_before"] = json!(10090);
    status["pending_work"][0]["bound_observation"]["floor_kind"] = json!("reconciliation_service");
    status["pending_work"][0]["nonblocking_for_fresh_work"] = json!(true);
    block(
        &mut status,
        "answer",
        "account_uncertainty",
        "account",
        &[1],
        1,
    );
    status["work"]["answer"]["admission"]["own_remaining"] = json!(4);
    let (work, root) = projection(&status);
    assert_eq!(
        work["answer"]["intervention"]["status"],
        "automatic_recovery"
    );
    assert_eq!(work["answer"]["admission"]["own_remaining"], 4);
    let next = &work["answer"]["intervention"]["next_observation"];
    assert_eq!(next["owner"], "judge");
    assert_eq!(next["purpose"], "job");
    assert_eq!(next["not_before"], 10090);
    assert_eq!(next["floor_kind"], "reconciliation_service");
    assert_eq!(&root["next_observation"], next);
    status["pending_work"][0]["read_key"] = Value::Null;
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "unbound_uncertainty"
    );
    let (work, _) = projection(&status);
    let next = &work["answer"]["intervention"]["next_observation"];
    assert_eq!(next["status"], "no_safe_binding");
    assert!(next["purpose"].is_null());
}

#[test]
fn earlier_healthy_poll_does_not_borrow_a_different_operations_404() {
    let mut status = fixture();
    status["pending_work"] = json!([queued(1, "judge"), queued(2, "judge")]);
    status["pending_work"][1]["bound_observation"]["not_before"] = json!(10060);
    status["pending_work"][1]["bound_observation"]["http_status"] = json!(404);
    block(
        &mut status,
        "answer",
        "account_uncertainty",
        "account",
        &[1, 2],
        2,
    );
    let (work, root) = projection(&status);
    let answer = &work["answer"]["intervention"];
    assert_eq!(answer["next_observation"]["operation_id"], 1);
    assert_eq!(answer["missing_observation"]["operation_id"], 2);
    assert_eq!(answer["missing_observation"]["not_before"], 10060);
    assert_eq!(root["unattended"], Value::Null);
}

#[test]
fn authentication_and_backoff_are_exact_operation_binding_dependencies() {
    let mut status = fixture();
    status["pending_work"] = json!([queued(1, "answer"), queued(2, "answer")]);
    status["pending_work"][1]["bound_observation"]["not_before"] = json!(10030);
    status["reads"] = json!([
        {"owner":"answer","purpose":"job","resource":"1:1","binding_revision":1,
            "last_failure_at":9999,"status":401,"next_at":12000},
        {"owner":"answer","purpose":"job","resource":"2:1","binding_revision":1,
            "last_success_at":9999,"status":200,"next_at":10030}
    ]);
    block(
        &mut status,
        "answer",
        "lane_unresolved_capacity",
        "lane",
        &[2],
        1,
    );
    let (work, _) = projection(&status);
    assert_eq!(
        work["answer"]["intervention"]["status"],
        "automatic_recovery"
    );
    assert_eq!(work["answer"]["intervention"]["next_at"], 10030);
    block(
        &mut status,
        "answer",
        "lane_unresolved_capacity",
        "lane",
        &[1],
        1,
    );
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "reconciliation_authentication_failed"
    );
    status["reads"][0]["last_failure_at"] = json!(1);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
    status["pending_work"][0]["binding_revision"] = json!(2);
    status["pending_work"][0]["read_key"]["resource"] = json!("1:2");
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "automatic_recovery"
    );
}

#[test]
fn direct_recovery_needs_binding_and_combines_only_its_own_due_time() {
    let mut status = fixture();
    status["work"]["answer"]["phase"] = json!("queued");
    status["work"]["answer"]["next_action"] = json!("read_job");
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
    direct_poll(&mut status, 1, 10100);
    status["reads"] = json!([
        {"owner":"answer","purpose":"job","resource":"2:1","binding_revision":1,
            "last_failure_at":9999,"status":403,"next_at":12000},
        {"owner":"answer","purpose":"job","resource":"1:1","binding_revision":1,
            "last_success_at":9999,"next_at":10100}
    ]);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["next_at"],
        10100
    );
}

#[test]
fn canonical_manual_and_restriction_decisions_are_not_reinterpreted() {
    let mut status = fixture();
    block(
        &mut status,
        "judge",
        "manual_authorization_required",
        "account",
        &[],
        0,
    );
    assert_eq!(
        projection(&status).0["judge"]["intervention"]["next_action"],
        "authorize"
    );
    status["work"]["judge"]["retry"] = json!({"policy_eligible":true,
            "reason":"fresh_evidence_required","next_action":"revalidate_assignment","next_at":10020});
    assert_eq!(
        projection(&status).0["judge"]["intervention"]["next_action"],
        "authorize"
    );
    status["work"]["judge"]["admission"] = json!({"allowed":true,"reason":null});
    assert_eq!(
        projection(&status).0["judge"]["intervention"]["status"],
        "automatic_recovery"
    );
    status["work"]["judge"]["retry"] = Value::Null;
    for reason in [
        "account_uncertainty_grace",
        "shared_server_restriction",
        "retained_legacy_floor",
    ] {
        block(&mut status, "judge", reason, "account", &[], 0);
        assert_eq!(
            projection(&status).0["judge"]["intervention"]["status"],
            "undetermined"
        );
        status["work"]["judge"]["admission"]["not_before"] = json!(10100);
        let (work, _) = projection(&status);
        assert_eq!(work["judge"]["intervention"]["reason"], reason);
        assert_eq!(work["judge"]["intervention"]["next_at"], 10100);
        assert_ne!(work["answer"]["intervention"]["reason"], reason);
    }
}

#[test]
fn diagnostics_wait_for_the_latest_admission_floor_and_report_its_source() {
    let mut status = fixture();
    block(
        &mut status,
        "answer",
        "operation_backoff",
        "operation",
        &[],
        0,
    );
    status["work"]["answer"]["admission"]["not_before"] = json!(10010);
    for (basis, kind) in [
        ("server_retry_after", "server_restriction"),
        ("local_unscoped_429_cooldown", "local_backoff"),
        ("retained_legacy_floor", "retained_floor"),
        ("", "shared_restriction"),
    ] {
        let admission = &mut status["work"]["answer"]["admission"];
        admission["request_restriction_at"] = json!(10020);
        admission["restriction_basis"] = json!(basis);
        let (work, _) = projection(&status);
        let finding = &work["answer"]["intervention"];
        assert_eq!(finding["reason"], "operation_backoff");
        assert_eq!(finding["retry_floor"], kind);
        assert_eq!(finding["next_at"], 10020);
    }
}

#[test]
fn model_uncertainty_budget_and_current_route_errors_remain_separate() {
    let mut status = fixture();
    status["work"]["answer"]["model"] = json!({"state":"model_unknown","budget_used":1,
            "budget_limit":2,"retry_eligible":true,"scope":"current_work","current_route":true});
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "model_retry_eligible"
    );
    status["work"]["answer"]["model"]["budget_used"] = json!(2);
    status["work"]["answer"]["model"]["blocker"] = json!("model_budget_exhausted");
    status["work"]["answer"]["model"]["retry_eligible"] = json!(false);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "model_attempt_budget_exhausted"
    );
    status["work"]["answer"]["model"]["budget_used"] = json!(1);
    status["work"]["answer"]["model"]["blocker"] = json!("model_uncertain_retry_disabled");
    status["work"]["answer"]["model"]["retry_eligible"] = json!(false);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["next_action"],
        "inspect_model_attempts"
    );
    status["work"]["answer"]["model"]["blocker"] = Value::Null;
    status["work"]["answer"]["model"]["retry_eligible"] = Value::Null;
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "undetermined"
    );
    status["work"]["answer"]["model"]["failure_category"] = json!("native_auth_unavailable");
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "model_authentication_failed"
    );
    status["work"]["judge"]["model"] = json!({"scope":"historical_assignment","current_route":false,
            "state":"model_unknown","budget_used":2,"budget_limit":2,"retry_eligible":false});
    assert_ne!(
        projection(&status).0["judge"]["intervention"]["status"],
        "operator_required"
    );
}

#[test]
fn local_workspace_failures_require_host_inspection_not_model_recovery() {
    for code in [
        "native_workspace_unavailable",
        "native_workspace_capacity",
        "native_workspace_permission",
        "native_workspace_failure",
    ] {
        let mut status = fixture();
        status["work"]["answer"]["model"] = json!({
            "state":"prelaunch_failed","retry_eligible":true,
            "scope":"current_work","current_route":true,"current_runtime":true,
            "failure_category":code
        });
        let (work, _) = projection(&status);
        assert_eq!(work["answer"]["intervention"]["reason"], code);
        assert_eq!(
            work["answer"]["intervention"]["status"],
            "operator_required"
        );
        assert_eq!(
            work["answer"]["intervention"]["next_action"],
            "inspect_model_workspace"
        );
        assert!(work["answer"]["intervention"]["next_at"].is_null());
        status["work"]["answer"]["model"]["current_route"] = json!(false);
        assert_eq!(
            projection(&status).0["answer"]["intervention"]["reason"],
            "model_retry_eligible"
        );
        status["work"]["answer"]["model"]["current_route"] = json!(true);
        for (field, value) in [
            ("current_runtime", json!(false)),
            ("scope", json!("historical_assignment")),
            ("state", json!("confirmed")),
        ] {
            let mut changed = status.clone();
            changed["work"]["answer"]["model"][field] = value;
            assert_ne!(
                projection(&changed).0["answer"]["intervention"]["next_action"],
                "inspect_model_workspace"
            );
        }
    }
}

#[test]
fn model_unbounded_retry_uses_canonical_cooldown_and_uncertainty_limits() {
    let mut status = fixture();
    status["work"]["answer"]["model"] = json!({
        "state":"retry_model","budget_used":9000,"budget_limit":"unbounded",
        "retry_eligible":false,"scope":"current_work",
        "blocker":"model_retry_cooldown","next_at":12000
    });
    let work = projection(&status).0;
    assert_eq!(
        work["answer"]["intervention"]["status"],
        "automatic_recovery"
    );
    assert_eq!(work["answer"]["intervention"]["next_at"], 12000);
    status["work"]["answer"]["model"]["next_at"] = Value::Null;
    status["work"]["answer"]["model"]["blocker"] = json!("model_uncertain_replacement_exhausted");
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["status"],
        "operator_required"
    );
}

#[test]
fn model_preparation_permission_does_not_claim_effect_admission() {
    let mut status = fixture();
    block(
        &mut status,
        "answer",
        "account_uncertainty",
        "account",
        &[1],
        1,
    );
    status["pending_work"] =
        json!([{"operation_id":1,"kind":"judge","state":"unknown","read_key":null}]);
    status["work"]["answer"]["model"] = json!({"state":"model_unknown","operation_id":7,"budget_used":1,
            "budget_limit":2,"retry_eligible":true,"scope":"current_work"});
    let (work, root) = projection(&status);
    let answer = &work["answer"];
    assert_eq!(answer["intervention"]["next_action"], "inspect_operations");
    assert_eq!(answer["intervention"]["independent_preparation"], 7);
    assert_eq!(answer["admission"]["allowed"], false);
    assert_ne!(root["unattended"], true);
    status["effective_runtime"]["policy"]["capabilities"]["answer"]["preparation"]["while_blocked"] =
        json!(false);
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["reason"],
        "unbound_uncertainty"
    );
}

#[test]
fn uncertain_identity_needs_real_read_or_scheduled_work_not_a_success_promise() {
    let mut status = fixture();
    status["hosted_identity"]["status"] = json!("unavailable");
    assert_eq!(projection(&status).1["unattended"], Value::Null);
    status["reads"] = json!([{"owner":"account","purpose":"identity","resource":"identity",
            "last_failure_at":9999,"failure_category":"timeout","next_at":10030}]);
    let (work, _) = projection(&status);
    assert_eq!(
        work["answer"]["intervention"]["next_observation"]["owner"],
        "account"
    );
    assert_eq!(
        work["answer"]["intervention"]["next_observation"]["purpose"],
        "identity"
    );
    assert!(work["answer"]["intervention"]["next_observation"]["operation_id"].is_null());
    assert_eq!(
        projection(&status).0["answer"]["intervention"]["next_at"],
        10030
    );
    status["hosted_identity"]["rejection"] = json!("authentication_failed");
    assert_eq!(projection(&status).1["unattended"], false);
    status["hosted_identity"]["rejection"] = Value::Null;
    status["reads"][0]["state"] = json!("in_flight");
    status["reads"][0]["started_at"] = json!(1);
    assert_eq!(projection(&status).1["status"], "undetermined");
}

#[test]
fn off_pause_and_stale_controller_preserve_recovery_diagnostics_without_permission() {
    let mut status = fixture();
    status["paused"] = json!(true);
    status["effective_runtime"]["policy"]["capabilities"]["judge"]["mode"] = json!("read_only");
    status["effective_runtime"]["policy"]["capabilities"]["mine"]["mode"] = json!("off");
    let (work, root) = projection(&status);
    assert_eq!(work["answer"]["intervention"]["next_action"], "resume");
    assert_eq!(work["judge"]["intervention"]["status"], "none_required");
    assert_eq!(work["mine"]["intervention"]["status"], "none_required");
    assert_eq!(root["unattended"], false);
    status["paused"] = json!(false);
    for observed in [json!(1), json!(10001), Value::Null] {
        status["effective_runtime"]["observed_at"] = observed;
        assert_eq!(projection(&status).1["unattended"], Value::Null);
    }
}

#[test]
fn valid_binding_without_a_read_keeps_its_first_poll() {
    let mut status = fixture();
    status["work"]["answer"]["phase"] = json!("queued");
    status["work"]["answer"]["next_action"] = json!("read_job");
    direct_poll(&mut status, 9, 10020);
    status["reads"] = json!([]);
    let intervention = projection(&status).0["answer"]["intervention"].clone();
    assert_eq!(intervention["status"], "automatic_recovery");
    assert_eq!(intervention["reason"], "bound_reconciliation_pending");
    assert_eq!(intervention["bound_missing"], true);
    assert_eq!(intervention["next_observation"]["not_before"], 10020);
}

#[test]
fn bound_job_404_polls_without_promising_resolution() {
    let mut status = fixture();
    status["work"]["answer"]["phase"] = json!("queued");
    status["work"]["answer"]["next_action"] = json!("read_job");
    direct_poll(&mut status, 1, 10070);
    status["reads"] = json!([
        {"owner":"answer","purpose":"job","resource":"1:1","binding_revision":1,
            "last_failure_at":9999,"status":404,"failure_category":"not_found",
            "next_at":10070,"local_next_at":10020,"server_not_before":10040,
            "retained_conservative_floor":10050,"shared_local_not_before":10060,
            "shared_server_not_before":10070,"shared_not_before":10070}
    ]);
    let intervention = projection(&status).0["answer"]["intervention"].clone();
    assert_eq!(intervention["status"], "automatic_recovery");
    assert_eq!(intervention["reason"], "bound_reconciliation_pending");
    assert_eq!(intervention["resolution"], "polling_not_guaranteed");
    assert_eq!(intervention["bound_missing"], false);
    assert_eq!(intervention["bound_read_status"], 404);
    assert_eq!(intervention["bound_read_category"], "not_found");
    assert_eq!(intervention["server_floor_at"], 10070);
    assert_eq!(intervention["local_retry_at"], 10060);
    assert_eq!(intervention["retained_floor_at"], 10050);
    assert_eq!(intervention["next_at"], 10070);
}

#[test]
fn expired_retry_floor_is_stale_evidence_not_a_wait() {
    let mut status = fixture();
    block(
        &mut status,
        "answer",
        "shared_server_restriction",
        "account",
        &[],
        0,
    );
    status["work"]["answer"]["admission"]["not_before"] = json!(9000);
    let intervention = projection(&status).0["answer"]["intervention"].clone();
    assert_eq!(intervention["status"], "undetermined");
    assert_eq!(intervention["reason"], "retry_deadline_unavailable");
    assert!(intervention["retry_floor"].is_null());
    assert!(intervention["next_at"].is_null());
}

#[test]
fn release_path_names_the_store_blockers_it_counts() {
    let mut status = fixture();
    status["pending_work"] = json!([queued(1, "answer")]);
    status["reads"] = json!([
        {"owner":"answer","purpose":"job","resource":"1:1","binding_revision":1,
            "last_failure_at":9999,"status":404,"next_at":10030}
    ]);
    block(
        &mut status,
        "answer",
        "lane_unresolved_capacity",
        "lane",
        &[1],
        1,
    );
    let intervention = projection(&status).0["answer"]["intervention"].clone();
    assert_eq!(intervention["status"], "automatic_recovery");
    assert_eq!(intervention["resolution"], "polling_not_guaranteed");
    assert_eq!(intervention["blocker_ids"], json!([1]));
    assert_eq!(intervention["required_release"], 1);
    assert_eq!(intervention["release_scope"], "lane");
    assert_eq!(intervention["release_truncated"], Value::Null);
}
