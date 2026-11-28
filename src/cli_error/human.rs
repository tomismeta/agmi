//! Sanitized human-readable terminal rendering for CLI commands and errors.
use super::{inspection_gate, render_argv, token_lane};
use serde_json::{Value, json};
use std::borrow::Cow;

pub(crate) fn human(kind: &str, data: &Value) {
    match kind {
        "health" | "doctor" => {
            print_diagnostic_verdict(kind, data);
            print_core_row(data);
            for lane in agmi::capability::LaneId::NAMES {
                print_lane_row(data, lane);
            }
            print_unrepresented_issues(data);
            print_risk_caveat(data);
            print_release_notice(data);
            if kind == "doctor" {
                print_doctor_repairs(data);
            }
            print_next(data);
        }
        "init" => println!(
            "Identity verified for {}. Configuration {}; all lanes remain read-only and the journal is not initialized.",
            data["account"].as_str().unwrap_or("the requested account"),
            if data["dry_run"] == true {
                "not written (dry run)"
            } else {
                "created"
            }
        ),
        "status" => {
            println!(
                "Local status: initialized={} paused={} (local evidence only)",
                fmt_json(&data["initialized"]),
                fmt_json(&data["paused"])
            );
            println!(
                "Operational: {} (default diagnostic thresholds; state filesystem not assessed).",
                data["operational"]["status"].as_str().unwrap_or("unknown")
            );
            print_core_row(data);
            for lane in agmi::capability::LaneId::NAMES {
                print_lane_row(data, lane);
            }
            print_unrepresented_issues(data);
            print_risk_caveat(data);
            print_release_notice(data);
            print_next(data);
        }
        "update" => {
            if data["release_advisory"].is_object() {
                print_release_notice(data);
                println!(
                    "No activation or repair performed. Installability and readiness: not assessed."
                );
                print_actions(&data["next_actions"]);
                return;
            }
            println!(
                "Update: {} ({})",
                data["update"]["status"].as_str().unwrap_or("unknown"),
                data["update"]["reason"]
                    .as_str()
                    .unwrap_or("no_reason_reported")
            );
            for (key, label) in [("current", "Installed"), ("published", "Published stable")] {
                let identity = &data["update"][key];
                if identity.is_object() {
                    println!(
                        "{label}: {} / {} / {} ({})",
                        identity["version"].as_str().unwrap_or("unknown"),
                        identity["commit"].as_str().unwrap_or("unknown"),
                        identity["source_dirty"].as_str().unwrap_or("unknown"),
                        identity["target"].as_str().unwrap_or("unknown")
                    );
                }
            }
            if let Some(note) = data["repair"]["evidence_limit"].as_str() {
                println!("Repair evidence: {note}");
            }
            println!(
                "Repair: {}",
                data["repair"]["status"].as_str().unwrap_or("not_requested")
            );
            if let Some(reason) = data["repair"]["reason"].as_str() {
                println!("Repair reason: {reason}");
            }
            if let Some(status) = data["update"]["doctor_status"].as_str() {
                println!(
                    "Doctor: {status}; observed release: {}",
                    data["update"]["doctor_release"]
                        .as_str()
                        .unwrap_or("unknown")
                );
            }
            if let Some(evidence) = data.get("installation") {
                println!(
                    "Activation: {}; service: {}; failure: {}",
                    evidence["activation"], evidence["service"], evidence["failure_code"]
                );
            }
            if data["update"]["check"] == true || data["update"]["dry_run"] == true {
                println!("No activation or repair performed.");
            }
            if data["readiness"].is_object() {
                print_intervention(&data["readiness"]);
                print_actions(&data["readiness"]["next_actions"]);
            } else {
                println!("Readiness: not assessed.");
            }
            println!(
                "Update success is separate from readiness; retained uncertainty and upstream waits are not erased."
            );
        }
        "epoch" => {
            println!(
                "Epoch evidence: work={} close={} (selected local page)",
                fmt_json(&data["work_epoch"]),
                fmt_json(&data["close_epoch"])
            );
            let summary = &data["summary"];
            println!(
                "Answers: graded={} passed={} failed={} expired={} pending_as_of_close={} unknown={}",
                fmt_json(&summary["graded"]),
                fmt_json(&summary["passed"]),
                fmt_json(&summary["failed"]),
                fmt_json(&summary["expired"]),
                fmt_json(&summary["pending_as_of_close"]),
                fmt_json(&summary["unknown_answer_outcomes"])
            );
            let reward = &data["account_close_reward"];
            print!(
                "Account close reward: {}",
                reward["status"].as_str().unwrap_or("unknown")
            );
            if let Some(amount) = reward["amount"].as_str() {
                print!(" {amount} (node-reported; ledger not independently verified)");
            }
            println!();
            if let Some(complete) = data["refresh_ok"].as_bool() {
                println!(
                    "Refresh: {}",
                    if complete {
                        "complete"
                    } else {
                        "incomplete; inspect --json source errors"
                    }
                );
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&data["rows"]).expect("epoch rows serialize")
            );
            println!("Absence remains unknown; reports never authorize replay.");
        }
        "install" | "service" => {
            let evidence = data.get("installation").unwrap_or(data);
            println!(
                "{kind}: stage={}, activation={}, service={}",
                evidence["stage"], evidence["activation"], evidence["service"]
            );
            if data["dry_run"] == true {
                println!("Dry run: no installer changes.");
            }
            if data["manager"].is_object() {
                for (label, field) in [
                    ("Controller", "controller"),
                    ("Last health probe", "health_probe"),
                    ("Health timer", "health_timer"),
                ] {
                    let unit = &data["manager"][field];
                    print!(
                        "{label}: {}/{}",
                        unit["active"].as_str().unwrap_or("unavailable"),
                        unit["substate"].as_str().unwrap_or("unavailable")
                    );
                    if let Some(pid) = unit["pid"].as_u64() {
                        print!("; PID {pid}");
                    }
                    if let Some(result) = unit["result"].as_str() {
                        print!("; result {result}");
                    }
                    if let Some(code) = unit["exit_code"].as_i64() {
                        print!("; exit {code}");
                    }
                    if let Some(error) = unit["error"].as_str() {
                        print!("; {error}");
                    }
                    println!();
                }
            } else if kind == "service"
                && data["plan"]["arguments"][1] == "status"
                && let Some(output) = data["output"].as_str()
            {
                print!("{output}");
            }
        }
        "run" => println!(
            "Run ended ({}). This does not attest participation; inspect status.",
            data["run_mode"].as_str().unwrap_or("unknown")
        ),
        "lane_show" | "lane_pause" | "lane_resume" => print_lane_control(data),
        "pause" => println!(
            "Participation paused; dispatched requests and server auto-mining are not retracted."
        ),
        "resume" => println!(
            "Configured capabilities authorized; resume does not start a controller or change capability modes."
        ),
        _ => println!(
            "{}",
            serde_json::to_string_pretty(data).expect("JSON serializes")
        ),
    }
    if !matches!(kind, "health" | "doctor" | "status") {
        print_actions(&data["next_actions"]);
    }
}

fn print_release_notice(data: &Value) {
    let notice = &data["release_advisory"];
    if !notice.is_object() {
        return;
    }
    let availability = notice["availability"].as_str().unwrap_or("unknown");
    let freshness = notice["freshness"].as_str().unwrap_or("unavailable");
    print!("Release: {availability}; evidence={freshness}");
    if let Some(reason) = notice["reason"].as_str() {
        print!("; reason={reason}");
    }
    if let Some(version) = notice["latest_version"].as_str() {
        print!("; latest_recorded={version}");
    }
    if let Some(checked_at) = notice["checked_at"].as_i64() {
        print!("; checked_at={checked_at}");
    }
    match notice["next_action"]["kind"].as_str() {
        Some("update") if availability == "available" && freshness == "fresh" => {
            print!("; agmi update");
        }
        Some("inspect_service") => print!("; inspect service with agmi service status"),
        Some("use_install_owner") => print!("; use installation owner"),
        Some("check") => print!("; agmi update --check"),
        Some("unavailable") => print!("; release action unavailable"),
        _ => {}
    }
    if notice["background"]["enabled"] == false {
        print!("; automatic checks disabled");
    }
    println!();
}

fn fmt_json(value: &Value) -> Cow<'_, str> {
    match value {
        Value::Bool(true) => Cow::Borrowed("true"),
        Value::Bool(false) => Cow::Borrowed("false"),
        Value::Number(number) => Cow::Owned(number.to_string()),
        Value::String(text) => Cow::Borrowed(text),
        _ => Cow::Borrowed("unknown"),
    }
}

fn unattended_label(value: &Value) -> &'static str {
    match value {
        Value::Bool(true) => "yes",
        Value::Bool(false) => "no",
        _ => "unknown",
    }
}

fn lane_mode_human<'a>(data: &'a Value, lane: &str) -> &'a str {
    data["effective_capabilities"][lane]["mode"]
        .as_str()
        .or_else(|| data["effective_runtime"]["policy"]["capabilities"][lane]["mode"].as_str())
        .or_else(|| data["components"][lane]["mode"].as_str())
        .unwrap_or("unknown")
}

fn join_reasons(component: &Value) -> String {
    let reasons: Vec<&str> = component["reasons"]
        .as_array()
        .map(|rows| rows.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if reasons.is_empty() {
        "unspecified".to_owned()
    } else {
        reasons.join(",")
    }
}

fn print_diagnostic_verdict(kind: &str, data: &Value) {
    if kind == "doctor" {
        let outcome = data["repair_outcome"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if data["repair_requested"] == false {
                    "not_requested".to_owned()
                } else {
                    "unknown".to_owned()
                }
            });
        println!(
            "Doctor: local assessment (local evidence only); unattended={}; repair_outcome={outcome}",
            unattended_label(&data["intervention"]["unattended"])
        );
        return;
    }
    let verdict = match &data["healthy"] {
        Value::Bool(true) => "healthy",
        Value::Bool(false) => "attention required",
        _ => "unknown evidence",
    };
    if data["expect_participation"] == false {
        println!(
            "Health: {verdict} (local evidence only; expect_participation=false opt-out, not unattended participation)"
        );
    } else {
        println!("Health: {verdict} (local evidence only)");
    }
    println!(
        "Operational: {}",
        data["operational"]["status"].as_str().unwrap_or("unknown")
    );
}

fn retry_floor_label(detail: &Value) -> Option<&'static str> {
    floor_label(detail["retry_floor"].as_str()?)
}

fn floor_label(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "server_restriction" => "server retry restriction",
        "shared_restriction" => "shared retry restriction (source unknown)",
        "local_backoff" => "local retry backoff",
        "retained_floor" => "retained retry restriction",
        "operation_minimum" => "operation retry minimum",
        "participation_grace" => "participation grace period",
        "historical_missing_binding" => "historical job polling cadence",
        "operation_poll" => "operation polling schedule",
        "reconciliation_service" => "reconciliation service cadence",
        _ => return None,
    })
}

fn intervention_reason(detail: &Value) -> &str {
    let reason = detail["reason"].as_str().unwrap_or("evidence_unavailable");
    if reason == "shared_server_restriction" {
        retry_floor_label(detail).unwrap_or("shared retry restriction (source unknown)")
    } else {
        reason
    }
}

fn print_core_row(data: &Value) {
    let component = &data["components"]["controller"];
    let root = &data["intervention"];
    if let Some(state) = component["state"].as_str() {
        print!("Core: {state}");
        if state != "ok" {
            print!(" ({})", join_reasons(component));
        }
    } else {
        print!("Core: ready={}", fmt_json(&root["controller"]["ready"]));
    }
    let controller = &root["controller"];
    if let Some(reason) = controller["reason"].as_str() {
        println!(
            "; {} ({reason}); {}/{}/{}",
            intervention_label(&controller["status"]),
            controller["owner"].as_str().unwrap_or("unknown"),
            controller["run_mode"].as_str().unwrap_or("unknown"),
            controller["state"].as_str().unwrap_or("unknown")
        );
    } else {
        println!();
    }
    if let Some(gate) = inspection_gate(data) {
        println!("Shared prerequisite: {gate}; lane recovery paths remain conditional.");
    }
}

fn print_lane_row(data: &Value, lane: &str) {
    let work = &data["work"][lane];
    let intervention = &work["intervention"];
    let component = &data["components"][lane];
    let state = component["state"].as_str();
    print!(
        "- {lane}: {}; {}; {}",
        lane_mode_human(data, lane),
        work["progress"].as_str().unwrap_or("unknown"),
        intervention_label(&intervention["status"])
    );
    if intervention["status"] != "none_required" {
        print!(" ({})", intervention_reason(intervention));
    }
    if let Some(state) = state {
        print!("; {state}");
        if !matches!(state, "ok" | "disabled") {
            print!(" ({})", join_reasons(component));
            if let Some(age) = component["age_seconds"].as_u64() {
                print!("; age={age}s");
            }
        }
    }
    let admission = work["admission"]["state"].as_str().unwrap_or("unknown");
    print!("; local admission={admission}");
    let continuation = &work["continuation"];
    if let Some(state) = continuation["state"].as_str() {
        print!("; continuation={state}");
        if let Some(target) = continuation["target"]
            .as_str()
            .filter(|target| *target != "none")
        {
            print!(" ({target})");
        }
    }
    let assessment = &work["assessment"];
    if assessment["completeness"] == "complete"
        && intervention["observation_fresh"] == true
        && let (Some(total), Some(eligible)) = (
            assessment["observed_opportunities"].as_u64(),
            assessment["eligible_candidates"].as_u64(),
        )
    {
        print!("; {eligible}/{total} candidates");
        if let Some(caps) = assessment["exclusions"]["model_budget_exhausted"].as_u64() {
            print!(", {caps} attempt caps");
        }
    }
    let primary = &intervention["next_observation"];
    let background = &work["background_recovery"];
    let historical_missing = background
        .get("missing_observation")
        .or_else(|| background.get("next_observation"))
        .filter(|row| row["http_status"] == 404);
    let (observation, label) = if primary.is_null()
        && let Some(missing) = historical_missing
    {
        (missing, "background observation")
    } else {
        (primary, "next observation")
    };
    if let (
        Some(owner @ ("account" | "answer" | "judge" | "mine")),
        Some(purpose @ ("identity" | "job" | "receipt")),
    ) = (
        observation["owner"].as_str(),
        observation["purpose"].as_str(),
    ) {
        print!("; {label}: {owner}/{purpose}");
        if let Some(id) = observation["operation_id"].as_i64() {
            print!(" for local operation #{id}");
        }
        if let Some(at) = observation["not_before"].as_i64() {
            print!(" not before {at}");
            if let Some(label) = observation["floor_kind"].as_str().and_then(floor_label) {
                print!(" ({label})");
            }
        } else if observation["status"] == "in_flight" {
            print!(" (in flight)");
        } else if observation["status"] == "eligible" {
            print!(" (eligible; poll time not guaranteed)");
        } else {
            print!(" (timing not established)");
        }
        if observation["http_status"] == 404 {
            print!("; HTTP 404, outcome unknown");
            if observation["historical_cadence_qualified"] == true {
                print!("; historical polling eligible");
            }
            match observation["scope"].as_str() {
                Some("current") => print!("; current dependency"),
                Some("background") => print!("; background recovery"),
                _ => {}
            }
        }
    } else if observation["status"] == "no_safe_binding" {
        print!("; no safe reconciliation read");
    } else if observation["status"] == "truncated" {
        print!("; reconciliation read evidence incomplete");
    } else if intervention["status"] == "automatic_recovery"
        && let Some(at) = intervention["next_at"].as_i64()
    {
        print!("; next_at={at}");
    }
    let missing = work
        .get("required_missing_observation")
        .or_else(|| intervention.get("missing_observation"));
    if let Some(missing) = missing
        && observation["operation_id"] != missing["operation_id"]
        && let Some(id) = missing["operation_id"].as_i64()
    {
        print!("; required read for local operation #{id} returned HTTP 404; outcome unknown");
    }
    if intervention["reason"] != "shared_server_restriction"
        && let Some(label) = retry_floor_label(intervention)
    {
        print!("; {label}");
    }
    for (field, label) in [
        ("server_floor_at", "server floor"),
        ("local_retry_at", "local retry"),
        ("retained_floor_at", "retained floor"),
        (
            "unattributed_shared_floor_at",
            "shared floor (source unknown)",
        ),
    ] {
        if let Some(at) = intervention[field].as_i64() {
            print!("; {label}={at}");
        }
    }
    if intervention["resolution"] == "polling_not_guaranteed" && observation["http_status"] != 404 {
        print!("; at least one bound read returned 404");
        if intervention["status"] == "automatic_recovery"
            && matches!(
                intervention["next_action"].as_str(),
                Some("read_job" | "read_receipt" | "await_reconciliation")
            )
        {
            print!("; polling continues, outcome unknown");
        } else {
            print!("; outcome unknown");
        }
    }
    if let Some(ids) = intervention["blocker_ids"]
        .as_array()
        .filter(|ids| !ids.is_empty())
    {
        print!("; blocking local operations:");
        for id in ids.iter().filter_map(Value::as_i64) {
            print!(" #{id}");
        }
        if intervention["release_truncated"] == true {
            print!(" (list incomplete)");
        }
    } else if intervention["release_truncated"] == true {
        print!("; blocking operation IDs omitted; use --verbose");
    }
    let model = &work["model"];
    if model["current_route"] == true {
        match model["failure_category"].as_str() {
            Some("artifact_grade_invalid") => {
                print!("; completed inference returned an invalid grade");
                if let Some(detail) = model["grade_failure"].as_str() {
                    print!(" ({detail})");
                }
            }
            Some("native_stream_failed") => {
                print!("; native stream failed, execution outcome unknown")
            }
            _ => {}
        }
    }
    println!();
}

fn print_unrepresented_issues(data: &Value) {
    let mut printed = false;
    for code in data["issues"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let represented = data["intervention"]["reason"] == code
            || ["controller", "answer", "judge", "mine"]
                .into_iter()
                .any(|name| {
                    let component = &data["components"][name];
                    let shown = component["state"].as_str().is_some_and(|state| {
                        state != "ok" && (name == "controller" || state != "disabled")
                    });
                    (shown
                        && component["reasons"]
                            .as_array()
                            .is_some_and(|reasons| reasons.iter().any(|reason| reason == code)))
                        || (name != "controller"
                            && data["work"][name]["intervention"]["status"] != "none_required"
                            && data["work"][name]["intervention"]["reason"] == code)
                });
        if !represented {
            if !printed {
                print!("Issues:");
                printed = true;
            }
            print!(" {code}");
        }
    }
    if printed {
        println!();
    }
}

fn print_risk_caveat(data: &Value) {
    let effects = data
        .pointer("/risk/unresolved_effects")
        .or_else(|| data.pointer("/participation/unresolved_count"))
        .and_then(Value::as_u64);
    let models = data
        .pointer("/risk/unresolved_model_attempts")
        .and_then(Value::as_u64)
        .or_else(|| {
            data["operations"]
                .as_array()?
                .iter()
                .try_fold(0_u64, |total, row| {
                    if matches!(
                        row["state"].as_str(),
                        Some("model_unknown" | "superseded_model_unknown")
                    ) {
                        Some(total.saturating_add(row["count"].as_u64()?))
                    } else {
                        Some(total)
                    }
                })
        });
    for (label, count) in [
        ("unresolved effects", effects),
        ("unresolved model attempts", models),
    ] {
        match count {
            Some(0) => {}
            Some(count) => println!("Risk: {label}={count} (retained uncertainty)."),
            None => println!("Risk: {label}=unknown."),
        }
    }
    if let Some(count) = data["participation"]["risk_admissions"].as_u64()
        && count > 0
    {
        println!("Risk admissions: {count} (retained history).");
    }
    if let Some(count) = data["risk"]["background_remote_work"].as_u64()
        && count > 0
    {
        println!(
            "Background follow-up: {count} remote operations; retained risk, not current participation blockers."
        );
    }
    if data["healthy"] == true && data["attention_required"] == true {
        println!(
            "Operationally healthy; retained risk or warnings still require attention, not replay."
        );
    }
    let mut first = true;
    for lane in agmi::capability::LaneId::ALL {
        let nonblocking = data["participation"]["lanes"][lane.as_str()]["retained_uncertainty_nonblocking"]
            == true
            || data["risk"]["retained_uncertainty_nonblocking_lanes"]
                .as_array()
                .is_some_and(|lanes| {
                    lanes
                        .iter()
                        .any(|value| value.as_str() == Some(lane.as_str()))
                });
        if nonblocking {
            if first {
                print!("Risk policy: retained uncertainty does not block distinct fresh work in");
                first = false;
            }
            print!(" {}", lane.as_str());
        }
    }
    if !first {
        println!("; same-work replay remains fenced.");
    }
    if let Some(warnings) = data["warnings"].as_array()
        && !warnings.is_empty()
    {
        print!("Warnings:");
        for warning in warnings.iter().filter_map(Value::as_str) {
            print!(" {warning}");
        }
        println!();
    }
    if data["components"]["api"]["resources_truncated"] == true || data["reads_truncated"] == true {
        println!("Coverage: recorded reads truncated; this view is not exhaustive.");
    }
    println!("Local evidence and recorded reads are not live probes, permits or settlement.");
}

fn print_doctor_repairs(data: &Value) {
    let repairs = &data["repairs"];
    let count = |key: &str| {
        repairs["counts"][key]
            .as_u64()
            .map_or("unknown".to_owned(), |total| total.to_string())
    };
    println!(
        "Repairs: requested={}; eligible={}, ineligible={}, applied={}, skipped={}",
        fmt_json(&data["repair_requested"]),
        count("eligible"),
        count("ineligible"),
        count("applied"),
        count("skipped")
    );
    if !repairs["failure"].is_null() {
        println!("Repair failure: {}", fmt_json(&repairs["failure"]));
    }
    let restoration = &repairs["restoration"];
    if restoration.is_object() {
        let runtime = restoration["runtime"].as_str().unwrap_or("unknown");
        let manager = restoration["manager_action"].as_str().unwrap_or("unknown");
        let verified = match &restoration["verified"] {
            Value::Bool(true) => "verified",
            Value::Bool(false) => "unverified",
            _ => "verification unknown",
        };
        println!("Restoration: runtime={runtime} manager={manager}; {verified}");
        if runtime == "restored"
            && restoration["verified"] == true
            && data["intervention"]["controller"]["ready"] != true
        {
            println!(
                "Fresh controller observation is still pending; applied repairs never imply participation."
            );
        }
    }
    let mut seen = Vec::<&str>::new();
    for key in ["eligible", "ineligible", "applied", "skipped"] {
        for row in repairs[key].as_array().into_iter().flatten() {
            if row["classification"] == "legacy_429_policy_refusal"
                && !seen.contains(&"legacy_429_policy_refusal")
            {
                println!(
                    "  {key}: legacy 429 policy refusal; original response body was not retained"
                );
                seen.push("legacy_429_policy_refusal");
            }
            for field in ["classification", "reason", "evidence_limit"] {
                if let Some(value) = row[field].as_str()
                    && value != "eligible"
                    && !seen.contains(&value)
                {
                    println!("  {key}: {value}");
                    seen.push(value);
                }
            }
        }
    }
    if repairs["skipped"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
        || repairs["ineligible"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    {
        println!("Skipped and ineligible outcomes remain unresolved evidence.");
    }
    println!(
        "Repair counts are local outcomes, not proof of current participation or remote success. Identity normalization retains uncertainty; it does not verify identity or repair credentials."
    );
}

fn print_next(data: &Value) {
    let mut combined: Vec<Value> = Vec::new();
    let mut push_unique = |step: &Value| {
        let step = sanitized_step(step);
        if !combined.contains(&step) {
            combined.push(step);
        }
    };
    for step in data["next_actions"].as_array().into_iter().flatten() {
        push_unique(step);
    }
    for lane in agmi::capability::LaneId::NAMES {
        for step in data["work"][lane]["next_actions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            push_unique(step);
        }
    }
    if combined.is_empty() {
        return;
    }
    println!("Next:");
    print_actions(&json!(combined));
}

/// Sanitized human rendering for parser and execution errors: reason, field
/// detail and numbered shell-quoted commands. JSON envelopes keep full detail.
pub(crate) fn human_error(error: &Value) {
    eprintln!(
        "agmi: {} [{}]",
        error["message"].as_str().unwrap_or("Operation failed"),
        error["code"].as_str().unwrap_or("operation_failed")
    );
    for (key, label) in [
        ("reason", "Reason"),
        ("failure_code", "Failure"),
        ("stage", "Stage"),
        ("activation", "Activation"),
        ("service", "Service"),
    ] {
        if let Some(value) = error["details"][key].as_str() {
            eprintln!("{label}: {value}");
        }
    }
    if let (Some(flag), Some(field), Some(current)) = (
        error["details"]["flag"].as_str(),
        error["details"]["revision_field"].as_str(),
        error["details"]["current_revision"].as_str(),
    ) {
        eprintln!("Current {field} for {flag}: {current}");
    }
    if let Some(status) = error["details"]["http_status"].as_u64() {
        eprintln!("HTTP status: {status}");
    }
    if let Some(seconds) = error["details"]["retry_after_seconds"].as_u64() {
        eprintln!("Retry after: {seconds}s");
    }
    if let Some(seconds) = error["details"]["local_cooldown_seconds"].as_u64() {
        eprintln!("Local cooldown: {seconds}s (not a server Retry-After)");
    }
    if let Some(recovery) = error["details"]["bootstrap_recovery"].as_object() {
        eprintln!(
            "Unit recovery: definitions={}, manager_reload={}",
            fmt_json(recovery.get("definitions_restored").unwrap_or(&Value::Null)),
            fmt_json(
                recovery
                    .get("manager_reload_succeeded")
                    .unwrap_or(&Value::Null)
            )
        );
    }
    let fields: Vec<&str> = error["details"]["fields"]
        .as_array()
        .map(|rows| rows.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !fields.is_empty() {
        eprintln!("Fields: {}", fields.join(", "));
    }
    let missing: Vec<&str> = error["details"]["missing_fields"]
        .as_array()
        .map(|rows| rows.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !missing.is_empty() && missing != fields {
        eprintln!("Missing: {}", missing.join(", "));
    }
    eprintln!("Next:");
    let mut seen: Vec<String> = Vec::new();
    let mut index = 0;
    for step in error["next_actions"].as_array().into_iter().flatten() {
        let step = sanitized_step(step);
        let description = match step["kind"].as_str() {
            Some("command") => render_argv(&step["argv"]),
            _ => step["message"]
                .as_str()
                .unwrap_or("Inspect local evidence")
                .to_owned(),
        };
        if seen.contains(&description) {
            continue;
        }
        seen.push(description.clone());
        index += 1;
        eprintln!(
            "{index}. {description}{}",
            if step["authorization_required"] == true {
                " [explicit authorization required]"
            } else {
                ""
            }
        );
    }
}

fn print_lane_control(control: &Value) {
    let desired = &control["desired"];
    println!(
        "Lane {}: desired paused={}, control revision={}, token={}",
        desired["lane_id"].as_str().unwrap_or("unknown"),
        desired["paused"],
        desired["control_revision"],
        desired["control_token"].as_str().unwrap_or("unavailable")
    );
    println!(
        "  Journal closure: {} {}; runtime observed admission: {} ({}, source={})",
        control["authoritative_closure"]["state"]
            .as_str()
            .unwrap_or("unknown"),
        control["authoritative_closure"]["reasons"],
        control["observed_admission"]["state"]
            .as_str()
            .unwrap_or("unknown"),
        control["observed_admission"]["freshness"]
            .as_str()
            .unwrap_or("unobserved"),
        control["observed_admission"]["source"]
            .as_str()
            .unwrap_or("none")
    );
    println!(
        "  Observation: at={}, valid_until={}, control_revision={}, accepted_config_revision={}",
        control["observed_admission"]["observed_at"],
        control["observed_admission"]["valid_until"],
        control["observed_admission"]["observed_control_revision"],
        control["observed_admission"]["accepted_config_revision"]
    );
    if control["fence_ack"].is_object() {
        println!(
            "  Local admission fence: acknowledged={}, changed={}, committed_at={}",
            control["fence_ack"]["acknowledged"],
            control["fence_ack"]["changed"],
            control["fence_ack"]["committed_at"]
        );
    }
    println!(
        "  Dispatch uncertainty: unsettled intent={}, ids={}, ids_truncated={}, unresolved sent={}",
        control["dispatch_uncertainty"]["dispatch_intent_unsettled_count"],
        control["dispatch_uncertainty"]["dispatch_intent_unsettled_ids"],
        control["dispatch_uncertainty"]["ids_truncated"],
        control["dispatch_uncertainty"]["unresolved_sent_count"]
    );
    println!(
        "  not_closed is not open; observations are not permits. A fence does not cancel or settle earlier work."
    );
}

fn print_intervention(data: &Value) {
    let root = &data["intervention"];
    println!(
        "Intervention: {}; unattended={}; controller_ready={}",
        intervention_label(&root["status"]),
        root["unattended"],
        root["controller"]["ready"]
    );
    for name in ["answer", "judge", "mine"] {
        let work = &data["work"][name];
        let intervention = &work["intervention"];
        println!(
            "- {name}: {}; {} ({})",
            work["progress"].as_str().unwrap_or("unknown"),
            intervention_label(&intervention["status"]),
            intervention["reason"]
                .as_str()
                .unwrap_or("evidence_unavailable")
        );
        println!(
            "  Evidence: controller_fresh={}, observation_fresh={}, next_at={}",
            intervention["evidence_fresh"],
            intervention["observation_fresh"],
            intervention["next_at"]
        );
        print_actions(&work["next_actions"]);
    }
    println!(
        "Local deadlines describe configured paths, not guaranteed success; controller identity is not independently verified."
    );
}

fn intervention_label(status: &Value) -> &'static str {
    match status.as_str() {
        Some("none_required") => "none required",
        Some("automatic_recovery") => "waiting automatically",
        Some("operator_required") => "operator required",
        _ => "undetermined",
    }
}

pub(super) fn sanitized_step(step: &Value) -> Value {
    if step["kind"].as_str() == Some("command")
        && let Some(lane) = token_lane(&step["argv"])
    {
        // Preserve the selected invocation prefix (including --config) while
        // pointing at the explicit CAS workflow instead of printing the token.
        let mut prefix: Vec<String> = step["argv"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| vec!["agmi".to_owned()]);
        if let Some(position) = prefix.iter().position(|part| part == "lane") {
            prefix.truncate(position);
        } else {
            prefix = vec!["agmi".to_owned()];
        }
        prefix.extend(["lane".to_owned(), "show".to_owned(), lane.to_owned()]);
        return json!({"kind":"command","argv":prefix,"authorization_required":false});
    }
    step.clone()
}

pub(super) fn render_wait(until: &Value) -> String {
    match until.as_i64() {
        Some(deadline) => {
            format!("Wait until Unix timestamp {deadline} (reported deadline)")
        }
        None => "Retry time unknown; inspect local evidence.".to_owned(),
    }
}

pub(super) fn print_actions(actions: &Value) {
    let mut seen: Vec<String> = Vec::new();
    let mut index = 0;
    for step in actions.as_array().into_iter().flatten() {
        let description = match step["kind"].as_str() {
            Some("command") => render_argv(&step["argv"]),
            Some("wait") => render_wait(&step["until"]),
            _ => step["message"]
                .as_str()
                .unwrap_or("Inspect local evidence")
                .to_owned(),
        };
        if seen.contains(&description) {
            continue;
        }
        seen.push(description.clone());
        index += 1;
        println!(
            "{index}. {description}{}",
            if step["authorization_required"] == true {
                " [explicit authorization required]"
            } else {
                ""
            }
        );
    }
}
