//! Sanitized human-readable terminal rendering for CLI commands and errors.
use super::ui::{self, Ui};
use super::{inspection_gate, render_argv, token_lane};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::fmt::Write as _;

pub(crate) fn human(kind: &str, data: &Value) -> std::io::Result<()> {
    let ui = Ui::detect();
    let rendered = render_human(kind, data, &ui);
    ui::write_stdout_safe(&rendered)
}

pub(crate) fn render_human(kind: &str, data: &Value, ui: &Ui) -> String {
    let mut out = String::new();
    match kind {
        "health" => render_health(&mut out, data, ui),
        "health_summary" => render_health_summary(&mut out, data, ui),
        "doctor" => render_doctor(&mut out, data, ui),
        "status" => render_status(&mut out, data, ui),
        "init" => {
            let _ = writeln!(
                out,
                "Identity verified for {}. Configuration {}; all lanes remain read-only and the journal is not initialized.",
                data["account"].as_str().unwrap_or("the requested account"),
                if data["dry_run"] == true {
                    "not written (dry run)"
                } else {
                    "created"
                }
            );
        }
        "update" => {
            render_update(&mut out, data, ui);
            return out;
        }
        "epoch" => render_epoch(&mut out, data, ui),
        "commands" => render_commands(&mut out, data, ui),
        "reads" => render_reads(&mut out, data, ui, false),
        "reads_all" => render_reads(&mut out, data, ui, true),
        "operations_list" => render_operations_list(&mut out, data, ui),
        "logs" => render_logs(&mut out, data, ui),
        "agents" => render_agents(&mut out, data, ui),
        "recovery_inspect" => render_recovery_inspect(&mut out, data, ui),
        "recovery_ack" => render_recovery_ack(&mut out, data, ui),
        "recovery_triage" => render_recovery_triage(&mut out, data, ui),
        "releases_list" => render_releases_list(&mut out, data, ui),
        "releases_prune" => render_releases_prune(&mut out, data, ui),
        "simulate_answer" => render_simulate_answer(&mut out, data, ui),
        "install" | "service" => render_install_or_service(&mut out, kind, data, ui),
        "run" => {
            let _ = writeln!(
                out,
                "Run ended ({}). This does not attest participation; inspect status.",
                data["run_mode"].as_str().unwrap_or("unknown")
            );
        }
        "lane_show" | "lane_pause" | "lane_resume" => render_lane_control(&mut out, data, ui),
        "pause" => {
            let _ = writeln!(
                out,
                "Participation paused; dispatched requests and server auto-mining are not retracted."
            );
        }
        "resume" => {
            let _ = writeln!(
                out,
                "Configured capabilities authorized; resume does not start a controller or change capability modes."
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(data).expect("JSON serializes")
            );
        }
    }
    if !matches!(kind, "health" | "health_summary" | "doctor" | "status") {
        render_actions(&mut out, &data["next_actions"], ui);
    }
    out
}

fn anchor_ui(data: &Value, ui: &Ui) -> Ui {
    data["checked_at"]
        .as_i64()
        .map_or(*ui, |at| ui.with_now(at))
}

fn render_status(out: &mut String, data: &Value, ui: &Ui) {
    let ui = &anchor_ui(data, ui);
    let op_status = data["operational"]["status"].as_str().unwrap_or("unknown");
    let epoch_part = match data["current_epoch"]["epoch"].as_u64() {
        Some(ep) => {
            let answered = match data["current_epoch"]["answered"].as_bool() {
                Some(true) => "answered",
                Some(false) => "unanswered",
                None => "status unknown",
            };
            format!(" · epoch {ep} ({answered})")
        }
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "{} [{}] initialized={} paused={}{epoch_part} {}",
        ui.bold("Local status:"),
        ui.status_badge(op_status),
        fmt_json(&data["initialized"]),
        fmt_json(&data["paused"]),
        ui.dim("(local evidence only)")
    );
    let mut recency = Vec::new();
    if let Some(hb) = data["heartbeat_age_seconds"].as_u64() {
        recency.push(format!("heartbeat {} ago", Ui::format_duration(hb)));
    }
    if let Some(obs) = data["observation_age_seconds"].as_u64() {
        recency.push(format!("observation {} ago", Ui::format_duration(obs)));
    }
    if !recency.is_empty() {
        let _ = writeln!(
            out,
            "Operational: {} ({}; default diagnostic thresholds; state filesystem not assessed).",
            ui.status_badge(op_status),
            recency.join(" · ")
        );
    } else {
        let _ = writeln!(
            out,
            "Operational: {} (default diagnostic thresholds; state filesystem not assessed).",
            ui.status_badge(op_status)
        );
    }
    render_diagnostic_tail(out, data, ui, false);
}

fn render_health(out: &mut String, data: &Value, ui: &Ui) {
    let ui = &anchor_ui(data, ui);
    let verdict = match &data["healthy"] {
        Value::Bool(true) => ui.ok("healthy"),
        Value::Bool(false) => ui.err("attention required"),
        _ => ui.warn("unknown evidence"),
    };
    if data["expect_participation"] == false {
        let _ = writeln!(
            out,
            "{} {verdict} (local evidence only; expect_participation=false opt-out, not unattended participation)",
            ui.bold("Health:")
        );
    } else {
        let _ = writeln!(
            out,
            "{} {verdict} {}",
            ui.bold("Health:"),
            ui.dim("(local evidence only)")
        );
    }
    let op_status = data["operational"]["status"].as_str().unwrap_or("unknown");
    let _ = writeln!(out, "Operational: {}", ui.status_badge(op_status));

    // Distinct 3-axis verdict block: Local / Upstream / Retained Risk
    let ctrl_state = data["components"]["controller"]["state"]
        .as_str()
        .unwrap_or("unknown");
    let disk = match data["state_free_mib"].as_u64() {
        Some(mib) => format!("{mib} MiB free"),
        None => data["assessment_scope"]["state_filesystem"]
            .as_str()
            .unwrap_or("not_assessed")
            .to_owned(),
    };
    let reload = match data["reload_blocked"]
        .as_bool()
        .or_else(|| data["effective_runtime"]["reload_blocked"].as_bool())
    {
        Some(true) => ui.warn("blocked"),
        Some(false) => ui.ok("ok"),
        None => ui.dim("unknown"),
    };
    let mut local_line = format!(
        "  {}         controller={} · disk={disk} · reload={reload}",
        ui.bold("Local:"),
        ui.status_badge(ctrl_state)
    );
    if let Some(fault) = data["work"]["answer"]["answerloop"]["last_prelaunch_fault"].as_str() {
        let _ = write!(
            local_line,
            " · answerloop_prelaunch_fault={}",
            ui.err(fault)
        );
    }
    let _ = writeln!(out, "{local_line}");

    let identity_status = data["hosted_identity"]["status"]
        .as_str()
        .unwrap_or("unknown");
    let reads_state = if data["reads_truncated"] == true
        || data["components"]["api"]["resources_truncated"] == true
    {
        ui.warn("truncated")
    } else if !data["components"]["api"]["lanes"].is_object() {
        ui.dim("details_omitted")
    } else if data["components"]["api"]["identity"]["state"]
        .as_str()
        .is_some_and(|s| s != "ok")
        || agmi::capability::LaneId::NAMES.iter().any(|lane| {
            data["components"]["api"]["lanes"][*lane]["state"]
                .as_str()
                .is_some_and(|s| !matches!(s, "ok" | "disabled"))
        })
    {
        ui.warn("degraded")
    } else {
        ui.ok("clear")
    };
    let restrictions_count = data["request_restrictions_count"]
        .as_u64()
        .or_else(|| {
            data["request_restrictions"]
                .as_array()
                .map(|rows| rows.len() as u64)
        })
        .unwrap_or(0);
    let _ = writeln!(
        out,
        "  {}      identity={} · reads={reads_state} · restrictions={restrictions_count}",
        ui.bold("Upstream:"),
        ui.status_badge(identity_status)
    );

    let effects = data
        .pointer("/risk/unresolved_effects")
        .or_else(|| data.pointer("/participation/unresolved_count"))
        .and_then(Value::as_u64);
    let models = data
        .pointer("/risk/unresolved_model_attempts")
        .and_then(Value::as_u64);
    let bg = data["risk"]["background_remote_work"].as_u64().unwrap_or(0);
    let mut risk_tags = Vec::new();
    if let Some(warnings) = data["warnings"].as_array() {
        for tag in [
            "historical_outcome_uncertain",
            "acknowledged_historical_uncertainty",
            "settlement_window_closed",
        ] {
            if warnings.iter().any(|w| w == tag) {
                risk_tags.push(tag);
            }
        }
    }
    let mut risk_line = format!(
        "  {} unresolved_effects={} · model_attempts={} · background={bg}",
        ui.bold("Retained risk:"),
        effects.map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
        models.map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
    );
    if !risk_tags.is_empty() {
        let _ = write!(risk_line, " · notes={}", risk_tags.join(","));
    }
    let _ = writeln!(out, "{risk_line}");

    render_diagnostic_tail(out, data, ui, false);
}

fn is_automatic_upstream_wait(data: &Value) -> bool {
    if data["healthy"] != false {
        return false;
    }
    let ctrl_comp = data["controller"]["component_state"]
        .as_str()
        .unwrap_or("unknown");
    let ctrl_state = data["controller"]["state"].as_str().unwrap_or("unknown");
    let ctrl_ok = ctrl_comp == "ok"
        || (ctrl_comp == "unknown" && data["participation"]["hosted_identity"] == "unavailable");
    ctrl_ok
        && ctrl_state != "stopped"
        && data["controller"]["reload_blocked"] != true
        && data["participation"]["status"] == "degraded_waiting_automatically"
}

fn is_sustained_upstream_outage(data: &Value) -> bool {
    if data["healthy"] != false || is_automatic_upstream_wait(data) {
        return false;
    }
    let ctrl_comp = data["controller"]["component_state"]
        .as_str()
        .unwrap_or("unknown");
    let ctrl_state = data["controller"]["state"].as_str().unwrap_or("unknown");
    let ctrl_ok = ctrl_comp == "ok"
        || (ctrl_comp == "unknown" && data["participation"]["hosted_identity"] == "unavailable");
    if !ctrl_ok || ctrl_state == "stopped" || data["controller"]["reload_blocked"] == true {
        return false;
    }
    if agmi::capability::LaneId::NAMES.iter().any(|lane| {
        data["participation"]["lanes"][lane]["state"] == "blocked"
            || data["components"][lane]["state"] == "blocked"
    }) {
        return false;
    }
    let Some(issues) = data["issues"].as_array().filter(|arr| !arr.is_empty()) else {
        return false;
    };
    let has_upstream_failure = issues.iter().any(|item| {
        matches!(
            item.as_str(),
            Some("api_dependency_unavailable" | "hosted_identity_unavailable")
        )
    });
    has_upstream_failure
        && issues.iter().all(|item| {
            matches!(
                item.as_str(),
                Some(
                    "api_dependency_unavailable"
                        | "challenge_observation_stale"
                        | "challenge_unobserved"
                        | "work_evidence_unavailable"
                        | "hosted_identity_unavailable"
                        | "hosted_identity_unobserved"
                        | "hosted_identity_invalid_response"
                )
            )
        })
}

fn summary_wait_deadline(data: &Value, ui: &Ui) -> Option<i64> {
    if let Some(until) = data["next_actions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|step| step["kind"] == "wait")
        .and_then(|step| step["until"].as_i64())
    {
        return Some(until);
    }
    agmi::capability::LaneId::NAMES
        .iter()
        .filter_map(|lane| {
            let info = &data["participation"]["lanes"][lane];
            (info["intervention"] == "automatic_recovery")
                .then(|| info["next_at"].as_i64())
                .flatten()
                .filter(|ts| *ts > ui.now_unix)
        })
        .min()
        .or_else(|| {
            agmi::capability::LaneId::NAMES
                .iter()
                .filter_map(|lane| data["participation"]["lanes"][lane]["next_at"].as_i64())
                .min()
        })
}

fn summary_binding_axis(data: &Value, ui: &Ui) -> String {
    if data["healthy"] == true {
        if data["historical_reconciliation"]["status"] == "needs_triage" {
            "Retained risk · review triage (no replay)".to_owned()
        } else if data["attention_required"] == true {
            "Retained risk · no urgent operator action".to_owned()
        } else {
            "no operator action".to_owned()
        }
    } else if data["healthy"].as_bool().is_none() {
        "Evidence unknown · inspect host".to_owned()
    } else {
        let ctrl_comp = data["controller"]["component_state"]
            .as_str()
            .unwrap_or("unknown");
        let ctrl_state = data["controller"]["state"].as_str().unwrap_or("unknown");
        if is_automatic_upstream_wait(data) {
            match summary_wait_deadline(data, ui) {
                Some(ts) => format!(
                    "Upstream wait · next {} · no operator action",
                    ui.format_ts(ts)
                ),
                None if data["participation"]["wait_kind"] == "active_in_flight" => {
                    "Upstream request in flight · awaiting bounded response · no operator action"
                        .to_owned()
                }
                None => "Upstream wait · automatic recovery · no operator action".to_owned(),
            }
        } else if is_sustained_upstream_outage(data) {
            "Sustained upstream outage · automatic retry active".to_owned()
        } else if ctrl_comp != "ok"
            || ctrl_state == "stopped"
            || data["controller"]["reload_blocked"] == true
        {
            "Local fault · operator action required".to_owned()
        } else {
            "Local/lane blocker · operator action required".to_owned()
        }
    }
}

fn render_health_summary(out: &mut String, data: &Value, ui: &Ui) {
    let ui = &anchor_ui(data, ui);
    let verdict = match &data["healthy"] {
        Value::Bool(true) => ui.ok("healthy"),
        Value::Bool(false) if is_automatic_upstream_wait(data) => ui.warn("degraded"),
        Value::Bool(false) if is_sustained_upstream_outage(data) => {
            ui.warn("degraded (sustained upstream)")
        }
        Value::Bool(false) => ui.err("attention required"),
        _ => ui.warn("unknown"),
    };
    let epoch_part = match data["current_epoch"]["epoch"].as_u64() {
        Some(ep) => {
            let ans = match data["current_epoch"]["answered"].as_bool() {
                Some(true) => "answered",
                Some(false) => "unanswered",
                None => "unknown",
            };
            format!(" · epoch {ep} ({ans})")
        }
        None => String::new(),
    };
    let axis = summary_binding_axis(data, ui);
    let _ = writeln!(
        out,
        "{} {verdict}{epoch_part} · {axis}",
        ui.bold("Health summary:")
    );

    let ctrl_state = data["controller"]["state"].as_str().unwrap_or("unknown");
    let hb = data["controller"]["heartbeat_age_seconds"]
        .as_u64()
        .map_or_else(
            || "unknown".to_owned(),
            |s| format!("{} ago", Ui::format_duration(s)),
        );
    let disk = data["controller"]["state_free_mib"]
        .as_u64()
        .map_or_else(|| "not_assessed".to_owned(), |m| format!("{m} MiB free"));
    let _ = writeln!(
        out,
        "  {}   {} · heartbeat {hb} · disk {disk}",
        ui.bold("Controller:"),
        ui.status_badge(ctrl_state)
    );

    let part_status = data["participation"]["status"]
        .as_str()
        .unwrap_or("unknown");
    let id_status = data["participation"]["hosted_identity"]
        .as_str()
        .unwrap_or("unknown");
    let mut lane_bits = Vec::new();
    for lane in agmi::capability::LaneId::NAMES {
        let info = &data["participation"]["lanes"][lane];
        let st = info["state"].as_str().unwrap_or("?");
        let prog = info["progress"].as_str().unwrap_or("?");
        lane_bits.push(format!("{lane}={st}/{prog}"));
    }
    let _ = writeln!(
        out,
        "  {} {} · identity={} · {}",
        ui.bold("Participation:"),
        ui.status_badge(part_status),
        ui.status_badge(id_status),
        lane_bits.join(" ")
    );

    let hist_status = data["historical_reconciliation"]["status"]
        .as_str()
        .unwrap_or("unknown");
    let eff = data["historical_reconciliation"]["unresolved_effects"]
        .as_u64()
        .map_or_else(|| "?".to_owned(), |n| n.to_string());
    let mdl = data["historical_reconciliation"]["unresolved_model_attempts"]
        .as_u64()
        .map_or_else(|| "?".to_owned(), |n| n.to_string());
    let bg = data["historical_reconciliation"]["background_remote_work"]
        .as_u64()
        .unwrap_or(0);
    let summary_obj = &data["historical_reconciliation"]["uncertainty_summary"];
    let finality_part = if summary_obj.is_object() {
        let fin = summary_obj["awaiting_checkpoint_finality"]
            .as_u64()
            .unwrap_or(0);
        let tot = summary_obj["total_tracked"].as_u64().unwrap_or(0);
        format!(" · awaiting_finality={fin} · total={tot}")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "  {}   {} · unresolved_effects={eff} · model_attempts={mdl}{finality_part} · background={bg}",
        ui.bold("Historical:"),
        ui.status_badge(hist_status)
    );

    if data["answerloop"].is_object() {
        render_answerloop_strip(out, &data["answerloop"], ui);
    }
    if let Some(issues) = data["issues"].as_array().filter(|a| !a.is_empty()) {
        let list: Vec<&str> = issues.iter().filter_map(Value::as_str).collect();
        let _ = writeln!(out, "  Issues:   {}", ui.err(&list.join(", ")));
    }
    if let Some(warnings) = data["warnings"].as_array().filter(|a| !a.is_empty()) {
        let list: Vec<&str> = warnings.iter().filter_map(Value::as_str).collect();
        let _ = writeln!(out, "  Warnings: {}", ui.warn(&list.join(", ")));
    }
    if let Some(actions) = data["next_actions"].as_array().filter(|a| !a.is_empty()) {
        let _ = writeln!(out, "{}", ui.bold("Next:"));
        let sanitized: Vec<Value> = actions.iter().map(sanitized_step).collect();
        render_actions(out, &Value::Array(sanitized), ui);
    }
}

fn render_doctor(out: &mut String, data: &Value, ui: &Ui) {
    let ui = &anchor_ui(data, ui);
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
    let _ = writeln!(
        out,
        "{} local assessment {}; unattended={}; repair_outcome={}",
        ui.bold("Doctor:"),
        ui.dim("(local evidence only)"),
        unattended_label(&data["intervention"]["unattended"]),
        ui.status_badge(&outcome)
    );
    if data["linger"]["checked"] == true {
        if data["linger"]["enabled"] == false {
            let note = data["linger"]["note"]
                .as_str()
                .unwrap_or("systemd user linger disabled; run `loginctl enable-linger`");
            let _ = writeln!(out, "Linger: {} — {note}", ui.warn("disabled"));
        } else if data["linger"]["enabled"] == true {
            let _ = writeln!(out, "Linger: {}", ui.ok("enabled"));
        }
    }
    if data["service_autostart"]["checked"] == true {
        let ufs = data["service_autostart"]["unit_file_state"]
            .as_str()
            .unwrap_or("unknown");
        if data["service_autostart"]["enabled"] == false {
            let note = data["service_autostart"]["note"]
                .as_str()
                .unwrap_or("agmi.service not enabled for boot; run `agmi service enable`");
            let _ = writeln!(out, "Autostart: {} — {note}", ui.warn(ufs));
        } else if data["service_autostart"]["enabled"] == true {
            let _ = writeln!(out, "Autostart: {}", ui.ok(ufs));
        }
    }
    if let Some(storms) = data["prelaunch_storms"]
        .as_array()
        .filter(|rows| !rows.is_empty())
    {
        let _ = writeln!(
            out,
            "{}",
            ui.bold("Prelaunch retry storms (last 24h, >= 5):")
        );
        for storm in storms {
            let kind = storm["kind"].as_str().unwrap_or("unknown");
            let reason = storm["reason"].as_str().unwrap_or("prelaunch_failed");
            let attempts = storm["attempts"].as_u64().unwrap_or(0);
            let last = storm["last_at"]
                .as_i64()
                .map_or_else(|| "unknown".to_owned(), |ts| ui.format_relative(ts));
            let _ = writeln!(
                out,
                "  - {kind:<6} {} attempts · reason={} · last {last}",
                ui.warn(&attempts.to_string()),
                ui.err(reason)
            );
        }
    }
    render_diagnostic_tail(out, data, ui, true);
}

fn render_diagnostic_tail(out: &mut String, data: &Value, ui: &Ui, with_repairs: bool) {
    render_core_row(out, data, ui);
    render_answerloop_strip(out, &data["work"]["answer"]["answerloop"], ui);
    for lane in agmi::capability::LaneId::NAMES {
        render_lane_row(out, data, lane, ui);
    }
    render_unrepresented_issues(out, data);
    render_risk_caveat(out, data, ui);
    render_release_notice(out, data, ui);
    if with_repairs {
        render_doctor_repairs(out, data, ui);
    }
    render_next(out, data, ui);
}

fn render_answerloop_strip(out: &mut String, al: &Value, ui: &Ui) {
    if !al.is_object() {
        return;
    }
    let op_id = al["operation_id"]
        .as_i64()
        .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
    let epoch = al["epoch"]
        .as_u64()
        .map_or_else(|| "?".to_owned(), |ep| ep.to_string());
    let status = al["status"].as_str().unwrap_or("unknown");
    let executed = al["slots_executed"].as_u64().unwrap_or(0);
    let max_calls = al["max_calls_per_run"]
        .as_u64()
        .map_or_else(|| "?".to_owned(), |n| n.to_string());
    let stage = al["current_stage"].as_str().unwrap_or("pending");
    let incumbent = if al["has_incumbent"] == true {
        "yes"
    } else {
        "no"
    };
    let _ = write!(
        out,
        "{} op {op_id} · epoch {epoch} · {} · slot {executed}/{max_calls} ({stage}) · incumbent={incumbent}",
        ui.bold("AnswerLoop:"),
        ui.status_badge(status)
    );
    let is_active =
        al["stop_reason"].is_null() && matches!(status, "active" | "running" | "pending");
    if is_active && let Some(deadline) = al["run_deadline_at"].as_i64() {
        let _ = write!(out, " · deadline {}", ui.format_ts(deadline));
    }
    if let Some(stop) = al["stop_reason"].as_str() {
        let _ = write!(out, " · stop={stop}");
    }
    if let Some(fault) = al["last_prelaunch_fault"].as_str() {
        let _ = write!(out, " · prelaunch_fault={}", ui.err(fault));
    }
    let _ = writeln!(out);
}

fn render_update(out: &mut String, data: &Value, ui: &Ui) {
    if data["release_advisory"].is_object() {
        render_release_notice(out, data, ui);
        let _ = writeln!(
            out,
            "No activation or repair performed. Installability and readiness: not assessed."
        );
        render_actions(out, &data["next_actions"], ui);
        return;
    }
    let status = data["update"]["status"].as_str().unwrap_or("unknown");
    let _ = writeln!(
        out,
        "Update: {} ({})",
        ui.status_badge(status),
        data["update"]["reason"]
            .as_str()
            .unwrap_or("no_reason_reported")
    );
    for (key, label) in [("current", "Installed"), ("published", "Published stable")] {
        let identity = &data["update"][key];
        if identity.is_object() {
            let _ = writeln!(
                out,
                "{label}: {} / {} / {} ({})",
                identity["version"].as_str().unwrap_or("unknown"),
                identity["commit"].as_str().unwrap_or("unknown"),
                identity["source_dirty"].as_str().unwrap_or("unknown"),
                identity["target"].as_str().unwrap_or("unknown")
            );
        }
    }
    if let Some(note) = data["repair"]["evidence_limit"].as_str() {
        let _ = writeln!(out, "Repair evidence: {note}");
    }
    let _ = writeln!(
        out,
        "Repair: {}",
        data["repair"]["status"].as_str().unwrap_or("not_requested")
    );
    if let Some(reason) = data["repair"]["reason"].as_str() {
        let _ = writeln!(out, "Repair reason: {reason}");
    }
    if let Some(status) = data["update"]["doctor_status"].as_str() {
        let _ = writeln!(
            out,
            "Doctor: {status}; observed release: {}",
            data["update"]["doctor_release"]
                .as_str()
                .unwrap_or("unknown")
        );
    }
    if let Some(evidence) = data.get("installation") {
        let _ = writeln!(
            out,
            "Activation: {}; service: {}; failure: {}",
            evidence["activation"], evidence["service"], evidence["failure_code"]
        );
    }
    if data["update"]["check"] == true || data["update"]["dry_run"] == true {
        let _ = writeln!(out, "No activation or repair performed.");
    }
    if data["readiness"].is_object() {
        render_intervention(out, &data["readiness"], ui);
        render_actions(out, &data["readiness"]["next_actions"], ui);
    } else {
        let _ = writeln!(out, "Readiness: not assessed.");
    }
    let _ = writeln!(
        out,
        "Update success is separate from readiness; retained uncertainty and upstream waits are not erased."
    );
    render_actions(out, &data["next_actions"], ui);
}

fn render_commands(out: &mut String, data: &Value, ui: &Ui) {
    let commands = data["commands"].as_array().map_or(&[][..], Vec::as_slice);
    let _ = writeln!(out, "{} ({}):", ui.bold("Commands"), commands.len());
    for cmd in commands {
        let name = cmd["name"].as_str().unwrap_or("?");
        let mut effects = Vec::new();
        for (key, label) in [
            ("network_reads", "net-read"),
            ("network_writes", "net-write"),
            ("model_calls", "model"),
            ("local_writes", "local-write"),
        ] {
            match &cmd[key] {
                Value::Bool(true) => effects.push(label.to_owned()),
                Value::String(cond) => effects.push(format!("{label} ({cond})")),
                _ => {}
            }
        }
        let effect_text = if effects.is_empty() {
            "read-only".to_owned()
        } else {
            effects.join(", ")
        };
        let _ = writeln!(out, "  {name:<24} {effect_text}");
    }
    let _ = writeln!(
        out,
        "Use `agmi <command> --help` for usage or `agmi --json commands` for full machine metadata."
    );
}

fn format_naturalness_flags(val: &Value) -> Option<String> {
    let obj = val.as_object()?;
    let mut flags = Vec::new();
    if obj.get("one_word_sentence_triplet") == Some(&Value::Bool(true)) {
        flags.push("triplet".to_owned());
    }
    if obj.get("crammed_all_words_single_sentence") == Some(&Value::Bool(true)) {
        flags.push("crammed".to_owned());
    }
    if obj.get("high_history_overlap") == Some(&Value::Bool(true)) {
        let pct = obj
            .get("max_history_trigram_overlap_pct")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        flags.push(format!("overlap={pct}%"));
    }
    (!flags.is_empty()).then(|| flags.join(","))
}

fn format_usage_fields(usage: &Value) -> Option<String> {
    let obj = usage.as_object()?;
    let mut parts = Vec::new();
    for (key, label) in [
        ("input_tokens", "in"),
        ("output_tokens", "out"),
        ("cache_read_tokens", "cache_read"),
        ("cache_write_tokens", "cache_write"),
        ("reasoning_tokens", "reasoning"),
    ] {
        if let Some(n) = obj.get(key).and_then(Value::as_u64) {
            parts.push(format!("{label}={n}"));
        }
    }
    if parts.is_empty() {
        return None;
    }
    match (
        obj.get("reported_calls").and_then(Value::as_u64),
        obj.get("executed_calls").and_then(Value::as_u64),
    ) {
        (Some(rep), Some(exec)) => parts.push(format!("reported_calls={rep}/{exec}")),
        (Some(rep), None) => parts.push(format!("reported_calls={rep}")),
        _ => {}
    }
    Some(parts.join(" · "))
}

fn render_epoch(out: &mut String, data: &Value, ui: &Ui) {
    let _ = writeln!(
        out,
        "{} work={} close={} {}",
        ui.bold("Epoch evidence:"),
        fmt_json(&data["work_epoch"]),
        fmt_json(&data["close_epoch"]),
        ui.dim("(selected local page)")
    );
    let summary = &data["summary"];
    let _ = writeln!(
        out,
        "Answers: graded={} passed={} failed={} expired={} pending_as_of_close={} unknown={}",
        fmt_json(&summary["graded"]),
        fmt_json(&summary["passed"]),
        fmt_json(&summary["failed"]),
        fmt_json(&summary["expired"]),
        fmt_json(&summary["pending_as_of_close"]),
        fmt_json(&summary["unknown_answer_outcomes"])
    );
    let reward = &data["account_close_reward"];
    let _ = write!(
        out,
        "Account close reward: {}",
        reward["status"].as_str().unwrap_or("unknown")
    );
    if let Some(amount) = reward["amount"].as_str() {
        let _ = write!(
            out,
            " {amount} (node-reported; ledger not independently verified)"
        );
    }
    let _ = writeln!(out);
    let rows = data["rows"].as_array().map_or(&[][..], Vec::as_slice);
    let mut page_rep = 0u64;
    let mut page_in: Option<u64> = None;
    let mut page_out: Option<u64> = None;
    let mut page_cr: Option<u64> = None;
    let mut page_cw: Option<u64> = None;
    let mut page_rsn: Option<u64> = None;
    for row in rows {
        let u = if row["answerloop"]["usage"].is_object() {
            &row["answerloop"]["usage"]
        } else if row["usage"].is_object() {
            &row["usage"]
        } else {
            continue;
        };
        page_rep = page_rep.saturating_add(u["reported_calls"].as_u64().unwrap_or(1));
        let add = |dst: &mut Option<u64>, src: Option<u64>| {
            if let Some(v) = src {
                *dst = Some(dst.unwrap_or(0).saturating_add(v));
            }
        };
        add(&mut page_in, u["input_tokens"].as_u64());
        add(&mut page_out, u["output_tokens"].as_u64());
        add(&mut page_cr, u["cache_read_tokens"].as_u64());
        add(&mut page_cw, u["cache_write_tokens"].as_u64());
        add(&mut page_rsn, u["reasoning_tokens"].as_u64());
    }
    if page_rep > 0
        && let Some(line) = format_usage_fields(&json!({
            "input_tokens": page_in,
            "output_tokens": page_out,
            "cache_read_tokens": page_cr,
            "cache_write_tokens": page_cw,
            "reasoning_tokens": page_rsn,
            "reported_calls": page_rep,
        }))
    {
        let _ = writeln!(out, "Tokens (reported): {line}");
    }
    if let Some(complete) = data["refresh_ok"].as_bool() {
        let _ = writeln!(
            out,
            "Refresh: {}",
            if complete {
                ui.ok("complete")
            } else {
                ui.warn("incomplete; inspect --json source errors")
            }
        );
    }
    if rows.is_empty() {
        if data["work_epoch"].is_null() && data["close_epoch"].is_null() {
            let _ = writeln!(out, "Rows: no local work epochs recorded yet.");
        } else {
            let _ = writeln!(out, "Rows: none recorded for this page.");
        }
    } else {
        let _ = writeln!(out, "Rows ({}):", rows.len());
        for row in rows {
            let op_id = row["operation_id"]
                .as_i64()
                .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
            let kind = row["kind"].as_str().unwrap_or("unknown");
            let ep = row["work_epoch"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |e| e.to_string());
            let local = row["local_effect"].as_str().unwrap_or("unknown");
            let settlement = row["settlement"]["status"].as_str().unwrap_or("unknown");
            let _ = write!(
                out,
                "  {op_id:<6} {kind:<6} epoch={ep:<6} local={} · settlement={}",
                ui.status_badge(local),
                ui.status_badge(settlement)
            );
            if kind == "answer" {
                let mode = if row["answerloop"].is_object() {
                    "answerloop"
                } else {
                    "single-shot"
                };
                let _ = write!(out, " · mode={mode}");
            }
            if let Some(attested) = row["mining"]["attested"].as_u64() {
                let _ = write!(out, " · attested={attested}");
            }
            if let Some(txid) = row["private"]["txid"].as_str() {
                let short = if txid.chars().count() > 14 {
                    let prefix: String = txid.chars().take(14).collect();
                    format!("{prefix}…")
                } else {
                    txid.to_owned()
                };
                let _ = write!(out, " · tx={short}");
            }
            if let Some(flags) = format_naturalness_flags(&row["naturalness"]) {
                let _ = write!(out, " · {}", ui.warn(&format!("lint=[{flags}]")));
            }
            let _ = writeln!(out);
            if let Some(al) = row["answerloop"].as_object() {
                let exec = al
                    .get("slots_executed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let max_calls = al
                    .get("max_calls_per_run")
                    .and_then(Value::as_u64)
                    .map_or_else(|| "?".to_owned(), |n| n.to_string());
                let p = al
                    .get("stages")
                    .and_then(|s| s["pitch"].as_u64())
                    .unwrap_or(0);
                let sh = al
                    .get("stages")
                    .and_then(|s| s["sharpen"].as_u64())
                    .unwrap_or(0);
                let sel = al
                    .get("stages")
                    .and_then(|s| s["select"].as_u64())
                    .unwrap_or(0);
                let stop = al
                    .get("stop_reason")
                    .and_then(Value::as_str)
                    .or_else(|| al.get("status").and_then(Value::as_str))
                    .unwrap_or("unknown");
                let dur = al
                    .get("duration_seconds")
                    .and_then(Value::as_u64)
                    .map_or_else(String::new, |s| format!(" · {}", Ui::format_duration(s)));
                let headroom_str = al
                    .get("deadline_headroom_seconds")
                    .and_then(Value::as_i64)
                    .map_or_else(String::new, |h| {
                        if h >= 0 {
                            format!(" · headroom_est=+{}", Ui::format_duration(h as u64))
                        } else {
                            format!(" · headroom_est=-{}", Ui::format_duration(h.unsigned_abs()))
                        }
                    });
                let select_grade_str = al
                    .get("winner_local_select_grade")
                    .and_then(Value::as_u64)
                    .map_or_else(String::new, |g| format!(" · local_select={g}/3 (not jury)"));
                let mut rej_parts = Vec::new();
                if let Some(map) = al.get("validation_rejections").and_then(Value::as_object) {
                    for (code, cnt) in map {
                        if let Some(n) = cnt.as_u64() {
                            rej_parts.push(format!("{n} {code}"));
                        }
                    }
                }
                let rej_str = if rej_parts.is_empty() {
                    String::new()
                } else {
                    format!(" · invalid=[{}]", rej_parts.join(", "))
                };
                let _ = writeln!(
                    out,
                    "    loop: {exec}/{max_calls} slots ({p} pitch, {sh} sharpen, {sel} select) · stop={stop}{dur}{headroom_str}{select_grade_str}{rej_str}"
                );
                if let Some(routes) = al.get("stage_routes").and_then(Value::as_object) {
                    let mut route_parts = Vec::new();
                    for stage in ["pitch", "sharpen", "select"] {
                        let Some(entry) = routes.get(stage).and_then(Value::as_object) else {
                            continue;
                        };
                        let req_label =
                            entry
                                .get("requested")
                                .and_then(Value::as_object)
                                .and_then(|req| {
                                    let harness = req.get("harness").and_then(Value::as_str);
                                    let model = req.get("model").and_then(Value::as_str);
                                    match (harness, model) {
                                        (Some(h), Some(m)) => Some(format!("{h}:{m}")),
                                        (None, Some(m)) => Some(m.to_owned()),
                                        (Some(h), None) => Some(h.to_owned()),
                                        (None, None) => None,
                                    }
                                });
                        let obs_label =
                            entry.get("observed").and_then(Value::as_object).map(|obs| {
                                if let Some(m) = obs.get("model").and_then(Value::as_str) {
                                    m.to_owned()
                                } else if let Some(w) =
                                    obs.get("winner_model").and_then(Value::as_str)
                                {
                                    format!("winner:{w}")
                                } else if let Some(p) = obs.get("provider").and_then(Value::as_str)
                                {
                                    format!("{p}(model=null)")
                                } else {
                                    "unreported".to_owned()
                                }
                            });
                        match (req_label, obs_label) {
                            (Some(req), Some(obs)) => {
                                route_parts.push(format!("{stage}=req({req})/obs({obs})"));
                            }
                            (Some(req), None) => {
                                route_parts.push(format!("{stage}=req({req})"));
                            }
                            (None, Some(obs)) => {
                                route_parts.push(format!("{stage}=obs({obs})"));
                            }
                            (None, None) => {}
                        }
                    }
                    if !route_parts.is_empty() {
                        let _ = writeln!(out, "    routes: {}", route_parts.join(" · "));
                    }
                }
                if let Some(slots) = al
                    .get("slots")
                    .and_then(Value::as_array)
                    .filter(|s| !s.is_empty())
                {
                    let mut slot_parts = Vec::new();
                    for slot in slots {
                        let idx = slot["slot_index"].as_i64().unwrap_or(-1);
                        let stage = slot["stage"].as_str().unwrap_or("?");
                        let outcome = slot["outcome"].as_str().unwrap_or("?");
                        let dur_s = slot["duration_seconds"]
                            .as_u64()
                            .map_or_else(String::new, |s| format!(" {}", Ui::format_duration(s)));
                        slot_parts.push(format!("#{idx} {stage} {outcome}{dur_s}"));
                    }
                    let _ = writeln!(out, "    slots: {}", slot_parts.join(" · "));
                }
                if let Some(usage_str) = al.get("usage").and_then(format_usage_fields) {
                    let _ = writeln!(out, "    usage: {usage_str}");
                }
            } else if let Some(usage_str) = row.get("usage").and_then(format_usage_fields) {
                let _ = writeln!(out, "    usage: {usage_str}");
            }
        }
    }
    if let Some(next_before) = data["next_before"].as_i64() {
        let _ = writeln!(out, "Next page: --before {next_before}");
    }
    if data["close_epoch"].is_null() && data["work_epoch"].as_u64().is_some() {
        let _ = writeln!(
            out,
            "Hint: re-run with --close-epoch <published-close> --refresh to check public close-report settlement."
        );
    }
    let _ = writeln!(
        out,
        "Absence remains unknown; reports never authorize replay."
    );
}

fn render_read_row(out: &mut String, row: &Value, ui: &Ui) {
    let owner = row["owner"].as_str().unwrap_or("unknown");
    let purpose = row["purpose"].as_str().unwrap_or("unknown");
    let state = row["state"].as_str().unwrap_or("unknown");
    let failures = row["failures"].as_u64().unwrap_or(0);
    let op_part = if let Some(id) = row["operation_id"].as_i64() {
        format!(" op #{id}")
    } else if let Some(res) = row["resource"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != purpose)
    {
        if res.chars().count() > 12 {
            let short: String = res.chars().take(12).collect();
            format!(" {short}…")
        } else {
            format!(" {res}")
        }
    } else {
        String::new()
    };
    let _ = write!(
        out,
        "  {owner}/{purpose}{op_part} · {}",
        ui.status_badge(state)
    );
    if let Some(status) = row["status"].as_u64() {
        let _ = write!(out, " · HTTP {status}");
    }
    if failures > 0 {
        let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
    }
    if let Some(cat) = row["failure_category"].as_str() {
        let _ = write!(out, " ({})", ui.err(cat));
    }
    let cadence_reason = row["cadence_reason"].as_str();
    if cadence_reason == Some("missing_job_retired") {
        let _ = write!(out, " · {}", ui.dim("polling retired (14d 404)"));
    } else if let Some(next_at) = row["effective_next_at"]
        .as_i64()
        .or_else(|| row["next_at"].as_i64())
    {
        let decay_tag = if cadence_reason == Some("historical_missing_binding") {
            row["decay_cadence_seconds"]
                .as_u64()
                .map(|c| format!(" (decay-eligible {})", Ui::format_duration(c)))
                .unwrap_or_else(|| " (decay-eligible)".to_owned())
        } else {
            String::new()
        };
        if next_at > ui.now_unix {
            let _ = write!(out, " · next {}{decay_tag}", ui.format_ts(next_at));
        } else if next_at > 0 {
            let _ = write!(out, " · due now{decay_tag}");
        }
    }
    if let Some(last_ok) = row["last_success_at"].as_i64() {
        let _ = write!(out, " · last_ok {}", ui.format_relative(last_ok));
    }
    let _ = writeln!(out);
}

fn render_reads(out: &mut String, data: &Value, ui: &Ui, show_all: bool) {
    let rows = data["reads"].as_array().map_or(&[][..], Vec::as_slice);
    let truncated = if data["reads_truncated"] == true {
        " (truncated)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "{} {}{truncated}",
        ui.bold("Recorded reads:"),
        rows.len()
    );
    if rows.is_empty() {
        let _ = writeln!(out, "  none recorded");
        return;
    }
    let mut primary = Vec::new();
    let mut bg = Vec::new();
    for row in rows {
        let is_bg = row["operation_id"].is_i64()
            && row["state"].as_str() != Some("in_flight")
            && matches!(row["purpose"].as_str(), Some("job" | "receipt"));
        if is_bg {
            bg.push(row);
        } else {
            primary.push(row);
        }
    }
    if show_all || bg.len() <= 3 {
        for row in rows {
            render_read_row(out, row, ui);
        }
        return;
    }
    for row in primary {
        render_read_row(out, row, ui);
    }
    let jobs = bg.iter().filter(|r| r["purpose"] == "job").count();
    let receipts = bg.len().saturating_sub(jobs);
    let http_404 = bg.iter().filter(|r| r["status"] == 404).count();
    let retired_404 = bg
        .iter()
        .filter(|r| r["cadence_reason"] == "missing_job_retired")
        .count();
    let decayed = bg
        .iter()
        .filter(|r| r["cadence_reason"] == "historical_missing_binding")
        .count();
    let effective_ts = |r: &&Value| -> Option<i64> {
        if r["cadence_reason"] == "missing_job_retired" {
            return None;
        }
        r["effective_next_at"]
            .as_i64()
            .or_else(|| r["next_at"].as_i64())
    };
    let any_due_now = bg
        .iter()
        .filter_map(effective_ts)
        .any(|ts| ts > 0 && ts <= ui.now_unix);
    let earliest_next = bg
        .iter()
        .filter_map(effective_ts)
        .filter(|&ts| ts > ui.now_unix)
        .min();
    let active_worst = bg
        .iter()
        .filter(|r| r["cadence_reason"] != "missing_job_retired")
        .filter_map(|r| Some((r["failures"].as_u64()?, r["operation_id"].as_i64()?)))
        .filter(|(f, _)| *f > 0)
        .max_by_key(|(f, _)| *f);
    let retired_worst = bg
        .iter()
        .filter(|r| r["cadence_reason"] == "missing_job_retired")
        .filter_map(|r| Some((r["failures"].as_u64()?, r["operation_id"].as_i64()?)))
        .filter(|(f, _)| *f > 0)
        .max_by_key(|(f, _)| *f);
    let mut summary = format!(
        "  {} ({} idle: {jobs} job, {receipts} receipt · {http_404} HTTP 404",
        ui.bold("Background operation reads:"),
        bg.len()
    );
    if retired_404 > 0 {
        let _ = write!(summary, " · {retired_404} retired (14d 404)");
    }
    if decayed > 0 {
        let _ = write!(summary, " · {decayed} decay-eligible");
    }
    if let Some((f, op)) = active_worst {
        let _ = write!(summary, " · max_failures={f} on op #{op}");
    } else if let Some((f, op)) = retired_worst {
        let _ = write!(summary, " · max_failures={f} on op #{op} (retired)");
    }
    if any_due_now {
        let _ = write!(summary, " · next due now");
    } else if let Some(ts) = earliest_next {
        let _ = write!(summary, " · next {}", ui.format_ts(ts));
    } else if retired_404 == bg.len() {
        let _ = write!(summary, " · polling retired");
    }
    let _ = writeln!(out, "{summary})");
    let non_404_failing: Vec<&Value> = bg
        .iter()
        .copied()
        .filter(|r| r["failures"].as_u64().unwrap_or(0) > 0 && r["status"] != 404)
        .collect();
    for row in non_404_failing.iter().take(3) {
        render_read_row(out, row, ui);
    }
    let _ = writeln!(
        out,
        "  {}",
        ui.dim(&format!(
            "Re-run with --all to list all {} background operation reads.",
            bg.len()
        ))
    );
}

fn render_operations_list(out: &mut String, data: &Value, ui: &Ui) {
    let ops = data["operations"].as_array().map_or(&[][..], Vec::as_slice);
    let _ = writeln!(out, "{} {}", ui.bold("Operations:"), ops.len());
    if ops.is_empty() {
        let _ = writeln!(out, "  no operations matched");
        return;
    }
    for op in ops {
        let id = op["operation_id"]
            .as_i64()
            .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
        let kind = op["kind"].as_str().unwrap_or("unknown");
        let state = op["state"].as_str().unwrap_or("unknown");
        let epoch = op["epoch"]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |e| e.to_string());
        let updated = op["updated_at"]
            .as_i64()
            .map_or_else(|| "unknown".to_owned(), |ts| ui.format_ts(ts));
        let mut flags = Vec::new();
        if op["has_job_id"] == true {
            flags.push("job".to_owned());
        }
        if op["has_txid"] == true {
            flags.push("tx".to_owned());
        }
        if op["acknowledged"] == true {
            flags.push("acked".to_owned());
        }
        if let Some(retry_of) = op["retry_of"].as_i64() {
            flags.push(format!("retry_of=#{retry_of}"));
        }
        if let Some(reason) = op["wait"]["reason"].as_str() {
            flags.push(format!("wait={reason}"));
        }
        if let Some(rec) = op["reconciliation"]["status"]
            .as_str()
            .filter(|s| *s != "none")
        {
            flags.push(format!("reconcile={rec}"));
        }
        let _ = write!(
            out,
            "  {id:<6} {kind:<6} epoch={epoch:<6} {} · updated {updated}",
            ui.status_badge(state)
        );
        if !flags.is_empty() {
            let _ = write!(out, " · [{}]", flags.join(", "));
        }
        if let Some(lint_flags) = format_naturalness_flags(&op["naturalness"]) {
            let _ = write!(out, " · {}", ui.warn(&format!("lint=[{lint_flags}]")));
        }
        let _ = writeln!(out);
    }
    if let Some(next_before) = data["next_before"].as_i64() {
        let _ = writeln!(
            out,
            "Next page: rerun with --before {next_before} (preserving any --config/--kind/--state/--epoch/--since/--unacknowledged/--limit filters)"
        );
    }
}

fn render_logs(out: &mut String, data: &Value, ui: &Ui) {
    let events = data.as_array().map_or(&[][..], Vec::as_slice);
    if events.is_empty() {
        let _ = writeln!(out, "No sanitized events recorded.");
        return;
    }
    for row in events {
        let ts = row["at"]
            .as_i64()
            .map_or_else(|| "unknown".to_owned(), |t| ui.format_datetime(t));
        let event = row["event"].as_str().unwrap_or("unknown");
        let kind = row["kind"].as_str().unwrap_or("-");
        if let Some(op_id) = row["operation_id"].as_i64() {
            let _ = writeln!(
                out,
                "{}  {:<6}  #{:<6}  {}",
                ui.dim(&ts),
                kind,
                op_id,
                event
            );
        } else {
            let _ = writeln!(out, "{}  {:<6}  {}", ui.dim(&ts), kind, event);
        }
    }
}

fn render_agents(out: &mut String, data: &Value, ui: &Ui) {
    let _ = writeln!(
        out,
        "{} state={} · runtime_application={}",
        ui.bold("Configured agent routes:"),
        data["configuration_state"].as_str().unwrap_or("unknown"),
        data["runtime_application"].as_str().unwrap_or("unknown")
    );
    for lane in agmi::capability::LaneId::NAMES {
        let route = &data["routes"][lane];
        if route.is_object() {
            let harness = route["harness"].as_str().unwrap_or("unknown");
            let model = route["model"].as_str().unwrap_or("default");
            let reasoning = route["reasoning"].as_str().unwrap_or("-");
            let _ = writeln!(
                out,
                "  - {lane:<6} {harness}:{model} (reasoning={reasoning})"
            );
        } else {
            let _ = writeln!(out, "  - {lane:<6} {}", ui.dim("model-free / unconfigured"));
        }
    }
    if data["answer_loop"].is_object() {
        let al = &data["answer_loop"];
        let _ = writeln!(
            out,
            "  AnswerLoop: enabled={} pitches={} max_sharpen_rounds={}",
            fmt_json(&al["enabled"]),
            fmt_json(&al["pitch_count"]),
            fmt_json(&al["max_sharpen_rounds"])
        );
        for stage in ["pitch", "sharpen", "select"] {
            let r = &al["stage_routes"][stage];
            if r.is_object() {
                let harness = r["harness"].as_str().unwrap_or("unknown");
                let model = r["model"].as_str().unwrap_or("default");
                let reasoning = r["reasoning"].as_str().unwrap_or("-");
                let _ = writeln!(
                    out,
                    "    · {stage:<7} {harness}:{model} (reasoning={reasoning})"
                );
            }
        }
    }
    if let Some(note) = data["note"].as_str() {
        let _ = writeln!(out, "{}", ui.dim(note));
    }
}

fn format_route_short(route: &Value) -> String {
    if !route.is_object() {
        return "-".to_owned();
    }
    let harness = route["harness"]
        .as_str()
        .or_else(|| route["provider"].as_str())
        .unwrap_or("?");
    let model = route["model"].as_str().unwrap_or("?");
    if let Some(r) = route["reasoning"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != "none")
    {
        format!("{harness}:{model}@{r}")
    } else {
        format!("{harness}:{model}")
    }
}

fn render_recovery_inspect(out: &mut String, data: &Value, ui: &Ui) {
    let op_id = data["operation_id"]
        .as_i64()
        .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
    let kind = data["kind"].as_str().unwrap_or("unknown");
    let state = data["state"].as_str().unwrap_or("unknown");
    let _ = writeln!(
        out,
        "{} {op_id} ({kind}) · state={} {}",
        ui.bold("Private operation inspection:"),
        ui.status_badge(state),
        ui.dim("(contains private evidence — do not publish)")
    );
    if let Some(work_key) = data["work_key"].as_str() {
        let _ = writeln!(out, "  Work key:  {work_key}");
    }
    if let Some(started) = data["attempt_started_at"].as_i64() {
        let _ = writeln!(out, "  Started:   {}", ui.format_datetime(started));
    }
    if let Some(updated) = data["last_transition_at"].as_i64() {
        let _ = writeln!(out, "  Updated:   {}", ui.format_datetime(updated));
    }
    let _ = writeln!(
        out,
        "  Bindings:  job_id={} · txid={}",
        data["job_id"].as_str().unwrap_or("none"),
        data["txid"].as_str().unwrap_or("none")
    );
    if let Some(retry_of) = data["retry_of"].as_i64() {
        let _ = writeln!(
            out,
            "  Lineage:   retry_of=#{retry_of} · payload_reused={}",
            fmt_json(&data["payload_reused"])
        );
    }
    if let Some(admissions) = data["risk_admissions"].as_array()
        && !admissions.is_empty()
    {
        let _ = writeln!(out, "  Risk admissions: {}", admissions.len());
    }
    if let Some(al) = data["answerloop"].as_object() {
        let al_status = al
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let ep = al
            .get("epoch")
            .and_then(Value::as_u64)
            .map_or_else(|| "?".to_owned(), |e| e.to_string());
        let slots_arr = al.get("slots").and_then(Value::as_array);
        let executed_slots = slots_arr.map_or(0, |rows| {
            rows.iter()
                .filter(|s| {
                    matches!(s["execution"].as_str(), Some("completed" | "unknown"))
                        || (s["execution"].as_str() == Some("reserved")
                            && s["launch_at"].as_i64().is_some())
                })
                .count()
        });
        let max_calls = al.get("plan").and_then(|p| p["max_calls_per_run"].as_u64());
        let _ = write!(
            out,
            "{} epoch {ep} · status={}",
            ui.bold("AnswerLoop timeline:"),
            ui.status_badge(al_status)
        );
        if let Some(stop) = al.get("stop_reason").and_then(Value::as_str) {
            let _ = write!(out, " · stop={stop}");
        }
        if let Some(winner) = al.get("winner_slot_id").and_then(Value::as_i64) {
            let _ = write!(out, " · winner=slot_id #{winner}");
        }
        if let Some(max_c) = max_calls {
            let _ = write!(out, " · slots={executed_slots}/{max_c}");
        } else if let Some(rows) = slots_arr {
            let _ = write!(out, " · slots={executed_slots}/{}", rows.len());
        }
        if let Some(deadline) = al.get("run_deadline_at").and_then(Value::as_i64) {
            let _ = write!(out, " · deadline={}", ui.format_datetime(deadline));
        }
        let _ = writeln!(out);
        if let Some(slots) = slots_arr {
            for slot in slots {
                let idx = slot["slot_index"].as_i64().unwrap_or(-1);
                let sid = slot["slot_id"].as_i64().unwrap_or(-1);
                let stage = slot["stage"].as_str().unwrap_or("?");
                let round = slot["round"].as_i64().unwrap_or(0);
                let exec = slot["execution"].as_str().unwrap_or("?");
                let outcome = slot["outcome"].as_str().unwrap_or("?");
                let dur = match (slot["launch_at"].as_i64(), slot["completed_at"].as_i64()) {
                    (Some(s), Some(e)) if e >= s => {
                        format!(" {}", Ui::format_duration(e.abs_diff(s)))
                    }
                    _ => String::new(),
                };
                let _ = write!(
                    out,
                    "  slot {idx} (#{sid}) {stage:<7} r{round} · {}/{}{dur}",
                    ui.status_badge(exec),
                    outcome
                );
                if stage == "sharpen"
                    && let Some(parent) = slot["parent_slot_id"].as_i64()
                {
                    let _ = write!(out, " · parent=#{parent}");
                } else if stage == "select"
                    && let (Some(inc), Some(chal)) = (
                        slot["incumbent_slot_id"].as_i64(),
                        slot["challenger_slot_id"].as_i64(),
                    )
                {
                    let order = match slot["presentation_order"].as_str() {
                        Some("incumbent_first") => "A=inc,B=chal",
                        Some("challenger_first") => "A=chal,B=inc",
                        _ => "",
                    };
                    if order.is_empty() {
                        let _ = write!(out, " · inc=#{inc} vs chal=#{chal}");
                    } else {
                        let _ = write!(out, " · inc=#{inc} vs chal=#{chal} ({order})");
                    }
                }
                if let Some(dec) = slot["decision"].as_str() {
                    let _ = write!(out, " · decision={dec}");
                }
                if let Some(rc) = slot["reason_code"].as_str() {
                    let _ = write!(out, " · reason={rc}");
                }
                let req_route = format_route_short(&slot["requested_route"]);
                let obs_route = format_route_short(&slot["observed_route"]);
                if req_route != "-" {
                    if obs_route != "-" && obs_route != req_route {
                        let _ = write!(out, " · route={req_route} -> {obs_route}");
                    } else {
                        let _ = write!(out, " · route={req_route}");
                    }
                } else if obs_route != "-" {
                    let _ = write!(out, " · observed={obs_route}");
                }
                if let Some(verdict) = slot["rubric_verdict"].as_object() {
                    let fmt_grade = |v: Option<&Value>| match v {
                        Some(Value::Number(n)) => n.to_string(),
                        Some(Value::String(s)) => s.clone(),
                        _ => "?".to_owned(),
                    };
                    let ga = fmt_grade(verdict.get("grade_a"));
                    let gb = fmt_grade(verdict.get("grade_b"));
                    let ra = if verdict.get("preserves_rules_a") == Some(&Value::Bool(false)) {
                        "(rule_fail)"
                    } else {
                        ""
                    };
                    let rb = if verdict.get("preserves_rules_b") == Some(&Value::Bool(false)) {
                        "(rule_fail)"
                    } else {
                        ""
                    };
                    let _ = write!(out, " · rubric=A:{ga}{ra}/B:{gb}{rb}");
                } else if stage == "select" && exec == "completed" {
                    let _ = write!(out, " · rubric={}", ui.warn("missing_or_invalid"));
                }
                let _ = writeln!(out);
            }
        }
        if let Some(materials) = al.get("materials").and_then(Value::as_array)
            && !materials.is_empty()
        {
            let _ = writeln!(
                out,
                "  Materials retained: {} (use --json for full drafts/rationales)",
                materials.len()
            );
            for mat in materials {
                let mid = mat["material_id"].as_i64().unwrap_or(-1);
                let role = mat["role"].as_str().unwrap_or("?");
                let bytes = mat["byte_len"].as_u64().unwrap_or(0);
                let redacted = mat["redacted_reason"]
                    .as_str()
                    .map_or_else(String::new, |r| format!(" [redacted:{r}]"));
                let _ = writeln!(
                    out,
                    "    · #{mid} {role} ({}){redacted}",
                    ui::format_bytes(bytes)
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "{}",
        ui.dim("Use `agmi --json recover inspect --operation <id>` for full machine payload and evidence.")
    );
}

fn render_recovery_ack(out: &mut String, data: &Value, ui: &Ui) {
    if data["batch"] == true {
        let dry_run = data["dry_run"] == true;
        let bucket = data["bucket"]
            .as_str()
            .unwrap_or("historical_unbound_unacknowledged");
        let matched = match data["matched_count"].as_u64() {
            Some(n) => n.to_string(),
            None if data["truncated"] == true => {
                format!("{}+", data["max_batch"].as_u64().unwrap_or(500))
            }
            None => "0".to_owned(),
        };
        let selected = data["selected_count"].as_u64().unwrap_or(0);
        let applied = data["applied"].as_u64().unwrap_or(0);
        let header = if dry_run {
            ui.accent("Bulk acknowledgement preview (dry run):")
        } else {
            ui.ok("Bulk acknowledged uncertain operations:")
        };
        let mut filters = Vec::new();
        if let Some(lane) = data["filters"]["lane"].as_str() {
            filters.push(format!("lane={lane}"));
        }
        if let Some(secs) = data["filters"]["older_than_seconds"].as_u64() {
            filters.push(format!("older_than={}", Ui::format_duration(secs)));
        }
        let filter_str = if filters.is_empty() {
            String::new()
        } else {
            format!(" · filters=[{}]", filters.join(", "))
        };
        let _ = writeln!(
            out,
            "{header} bucket={bucket} · matched={matched} · {}={}{filter_str}",
            if dry_run { "would_ack" } else { "applied" },
            if dry_run { selected } else { applied }
        );
        if data["truncated"] == true {
            let max_b = data["max_batch"].as_u64().unwrap_or(500);
            let _ = writeln!(
                out,
                "  Batch capped at {max_b} operations; rerun to process remaining matching operations."
            );
        }
        if let Some(ids) = data["operation_ids"].as_array()
            && !ids.is_empty()
        {
            let shown: Vec<String> = ids
                .iter()
                .take(16)
                .filter_map(Value::as_i64)
                .map(|id| format!("#{id}"))
                .collect();
            let more = if ids.len() > 16 { "…" } else { "" };
            let _ = writeln!(out, "  Operations: [{}{more}]", shown.join(", "));
        }
        if let Some(at) = data["operator_acknowledged_at"].as_i64() {
            let _ = writeln!(out, "  Acknowledged at: {}", ui.format_datetime(at));
        }
        let _ = writeln!(
            out,
            "  Ledger state remains 'unknown' (ledger_mutated=false, replay_authorized=false)."
        );
        if dry_run {
            let _ = writeln!(out, "  No journal metadata was modified.");
        }
        return;
    }
    let op_id = data["operation_id"]
        .as_i64()
        .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
    let kind = data["kind"].as_str().unwrap_or("unknown");
    let already = if data["already_acknowledged"] == true {
        " (already acknowledged)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "{} {op_id} ({kind}){already}",
        ui.ok("Acknowledged uncertain operation"),
    );
    if let Some(at) = data["operator_acknowledged_at"].as_i64() {
        let _ = writeln!(out, "  Acknowledged at: {}", ui.format_datetime(at));
    }
    let _ = writeln!(
        out,
        "  Ledger state remains 'unknown' (ledger_mutated=false, replay_authorized=false)."
    );
}

fn render_recovery_triage(out: &mut String, data: &Value, ui: &Ui) {
    let total = data["total_unresolved"].as_u64().unwrap_or(0);
    let actionable = data["actionable_count"].as_u64().unwrap_or_else(|| {
        [
            "current_bound",
            "current_unbound",
            "current_model_unknown",
            "historical_unbound_unacknowledged",
        ]
        .iter()
        .map(|k| data["buckets"][*k]["count"].as_u64().unwrap_or(0))
        .sum()
    });
    let retained = data["retained_count"]
        .as_u64()
        .unwrap_or_else(|| total.saturating_sub(actionable));
    let ep_part = data["latest_observed_epoch"]
        .as_u64()
        .map_or_else(String::new, |ep| format!(" · latest_epoch={ep}"));
    let mut filter_bits = Vec::new();
    if let Some(lane) = data["filters"]["lane"].as_str() {
        filter_bits.push(format!("lane={lane}"));
    }
    if let Some(ep) = data["filters"]["epoch"].as_u64() {
        filter_bits.push(format!("epoch={ep}"));
    }
    if data["filters"]["unacknowledged"] == true {
        filter_bits.push("unacknowledged=true".to_owned());
    }
    let filter_part = if filter_bits.is_empty() {
        String::new()
    } else {
        format!(" · filters=[{}]", filter_bits.join(", "))
    };
    let _ = writeln!(
        out,
        "{} actionable={actionable} · retained={retained} · total_unresolved={total}{ep_part}{filter_part} {}",
        ui.bold("Uncertainty triage:"),
        ui.dim("(read-only · replay_authorized=false)")
    );
    if total == 0 {
        let _ = writeln!(
            out,
            "  {} no unresolved operations retained.",
            ui.ok("clear:")
        );
        return;
    }
    let sections = [
        ("current_bound", "Current · bound (reconcilable)"),
        (
            "current_unbound",
            "Current · unbound (reviewable · no safe auto-reconcile)",
        ),
        ("current_model_unknown", "Current · model_unknown"),
        (
            "superseded_model_unknown",
            "Superseded · model_unknown (retained)",
        ),
        (
            "awaiting_checkpoint",
            "Confirmed · awaiting checkpoint finality",
        ),
        (
            "settlement_window_closed",
            "Historical · confirmed (retained · settlement window closed)",
        ),
        (
            "historical_bound",
            "Historical · bound (retained · background reconcilable)",
        ),
        (
            "historical_unbound_unacknowledged",
            "Historical · unbound & unacknowledged (reviewable · non-reconcilable)",
        ),
        (
            "historical_unbound_acknowledged",
            "Historical · unbound & acknowledged (retained · non-reconcilable)",
        ),
        (
            "historical_model_unknown",
            "Historical · model_unknown (retained)",
        ),
    ];
    for (key, base_label) in sections {
        let bucket = &data["buckets"][key];
        let count = bucket["count"].as_u64().unwrap_or(0);
        if count == 0 {
            continue;
        }
        let past_count = bucket["past_epoch_count"].as_u64().unwrap_or(0);
        let label = match (key, past_count) {
            ("current_unbound", p) if p > 0 && p == count => {
                "Past-epoch · unbound (retry-eligible or unassessed; no safe auto-reconcile)"
                    .to_owned()
            }
            ("current_unbound", p) if p > 0 => {
                format!("Active/Past · unbound ({p} past-epoch; no safe auto-reconcile)")
            }
            ("current_bound", p) if p > 0 && p == count => {
                "Past-epoch · bound (reconcilable)".to_owned()
            }
            ("current_bound", p) if p > 0 => {
                format!("Active/Past · bound ({p} past-epoch; reconcilable)")
            }
            ("current_model_unknown", p) if p > 0 && p == count => {
                "Past-epoch · model_unknown (unassessed)".to_owned()
            }
            ("current_model_unknown", p) if p > 0 => {
                format!("Active/Past · model_unknown ({p} past-epoch)")
            }
            _ => base_label.to_owned(),
        };
        let age = bucket["oldest_age_seconds"]
            .as_u64()
            .map_or_else(|| "?".to_owned(), Ui::format_duration);
        let lanes: Vec<String> = bucket["by_lane"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_u64().map(|n| format!("{k}={n}")))
                    .collect()
            })
            .unwrap_or_default();
        let ids: Vec<String> = bucket["sample_operation_ids"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_i64)
                    .map(|id| format!("#{id}"))
                    .collect()
            })
            .unwrap_or_default();
        let more = if bucket["sample_truncated"] == true {
            "…"
        } else {
            ""
        };
        let retired_part = bucket["missing_job_retired_count"]
            .as_u64()
            .filter(|n| *n > 0)
            .map_or_else(String::new, |n| format!(" · retired_404={n}"));
        let _ = writeln!(
            out,
            "  - {} count={count} ({}) · oldest={age}{retired_part} · ids=[{}{more}]",
            ui.bold(&label),
            lanes.join(", "),
            ids.join(", ")
        );
        if let Some(items) = bucket["sample_items"].as_array() {
            let mut diag_bits = Vec::new();
            for item in items.iter().take(3) {
                let Some(id) = item["operation_id"].as_i64() else {
                    continue;
                };
                let ep_tag = (key.starts_with("current_") && item["epoch_relation"] == "past")
                    .then(|| item["epoch"].as_u64().map(|ep| format!("ep={ep} ")))
                    .flatten()
                    .unwrap_or_default();
                let hist: Vec<&str> = item["category_history"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let st = item["last_http_status"].as_u64();
                let cat = item["last_error_category"].as_str();
                if hist.len() > 1 {
                    diag_bits.push(format!("#{id} ({ep_tag}{})", hist.join(" -> ")));
                } else if let (Some(s), Some(c)) = (st, cat) {
                    diag_bits.push(format!("#{id} ({ep_tag}HTTP {s} · {c})"));
                } else if let Some(s) = st {
                    diag_bits.push(format!("#{id} ({ep_tag}HTTP {s})"));
                } else if let Some(c) = cat {
                    diag_bits.push(format!("#{id} ({ep_tag}{c})"));
                } else if !ep_tag.is_empty() {
                    diag_bits.push(format!("#{id} ({})", ep_tag.trim_end()));
                }
            }
            if !diag_bits.is_empty() {
                let _ = writeln!(out, "    diagnostics: {}", diag_bits.join(", "));
            }
        }
        if let Some(path) = bucket["recovery_path"].as_str() {
            let _ = writeln!(out, "    path: {}", ui.dim(path));
        }
    }
    if let Some(note) = data["note"].as_str() {
        let _ = writeln!(out, "{}", ui.dim(note));
    }
}

fn render_releases_list(out: &mut String, data: &Value, ui: &Ui) {
    let count = data["count"].as_u64().unwrap_or(0);
    let root = data["root"]
        .as_str()
        .unwrap_or("~/.local/share/agmi/releases");
    if let Some(total_bytes) = data["total_bytes"].as_u64() {
        let total = ui::format_bytes(total_bytes);
        let _ = writeln!(
            out,
            "{} {count} · {total} total ({root})",
            ui.bold("Managed releases:")
        );
    } else {
        let _ = writeln!(out, "{} {count} ({root})", ui.bold("Managed releases:"));
    }
    if data["update_in_progress"] == true {
        let _ = writeln!(
            out,
            "  {} update transaction (.update-state.json) in progress; pruning is blocked.",
            ui.warn("Notice:")
        );
    } else if data["references_verified"] != false
        && data["process_scan_verified"] != false
        && let Some(reclaim_n) = data["reclaimable_count"].as_u64().filter(|n| *n > 0)
    {
        let reclaim_sz = ui::format_bytes(data["reclaimable_bytes"].as_u64().unwrap_or(0));
        let noun = if reclaim_n == 1 {
            "release"
        } else {
            "releases"
        };
        let _ = writeln!(
            out,
            "  Reclaimable (--keep 2): {reclaim_n} {noun} ({reclaim_sz}) — preview with `agmi releases prune --keep 2 --dry-run`"
        );
    }
    if let Some(orphans) = data["orphaned_temp_count"].as_u64().filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "  Orphaned staging entries: {orphans} (reclaimed on next `agmi releases prune`)"
        );
    }
    let rows = data["releases"].as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        let _ = writeln!(out, "  no managed releases found");
        return;
    }
    for row in rows {
        let id = row["id"].as_str().unwrap_or("?");
        let short_id: String = id.chars().take(16).collect();
        let version = row["version"].as_str().unwrap_or("?");
        let target = row["target"].as_str().unwrap_or("?");
        let size = ui::format_bytes(row["size_bytes"].as_u64().unwrap_or(0));
        let modified = row["modified_at"]
            .as_i64()
            .filter(|t| *t > 0)
            .map_or_else(|| "unknown".to_owned(), |t| ui.format_datetime(t));
        let mut tags = Vec::new();
        if row["current"] == true {
            tags.push(ui.ok("current"));
        }
        if row["rollback_target"] == true {
            tags.push(ui.accent("rollback"));
        }
        if row["active_process"] == true {
            tags.push(ui.warn("active_proc"));
        }
        if row["unit_or_bin_referenced"] == true && row["current"] != true {
            tags.push(ui.warn("referenced"));
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };
        let _ = writeln!(
            out,
            "  {short_id}  v{version:<8} {target}  {size:>9}  {modified}{tag_str}"
        );
    }
}

fn render_releases_prune(out: &mut String, data: &Value, ui: &Ui) {
    let dry_run = data["dry_run"] == true;
    let header = if dry_run {
        ui.accent("Release prune preview (dry run):")
    } else {
        ui.ok("Release prune complete:")
    };
    let keep = data["keep"].as_u64().unwrap_or(2);
    let kept_count = data["kept_count"]
        .as_u64()
        .or_else(|| data["kept"].as_array().map(|a| a.len() as u64))
        .unwrap_or(0);
    let pruned_count = data["pruned_count"]
        .as_u64()
        .or_else(|| data["pruned"].as_array().map(|a| a.len() as u64))
        .unwrap_or(0);
    let reclaimed = ui::format_bytes(data["reclaimed_bytes"].as_u64().unwrap_or(0));
    let orphans = if dry_run {
        data["would_sweep_orphans"]
            .as_u64()
            .or_else(|| data["orphans_swept"].as_u64())
            .unwrap_or(0)
    } else {
        data["orphans_swept"].as_u64().unwrap_or(0)
    };
    let _ = writeln!(
        out,
        "{header} keep={keep} · kept={kept_count} · {}={pruned_count} ({reclaimed}) · {}={orphans}",
        if dry_run { "would_prune" } else { "pruned" },
        if dry_run {
            "would_sweep_orphans"
        } else {
            "orphans_swept"
        }
    );
    if let Some(pruned) = data["pruned"].as_array() {
        for row in pruned {
            let id = row["id"].as_str().unwrap_or("?");
            let short_id: String = id.chars().take(16).collect();
            let version = row["version"].as_str().unwrap_or("?");
            let size = ui::format_bytes(row["size_bytes"].as_u64().unwrap_or(0));
            let verb = if dry_run { "would remove" } else { "removed" };
            let _ = writeln!(out, "  - {verb} {short_id} (v{version}, {size})");
        }
    }
    if dry_run {
        let _ = writeln!(out, "No files were deleted.");
    }
}

fn render_simulate_answer_batch(out: &mut String, data: &Value, ui: &Ui) {
    let confirmed = data["confirmed"] == true;
    let start_ep = fmt_json(&data["epoch_range"]["start"]);
    let end_ep = fmt_json(&data["epoch_range"]["end"]);
    let start_from = data["start_from"].as_str().unwrap_or("fresh");
    let header = if confirmed {
        if data["all_failed"] == true
            || data["aggregate_report_published"] == false
            || data["aggregate_durability_confirmed"] == false
        {
            ui.err("AnswerLoop batch simulation failed:")
        } else if data["partial"] == true {
            ui.warn("AnswerLoop batch simulation partially complete:")
        } else {
            ui.ok("AnswerLoop batch simulation complete:")
        }
    } else {
        ui.accent("AnswerLoop batch simulation preview (dry run):")
    };
    let skipped = data["skipped_epochs"].as_array().map_or(0, Vec::len);
    let _ = writeln!(
        out,
        "{header} epochs {start_ep}-{end_ep} · start_from={start_from} · skipped={skipped} · submits_to_minepoa=false · mutates_production_journal=false"
    );
    if confirmed {
        let dur = data["total_duration_seconds"]
            .as_u64()
            .map_or_else(|| "?".to_owned(), Ui::format_duration);
        let calls_summary = if let Some(exact) = data["total_calls"].as_u64() {
            format!("total_calls={exact}")
        } else {
            format!(
                "calls_used={}+unknown({}) · attempted={}",
                fmt_json(&data["total_calls_used_known"]),
                fmt_json(&data["epochs_with_unknown_calls_used"]),
                fmt_json(&data["total_calls_attempted"]),
            )
        };
        let ident = data["identical_unassessed"].as_u64().unwrap_or(0);
        let ties_part = if ident > 0 {
            format!("{} ({ident} identical_unassessed)", fmt_json(&data["ties"]))
        } else {
            fmt_json(&data["ties"]).into_owned()
        };
        let _ = writeln!(
            out,
            "  Summary:    simulated={} · wins={} losses={} ties={ties_part} undecided={} errors={} · {calls_summary} · duration={dur}",
            fmt_json(&data["epochs_simulated"]),
            fmt_json(&data["wins"]),
            fmt_json(&data["losses"]),
            fmt_json(&data["undecided"]),
            fmt_json(&data["errors"]),
        );
        if let Some(runs) = data["runs"].as_array() {
            for run in runs {
                let ep = fmt_json(&run["epoch"]);
                let op = run["operation_id"]
                    .as_i64()
                    .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
                let verdict = run["verdict"].as_str().unwrap_or("unknown");
                let calls = if run["calls_used"].is_null() {
                    run["calls_attempted"]
                        .as_u64()
                        .map_or_else(|| "?".to_owned(), |n| format!("?({n} attempted)"))
                } else {
                    fmt_json(&run["calls_used"]).into_owned()
                };
                let rdur = run["duration_seconds"]
                    .as_u64()
                    .map_or_else(|| "?".to_owned(), Ui::format_duration);
                if verdict == "error" {
                    let stage = run["failure_stage"].as_str().unwrap_or("failed");
                    let _ = writeln!(
                        out,
                        "  - epoch {ep:<6} op {op:<6} {} · stage={stage} · calls={calls} · {rdur}",
                        ui.status_badge(verdict)
                    );
                } else {
                    let stop = run["stop_reason"].as_str().unwrap_or("-");
                    let route = format_route_short(&run["generation_requested_route"]);
                    let _ = writeln!(
                        out,
                        "  - epoch {ep:<6} op {op:<6} {} · calls={calls} · {rdur} · stop={stop} · route={route}",
                        ui.status_badge(verdict)
                    );
                }
            }
        }
        if let Some(path) = data["report_path"].as_str() {
            if data["aggregate_durability_confirmed"] == false {
                let stage = data["failure_stage"]
                    .as_str()
                    .unwrap_or("aggregate_report_durability_unconfirmed");
                let _ = writeln!(
                    out,
                    "  Report:     {path} (installed, durability unconfirmed; stage={stage})"
                );
            } else {
                let _ = writeln!(out, "  Report:     {path} (private 0600)");
            }
        } else if data["aggregate_report_published"] == false {
            let stage = data["failure_stage"]
                .as_str()
                .unwrap_or("aggregate_report_publication_failed");
            let _ = writeln!(out, "  Report:     publication failed (stage={stage})");
        }
        if let Some(dir) = data["child_report_dir"].as_str() {
            let _ = writeln!(out, "  Per-epoch:  {dir} (private 0600)");
        }
    } else {
        let _ = writeln!(
            out,
            "  Plan:       matched={}/{} epochs · planned_total_calls={} · errors={}",
            fmt_json(&data["epochs_matched"]),
            fmt_json(&data["epochs_requested"]),
            fmt_json(&data["planned_total_calls"]),
            fmt_json(&data["errors"]),
        );
        if let Some(routes) = data["stage_routes"].as_object() {
            for stage in ["pitch", "sharpen", "select"] {
                if let Some(r) = routes.get(stage)
                    && r.is_object()
                {
                    let _ = writeln!(out, "  Route {stage:<7}: {}", format_route_short(r));
                }
            }
        }
        if let Some(runs) = data["runs"].as_array() {
            for run in runs {
                let ep = fmt_json(&run["epoch"]);
                let op = run["operation_id"]
                    .as_i64()
                    .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
                let status = run["status"].as_str().unwrap_or("unknown");
                let calls = fmt_json(&run["planned_max_calls"]);
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {status} · planned_calls={calls}"
                );
            }
        }
        if let Some(agg) = data["aggregate_output"].as_str() {
            let _ = writeln!(out, "  Report:     {agg} (private 0600)");
        } else if let Some(dir) = data["child_report_dir"].as_str() {
            let _ = writeln!(out, "  Report:     {dir}/sim-batch-*.json (private 0600)");
        }
        if let Some(dir) = data["child_report_dir"].as_str() {
            let _ = writeln!(out, "  Per-epoch:  {dir} (private 0600)");
        }
        if let Some(next) = data["next_action"].as_str() {
            let _ = writeln!(out, "  Next:       {next}");
        }
    }
}

fn render_simulate_answer(out: &mut String, data: &Value, ui: &Ui) {
    if data["batch"] == true {
        render_simulate_answer_batch(out, data, ui);
        return;
    }
    let confirmed = data["confirmed"] == true;
    let op_id = data["operation_id"]
        .as_i64()
        .map_or_else(|| "?".to_owned(), |id| format!("#{id}"));
    let start_from = data["start_from"].as_str().unwrap_or("fresh");
    let refused = confirmed
        && (data["execution_disposition"] == "execution_refused"
            || data["report_durability_confirmed"] == false);
    let header = if refused {
        ui.err("AnswerLoop simulation failed:")
    } else if confirmed {
        ui.ok("AnswerLoop simulation complete:")
    } else {
        ui.accent("AnswerLoop simulation preview (dry run):")
    };
    let _ = writeln!(
        out,
        "{header} op {op_id} · start_from={start_from} · submits_to_minepoa=false · mutates_production_journal=false"
    );
    if confirmed {
        if let Some(run_id) = data["run_id"].as_str() {
            let _ = writeln!(out, "  Run ID:     {run_id}");
        }
        let stage_part = data["failure_stage"]
            .as_str()
            .map_or_else(String::new, |s| {
                if let Some(detail) = data["select_failure"].as_str() {
                    format!(" · stage={s} ({detail})")
                } else {
                    format!(" · stage={s}")
                }
            });
        let dur_part = data["duration_seconds"]
            .as_u64()
            .map_or_else(String::new, |s| {
                format!(" · duration={}", Ui::format_duration(s))
            });
        let _ = writeln!(
            out,
            "  Outcome:    stop={}{stage_part} · calls_used={}{dur_part} · winner_slot_id={}",
            data["stop_reason"].as_str().unwrap_or("unknown"),
            fmt_json(&data["calls_used"]),
            fmt_json(&data["winner_slot_id"])
        );
        if data["winner_naturalness"].is_object() {
            let nat_label = format_naturalness_flags(&data["winner_naturalness"])
                .map_or_else(|| ui.ok("clean"), |f| ui.warn(&f));
            let _ = writeln!(out, "  Naturalness: {nat_label}");
        }
        if data["simulated_local_comparison"].is_object() {
            let cmp = &data["simulated_local_comparison"];
            let pref = cmp["preferred"].as_str().unwrap_or("undecided");
            let dec = cmp["decision"].as_str().unwrap_or("-");
            let rc = match (cmp["reason_code"].as_str(), cmp["select_failure"].as_str()) {
                (Some(code), Some(detail)) => format!("{code} ({detail})"),
                (Some(code), None) => code.to_owned(),
                _ => "-".to_owned(),
            };
            let route = format_route_short(&cmp["requested_route"]);
            if cmp["eligibility_assessed"] == false
                && cmp["basis"] == "identical_to_historical_baseline"
            {
                let _ = writeln!(
                    out,
                    "  Comparison: {} · identical to historical baseline (eligibility not independently assessed; official_grade=false)",
                    ui.warn("identical_unassessed")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  Comparison: preferred={} · decision={dec} · reason={rc} · route={route} (official_grade=false)",
                    ui.status_badge(pref)
                );
            }
        }
        if let Some(path) = data["report_path"].as_str() {
            if data["report_durability_confirmed"] == false {
                let stage = data["failure_stage"]
                    .as_str()
                    .unwrap_or("report_durability_unconfirmed");
                let _ = writeln!(
                    out,
                    "  Report:     {path} (installed, durability unconfirmed; stage={stage})"
                );
            } else {
                let _ = writeln!(out, "  Report:     {path} (private 0600)");
            }
        }
    } else {
        let limits = &data["effective_limits"];
        let derived = &limits["derived_calls"];
        let loop_max = &limits["loop_max_calls"];
        let planned_total = &limits["planned_total_calls"];
        let cmp_note = if limits["comparison_select_planned"] == true {
            " (includes +1 comparison Select)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  Plan:       pitches={} · max_sharpen_rounds={} · loop_calls={} (derived={}) · total_planned={}{cmp_note} · run_timeout={}s",
            fmt_json(&data["pitch_count"]),
            fmt_json(&data["max_sharpen_rounds"]),
            fmt_json(loop_max),
            fmt_json(derived),
            fmt_json(planned_total),
            fmt_json(&limits["run_timeout_seconds"]),
        );
        if data["budget_override"].is_object() {
            let _ = writeln!(
                out,
                "  {}   simulation CLI flags override configured call cap.",
                ui.accent("Override:")
            );
        }
        if let Some(clamped) = data["budget_clamped"].as_object() {
            let c_derived = clamped
                .get("derived_calls")
                .map(fmt_json)
                .unwrap_or_else(|| fmt_json(derived));
            let c_cap = clamped
                .get("effective_loop_max_calls")
                .map(fmt_json)
                .unwrap_or_else(|| fmt_json(loop_max));
            let _ = writeln!(
                out,
                "  {}    derived plan needs {c_derived} calls but effective loop cap is {c_cap} (later pitches/sharpening may be skipped).",
                ui.warn("Budget:")
            );
        }
        if let Some(routes) = data["stage_routes"].as_object() {
            for stage in ["pitch", "sharpen", "select"] {
                if let Some(r) = routes.get(stage)
                    && r.is_object()
                {
                    let _ = writeln!(out, "  Route {stage:<7}: {}", format_route_short(r));
                }
            }
        }
        if let Some(agg) = data["aggregate_output"].as_str() {
            let _ = writeln!(out, "  Report:     {agg} (private 0600)");
        } else if let Some(dir) = data["child_report_dir"].as_str() {
            let _ = writeln!(out, "  Report:     {dir}/sim-batch-*.json (private 0600)");
        }
        if let Some(dir) = data["child_report_dir"].as_str() {
            let _ = writeln!(out, "  Per-epoch:  {dir} (private 0600)");
        }
        if let Some(next) = data["next_action"].as_str() {
            let _ = writeln!(out, "  Next:       {next}");
        }
    }
}

fn render_install_or_service(out: &mut String, kind: &str, data: &Value, ui: &Ui) {
    let evidence = data.get("installation").unwrap_or(data);
    let is_status = kind == "service"
        && (data["plan"]["arguments"][1] == "status" || evidence["stage"] == "status");
    let installed_release = data["manager"]["installed_release"].as_str();
    let short_rel = |id: &str| -> String { id.chars().take(16).collect() };
    if is_status {
        let installed_label = installed_release.map_or_else(|| "none".to_owned(), short_rel);
        let _ = writeln!(
            out,
            "{} installed_release={installed_label}",
            ui.bold("Service status:")
        );
    } else {
        let _ = writeln!(
            out,
            "{kind}: stage={}, activation={}, service={}",
            evidence["stage"], evidence["activation"], evidence["service"]
        );
    }
    if data["dry_run"] == true {
        let _ = writeln!(out, "Dry run: no installer changes.");
    }
    if data["manager"].is_object() {
        for (label, field) in [
            ("Controller", "controller"),
            ("Last health probe", "health_probe"),
            ("Health timer", "health_timer"),
        ] {
            let unit = &data["manager"][field];
            let _ = write!(
                out,
                "{label}: {}/{}",
                unit["active"].as_str().unwrap_or("unavailable"),
                unit["substate"].as_str().unwrap_or("unavailable")
            );
            if let Some(ufs) = unit["unit_file_state"]
                .as_str()
                .filter(|state| *state != "unavailable")
            {
                let _ = write!(out, "; unit_file_state {ufs}");
                if matches!(field, "controller" | "health_timer")
                    && unit["active"].as_str() == Some("active")
                    && ufs != "enabled"
                {
                    let _ = write!(out, " (not enabled for boot; run `agmi service enable`)");
                }
            }
            if let Some(loaded) = unit["loaded_release"].as_str() {
                let _ = write!(out, "; release {}", short_rel(loaded));
                if let Some(installed) = installed_release
                    && loaded != installed
                {
                    let _ = write!(
                        out,
                        " ({})",
                        ui.warn(&format!("mismatch vs installed {}", short_rel(installed)))
                    );
                }
            }
            if let Some(pid) = unit["pid"].as_u64() {
                let _ = write!(out, "; PID {pid}");
            }
            if let Some(result) = unit["result"].as_str() {
                let _ = write!(out, "; result {result}");
            }
            if let Some(code) = unit["exit_code"].as_i64() {
                let _ = write!(out, "; exit {code}");
            }
            if let Some(error) = unit["error"].as_str() {
                let _ = write!(out, "; {error}");
            }
            let _ = writeln!(out);
        }
    } else if is_status && let Some(output) = data["output"].as_str() {
        let _ = write!(out, "{output}");
    }
}

fn render_release_notice(out: &mut String, data: &Value, ui: &Ui) {
    let notice = &data["release_advisory"];
    if !notice.is_object() {
        return;
    }
    let availability = notice["availability"].as_str().unwrap_or("unknown");
    let freshness = notice["freshness"].as_str().unwrap_or("unavailable");
    let _ = write!(out, "Release: {availability}; evidence={freshness}");
    if let Some(reason) = notice["reason"].as_str() {
        let _ = write!(out, "; reason={reason}");
    }
    if let Some(version) = notice["latest_version"].as_str() {
        let _ = write!(out, "; latest_recorded={version}");
    }
    if let Some(checked_at) = notice["checked_at"].as_i64() {
        let _ = write!(out, "; checked {}", ui.format_ts(checked_at));
    }
    match notice["next_action"]["kind"].as_str() {
        Some("update") if availability == "available" && freshness == "fresh" => {
            let _ = write!(out, "; agmi update");
        }
        Some("inspect_service") => {
            let _ = write!(out, "; inspect service with agmi service status");
        }
        Some("use_install_owner") => {
            let _ = write!(out, "; use installation owner");
        }
        Some("check") => {
            let _ = write!(out, "; agmi update --check");
        }
        Some("unavailable") => {
            let _ = write!(out, "; release action unavailable");
        }
        _ => {}
    }
    if notice["background"]["enabled"] == false {
        let _ = write!(out, "; automatic checks disabled");
    }
    let _ = writeln!(out);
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

fn render_core_row(out: &mut String, data: &Value, ui: &Ui) {
    let component = &data["components"]["controller"];
    let root = &data["intervention"];
    if let Some(state) = component["state"].as_str() {
        let _ = write!(out, "Core: {}", ui.status_badge(state));
        if state != "ok" {
            let _ = write!(out, " ({})", join_reasons(component));
        }
    } else {
        let _ = write!(
            out,
            "Core: ready={}",
            fmt_json(&root["controller"]["ready"])
        );
    }
    let controller = &root["controller"];
    if let Some(reason) = controller["reason"].as_str() {
        let _ = writeln!(
            out,
            "; {} ({reason}); {}/{}/{}",
            intervention_label(&controller["status"]),
            controller["owner"].as_str().unwrap_or("unknown"),
            controller["run_mode"].as_str().unwrap_or("unknown"),
            controller["state"].as_str().unwrap_or("unknown")
        );
    } else {
        let _ = writeln!(out);
    }
    if let Some(gate) = inspection_gate(data) {
        let _ = writeln!(
            out,
            "Shared prerequisite: {gate}; lane recovery paths remain conditional."
        );
    }
}

fn render_lane_row(out: &mut String, data: &Value, lane: &str, ui: &Ui) {
    let work = &data["work"][lane];
    let intervention = &work["intervention"];
    let component = &data["components"][lane];
    let state = component["state"].as_str();
    let progress = work["progress"].as_str().unwrap_or("unknown");
    let _ = write!(
        out,
        "- {}: {}; {}; {}",
        ui.bold(lane),
        lane_mode_human(data, lane),
        ui.status_badge(progress),
        intervention_label(&intervention["status"])
    );
    if intervention["status"] != "none_required" {
        let _ = write!(out, " ({})", intervention_reason(intervention));
    }
    if let Some(state) = state {
        let _ = write!(out, "; {}", ui.status_badge(state));
        if !matches!(state, "ok" | "disabled") {
            let _ = write!(out, " ({})", join_reasons(component));
            if let Some(age) = component["age_seconds"].as_u64() {
                let _ = write!(out, "; age={}", Ui::format_duration(age));
            }
        }
    }
    let admission = work["admission"]["state"].as_str().unwrap_or("unknown");
    let _ = write!(out, "; local admission={admission}");
    let continuation = &work["continuation"];
    if let Some(state) = continuation["state"].as_str() {
        let _ = write!(out, "; continuation={state}");
        if let Some(target) = continuation["target"]
            .as_str()
            .filter(|target| *target != "none")
        {
            let _ = write!(out, " ({target})");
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
        let _ = write!(out, "; {eligible}/{total} candidates");
        if let Some(caps) = assessment["exclusions"]["model_budget_exhausted"].as_u64() {
            let _ = write!(out, ", {caps} attempt caps");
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
        let _ = write!(out, "; {label}: {owner}/{purpose}");
        if let Some(id) = observation["operation_id"].as_i64() {
            let _ = write!(out, " for local operation #{id}");
        }
        if let Some(at) = observation["not_before"].as_i64() {
            let _ = write!(out, " not before {}", ui.format_ts(at));
            if let Some(label) = observation["floor_kind"].as_str().and_then(floor_label) {
                let _ = write!(out, " ({label})");
            }
        } else if observation["status"] == "in_flight" {
            let _ = write!(out, " (in flight)");
        } else if observation["status"] == "eligible" {
            let _ = write!(out, " (eligible; poll time not guaranteed)");
        } else {
            let _ = write!(out, " (timing not established)");
        }
        if observation["http_status"] == 404 {
            let _ = write!(out, "; HTTP 404, outcome unknown");
            if observation["historical_cadence_qualified"] == true {
                let _ = write!(out, "; historical polling eligible");
            }
            match observation["scope"].as_str() {
                Some("current") => {
                    let _ = write!(out, "; current dependency");
                }
                Some("background") => {
                    let _ = write!(out, "; background recovery");
                }
                _ => {}
            }
        }
    } else if observation["status"] == "no_safe_binding" {
        let _ = write!(out, "; no safe reconciliation read");
    } else if observation["status"] == "truncated" {
        let _ = write!(out, "; reconciliation read evidence incomplete");
    } else if intervention["status"] == "automatic_recovery"
        && let Some(at) = intervention["next_at"].as_i64()
    {
        let _ = write!(out, "; next {}", ui.format_ts(at));
    }
    let missing = work
        .get("required_missing_observation")
        .or_else(|| intervention.get("missing_observation"));
    if let Some(missing) = missing
        && observation["operation_id"] != missing["operation_id"]
        && let Some(id) = missing["operation_id"].as_i64()
    {
        let _ = write!(
            out,
            "; required read for local operation #{id} returned HTTP 404; outcome unknown"
        );
    }
    if intervention["reason"] != "shared_server_restriction"
        && let Some(label) = retry_floor_label(intervention)
    {
        let _ = write!(out, "; {label}");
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
            let _ = write!(out, "; {label}={}", ui.format_ts(at));
        }
    }
    if intervention["resolution"] == "polling_not_guaranteed" && observation["http_status"] != 404 {
        let _ = write!(out, "; at least one bound read returned 404");
        if intervention["status"] == "automatic_recovery"
            && matches!(
                intervention["next_action"].as_str(),
                Some("read_job" | "read_receipt" | "await_reconciliation")
            )
        {
            let _ = write!(out, "; polling continues, outcome unknown");
        } else {
            let _ = write!(out, "; outcome unknown");
        }
    }
    if let Some(ids) = intervention["blocker_ids"]
        .as_array()
        .filter(|ids| !ids.is_empty())
    {
        let _ = write!(out, "; blocking local operations:");
        for id in ids.iter().filter_map(Value::as_i64) {
            let _ = write!(out, " #{id}");
        }
        if intervention["release_truncated"] == true {
            let _ = write!(out, " (list incomplete)");
        }
    } else if intervention["release_truncated"] == true {
        let _ = write!(out, "; blocking operation IDs omitted; use --verbose");
    }
    let model = &work["model"];
    if model["current_route"] == true {
        match model["failure_category"].as_str() {
            Some("artifact_grade_invalid") => {
                let _ = write!(out, "; completed inference returned an invalid grade");
                if let Some(detail) = model["grade_failure"].as_str() {
                    let _ = write!(out, " ({detail})");
                }
            }
            Some("artifact_select_invalid") => {
                let _ = write!(
                    out,
                    "; completed inference returned an invalid select verdict"
                );
                if let Some(detail) = model["select_failure"].as_str() {
                    let _ = write!(out, " ({detail})");
                }
            }
            Some("native_stream_failed") => {
                let _ = write!(out, "; native stream failed, execution outcome unknown");
            }
            _ => {}
        }
    }
    let _ = writeln!(out);
}

fn render_unrepresented_issues(out: &mut String, data: &Value) {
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
                let _ = write!(out, "Issues:");
                printed = true;
            }
            let _ = write!(out, " {code}");
        }
    }
    if printed {
        let _ = writeln!(out);
    }
}

fn render_risk_caveat(out: &mut String, data: &Value, ui: &Ui) {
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
            Some(count) => {
                let _ = writeln!(out, "Risk: {label}={count} (retained uncertainty).");
            }
            None => {
                let _ = writeln!(out, "Risk: {label}=unknown.");
            }
        }
    }
    if let Some(count) = data["participation"]["risk_admissions"].as_u64()
        && count > 0
    {
        let _ = writeln!(out, "Risk admissions: {count} (retained history).");
    }
    if let Some(count) = data["risk"]["background_remote_work"].as_u64()
        && count > 0
    {
        let _ = writeln!(
            out,
            "Background follow-up: {count} remote operations; retained risk, not current participation blockers."
        );
    }
    if data["healthy"] == true && data["attention_required"] == true {
        let _ = writeln!(
            out,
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
                let _ = write!(
                    out,
                    "Risk policy: retained uncertainty does not block distinct fresh work in"
                );
                first = false;
            }
            let _ = write!(out, " {}", lane.as_str());
        }
    }
    if !first {
        let _ = writeln!(out, "; same-work replay remains fenced.");
    }
    if let Some(warnings) = data["warnings"].as_array()
        && !warnings.is_empty()
    {
        let _ = write!(out, "Warnings:");
        for warning in warnings.iter().filter_map(Value::as_str) {
            let _ = write!(out, " {}", ui.warn(warning));
        }
        let _ = writeln!(out);
    }
    if data["components"]["api"]["resources_truncated"] == true || data["reads_truncated"] == true {
        let _ = writeln!(
            out,
            "Coverage: recorded reads truncated; this view is not exhaustive."
        );
    }
    let _ = writeln!(
        out,
        "{}",
        ui.dim("Local evidence and recorded reads are not live probes, permits or settlement.")
    );
}

fn render_doctor_repairs(out: &mut String, data: &Value, ui: &Ui) {
    let repairs = &data["repairs"];
    let count_u64 = |key: &str| repairs["counts"][key].as_u64();
    if data["repair_requested"] == false
        && count_u64("eligible") == Some(0)
        && count_u64("ineligible") == Some(0)
        && count_u64("applied") == Some(0)
        && count_u64("skipped") == Some(0)
        && repairs["failure"].is_null()
        && matches!(
            repairs["restoration"]["manager_action"].as_str(),
            None | Some("none")
        )
    {
        let _ = writeln!(out, "{} not requested (0 eligible).", ui.bold("Repairs:"));
        return;
    }
    let count = |key: &str| {
        repairs["counts"][key]
            .as_u64()
            .map_or("unknown".to_owned(), |total| total.to_string())
    };
    let _ = writeln!(
        out,
        "{} requested={}; eligible={}, ineligible={}, applied={}, skipped={}",
        ui.bold("Repairs:"),
        fmt_json(&data["repair_requested"]),
        count("eligible"),
        count("ineligible"),
        count("applied"),
        count("skipped")
    );
    if !repairs["failure"].is_null() {
        let _ = writeln!(out, "Repair failure: {}", fmt_json(&repairs["failure"]));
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
        let _ = writeln!(
            out,
            "Restoration: runtime={runtime} manager={manager}; {verified}"
        );
        if runtime == "restored"
            && restoration["verified"] == true
            && data["intervention"]["controller"]["ready"] != true
        {
            let _ = writeln!(
                out,
                "Fresh controller observation is still pending; applied repairs never imply participation."
            );
        }
    }
    let mut seen = std::collections::HashSet::<String>::new();
    for key in ["applied", "eligible", "skipped", "ineligible"] {
        for row in repairs[key].as_array().into_iter().flatten() {
            let op_prefix = row["operation_id"]
                .as_i64()
                .map_or_else(String::new, |id| format!("op #{id} "));
            let kind = row["kind"].as_str().unwrap_or("");
            if row["classification"] == "legacy_429_policy_refusal" {
                let line = format!(
                    "  {key}: {op_prefix}{kind} legacy 429 policy refusal; original response body was not retained"
                );
                if seen.insert(line.clone()) {
                    let _ = writeln!(out, "{line}");
                }
            }
            for field in ["classification", "reason", "evidence_limit"] {
                if let Some(value) = row[field].as_str()
                    && value != "eligible"
                {
                    let line = format!("  {key}: {op_prefix}{value}");
                    if seen.insert(line.clone()) {
                        let _ = writeln!(out, "{line}");
                    }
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
        let _ = writeln!(
            out,
            "Skipped and ineligible outcomes remain unresolved evidence."
        );
    }
    let _ = writeln!(
        out,
        "{}",
        ui.dim("Repair counts are local outcomes, not proof of current participation or remote success. Identity normalization retains uncertainty; it does not verify identity or repair credentials.")
    );
}

fn render_next(out: &mut String, data: &Value, ui: &Ui) {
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
    let _ = writeln!(out, "{}", ui.bold("Next:"));
    render_actions(out, &json!(combined), ui);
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
    if let Some(op_id) = error["details"]["active_operation_id"].as_i64() {
        let ep_part = error["details"]["active_epoch"]
            .as_u64()
            .map_or_else(String::new, |ep| format!(" (epoch {ep})"));
        let deadline_part = error["details"]["run_deadline_at"]
            .as_i64()
            .map_or_else(String::new, |ts| {
                format!(" · deadline {}", Ui::detect().format_ts(ts))
            });
        eprintln!("Active AnswerLoop: op #{op_id}{ep_part}{deadline_part}");
    } else if let Some(op_id) = error["details"]["last_observed_operation_id"].as_i64() {
        let ep_part = error["details"]["last_observed_epoch"]
            .as_u64()
            .map_or_else(String::new, |ep| format!(" (epoch {ep})"));
        let deadline_part = error["details"]["last_observed_run_deadline_at"]
            .as_i64()
            .map_or_else(String::new, |ts| {
                format!(" · deadline {}", Ui::detect().format_ts(ts))
            });
        eprintln!(
            "Last observed AnswerLoop (latest probe busy, current state unverified): op #{op_id}{ep_part}{deadline_part}"
        );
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

fn render_lane_control(out: &mut String, control: &Value, _ui: &Ui) {
    let desired = &control["desired"];
    let _ = writeln!(
        out,
        "Lane {}: desired paused={}, control revision={}, token={}",
        desired["lane_id"].as_str().unwrap_or("unknown"),
        desired["paused"],
        desired["control_revision"],
        desired["control_token"].as_str().unwrap_or("unavailable")
    );
    let _ = writeln!(
        out,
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
    let _ = writeln!(
        out,
        "  Observation: at={}, valid_until={}, control_revision={}, accepted_config_revision={}",
        control["observed_admission"]["observed_at"],
        control["observed_admission"]["valid_until"],
        control["observed_admission"]["observed_control_revision"],
        control["observed_admission"]["accepted_config_revision"]
    );
    if control["fence_ack"].is_object() {
        let _ = writeln!(
            out,
            "  Local admission fence: acknowledged={}, changed={}, committed_at={}",
            control["fence_ack"]["acknowledged"],
            control["fence_ack"]["changed"],
            control["fence_ack"]["committed_at"]
        );
    }
    let _ = writeln!(
        out,
        "  Dispatch uncertainty: unsettled intent={}, ids={}, ids_truncated={}, unresolved sent={}",
        control["dispatch_uncertainty"]["dispatch_intent_unsettled_count"],
        control["dispatch_uncertainty"]["dispatch_intent_unsettled_ids"],
        control["dispatch_uncertainty"]["ids_truncated"],
        control["dispatch_uncertainty"]["unresolved_sent_count"]
    );
    let _ = writeln!(
        out,
        "  not_closed is not open; observations are not permits. A fence does not cancel or settle earlier work."
    );
}

fn render_intervention(out: &mut String, data: &Value, ui: &Ui) {
    let root = &data["intervention"];
    let _ = writeln!(
        out,
        "Intervention: {}; unattended={}; controller_ready={}",
        intervention_label(&root["status"]),
        root["unattended"],
        root["controller"]["ready"]
    );
    for name in ["answer", "judge", "mine"] {
        let work = &data["work"][name];
        let intervention = &work["intervention"];
        let _ = writeln!(
            out,
            "- {name}: {}; {} ({})",
            work["progress"].as_str().unwrap_or("unknown"),
            intervention_label(&intervention["status"]),
            intervention["reason"]
                .as_str()
                .unwrap_or("evidence_unavailable")
        );
        let _ = writeln!(
            out,
            "  Evidence: controller_fresh={}, observation_fresh={}, next_at={}",
            intervention["evidence_fresh"],
            intervention["observation_fresh"],
            intervention["next_at"]
        );
        render_actions(out, &work["next_actions"], ui);
    }
    let _ = writeln!(
        out,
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

/// Recursively sanitize diagnostic JSON before printing in human `--verbose` mode so
/// lane CAS tokens and `--expected-control` mutation argv never appear in human output.
pub(crate) fn sanitize_for_human(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "control_token" && v.is_string() {
                    out.insert(k.clone(), json!("<redacted; inspect via agmi lane show>"));
                } else if k == "next_actions"
                    && let Some(actions) = v.as_array()
                {
                    out.insert(
                        k.clone(),
                        Value::Array(actions.iter().map(sanitized_step).collect()),
                    );
                } else {
                    out.insert(k.clone(), sanitize_for_human(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_for_human).collect()),
        other => other.clone(),
    }
}

/// Format verbose human diagnostic JSON using the single shared disclosure boundary
/// (`sanitize_for_human`), used by both one-shot `--verbose` and `status --watch --verbose`.
pub(crate) fn format_verbose_human(value: &Value) -> String {
    let safe_data = sanitize_for_human(value);
    format!(
        "{}\n",
        serde_json::to_string_pretty(&safe_data).expect("diagnostic JSON")
    )
}

pub(super) fn sanitized_step(step: &Value) -> Value {
    if step["kind"].as_str() == Some("command")
        && let Some(lane) = token_lane(&step["argv"])
    {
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

pub(super) fn render_wait(until: &Value, ui: &Ui) -> String {
    match until.as_i64() {
        Some(deadline) => {
            format!(
                "Wait until {} (Unix timestamp {deadline}; reported deadline)",
                ui.format_ts(deadline)
            )
        }
        None => "Retry time unknown; inspect local evidence.".to_owned(),
    }
}

fn render_actions(out: &mut String, actions: &Value, ui: &Ui) {
    let mut seen: Vec<String> = Vec::new();
    let mut index = 0;
    for step in actions.as_array().into_iter().flatten() {
        let description = match step["kind"].as_str() {
            Some("command") => render_argv(&step["argv"]),
            Some("wait") => render_wait(&step["until"], ui),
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
        let _ = writeln!(
            out,
            "{index}. {description}{}",
            if step["authorization_required"] == true {
                " [explicit authorization required]"
            } else {
                ""
            }
        );
    }
}

#[cfg(test)]
pub(super) fn print_actions(actions: &Value) {
    let mut out = String::new();
    render_actions(&mut out, actions, &Ui::detect());
    let _ = ui::write_stdout_safe(&out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn past_epoch_current_unbound_renders_past_label_not_current() {
        let data = json!({
            "total_unresolved": 1,
            "latest_observed_epoch": 177,
            "filters": {},
            "buckets": {
                "current_unbound": {
                    "count": 1,
                    "past_epoch_count": 1,
                    "by_lane": {"answer": 1},
                    "oldest_age_seconds": 3600,
                    "sample_operation_ids": [2350],
                    "sample_items": [{
                        "operation_id": 2350,
                        "kind": "answer",
                        "state": "unknown",
                        "epoch": 175,
                        "epoch_relation": "past",
                        "acknowledged": false,
                        "last_error_category": "timeout"
                    }],
                    "sample_truncated": false
                }
            }
        });
        let mut out = String::new();
        render_recovery_triage(&mut out, &data, &Ui::fixed(10_000));
        assert!(
            out.contains("Past-epoch · unbound"),
            "expected Past-epoch label: {out}"
        );
        assert!(
            !out.contains("Current · unbound"),
            "must not mislabel epoch 175 as Current when latest_epoch=177: {out}"
        );
        assert!(out.contains("ep=175"), "expected past epoch tag: {out}");
    }

    #[test]
    fn active_in_flight_health_summary_wording_distinguishes_in_flight_from_timed_wait() {
        let data = json!({
            "healthy": false,
            "controller": {"component_state": "ok", "state": "running", "reload_blocked": false},
            "participation": {"status": "degraded_waiting_automatically", "wait_kind": "active_in_flight"},
            "next_actions": [],
            "lanes": {}
        });
        let headline = summary_binding_axis(&data, &Ui::fixed(10_000));
        assert!(
            headline.contains("Upstream request in flight"),
            "expected active in-flight wording: {headline}"
        );
    }

    #[test]
    fn epoch_and_operations_list_render_stage_routes_headroom_local_select_and_lint_flags() {
        let epoch_data = json!({
            "work_epoch": 177,
            "close_epoch": null,
            "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
            "account_close_reward": {"status": "unknown"},
            "rows": [{
                "operation_id": 42,
                "kind": "answer",
                "work_epoch": 177,
                "local_effect": "final",
                "settlement": {"status": "unknown"},
                "mining": {"status": "not_recorded", "attested": null},
                "answerloop": {
                    "status": "completed_winner",
                    "stop_reason": "plan_completed",
                    "slots_executed": 3,
                    "slots_recorded": 3,
                    "max_calls_per_run": 5,
                    "stages": {"pitch": 1, "sharpen": 1, "select": 1},
                    "duration_seconds": 120,
                    "deadline_headroom_seconds": 45,
                    "winner_local_select_grade": 3,
                    "stage_routes": {
                        "pitch": {
                            "requested": {"harness": "omp", "provider": "openrouter", "model": "qwen/qwen3-max"},
                            "observed": {"provider": "openrouter", "model": null, "winner_model": "qwen/qwen3-max-2026"}
                        },
                        "select": {
                            "requested": {"harness": "hermes", "provider": "zai", "model": "glm-5"},
                            "observed": {"provider": "zai", "model": "glm-5"}
                        }
                    },
                    "slots": [
                        {"slot_index": 0, "stage": "pitch", "outcome": "captured", "duration_seconds": 50},
                        {"slot_index": 1, "stage": "sharpen", "outcome": "captured", "duration_seconds": 40},
                        {"slot_index": 2, "stage": "select", "outcome": "captured", "duration_seconds": 30}
                    ],
                    "validation_rejections": {}
                }
            }]
        });
        let mut epoch_out = String::new();
        render_epoch(&mut epoch_out, &epoch_data, &Ui::fixed(10_000));
        assert!(
            epoch_out.contains("headroom_est=+45s"),
            "missing headroom estimate: {epoch_out}"
        );
        assert!(
            epoch_out.contains("local_select=3/3 (not jury)"),
            "missing local select grade label: {epoch_out}"
        );
        assert!(
            epoch_out.contains("pitch=req(omp:qwen/qwen3-max)/obs(winner:qwen/qwen3-max-2026)"),
            "OMP null-honest route missing: {epoch_out}"
        );
        assert!(
            epoch_out.contains("select=req(hermes:glm-5)/obs(glm-5)"),
            "select route missing: {epoch_out}"
        );
        assert!(
            epoch_out.contains(
                "slots: #0 pitch captured 50s · #1 sharpen captured 40s · #2 select captured 30s"
            ),
            "per-slot timings missing: {epoch_out}"
        );

        let ops_data = json!({
            "operations": [{
                "operation_id": 42,
                "kind": "answer",
                "state": "final",
                "epoch": 177,
                "updated_at": 9990,
                "has_job_id": true,
                "has_txid": true,
                "acknowledged": false,
                "naturalness": {
                    "one_word_sentence_triplet": true,
                    "crammed_all_words_single_sentence": false,
                    "high_history_overlap": false,
                    "max_history_trigram_overlap_pct": 12
                }
            }]
        });
        let mut ops_out = String::new();
        render_operations_list(&mut ops_out, &ops_data, &Ui::fixed(10_000));
        assert!(
            ops_out.contains("lint=[triplet]"),
            "missing naturalness lint flags in operations list: {ops_out}"
        );
    }
}
