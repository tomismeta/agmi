use super::ui::{self, Ui};
use super::{inspection_gate, render_argv, token_lane};
use agmi::capability::LaneId;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::fmt::Write as _;

pub(crate) fn human(kind: &str, data: &Value) -> std::io::Result<()> {
    ui::write_stdout_safe(&render_human(kind, data, &Ui::detect()))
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
                str_or(&data["account"], "the requested account"),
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
                str_or(&data["run_mode"], "unknown")
            );
        }
        "lane_show" | "lane_pause" | "lane_resume" => render_lane_control(&mut out, data),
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

fn str_or<'a>(v: &'a Value, fallback: &'a str) -> &'a str {
    v.as_str().unwrap_or(fallback)
}

fn opt_u64(v: &Value, fallback: &str) -> String {
    v.as_u64()
        .map_or_else(|| fallback.to_owned(), |n| n.to_string())
}

fn op_hash(v: &Value) -> String {
    v.as_i64()
        .map_or_else(|| "?".to_owned(), |id| format!("#{id}"))
}

fn short_chars(s: &str, max: usize, ellipsis: bool) -> String {
    if ellipsis && s.chars().count() > max {
        let prefix: String = s.chars().take(max).collect();
        format!("{prefix}…")
    } else {
        s.chars().take(max).collect()
    }
}

fn opt_dur(v: &Value, fallback: &str) -> String {
    v.as_u64()
        .map_or_else(|| fallback.to_owned(), Ui::format_duration)
}

fn join_strs(v: &Value, sep: &str) -> Option<String> {
    let items: Vec<&str> = v.as_array()?.iter().filter_map(Value::as_str).collect();
    (!items.is_empty()).then(|| items.join(sep))
}

fn anchor_ui(data: &Value, ui: &Ui) -> Ui {
    data["checked_at"]
        .as_i64()
        .map_or(*ui, |at| ui.with_now(at))
}

fn epoch_label(data: &Value, unknown_ans: &str) -> String {
    match data["current_epoch"]["epoch"].as_u64() {
        Some(ep) => {
            let ans = match data["current_epoch"]["answered"].as_bool() {
                Some(true) => "answered",
                Some(false) => "unanswered",
                None => unknown_ans,
            };
            format!(" · epoch {ep} ({ans})")
        }
        None => String::new(),
    }
}

fn render_status(out: &mut String, data: &Value, ui: &Ui) {
    let ui = &anchor_ui(data, ui);
    let op_status = str_or(&data["operational"]["status"], "unknown");
    let _ = writeln!(
        out,
        "{} [{}] initialized={} paused={}{} {}",
        ui.bold("Local status:"),
        ui.status_badge(op_status),
        fmt_json(&data["initialized"]),
        fmt_json(&data["paused"]),
        epoch_label(data, "status unknown"),
        ui.dim("(local evidence only)")
    );
    let mut recency = Vec::new();
    for (key, label) in [
        ("heartbeat_age_seconds", "heartbeat"),
        ("observation_age_seconds", "observation"),
    ] {
        if let Some(secs) = data[key].as_u64() {
            recency.push(format!("{label} {} ago", Ui::format_duration(secs)));
        }
    }
    let detail = if recency.is_empty() {
        "default diagnostic thresholds; state filesystem not assessed".to_owned()
    } else {
        format!(
            "{}; default diagnostic thresholds; state filesystem not assessed",
            recency.join(" · ")
        )
    };
    let _ = writeln!(
        out,
        "Operational: {} ({detail}).",
        ui.status_badge(op_status)
    );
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
    let _ = writeln!(
        out,
        "Operational: {}",
        ui.status_badge(str_or(&data["operational"]["status"], "unknown"))
    );

    let ctrl_state = str_or(&data["components"]["controller"]["state"], "unknown");
    let disk = data["state_free_mib"].as_u64().map_or_else(
        || {
            str_or(
                &data["assessment_scope"]["state_filesystem"],
                "not_assessed",
            )
            .to_owned()
        },
        |mib| format!("{mib} MiB free"),
    );
    let reload = match data["reload_blocked"]
        .as_bool()
        .or_else(|| data["effective_runtime"]["reload_blocked"].as_bool())
    {
        Some(true) => ui.warn("blocked"),
        Some(false) => ui.ok("ok"),
        None => ui.dim("unknown"),
    };
    let _ = write!(
        out,
        "  {}         controller={} · disk={disk} · reload={reload}",
        ui.bold("Local:"),
        ui.status_badge(ctrl_state)
    );
    if let Some(fault) = data["work"]["answer"]["answerloop"]["last_prelaunch_fault"].as_str() {
        let _ = write!(out, " · answerloop_prelaunch_fault={}", ui.err(fault));
    }
    let _ = writeln!(out);

    let reads_state = if data["reads_truncated"] == true
        || data["components"]["api"]["resources_truncated"] == true
    {
        ui.warn("truncated")
    } else if !data["components"]["api"]["lanes"].is_object() {
        ui.dim("details_omitted")
    } else if data["components"]["api"]["identity"]["state"]
        .as_str()
        .is_some_and(|s| s != "ok")
        || LaneId::NAMES.iter().any(|l| {
            data["components"]["api"]["lanes"][*l]["state"]
                .as_str()
                .is_some_and(|s| !matches!(s, "ok" | "disabled"))
        })
    {
        ui.warn("degraded")
    } else {
        ui.ok("clear")
    };
    let restrictions = data["request_restrictions_count"]
        .as_u64()
        .or_else(|| {
            data["request_restrictions"]
                .as_array()
                .map(|r| r.len() as u64)
        })
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    let _ = writeln!(
        out,
        "  {}      identity={} · reads={reads_state} · restrictions={restrictions}",
        ui.bold("Upstream:"),
        ui.status_badge(str_or(&data["hosted_identity"]["status"], "unknown"))
    );

    let eff = data
        .pointer("/risk/unresolved_effects")
        .or_else(|| data.pointer("/participation/unresolved_count"))
        .map_or_else(|| "unknown".to_owned(), |v| opt_u64(v, "unknown"));
    let mdl = opt_u64(&data["risk"]["unresolved_model_attempts"], "unknown");
    let bg = opt_u64(&data["risk"]["background_remote_work"], "unknown");
    let risk_tags: Vec<&str> = [
        "historical_outcome_uncertain",
        "acknowledged_historical_uncertainty",
        "settlement_window_closed",
    ]
    .into_iter()
    .filter(|tag| {
        data["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|v| v == *tag))
    })
    .collect();
    let _ = write!(
        out,
        "  {} unresolved_effects={eff} · model_attempts={mdl} · background={bg}",
        ui.bold("Retained risk:")
    );
    if !risk_tags.is_empty() {
        let _ = write!(out, " · notes={}", risk_tags.join(","));
    }
    let _ = writeln!(out);
    render_diagnostic_tail(out, data, ui, false);
}

fn ctrl_upstream_ok(data: &Value) -> bool {
    let comp = str_or(&data["controller"]["component_state"], "unknown");
    let state = str_or(&data["controller"]["state"], "unknown");
    (comp == "ok"
        || (comp == "unknown" && data["participation"]["hosted_identity"] == "unavailable"))
        && state != "stopped"
        && data["controller"]["reload_blocked"] != true
}

fn is_automatic_upstream_wait(data: &Value) -> bool {
    data["healthy"] == false
        && ctrl_upstream_ok(data)
        && data["participation"]["status"] == "degraded_waiting_automatically"
}

fn is_sustained_upstream_outage(data: &Value) -> bool {
    if data["healthy"] != false || is_automatic_upstream_wait(data) || !ctrl_upstream_ok(data) {
        return false;
    }
    if LaneId::NAMES.iter().any(|l| {
        data["participation"]["lanes"][l]["state"] == "blocked"
            || data["components"][l]["state"] == "blocked"
    }) {
        return false;
    }
    let Some(issues) = data["issues"].as_array().filter(|a| !a.is_empty()) else {
        return false;
    };
    issues.iter().any(|i| {
        matches!(
            i.as_str(),
            Some("api_dependency_unavailable" | "hosted_identity_unavailable")
        )
    }) && issues.iter().all(|i| {
        matches!(
            i.as_str(),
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
        .find(|s| s["kind"] == "wait")
        .and_then(|s| s["until"].as_i64())
    {
        return Some(until);
    }
    LaneId::NAMES
        .iter()
        .filter_map(|l| {
            let info = &data["participation"]["lanes"][l];
            (info["intervention"] == "automatic_recovery")
                .then(|| info["next_at"].as_i64())
                .flatten()
                .filter(|ts| *ts > ui.now_unix)
        })
        .min()
        .or_else(|| {
            LaneId::NAMES
                .iter()
                .filter_map(|l| data["participation"]["lanes"][l]["next_at"].as_i64())
                .min()
        })
}

fn summary_binding_axis(data: &Value, ui: &Ui) -> String {
    if data["healthy"] == true {
        return if data["historical_reconciliation"]["status"] == "needs_triage" {
            "Retained risk · review triage (no replay)"
        } else if data["attention_required"] == true {
            "Retained risk · no urgent operator action"
        } else {
            "no operator action"
        }
        .to_owned();
    }
    if data["healthy"].as_bool().is_none() {
        return "Evidence unknown · inspect host".to_owned();
    }
    if is_automatic_upstream_wait(data) {
        return match summary_wait_deadline(data, ui) {
            Some(ts) => format!(
                "Upstream wait · next {} · no operator action",
                ui.format_ts(ts)
            ),
            None if data["participation"]["wait_kind"] == "active_in_flight" => {
                "Upstream request in flight · awaiting bounded response · no operator action"
                    .to_owned()
            }
            None => "Upstream wait · automatic recovery · no operator action".to_owned(),
        };
    }
    if is_sustained_upstream_outage(data) {
        return "Sustained upstream outage · automatic retry active".to_owned();
    }
    if str_or(&data["controller"]["component_state"], "unknown") != "ok"
        || str_or(&data["controller"]["state"], "unknown") == "stopped"
        || data["controller"]["reload_blocked"] == true
    {
        "Local fault · operator action required".to_owned()
    } else {
        "Local/lane blocker · operator action required".to_owned()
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
    let _ = writeln!(
        out,
        "{} {verdict}{} · {}",
        ui.bold("Health summary:"),
        epoch_label(data, "unknown"),
        summary_binding_axis(data, ui)
    );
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
        ui.status_badge(str_or(&data["controller"]["state"], "unknown"))
    );
    let lane_bits: Vec<String> = LaneId::NAMES
        .iter()
        .map(|l| {
            let info = &data["participation"]["lanes"][l];
            format!(
                "{l}={}/{}",
                str_or(&info["state"], "?"),
                str_or(&info["progress"], "?")
            )
        })
        .collect();
    let _ = writeln!(
        out,
        "  {} {} · identity={} · {}",
        ui.bold("Participation:"),
        ui.status_badge(str_or(&data["participation"]["status"], "unknown")),
        ui.status_badge(str_or(&data["participation"]["hosted_identity"], "unknown")),
        lane_bits.join(" ")
    );

    let hist = &data["historical_reconciliation"];
    let eff = opt_u64(&hist["unresolved_effects"], "unknown");
    let mdl = opt_u64(&hist["unresolved_model_attempts"], "unknown");
    let bg = opt_u64(&hist["background_remote_work"], "unknown");
    let finality_part = if hist["uncertainty_summary"].is_object() {
        format!(
            " · awaiting_finality={} · total={}",
            opt_u64(
                &hist["uncertainty_summary"]["awaiting_checkpoint_finality"],
                "unknown"
            ),
            opt_u64(&hist["uncertainty_summary"]["total_tracked"], "unknown")
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "  {}   {} · unresolved_effects={eff} · model_attempts={mdl}{finality_part} · background={bg}",
        ui.bold("Historical:"),
        ui.status_badge(str_or(&hist["status"], "unknown"))
    );
    if data["answerloop"].is_object() {
        render_answerloop_strip(out, &data["answerloop"], ui);
    }
    if let Some(list) = join_strs(&data["issues"], ", ") {
        let _ = writeln!(out, "  Issues:   {}", ui.err(&list));
    }
    if let Some(list) = join_strs(&data["warnings"], ", ") {
        let _ = writeln!(out, "  Warnings: {}", ui.warn(&list));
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
        .unwrap_or(if data["repair_requested"] == false {
            "not_requested"
        } else {
            "unknown"
        });
    let _ = writeln!(
        out,
        "{} local assessment {}; unattended={}; repair_outcome={}",
        ui.bold("Doctor:"),
        ui.dim("(local evidence only)"),
        unattended_label(&data["intervention"]["unattended"]),
        ui.status_badge(outcome)
    );
    for (key, label, disabled_label, default_note) in [
        (
            "linger",
            "Linger",
            Some("disabled"),
            "systemd user linger disabled; run `loginctl enable-linger`",
        ),
        (
            "service_autostart",
            "Autostart",
            None,
            "agmi.service not enabled for boot; run `agmi service enable`",
        ),
    ] {
        let section = &data[key];
        if section["checked"] == true {
            let state =
                disabled_label.unwrap_or_else(|| str_or(&section["unit_file_state"], "unknown"));
            if section["enabled"] == false {
                let _ = writeln!(
                    out,
                    "{label}: {} — {}",
                    ui.warn(state),
                    str_or(&section["note"], default_note)
                );
            } else if section["enabled"] == true {
                let _ = writeln!(
                    out,
                    "{label}: {}",
                    ui.ok(if disabled_label.is_some() {
                        "enabled"
                    } else {
                        state
                    })
                );
            }
        }
    }
    if let Some(storms) = data["prelaunch_storms"]
        .as_array()
        .filter(|r| !r.is_empty())
    {
        let _ = writeln!(
            out,
            "{}",
            ui.bold("Prelaunch retry storms (last 24h, >= 5):")
        );
        for storm in storms {
            let last = storm["last_at"]
                .as_i64()
                .map_or_else(|| "unknown".to_owned(), |ts| ui.format_relative(ts));
            let _ = writeln!(
                out,
                "  - {:<6} {} attempts · reason={} · last {last}",
                str_or(&storm["kind"], "unknown"),
                ui.warn(&storm["attempts"].as_u64().unwrap_or(0).to_string()),
                ui.err(str_or(&storm["reason"], "prelaunch_failed"))
            );
        }
    }
    render_diagnostic_tail(out, data, ui, true);
}

fn render_diagnostic_tail(out: &mut String, data: &Value, ui: &Ui, with_repairs: bool) {
    render_core_row(out, data, ui);
    render_answerloop_strip(out, &data["work"]["answer"]["answerloop"], ui);
    for lane in LaneId::NAMES {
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
    let status = str_or(&al["status"], "unknown");
    let _ = write!(
        out,
        "{} op {} · epoch {} · {} · slot {}/{} ({}) · incumbent={}",
        ui.bold("AnswerLoop:"),
        op_hash(&al["operation_id"]),
        opt_u64(&al["epoch"], "?"),
        ui.status_badge(status),
        al["slots_executed"].as_u64().unwrap_or(0),
        opt_u64(&al["max_calls_per_run"], "?"),
        str_or(&al["current_stage"], "pending"),
        if al["has_incumbent"] == true {
            "yes"
        } else {
            "no"
        }
    );
    if al["stop_reason"].is_null()
        && matches!(status, "active" | "running" | "pending")
        && let Some(deadline) = al["run_deadline_at"].as_i64()
    {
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

fn update_reason_note(code: &str) -> Option<&'static str> {
    match code {
        "update_signature_missing" => Some(
            "Release signature (SHA256SUMS.sig) is missing; unverified network releases are rejected.",
        ),
        "update_signature_invalid" => {
            Some("Release signature failed Ed25519 verification against pinned release keys.")
        }
        "update_trust_unavailable" => Some(
            "No pinned release signing keys are configured; network release discovery is disabled.",
        ),
        "update_version_conflict" => Some(
            "Published stable version matches the installed build with a different commit or digest; online replacement is refused.",
        ),
        _ => None,
    }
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
    let reason = str_or(&data["update"]["reason"], "no_reason_reported");
    let _ = writeln!(
        out,
        "Update: {} ({reason})",
        ui.status_badge(str_or(&data["update"]["status"], "unknown")),
    );
    if let Some(note) = update_reason_note(reason) {
        let _ = writeln!(out, "Trust: {note}");
    }
    for (key, label) in [("current", "Installed"), ("published", "Published stable")] {
        let id = &data["update"][key];
        if id.is_object() {
            let _ = writeln!(
                out,
                "{label}: {} / {} / {} ({})",
                str_or(&id["version"], "unknown"),
                str_or(&id["commit"], "unknown"),
                str_or(&id["source_dirty"], "unknown"),
                str_or(&id["target"], "unknown")
            );
        }
    }
    if let Some(note) = data["repair"]["evidence_limit"].as_str() {
        let _ = writeln!(out, "Repair evidence: {note}");
    }
    let _ = writeln!(
        out,
        "Repair: {}",
        str_or(&data["repair"]["status"], "not_requested")
    );
    if let Some(reason) = data["repair"]["reason"].as_str() {
        let _ = writeln!(out, "Repair reason: {reason}");
    }
    if let Some(status) = data["update"]["doctor_status"].as_str() {
        let _ = writeln!(
            out,
            "Doctor: {status}; observed release: {}",
            str_or(&data["update"]["doctor_release"], "unknown")
        );
    }
    if let Some(ev) = data.get("installation") {
        let _ = writeln!(
            out,
            "Activation: {}; service: {}; failure: {}",
            ev["activation"], ev["service"], ev["failure_code"]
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
        let effects: Vec<String> = [
            ("network_reads", "net-read"),
            ("network_writes", "net-write"),
            ("model_calls", "model"),
            ("local_writes", "local-write"),
        ]
        .into_iter()
        .filter_map(|(k, lbl)| match &cmd[k] {
            Value::Bool(true) => Some(lbl.to_owned()),
            Value::String(cond) => Some(format!("{lbl} ({cond})")),
            _ => None,
        })
        .collect();
        let effect_text = if effects.is_empty() {
            "read-only".to_owned()
        } else {
            effects.join(", ")
        };
        let _ = writeln!(out, "  {:<24} {effect_text}", str_or(&cmd["name"], "?"));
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
    let mut parts: Vec<String> = [
        ("input_tokens", "in"),
        ("output_tokens", "out"),
        ("cache_read_tokens", "cache_read"),
        ("cache_write_tokens", "cache_write"),
        ("reasoning_tokens", "reasoning"),
    ]
    .into_iter()
    .filter_map(|(k, l)| {
        obj.get(k)
            .and_then(Value::as_u64)
            .map(|n| format!("{l}={n}"))
    })
    .collect();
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
    let s = &data["summary"];
    let _ = writeln!(
        out,
        "Answers: graded={} passed={} failed={} expired={} pending_as_of_close={} unknown={}",
        fmt_json(&s["graded"]),
        fmt_json(&s["passed"]),
        fmt_json(&s["failed"]),
        fmt_json(&s["expired"]),
        fmt_json(&s["pending_as_of_close"]),
        fmt_json(&s["unknown_answer_outcomes"])
    );
    let reward = &data["account_close_reward"];
    let _ = write!(
        out,
        "Account close reward: {}",
        str_or(&reward["status"], "unknown")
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
    let mut totals = [None::<u64>; 5];
    let token_keys = [
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "reasoning_tokens",
    ];
    for row in rows {
        let u = if row["answerloop"]["usage"].is_object() {
            &row["answerloop"]["usage"]
        } else if row["usage"].is_object() {
            &row["usage"]
        } else {
            continue;
        };
        page_rep = page_rep.saturating_add(u["reported_calls"].as_u64().unwrap_or(1));
        for (dst, key) in totals.iter_mut().zip(token_keys) {
            if let Some(v) = u[key].as_u64() {
                *dst = Some(dst.unwrap_or(0).saturating_add(v));
            }
        }
    }
    if page_rep > 0
        && let Some(line) = format_usage_fields(&json!({
            "input_tokens": totals[0],
            "output_tokens": totals[1],
            "cache_read_tokens": totals[2],
            "cache_write_tokens": totals[3],
            "reasoning_tokens": totals[4],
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
        let msg = if data["work_epoch"].is_null() && data["close_epoch"].is_null() {
            "Rows: no local work epochs recorded yet."
        } else {
            "Rows: none recorded for this page."
        };
        let _ = writeln!(out, "{msg}");
    } else {
        let _ = writeln!(out, "Rows ({}):", rows.len());
        for row in rows {
            let kind = str_or(&row["kind"], "unknown");
            let _ = write!(
                out,
                "  {:<6} {:<6} epoch={:<6} local={} · settlement={}",
                op_hash(&row["operation_id"]),
                kind,
                opt_u64(&row["work_epoch"], "-"),
                ui.status_badge(str_or(&row["local_effect"], "unknown")),
                ui.status_badge(str_or(&row["settlement"]["status"], "unknown"))
            );
            if kind == "answer" {
                let _ = write!(
                    out,
                    " · mode={}",
                    if row["answerloop"].is_object() {
                        "answerloop"
                    } else {
                        "single-shot"
                    }
                );
            }
            if let Some(attested) = row["mining"]["attested"].as_u64() {
                let _ = write!(out, " · attested={attested}");
            }
            if let Some(txid) = row["private"]["txid"].as_str() {
                let _ = write!(out, " · tx={}", short_chars(txid, 14, true));
            }
            if let Some(flags) = format_naturalness_flags(&row["naturalness"]) {
                let _ = write!(out, " · {}", ui.warn(&format!("lint=[{flags}]")));
            }
            let _ = writeln!(out);
            if let Some(al) = row["answerloop"].as_object() {
                let stages = |k: &str| al.get("stages").and_then(|s| s[k].as_u64()).unwrap_or(0);
                let stop = al
                    .get("stop_reason")
                    .and_then(Value::as_str)
                    .or_else(|| al.get("status").and_then(Value::as_str))
                    .unwrap_or("unknown");
                let dur = al
                    .get("duration_seconds")
                    .and_then(Value::as_u64)
                    .map_or_else(String::new, |s| format!(" · {}", Ui::format_duration(s)));
                let headroom = al
                    .get("deadline_headroom_seconds")
                    .and_then(Value::as_i64)
                    .map_or_else(String::new, |h| {
                        let sign = if h >= 0 { '+' } else { '-' };
                        format!(
                            " · headroom_est={sign}{}",
                            Ui::format_duration(h.unsigned_abs())
                        )
                    });
                let grade = al
                    .get("winner_local_select_grade")
                    .and_then(Value::as_u64)
                    .map_or_else(String::new, |g| format!(" · local_select={g}/3 (not jury)"));
                let rej: Vec<String> = al
                    .get("validation_rejections")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                    .filter_map(|(c, n)| n.as_u64().map(|v| format!("{v} {c}")))
                    .collect();
                let rej_str = if rej.is_empty() {
                    String::new()
                } else {
                    format!(" · invalid=[{}]", rej.join(", "))
                };
                let _ = writeln!(
                    out,
                    "    loop: {}/{} slots ({} pitch, {} sharpen, {} select) · stop={stop}{dur}{headroom}{grade}{rej_str}",
                    al.get("slots_executed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    al.get("max_calls_per_run")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "?".to_owned(), |n| n.to_string()),
                    stages("pitch"),
                    stages("sharpen"),
                    stages("select"),
                );
                if let Some(routes) = al.get("stage_routes").and_then(Value::as_object) {
                    let route_parts: Vec<String> = ["pitch", "sharpen", "select"]
                        .into_iter()
                        .filter_map(|stage| {
                            let entry = routes.get(stage)?.as_object()?;
                            let req =
                                entry
                                    .get("requested")
                                    .and_then(Value::as_object)
                                    .and_then(|r| {
                                        match (
                                            r.get("harness").and_then(Value::as_str),
                                            r.get("model").and_then(Value::as_str),
                                        ) {
                                            (Some(h), Some(m)) => Some(format!("{h}:{m}")),
                                            (None, Some(m)) => Some(m.to_owned()),
                                            (Some(h), None) => Some(h.to_owned()),
                                            (None, None) => None,
                                        }
                                    });
                            let obs = entry.get("observed").and_then(Value::as_object).map(|o| {
                                if let Some(m) = o.get("model").and_then(Value::as_str) {
                                    m.to_owned()
                                } else if let Some(w) =
                                    o.get("winner_model").and_then(Value::as_str)
                                {
                                    format!("winner:{w}")
                                } else if let Some(p) = o.get("provider").and_then(Value::as_str) {
                                    format!("{p}(model=null)")
                                } else {
                                    "unreported".to_owned()
                                }
                            });
                            match (req, obs) {
                                (Some(r), Some(o)) => Some(format!("{stage}=req({r})/obs({o})")),
                                (Some(r), None) => Some(format!("{stage}=req({r})")),
                                (None, Some(o)) => Some(format!("{stage}=obs({o})")),
                                (None, None) => None,
                            }
                        })
                        .collect();
                    if !route_parts.is_empty() {
                        let _ = writeln!(out, "    routes: {}", route_parts.join(" · "));
                    }
                }
                if let Some(slots) = al
                    .get("slots")
                    .and_then(Value::as_array)
                    .filter(|s| !s.is_empty())
                {
                    let parts: Vec<String> = slots
                        .iter()
                        .map(|sl| {
                            let d = sl["duration_seconds"]
                                .as_u64()
                                .map_or_else(String::new, |s| {
                                    format!(" {}", Ui::format_duration(s))
                                });
                            format!(
                                "#{} {} {}{d}",
                                sl["slot_index"].as_i64().unwrap_or(-1),
                                str_or(&sl["stage"], "?"),
                                str_or(&sl["outcome"], "?")
                            )
                        })
                        .collect();
                    let _ = writeln!(out, "    slots: {}", parts.join(" · "));
                }
                if let Some(u) = al.get("usage").and_then(format_usage_fields) {
                    let _ = writeln!(out, "    usage: {u}");
                }
            } else if let Some(u) = row.get("usage").and_then(format_usage_fields) {
                let _ = writeln!(out, "    usage: {u}");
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
    let purpose = str_or(&row["purpose"], "unknown");
    let op_part = if let Some(id) = row["operation_id"].as_i64() {
        format!(" op #{id}")
    } else if let Some(res) = row["resource"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != purpose)
    {
        format!(" {}", short_chars(res, 12, true))
    } else {
        String::new()
    };
    let _ = write!(
        out,
        "  {}/{purpose}{op_part} · {}",
        str_or(&row["owner"], "unknown"),
        ui.status_badge(str_or(&row["state"], "unknown"))
    );
    if let Some(status) = row["status"].as_u64() {
        let _ = write!(out, " · HTTP {status}");
    }
    let failures = row["failures"].as_u64().unwrap_or(0);
    if failures > 0 {
        let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
    }
    if let Some(cat) = row["failure_category"].as_str() {
        let _ = write!(out, " ({})", ui.err(cat));
    }
    let cadence = row["cadence_reason"].as_str();
    if cadence == Some("missing_job_retired") {
        let _ = write!(out, " · {}", ui.dim("polling retired (14d 404)"));
    } else if let Some(next_at) = row["effective_next_at"]
        .as_i64()
        .or_else(|| row["next_at"].as_i64())
    {
        let decay = if cadence == Some("historical_missing_binding") {
            row["decay_cadence_seconds"].as_u64().map_or_else(
                || " (decay-eligible)".to_owned(),
                |c| format!(" (decay-eligible {})", Ui::format_duration(c)),
            )
        } else {
            String::new()
        };
        if next_at > ui.now_unix {
            let _ = write!(out, " · next {}{decay}", ui.format_ts(next_at));
        } else if next_at > 0 {
            let _ = write!(out, " · due now{decay}");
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
    let (mut primary, mut bg) = (Vec::new(), Vec::new());
    for row in rows {
        let proven_bg = row["dependency"] == "background_remote_work"
            && (row["historical"] == true || row["confirmed_finality"] == true)
            && row["nonblocking_for_fresh_work"] == true
            && row["operation_id"].is_i64()
            && row["binding_revision"].is_i64()
            && row["state"].as_str() != Some("in_flight")
            && matches!(row["purpose"].as_str(), Some("job" | "receipt"));
        if proven_bg {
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
        (r["cadence_reason"] != "missing_job_retired")
            .then(|| {
                r["effective_next_at"]
                    .as_i64()
                    .or_else(|| r["next_at"].as_i64())
            })
            .flatten()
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
    let worst = |retired: bool| {
        bg.iter()
            .filter(|r| (r["cadence_reason"] == "missing_job_retired") == retired)
            .filter_map(|r| Some((r["failures"].as_u64()?, r["operation_id"].as_i64()?)))
            .filter(|(f, _)| *f > 0)
            .max_by_key(|(f, _)| *f)
    };
    let _ = write!(
        out,
        "  {} ({} idle: {jobs} job, {receipts} receipt · {http_404} HTTP 404",
        ui.bold("Background operation reads:"),
        bg.len()
    );
    if retired_404 > 0 {
        let _ = write!(out, " · {retired_404} retired (14d 404)");
    }
    if decayed > 0 {
        let _ = write!(out, " · {decayed} decay-eligible");
    }
    if let Some((f, op)) = worst(false) {
        let _ = write!(out, " · max_failures={f} on op #{op}");
    } else if let Some((f, op)) = worst(true) {
        let _ = write!(out, " · max_failures={f} on op #{op} (retired)");
    }
    if any_due_now {
        let _ = write!(out, " · next due now");
    } else if let Some(ts) = earliest_next {
        let _ = write!(out, " · next {}", ui.format_ts(ts));
    } else if retired_404 == bg.len() {
        let _ = write!(out, " · polling retired");
    }
    let _ = writeln!(out, ")");
    for row in bg
        .iter()
        .copied()
        .filter(|r| r["failures"].as_u64().unwrap_or(0) > 0 && r["status"] != 404)
        .take(3)
    {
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
        let updated = op["updated_at"]
            .as_i64()
            .map_or_else(|| "unknown".to_owned(), |ts| ui.format_ts(ts));
        let mut flags = Vec::new();
        for (k, tag) in [
            ("has_job_id", "job"),
            ("has_txid", "tx"),
            ("acknowledged", "acked"),
        ] {
            if op[k] == true {
                flags.push(tag.to_owned());
            }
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
            "  {:<6} {:<6} epoch={:<6} {} · updated {updated}",
            op_hash(&op["operation_id"]),
            str_or(&op["kind"], "unknown"),
            opt_u64(&op["epoch"], "-"),
            ui.status_badge(str_or(&op["state"], "unknown"))
        );
        if !flags.is_empty() {
            let _ = write!(out, " · [{}]", flags.join(", "));
        }
        if let Some(lint) = format_naturalness_flags(&op["naturalness"]) {
            let _ = write!(out, " · {}", ui.warn(&format!("lint=[{lint}]")));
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
        let event = str_or(&row["event"], "unknown");
        let kind = str_or(&row["kind"], "-");
        if let Some(op_id) = row["operation_id"].as_i64() {
            let _ = writeln!(out, "{}  {kind:<6}  #{op_id:<6}  {event}", ui.dim(&ts));
        } else {
            let _ = writeln!(out, "{}  {kind:<6}  {event}", ui.dim(&ts));
        }
    }
}

fn render_agents(out: &mut String, data: &Value, ui: &Ui) {
    let _ = writeln!(
        out,
        "{} state={} · runtime_application={}",
        ui.bold("Configured agent routes:"),
        str_or(&data["configuration_state"], "unknown"),
        str_or(&data["runtime_application"], "unknown")
    );
    let fmt_route_line = |r: &Value| {
        format!(
            "{}:{} (reasoning={})",
            str_or(&r["harness"], "unknown"),
            str_or(&r["model"], "default"),
            str_or(&r["reasoning"], "-")
        )
    };
    for lane in LaneId::NAMES {
        let route = &data["routes"][lane];
        if route.is_object() {
            let _ = writeln!(out, "  - {lane:<6} {}", fmt_route_line(route));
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
            if al["stage_routes"][stage].is_object() {
                let _ = writeln!(
                    out,
                    "    · {stage:<7} {}",
                    fmt_route_line(&al["stage_routes"][stage])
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
    let model = str_or(&route["model"], "?");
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
    let _ = writeln!(
        out,
        "{} {} ({}) · state={} {}",
        ui.bold("Private operation inspection:"),
        op_hash(&data["operation_id"]),
        str_or(&data["kind"], "unknown"),
        ui.status_badge(str_or(&data["state"], "unknown")),
        ui.dim("(contains private evidence — do not publish)")
    );
    if let Some(work_key) = data["work_key"].as_str() {
        let _ = writeln!(out, "  Work key:  {work_key}");
    }
    for (k, lbl) in [
        ("attempt_started_at", "Started"),
        ("last_transition_at", "Updated"),
    ] {
        if let Some(ts) = data[k].as_i64() {
            let _ = writeln!(out, "  {lbl}:   {}", ui.format_datetime(ts));
        }
    }
    let _ = writeln!(
        out,
        "  Bindings:  job_id={} · txid={}",
        str_or(&data["job_id"], "none"),
        str_or(&data["txid"], "none")
    );
    if let Some(retry_of) = data["retry_of"].as_i64() {
        let _ = writeln!(
            out,
            "  Lineage:   retry_of=#{retry_of} · payload_reused={}",
            fmt_json(&data["payload_reused"])
        );
    }
    if let Some(admissions) = data["risk_admissions"].as_array().filter(|a| !a.is_empty()) {
        let _ = writeln!(out, "  Risk admissions: {}", admissions.len());
    }
    if let Some(al) = data["answerloop"].as_object() {
        let slots_arr = al.get("slots").and_then(Value::as_array);
        let executed = slots_arr.map_or(0, |rows| {
            rows.iter()
                .filter(|s| {
                    matches!(s["execution"].as_str(), Some("completed" | "unknown"))
                        || (s["execution"].as_str() == Some("reserved")
                            && s["launch_at"].as_i64().is_some())
                })
                .count()
        });
        let _ = write!(
            out,
            "{} epoch {} · status={}",
            ui.bold("AnswerLoop timeline:"),
            al.get("epoch")
                .and_then(Value::as_u64)
                .map_or_else(|| "?".to_owned(), |e| e.to_string()),
            ui.status_badge(
                al.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            )
        );
        if let Some(stop) = al.get("stop_reason").and_then(Value::as_str) {
            let _ = write!(out, " · stop={stop}");
        }
        if let Some(winner) = al.get("winner_slot_id").and_then(Value::as_i64) {
            let _ = write!(out, " · winner=slot_id #{winner}");
        }
        if let Some(max_c) = al.get("plan").and_then(|p| p["max_calls_per_run"].as_u64()) {
            let _ = write!(out, " · slots={executed}/{max_c}");
        } else if let Some(rows) = slots_arr {
            let _ = write!(out, " · slots={executed}/{}", rows.len());
        }
        if let Some(dl) = al.get("run_deadline_at").and_then(Value::as_i64) {
            let _ = write!(out, " · deadline={}", ui.format_datetime(dl));
        }
        let _ = writeln!(out);
        for slot in slots_arr.into_iter().flatten() {
            let stage = str_or(&slot["stage"], "?");
            let exec = str_or(&slot["execution"], "?");
            let dur = match (slot["launch_at"].as_i64(), slot["completed_at"].as_i64()) {
                (Some(s), Some(e)) if e >= s => format!(" {}", Ui::format_duration(e.abs_diff(s))),
                _ => String::new(),
            };
            let _ = write!(
                out,
                "  slot {} (#{}) {stage:<7} r{} · {}/{}{dur}",
                slot["slot_index"].as_i64().unwrap_or(-1),
                slot["slot_id"].as_i64().unwrap_or(-1),
                slot["round"].as_i64().unwrap_or(0),
                ui.status_badge(exec),
                str_or(&slot["outcome"], "?")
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
                    Some("incumbent_first") => " (A=inc,B=chal)",
                    Some("challenger_first") => " (A=chal,B=inc)",
                    _ => "",
                };
                let _ = write!(out, " · inc=#{inc} vs chal=#{chal}{order}");
            }
            if let Some(dec) = slot["decision"].as_str() {
                let _ = write!(out, " · decision={dec}");
            }
            if let Some(rc) = slot["reason_code"].as_str() {
                let _ = write!(out, " · reason={rc}");
            }
            let (req_r, obs_r) = (
                format_route_short(&slot["requested_route"]),
                format_route_short(&slot["observed_route"]),
            );
            if req_r != "-" {
                if obs_r != "-" && obs_r != req_r {
                    let _ = write!(out, " · route={req_r} -> {obs_r}");
                } else {
                    let _ = write!(out, " · route={req_r}");
                }
            } else if obs_r != "-" {
                let _ = write!(out, " · observed={obs_r}");
            }
            if let Some(v) = slot["rubric_verdict"].as_object() {
                let fmt_g = |k| match v.get(k) {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => "?".to_owned(),
                };
                let rf = |k| {
                    if v.get(k) == Some(&Value::Bool(false)) {
                        "(rule_fail)"
                    } else {
                        ""
                    }
                };
                let _ = write!(
                    out,
                    " · rubric=A:{}{}/B:{}{}",
                    fmt_g("grade_a"),
                    rf("preserves_rules_a"),
                    fmt_g("grade_b"),
                    rf("preserves_rules_b")
                );
            } else if stage == "select" && exec == "completed" {
                let _ = write!(out, " · rubric={}", ui.warn("missing_or_invalid"));
            }
            let _ = writeln!(out);
        }
        if let Some(mats) = al
            .get("materials")
            .and_then(Value::as_array)
            .filter(|m| !m.is_empty())
        {
            let _ = writeln!(
                out,
                "  Materials retained: {} (use --json for full drafts/rationales)",
                mats.len()
            );
            for mat in mats {
                let red = mat["redacted_reason"]
                    .as_str()
                    .map_or_else(String::new, |r| format!(" [redacted:{r}]"));
                let _ = writeln!(
                    out,
                    "    · #{} {} ({}){red}",
                    mat["material_id"].as_i64().unwrap_or(-1),
                    str_or(&mat["role"], "?"),
                    ui::format_bytes(mat["byte_len"].as_u64().unwrap_or(0))
                );
            }
        }
    }
    let _ = writeln!(out, "{}", ui.dim("Use `agmi --json recover inspect --operation <id>` for full machine payload and evidence."));
}

fn render_recovery_ack(out: &mut String, data: &Value, ui: &Ui) {
    if data["batch"] == true {
        let dry_run = data["dry_run"] == true;
        let matched = match data["matched_count"].as_u64() {
            Some(n) => n.to_string(),
            None if data["truncated"] == true => {
                format!("{}+", data["max_batch"].as_u64().unwrap_or(500))
            }
            None => "0".to_owned(),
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
            "{} bucket={} · matched={matched} · {}={}{filter_str}",
            if dry_run {
                ui.accent("Bulk acknowledgement preview (dry run):")
            } else {
                ui.ok("Bulk acknowledged uncertain operations:")
            },
            str_or(&data["bucket"], "historical_unbound_unacknowledged"),
            if dry_run { "would_ack" } else { "applied" },
            data[if dry_run { "selected_count" } else { "applied" }]
                .as_u64()
                .unwrap_or(0)
        );
        if data["truncated"] == true {
            let _ = writeln!(
                out,
                "  Batch capped at {} operations; rerun to process remaining matching operations.",
                data["max_batch"].as_u64().unwrap_or(500)
            );
        }
        if let Some(ids) = data["operation_ids"].as_array().filter(|a| !a.is_empty()) {
            let shown: Vec<String> = ids
                .iter()
                .take(16)
                .filter_map(Value::as_i64)
                .map(|id| format!("#{id}"))
                .collect();
            let _ = writeln!(
                out,
                "  Operations: [{}{}]",
                shown.join(", "),
                if ids.len() > 16 { "…" } else { "" }
            );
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
    let _ = writeln!(
        out,
        "{} {} ({}){}",
        ui.ok("Acknowledged uncertain operation"),
        op_hash(&data["operation_id"]),
        str_or(&data["kind"], "unknown"),
        if data["already_acknowledged"] == true {
            " (already acknowledged)"
        } else {
            ""
        }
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
    let mut filters = Vec::new();
    if let Some(lane) = data["filters"]["lane"].as_str() {
        filters.push(format!("lane={lane}"));
    }
    if let Some(ep) = data["filters"]["epoch"].as_u64() {
        filters.push(format!("epoch={ep}"));
    }
    if data["filters"]["unacknowledged"] == true {
        filters.push("unacknowledged=true".to_owned());
    }
    let filter_part = if filters.is_empty() {
        String::new()
    } else {
        format!(" · filters=[{}]", filters.join(", "))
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
    for (key, base_label) in [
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
    ] {
        let bucket = &data["buckets"][key];
        let count = bucket["count"].as_u64().unwrap_or(0);
        if count == 0 {
            continue;
        }
        let past = bucket["past_epoch_count"].as_u64().unwrap_or(0);
        let label = match (key, past) {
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
        let lanes: Vec<String> = bucket["by_lane"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_u64().map(|n| format!("{k}={n}")))
            .collect();
        let ids: Vec<String> = bucket["sample_operation_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
            .map(|id| format!("#{id}"))
            .collect();
        let retired = bucket["missing_job_retired_count"]
            .as_u64()
            .filter(|n| *n > 0)
            .map_or_else(String::new, |n| format!(" · retired_404={n}"));
        let _ = writeln!(
            out,
            "  - {} count={count} ({}) · oldest={}{retired} · ids=[{}{}]",
            ui.bold(&label),
            lanes.join(", "),
            opt_dur(&bucket["oldest_age_seconds"], "?"),
            ids.join(", "),
            if bucket["sample_truncated"] == true {
                "…"
            } else {
                ""
            }
        );
        if let Some(items) = bucket["sample_items"].as_array() {
            let bits: Vec<String> = items
                .iter()
                .take(3)
                .filter_map(|item| {
                    let id = item["operation_id"].as_i64()?;
                    let ep = (key.starts_with("current_") && item["epoch_relation"] == "past")
                        .then(|| item["epoch"].as_u64().map(|e| format!("ep={e} ")))
                        .flatten()
                        .unwrap_or_default();
                    let hist: Vec<&str> = item["category_history"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let detail = if hist.len() > 1 {
                        format!("{ep}{}", hist.join(" -> "))
                    } else {
                        match (
                            item["last_http_status"].as_u64(),
                            item["last_error_category"].as_str(),
                        ) {
                            (Some(s), Some(c)) => format!("{ep}HTTP {s} · {c}"),
                            (Some(s), None) => format!("{ep}HTTP {s}"),
                            (None, Some(c)) => format!("{ep}{c}"),
                            (None, None) if !ep.is_empty() => ep.trim_end().to_owned(),
                            (None, None) => return None,
                        }
                    };
                    Some(format!("#{id} ({detail})"))
                })
                .collect();
            if !bits.is_empty() {
                let _ = writeln!(out, "    diagnostics: {}", bits.join(", "));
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
    let root = str_or(&data["root"], "~/.local/share/agmi/releases");
    if let Some(total) = data["total_bytes"].as_u64() {
        let _ = writeln!(
            out,
            "{} {count} · {} total ({root})",
            ui.bold("Managed releases:"),
            ui::format_bytes(total)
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
        && let Some(n) = data["reclaimable_count"].as_u64().filter(|n| *n > 0)
    {
        let sz = ui::format_bytes(data["reclaimable_bytes"].as_u64().unwrap_or(0));
        let noun = if n == 1 { "release" } else { "releases" };
        let _ = writeln!(
            out,
            "  Reclaimable (--keep 2): {n} {noun} ({sz}) — preview with `agmi releases prune --keep 2 --dry-run`"
        );
    }
    if let Some(orphans) = data["orphaned_temp_count"].as_u64().filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "  Orphaned staging entries: {orphans} (preserved by `agmi releases prune`; inspect and remove manually if blocking a managed rollback/handoff)"
        );
    }
    let rows = data["releases"].as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        let _ = writeln!(out, "  no managed releases found");
        return;
    }
    for row in rows {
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
            "  {}  v{:<8} {}  {:>9}  {modified}{tag_str}",
            short_chars(str_or(&row["id"], "?"), 16, false),
            str_or(&row["version"], "?"),
            str_or(&row["target"], "?"),
            ui::format_bytes(row["size_bytes"].as_u64().unwrap_or(0))
        );
    }
}

fn render_releases_prune(out: &mut String, data: &Value, ui: &Ui) {
    let dry_run = data["dry_run"] == true;
    let kept = data["kept_count"]
        .as_u64()
        .or_else(|| data["kept"].as_array().map(|a| a.len() as u64))
        .unwrap_or(0);
    let pruned = data["pruned_count"]
        .as_u64()
        .or_else(|| data["pruned"].as_array().map(|a| a.len() as u64))
        .unwrap_or(0);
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
        "{} keep={} · kept={kept} · {}={pruned} ({}) · {}={orphans}",
        if dry_run {
            ui.accent("Release prune preview (dry run):")
        } else {
            ui.ok("Release prune complete:")
        },
        data["keep"].as_u64().unwrap_or(2),
        if dry_run { "would_prune" } else { "pruned" },
        ui::format_bytes(data["reclaimed_bytes"].as_u64().unwrap_or(0)),
        if dry_run {
            "would_sweep_orphans"
        } else {
            "orphans_swept"
        }
    );
    let verb = if dry_run { "would remove" } else { "removed" };
    for row in data["pruned"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  - {verb} {} (v{}, {})",
            short_chars(str_or(&row["id"], "?"), 16, false),
            str_or(&row["version"], "?"),
            ui::format_bytes(row["size_bytes"].as_u64().unwrap_or(0))
        );
    }
    if let Some(unowned) = data["unowned_temp_entries"].as_u64().filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "  Unowned staging entries preserved: {unowned} (not deleted by prune; inspect and remove manually if blocking a managed rollback/handoff)"
        );
    }
    if dry_run {
        let _ = writeln!(out, "No files were deleted.");
    }
}

fn render_stage_routes(out: &mut String, routes: &Value) {
    if let Some(map) = routes.as_object() {
        for stage in ["pitch", "sharpen", "select"] {
            if let Some(r) = map.get(stage).filter(|v| v.is_object()) {
                let _ = writeln!(out, "  Route {stage:<7}: {}", format_route_short(r));
            }
        }
    }
}

fn render_report_path_line(
    out: &mut String,
    data: &Value,
    durability_key: &str,
    default_stage: &str,
) {
    if let Some(path) = data["report_path"].as_str() {
        if data[durability_key] == false {
            let _ = writeln!(
                out,
                "  Report:     {path} (installed, durability unconfirmed; stage={})",
                str_or(&data["failure_stage"], default_stage)
            );
        } else {
            let _ = writeln!(out, "  Report:     {path} (private 0600)");
        }
    }
}

fn render_simulate_answer_batch(out: &mut String, data: &Value, ui: &Ui) {
    let confirmed = data["confirmed"] == true;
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
    let _ = writeln!(
        out,
        "{header} epochs {}-{} · start_from={} · skipped={} · submits_to_minepoa=false · mutates_production_journal=false",
        fmt_json(&data["epoch_range"]["start"]),
        fmt_json(&data["epoch_range"]["end"]),
        str_or(&data["start_from"], "fresh"),
        data["skipped_epochs"].as_array().map_or(0, Vec::len)
    );
    if confirmed {
        let calls_summary = if let Some(exact) = data["total_calls"].as_u64() {
            format!("total_calls={exact}")
        } else {
            format!(
                "calls_used={}+unknown({}) · attempted={}",
                fmt_json(&data["total_calls_used_known"]),
                fmt_json(&data["epochs_with_unknown_calls_used"]),
                fmt_json(&data["total_calls_attempted"])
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
            "  Summary:    simulated={} · wins={} losses={} ties={ties_part} undecided={} errors={} · {calls_summary} · duration={}",
            fmt_json(&data["epochs_simulated"]),
            fmt_json(&data["wins"]),
            fmt_json(&data["losses"]),
            fmt_json(&data["undecided"]),
            fmt_json(&data["errors"]),
            opt_dur(&data["total_duration_seconds"], "?")
        );
        for run in data["runs"].as_array().into_iter().flatten() {
            let verdict = str_or(&run["verdict"], "unknown");
            let calls = if run["calls_used"].is_null() {
                run["calls_attempted"]
                    .as_u64()
                    .map_or_else(|| "?".to_owned(), |n| format!("?({n} attempted)"))
            } else {
                fmt_json(&run["calls_used"]).into_owned()
            };
            let rdur = opt_dur(&run["duration_seconds"], "?");
            let (ep, op) = (fmt_json(&run["epoch"]), op_hash(&run["operation_id"]));
            if verdict == "error" {
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {} · stage={} · calls={calls} · {rdur}",
                    ui.status_badge(verdict),
                    str_or(&run["failure_stage"], "failed")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {} · calls={calls} · {rdur} · stop={} · route={}",
                    ui.status_badge(verdict),
                    str_or(&run["stop_reason"], "-"),
                    format_route_short(&run["generation_requested_route"])
                );
            }
        }
        if data["report_path"].is_string() {
            render_report_path_line(
                out,
                data,
                "aggregate_durability_confirmed",
                "aggregate_report_durability_unconfirmed",
            );
        } else if data["aggregate_report_published"] == false {
            let _ = writeln!(
                out,
                "  Report:     publication failed (stage={})",
                str_or(
                    &data["failure_stage"],
                    "aggregate_report_publication_failed"
                )
            );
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
            fmt_json(&data["errors"])
        );
        render_stage_routes(out, &data["stage_routes"]);
        for run in data["runs"].as_array().into_iter().flatten() {
            let _ = writeln!(
                out,
                "  - epoch {:<6} op {:<6} {} · planned_calls={}",
                fmt_json(&run["epoch"]),
                op_hash(&run["operation_id"]),
                str_or(&run["status"], "unknown"),
                fmt_json(&run["planned_max_calls"])
            );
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
        "{header} op {} · start_from={} · submits_to_minepoa=false · mutates_production_journal=false",
        op_hash(&data["operation_id"]),
        str_or(&data["start_from"], "fresh")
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
            str_or(&data["stop_reason"], "unknown"),
            fmt_json(&data["calls_used"]),
            fmt_json(&data["winner_slot_id"])
        );
        if data["winner_naturalness"].is_object() {
            let nat = format_naturalness_flags(&data["winner_naturalness"])
                .map_or_else(|| ui.ok("clean"), |f| ui.warn(&f));
            let _ = writeln!(out, "  Naturalness: {nat}");
        }
        if data["simulated_local_comparison"].is_object() {
            let cmp = &data["simulated_local_comparison"];
            let rc = match (cmp["reason_code"].as_str(), cmp["select_failure"].as_str()) {
                (Some(code), Some(detail)) => format!("{code} ({detail})"),
                (Some(code), None) => code.to_owned(),
                _ => "-".to_owned(),
            };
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
                    "  Comparison: preferred={} · decision={} · reason={rc} · route={} (official_grade=false)",
                    ui.status_badge(str_or(&cmp["preferred"], "undecided")),
                    str_or(&cmp["decision"], "-"),
                    format_route_short(&cmp["requested_route"])
                );
            }
        }
        render_report_path_line(
            out,
            data,
            "report_durability_confirmed",
            "report_durability_unconfirmed",
        );
    } else {
        let limits = &data["effective_limits"];
        let (derived, loop_max) = (&limits["derived_calls"], &limits["loop_max_calls"]);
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
            fmt_json(&limits["planned_total_calls"]),
            fmt_json(&limits["run_timeout_seconds"])
        );
        if data["budget_override"].is_object() {
            let _ = writeln!(
                out,
                "  {}   simulation CLI flags override configured call cap.",
                ui.accent("Override:")
            );
        }
        if let Some(clamped) = data["budget_clamped"].as_object() {
            let _ = writeln!(
                out,
                "  {}    derived plan needs {} calls but effective loop cap is {} (later pitches/sharpening may be skipped).",
                ui.warn("Budget:"),
                clamped
                    .get("derived_calls")
                    .map_or_else(|| fmt_json(derived), fmt_json),
                clamped
                    .get("effective_loop_max_calls")
                    .map_or_else(|| fmt_json(loop_max), fmt_json)
            );
        }
        render_stage_routes(out, &data["stage_routes"]);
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
    if is_status {
        let label =
            installed_release.map_or_else(|| "none".to_owned(), |id| short_chars(id, 16, false));
        let _ = writeln!(
            out,
            "{} installed_release={label}",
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
                str_or(&unit["active"], "unavailable"),
                str_or(&unit["substate"], "unavailable")
            );
            if let Some(ufs) = unit["unit_file_state"]
                .as_str()
                .filter(|s| *s != "unavailable")
            {
                let _ = write!(out, "; unit_file_state {ufs}");
            }
            if let Some(loaded) = unit["loaded_release"].as_str() {
                let _ = write!(out, "; release {}", short_chars(loaded, 16, false));
                if let Some(installed) = installed_release
                    && loaded != installed
                {
                    let _ = write!(
                        out,
                        " ({})",
                        ui.warn(&format!(
                            "mismatch vs installed {}",
                            short_chars(installed, 16, false)
                        ))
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
    }
}

fn render_release_notice(out: &mut String, data: &Value, ui: &Ui) {
    let notice = &data["release_advisory"];
    if !notice.is_object() {
        return;
    }
    let availability = str_or(&notice["availability"], "unknown");
    let freshness = str_or(&notice["freshness"], "unavailable");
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
    let hint = match notice["next_action"]["kind"].as_str() {
        Some("update") if availability == "available" && freshness == "fresh" => {
            Some("; agmi update")
        }
        Some("inspect_service") => Some("; inspect service with agmi service status"),
        Some("use_install_owner") => Some("; use installation owner"),
        Some("check") => Some("; agmi update --check"),
        Some("unavailable") => Some("; release action unavailable"),
        _ => None,
    };
    if let Some(h) = hint {
        out.push_str(h);
    }
    if notice["background"]["enabled"] == false {
        out.push_str("; automatic checks disabled");
    }
    let _ = writeln!(out);
    if let Some(note) = notice["reason"].as_str().and_then(update_reason_note) {
        let _ = writeln!(out, "Release trust: {note}");
    }
}

fn fmt_json(value: &Value) -> Cow<'_, str> {
    match value {
        Value::Bool(true) => Cow::Borrowed("true"),
        Value::Bool(false) => Cow::Borrowed("false"),
        Value::Number(n) => Cow::Owned(n.to_string()),
        Value::String(s) => Cow::Borrowed(s),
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
    join_strs(&component["reasons"], ",").unwrap_or_else(|| "unspecified".to_owned())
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

fn retry_floor_label(detail: &Value) -> Option<&'static str> {
    floor_label(detail["retry_floor"].as_str()?)
}

fn intervention_reason(detail: &Value) -> &str {
    let reason = str_or(&detail["reason"], "evidence_unavailable");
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
    let c = &root["controller"];
    if let Some(reason) = c["reason"].as_str() {
        let _ = writeln!(
            out,
            "; {} ({reason}); {}/{}/{}",
            intervention_label(&c["status"]),
            str_or(&c["owner"], "unknown"),
            str_or(&c["run_mode"], "unknown"),
            str_or(&c["state"], "unknown")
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
    let iv = &work["intervention"];
    let comp = &data["components"][lane];
    let _ = write!(
        out,
        "- {}: {}; {}; {}",
        ui.bold(lane),
        lane_mode_human(data, lane),
        ui.status_badge(str_or(&work["progress"], "unknown")),
        intervention_label(&iv["status"])
    );
    if iv["status"] != "none_required" {
        let _ = write!(out, " ({})", intervention_reason(iv));
    }
    if let Some(state) = comp["state"].as_str() {
        let _ = write!(out, "; {}", ui.status_badge(state));
        if !matches!(state, "ok" | "disabled") {
            let _ = write!(out, " ({})", join_reasons(comp));
            if let Some(age) = comp["age_seconds"].as_u64() {
                let _ = write!(out, "; age={}", Ui::format_duration(age));
            }
        }
    }
    let _ = write!(
        out,
        "; local admission={}",
        str_or(&work["admission"]["state"], "unknown")
    );
    let cont = &work["continuation"];
    if let Some(state) = cont["state"].as_str() {
        let _ = write!(out, "; continuation={state}");
        if let Some(target) = cont["target"].as_str().filter(|t| *t != "none") {
            let _ = write!(out, " ({target})");
        }
    }
    let assess = &work["assessment"];
    if assess["completeness"] == "complete"
        && iv["observation_fresh"] == true
        && let (Some(total), Some(elig)) = (
            assess["observed_opportunities"].as_u64(),
            assess["eligible_candidates"].as_u64(),
        )
    {
        let _ = write!(out, "; {elig}/{total} candidates");
        if let Some(caps) = assess["exclusions"]["model_budget_exhausted"].as_u64() {
            let _ = write!(out, ", {caps} attempt caps");
        }
    }
    let primary = &iv["next_observation"];
    let bg = &work["background_recovery"];
    let hist_missing = bg
        .get("missing_observation")
        .or_else(|| bg.get("next_observation"))
        .filter(|r| r["http_status"] == 404);
    let (obs, label) = if primary.is_null()
        && let Some(m) = hist_missing
    {
        (m, "background observation")
    } else {
        (primary, "next observation")
    };
    if let (
        Some(owner @ ("account" | "answer" | "judge" | "mine")),
        Some(purpose @ ("identity" | "job" | "receipt")),
    ) = (obs["owner"].as_str(), obs["purpose"].as_str())
    {
        let _ = write!(out, "; {label}: {owner}/{purpose}");
        if let Some(id) = obs["operation_id"].as_i64() {
            let _ = write!(out, " for local operation #{id}");
        }
        if let Some(at) = obs["not_before"].as_i64() {
            let _ = write!(out, " not before {}", ui.format_ts(at));
            if let Some(fl) = obs["floor_kind"].as_str().and_then(floor_label) {
                let _ = write!(out, " ({fl})");
            }
        } else {
            let note = match obs["status"].as_str() {
                Some("in_flight") => " (in flight)",
                Some("eligible") => " (eligible; poll time not guaranteed)",
                _ => " (timing not established)",
            };
            out.push_str(note);
        }
        if obs["http_status"] == 404 {
            out.push_str("; HTTP 404, outcome unknown");
            if obs["historical_cadence_qualified"] == true {
                out.push_str("; historical polling eligible");
            }
            match obs["scope"].as_str() {
                Some("current") => out.push_str("; current dependency"),
                Some("background") => out.push_str("; background recovery"),
                _ => {}
            }
        }
    } else if obs["status"] == "no_safe_binding" {
        out.push_str("; no safe reconciliation read");
    } else if obs["status"] == "truncated" {
        out.push_str("; reconciliation read evidence incomplete");
    } else if iv["status"] == "automatic_recovery"
        && let Some(at) = iv["next_at"].as_i64()
    {
        let _ = write!(out, "; next {}", ui.format_ts(at));
    }
    if let Some(m) = work
        .get("required_missing_observation")
        .or_else(|| iv.get("missing_observation"))
        && obs["operation_id"] != m["operation_id"]
        && let Some(id) = m["operation_id"].as_i64()
    {
        let _ = write!(
            out,
            "; required read for local operation #{id} returned HTTP 404; outcome unknown"
        );
    }
    if iv["reason"] != "shared_server_restriction"
        && let Some(lbl) = retry_floor_label(iv)
    {
        let _ = write!(out, "; {lbl}");
    }
    for (field, lbl) in [
        ("server_floor_at", "server floor"),
        ("local_retry_at", "local retry"),
        ("retained_floor_at", "retained floor"),
        (
            "unattributed_shared_floor_at",
            "shared floor (source unknown)",
        ),
    ] {
        if let Some(at) = iv[field].as_i64() {
            let _ = write!(out, "; {lbl}={}", ui.format_ts(at));
        }
    }
    if iv["resolution"] == "polling_not_guaranteed" && obs["http_status"] != 404 {
        out.push_str("; at least one bound read returned 404");
        if iv["status"] == "automatic_recovery"
            && matches!(
                iv["next_action"].as_str(),
                Some("read_job" | "read_receipt" | "await_reconciliation")
            )
        {
            out.push_str("; polling continues, outcome unknown");
        } else {
            out.push_str("; outcome unknown");
        }
    }
    if let Some(ids) = iv["blocker_ids"].as_array().filter(|ids| !ids.is_empty()) {
        out.push_str("; blocking local operations:");
        for id in ids.iter().filter_map(Value::as_i64) {
            let _ = write!(out, " #{id}");
        }
        if iv["release_truncated"] == true {
            out.push_str(" (list incomplete)");
        }
    } else if iv["release_truncated"] == true {
        out.push_str("; blocking operation IDs omitted; use --verbose");
    }
    let model = &work["model"];
    if model["current_route"] == true {
        match model["failure_category"].as_str() {
            Some("artifact_grade_invalid") => {
                out.push_str("; completed inference returned an invalid grade");
                if let Some(d) = model["grade_failure"].as_str() {
                    let _ = write!(out, " ({d})");
                }
            }
            Some("artifact_select_invalid") => {
                out.push_str("; completed inference returned an invalid select verdict");
                if let Some(d) = model["select_failure"].as_str() {
                    let _ = write!(out, " ({d})");
                }
            }
            Some("native_stream_failed") => {
                out.push_str("; native stream failed, execution outcome unknown")
            }
            _ => {}
        }
    }
    let _ = writeln!(out);
}

fn render_unrepresented_issues(out: &mut String, data: &Value) {
    let unrep: Vec<&str> = data["issues"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|code| {
            !(data["intervention"]["reason"] == *code
                || ["controller", "answer", "judge", "mine"]
                    .into_iter()
                    .any(|name| {
                        let comp = &data["components"][name];
                        let shown = comp["state"].as_str().is_some_and(|s| {
                            s != "ok" && (name == "controller" || s != "disabled")
                        });
                        (shown
                            && comp["reasons"]
                                .as_array()
                                .is_some_and(|r| r.iter().any(|x| x == *code)))
                            || (name != "controller"
                                && data["work"][name]["intervention"]["status"] != "none_required"
                                && data["work"][name]["intervention"]["reason"] == *code)
                    }))
        })
        .collect();
    if !unrep.is_empty() {
        let _ = writeln!(out, "Issues: {}", unrep.join(" "));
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
                .try_fold(0_u64, |t, row| {
                    if matches!(
                        row["state"].as_str(),
                        Some("model_unknown" | "superseded_model_unknown")
                    ) {
                        Some(t.saturating_add(row["count"].as_u64()?))
                    } else {
                        Some(t)
                    }
                })
        });
    for (label, count) in [
        ("unresolved effects", effects),
        ("unresolved model attempts", models),
    ] {
        match count {
            Some(0) => {}
            Some(n) => {
                let _ = writeln!(out, "Risk: {label}={n} (retained uncertainty).");
            }
            None => {
                let _ = writeln!(out, "Risk: {label}=unknown.");
            }
        }
    }
    if let Some(n) = data["participation"]["risk_admissions"]
        .as_u64()
        .filter(|n| *n > 0)
    {
        let _ = writeln!(out, "Risk admissions: {n} (retained history).");
    }
    if let Some(n) = data["risk"]["background_remote_work"]
        .as_u64()
        .filter(|n| *n > 0)
    {
        let _ = writeln!(
            out,
            "Background follow-up: {n} remote operations; retained risk, not current participation blockers."
        );
    }
    if data["healthy"] == true && data["attention_required"] == true {
        let _ = writeln!(
            out,
            "Operationally healthy; retained risk or warnings still require attention, not replay."
        );
    }
    let nonblocking: Vec<&str> = LaneId::NAMES
        .into_iter()
        .filter(|lane| {
            data["participation"]["lanes"][*lane]["retained_uncertainty_nonblocking"] == true
                || data["risk"]["retained_uncertainty_nonblocking_lanes"]
                    .as_array()
                    .is_some_and(|lanes| lanes.iter().any(|v| v.as_str() == Some(*lane)))
        })
        .collect();
    if !nonblocking.is_empty() {
        let _ = writeln!(
            out,
            "Risk policy: retained uncertainty does not block distinct fresh work in {}; same-work replay remains fenced.",
            nonblocking.join(" ")
        );
    }
    if let Some(warnings) = data["warnings"].as_array().filter(|w| !w.is_empty()) {
        out.push_str("Warnings:");
        for w in warnings.iter().filter_map(Value::as_str) {
            let _ = write!(out, " {}", ui.warn(w));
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
    if data["repair_requested"] == false
        && ["eligible", "ineligible", "applied", "skipped"]
            .iter()
            .all(|k| repairs["counts"][*k].as_u64() == Some(0))
        && repairs["failure"].is_null()
        && matches!(
            repairs["restoration"]["manager_action"].as_str(),
            None | Some("none")
        )
    {
        let _ = writeln!(out, "{} not requested (0 eligible).", ui.bold("Repairs:"));
        return;
    }
    let _ = writeln!(
        out,
        "{} requested={}; eligible={}, ineligible={}, applied={}, skipped={}",
        ui.bold("Repairs:"),
        fmt_json(&data["repair_requested"]),
        opt_u64(&repairs["counts"]["eligible"], "unknown"),
        opt_u64(&repairs["counts"]["ineligible"], "unknown"),
        opt_u64(&repairs["counts"]["applied"], "unknown"),
        opt_u64(&repairs["counts"]["skipped"], "unknown")
    );
    if !repairs["failure"].is_null() {
        let _ = writeln!(out, "Repair failure: {}", fmt_json(&repairs["failure"]));
    }
    let rest = &repairs["restoration"];
    if rest.is_object() {
        let runtime = str_or(&rest["runtime"], "unknown");
        let verified = match &rest["verified"] {
            Value::Bool(true) => "verified",
            Value::Bool(false) => "unverified",
            _ => "verification unknown",
        };
        let _ = writeln!(
            out,
            "Restoration: runtime={runtime} manager={}; {verified}",
            str_or(&rest["manager_action"], "unknown")
        );
        if runtime == "restored"
            && rest["verified"] == true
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
            if row["classification"] == "legacy_429_policy_refusal" {
                let line = format!(
                    "  {key}: {op_prefix}{} legacy 429 policy refusal; original response body was not retained",
                    str_or(&row["kind"], "")
                );
                if seen.insert(line.clone()) {
                    let _ = writeln!(out, "{line}");
                }
            }
            for field in ["classification", "reason", "evidence_limit"] {
                if let Some(v) = row[field].as_str().filter(|v| *v != "eligible") {
                    let line = format!("  {key}: {op_prefix}{v}");
                    if seen.insert(line.clone()) {
                        let _ = writeln!(out, "{line}");
                    }
                }
            }
        }
    }
    if ["skipped", "ineligible"]
        .iter()
        .any(|k| repairs[*k].as_array().is_some_and(|r| !r.is_empty()))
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
    let mut combined = Vec::new();
    for step in data["next_actions"].as_array().into_iter().flatten().chain(
        LaneId::NAMES.into_iter().flat_map(|l| {
            data["work"][l]["next_actions"]
                .as_array()
                .into_iter()
                .flatten()
        }),
    ) {
        let step = sanitized_step(step);
        if !combined.contains(&step) {
            combined.push(step);
        }
    }
    if !combined.is_empty() {
        let _ = writeln!(out, "{}", ui.bold("Next:"));
        render_actions(out, &Value::Array(combined), ui);
    }
}

pub(crate) fn human_error(error: &Value) {
    eprintln!(
        "agmi: {} [{}]",
        str_or(&error["message"], "Operation failed"),
        str_or(&error["code"], "operation_failed")
    );
    let d = &error["details"];
    for (k, lbl) in [
        ("reason", "Reason"),
        ("failure_code", "Failure"),
        ("stage", "Stage"),
        ("activation", "Activation"),
        ("service", "Service"),
    ] {
        if let Some(v) = d[k].as_str() {
            eprintln!("{lbl}: {v}");
        }
    }
    if let (Some(flag), Some(field), Some(cur)) = (
        d["flag"].as_str(),
        d["revision_field"].as_str(),
        d["current_revision"].as_str(),
    ) {
        eprintln!("Current {field} for {flag}: {cur}");
    }
    if let Some(status) = d["http_status"].as_u64() {
        eprintln!("HTTP status: {status}");
    }
    if let Some(secs) = d["retry_after_seconds"].as_u64() {
        eprintln!("Retry after: {secs}s");
    }
    if let Some(secs) = d["local_cooldown_seconds"].as_u64() {
        eprintln!("Local cooldown: {secs}s (not a server Retry-After)");
    }
    let al_line = |id_k, ep_k, dl_k, prefix| {
        if let Some(op_id) = d[id_k].as_i64() {
            let ep = d[ep_k]
                .as_u64()
                .map_or_else(String::new, |e| format!(" (epoch {e})"));
            let dl = d[dl_k].as_i64().map_or_else(String::new, |ts| {
                format!(" · deadline {}", Ui::detect().format_ts(ts))
            });
            eprintln!("{prefix}: op #{op_id}{ep}{dl}");
            true
        } else {
            false
        }
    };
    if !al_line(
        "active_operation_id",
        "active_epoch",
        "run_deadline_at",
        "Active AnswerLoop",
    ) {
        al_line(
            "last_observed_operation_id",
            "last_observed_epoch",
            "last_observed_run_deadline_at",
            "Last observed AnswerLoop (latest probe busy, current state unverified)",
        );
    }
    if let Some(rec) = d["bootstrap_recovery"].as_object() {
        eprintln!(
            "Unit recovery: definitions={}, manager_reload={}",
            fmt_json(rec.get("definitions_restored").unwrap_or(&Value::Null)),
            fmt_json(rec.get("manager_reload_succeeded").unwrap_or(&Value::Null))
        );
    }
    let fields = join_strs(&d["fields"], ", ");
    if let Some(f) = &fields {
        eprintln!("Fields: {f}");
    }
    if let Some(missing) = join_strs(&d["missing_fields"], ", ")
        && fields.as_deref() != Some(missing.as_str())
    {
        eprintln!("Missing: {missing}");
    }
    eprintln!("Next:");
    let mut actions_out = String::new();
    render_action_list(&mut actions_out, &error["next_actions"], None, true);
    eprint!("{actions_out}");
}

fn render_lane_control(out: &mut String, control: &Value) {
    let desired = &control["desired"];
    let _ = writeln!(
        out,
        "Lane {}: desired paused={}, control revision={}, token={}",
        str_or(&desired["lane_id"], "unknown"),
        desired["paused"],
        desired["control_revision"],
        str_or(&desired["control_token"], "unavailable")
    );
    let _ = writeln!(
        out,
        "  Journal closure: {} {}; runtime observed admission: {} ({}, source={})",
        str_or(&control["authoritative_closure"]["state"], "unknown"),
        control["authoritative_closure"]["reasons"],
        str_or(&control["observed_admission"]["state"], "unknown"),
        str_or(&control["observed_admission"]["freshness"], "unobserved"),
        str_or(&control["observed_admission"]["source"], "none")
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
    for name in LaneId::NAMES {
        let work = &data["work"][name];
        let iv = &work["intervention"];
        let _ = writeln!(
            out,
            "- {name}: {}; {} ({})",
            str_or(&work["progress"], "unknown"),
            intervention_label(&iv["status"]),
            str_or(&iv["reason"], "evidence_unavailable")
        );
        let _ = writeln!(
            out,
            "  Evidence: controller_fresh={}, observation_fresh={}, next_at={}",
            iv["evidence_fresh"], iv["observation_fresh"], iv["next_at"]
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

pub(crate) fn sanitize_for_human(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let next = if k == "control_token" && v.is_string() {
                        json!("<redacted; inspect via agmi lane show>")
                    } else if k == "next_actions"
                        && let Some(actions) = v.as_array()
                    {
                        Value::Array(actions.iter().map(sanitized_step).collect())
                    } else {
                        sanitize_for_human(v)
                    };
                    (k.clone(), next)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(sanitize_for_human).collect()),
        other => other.clone(),
    }
}

pub(crate) fn format_verbose_human(value: &Value) -> String {
    format!(
        "{}\n",
        serde_json::to_string_pretty(&sanitize_for_human(value)).expect("diagnostic JSON")
    )
}

pub(super) fn sanitized_step(step: &Value) -> Value {
    if step["kind"].as_str() == Some("command")
        && let Some(lane) = token_lane(&step["argv"])
    {
        let mut prefix: Vec<String> = step["argv"]
            .as_array()
            .map(|r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| vec!["agmi".to_owned()]);
        if let Some(pos) = prefix.iter().position(|p| p == "lane") {
            prefix.truncate(pos);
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
        Some(dl) => format!(
            "Wait until {} (Unix timestamp {dl}; reported deadline)",
            ui.format_ts(dl)
        ),
        None => "Retry time unknown; inspect local evidence.".to_owned(),
    }
}

fn render_action_list(out: &mut String, actions: &Value, ui: Option<&Ui>, sanitize: bool) {
    let mut seen: Vec<String> = Vec::new();
    let mut index = 0;
    for raw in actions.as_array().into_iter().flatten() {
        let step = if sanitize {
            Cow::Owned(sanitized_step(raw))
        } else {
            Cow::Borrowed(raw)
        };
        let desc = match (step["kind"].as_str(), ui) {
            (Some("command"), _) => render_argv(&step["argv"]),
            (Some("wait"), Some(ui)) => render_wait(&step["until"], ui),
            _ => str_or(&step["message"], "Inspect local evidence").to_owned(),
        };
        if seen.contains(&desc) {
            continue;
        }
        seen.push(desc.clone());
        index += 1;
        let _ = writeln!(
            out,
            "{index}. {desc}{}",
            if step["authorization_required"] == true {
                " [explicit authorization required]"
            } else {
                ""
            }
        );
    }
}

pub(super) fn render_actions(out: &mut String, actions: &Value, ui: &Ui) {
    render_action_list(out, actions, Some(ui), false);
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
        assert!(out.contains("Past-epoch · unbound"), "{out}");
        assert!(!out.contains("Current · unbound"), "{out}");
        assert!(out.contains("ep=175"), "{out}");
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
            "{headline}"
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
        assert!(epoch_out.contains("headroom_est=+45s"), "{epoch_out}");
        assert!(
            epoch_out.contains("local_select=3/3 (not jury)"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("pitch=req(omp:qwen/qwen3-max)/obs(winner:qwen/qwen3-max-2026)"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("select=req(hermes:glm-5)/obs(glm-5)"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains(
                "slots: #0 pitch captured 50s · #1 sharpen captured 40s · #2 select captured 30s"
            ),
            "{epoch_out}"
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
        assert!(ops_out.contains("lint=[triplet]"), "{ops_out}");
    }
}
