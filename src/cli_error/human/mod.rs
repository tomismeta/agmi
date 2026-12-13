mod common;
mod doctor;
mod epoch;
mod health;
mod reads;
mod recover;
mod simulate;
mod update;

use super::token_lane;
use super::ui::{self, Ui};
use common::{fmt_json, join_strs, render_action_list, render_lane_control, str_or};
use serde_json::{Value, json};
use std::fmt::Write as _;

pub(crate) fn human(kind: &str, data: &Value) -> std::io::Result<()> {
    ui::write_stdout_safe(&render_human(kind, data, &Ui::detect()))
}

pub(crate) fn render_human(kind: &str, data: &Value, ui: &Ui) -> String {
    let mut out = String::new();
    match kind {
        "health" => health::render_health(&mut out, data, ui),
        "health_summary" => health::render_health_summary(&mut out, data, ui),
        "doctor" => doctor::render_doctor(&mut out, data, ui, false),
        "doctor_verbose" => doctor::render_doctor(&mut out, data, ui, true),
        "status" => health::render_status(&mut out, data, ui),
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
            update::render_update(&mut out, data, ui);
            return out;
        }
        "epoch" => epoch::render_epoch(&mut out, data, ui),
        "commands" => update::render_commands(&mut out, data, ui),
        "reads" => reads::render_reads(&mut out, data, ui, false),
        "reads_all" => reads::render_reads(&mut out, data, ui, true),
        "operations_list" => epoch::render_operations_list(&mut out, data, ui),
        "logs" => epoch::render_logs(&mut out, data, ui),
        "agents" => epoch::render_agents(&mut out, data, ui),
        "recovery_inspect" => recover::render_recovery_inspect(&mut out, data, ui),
        "recovery_ack" => recover::render_recovery_ack(&mut out, data, ui),
        "recovery_triage" => recover::render_recovery_triage(&mut out, data, ui),
        "releases_list" => update::render_releases_list(&mut out, data, ui),
        "releases_prune" => update::render_releases_prune(&mut out, data, ui),
        "simulate_answer" => simulate::render_simulate_answer(&mut out, data, ui),
        "install" | "service" => update::render_install_or_service(&mut out, kind, data, ui),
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
    if !matches!(
        kind,
        "health" | "health_summary" | "doctor" | "doctor_verbose" | "status"
    ) {
        render_actions(&mut out, &data["next_actions"], ui);
    }
    out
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
        "--- verbose diagnostics (json) ---\n{}\n",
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

pub(super) fn render_actions(out: &mut String, actions: &Value, ui: &Ui) {
    render_action_list(out, actions, Some(ui), false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_error::views::{self, HealthSummaryView};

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
        recover::render_recovery_triage(&mut out, &data, &Ui::fixed(10_000));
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
        let view: HealthSummaryView = views::from_value(&data);
        let headline = health::summary_binding_axis(&view, &Ui::fixed(10_000));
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
        epoch::render_epoch(&mut epoch_out, &epoch_data, &Ui::fixed(10_000));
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
        epoch::render_operations_list(&mut ops_out, &ops_data, &Ui::fixed(10_000));
        assert!(ops_out.contains("lint=[triplet]"), "{ops_out}");
    }
}
