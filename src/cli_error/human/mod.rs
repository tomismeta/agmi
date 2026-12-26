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
    let diagnostic = matches!(
        kind,
        "health" | "health_summary" | "doctor" | "doctor_verbose" | "status" | "status_brief"
    );
    if diagnostic {
        let at = data["sampled_at"].as_i64().or(data["checked_at"].as_i64());
        common::render_operator(&mut out, data, &common::anchor_ui(at, ui));
    }
    match kind {
        "health" => health::render_health(&mut out, data, ui),
        "health_summary" => health::render_health_summary(&mut out, data, ui),
        "doctor" => doctor::render_doctor(&mut out, data, ui, false),
        "doctor_verbose" => doctor::render_doctor(&mut out, data, ui, true),
        "status" => health::render_status(&mut out, data, ui),
        "status_brief" => health::render_status_brief(&mut out, data, ui),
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
        "logs" => epoch::render_logs(&mut out, data, ui, false),
        "logs_reverse" => epoch::render_logs(&mut out, data, ui, true),
        "agents" => epoch::render_agents(&mut out, data, ui),
        "profile_list" => {
            let _ = writeln!(
                out,
                "Active profile: {} (selection_generation={}, managed_selection={})",
                str_or(&data["active_profile"], "default"),
                data["selection_generation"].as_u64().unwrap_or(0),
                if data["managed_selection_enabled"] == true {
                    "enabled"
                } else {
                    "uninitialized"
                }
            );
            if let Some(pending) = data["pending_switch"].as_object() {
                let _ = writeln!(
                    out,
                    "Pending switch: phase={} source={} target={} cancelled={}",
                    pending
                        .get("phase")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    pending.get("source").and_then(Value::as_str).unwrap_or("?"),
                    pending.get("target").and_then(Value::as_str).unwrap_or("?"),
                    pending.get("cancelled").and_then(Value::as_bool) == Some(true)
                );
            }
            if let Some(profiles) = data["profiles"].as_array() {
                for p in profiles {
                    let marker = if p["active"] == true { "*" } else { " " };
                    let pause_label = match (p["paused"].as_bool(), p["journal_state"].as_str()) {
                        (Some(true), _) => "true",
                        (Some(false), _) => "false",
                        (None, Some("absent")) => "uninitialized",
                        (None, Some("unavailable")) => "unknown (unavailable)",
                        (None, Some("invalid")) => "unknown (invalid)",
                        (None, _) => "unknown",
                    };
                    let gen_suffix = p["control_generation"]
                        .as_i64()
                        .map_or_else(String::new, |control_gen| {
                            format!("  control_gen={control_gen}")
                        });
                    let _ = writeln!(
                        out,
                        "{marker} {}  account={}  paused={}{gen_suffix}  config={}",
                        str_or(&p["name"], "?"),
                        str_or(&p["account"], "unconfigured"),
                        pause_label,
                        str_or(&p["config_path"], "?")
                    );
                }
            }
        }
        "profile_show" => {
            let pause_label = match (data["paused"].as_bool(), data["journal_state"].as_str()) {
                (Some(true), _) => "true",
                (Some(false), _) => "false",
                (None, Some("absent")) => "uninitialized",
                (None, Some("unavailable")) => "unknown (unavailable)",
                (None, Some("invalid")) => "unknown (invalid)",
                (None, _) => "unknown",
            };
            let _ = writeln!(
                out,
                "Profile: {} (active={}, selection_generation={}, managed_selection={})\n  config: {}\n  account: {}\n  journal_state: {}\n  journal_initialized: {}\n  paused: {}",
                str_or(&data["name"], "?"),
                data["active"] == true,
                data["selection_generation"].as_u64().unwrap_or(0),
                if data["managed_selection_enabled"] == true {
                    "enabled"
                } else {
                    "uninitialized"
                },
                str_or(&data["config_path"], "?"),
                str_or(&data["account"], "unconfigured"),
                str_or(&data["journal_state"], "unknown"),
                data["journal_initialized"] == true,
                pause_label
            );
            if let Some(control_gen) = data["control_generation"].as_i64() {
                let _ = writeln!(out, "  control_generation: {control_gen}");
            }
            if let Some(pending) = data["pending_switch"].as_object() {
                let _ = writeln!(
                    out,
                    "  pending_switch: phase={} source={} target={} cancelled={}",
                    pending
                        .get("phase")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    pending.get("source").and_then(Value::as_str).unwrap_or("?"),
                    pending.get("target").and_then(Value::as_str).unwrap_or("?"),
                    pending.get("cancelled").and_then(Value::as_bool) == Some(true)
                );
            }
        }
        "profile_create" => {
            let _ = writeln!(
                out,
                "Profile '{}' {} for {}. All lanes start paused.",
                str_or(&data["profile"], "?"),
                if data["dry_run"] == true {
                    "validated (dry run)"
                } else {
                    "created"
                },
                str_or(&data["account"], "the requested account")
            );
        }
        "profile_switch" => {
            if data["dry_run"] == true {
                let _ = writeln!(
                    out,
                    "Profile switch dry run: current={} proposed={} (selection_generation={}, no changes made).",
                    str_or(&data["current"], str_or(&data["active_profile"], "?")),
                    str_or(&data["proposed"], str_or(&data["target"], "?")),
                    data["selection_generation"].as_u64().unwrap_or(0),
                );
            } else {
                let _ = writeln!(
                    out,
                    "Profile switch {}: active={} (selection_generation={}, target_paused={}).",
                    str_or(&data["status"], "completed"),
                    str_or(&data["active_profile"], str_or(&data["current"], "?")),
                    data["selection_generation"].as_u64().unwrap_or(0),
                    data["target_paused"].as_bool().unwrap_or(true)
                );
            }
        }
        "recovery_grants" => {
            let grants = data["grants"].as_array().map_or(&[][..], Vec::as_slice);
            if grants.is_empty() {
                out.push_str("No recovery grants on this page.\n");
            }
            let shown = grants.len().min(20);
            for grant in &grants[..shown] {
                let _ = writeln!(
                    out,
                    "Grant {} · {:.16} · epoch {} · {:.16}",
                    common::op_hash(grant["grant_id"].as_i64()),
                    str_or(&grant["kind"], "unknown"),
                    common::fmt_opt_u64(grant["epoch"].as_u64()),
                    str_or(&grant["state"], "unknown")
                );
            }
            let before = if grants.len() > shown {
                grants[shown - 1]["grant_id"].as_i64()
            } else {
                data["next_before"].as_i64()
            };
            if let Some(id) = before {
                let _ = writeln!(out, "Next page: rerun with --before {id}.");
            }
        }
        "config_migrate_status" => {
            let _ = writeln!(out, "Migration: {:.32}", str_or(&data["phase"], "unknown"));
            if let Some(present) = data["journal_present"].as_bool() {
                let _ = writeln!(out, "Journal present: {present}");
            } else {
                let _ = writeln!(
                    out,
                    "Target journal format: {} · pending={} · further migration required={}",
                    common::fmt_opt_u64(data["target_journal_format"].as_u64()),
                    common::fmt_opt_bool(data["pending"].as_bool()),
                    common::fmt_opt_bool(data["further_migration_required"].as_bool())
                );
                let _ = writeln!(
                    out,
                    "Recovery supported: {} · preserved history: {}",
                    common::fmt_opt_bool(data["recovery_supported"].as_bool()),
                    data["history"].as_array().map_or(0, Vec::len)
                );
                if let Some(note) = data["recovery_prerequisite"].as_str() {
                    let _ = writeln!(out, "Recovery prerequisite: {note:.384}");
                }
            }
        }
        "recovery_inspect" => recover::render_recovery_inspect(&mut out, data, ui),
        "recovery_ack" => recover::render_recovery_ack(&mut out, data, ui),
        "recovery_triage" => recover::render_recovery_triage(&mut out, data, ui),
        "recovery_rebind" => recover::render_recovery_rebind(&mut out, data, ui),
        "recovery_resolve" if data["target_request_attempted"].is_boolean() => {
            recover::render_resolve(&mut out, data, ui);
        }
        "releases_list" => update::render_releases_list(&mut out, data, ui),
        "releases_prune" => update::render_releases_prune(&mut out, data, ui),
        "simulate_answer" => simulate::render_simulate_answer(&mut out, data, ui),
        "install" | "service" => {
            update::render_install_or_service(&mut out, kind, data, ui);
            return out;
        }
        "run" => {
            let _ = writeln!(
                out,
                "Run ended ({}). This does not attest participation; inspect status.",
                str_or(&data["run_mode"], "unknown")
            );
        }
        "lane_show" | "lane_pause" | "lane_resume" => render_lane_control(&mut out, data, ui),
        "lane_webhook_test" => {
            let lane = str_or(&data["lane"], "?");
            let endpoint = str_or(&data["endpoint"], "?");
            if data["confirmed"] != true {
                let _ = writeln!(
                    out,
                    "Webhook test preview ({lane}): POST {endpoint} (signed ping; no request sent — pass --confirm to send)."
                );
            } else if data["accepted"] == true {
                let status = data["http_status"].as_u64().unwrap_or(200);
                let _ = writeln!(
                    out,
                    "Webhook test accepted ({lane}): POST {endpoint} -> HTTP {status} (receiver returned 2xx; proves HMAC verification only if the receiver enforces X-Agmi-Signature, not worker execution)."
                );
            } else if data["error"].as_str() == Some("connect_failed") {
                let _ = writeln!(
                    out,
                    "Webhook test not sent ({lane}): POST {endpoint} -> connect_failed (no spool or journal state changed)."
                );
            } else if matches!(data["error"].as_str(), Some("timeout" | "request_failed")) {
                let detail = str_or(&data["error"], "failed");
                let _ = writeln!(
                    out,
                    "Webhook test delivery unknown ({lane}): POST {endpoint} -> {detail} (receiver may have processed the ping; no spool or journal state changed)."
                );
            } else {
                let detail = data["http_status"]
                    .as_u64()
                    .map(|c| format!("HTTP {c}"))
                    .unwrap_or_else(|| str_or(&data["error"], "failed").to_owned());
                let _ = writeln!(
                    out,
                    "Webhook test failed ({lane}): POST {endpoint} -> {detail} (no spool or journal state changed)."
                );
            }
        }
        "pause" => {
            if let Some(drained) = data["drained"].as_bool() {
                if drained {
                    let _ = writeln!(
                        out,
                        "Participation paused and drained (0 active AnswerLoops, 0 generating/dispatching, 0 active spool requests/slots)."
                    );
                } else if data["concurrent_resume"] == true {
                    let _ = writeln!(
                        out,
                        "Drain invalidated by concurrent resume; recheck status before stopping."
                    );
                } else if data["control_changed"] == true {
                    let _ = writeln!(
                        out,
                        "Drain invalidated by a concurrent control change; participation remains paused."
                    );
                } else if data["indeterminate"] == true {
                    let prefix = if data["paused"] == true {
                        "Participation paused, but drain status is indeterminate"
                    } else {
                        "Drain and pause status are indeterminate"
                    };
                    let _ = writeln!(
                        out,
                        "{prefix} (unreadable or corrupt journal/spool). Do not stop until inspected."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "Participation paused, but drain timed out with work still active (answerloops={}, generating={}, dispatching={}, spool_requests={}, spool_slots={}).",
                        data["active_answerloops"].as_u64().unwrap_or(0),
                        data["generating_ops"].as_u64().unwrap_or(0),
                        data["dispatching_ops"].as_u64().unwrap_or(0),
                        data["spool_active_requests"].as_u64().unwrap_or(0),
                        data["spool_held_slots"].as_u64().unwrap_or(0),
                    );
                }
            } else {
                let _ = writeln!(
                    out,
                    "Participation paused; dispatched requests and server auto-mining are not retracted."
                );
            }
        }
        "resume" => {
            let _ = writeln!(
                out,
                "Configured capabilities authorized; resume does not start a controller or change capability modes."
            );
        }
        _ => {
            if kind == "build_info" {
                let _ = writeln!(
                    out,
                    "Build revision: {} (executable, not configuration)",
                    str_or(&data["commit"], "unknown")
                );
            }
            if matches!(
                kind,
                "config_check" | "config" | "config_apply" | "guidance_set" | "guidance"
            ) {
                out.push_str("File revision: saved bytes (edit token). Effective revision: configuration + guidance. Compare `agmi config check` with fresh `agmi status` effective_runtime.revision; per-call application unverified.\n");
            }
            if matches!(kind, "config_apply" | "guidance_set")
                && data["saved"] == false
                && let Some(fields) = data.as_object()
            {
                out.push_str("Dry run: snapshot validated only. No changes saved or applied.\n");
                for (name, value) in fields {
                    if name != "note" {
                        let _ = writeln!(out, "{name}: {value}");
                    }
                }
            } else {
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(data).expect("JSON serializes")
                );
            }
        }
    }
    if !diagnostic {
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
        ("cause", "Cause"),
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

const VERBOSE_HUMAN_ARRAY_LIMIT: usize = 25;

fn bound_verbose_arrays(value: Value) -> Value {
    match value {
        Value::Array(mut items) => {
            let total = items.len();
            if total > VERBOSE_HUMAN_ARRAY_LIMIT {
                items.truncate(VERBOSE_HUMAN_ARRAY_LIMIT);
                let mut bounded: Vec<Value> = items.into_iter().map(bound_verbose_arrays).collect();
                bounded.push(json!({
                    "_truncated": true,
                    "shown": VERBOSE_HUMAN_ARRAY_LIMIT,
                    "total": total,
                    "hint": "use --json --verbose for complete array"
                }));
                Value::Array(bounded)
            } else {
                Value::Array(items.into_iter().map(bound_verbose_arrays).collect())
            }
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, bound_verbose_arrays(v)))
                .collect(),
        ),
        other => other,
    }
}

pub(crate) fn format_verbose_human(value: &Value) -> String {
    let bounded = bound_verbose_arrays(sanitize_for_human(value));
    format!(
        "--- verbose diagnostics (json) ---\n{}\n",
        serde_json::to_string_pretty(&bounded).expect("diagnostic JSON")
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
            "Retry eligible {} (not a promise of progress)",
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

    #[test]
    fn dry_runs_distinguish_unqueried_service_and_newer_installed_release() {
        let ui = Ui::fixed(10_000);
        let mut plan =
            agmi::lifecycle::installer(&["service".into(), "status".into()], true).unwrap();
        plan["next_actions"] = crate::cli_error::service_actions(&plan);
        let out = render_human("service", &plan, &ui);
        assert_eq!(
            out,
            "Plan only: service status was not queried; run agmi service status.\n"
        );
        let update = json!({
            "update":{"status":"current","reason":"installed_version_newer","dry_run":true}
        });
        let out = render_human("update", &update, &ui);
        assert!(out.contains("installed version is newer than published stable"));
        assert!(out.contains("No activation or repair performed."));
        assert!(!out.contains("Update: current"));
    }

    #[test]
    fn grants_show_bounded_history_and_a_cursor_without_skipping_rows() {
        let ui = Ui::fixed(10_000);
        let empty = render_human(
            "recovery_grants",
            &json!({"grants":[],"next_before":null}),
            &ui,
        );
        assert!(empty.contains("No recovery grants"));
        let grants: Vec<_> = (1..=21)
            .rev()
            .map(|id| json!({"grant_id":id,"epoch":12,"kind":"answer","state":"consumed"}))
            .collect();
        let out = render_human(
            "recovery_grants",
            &json!({"grants":grants,"next_before":1}),
            &ui,
        );
        assert!(out.contains("Grant #21 · answer · epoch 12 · consumed"));
        assert!(!out.contains("Grant #1 ·"));
        assert!(out.contains("rerun with --before 2."));
        let out = render_human(
            "recovery_grants",
            &json!({"grants":[grants[0]],"next_before":21}),
            &ui,
        );
        assert!(out.contains("rerun with --before 21."));
    }

    #[test]
    fn migration_status_shows_recovery_requirements_without_sealed_material() {
        let ui = Ui::fixed(10_000);
        let empty = render_human(
            "config_migrate_status",
            &json!({"phase":"absent","journal_present":false}),
            &ui,
        );
        assert!(empty.contains("Migration: absent\nJournal present: false"));
        let data = json!({
            "phase":"journal_ready","pending":true,"target_journal_format":4,
            "recovery_supported":true,"recovery_prerequisite":"Verify admission authority.",
            "further_migration_required":true,"history":[{"token":"private-token"}],
            "token":"private-token","sealed_raw":"private-export"
        });
        let out = render_human("config_migrate_status", &data, &ui);
        assert!(out.contains("Migration: journal_ready"));
        assert!(
            out.contains(
                "Target journal format: 4 · pending=true · further migration required=true"
            )
        );
        assert!(out.contains("Recovery supported: true · preserved history: 1"));
        assert!(out.contains("Recovery prerequisite: Verify admission authority."));
        assert!(!out.contains("private-"));
    }

    #[test]
    fn unknown_controller_evidence_and_answer_advisories_are_explicit() {
        let ui = Ui::fixed(10_000);
        let mut data = json!({
            "operator_decision":{"action":"monitor","scope":"controller","reason":"continuing_owner_unverified"},
            "controller":{"state":"unknown"},
            "work":{"answer":{"continuation":{"state":"unknown"},"lint_operation_id":17,
                "lint":["one_word_sentence_triplet","crammed_all_words_single_sentence","high_history_overlap"]}}
        });
        for kind in ["health", "status"] {
            let out = render_human(kind, &data, &ui);
            assert!(out.contains("continuous controller not confirmed"));
            assert!(out.contains("Process: unknown (no verified process evidence)"));
            assert!(
                out.contains("Answer #17 lint=[triplet,crammed,overlap] (non-gating advisory)")
            );
        }
        data["work"]["answer"]["lint"] = json!(["high_history_overlap"]);
        let out = render_human("health", &data, &ui);
        assert!(out.contains("lint=[overlap] (non-gating advisory)"));
        assert!(
            out.contains("continuation=unknown (automatic progress unverified)"),
            "{out}"
        );
    }

    #[test]
    fn invalid_origin_policy_displaces_lane_wait_and_requires_owner_authorization() {
        use crate::cli_error::{InvocationContext, diagnostics_for};
        let mut report = json!({
            "operator_decision":{"action":"act","scope":"controller","reason":"origin_policy_invalid","next_at":null},
            "origin_policy":{"status":"invalid"},
            "repair_requested":false, "repairs":{"eligible":[{"operation_id":4}]},
            "intervention":{"controller":{"state":"running","run_mode":"continuous","ready":true}},
            "work":{"answer":{"intervention":{"status":"automatic_recovery","next_at":20_000}}},
            "next_actions":[{"kind":"wait","until":20_000}]
        });
        let path = std::path::Path::new("/selected/config.toml");
        diagnostics_for(&mut report, Some(path), InvocationContext::Doctor);
        let steps = &report["next_actions"];
        assert_eq!(
            steps[0]["argv"],
            json!([
                "agmi",
                "--config",
                "/selected/config.toml",
                "config",
                "check"
            ])
        );
        assert_eq!(steps[0]["authorization_required"], false);
        assert_eq!(steps[1]["authorization_required"], true);
        let out = render_human("doctor", &report, &Ui::fixed(10_000));
        assert!(
            out.contains("restore or replace .origins.toml")
                && out.contains("[explicit authorization required]"),
            "{out}"
        );
        assert!(
            !out.contains("Retry eligible")
                && !out.contains("--repair")
                && !out.contains("config apply"),
            "{out}"
        );
    }

    #[test]
    fn doctor_reports_the_skipped_outcome_and_dangling_timer_without_a_second_preview() {
        let row = json!({"operation_id":12,"classification":"legacy_429_policy_refusal","kind":"refusal"});
        let mut skipped = row.clone();
        skipped["reason"] = json!("refusal_recovery_conflict");
        let report = json!({
            "repair_requested":true,
            "service_autostart":{"checked":true,"enabled":false,"unit_file_state":"enabled",
                "timer_unit_file_state":"linked","dangling_wants_links":["agmi-health.timer"]},
            "repairs":{"eligible":[row],"skipped":[skipped],"counts":{"eligible":1,"skipped":1},
                "evidence_limit":{"legacy_429_policy_refusal":"No new network verification."},
                "restoration":{"runtime":"unchanged","manager_action":"none"}}
        });
        let out = render_human("doctor", &report, &Ui::fixed(10_000));
        assert!(
            out.contains("Autostart: needs review · service=enabled · timer=linked"),
            "{out}"
        );
        assert_eq!(out.matches("op #12").count(), 1, "{out}");
        assert!(
            out.contains("skipped: op #12") && out.contains("refusal_recovery_conflict"),
            "{out}"
        );
        assert!(
            out.contains("No new network verification.") && !out.contains("Restoration:"),
            "{out}"
        );
    }

    #[test]
    fn only_a_fresh_current_challenge_conflicts_with_a_confirmed_receipt() {
        let ui = Ui::fixed(10_000);
        let mut report = json!({
            "current_epoch":{"epoch":44,"answered":false,"evidence_fresh":true},
            "work":{"answer":{"model":{"state":"confirmed","scope":"current_work"}}}
        });
        assert!(render_human("status_brief", &report, &ui).contains("Disagreement:"));
        report["work"]["answer"]["model"]["scope"] = json!("historical_epoch");
        assert!(!render_human("status_brief", &report, &ui).contains("Disagreement:"));
        report["work"]["answer"]["model"]["scope"] = json!("current_work");
        report["current_epoch"]["evidence_fresh"] = json!(false);
        assert!(!render_human("status_brief", &report, &ui).contains("Disagreement:"));
    }

    #[test]
    fn skipped_recovery_and_uninitialized_triage_never_claim_new_evidence() {
        let ui = Ui::fixed(1_700_000_000);
        let out = render_human(
            "recovery_resolve",
            &json!({
                "operation_id":31, "target_request_attempted":false, "skip_reason":"operation_poll",
                "evidence":"retained_journal","active_restriction":"operation_poll","retry_at":1_700_000_060
            }),
            &ui,
        );
        assert!(
            out.contains("Target request: skipped (operation_poll)")
                && out.contains("Evidence: retained_journal")
                && out.contains("retry eligible in 1m"),
            "{out}"
        );
        let out = render_human(
            "recovery_triage",
            &json!({"journal_initialized":false,"total_unresolved":0}),
            &ui,
        );
        assert!(
            out.contains("journal not initialized") && !out.contains("clear"),
            "{out}"
        );
    }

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
            "operator_decision":{"action":"wait","scope":"account","reason":"active_in_flight","next_at":null},
            "next_actions": [],
            "lanes": {}
        });
        let headline = render_human("health_summary", &data, &Ui::fixed(10_000));
        assert!(
            headline.contains("Upstream request in flight"),
            "{headline}"
        );
    }

    #[test]
    fn clear_decision_keeps_warning_review_separate_from_api_identity() {
        let data = json!({
            "operator_decision": {"action": "none"},
            "hosted_identity": {"status": "verified"},
            "components": {"api": {"identity": {"state": "unknown"}}},
            "warnings": ["participation_risk_admitted", "outside_repair_scope", "state_disk_headroom_low"]
        });
        let out = render_human("health", &data, &Ui::fixed(10_000));
        assert!(out.contains("identity=verified (account; API read check stale/unknown)"));
        assert!(out.contains(
            "Next: no immediate controller action; historical review remains (never replay)."
        ));
        let warnings: Vec<_> = out
            .lines()
            .filter_map(|line| line.strip_prefix("Warning: "))
            .map(|line| line.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(
            warnings,
            [
                "state_disk_headroom_low",
                "outside_repair_scope",
                "participation_risk_admitted"
            ]
        );
    }

    #[test]
    fn request_windows_distinguish_elapsed_coverage_at_the_boundary() {
        let data = json!({
            "request_activity": {
                "started_at": 1_700_000_000,
                "sampled_at": 1_700_000_900,
                "window_15m": {"logical": 1, "restricted": 1, "usable": 1},
                "window_1h": {"logical": 1},
                "pressure": {"aggregate_open": false, "background_in_flight": 1, "background_limit": 3}
            }
        });
        let out = render_human("health_summary", &data, &Ui::fixed(1_700_000_900));
        assert!(out.contains("Requests · last 15m: 1 logical"));
        assert!(out.contains("1 usable (accepted locally; 0 changed)"));
        assert!(out.contains("1 restricted"));
        assert!(!out.contains("server limits observed"));
        assert!(out.contains(
            "Requests · last 1h (partial; 15m observed since 2023-11-14 22:13:20 UTC): 1 logical"
        ));
        assert!(out.contains("aggregate closed (normal pacing)"));
        assert!(out.contains("background 1/3 slots"));
    }

    #[test]
    fn restriction_breakdown_distinguishes_server_minima_from_local_signals() {
        let data = json!({"request_activity":{
            "window_15m":{"rows":[{"restricted":2}]},
            "window_1h":{"restricted":5},
            "restrictions":{
                "window_15m":{"server_minimum":0,"malformed_retry_after":1,"bare_429":1},
                "window_1h":{"server_minimum":3,"malformed_retry_after":1,"bare_429":1}
            }
        }});
        let out = render_human("health_summary", &data, &Ui::fixed(1_700_000_900));
        assert!(
            out.contains("2 restricted (server minima: 0, malformed Retry-After: 1, bare 429: 1)")
        );
        assert!(
            out.contains("5 restricted (server minima: 3, malformed Retry-After: 1, bare 429: 1)")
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
        assert!(
            epoch_out.contains("loop headroom at finish=+45s"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("local Select grade=3/3 (not jury score)"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains(
                "pitch: requested omp:qwen/qwen3-max -> served winner:qwen/qwen3-max-2026 (observed: unverified by openrouter)"
            ),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("select: requested hermes:glm-5 -> served glm-5"),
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
        assert!(ops_out.contains("Operations: 1 · final=1"), "{ops_out}");
        assert!(ops_out.ends_with("overlap = history trigram overlap.\n"));
        assert!(!ops_out.contains("agmi operations list --outstanding"));
    }

    #[test]
    fn wave_b_human_renderers_cover_triage_reads_answerloop_origin_epoch_logs_health_and_simulate()
    {
        let ui = Ui::fixed(1_700_000_000);

        // 1. B1 + U1 + U11: recover triage retired vs mixed bound jobs + retry lineage + policy note.
        let triage_all_retired = json!({
            "total_unresolved": 2,
            "actionable_count": 1,
            "retained_count": 1,
            "active_background_bound_count": 0,
            "retired_bound_count": 2,
            "linked_answer_retry_enabled": true,
            "latest_observed_epoch": 210,
            "filters": {},
            "buckets": {
                "current_bound": {
                    "count": 1,
                    "past_epoch_count": 1,
                    "active_bound_count": 0,
                    "missing_job_retired_count": 1,
                    "automatic_eligible": false,
                    "by_lane": {"answer": 1},
                    "oldest_age_seconds": 1_300_000,
                    "sample_operation_ids": [2607],
                    "sample_items": [{
                        "operation_id": 2607,
                        "epoch": 200,
                        "epoch_relation": "past",
                        "last_http_status": 404,
                        "polling_retired": true,
                        "polling_status": "retired",
                        "linked_retry_ids": [2622],
                        "linked_retry_state": "confirmed"
                    }],
                    "recovery_path": "Polling retired; 0 automatic polls, ledger unchanged, routing fence active. `agmi recover resolve --operation <id>` requires a stopped controller and writer ownership; network read, may write the journal, never replays."
                },
                "historical_bound": {
                    "count": 1,
                    "active_bound_count": 0,
                    "missing_job_retired_count": 1,
                    "automatic_eligible": false,
                    "by_lane": {"judge": 1},
                    "oldest_age_seconds": 1_400_000,
                    "sample_operation_ids": [919],
                    "sample_items": [{
                        "operation_id": 919,
                        "last_http_status": 404,
                        "polling_retired": true,
                        "polling_status": "retired",
                        "retry_of": 910
                    }]
                }
            }
        });
        let triage_out = render_human("recovery_triage", &triage_all_retired, &ui);
        assert!(
            triage_out.contains(
                "polling retired: binding age ≥14d; 404 streak 2/2, capped; 0 automatic polls; on-demand resolve available"
            ),
            "{triage_out}"
        );
        assert!(
            !triage_out.contains("controller polls automatically")
                && triage_out.contains("requires a stopped controller and writer ownership; network read, may write the journal, never replays"),
            "retired bound jobs must never claim automatic controller polling:\n{triage_out}"
        );
        assert!(
            triage_out.contains("active_background=0 · retired_404=2"),
            "{triage_out}"
        );
        assert!(
            triage_out.contains("linked_retries=[#2622] (confirmed)"),
            "{triage_out}"
        );
        assert!(triage_out.contains("retry_of=#910"), "{triage_out}");
        assert!(
            triage_out.contains("retry_uncertain_answers"),
            "{triage_out}"
        );

        let triage_mixed = json!({
            "total_unresolved": 3,
            "latest_observed_epoch": 210,
            "buckets": {
                "historical_bound": {
                    "count": 3,
                    "active_bound_count": 1,
                    "missing_job_retired_count": 2,
                    "by_lane": {"judge": 3},
                    "oldest_age_seconds": 86_400,
                    "sample_operation_ids": [1, 2, 3]
                }
            }
        });
        let triage_mixed_out = render_human("recovery_triage", &triage_mixed, &ui);
        assert!(
            triage_mixed_out
                .contains("1 poll-eligible, 2 retired (binding age ≥14d; 404 streak 2/2, capped)"),
            "{triage_mixed_out}"
        );

        // 2. B3 + B4 + B5 + C1/C2 + U3 + U5 + U7 + U8: status, health, health_summary, doctor.
        let status_payload = json!({
            "initialized": true,
            "paused": false,
            "sampled_at": 1_700_000_000,
            "checked_at": 1_700_000_000,
            "healthy": true,
            "attention_required": true,
            "current_epoch": {"epoch": 210, "answered": true},
            "operational": {"status": "clear", "issues": []},
            "components": {
                "controller": {"state": "ok", "reasons": []},
                "answer": {"state": "ok", "mode": "active", "reasons": []},
                "judge": {"state": "ok", "mode": "active", "reasons": []},
                "mine": {"state": "disabled", "mode": "off", "reasons": []}
            },
            "origin_delivery": {
                "enabled": true,
                "configured_origins": 2,
                "preferred_index": 0,
                "last_switch_at": 1_699_999_900,
                "last_failover_at": 1_699_999_500,
                "last_switch_reason": "edge_unavailable",
                "failover_count": 2,
                "logical_requests_attempting_fallback": 14,
                "usable_fallback_completions": 12,
                "origins": [
                    {"index": 0, "role": "primary", "last_success_at": 1_699_999_990, "last_failure_at": 1_699_999_500, "last_failure_reason": "edge_unavailable", "last_endpoint_class": "read", "usable_completions": 40},
                    {"index": 1, "role": "fallback", "last_success_at": 1_699_999_600, "last_endpoint_class": "effect", "usable_completions": 12}
                ]
            },
            "intervention": {
                "status": "none_required",
                "controller": {"ready": true, "status": "none_required", "reason": "controller_recent", "owner": "managed", "run_mode": "continuous", "state": "running"}
            },
            "participation": {
                "unresolved_count": 1,
                "risk_admissions": 2,
                "linked_answer_retry_enabled": true,
                "lanes": {
                    "answer": {"retained_uncertainty_nonblocking": true, "linked_answer_retry_enabled": true}
                }
            },
            "work": {
                "answer": {
                    "progress": "idle",
                    "admission": {"state": "open"},
                    "intervention": {
                        "status": "automatic_recovery",
                        "reason": "read_backoff",
                        "next_observation": {
                            "owner": "answer",
                            "purpose": "job",
                            "operation_id": 2607,
                            "not_before": 1_700_000_120,
                            "floor_kind": "local_backoff"
                        },
                        "local_retry_at": 1_700_000_120,
                        "server_floor_at": 1_700_000_240
                    },
                    "answerloop": {
                        "operation_id": 2607,
                        "operation_state": "unknown",
                        "epoch": 210,
                        "status": "completed_winner",
                        "stop_reason": "plan_completed",
                        "executed_slots": 4,
                        "planned_slots": 5,
                        "terminal_slot_stage": "sharpen",
                        "terminal_slot_outcome": "invalid",
                        "winner_retained": true,
                        "has_incumbent": true,
                        "linked_retry_operation_id": 2622,
                        "linked_retry_state": "confirmed",
                        "linked_retry_payload_reused": true
                    }
                },
                "judge": {
                    "progress": "working",
                    "admission": {"state": "open"},
                    "queue_oldest_pending_at": 1_699_999_400,
                    "last_progress_at": 1_699_999_940,
                    "intervention": {"status": "none_required"}
                },
                "mine": {
                    "progress": "disabled",
                    "admission": {"state": "closed"},
                    "intervention": {"status": "none_required"}
                }
            },
            "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0, "background_remote_work": 1, "retained_uncertainty_nonblocking_lanes": ["answer"]},
            "warnings": ["acknowledged_historical_uncertainty", "acknowledged_historical_uncertainty"]
        });
        let status_out = render_human("status", &status_payload, &ui);
        assert!(
            status_out.contains("sampled 2023-11-14 22:13:20 UTC"),
            "{status_out}"
        );
        assert!(
            status_out.contains("Network: primary (#0) preferred · edge unavailable · failovers=2 · fallback_success=12/14 (85.7%)"),
            "{status_out}"
        );
        assert!(status_out.contains("last_failover"), "{status_out}");
        assert!(status_out.contains("last_switch"), "{status_out}");
        assert!(
            status_out.contains("origins: #0 primary") && status_out.contains("#1 fallback"),
            "{status_out}"
        );
        assert!(
            status_out.contains("AnswerLoop: op #2607 (unknown) · epoch 210 · completed_winner · 4/5 executed; last: sharpen invalid; winner retained · stop=plan_completed · linked retry #2622 (confirmed) [payload reused]"),
            "{status_out}"
        );
        assert!(
            status_out.contains("oldest_pending=10m ago; last_progress=1m ago"),
            "{status_out}"
        );
        assert!(
            status_out.contains("same-operation replay remains fenced; configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk."),
            "{status_out}"
        );
        assert!(
            !status_out.contains("same-work replay remains fenced"),
            "{status_out}"
        );
        // U7: duplicate identical local backoff timestamp is omitted while distinct server restriction stays.
        let answer_row = status_out
            .lines()
            .find(|l| l.starts_with("- answer:"))
            .unwrap();
        assert!(
            answer_row.contains("server restriction=in 4m"),
            "{answer_row}"
        );
        assert!(
            !answer_row.contains("local backoff=in 2m"),
            "identical local backoff timestamp must not duplicate next_observation: {answer_row}"
        );

        // C2 zero-attempt fallback success rate must say unavailable (0 attempts), never 0% or 100%.
        let zero_attempt_delivery = json!({
            "reads": [],
            "origin_delivery": {
                "enabled": true,
                "configured_origins": 2,
                "preferred_index": 1,
                "failover_count": 1,
                "logical_requests_attempting_fallback": 0,
                "usable_fallback_completions": 0
            }
        });
        let zero_attempt_out = render_human("reads", &zero_attempt_delivery, &ui);
        assert!(
            zero_attempt_out.contains("fallback_success=unavailable (0 attempts)")
                && !zero_attempt_out.contains("0.0%")
                && !zero_attempt_out.contains("100.0%"),
            "{zero_attempt_out}"
        );

        // U7 health deduplication: warnings already in Retained risk notes are not repeated.
        let health_dedup = render_human("health", &status_payload, &ui);
        assert!(
            !health_dedup.contains("Risk: unresolved effects=1"),
            "health must not duplicate Retained risk counts:\n{health_dedup}"
        );
        assert!(
            !health_dedup.contains("Warnings: acknowledged_historical_uncertainty"),
            "health must not repeat risk tags already shown in Retained risk notes:\n{health_dedup}"
        );

        // U5: automatic linked Answer retry cooldown never shouts "operator action required".
        let retry_wait_summary = json!({
            "operator_decision":{"action":"wait","scope":"answer","reason":"uncertain_answer_retry_delay","next_at":1_700_000_600},
            "operator_action_required":false,
            "healthy": false,
            "sampled_at": 1_700_000_000,
            "checked_at": 1_700_000_000,
            "current_epoch": {"epoch": 210, "answered": false},
            "controller": {"state": "running", "component_state": "ok", "reload_blocked": false},
            "participation": {
                "status": "degraded",
                "hosted_identity": "verified",
                "lanes": {
                    "answer": {
                        "mode": "active",
                        "state": "blocked",
                        "progress": "waiting",
                        "intervention": "automatic_recovery",
                        "reason": "uncertain_answer_retry_delay",
                        "next_at": 1_700_000_600
                    },
                    "judge": {"mode": "active", "state": "ok", "progress": "idle", "intervention": "none_required"},
                    "mine": {"mode": "off", "state": "disabled", "progress": "idle", "intervention": "none_required"}
                }
            },
            "historical_reconciliation": {
                "status": "retained",
                "unresolved_effects": 1,
                "unresolved_model_attempts": 0,
                "background_remote_work": 0,
                "uncertainty_summary": {"awaiting_checkpoint_finality": 1, "total_tracked": 2}
            },
            "issues": ["uncertain_answer_retry_delay", "admission_blocked"],
            "warnings": ["pending_outcome_uncertain"]
        });
        let retry_wait_out = render_human("health_summary", &retry_wait_summary, &ui);
        assert!(
            retry_wait_out.starts_with("Decision: WAIT · answer · uncertain_answer_retry_delay")
                && retry_wait_out.contains("answer eligible in 10m")
                && retry_wait_out.contains("operator_action_required=false"),
            "{retry_wait_out}"
        );
        assert!(
            retry_wait_out.contains("Lifecycle:") && retry_wait_out.contains("awaiting checkpoint"),
            "{retry_wait_out}"
        );

        let retry_wait_health = json!({
            "operator_decision":retry_wait_summary["operator_decision"],
            "healthy": false,
            "sampled_at": 1_700_000_000,
            "checked_at": 1_700_000_000,
            "operational": {"status": "blocked", "issues": ["uncertain_answer_retry_delay"]},
            "components": {"controller": {"state": "ok"}, "answer": {"state": "blocked", "mode": "active", "reasons": ["uncertain_answer_retry_delay"]}},
            "intervention": {"status": "automatic_recovery", "reason": "uncertain_answer_retry_delay", "controller": {"ready": true, "status": "none_required"}},
            "work": {"answer": {"progress": "waiting", "admission": {"state": "waiting"}, "intervention": {"status": "automatic_recovery", "reason": "uncertain_answer_retry_delay", "next_at": 1_700_000_600}}},
            "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0, "background_remote_work": 0},
            "issues": ["uncertain_answer_retry_delay"],
            "warnings": []
        });
        let retry_wait_health_out = render_human("health", &retry_wait_health, &ui);
        assert!(
            retry_wait_health_out
                .starts_with("Decision: WAIT · answer · uncertain_answer_retry_delay")
                && retry_wait_health_out.contains("answer eligible in 10m")
                && !retry_wait_health_out.contains("attention required"),
            "{retry_wait_health_out}"
        );

        // 3. B6 + B7 + U6 + U8: reads in_flight, floor_source, separate latest transient failure vs retirement.
        let reads_payload = json!({
            "sampled_at": 1_700_000_000,
            "reads_truncated": false,
            "reads": [
                {
                    "owner": "answer",
                    "purpose": "discovery",
                    "state": "in_flight",
                    "in_flight": true,
                    "started_at": 1_699_999_985,
                    "next_at": 1_699_999_900
                },
                {
                    "owner": "judge",
                    "purpose": "receipt",
                    "operation_id": 700,
                    "state": "idle",
                    "status": 200,
                    "next_at": 1_699_999_900,
                    "effective_next_at": 1_700_000_300,
                    "effective_due_in_seconds": 300,
                    "floor_source": "reconciliation_service"
                },
                {
                    "owner": "answer",
                    "purpose": "job",
                    "operation_id": 919,
                    "state": "idle",
                    "status": 503,
                    "failures": 42,
                    "failure_category": "server_error",
                    "cadence_reason": "missing_job_retired",
                    "retirement_basis": "14d_404_streak",
                    "consecutive_404": 2,
                    "binding_age_seconds": 1_296_000
                }
            ]
        });
        let reads_out = render_human("reads", &reads_payload, &ui);
        assert!(
            reads_out.contains("Recorded reads: 3 · sampled 2023-11-14 22:13:20 UTC"),
            "{reads_out}"
        );
        let inflight_line = reads_out
            .lines()
            .find(|l| l.contains("answer/discovery"))
            .unwrap();
        assert!(
            inflight_line.contains("in flight (started 15s ago)")
                && !inflight_line.contains("due now"),
            "{inflight_line}"
        );
        let floor_line = reads_out.lines().find(|l| l.contains("op #700")).unwrap();
        assert!(
            floor_line.contains("next in 5m") && floor_line.contains("(reconciliation service)"),
            "{floor_line}"
        );
        let retired_line = reads_out.lines().find(|l| l.contains("op #919")).unwrap();
        assert!(
            retired_line.contains("latest failure: HTTP 503 server_error")
                && retired_line
                    .contains("polling retired (binding age 15d ≥14d; 404 streak 2/2, capped)"),
            "{retired_line}"
        );

        // 4. B9 + U1 + U4 + C3 + C5-lite + U9 on epoch & recover inspect.
        let epoch_payload = json!({
            "work_epoch": 210,
            "close_epoch": null,
            "summary": {
                "graded": 0, "passed": 0, "failed": 0, "expired": 0,
                "pending_as_of_close": 0, "unknown_answer_outcomes": 1,
                "quality_telemetry": {
                    "select_tie_count": 2,
                    "invalid_slot_count": 1,
                    "lint_tags": ["one_word_sentence_triplet"]
                }
            },
            "account_close_reward": {"status": "unknown"},
            "rows": [
                {
                    "operation_id": 2607,
                    "kind": "answer",
                    "work_epoch": 210,
                    "local_effect": "unknown",
                    "mode": "answerloop",
                    "linked_retries": [{"operation_id": 2622, "state": "confirmed", "payload_reused": true}],
                    "capture_to_dispatch_seconds": 3,
                    "dispatch_to_queue_seconds": 2,
                    "active_restriction_reason": "uncertain_answer_retry_delay",
                    "active_restriction_not_before": 1_700_000_600,
                    "settlement": {"status": "unknown"},
                    "mining": {},
                    "answerloop": {
                        "status": "completed_winner",
                        "stop_reason": "plan_completed",
                        "slots_executed": 4,
                        "max_calls_per_run": 5,
                        "stages": {"pitch": 2, "sharpen": 1, "select": 1},
                        "loop_headroom_at_finish_seconds": 75,
                        "winner_local_select_grade": 3,
                        "quality_telemetry": {
                            "select_tie_count": 2,
                            "invalid_slot_count": 1,
                            "lint_tags": ["one_word_sentence_triplet"]
                        }
                    }
                },
                {
                    "operation_id": 2622,
                    "kind": "answer",
                    "work_epoch": 210,
                    "local_effect": "confirmed",
                    "mode": "answerloop_reused",
                    "payload_reused": true,
                    "reused_from_operation_id": 2607,
                    "retry_of": 2607,
                    "capture_to_dispatch_seconds": 1,
                    "dispatch_to_confirm_seconds": 18,
                    "settlement": {"status": "unknown"},
                    "mining": {}
                }
            ]
        });
        let epoch_out = render_human("epoch", &epoch_payload, &ui);
        assert!(
            epoch_out.contains(
                "Quality telemetry (local): ties=2, invalid_slots=1, lint=one_word_sentence_triplet"
            ),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("mode=answerloop (reused from #2607) · retry_of=#2607"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("linked retries: #2622 (confirmed, reused)"),
            "{epoch_out}"
        );
        assert!(
            epoch_out.contains("loop headroom at finish=+1m 15s")
                && epoch_out.contains("local Select grade=3/3 (not jury score)")
                && epoch_out
                    .contains("quality: ties=2, invalid_slots=1, lint=one_word_sentence_triplet")
                && epoch_out.contains("timing: capture->dispatch 3s · dispatch->queue 2s")
                && epoch_out.contains("wait: uncertain_answer_retry_delay (not before in 10m"),
            "{epoch_out}"
        );

        let inspect_payload = json!({
            "operation_id": 2607,
            "kind": "answer",
            "state": "unknown",
            "linked_retries": [{"operation_id": 2622, "state": "confirmed", "payload_reused": true}],
            "capture_to_dispatch_seconds": 4,
            "dispatch_to_queue_seconds": 2,
            "dispatch_to_confirm_seconds": 25,
            "active_restriction_reason": "uncertain_answer_retry_delay",
            "active_restriction_not_before": 1_700_000_600,
            "risk_admissions": [{"id": 1}]
        });
        let inspect_out = render_human("recovery_inspect", &inspect_payload, &ui);
        assert!(
            inspect_out.contains("Retries:   linked_retries=[#2622 (confirmed, reused)]")
                && inspect_out.contains(
                    "Timings:   capture->dispatch 4s · dispatch->queue 2s · dispatch->confirm 25s"
                )
                && inspect_out
                    .contains("Wait:      uncertain_answer_retry_delay (not before in 10m")
                && inspect_out.contains("Risk admissions: 1 (retained history)"),
            "{inspect_out}"
        );

        // 5. U2 + U1: logs human rendering with retry lineage, failure class, HTTP status, retry decision, bound_job_poll_outcome_unknown.
        let logs_payload = json!([
            {
                "at": 1_700_000_000,
                "event": "bound_job_poll_outcome_unknown",
                "kind": "answer",
                "operation_id": 2622,
                "retry_of": 2607,
                "payload_reused": true,
                "stage": "bound_poll",
                "failure_class": "http_5xx",
                "http_status": 503,
                "retry_decision": "fenced_unknown",
                "retry_reason": "bound_job_poll_uncertain"
            }
        ]);
        let logs_out = render_human("logs", &logs_payload, &ui);
        assert!(
            logs_out.contains("bound_job_poll_outcome_unknown (bound job poll uncertain)")
                && logs_out.contains("retry_of=#2607 (reused)")
                && logs_out.contains("stage=bound_poll")
                && logs_out.contains("HTTP 503 (http_5xx)")
                && logs_out.contains("retry=fenced_unknown (bound_job_poll_uncertain)"),
            "{logs_out}"
        );

        // 6. C5-lite: simulate single & batch quality_telemetry rendering.
        let sim_single = json!({
            "confirmed": true,
            "operation_id": 2607,
            "start_from": "fresh",
            "stop_reason": "plan_completed",
            "calls_used": 4,
            "winner_slot_id": 2,
            "quality_telemetry": {
                "select_tie_count": 1,
                "invalid_slot_count": 2,
                "lint_tags": ["high_history_overlap"]
            }
        });
        let sim_single_out = render_human("simulate_answer", &sim_single, &ui);
        assert!(
            sim_single_out
                .contains("Quality:    ties=1, invalid_slots=2, lint=high_history_overlap"),
            "{sim_single_out}"
        );

        let sim_batch = json!({
            "batch": true,
            "confirmed": true,
            "start_from": "fresh",
            "epoch_range": {"start": 209, "end": 210},
            "epochs_simulated": 1,
            "wins": 1, "losses": 0, "ties": 0, "undecided": 0, "errors": 0,
            "total_calls": 4,
            "total_duration_seconds": 30,
            "quality_telemetry": {
                "select_tie_count": 1,
                "invalid_slot_count": 1,
                "lint_tags": []
            },
            "runs": [{
                "epoch": 210,
                "operation_id": 2607,
                "verdict": "win",
                "calls_used": 4,
                "duration_seconds": 30,
                "stop_reason": "plan_completed",
                "quality_telemetry": {
                    "select_tie_count": 1,
                    "invalid_slot_count": 1,
                    "lint_tags": []
                }
            }]
        });
        let sim_batch_out = render_human("simulate_answer", &sim_batch, &ui);
        assert!(
            sim_batch_out.contains("Quality:    ties=1, invalid_slots=1, lint=none")
                && sim_batch_out.contains("quality(ties=1, invalid_slots=1, lint=none)"),
            "{sim_batch_out}"
        );

        // 7. U10: doctor origin_policy guidance with revision mismatch & opt-in trade-offs (zero URLs).
        let doctor_policy = json!({
            "effective_runtime":{"revision":"0123456789abcdef"},
            "repair_requested": false,
            "repair_outcome": "not_requested",
            "origin_policy": {
                "status": "enabled",
                "enabled": true,
                "fallback_count": 1,
                "effective_revision": "abcdef1234567890",
                "runtime_policy_revision": "1234567890abcdef",
                "runtime_matches_configured": false
            },
            "intervention": {"unattended": true, "status": "none_required", "controller": {"ready": true}},
            "components": {"controller": {"state": "ok"}},
            "work": {},
            "repairs": {"counts": {"eligible": 0, "ineligible": 0, "applied": 0, "skipped": 0}, "failure": null}
        });
        let doctor_out = render_human("doctor", &doctor_policy, &ui);
        assert!(
            doctor_out.contains("Origin fallback: saved enabled · 1 alternate origin (reads/pre-dispatch failover only; uncertain writes never replayed across origins)")
                && doctor_out.contains("saved policy revision abcdef12 · last reported 12345678 · revisions differ; application unverified")
                && doctor_out.contains("Effective runtime revision: 0123456789ab\n"),
            "{doctor_out}"
        );
    }

    #[test]
    fn linked_answer_retry_mode_renders_automatic_manual_and_disabled_across_status_and_triage() {
        let ui = Ui::fixed(1_700_000_000);
        let status_for_mode = |mode: &str, enabled: bool| {
            json!({
                "initialized": true,
                "paused": false,
                "sampled_at": 1_700_000_000,
                "checked_at": 1_700_000_000,
                "healthy": true,
                "attention_required": false,
                "operational": {"status": "clear", "issues": []},
                "components": {
                    "controller": {"state": "ok", "reasons": []},
                    "answer": {"state": "ok", "mode": "active", "reasons": []}
                },
                "intervention": {
                    "status": "none_required",
                    "controller": {"ready": true, "status": "none_required", "reason": "controller_recent"}
                },
                "participation": {
                    "unresolved_count": 1,
                    "risk_admissions": 0,
                    "linked_answer_retry_enabled": enabled,
                    "linked_answer_retry_mode": mode,
                    "lanes": {
                        "answer": {
                            "retained_uncertainty_nonblocking": true,
                            "linked_answer_retry_enabled": enabled,
                            "linked_answer_retry_mode": mode
                        }
                    }
                },
                "work": {
                    "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}}
                },
                "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0, "retained_uncertainty_nonblocking_lanes": ["answer"]}
            })
        };
        let triage_for_mode = |mode: &str, enabled: bool| {
            json!({
                "total_unresolved": 1,
                "actionable_count": 1,
                "retained_count": 0,
                "linked_answer_retry_enabled": enabled,
                "linked_answer_retry_mode": mode,
                "latest_observed_epoch": 210,
                "filters": {},
                "buckets": {
                    "current_unbound": {
                        "count": 1,
                        "by_lane": {"answer": 1},
                        "oldest_age_seconds": 60,
                        "sample_operation_ids": [42]
                    }
                }
            })
        };

        let auto_status = render_human("status", &status_for_mode("automatic", true), &ui);
        let auto_triage = render_human("recovery_triage", &triage_for_mode("automatic", true), &ui);
        for out in [&auto_status, &auto_triage] {
            assert!(
                out.contains(
                    "same-operation replay remains fenced; configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk."
                ),
                "{out}"
            );
        }

        let manual_status = render_human(
            "status",
            &status_for_mode("manual_grant_required", true),
            &ui,
        );
        let manual_triage = render_human(
            "recovery_triage",
            &triage_for_mode("manual_grant_required", true),
            &ui,
        );
        for out in [&manual_status, &manual_triage] {
            assert!(
                out.contains(
                    "same-operation replay remains fenced; configured linked Answer retries require an explicit manual authorization grant."
                ) && !out.contains("remain policy-authorized"),
                "{out}"
            );
        }

        let disabled_status = render_human("status", &status_for_mode("disabled", false), &ui);
        let disabled_triage =
            render_human("recovery_triage", &triage_for_mode("disabled", false), &ui);
        for out in [&disabled_status, &disabled_triage] {
            assert!(
                out.contains(
                    "same-operation replay remains fenced; linked Answer retries are disabled under current Answer policy."
                ) && !out.contains("remain policy-authorized")
                    && !out.contains("manual authorization grant"),
                "{out}"
            );
        }
    }

    #[test]
    fn doctor_origin_policy_human_guidance_uses_actual_revision_for_existing_zero_fallback_companion()
     {
        let ui = Ui::fixed(1_700_000_000);
        let base_doctor = |policy: Value| {
            json!({
                "repair_requested": false,
                "repair_outcome": "not_requested",
                "origin_policy": policy,
                "intervention": {"unattended": true, "status": "none_required", "controller": {"ready": true}},
                "components": {"controller": {"state": "ok"}},
                "work": {},
                "repairs": {"counts": {"eligible": 0, "ineligible": 0, "applied": 0, "skipped": 0}, "failure": null}
            })
        };

        let missing_out = render_human(
            "doctor",
            &base_doctor(json!({
                "status": "disabled",
                "configured": false,
                "enabled": false,
                "file_revision": "missing",
                "shipped_minepoa": true
            })),
            &ui,
        );
        assert!(
            missing_out.contains("primary-only (no mirror required) · file revision missing")
                && !missing_out.contains("config apply"),
            "{missing_out}"
        );

        let rev = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let existing_out = render_human(
            "doctor",
            &base_doctor(json!({
                "status": "disabled",
                "configured": true,
                "enabled": false,
                "fallback_count": 0,
                "file_revision": rev,
                "shipped_minepoa": true
            })),
            &ui,
        );
        assert!(
            existing_out.contains("primary-only (companion present, zero fallbacks)")
                && existing_out.contains(&format!("file revision {rev}"))
                && !existing_out.contains("file revision missing"),
            "{existing_out}"
        );

        let drift_out = render_human(
            "doctor",
            &base_doctor(json!({
                "status": "warning",
                "configured": false,
                "enabled": false,
                "file_revision": "missing",
                "multi_origin_trust_without_companion": true,
                "shipped_minepoa": true
            })),
            &ui,
        );
        assert!(
            drift_out.contains(
                "multiple origins trusted without .origins.toml; saved policy is primary-only"
            ) && drift_out.contains("file revision missing")
                && drift_out.contains("application unverified")
                && !drift_out.contains("config apply"),
            "{drift_out}"
        );
    }

    #[test]
    fn wave1_human_diagnostics_render_live_dispatching_http503_split_and_doctor_summaries() {
        let ui = Ui::fixed(1_700_000_000);
        let triage = json!({
            "total_unresolved": 2,
            "actionable_count": 1,
            "retained_count": 1,
            "in_flight_count": 1,
            "latest_observed_epoch": 205,
            "buckets": {
                "live_dispatching": {
                    "count": 1,
                    "past_epoch_count": 1,
                    "by_lane": {"judge": 1},
                    "oldest_age_seconds": 2,
                    "sample_operation_ids": [2098],
                    "recovery_path": "Active submission currently in flight; controller tracks completion automatically. Never manually replay."
                },
                "current_unbound": {
                    "count": 1,
                    "past_epoch_count": 1,
                    "by_lane": {"answer": 1},
                    "oldest_age_seconds": 60,
                    "sample_operation_ids": [2083],
                    "sample_items": [
                        {"operation_id": 2083, "epoch": 202, "epoch_relation": "past", "last_http_status": 503, "last_error_category": "invalid_json"},
                        {"operation_id": 2084, "epoch": 202, "epoch_relation": "past", "category_history": ["timeout", "503:invalid_json"]},
                        {"operation_id": 2085, "epoch": 202, "epoch_relation": "past", "last_http_status": 600, "last_error_category": "invalid_json"}
                    ]
                }
            }
        });
        let triage_out = render_human("recovery_triage", &triage, &ui);
        assert!(
            triage_out.contains("in_flight=1")
                && triage_out.contains("In-flight · dispatching (active write)")
                && triage_out.contains("HTTP 503 · http_5xx (body: invalid_json)")
                && triage_out.contains("timeout -> 503:http_5xx(body:invalid_json)")
                && triage_out.contains("HTTP 600 · invalid_json")
                && !triage_out.contains("600 · redirect_refused"),
            "{triage_out}"
        );

        let reads = json!({
            "sampled_at": 1_700_000_000,
            "reads": [
                {"owner": "answer", "purpose": "discovery", "resource": "challenge", "state": "idle", "status": 503, "failures": 2, "failure_category": "invalid_json"},
                {"owner": "mine", "purpose": "discovery", "resource": "challenge", "state": "idle", "status": 600, "failures": 1, "failure_category": "invalid_json"}
            ]
        });
        let reads_out = render_human("reads", &reads, &ui);
        assert!(
            reads_out.contains("HTTP 503")
                && reads_out.contains("(http_5xx; body: invalid_json)")
                && reads_out.contains("HTTP 600")
                && reads_out.contains("failures=1 (invalid_json)")
                && !reads_out.contains("redirect_refused"),
            "{reads_out}"
        );

        let logs = json!([
            {"at": 1_700_000_000, "event": "dispatch_outcome_unknown", "kind": "answer", "operation_id": 2083, "stage": "dispatch", "http_status": 503, "failure_class": "http_5xx", "body_failure": "invalid_json"}
        ]);
        let logs_out = render_human("logs", &logs, &ui);
        assert!(
            logs_out.contains("HTTP 503 (http_5xx; body: invalid_json)"),
            "{logs_out}"
        );

        let doctor = json!({
            "repair_requested": false,
            "repair_outcome": "not_requested",
            "intervention": {"unattended": null, "unattended_reason": "process_identity_unverified", "status": "none_required", "controller": {"ready": true}},
            "components": {"controller": {"state": "ok"}},
            "work": {},
            "repairs": {
                "counts": {"eligible": 0, "ineligible": 77, "applied": 0, "skipped": 0},
                "ineligible_summary": [
                    {"reason": "historical_refusal_retired", "count": 61},
                    {"reason": "retained_refusal_not_proven", "count": 16}
                ],
                "failure": null
            }
        });
        let doc_out = render_human("doctor", &doctor, &ui);
        assert!(
            doc_out.contains("unattended=unknown (process_identity_unverified)")
                && doc_out.contains("61 historical_refusal_retired, 16 retained_refusal_not_proven (saved evidence does not prove refusal)"),
            "{doc_out}"
        );
    }

    #[test]
    fn wave2_human_epoch_and_logs_render_supersession_discarded_usage_and_wait_transitions() {
        let ui = Ui::fixed(1_700_000_000);
        let epoch = json!({
            "work_epoch": 12,
            "close_epoch": null,
            "summary": {
                "graded": 0, "passed": 0, "failed": 0, "expired": 0,
                "pending_as_of_close": 0, "unknown_answer_outcomes": 1,
                "discarded_usage": {
                    "discarded_attempts": 2,
                    "attempts_with_usage": 1,
                    "attempts_without_usage": 1,
                    "reported_calls": 1,
                    "executed_calls": 1,
                    "input_tokens": 500,
                    "output_tokens": 120,
                    "coverage": "partial",
                    "by_supersession_reason": {"epoch_changed": 1, "already_answered": 1}
                }
            },
            "account_close_reward": {"status": "not_verified", "amount": null},
            "rows": [
                {
                    "operation_id": 101,
                    "kind": "answer",
                    "work_epoch": 12,
                    "local_effect": "discarded",
                    "supersession_reason": "epoch_changed",
                    "mode": "single-shot",
                    "settlement": {"status": "unknown"},
                    "mining": {"attested": null}
                }
            ]
        });
        let epoch_out = render_human("epoch", &epoch, &ui);
        assert!(
            epoch_out.contains("reason=epoch_changed")
                && epoch_out.contains("Discarded unsent work (page): 2 attempt(s)")
                && epoch_out.contains("already_answered=1, epoch_changed=1")
                && epoch_out.contains("(coverage=partial)"),
            "{epoch_out}"
        );

        let logs = json!([
            {"at": 1_700_000_000, "event": "prepared_awaiting_preflight_backoff", "kind": "answer", "operation_id": 101, "stage": "preparation", "retry_decision": "waiting", "retry_reason": "preflight_discovery_backoff"},
            {"at": 1_700_000_010, "event": "request_no_longer_current", "kind": "answer", "operation_id": 101, "stage": "preparation", "failure_class": "cancelled", "retry_decision": "policy_blocked", "retry_reason": "request_superseded", "supersession_reason": "epoch_changed"}
        ]);
        let logs_out = render_human("logs", &logs, &ui);
        assert!(
            logs_out.contains("retry=waiting (preflight_discovery_backoff)")
                && logs_out.contains("retry=policy_blocked (request_superseded: epoch_changed)"),
            "{logs_out}"
        );
    }

    #[test]
    fn wave3_human_renderers_cover_timeout_rationale_coverage_observability_and_origin_windows() {
        let ui = Ui::fixed(1_700_000_000);
        let epoch = json!({
            "work_epoch": 50,
            "close_epoch": null,
            "summary": {
                "answer_rows": 2,
                "dispatched_answer_rows": 1,
                "unsent_answer_rows": 1,
                "graded": 0, "passed": 0, "failed": 0, "expired": 0,
                "pending_as_of_close": 0,
                "unknown_answer_outcomes": 2,
                "dispatched_unknown_answer_outcomes": 1,
                "usage_summary": {
                    "executed_calls": 3,
                    "reported_calls": 1,
                    "missing_usage_calls": 2,
                    "coverage": "partial",
                    "input_tokens": 500,
                    "output_tokens": 1200
                },
                "observability_highlights": ["missing_usage_telemetry", "slow_slot"]
            },
            "account_close_reward": {"status": "not_verified", "amount": null},
            "rows": [
                {
                    "operation_id": 501,
                    "kind": "answer",
                    "work_epoch": 50,
                    "local_effect": "confirmed",
                    "mode": "answerloop",
                    "settlement": {"status": "unknown"},
                    "mining": {"attested": null},
                    "answerloop": {
                        "status": "completed_winner",
                        "stop_reason": "plan_completed",
                        "slots_executed": 3,
                        "max_calls_per_run": 3,
                        "stages": {"pitch": 1, "sharpen": 1, "select": 1},
                        "slots": [
                            {"slot_index": 0, "stage": "pitch", "outcome": "captured", "duration_seconds": 95},
                            {"slot_index": 1, "stage": "select", "outcome": "invalid", "duration_seconds": 8, "rationale_chars": 2501, "rationale_limit": 2500},
                            {"slot_index": 2, "stage": "sharpen", "outcome": "unknown", "duration_seconds": 12, "timeout_attribution": {"controlling_limit": "wall_headroom", "adapter": "omp", "stage": "sharpen"}}
                        ],
                        "usage": {"input_tokens": 500, "output_tokens": 1200, "reported_calls": 1, "executed_calls": 3},
                        "usage_coverage": "partial",
                        "observability": {
                            "usage_coverage": "partial",
                            "reported_calls": 1,
                            "executed_calls": 3,
                            "max_slot_duration_seconds": 95,
                            "highlights": ["missing_usage_telemetry", "slow_slot"]
                        }
                    }
                },
                {
                    "operation_id": 502,
                    "kind": "answer",
                    "work_epoch": 50,
                    "local_effect": "discarded",
                    "mode": "single-shot",
                    "timeout_attribution": {"controlling_limit": "slot_timeout", "adapter": "hermes", "stage": "answer"},
                    "usage_coverage": "unavailable",
                    "settlement": {"status": "unknown"},
                    "mining": {"attested": null}
                }
            ]
        });
        let epoch_out = render_human("epoch", &epoch, &ui);
        assert!(
            epoch_out.contains("(dispatched=1, unsent=1, dispatched_unknown=1)")
                && epoch_out.contains("Observability (local, non-gating): missing_usage_telemetry, slow_slot")
                && epoch_out.contains("Tokens (reported): in=500 · out=1200 · reported_calls=1/3 (coverage=partial; missing_usage_calls=2)")
                && epoch_out.contains("[rationale=2501/2500 chars]")
                && epoch_out.contains("[timeout=wall_headroom via omp/sharpen]")
                && epoch_out.contains("timeout: slot_timeout via hermes/answer")
                && epoch_out.contains("usage: unavailable (0/1 executed calls reported)"),
            "{epoch_out}"
        );

        let health_summary = json!({
            "checked_at": 1_700_000_000,
            "sampled_at": 1_700_000_000,
            "healthy": true,
            "attention_required": false,
            "current_epoch": {"epoch": 50, "answered": true},
            "controller": {"state": "running", "component_state": "ok", "heartbeat_age_seconds": 2, "state_free_mib": 1024},
            "participation": {"status": "active", "hosted_identity": "verified", "lanes": {"answer": {"state": "ok", "progress": "idle"}}},
            "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
            "answerloop": {
                "operation_id": 501,
                "operation_state": "confirmed",
                "epoch": 50,
                "status": "completed_winner",
                "slots_executed": 3,
                "planned_slots": 3,
                "stop_reason": "plan_completed",
                "observability": {
                    "usage_coverage": "partial",
                    "reported_calls": 1,
                    "executed_calls": 3,
                    "max_slot_duration_seconds": 95,
                    "highlights": ["missing_usage_telemetry", "slow_slot"]
                }
            },
            "origin_delivery_windows": {
                "configured_origins": 1,
                "sampled_at": 1_700_000_000,
                "preference_explanation": "primary_only_configured",
                "window_15m": {
                    "window_seconds": 900,
                    "origins": [{
                        "index": 0,
                        "role": "primary",
                        "requests": 10,
                        "successes": 9,
                        "failures": 1,
                        "failures_by_reason": {"edge_unavailable": 1},
                        "latency_ms_histogram": {"le_250": 8, "le_1000": 2}
                    }]
                },
                "window_1h": {
                    "window_seconds": 3600,
                    "origins": [{
                        "index": 0,
                        "role": "primary",
                        "requests": 40,
                        "successes": 39,
                        "failures": 1,
                        "failures_by_reason": {"edge_unavailable": 1},
                        "latency_ms_histogram": {"le_250": 35, "le_1000": 5}
                    }]
                }
            }
        });
        let hs_out = render_human("health_summary", &health_summary, &ui);
        assert!(
            hs_out.contains("Observability: missing_usage_telemetry, slow_slot (max_slot=1m 35s (slow_slot >=90s), usage_coverage=partial (1/3)) (read-only; non-gating)")
                && hs_out.contains("Network windows: per-origin wire attempts (latency includes failures) · primary only · 15m: #0 primary 9/10 ok [edge_unavailable=1] (<=250ms:8 250ms-1s:2) · 1h: #0 primary 39/40 ok [edge_unavailable=1] (<=250ms:35 250ms-1s:5)"),
            "{hs_out}"
        );

        let reads = json!({
            "sampled_at": 1_700_000_000,
            "origin_delivery_windows": health_summary["origin_delivery_windows"],
            "reads": []
        });
        let reads_out = render_human("reads", &reads, &ui);
        assert!(
            reads_out.contains("Network windows: per-origin wire attempts (latency includes failures) · primary only · 15m: #0 primary 9/10 ok"),
            "{reads_out}"
        );
    }

    #[test]
    fn wave4_human_renderers_cover_disposition_recent_epochs_close_discovery_and_ack_hints() {
        let ui = Ui::fixed(1_700_000_000);
        let disp = json!({
            "in_flight": 1,
            "blocker": 2,
            "auto_wait": 3,
            "retained_risk": 4,
            "unassessed": 0,
            "total": 10
        });

        let hs = json!({
            "healthy": true,
            "operational": {"status": "clear", "issues": []},
            "components": {"controller": {"state": "ok"}},
            "work": {},
            "operator_decision": {"action": "none"},
            "historical_reconciliation": {"operational_disposition": disp}
        });
        let hs_out = render_human("health_summary", &hs, &ui);
        assert!(hs_out.contains("historical review remains (2 reviewable; never replay)."));
        assert!(
            hs_out.contains(
                "Disposition: dispatch_in_flight=1 · review_or_blocking=2 · auto_wait=3 · retained_risk=4 (total=10)"
            ),
            "{hs_out}"
        );

        let reads = json!({
            "sampled_at": 1_700_000_000,
            "operational_disposition": disp,
            "reads": []
        });
        let reads_out = render_human("reads", &reads, &ui);
        assert!(
            reads_out.contains(
                "Disposition: dispatch_in_flight=1 · review_or_blocking=2 · auto_wait=3 · retained_risk=4 (total=10)"
            ),
            "{reads_out}"
        );

        let ops = json!({
            "operations": [{"operation_id": 606, "kind": "answer", "state": "queued", "epoch": 60, "updated_at": 1_700_000_000}],
            "next_before": 606
        });
        let ops_out = render_human("operations_list", &ops, &ui);
        assert!(
            ops_out.contains("rerun with --before 606 (preserving any --config/--kind/--state/--outstanding/--epoch/--since/--unacknowledged/--limit filters)"),
            "{ops_out}"
        );

        let triage = json!({
            "total_unresolved": 5,
            "actionable_count": 1,
            "retained_count": 4,
            "in_flight_count": 0,
            "active_background_bound_count": 0,
            "retired_bound_count": 2,
            "retired_acknowledged_count": 1,
            "operational_disposition": disp,
            "filters": {"hide_retired": true},
            "buckets": {
                "historical_unbound_unacknowledged": {
                    "count": 1,
                    "by_lane": {"mine": 1},
                    "sample_operation_ids": [701]
                },
                "historical_bound": {
                    "count": 2,
                    "by_lane": {"mine": 2},
                    "missing_job_retired_count": 2,
                    "retired_acknowledged_count": 1,
                    "active_bound_count": 0,
                    "sample_operation_ids": [801],
                    "sample_items": [
                        {"operation_id": 801, "epoch": 150, "epoch_relation": "past", "polling_retired": true, "retired_acknowledged": true}
                    ]
                }
            }
        });
        let triage_out = render_human("recovery_triage", &triage, &ui);
        assert!(
            triage_out.contains(
                "Disposition: dispatch_in_flight=1 · review_or_blocking=2 · auto_wait=3 · retained_risk=4 (total=10)"
            ) && triage_out.contains("hide_retired=true (samples hidden; totals unchanged)")
                && triage_out.contains("retired_404=2 (1 binding-acked)")
                && triage_out.contains("binding-acked")
                && triage_out.contains(
                    "agmi recover ack --bucket historical_unbound_unacknowledged --dry-run"
                )
                && triage_out.contains("agmi recover ack --bucket retired_404 --dry-run")
                && triage_out.contains("agmi recover triage --hide-retired"),
            "{triage_out}"
        );

        let ack_batch = json!({
            "batch": true,
            "bucket": "retired_404",
            "binding_scoped": true,
            "dry_run": false,
            "matched_count": 1,
            "selected_count": 1,
            "applied": 1,
            "operation_ids": [801],
            "ledger_mutated": false,
            "replay_authorized": false
        });
        let ack_out = render_human("recovery_ack", &ack_batch, &ui);
        assert!(
            ack_out.contains("bucket=retired_404 · matched=1 · applied=1")
                && ack_out.contains("binding-scoped acknowledgement; automatically resurfaces"),
            "{ack_out}"
        );

        let recent = json!({
            "recent": true,
            "requested_epochs": 2,
            "returned_epochs": 1,
            "per_epoch_limit": 1,
            "private": true,
            "epochs": [
                {
                    "work_epoch": 42,
                    "rows": [{"operation_id": 1}],
                    "truncated": true,
                    "next_before": 99,
                    "summary": {
                        "answer_rows": 1,
                        "dispatched_answer_rows": 1,
                        "unsent_answer_rows": 0,
                        "graded": 1, "passed": 0, "failed": 1,
                        "usage_summary": {"coverage": "complete"},
                        "observability_highlights": ["slow_slot"]
                    }
                }
            ]
        });
        let recent_out = render_human("epoch", &recent, &ui);
        assert!(
            recent_out.contains("Recent local epochs: 1/2 local work epoch(s)")
                && recent_out.contains("work=42")
                && recent_out.contains("page_rows=1")
                && recent_out
                    .contains("agmi epoch --work-epoch 42 --before 99 --limit 1 --private")
                && recent_out.contains("answers=1 (dispatched=1, unsent=0)")
                && recent_out.contains("graded=1 (passed=0, failed=1)")
                && recent_out.contains("highlights=[slow_slot]"),
            "{recent_out}"
        );

        let st_out = render_human("status", &json!({"operational_disposition": disp}), &ui);
        assert!(
            st_out.contains(
                "Disposition: dispatch_in_flight=1 · review_or_blocking=2 · auto_wait=3 · retained_risk=4 (total=10)"
            ),
            "{st_out}"
        );

        let ep_disc = json!({
            "work_epoch": 42,
            "close_epoch": 44,
            "close_discovery": {
                "status": "matched",
                "probed_close_epochs": [43, 44, 45, 46],
                "matched_close_epochs": [44]
            },
            "summary": {
                "graded": 1, "passed": 1, "failed": 0, "expired": 0,
                "pending_as_of_close": 0, "unknown_answer_outcomes": 0
            },
            "account_close_reward": {"status": "not_verified", "amount": null},
            "rows": []
        });
        let ep_out = render_human("epoch", &ep_disc, &ui);
        assert!(
            ep_out.contains("Close discovery: matched (probed=[43, 44, 45, 46], matched=[44])"),
            "{ep_out}"
        );
    }

    #[test]
    fn wave5_human_renderers_cover_compact_identity_api_stale_finality_inflight_reads_and_unordered_triage()
     {
        let ui = Ui::fixed(1_700_000_000);

        // 1. Compact health separates verified hosted identity from stale API identity reads.
        let health = json!({
            "healthy": true,
            "checked_at": 1_700_000_000,
            "hosted_identity_verified": true,
            "hosted_identity": {"status": "verified"},
            "components": {
                "controller": {"state": "ok"},
                "api": {
                    "state": "degraded",
                    "identity": {"state": "unknown", "reasons": ["stale_read_evidence"]},
                    "lanes": {"answer": {"state": "ok"}, "judge": {"state": "ok"}, "mine": {"state": "ok"}}
                }
            },
            "request_restrictions_count": 0
        });
        let health_out = render_human("health", &health, &ui);
        assert!(
            health_out.contains("identity=verified · reads=degraded (api identity stale)"),
            "{health_out}"
        );

        // Omitted hosted_identity with no verified boolean says omitted (never manufactures unknown).
        let health_omitted = json!({
            "healthy": true,
            "hosted_identity": {},
            "components": {"api": {"state": "ok", "identity": {"state": "unknown", "reasons": ["stale_read_evidence"]}}},
            "presentation": {"omitted_sections": ["hosted_identity"]}
        });
        let health_omitted_out = render_human("health", &health_omitted, &ui);
        assert!(
            health_omitted_out.contains("identity=omitted · reads=degraded (api identity stale)"),
            "{health_omitted_out}"
        );

        // Deep-compacted truncated API coverage with healthy lanes must still report `reads=truncated` (W5-01).
        let health_trunc = json!({
            "healthy": true,
            "hosted_identity": {"status": "verified"},
            "components": {
                "api": {
                    "state": "ok",
                    "resources_truncated": true,
                    "identity": {"state": "ok"},
                    "lanes": {"answer": {"state": "ok"}, "judge": {"state": "ok"}, "mine": {"state": "ok"}}
                }
            }
        });
        let health_trunc_out = render_human("health", &health_trunc, &ui);
        assert!(
            health_trunc_out.contains("reads=truncated")
                && !health_trunc_out.contains("reads=clear"),
            "{health_trunc_out}"
        );

        // 2. Reads distinguishes last_completed HTTP status separately from retained failures/categories (W5-04),
        //    labels unrestricted next_at=0 idle HTTP 200 identity as eligible on demand (W5-03),
        //    and names exact op IDs on grouped background earliest deadlines.
        let reads = json!({
            "sampled_at": 1_700_000_000,
            "reads": [
                {
                    "owner": "account", "purpose": "identity", "state": "idle",
                    "status": 200, "failures": 0, "next_at": 0
                },
                {
                    "owner": "judge", "purpose": "receipt", "operation_id": 2513,
                    "state": "in_flight", "started_at": 1_699_999_990,
                    "status": 200, "failures": 2, "failure_category": "timeout"
                },
                {
                    "owner": "mine", "purpose": "job", "operation_id": 101, "binding_revision": 1,
                    "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true,
                    "state": "idle", "status": 404, "failures": 10, "effective_next_at": 1_700_000_060
                },
                {
                    "owner": "mine", "purpose": "job", "operation_id": 102, "binding_revision": 1,
                    "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true,
                    "state": "idle", "status": 404, "failures": 50, "effective_next_at": 1_700_000_300
                },
                {
                    "owner": "mine", "purpose": "job", "operation_id": 103, "binding_revision": 1,
                    "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true,
                    "state": "idle", "status": 404, "failures": 20, "effective_next_at": 1_700_000_400
                },
                {
                    "owner": "mine", "purpose": "job", "operation_id": 104, "binding_revision": 1,
                    "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true,
                    "state": "idle", "status": 404, "failures": 30, "effective_next_at": 1_700_000_500
                }
            ]
        });
        let reads_out = render_human("reads", &reads, &ui);
        assert!(
            reads_out.contains("account/identity · idle · HTTP 200 · eligible on demand")
                && reads_out.contains(
                    "last_completed: HTTP 200 · failures=2 · last_error=timeout · in flight"
                )
                && reads_out.contains("max_failures=50 on op #102")
                && reads_out.contains("on op #101"),
            "{reads_out}"
        );

        // 3. Operations list and epoch distinguish receipt-confirmed from checkpoint finality and surface
        //    real reconciliation reasons even when `cadence_reason == "ordinary_reconciliation"` (W5-02).
        let ops = json!({
            "operations": [
                {
                    "operation_id": 2708, "kind": "answer", "state": "confirmed",
                    "epoch": 207, "updated_at": 1_700_000_000,
                    "has_job_id": true, "has_txid": true,
                    "reconciliation": {"cadence_reason": "ordinary_reconciliation", "reason": "receipt_pending"}
                },
                {
                    "operation_id": 2709, "kind": "judge", "state": "unknown",
                    "epoch": 207, "updated_at": 1_700_000_000,
                    "reconciliation": {"cadence_reason": "ordinary_reconciliation", "reason": "no_safe_binding"}
                },
                {
                    "operation_id": 2710, "kind": "mine", "state": "unknown",
                    "epoch": 150, "updated_at": 1_700_000_000,
                    "has_job_id": true,
                    "reconciliation": {"cadence_reason": "missing_job_retired", "reason": "job_missing"}
                },
                {
                    "operation_id": 2711, "kind": "answer", "state": "final",
                    "epoch": 206, "updated_at": 1_700_000_000,
                    "reconciliation": {"cadence_reason": "ordinary_reconciliation", "reason": "terminal_evidence"}
                }
            ]
        });
        let ops_out = render_human("operations_list", &ops, &ui);
        assert!(
            ops_out.contains("confirmed (receipt confirmed; checkpoint not recorded)")
                && ops_out.contains("reconcile=receipt_pending")
                && ops_out.contains("reconcile=no_safe_binding")
                && ops_out.contains("reconcile=missing_job_retired")
                && !ops_out.contains("ordinary_reconciliation")
                && !ops_out.contains("reconcile=terminal_evidence"),
            "{ops_out}"
        );

        let ep = json!({
            "work_epoch": 207,
            "close_epoch": null,
            "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
            "rows": [
                {"operation_id": 2708, "kind": "answer", "work_epoch": 207, "local_effect": "confirmed", "settlement": {"status": "unknown"}}
            ]
        });
        let ep_out = render_human("epoch", &ep, &ui);
        assert!(
            ep_out.contains("work=207 close_report=unknown")
                && ep_out.contains("unknown_outcomes=1")
                && ep_out.contains("local=confirmed (receipt confirmed; checkpoint not recorded)"),
            "{ep_out}"
        );

        // 4. Triage renders unordered observations without fake chronological arrows and labels single positive outcomes cleanly.
        let triage = json!({
            "total_unresolved": 2,
            "actionable_count": 0,
            "retained_count": 2,
            "active_background_bound_count": 2,
            "retired_bound_count": 0,
            "buckets": {
                "current_bound": {
                    "count": 2,
                    "by_lane": {"judge": 2},
                    "sample_operation_ids": [2515, 2518],
                    "sample_items": [
                        {
                            "operation_id": 2515,
                            "category_history": ["timeout", "503:invalid_json"],
                            "observations_ordered": false
                        },
                        {
                            "operation_id": 2518,
                            "last_http_status": 200,
                            "last_error_category": null,
                            "last_outcome_reason": "included",
                            "category_history": ["200:included"],
                            "observations_ordered": true
                        }
                    ]
                }
            }
        });
        let triage_out = render_human("recovery_triage", &triage, &ui);
        assert!(
            triage_out.contains("#2515 (unordered: timeout; 503:http_5xx(body:invalid_json))")
                && !triage_out.contains("timeout -> 503")
                && triage_out.contains("#2518 (HTTP 200 · outcome=included)")
                && triage_out
                    .contains("eligible follow-ups incl. checkpoint receipts, not active reads"),
            "{triage_out}"
        );

        // 5. Logs footer directs operators to reads --all / status (--verbose) on both nonempty and empty logs (W5-12).
        let logs =
            json!([{"id": 1, "at": 1_700_000_000, "level": "info", "code": "receipt_confirmed"}]);
        let logs_out = render_human("logs", &logs, &ui);
        assert!(
            logs_out.contains("agmi reads --all") && logs_out.contains("agmi status --verbose"),
            "{logs_out}"
        );
        let empty_logs_out = render_human("logs", &json!([]), &ui);
        assert!(
            empty_logs_out.contains("No sanitized events recorded.")
                && empty_logs_out.contains("agmi reads --all")
                && empty_logs_out.contains("agmi status --verbose"),
            "{empty_logs_out}"
        );
    }

    #[test]
    fn v060_wave1_ox_fixes_restriction_banner_verbose_cap_logs_order_epoch_note_and_lock_error() {
        let ui = Ui::fixed(1_700_000_000);

        let full_report = json!({
            "operator_decision":{"action":"monitor","scope":"account","reason":"shared_server_restriction","next_at":null},
            "healthy": false,
            "checked_at": 1_700_000_000,
            "current_epoch": 210,
            "reload_blocked": false,
            "hosted_identity": {"status": "ok"},
            "components": {
                "controller": {"state": "ok"},
                "answer": {"mode": "active", "state": "blocked", "reasons": ["shared_server_restriction"]},
                "judge": {"mode": "active", "state": "degraded", "reasons": ["shared_server_restriction"]},
                "mine": {"mode": "active", "state": "ok"}
            },
            "work": {
                "answer": {
                    "progress": "blocked",
                    "intervention": {"status": "automatic_recovery", "reason": "shared_server_restriction"}
                },
                "judge": {
                    "progress": "waiting",
                    "intervention": {"status": "automatic_recovery", "reason": "shared_server_restriction"}
                },
                "mine": {"progress": "ok"}
            },
            "issues": ["shared_server_restriction", "admission_blocked"],
            "next_actions": []
        });
        let summary_restricted = agmi::health::summary_report(&full_report);
        let restricted_out = render_human("health_summary", &summary_restricted, &ui);
        assert!(
            restricted_out.starts_with("Decision: MONITOR · account · shared_server_restriction")
                && !restricted_out.contains("automatic retry active")
                && !restricted_out.contains("Local/lane blocker"),
            "{restricted_out}"
        );

        let mut auth_failed_report = full_report.clone();
        auth_failed_report["operator_decision"] = json!({"action":"act","scope":"answer","reason":"read_authentication_failed","next_at":null});
        auth_failed_report["components"]["answer"]["state"] = json!("degraded");
        auth_failed_report["work"]["answer"]["intervention"] = json!({
            "status": "operator_required",
            "reason": "read_authentication_failed"
        });
        let summary_auth_failed = agmi::health::summary_report(&auth_failed_report);
        let auth_failed_out = render_human("health_summary", &summary_auth_failed, &ui);
        assert!(
            auth_failed_out.starts_with("Decision: ACT · answer · read_authentication_failed")
                && !auth_failed_out.contains("automatic retry active"),
            "{auth_failed_out}"
        );

        let mut unknown_ctrl_report = full_report.clone();
        unknown_ctrl_report["components"]["controller"]["state"] = json!("unknown");
        let summary_unknown_ctrl = agmi::health::summary_report(&unknown_ctrl_report);
        let unknown_ctrl_out = render_human("health_summary", &summary_unknown_ctrl, &ui);
        assert!(
            unknown_ctrl_out.starts_with("Decision: MONITOR")
                && !unknown_ctrl_out.contains("automatic retry active"),
            "{unknown_ctrl_out}"
        );

        // 2. format_verbose_human bounds huge arrays and recommends --json --verbose.
        let big: Vec<Value> = (0..40).map(|i| json!({"id": i})).collect();
        let verbose_out = format_verbose_human(&json!({"reads": big, "small": [1, 2]}));
        assert!(
            verbose_out.contains("\"_truncated\": true")
                && verbose_out.contains("\"shown\": 25")
                && verbose_out.contains("\"total\": 40")
                && verbose_out.contains("--json --verbose")
                && !verbose_out.contains("\"id\": 39"),
            "{verbose_out}"
        );

        // 3. render_logs defaults oldest-first and reverses when requested.
        let desc_rows = json!([
            {"at": 1_700_000_200, "event": "newer_event", "kind": "answer", "operation_id": 2},
            {"at": 1_700_000_100, "event": "older_event", "kind": "answer", "operation_id": 1}
        ]);
        let asc_out = render_human("logs", &desc_rows, &ui);
        let rev_out = render_human("logs_reverse", &desc_rows, &ui);
        assert!(
            asc_out.find("older_event").unwrap() < asc_out.find("newer_event").unwrap(),
            "{asc_out}"
        );
        assert!(
            rev_out.find("newer_event").unwrap() < rev_out.find("older_event").unwrap(),
            "{rev_out}"
        );

        // 4. Epoch renderer displays neutral challenge-observation note.
        let epoch_unknown_answered = json!({
            "work_epoch": 210,
            "close_epoch": null,
            "summary": {
                "graded": 0, "passed": 0, "failed": 0, "expired": 0,
                "pending_as_of_close": 0, "unknown_answer_outcomes": 1,
                "challenge_observed_answered": true
            },
            "account_close_reward": {"status": "not_verified"},
            "rows": []
        });
        let epoch_out = render_human("epoch", &epoch_unknown_answered, &ui);
        assert!(
            epoch_out.contains(
                "challenge observation only; separate from settlement or journal outcomes"
            ),
            "{epoch_out}"
        );

        // 5. AccountLockHeldError produces config-aware status + authorization-required stop instruction.
        let err = anyhow::Error::new(agmi::store::AccountLockHeldError(
            "another runtime already owns this account",
        ));
        let cfg_path = std::path::Path::new("/tmp/custom-agmi.toml");
        let diag = crate::cli_error::execution(&err, Some(cfg_path));
        assert_eq!(diag["code"], "account_lock_held");
        let actions = diag["next_actions"].as_array().unwrap();
        assert_eq!(actions[0]["kind"], "command");
        assert_eq!(
            actions[0]["argv"],
            json!(["agmi", "--config", "/tmp/custom-agmi.toml", "status"])
        );
        assert_eq!(actions[0]["authorization_required"], false);
        assert_eq!(actions[1]["kind"], "instruction");
        assert_eq!(actions[1]["authorization_required"], true);
        assert!(agmi::store::is_account_lock_held(&err));

        // 6. M-F5: First-run uninitialized paused status renders calm summary line.
        let pre_init = json!({
            "initialized": false,
            "paused": true,
            "operational": { "status": "unknown" },
            "components": {},
            "lanes": {}
        });
        let status_out = render_human("status", &pre_init, &ui);
        assert!(
            status_out.contains(
                "Configured · paused · journal not initialized · no runtime observations yet."
            ),
            "{status_out}"
        );
    }
}
