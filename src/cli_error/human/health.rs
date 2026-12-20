use super::common::{
    anchor_ui, epoch_label, fmt_opt_bool, format_operational_disposition, join_slice, opt_u64,
    render_answerloop_strip, render_origin_delivery, render_origin_delivery_windows,
    render_request_activity,
};
use super::doctor::render_diagnostic_tail;
use super::{render_actions, sanitized_step};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{self, HealthSummaryView, HealthView, StatusView};
use agmi::capability::LaneId;
use serde_json::Value;
use std::fmt::Write as _;

fn short_revision(rev: &str) -> Option<&str> {
    let trimmed = rev.trim();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .char_indices()
        .nth(12)
        .map_or(trimmed.len(), |(idx, _)| idx);
    Some(&trimmed[..end])
}

pub(super) fn render_status(out: &mut String, data: &Value, ui: &Ui) {
    let view: StatusView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let op_status = view.diag.operational.status.as_deref().unwrap_or("unknown");
    let sampled_part = view.diag.sampled_at.map_or_else(String::new, |ts| {
        format!(" · sampled {}", ui.format_datetime(ts))
    });
    let _ = writeln!(
        out,
        "{} [{}] initialized={} paused={}{}{} {}",
        ui.bold("Local status:"),
        ui.status_badge(op_status),
        fmt_opt_bool(view.initialized),
        fmt_opt_bool(view.paused),
        epoch_label(&view.diag.current_epoch, "status unknown"),
        sampled_part,
        ui.dim("(local evidence only)")
    );
    if view.initialized == Some(false) && view.paused == Some(true) && op_status == "unknown" {
        let _ = writeln!(
            out,
            "Configured · paused · journal not initialized · no runtime observations yet."
        );
    }
    let mut recency = Vec::new();
    for (secs, label) in [
        (view.heartbeat_age_seconds, "heartbeat"),
        (view.observation_age_seconds, "observation"),
    ] {
        if let Some(secs) = secs {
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
    if let Some(disp) = view
        .diag
        .operational_disposition
        .as_ref()
        .and_then(format_operational_disposition)
    {
        let _ = writeln!(out, "Disposition: {disp}");
    }
    if let Some(rev) = view
        .diag
        .effective_runtime
        .revision
        .as_deref()
        .and_then(short_revision)
    {
        let reload = match view.diag.effective_runtime.reload_blocked {
            Some(true) => ui.warn("blocked"),
            Some(false) => ui.ok("ok"),
            None => ui.dim("unknown"),
        };
        let _ = writeln!(
            out,
            "Runtime revision: {rev} (compare with `agmi config check`; reload={reload})"
        );
    }
    render_diagnostic_tail(out, &view.diag, ui, None, false);
}

pub(super) fn render_status_brief(out: &mut String, data: &Value, ui: &Ui) {
    let view: StatusView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let op_status = view.diag.operational.status.as_deref().unwrap_or("unknown");
    let hb = view.heartbeat_age_seconds.map_or_else(
        || "unknown".to_owned(),
        |s| format!("{} ago", Ui::format_duration(s)),
    );
    let rev_part = view
        .diag
        .effective_runtime
        .revision
        .as_deref()
        .and_then(short_revision)
        .map_or_else(String::new, |r| format!(" · rev {r}"));
    if view.initialized == Some(false) {
        let _ = writeln!(
            out,
            "{} [{}] paused={} · journal not initialized",
            ui.bold("Status:"),
            ui.status_badge(op_status),
            fmt_opt_bool(view.paused)
        );
        return;
    }
    let _ = writeln!(
        out,
        "{} [{}] paused={}{} · heartbeat {hb}{rev_part}",
        ui.bold("Status:"),
        ui.status_badge(op_status),
        fmt_opt_bool(view.paused),
        epoch_label(&view.diag.current_epoch, "unknown"),
    );
    for lane in LaneId::NAMES {
        let comp = view.diag.components.component(lane);
        let work = view.diag.work.lane(lane);
        let mode = work
            .intent
            .effective_mode
            .as_deref()
            .or_else(|| {
                view.diag
                    .effective_capabilities
                    .get(lane)
                    .and_then(|c| c.mode.as_deref())
            })
            .or(comp.mode.as_deref())
            .unwrap_or("?");
        let state = comp.state.as_deref().unwrap_or("?");
        let progress = work.progress.as_deref().unwrap_or("?");
        let mut detail = String::new();
        if lane == "answer"
            && let Some(al) = &work.answerloop
            && let Some(op_id) = al.operation_id
        {
            let op_state = al.operation_state.as_deref().unwrap_or("unknown");
            let ep = al
                .epoch
                .map_or_else(String::new, |e| format!(", epoch {e}"));
            let _ = write!(detail, " · op #{op_id} ({op_state}{ep})");
        } else if let Some(ts) = work.last_progress_at
            && ui.now_unix >= ts
        {
            let _ = write!(
                detail,
                " · last progress {} ago",
                Ui::format_duration((ui.now_unix - ts) as u64)
            );
        } else if let Some(next_at) = work.intervention.next_at
            && next_at > ui.now_unix
        {
            let _ = write!(detail, " · next {}", ui.format_ts(next_at));
        }
        let _ = writeln!(
            out,
            "  {lane:<6} {mode:<9} {}/{progress}{detail}",
            ui.status_badge(state)
        );
    }
    if let Some(list) = join_slice(&view.diag.issues, ", ") {
        let _ = writeln!(out, "Issues: {}", ui.err(&list));
    }
}

pub(super) fn render_health(out: &mut String, data: &Value, ui: &Ui) {
    let view: HealthView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let auto_wait_only = view.diag.healthy == Some(false)
        && view.diag.components.controller.state.as_deref() == Some("ok")
        && view.diag.intervention.status.as_deref() == Some("automatic_recovery");
    let verdict = match view.diag.healthy {
        Some(true) => ui.ok("healthy"),
        Some(false)
            if auto_wait_only
                && view.diag.intervention.reason.as_deref()
                    == Some("uncertain_answer_retry_delay") =>
        {
            ui.warn("waiting on automatic policy retry")
        }
        Some(false) if auto_wait_only => ui.warn("degraded (waiting automatically)"),
        Some(false) => ui.err("attention required"),
        None => ui.warn("unknown evidence"),
    };
    let sampled_part = view.diag.sampled_at.map_or_else(String::new, |ts| {
        format!(" · sampled {}", ui.format_datetime(ts))
    });
    if view.expect_participation == Some(false) {
        let _ = writeln!(
            out,
            "{} {verdict}{sampled_part} (local evidence only; expect_participation=false opt-out, not unattended participation)",
            ui.bold("Health:")
        );
    } else {
        let _ = writeln!(
            out,
            "{} {verdict}{sampled_part} {}",
            ui.bold("Health:"),
            ui.dim("(local evidence only)")
        );
    }
    let _ = writeln!(
        out,
        "Operational: {}",
        ui.status_badge(view.diag.operational.status.as_deref().unwrap_or("unknown"))
    );

    let ctrl_state = view
        .diag
        .components
        .controller
        .state
        .as_deref()
        .unwrap_or("unknown");
    let disk = view.state_free_mib.map_or_else(
        || {
            view.assessment_scope
                .state_filesystem
                .as_deref()
                .unwrap_or("not_assessed")
                .to_owned()
        },
        |mib| format!("{mib} MiB free"),
    );
    let reload = match view
        .reload_blocked
        .or(view.diag.effective_runtime.reload_blocked)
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
    if let Some(rev) = view
        .diag
        .effective_runtime
        .revision
        .as_deref()
        .and_then(short_revision)
    {
        let _ = write!(out, " · revision={rev}");
    }
    if let Some(fault) = view
        .diag
        .work
        .answer
        .answerloop
        .as_ref()
        .and_then(|al| al.last_prelaunch_fault.as_deref())
    {
        let _ = write!(out, " · answerloop_prelaunch_fault={}", ui.err(fault));
    }
    let _ = writeln!(out);

    let api = &view.diag.components.api;
    let api_identity_note = match api.identity.state.as_deref() {
        Some("ok") | None => String::new(),
        Some(other) => {
            if api
                .identity
                .reasons
                .iter()
                .any(|r| r == "stale_read_evidence")
            {
                " (api identity stale)".to_owned()
            } else {
                format!(" (api identity {other})")
            }
        }
    };
    let reads_state =
        if view.diag.reads_truncated == Some(true) || api.resources_truncated == Some(true) {
            format!("{}{api_identity_note}", ui.warn("truncated"))
        } else if let Some(lanes) = &api.lanes {
            if api.identity.state.as_deref().is_some_and(|s| s != "ok")
                || LaneId::NAMES.iter().any(|l| {
                    lanes
                        .get(*l)
                        .and_then(|c| c.state.as_deref())
                        .is_some_and(|s| !matches!(s, "ok" | "disabled"))
                })
            {
                format!("{}{api_identity_note}", ui.warn("degraded"))
            } else {
                ui.ok("clear")
            }
        } else if let Some(state) = api.state.as_deref() {
            let label = if state == "ok" && !api_identity_note.is_empty() {
                ui.warn("degraded")
            } else if state == "ok" {
                ui.ok("clear")
            } else {
                ui.status_badge(state)
            };
            format!("{label}{api_identity_note}")
        } else if !api_identity_note.is_empty() {
            format!("{}{api_identity_note}", ui.warn("degraded"))
        } else {
            ui.dim("details_omitted")
        };
    let restrictions = view
        .request_restrictions_count
        .or_else(|| view.request_restrictions.as_ref().map(|r| r.len() as u64))
        .map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    let hosted_identity_label = if let Some(status) = view.hosted_identity.status.as_deref() {
        ui.status_badge(status)
    } else if view.diag.hosted_identity_verified == Some(true) {
        ui.status_badge("verified")
    } else if view
        .diag
        .presentation
        .omitted_sections
        .iter()
        .any(|s| s == "hosted_identity" || s == "extended_details")
    {
        ui.dim("omitted")
    } else {
        ui.status_badge("unknown")
    };
    let _ = writeln!(
        out,
        "  {}      identity={hosted_identity_label} · reads={reads_state} · restrictions={restrictions}",
        ui.bold("Upstream:"),
    );

    let eff = opt_u64(
        view.diag
            .risk
            .unresolved_effects
            .or(view.diag.participation.unresolved_count),
        "unknown",
    );
    let mdl = opt_u64(view.diag.risk.unresolved_model_attempts, "unknown");
    let bg = opt_u64(
        view.diag.risk.background_remote_work.or_else(|| {
            view.diag
                .pending_work_totals
                .as_ref()
                .and_then(|p| p.nonblocking_background)
        }),
        "unknown",
    );
    let risk_tags: Vec<&str> = [
        "historical_outcome_uncertain",
        "acknowledged_historical_uncertainty",
        "settlement_window_closed",
    ]
    .into_iter()
    .filter(|tag| view.diag.warnings.iter().any(|v| v.as_str() == *tag))
    .collect();
    let _ = write!(
        out,
        "  {} unresolved_effects={eff} · model_attempts={mdl} · retained_background={bg} (nonblocking remote ops, not active polls)",
        ui.bold("Retained risk:")
    );
    if !risk_tags.is_empty() {
        let _ = write!(out, " · notes={}", risk_tags.join(","));
    }
    let _ = writeln!(out);
    if let Some(disp) = view
        .diag
        .risk
        .operational_disposition
        .as_ref()
        .or(view.diag.operational_disposition.as_ref())
        .and_then(format_operational_disposition)
    {
        let _ = writeln!(out, "  {} {disp}", ui.bold("Disposition:  "));
    }
    if view
        .diag
        .warnings
        .iter()
        .any(|w| w == "settlement_window_closed")
        || (view.diag.current_epoch.answered == Some(true)
            && view.diag.risk.unresolved_effects.is_some_and(|n| n > 0))
    {
        let _ = writeln!(
            out,
            "  {}     answered != included (awaiting checkpoint) != final (checkpoint-final) != settled (close report)",
            ui.dim("Lifecycle:")
        );
    }
    render_diagnostic_tail(out, &view.diag, ui, None, true);
}

fn ctrl_component_ok_or_identity_only(view: &HealthSummaryView) -> bool {
    let comp = view
        .controller
        .component_state
        .as_deref()
        .unwrap_or("unknown");
    if comp == "ok" {
        return true;
    }
    if comp != "unknown" {
        return false;
    }
    let identity_non_rejected = matches!(
        view.participation.hosted_identity.as_deref(),
        Some("unavailable" | "unobserved" | "invalid_response")
    );
    let reasons_identity_only = view.controller.component_reasons.iter().all(|r| {
        matches!(
            r.as_str(),
            "hosted_identity_unavailable"
                | "hosted_identity_unobserved"
                | "hosted_identity_invalid_response"
        )
    });
    identity_non_rejected && reasons_identity_only
}

fn ctrl_upstream_ok(view: &HealthSummaryView) -> bool {
    let state = view.controller.state.as_deref().unwrap_or("unknown");
    ctrl_component_ok_or_identity_only(view)
        && state != "stopped"
        && state != "unknown"
        && view
            .controller
            .run_mode
            .as_deref()
            .is_none_or(|m| m == "continuous")
        && view.controller.owner.as_deref() != Some("unknown")
        && view.controller.reload_blocked != Some(true)
}

fn is_automatic_policy_retry_wait(view: &HealthSummaryView) -> bool {
    if view.healthy != Some(false) || !ctrl_upstream_ok(view) {
        return false;
    }
    let has_policy_retry_lane = LaneId::NAMES.iter().any(|l| {
        view.participation.lanes.get(*l).is_some_and(|info| {
            info.intervention.as_deref() == Some("automatic_recovery")
                && matches!(
                    info.reason.as_deref(),
                    Some("uncertain_answer_retry_delay" | "account_uncertainty_grace")
                )
        })
    });
    if !has_policy_retry_lane {
        return false;
    }
    let all_non_ok_lanes_automatic = LaneId::NAMES.iter().all(|l| {
        view.participation.lanes.get(*l).is_none_or(|info| {
            matches!(info.state.as_deref(), Some("ok" | "disabled") | None)
                || info.intervention.as_deref() == Some("automatic_recovery")
        })
    });
    if !all_non_ok_lanes_automatic {
        return false;
    }
    view.issues.iter().all(|i| {
        matches!(
            i.as_str(),
            "uncertain_answer_retry_delay"
                | "account_uncertainty_grace"
                | "operation_retry_minimum"
                | "operation_backoff"
                | "admission_blocked"
                | "current_epoch_unanswered"
                | "shared_server_restriction"
                | "api_dependency_unavailable"
                | "challenge_observation_stale"
                | "retained_legacy_floor"
        )
    })
}

fn is_automatic_upstream_wait(view: &HealthSummaryView) -> bool {
    view.healthy == Some(false)
        && ctrl_upstream_ok(view)
        && view.participation.status.as_deref() == Some("degraded_waiting_automatically")
}

fn is_unmanaged_or_oneshot_heartbeat_ok(view: &HealthSummaryView) -> bool {
    let unmanaged_or_oneshot = view.controller.process_reason.as_deref()
        == Some("unmanaged_installation")
        || view
            .controller
            .run_mode
            .as_deref()
            .is_some_and(|m| m != "continuous")
        || (view.controller.owner.as_deref() == Some("unknown")
            && view.controller.state.as_deref() == Some("running"));
    unmanaged_or_oneshot
        && ctrl_component_ok_or_identity_only(view)
        && view.controller.heartbeat_age_seconds.is_some()
        && view.controller.state.as_deref() != Some("stopped")
        && view.controller.reload_blocked != Some(true)
}

fn non_continuous_process_label(view: &HealthSummaryView) -> &'static str {
    if view.controller.run_mode.as_deref() == Some("once") {
        "one-shot process"
    } else {
        "unmanaged process"
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UpstreamDegradedKind {
    Outage,
    Restriction,
    StaleEvidence,
}

fn upstream_degraded_kind(view: &HealthSummaryView) -> Option<UpstreamDegradedKind> {
    let ctrl_healthy = ctrl_upstream_ok(view) || is_unmanaged_or_oneshot_heartbeat_ok(view);
    if view.healthy != Some(false) || is_automatic_upstream_wait(view) || !ctrl_healthy {
        return None;
    }
    let has_any_blocked = LaneId::NAMES.iter().any(|l| {
        view.participation
            .lanes
            .get(*l)
            .is_some_and(|info| info.state.as_deref() == Some("blocked"))
            || view.components.component(l).state.as_deref() == Some("blocked")
    });
    if LaneId::NAMES.iter().any(|l| {
        let info = view.participation.lanes.get(*l);
        let comp = view.components.component(l);
        let lane_reasons: &[String] = info
            .filter(|i| !i.reasons.is_empty())
            .map_or(comp.reasons.as_slice(), |i| i.reasons.as_slice());
        let lane_operator =
            info.is_some_and(|i| i.intervention.as_deref() == Some("operator_required"));
        let lane_upstream_blocked = info.is_some_and(|i| {
            i.intervention.as_deref() == Some("automatic_recovery")
                && matches!(
                    i.reason.as_deref(),
                    Some(
                        "shared_server_restriction" | "api_dependency_unavailable" | "read_backoff"
                    )
                )
        });
        let comp_upstream_blocked = !lane_reasons.is_empty()
            && lane_reasons.iter().all(|r| {
                matches!(
                    r.as_str(),
                    "shared_server_restriction"
                        | "api_dependency_unavailable"
                        | "hosted_identity_unavailable"
                        | "admission_blocked"
                )
            })
            && lane_reasons.iter().any(|r| {
                matches!(
                    r.as_str(),
                    "shared_server_restriction"
                        | "api_dependency_unavailable"
                        | "hosted_identity_unavailable"
                )
            });
        let lane_blocked_locally = info.is_some_and(|i| {
            i.state.as_deref() == Some("blocked")
                && !lane_upstream_blocked
                && !comp_upstream_blocked
        });
        let comp_blocked_locally =
            comp.state.as_deref() == Some("blocked") && !comp_upstream_blocked;
        lane_operator || lane_blocked_locally || comp_blocked_locally
    }) {
        return None;
    }
    let cold_start_challenge = view.issues.iter().any(|i| i == "challenge_unobserved");
    if view.issues.is_empty()
        || !view.issues.iter().all(|i| {
            matches!(
                i.as_str(),
                "api_dependency_unavailable"
                    | "shared_server_restriction"
                    | "admission_blocked"
                    | "challenge_observation_stale"
                    | "challenge_unobserved"
                    | "work_evidence_unavailable"
                    | "hosted_identity_unavailable"
                    | "hosted_identity_unobserved"
                    | "hosted_identity_invalid_response"
            ) || (cold_start_challenge && i == "answer_evidence_unavailable")
        })
    {
        return None;
    }
    let has_outage = view.issues.iter().any(|i| {
        matches!(
            i.as_str(),
            "api_dependency_unavailable" | "hosted_identity_unavailable"
        )
    });
    if has_outage {
        Some(UpstreamDegradedKind::Outage)
    } else if view.issues.iter().any(|i| i == "shared_server_restriction") {
        Some(UpstreamDegradedKind::Restriction)
    } else if !has_any_blocked
        && LaneId::NAMES.iter().all(|l| {
            view.participation.lanes.get(*l).is_none_or(|info| {
                matches!(
                    info.state.as_deref(),
                    Some("ok" | "disabled" | "unknown") | None
                )
            }) && matches!(
                view.components.component(l).state.as_deref(),
                Some("ok" | "disabled" | "unknown") | None
            )
        })
        && view.issues.iter().any(|i| {
            matches!(
                i.as_str(),
                "challenge_observation_stale"
                    | "challenge_unobserved"
                    | "hosted_identity_unobserved"
                    | "hosted_identity_invalid_response"
            )
        })
        && view.issues.iter().all(|i| {
            matches!(
                i.as_str(),
                "challenge_observation_stale"
                    | "challenge_unobserved"
                    | "work_evidence_unavailable"
                    | "hosted_identity_unobserved"
                    | "hosted_identity_invalid_response"
            ) || (cold_start_challenge && i == "answer_evidence_unavailable")
        })
    {
        Some(UpstreamDegradedKind::StaleEvidence)
    } else {
        None
    }
}

fn summary_wait_deadline(view: &HealthSummaryView, ui: &Ui) -> Option<i64> {
    if let Some(until) = view
        .next_actions
        .iter()
        .find(|s| s["kind"] == "wait")
        .and_then(|s| s["until"].as_i64())
    {
        return Some(until);
    }
    LaneId::NAMES
        .iter()
        .filter_map(|l| {
            let info = view.participation.lanes.get(*l)?;
            (info.intervention.as_deref() == Some("automatic_recovery"))
                .then_some(info.next_at)
                .flatten()
                .filter(|ts| *ts > ui.now_unix)
        })
        .min()
        .or_else(|| {
            LaneId::NAMES
                .iter()
                .filter_map(|l| {
                    view.participation
                        .lanes
                        .get(*l)
                        .and_then(|info| info.next_at)
                })
                .min()
        })
}

pub(super) fn summary_binding_axis(view: &HealthSummaryView, ui: &Ui) -> String {
    if view.healthy == Some(true) {
        return if view.historical_reconciliation.status.as_deref() == Some("needs_triage") {
            "Retained risk · review triage (no replay)"
        } else if view.attention_required == Some(true) {
            "Retained risk · no urgent operator action"
        } else {
            "no operator action"
        }
        .to_owned();
    }
    if view.healthy.is_none() {
        return "Evidence unknown · inspect host".to_owned();
    }
    if is_automatic_policy_retry_wait(view) {
        return match summary_wait_deadline(view, ui) {
            Some(ts) => format!(
                "Automatic policy retry wait · next {} · no operator action",
                ui.format_ts(ts)
            ),
            None => "Automatic policy retry wait · no operator action".to_owned(),
        };
    }
    if is_automatic_upstream_wait(view) {
        return match summary_wait_deadline(view, ui) {
            Some(ts) => format!(
                "Upstream wait · next {} · no operator action",
                ui.format_ts(ts)
            ),
            None if view.participation.wait_kind.as_deref() == Some("active_in_flight") => {
                "Upstream request in flight · awaiting bounded response · no operator action"
                    .to_owned()
            }
            None => "Upstream wait · automatic recovery · no operator action".to_owned(),
        };
    }
    if view.issues.iter().any(|i| {
        matches!(
            i.as_str(),
            "lane_control_state_missing" | "lane_control_continuity"
        )
    }) {
        return "Authority continuity broken · preserve files and run agmi recover rebind"
            .to_owned();
    }
    match upstream_degraded_kind(view) {
        Some(UpstreamDegradedKind::Outage) => {
            return if !ctrl_upstream_ok(view) {
                format!(
                    "Upstream unavailable · controller heartbeat recent ({})",
                    non_continuous_process_label(view)
                )
            } else {
                "Sustained upstream outage · automatic retry active".to_owned()
            };
        }
        Some(UpstreamDegradedKind::Restriction) => {
            return if !ctrl_upstream_ok(view) {
                format!(
                    "Upstream retry restriction · controller heartbeat recent ({})",
                    non_continuous_process_label(view)
                )
            } else {
                "Upstream retry restriction · automatic retry active".to_owned()
            };
        }
        Some(UpstreamDegradedKind::StaleEvidence) => {
            return "Participation evidence stale · inspect reads".to_owned();
        }
        None => {}
    }
    if view
        .controller
        .component_state
        .as_deref()
        .unwrap_or("unknown")
        != "ok"
        || view.controller.state.as_deref().unwrap_or("unknown") == "stopped"
        || view.controller.reload_blocked == Some(true)
    {
        "Local fault · operator action required".to_owned()
    } else {
        "Local/lane blocker · operator action required".to_owned()
    }
}

pub(super) fn render_health_summary(out: &mut String, data: &Value, ui: &Ui) {
    let view: HealthSummaryView = views::from_value(data);
    let ui = &anchor_ui(view.sampled_at.or(view.checked_at), ui);
    let degraded = upstream_degraded_kind(&view);
    let verdict = match view.healthy {
        Some(true) => ui.ok("healthy"),
        Some(false)
            if is_automatic_policy_retry_wait(&view) || is_automatic_upstream_wait(&view) =>
        {
            ui.warn("degraded")
        }
        Some(false) if degraded == Some(UpstreamDegradedKind::Outage) => {
            if !ctrl_upstream_ok(&view) {
                ui.warn("degraded (upstream)")
            } else {
                ui.warn("degraded (sustained upstream)")
            }
        }
        Some(false) if degraded == Some(UpstreamDegradedKind::Restriction) => {
            ui.warn("degraded (upstream restriction)")
        }
        Some(false) => ui.err("attention required"),
        None => ui.warn("unknown"),
    };
    let sampled_part = view.sampled_at.map_or_else(String::new, |ts| {
        format!(" · sampled {}", ui.format_datetime(ts))
    });
    let _ = writeln!(
        out,
        "{} {verdict}{} · {}{sampled_part}",
        ui.bold("Health summary:"),
        epoch_label(&view.current_epoch, "unknown"),
        summary_binding_axis(&view, ui)
    );
    let hb = view.controller.heartbeat_age_seconds.map_or_else(
        || "unknown".to_owned(),
        |s| format!("{} ago", Ui::format_duration(s)),
    );
    let disk = view
        .controller
        .state_free_mib
        .map_or_else(|| "not_assessed".to_owned(), |m| format!("{m} MiB free"));
    let ctrl_state = view.controller.state.as_deref().unwrap_or("unknown");
    let ctrl_badge = if ctrl_state == "unknown"
        && ctrl_component_ok_or_identity_only(&view)
        && view.controller.heartbeat_age_seconds.is_some()
    {
        if view.controller.process_reason.as_deref() == Some("unmanaged_installation") {
            ui.warn("unmanaged installation · process unverified")
        } else {
            ui.warn("process unverified")
        }
    } else {
        ui.status_badge(ctrl_state)
    };
    let rev_part = view
        .controller
        .runtime_revision
        .as_deref()
        .and_then(short_revision)
        .map_or_else(String::new, |r| format!(" · rev {r}"));
    let _ = writeln!(
        out,
        "  {}   {ctrl_badge} · heartbeat {hb} · disk {disk}{rev_part}",
        ui.bold("Controller:"),
    );
    let lane_bits: Vec<String> = LaneId::NAMES
        .iter()
        .map(|l| {
            let info = view.participation.lanes.get(*l);
            format!(
                "{l}={}/{}",
                info.and_then(|i| i.state.as_deref()).unwrap_or("?"),
                info.and_then(|i| i.progress.as_deref()).unwrap_or("?")
            )
        })
        .collect();
    let _ = writeln!(
        out,
        "  {} {} · identity={} · {}",
        ui.bold("Participation:"),
        ui.status_badge(view.participation.status.as_deref().unwrap_or("unknown")),
        ui.status_badge(
            view.participation
                .hosted_identity
                .as_deref()
                .unwrap_or("unknown")
        ),
        lane_bits.join(" ")
    );

    let hist = &view.historical_reconciliation;
    let eff = opt_u64(hist.unresolved_effects, "unknown");
    let mdl = opt_u64(hist.unresolved_model_attempts, "unknown");
    let bg = opt_u64(hist.background_remote_work, "unknown");
    let finality_part = if let Some(us) = &hist.uncertainty_summary {
        format!(
            " · awaiting_finality={} · total={}",
            opt_u64(us.awaiting_checkpoint_finality, "unknown"),
            opt_u64(us.total_tracked, "unknown")
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "  {}   {} · unresolved_effects={eff} · model_attempts={mdl}{finality_part} · retained_background={bg} (nonblocking remote ops, not active polls)",
        ui.bold("Historical:"),
        ui.status_badge(hist.status.as_deref().unwrap_or("unknown"))
    );
    if let Some(disp) = hist
        .operational_disposition
        .as_ref()
        .and_then(format_operational_disposition)
    {
        let _ = writeln!(out, "  {}  {disp}", ui.bold("Disposition:"));
    }
    if hist
        .uncertainty_summary
        .as_ref()
        .and_then(|u| u.awaiting_checkpoint_finality)
        .is_some_and(|n| n > 0)
        || view
            .warnings
            .iter()
            .any(|w| w == "settlement_window_closed")
    {
        let _ = writeln!(
            out,
            "  {}    answered != included (awaiting checkpoint) != final (checkpoint-final) != settled (close report)",
            ui.dim("Lifecycle:")
        );
    }
    if let Some(al) = &view.answerloop {
        render_answerloop_strip(out, al, ui);
    }
    if let Some(delivery) = &view.origin_delivery {
        render_origin_delivery(out, delivery, ui);
    }
    if let Some(windows) = &view.origin_delivery_windows {
        render_origin_delivery_windows(out, windows, ui);
    }
    if let Some(activity) = &view.request_activity {
        render_request_activity(out, activity, ui);
    }
    if let Some(list) = join_slice(&view.issues, ", ") {
        let _ = writeln!(out, "  Issues:   {}", ui.err(&list));
    }
    if let Some(list) = join_slice(&view.warnings, ", ") {
        let _ = writeln!(out, "  Warnings: {}", ui.warn(&list));
    }
    if !view.next_actions.is_empty() {
        let _ = writeln!(out, "{}", ui.bold("Next:"));
        let sanitized: Vec<Value> = view.next_actions.iter().map(sanitized_step).collect();
        render_actions(out, &Value::Array(sanitized), ui);
    }
}
