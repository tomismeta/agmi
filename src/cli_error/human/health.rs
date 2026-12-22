use super::common::{
    anchor_ui, fmt_opt_bool, format_operational_disposition, identity_label, opt_u64,
    render_answerloop_strip, render_findings, render_origin_delivery,
    render_origin_delivery_windows, render_pressure, render_request_activity, severity,
};
use super::doctor::render_diagnostic_tail;
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    self, HealthSummaryView, HealthView, OperationalDispositionView, StatusView,
    UncertaintySummaryView,
};
use agmi::capability::LaneId;
use serde_json::Value;
use std::fmt::Write as _;

pub(super) fn short_revision(rev: &str) -> Option<&str> {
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
    let op_status = severity(
        data["severity"]
            .as_str()
            .or(view.diag.operational.status.as_deref())
            .unwrap_or("unknown"),
    );
    let sampled_part = view.diag.sampled_at.map_or_else(String::new, |ts| {
        format!(" · sampled {}", ui.format_datetime(ts))
    });
    let _ = writeln!(
        out,
        "{} [{}] initialized={} paused={}{} {}",
        ui.bold("Local status:"),
        ui.status_badge(op_status),
        fmt_opt_bool(view.initialized),
        fmt_opt_bool(view.paused),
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
            "Effective runtime revision: {rev} · reload={reload}. Compare full effective_runtime.revision with `agmi config check` effective_revision; per-call application unverified."
        );
    }
    render_diagnostic_tail(out, &view.diag, ui, None);
}

pub(super) fn render_status_brief(out: &mut String, data: &Value, ui: &Ui) {
    let view: StatusView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let op_status = severity(
        data["severity"]
            .as_str()
            .or(view.diag.operational.status.as_deref())
            .unwrap_or("unknown"),
    );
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
        .map_or_else(String::new, |r| format!(" · effective config {r}"));
    if view.initialized == Some(false) {
        let _ = writeln!(
            out,
            "{} [{}] paused={} · journal not initialized",
            ui.bold("Status:"),
            ui.status_badge(op_status),
            fmt_opt_bool(view.paused)
        );
        render_findings(
            out,
            &view.diag.issues,
            &view.diag.warnings,
            view.diag.issue_count,
            ui,
        );
        return;
    }
    let _ = writeln!(
        out,
        "{} [{}] paused={} · heartbeat {hb}{rev_part}",
        ui.bold("Status:"),
        ui.status_badge(op_status),
        fmt_opt_bool(view.paused),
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
        let (state, progress) = if work.assignment_only(lane) {
            ("warning", "review this assignment only")
        } else {
            (
                comp.state.as_deref().unwrap_or("unknown"),
                work.progress.as_deref().unwrap_or("unknown"),
            )
        };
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
            ui.status_badge(severity(state))
        );
    }
    if let Some(activity) = &view.diag.request_activity {
        render_pressure(out, activity, ui);
    }
    render_findings(
        out,
        &view.diag.issues,
        &view.diag.warnings,
        view.diag.issue_count,
        ui,
    );
}

pub(super) fn render_health(out: &mut String, data: &Value, ui: &Ui) {
    let view: HealthView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let verdict = ui.status_badge(severity(
        data["severity"]
            .as_str()
            .or(view.diag.operational.status.as_deref())
            .unwrap_or("unknown"),
    ));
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
        ui.status_badge(severity(ctrl_state))
    );
    if let Some(rev) = view
        .diag
        .effective_runtime
        .revision
        .as_deref()
        .and_then(short_revision)
    {
        let _ = write!(out, " · effective config revision={rev}");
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
    let stale_read = api
        .identity
        .reasons
        .iter()
        .any(|r| r == "stale_read_evidence");
    let verified_idle =
        stale_read && data["components"]["api"]["identity"]["credential_validity"] == "verified";
    let api_identity_note = match api.identity.state.as_deref() {
        Some("ok") | None => String::new(),
        Some(_) if verified_idle => " (identity read stale)".to_owned(),
        Some(_) if stale_read => " (api identity stale)".to_owned(),
        Some(other) => format!(" (identity read {other})"),
    };
    let reads_state =
        if view.diag.reads_truncated == Some(true) || api.resources_truncated == Some(true) {
            format!("{}{api_identity_note}", ui.warn("truncated"))
        } else if let Some(lanes) = &api.lanes {
            if LaneId::NAMES.iter().any(|l| {
                lanes
                    .get(*l)
                    .and_then(|c| c.state.as_deref())
                    .is_some_and(|s| !matches!(s, "ok" | "disabled"))
            }) {
                format!("{}{api_identity_note}", ui.warn("degraded"))
            } else if verified_idle {
                format!("{}{api_identity_note}", ui.dim("unknown"))
            } else if !api_identity_note.is_empty() {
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
    let hosted_identity_label = if let Some(status) = identity_label(data) {
        ui.status_badge(status)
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

    render_diagnostic_tail(out, &view.diag, ui, None);
}

pub(super) fn render_tracked(out: &mut String, summary: &UncertaintySummaryView) {
    let count = |n| opt_u64(n, "unknown");
    let confirmed = summary.awaiting_checkpoint_finality;
    let closed = summary.settlement_window_closed;
    let _ = writeln!(
        out,
        "Tracked: {} = {} unresolved remote effects + {} unresolved model attempts + {} confirmed without recorded checkpoint finality",
        count(summary.total_tracked),
        count(summary.unresolved_effects),
        count(summary.unresolved_model_attempts),
        count(confirmed)
    );
    if confirmed.is_some_and(|n| n > 0) || closed.is_some_and(|n| n > 0) {
        let active = summary
            .active_awaiting_checkpoint
            .or_else(|| confirmed?.checked_sub(closed?));
        let _ = writeln!(
            out,
            "Confirmed: {} awaiting checkpoint finality · {} settlement window closed (retained, not final)",
            count(active),
            count(closed)
        );
    }
}

pub(super) fn render_uncertainty(
    out: &mut String,
    summary: Option<&UncertaintySummaryView>,
    effects: Option<u64>,
    models: Option<u64>,
    background: Option<u64>,
    closed: Option<u64>,
    disposition: Option<&OperationalDispositionView>,
) {
    let effects = summary.and_then(|s| s.unresolved_effects).or(effects);
    let models = summary.and_then(|s| s.unresolved_model_attempts).or(models);
    let confirmed = summary.and_then(|s| s.awaiting_checkpoint_finality);
    let total = summary
        .and_then(|s| s.total_tracked)
        .or_else(|| disposition?.total);
    render_tracked(
        out,
        &UncertaintySummaryView {
            unresolved_effects: effects,
            unresolved_model_attempts: models,
            awaiting_checkpoint_finality: confirmed,
            active_awaiting_checkpoint: summary.and_then(|s| s.active_awaiting_checkpoint),
            settlement_window_closed: summary.and_then(|s| s.settlement_window_closed).or(closed),
            total_tracked: total,
        },
    );
    if let Some(text) = disposition.and_then(format_operational_disposition) {
        let _ = writeln!(
            out,
            "Disposition: {text} · mutually exclusive; review is not necessarily a fence"
        );
    } else if total.is_some_and(|n| n > 0) {
        out.push_str("Disposition: unavailable.\n");
    }
    if total != Some(0) || background.is_some_and(|n| n > 0) {
        let _ = writeln!(
            out,
            "Investigation: actionable vs automatic waits in `agmi recover triage` · active reads in `agmi reads`."
        );
        let _ = writeln!(
            out,
            "Fresh-work impact (overlapping): {} nonblocking remote records, not active polls. Inspect `agmi operations list --outstanding`.",
            opt_u64(background, "unknown")
        );
    }
    if confirmed.is_some_and(|n| n > 0) || effects.is_some_and(|n| n > 0) {
        out.push_str("Lifecycle: challenge observation → local draft → submitted/receipt → checkpoint finality → public close-report settlement. No stage proves the next.\n");
    }
}

pub(super) fn render_health_summary(out: &mut String, data: &Value, ui: &Ui) {
    let view: HealthSummaryView = views::from_value(data);
    let ui = &anchor_ui(view.sampled_at.or(view.checked_at), ui);
    let verdict = data["severity"]
        .as_str()
        .or_else(|| data["operational_now"].as_str())
        .unwrap_or("unknown");
    let _ = write!(
        out,
        "Health summary: {} · local evidence only",
        ui.status_badge(severity(verdict))
    );
    if let Some(at) = view.sampled_at.or(view.checked_at) {
        let _ = write!(out, " · sampled {}", ui.format_datetime(at));
    }
    out.push('\n');
    let hb = view.controller.heartbeat_age_seconds.map_or_else(
        || "unknown".to_owned(),
        |s| format!("{} ago", Ui::format_duration(s)),
    );
    let disk = view
        .controller
        .state_free_mib
        .map_or_else(|| "not_assessed".to_owned(), |m| format!("{m} MiB free"));
    let ctrl_state = view.controller.state.as_deref().unwrap_or("unknown");
    let ctrl_badge = if ctrl_state == "unknown" {
        if view.controller.process_reason.as_deref() == Some("unmanaged_installation") {
            ui.warn("unmanaged installation · process unverified")
        } else {
            ui.warn("process unverified")
        }
    } else {
        ui.status_badge(severity(ctrl_state))
    };
    let rev_part = view
        .controller
        .runtime_revision
        .as_deref()
        .and_then(short_revision)
        .map_or_else(String::new, |r| format!(" · effective config {r}"));
    let _ = writeln!(
        out,
        "  {}   {ctrl_badge} · heartbeat {hb} · disk {disk}{rev_part}",
        ui.bold("Controller:"),
    );
    for lane in LaneId::NAMES {
        if let Some(info) = view.participation.lanes.get(lane) {
            let detail = &data["participation"]["lanes"][lane];
            if lane == "judge"
                && detail["same_assignment_unknown"] == true
                && detail["admission"]["state"] == "not_fenced"
                && detail["admission"]["allowed"] == true
            {
                out.push_str("  judge: warning · review this assignment only\n");
                continue;
            }
            let _ = write!(
                out,
                "  {lane}: {} · {}",
                severity(info.state.as_deref().unwrap_or("unknown")),
                info.progress.as_deref().unwrap_or("unknown")
            );
            if let Some(reason) = info
                .reason
                .as_deref()
                .filter(|_| info.intervention.as_deref() != Some("none_required"))
            {
                let _ = write!(out, " ({reason})");
            }
            out.push('\n');
        }
    }
    let hist = &view.historical_reconciliation;
    if let Some(status) = &hist.status {
        let _ = writeln!(out, "Historical reconciliation: {status}");
    }
    render_uncertainty(
        out,
        hist.uncertainty_summary.as_ref(),
        hist.unresolved_effects,
        hist.unresolved_model_attempts,
        hist.background_remote_work,
        view.pending_work_totals
            .as_ref()
            .and_then(|p| p.settlement_window_closed),
        hist.operational_disposition.as_ref(),
    );
    render_findings(out, &view.issues, &view.warnings, view.issue_count, ui);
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
}

#[cfg(test)]
mod tests {
    use super::super::render_human;
    use super::Ui;
    use serde_json::json;

    #[test]
    fn idle_account_proof_is_not_an_endpoint_probe() {
        let mut report = json!({
            "hosted_identity":{"status":"verified"},
            "components":{"api":{
                "identity":{"state":"unknown","reasons":["stale_read_evidence"],
                    "read_availability":"unknown","credential_validity":"verified",
                    "credential_age_seconds":181},
                "lanes":{"answer":{"state":"ok"},"judge":{"state":"ok"},"mine":{"state":"ok"}}
            }}
        });
        let ui = Ui::fixed(10000);
        let summary = agmi::health::summary_report(&report);
        for (kind, data) in [
            ("health", &report),
            ("health_summary", &summary),
            ("status", &report),
        ] {
            let out = render_human(kind, data, &ui);
            assert!(
                out.contains("identity=verified (on demand, checked 3m 1s ago")
                    && out.contains("API read availability=unknown"),
                "{out}"
            );
            assert!(!out.contains("identity unknown"), "{out}");
        }
        let out = render_human("health", &report, &ui);
        assert!(out.contains("reads=unknown (identity read stale)"), "{out}");
        report["components"]["api"]["identity"]["credential_validity"] = json!("identity_mismatch");
        let out = render_human("health", &report, &ui);
        assert!(
            out.contains("identity=identity_mismatch") && !out.contains("identity=verified"),
            "{out}"
        );
    }
}
