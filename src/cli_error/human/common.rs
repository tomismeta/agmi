use super::{render_actions, render_wait, sanitized_step};
use crate::cli_error::render_argv;
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    AnswerLoopStripView, ComponentView, CurrentEpochView, DiagnosticView, InterventionView,
    NaturalnessView, OriginDeliveryView, ReadinessView, ReleaseAdvisoryView, RouteView,
};
use agmi::capability::LaneId;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt::Write as _;

pub(super) fn str_or<'a>(v: &'a Value, fallback: &'a str) -> &'a str {
    v.as_str().unwrap_or(fallback)
}

pub(super) fn fmt_json(value: &Value) -> Cow<'_, str> {
    match value {
        Value::Bool(true) => Cow::Borrowed("true"),
        Value::Bool(false) => Cow::Borrowed("false"),
        Value::Number(n) => Cow::Owned(n.to_string()),
        Value::String(s) => Cow::Borrowed(s),
        _ => Cow::Borrowed("unknown"),
    }
}

pub(super) fn opt_u64(v: Option<u64>, fallback: &str) -> String {
    v.map_or_else(|| fallback.to_owned(), |n| n.to_string())
}

pub(super) fn fmt_opt_u64(v: Option<u64>) -> String {
    opt_u64(v, "unknown")
}

pub(super) fn fmt_opt_i64(v: Option<i64>) -> String {
    v.map_or_else(|| "unknown".to_owned(), |n| n.to_string())
}

pub(super) fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

fn fmt_raw_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn fmt_raw_opt_i64(v: Option<i64>) -> String {
    v.map_or_else(|| "null".to_owned(), |n| n.to_string())
}

pub(super) fn op_hash(v: Option<i64>) -> String {
    v.map_or_else(|| "?".to_owned(), |id| format!("#{id}"))
}

pub(super) fn short_chars(s: &str, max: usize, ellipsis: bool) -> String {
    if ellipsis && s.chars().count() > max {
        let prefix: String = s.chars().take(max).collect();
        format!("{prefix}…")
    } else {
        s.chars().take(max).collect()
    }
}

pub(super) fn opt_dur(v: Option<u64>, fallback: &str) -> String {
    v.map_or_else(|| fallback.to_owned(), Ui::format_duration)
}

pub(super) fn join_strs(v: &Value, sep: &str) -> Option<String> {
    let items: Vec<&str> = v.as_array()?.iter().filter_map(Value::as_str).collect();
    (!items.is_empty()).then(|| items.join(sep))
}

pub(super) fn join_slice(items: &[String], sep: &str) -> Option<String> {
    (!items.is_empty()).then(|| items.join(sep))
}

pub(super) fn anchor_ui(checked_at: Option<i64>, ui: &Ui) -> Ui {
    checked_at.map_or(*ui, |at| ui.with_now(at))
}

pub(super) fn epoch_label(epoch: &CurrentEpochView, unknown_ans: &str) -> String {
    match epoch.epoch {
        Some(ep) => {
            let ans = match epoch.answered {
                Some(true) => "answered",
                Some(false) => "unanswered",
                None => unknown_ans,
            };
            format!(" · epoch {ep} ({ans})")
        }
        None => String::new(),
    }
}

pub(super) fn unattended_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

pub(super) fn update_reason_note(code: &str) -> Option<&'static str> {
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

pub(super) fn format_naturalness_flags(val: &NaturalnessView) -> Option<String> {
    let mut flags = Vec::new();
    if val.one_word_sentence_triplet == Some(true) {
        flags.push("triplet".to_owned());
    }
    if val.crammed_all_words_single_sentence == Some(true) {
        flags.push("crammed".to_owned());
    }
    if val.high_history_overlap == Some(true) {
        let pct = val.max_history_trigram_overlap_pct.unwrap_or(0);
        flags.push(format!("overlap={pct}%"));
    }
    (!flags.is_empty()).then(|| flags.join(","))
}

pub(super) fn format_route_short(route: Option<&RouteView>) -> String {
    let Some(route) = route else {
        return "-".to_owned();
    };
    let harness = route
        .harness
        .as_deref()
        .or(route.provider.as_deref())
        .unwrap_or("?");
    let model = route.model.as_deref().unwrap_or("?");
    if let Some(r) = route
        .reasoning
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "none")
    {
        format!("{harness}:{model}@{r}")
    } else {
        format!("{harness}:{model}")
    }
}

pub(super) fn render_answerloop_strip(out: &mut String, al: &AnswerLoopStripView, ui: &Ui) {
    let status = al.status.as_deref().unwrap_or("unknown");
    let _ = write!(
        out,
        "{} op {} · epoch {} · {} · slot {}/{} ({}) · incumbent={}",
        ui.bold("AnswerLoop:"),
        op_hash(al.operation_id),
        opt_u64(al.epoch, "?"),
        ui.status_badge(status),
        al.slots_executed.unwrap_or(0),
        opt_u64(al.max_calls_per_run, "?"),
        al.current_stage.as_deref().unwrap_or("pending"),
        if al.has_incumbent == Some(true) {
            "yes"
        } else {
            "no"
        }
    );
    if al.stop_reason.is_none()
        && matches!(status, "active" | "running" | "pending")
        && let Some(deadline) = al.run_deadline_at
    {
        let _ = write!(out, " · deadline {}", ui.format_ts(deadline));
    }
    if let Some(stop) = al.stop_reason.as_deref() {
        let _ = write!(out, " · stop={stop}");
    }
    if let Some(fault) = al.last_prelaunch_fault.as_deref() {
        let _ = write!(out, " · prelaunch_fault={}", ui.err(fault));
    }
    let _ = writeln!(out);
}

fn origin_switch_reason_label(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "connect" => "connection failed",
        "header_timeout" => "header timeout",
        "stale_connection" => "stale connection",
        "edge_unavailable" => "edge unavailable",
        _ => return None,
    })
}

pub(super) fn render_origin_delivery(out: &mut String, delivery: &OriginDeliveryView, ui: &Ui) {
    if delivery.enabled != Some(true) {
        return;
    }
    let Some(preferred) = delivery.preferred_index.filter(|&idx| idx > 0) else {
        return;
    };
    let fallback_count = delivery
        .configured_origins
        .unwrap_or(preferred.saturating_add(1))
        .saturating_sub(1)
        .max(preferred);
    let _ = write!(
        out,
        "{} alternate {preferred}/{fallback_count} preferred",
        ui.bold("Network:")
    );
    if let Some(label) = delivery
        .last_switch_reason
        .as_deref()
        .and_then(origin_switch_reason_label)
    {
        let _ = write!(out, " · {label}");
    }
    if let Some(count) = delivery.failover_count.filter(|&n| n > 1) {
        let _ = write!(out, " · failovers={count}");
    }
    let _ = writeln!(out);
    if let Some(until) = delivery.preference_until.filter(|&ts| ts > ui.now_unix) {
        let remaining = until.saturating_sub(ui.now_unix) as u64;
        let _ = writeln!(
            out,
            "         automatic primary check on eligible read in {}",
            Ui::format_duration(remaining)
        );
    }
}

pub(super) fn render_release_notice(out: &mut String, notice: &ReleaseAdvisoryView, ui: &Ui) {
    if notice.availability.is_none()
        && notice.freshness.is_none()
        && notice.reason.is_none()
        && notice.latest_version.is_none()
        && notice.checked_at.is_none()
        && notice.next_action.kind.is_none()
        && notice.background.enabled.is_none()
    {
        return;
    }
    let availability = notice.availability.as_deref().unwrap_or("unknown");
    let freshness = notice.freshness.as_deref().unwrap_or("unavailable");
    let _ = write!(out, "Release: {availability}; evidence={freshness}");
    if let Some(reason) = notice.reason.as_deref() {
        let _ = write!(out, "; reason={reason}");
    }
    if let Some(version) = notice.latest_version.as_deref() {
        let _ = write!(out, "; latest_recorded={version}");
    }
    if let Some(checked_at) = notice.checked_at {
        let _ = write!(out, "; checked {}", ui.format_ts(checked_at));
    }
    let hint = match notice.next_action.kind.as_deref() {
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
    if notice.background.enabled == Some(false) {
        out.push_str("; automatic checks disabled");
    }
    let _ = writeln!(out);
    if let Some(note) = notice.reason.as_deref().and_then(update_reason_note) {
        let _ = writeln!(out, "Release trust: {note}");
    }
}

fn lane_mode_human<'a>(diag: &'a DiagnosticView, lane: &str) -> &'a str {
    diag.effective_capabilities
        .get(lane)
        .and_then(|c| c.mode.as_deref())
        .or_else(|| {
            diag.effective_runtime
                .policy
                .capabilities
                .get(lane)
                .and_then(|c| c.mode.as_deref())
        })
        .or_else(|| diag.components.component(lane).mode.as_deref())
        .unwrap_or("unknown")
}

fn join_reasons(component: &ComponentView) -> String {
    join_slice(&component.reasons, ",").unwrap_or_else(|| "unspecified".to_owned())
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

fn retry_floor_label(detail: &InterventionView) -> Option<&'static str> {
    floor_label(detail.retry_floor.as_deref()?)
}

fn intervention_reason(detail: &InterventionView) -> &str {
    let reason = detail.reason.as_deref().unwrap_or("evidence_unavailable");
    if reason == "shared_server_restriction" {
        retry_floor_label(detail).unwrap_or("shared retry restriction (source unknown)")
    } else {
        reason
    }
}

fn intervention_label(status: Option<&str>) -> &'static str {
    match status {
        Some("none_required") => "none required",
        Some("automatic_recovery") => "waiting automatically",
        Some("operator_required") => "operator required",
        _ => "undetermined",
    }
}

fn has_core_issue(issues: &[String]) -> bool {
    issues.iter().any(|code| {
        matches!(
            code.as_str(),
            "not_initialized"
                | "migration_pending"
                | "identity_mismatch"
                | "api_routing_mismatch"
                | "process_identity_mismatch"
                | "controller_stopped"
                | "controller_unobserved"
                | "controller_stale"
                | "controller_evidence_unavailable"
                | "participation_paused"
                | "reload_blocked"
                | "clock_regressed"
                | "no_active_capabilities"
                | "effective_policy_unavailable"
                | "local_evidence_unavailable"
                | "state_disk_space_low"
                | "state_disk_space_unavailable"
                | "config_missing"
                | "config_invalid"
                | "origin_policy_invalid"
                | "config_location_unavailable"
                | "config_changed_during_doctor"
                | "runtime_restored_observation_pending"
        ) || code.starts_with("hosted_identity_")
    })
}

pub(super) fn render_core_row(out: &mut String, diag: &DiagnosticView, ui: &Ui) {
    let component = &diag.components.controller;
    let c = &diag.intervention.controller;
    if let Some(state) = component.state.as_deref() {
        let _ = write!(out, "Core: {}", ui.status_badge(state));
        if state != "ok" {
            let _ = write!(out, " ({})", join_reasons(component));
        }
    } else if c.ready == Some(true)
        && c.status.as_deref() == Some("none_required")
        && diag.inspection_gate().is_none()
        && !has_core_issue(&diag.issues)
    {
        let _ = write!(out, "Core: {}", ui.status_badge("ok"));
    } else {
        let _ = write!(out, "Core: ready={}", fmt_opt_bool(c.ready));
    }
    if let Some(reason) = c.reason.as_deref() {
        let _ = writeln!(
            out,
            "; {} ({reason}); {}/{}/{}",
            intervention_label(c.status.as_deref()),
            c.owner.as_deref().unwrap_or("unknown"),
            c.run_mode.as_deref().unwrap_or("unknown"),
            c.state.as_deref().unwrap_or("unknown")
        );
    } else {
        let _ = writeln!(out);
    }
    if let Some(gate) = diag.inspection_gate() {
        let _ = writeln!(
            out,
            "Shared prerequisite: {gate}; lane recovery paths remain conditional."
        );
    }
}

pub(super) fn render_lane_row(out: &mut String, diag: &DiagnosticView, lane: &str, ui: &Ui) {
    let work = diag.work.lane(lane);
    let iv = &work.intervention;
    let comp = diag.components.component(lane);
    let _ = write!(
        out,
        "- {}: {}; {}; {}",
        ui.bold(lane),
        lane_mode_human(diag, lane),
        ui.status_badge(work.progress.as_deref().unwrap_or("unknown")),
        intervention_label(iv.status.as_deref())
    );
    if iv.status.as_deref() != Some("none_required") {
        let _ = write!(out, " ({})", intervention_reason(iv));
    }
    if let Some(state) = comp.state.as_deref() {
        let _ = write!(out, "; {}", ui.status_badge(state));
        if !matches!(state, "ok" | "disabled") {
            let _ = write!(out, " ({})", join_reasons(comp));
            if let Some(age) = comp.age_seconds {
                let _ = write!(out, "; age={}", Ui::format_duration(age));
            }
        }
    }
    let _ = write!(
        out,
        "; local admission={}",
        work.admission.state.as_deref().unwrap_or("unknown")
    );
    if let Some(state) = work.continuation.state.as_deref() {
        let _ = write!(out, "; continuation={state}");
        if let Some(target) = work.continuation.target.as_deref().filter(|t| *t != "none") {
            let _ = write!(out, " ({target})");
        }
    }
    let assess = &work.assessment;
    if assess.completeness.as_deref() == Some("complete")
        && iv.observation_fresh == Some(true)
        && let (Some(total), Some(elig)) =
            (assess.observed_opportunities, assess.eligible_candidates)
    {
        let _ = write!(out, "; {elig}/{total} candidates");
        if let Some(caps) = assess.exclusions.model_budget_exhausted {
            let _ = write!(out, ", {caps} attempt caps");
        }
    }
    let primary = iv.next_observation.as_ref();
    let hist_missing = work
        .background_recovery
        .missing_observation
        .as_ref()
        .or(work.background_recovery.next_observation.as_ref())
        .filter(|r| r.http_status == Some(404));
    let (obs, label) = if primary.is_none()
        && let Some(m) = hist_missing
    {
        (Some(m), "background observation")
    } else {
        (primary, "next observation")
    };
    let unbound_reason = iv.reason.as_deref() == Some("unbound_outcome_requires_evidence");
    if let Some(obs) = obs
        && let (
            Some(owner @ ("account" | "answer" | "judge" | "mine")),
            Some(purpose @ ("identity" | "job" | "receipt")),
        ) = (obs.owner.as_deref(), obs.purpose.as_deref())
    {
        let _ = write!(out, "; {label}: {owner}/{purpose}");
        if let Some(id) = obs.operation_id {
            let _ = write!(out, " for local operation #{id}");
        }
        let retired = obs.is_retired();
        if retired {
            if obs.http_status != Some(404) {
                out.push_str("; polling retired (14d 404)");
            }
        } else if let Some(at) = obs.not_before {
            let _ = write!(out, " not before {}", ui.format_ts(at));
            if let Some(fl) = obs.floor_kind.as_deref().and_then(floor_label) {
                let _ = write!(out, " ({fl})");
            }
        } else {
            let note = match obs.status.as_deref() {
                Some("in_flight") => " (in flight)",
                Some("eligible") => " (eligible; poll time not guaranteed)",
                _ => " (timing not established)",
            };
            out.push_str(note);
        }
        if obs.http_status == Some(404) {
            out.push_str("; HTTP 404, outcome unknown");
            if retired {
                out.push_str("; polling retired (14d 404)");
            } else if obs.historical_cadence_qualified == Some(true) {
                match obs.cadence_seconds.filter(|&c| c > 0) {
                    Some(cadence) => {
                        let _ = write!(out, "; decay-eligible {}", Ui::format_duration(cadence));
                    }
                    None => out.push_str("; decay-eligible"),
                }
            }
            match obs.scope.as_deref() {
                Some("current") => out.push_str("; current dependency"),
                Some("background") => out.push_str("; background recovery"),
                _ => {}
            }
        }
    } else if obs.is_some_and(|o| o.status.as_deref() == Some("no_safe_binding")) {
        if unbound_reason {
            out.push_str(
                "; no safe job or transaction lookup is available; review retained evidence and do not replay",
            );
        } else {
            out.push_str("; no safe reconciliation read");
        }
    } else if obs.is_some_and(|o| o.status.as_deref() == Some("truncated")) {
        out.push_str("; reconciliation read evidence incomplete");
    } else if unbound_reason {
        out.push_str(
            "; no safe job or transaction lookup is available; review retained evidence and do not replay",
        );
    } else if iv.status.as_deref() == Some("automatic_recovery")
        && let Some(at) = iv.next_at
    {
        let _ = write!(out, "; next {}", ui.format_ts(at));
    }
    if let Some(m) = work
        .required_missing_observation
        .as_ref()
        .or(iv.missing_observation.as_ref())
        && obs.and_then(|o| o.operation_id) != m.operation_id
        && let Some(id) = m.operation_id
    {
        let _ = write!(
            out,
            "; required read for local operation #{id} returned HTTP 404; outcome unknown"
        );
    }
    if iv.reason.as_deref() != Some("shared_server_restriction")
        && let Some(lbl) = retry_floor_label(iv)
    {
        let _ = write!(out, "; {lbl}");
    }
    for (at, lbl) in [
        (iv.server_floor_at, "server floor"),
        (iv.local_retry_at, "local retry"),
        (iv.retained_floor_at, "retained floor"),
        (
            iv.unattributed_shared_floor_at,
            "shared floor (source unknown)",
        ),
    ] {
        if let Some(at) = at {
            let _ = write!(out, "; {lbl}={}", ui.format_ts(at));
        }
    }
    if iv.resolution.as_deref() == Some("polling_not_guaranteed")
        && obs.and_then(|o| o.http_status) != Some(404)
    {
        out.push_str("; at least one bound read returned 404");
        if iv.status.as_deref() == Some("automatic_recovery")
            && matches!(
                iv.next_action.as_deref(),
                Some("read_job" | "read_receipt" | "await_reconciliation")
            )
        {
            out.push_str("; polling continues, outcome unknown");
        } else {
            out.push_str("; outcome unknown");
        }
    }
    if !iv.blocker_ids.is_empty() {
        out.push_str("; blocking local operations:");
        for id in &iv.blocker_ids {
            let _ = write!(out, " #{id}");
        }
        if iv.release_truncated == Some(true) {
            out.push_str(" (list incomplete)");
        }
    } else if iv.release_truncated == Some(true) {
        out.push_str("; blocking operation IDs omitted; use --verbose");
    }
    let model = &work.model;
    if model.current_route == Some(true) {
        match model.failure_category.as_deref() {
            Some("artifact_grade_invalid") => {
                out.push_str("; completed inference returned an invalid grade");
                if let Some(d) = model.grade_failure.as_deref() {
                    let _ = write!(out, " ({d})");
                }
            }
            Some("artifact_select_invalid") => {
                out.push_str("; completed inference returned an invalid select verdict");
                if let Some(d) = model.select_failure.as_deref() {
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

pub(super) fn render_unrepresented_issues(out: &mut String, diag: &DiagnosticView) {
    let unrep: Vec<&str> = diag
        .issues
        .iter()
        .map(String::as_str)
        .filter(|code| {
            !(diag.intervention.reason.as_deref() == Some(*code)
                || ["controller", "answer", "judge", "mine"]
                    .into_iter()
                    .any(|name| {
                        let comp = diag.components.component(name);
                        let shown = comp.state.as_deref().is_some_and(|s| {
                            s != "ok" && (name == "controller" || s != "disabled")
                        });
                        (shown && comp.reasons.iter().any(|x| x.as_str() == *code))
                            || (name != "controller"
                                && diag.work.lane(name).intervention.status.as_deref()
                                    != Some("none_required")
                                && diag.work.lane(name).intervention.reason.as_deref()
                                    == Some(*code))
                    }))
        })
        .collect();
    if !unrep.is_empty() {
        let _ = writeln!(out, "Issues: {}", unrep.join(" "));
    }
}

pub(super) fn render_risk_caveat(out: &mut String, diag: &DiagnosticView, ui: &Ui) {
    let effects = diag
        .risk
        .unresolved_effects
        .or(diag.participation.unresolved_count);
    let models = diag.risk.unresolved_model_attempts.or_else(|| {
        diag.operations.as_ref()?.iter().try_fold(0_u64, |t, row| {
            if matches!(
                row.state.as_deref(),
                Some("model_unknown" | "superseded_model_unknown")
            ) {
                Some(t.saturating_add(row.count?))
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
    if let Some(n) = diag.participation.risk_admissions.filter(|n| *n > 0) {
        let _ = writeln!(out, "Risk admissions: {n} (retained history).");
    }
    let bg = diag.risk.background_remote_work.or_else(|| {
        diag.pending_work_totals
            .as_ref()
            .and_then(|p| p.nonblocking_background)
    });
    if let Some(n) = bg.filter(|n| *n > 0) {
        let retired_note = diag
            .pending_work_totals
            .as_ref()
            .and_then(|p| p.historical_retired_404)
            .filter(|r| *r > 0)
            .map_or_else(String::new, |r| format!(" ({r} retired 14d 404)"));
        let _ = writeln!(
            out,
            "Background follow-up: {n} retained nonblocking remote operations{retired_note} (not active polls); retained risk, not current participation blockers."
        );
    }
    if let Some(pt) = &diag.pending_work_totals
        && let Some(total) = pt.total.filter(|&t| t > 0)
        && (pt.blocker.is_some_and(|b| b > 0) || pt.current.is_some_and(|c| c > 0))
    {
        let _ = writeln!(
            out,
            "Pending work: total={total} · current={} · blocking={} · retained_background={}",
            opt_u64(pt.current, "unknown"),
            opt_u64(pt.blocker, "unknown"),
            opt_u64(pt.nonblocking_background, "unknown")
        );
    }
    if diag.healthy == Some(true) && diag.attention_required == Some(true) {
        let _ = writeln!(
            out,
            "Operationally healthy; retained risk or warnings still require attention, not replay."
        );
    }
    let nonblocking: Vec<&str> = LaneId::NAMES
        .into_iter()
        .filter(|lane| {
            diag.participation
                .lanes
                .get(*lane)
                .is_some_and(|l| l.retained_uncertainty_nonblocking == Some(true))
                || diag
                    .risk
                    .retained_uncertainty_nonblocking_lanes
                    .iter()
                    .any(|v| v.as_str() == *lane)
        })
        .collect();
    if !nonblocking.is_empty() {
        let _ = writeln!(
            out,
            "Risk policy: retained uncertainty does not block distinct fresh work in {}; same-work replay remains fenced.",
            nonblocking.join(" ")
        );
    }
    if !diag.warnings.is_empty() {
        out.push_str("Warnings:");
        for w in &diag.warnings {
            let _ = write!(out, " {}", ui.warn(w));
        }
        let _ = writeln!(out);
    }
    if diag.components.api.resources_truncated == Some(true) || diag.reads_truncated == Some(true) {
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

pub(super) fn render_next(out: &mut String, diag: &DiagnosticView, ui: &Ui) {
    let mut combined = Vec::new();
    for step in diag.next_actions.iter().chain(
        LaneId::NAMES
            .into_iter()
            .flat_map(|l| diag.work.lane(l).next_actions.iter()),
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

pub(super) fn render_lane_control(out: &mut String, control: &Value) {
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

pub(super) fn render_intervention(out: &mut String, readiness: &ReadinessView, ui: &Ui) {
    let root = &readiness.intervention;
    let _ = writeln!(
        out,
        "Intervention: {}; unattended={}; controller_ready={}",
        intervention_label(root.status.as_deref()),
        fmt_raw_opt_bool(root.unattended),
        fmt_raw_opt_bool(root.controller.ready)
    );
    for name in LaneId::NAMES {
        let work = readiness.work.lane(name);
        let iv = &work.intervention;
        let _ = writeln!(
            out,
            "- {name}: {}; {} ({})",
            work.progress.as_deref().unwrap_or("unknown"),
            intervention_label(iv.status.as_deref()),
            iv.reason.as_deref().unwrap_or("evidence_unavailable")
        );
        let _ = writeln!(
            out,
            "  Evidence: controller_fresh={}, observation_fresh={}, next_at={}",
            fmt_raw_opt_bool(iv.evidence_fresh),
            fmt_raw_opt_bool(iv.observation_fresh),
            fmt_raw_opt_i64(iv.next_at)
        );
        render_actions(out, &Value::Array(work.next_actions.clone()), ui);
    }
    let _ = writeln!(
        out,
        "Local deadlines describe configured paths, not guaranteed success; controller identity is not independently verified."
    );
}

pub(super) fn render_action_list(
    out: &mut String,
    actions: &Value,
    ui: Option<&Ui>,
    sanitize: bool,
) {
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
