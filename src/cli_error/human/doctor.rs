use super::common::{
    anchor_ui, fmt_json, fmt_opt_bool, opt_u64, render_answerloop_strip, render_core_row,
    render_findings, render_lane_row, render_origin_delivery, render_origin_delivery_windows,
    render_release_notice, render_request_activity, render_risk_caveat, short_chars,
    unattended_label,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{self, DiagnosticView, DoctorView, OriginPolicyView, RepairRowView};
use agmi::capability::LaneId;
use serde_json::Value;
use std::fmt::Write as _;

fn render_origin_policy(out: &mut String, policy: &OriginPolicyView, ui: &Ui) {
    let state = policy.status.as_deref().unwrap_or("unknown");
    let _ = write!(out, "{} saved {state}", ui.bold("Origin fallback:"));
    if state == "invalid" {
        let _ = writeln!(
            out,
            " · {} · owner authorization required to restore or replace .origins.toml; application unverified",
            policy.reason.as_deref().unwrap_or("origin_policy_invalid")
        );
        return;
    }
    if policy.multi_origin_trust_without_companion == Some(true) {
        out.push_str(
            " · multiple origins trusted without .origins.toml; saved policy is primary-only",
        );
    } else if policy.enabled == Some(true) || state == "enabled" {
        if let Some(count) = policy.fallback_count {
            let _ = write!(
                out,
                " · {count} alternate origin{}",
                if count == 1 { "" } else { "s" }
            );
        }
        out.push_str(
            " (reads/pre-dispatch failover only; uncertain writes never replayed across origins)",
        );
    } else if state == "disabled" {
        out.push_str(if policy.configured == Some(true) {
            " · primary-only (companion present, zero fallbacks)"
        } else {
            " · primary-only (no mirror required)"
        });
    }
    let revision =
        |rev: Option<&str>| rev.map_or_else(|| "unknown".to_owned(), |s| short_chars(s, 8, false));
    if let Some(file) = policy.file_revision.as_deref() {
        let _ = write!(out, " · file revision {file}");
    }
    let _ = writeln!(
        out,
        " · saved policy revision {} · last reported {} · {}",
        revision(policy.effective_revision.as_deref()),
        revision(policy.runtime_policy_revision.as_deref()),
        match policy.runtime_matches_configured {
            Some(false) => "revisions differ; application unverified",
            Some(true) => "revisions match; current application unverified",
            None => "application unverified",
        }
    );
}

pub(super) fn render_doctor(out: &mut String, data: &Value, ui: &Ui, verbose: bool) {
    let view: DoctorView = views::from_value(data);
    let ui = &anchor_ui(view.diag.sampled_at.or(view.diag.checked_at), ui);
    let outcome =
        view.repair_outcome
            .as_deref()
            .unwrap_or(if view.repair_requested == Some(false) {
                "not_requested"
            } else {
                "unknown"
            });
    let unattended_text = match (
        view.diag.intervention.unattended,
        view.diag.intervention.unattended_reason.as_deref(),
    ) {
        (None, Some(reason)) => format!(
            "{} {}",
            unattended_label(None),
            ui.dim(&format!("({reason})"))
        ),
        (val, _) => unattended_label(val).to_owned(),
    };
    let _ = writeln!(
        out,
        "{} local assessment {}; unattended={unattended_text}; repair_outcome={}",
        ui.bold("Doctor:"),
        ui.dim("(local evidence only)"),
        ui.status_badge(outcome)
    );
    if let Some(revision) = view
        .diag
        .effective_runtime
        .revision
        .as_deref()
        .and_then(super::health::short_revision)
    {
        let _ = writeln!(out, "Effective runtime revision: {revision}");
    }
    if view.supervision.as_deref() == Some("caller_managed") {
        let _ = writeln!(
            out,
            "Supervision: caller managed; systemd autostart and linger not assessed."
        );
    }
    if view.linger.checked == Some(true) {
        let _ = writeln!(
            out,
            "Linger: {}",
            match view.linger.enabled {
                Some(true) => "enabled",
                Some(false) => "disabled · review login persistence with the installation owner",
                None => "unknown",
            }
        );
    }
    let service = &view.service_autostart;
    if service.checked == Some(true) {
        let state = match service.enabled {
            Some(true) if service.dangling_wants_links.is_empty() => ui.ok("enabled"),
            Some(false) | Some(true) => ui.warn("needs review"),
            None => ui.dim("unknown"),
        };
        let _ = write!(
            out,
            "Autostart: {state} · service={} · timer={}",
            service.unit_file_state.as_deref().unwrap_or("unknown"),
            service
                .timer_unit_file_state
                .as_deref()
                .unwrap_or("unknown")
        );
        let _ = write!(
            out,
            " · timer active={}",
            super::common::fmt_opt_bool(service.timer_active)
        );
        if !service.dangling_wants_links.is_empty() {
            let _ = write!(
                out,
                " · dangling wants links: {}",
                service.dangling_wants_links.join(", ")
            );
        }
        out.push('\n');
    }
    if let Some(policy) = &view.origin_policy {
        render_origin_policy(out, policy, ui);
    }
    if let Some(custody) = &view.credential_custody {
        let status = custody.status.as_deref().unwrap_or("unknown");
        let file_state = match custody.private_file_verified {
            Some(true) => "verified",
            Some(false) => "unverified",
            None => "unknown",
        };
        let _ = write!(
            out,
            "{} {status} · private_file={file_state}",
            ui.bold("Credential custody:")
        );
        if !custody.active_native_harnesses.is_empty() {
            let _ = write!(
                out,
                " · active_native={} (same OS UID)",
                custody.active_native_harnesses.join(", ")
            );
        }
        if verbose && let Some(note) = custody.note.as_deref() {
            let _ = write!(out, " · {note}");
        }
        out.push('\n');
    }
    if let Some(n) = view.prelaunch_corrupt_evidence_count.filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "Warning: {n} corrupt prelaunch evidence records; storm counts incomplete."
        );
    }
    if !view.prelaunch_storms.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            ui.bold("Prelaunch retry storms (last 24h, >= 5):")
        );
        for storm in &view.prelaunch_storms {
            let last = storm
                .last_at
                .map_or_else(|| "unknown".to_owned(), |ts| ui.format_relative(ts));
            let _ = writeln!(
                out,
                "  - {:<6} {} attempts · reason={} · last {last}",
                storm.kind.as_deref().unwrap_or("unknown"),
                ui.warn(&storm.attempts.unwrap_or(0).to_string()),
                ui.err(storm.reason.as_deref().unwrap_or("prelaunch_failed"))
            );
        }
    }
    render_diagnostic_tail(out, &view.diag, ui, Some((&view, verbose)));
}

pub(super) fn render_diagnostic_tail(
    out: &mut String,
    diag: &DiagnosticView,
    ui: &Ui,
    repairs: Option<(&DoctorView, bool)>,
) {
    render_core_row(out, diag, ui);
    if let Some(delivery) = &diag.origin_delivery {
        render_origin_delivery(out, delivery, ui);
    }
    if let Some(windows) = &diag.origin_delivery_windows {
        render_origin_delivery_windows(out, windows, ui);
    }
    if let Some(activity) = &diag.request_activity {
        render_request_activity(out, activity, ui);
    }
    if let Some(al) = &diag.work.answer.answerloop {
        render_answerloop_strip(out, al, ui);
    }
    for lane in LaneId::NAMES {
        render_lane_row(out, diag, lane, ui);
    }
    render_findings(out, &diag.issues, &diag.warnings, diag.issue_count, ui);
    render_risk_caveat(out, diag, ui);
    if let Some(notice) = &diag.release_advisory {
        render_release_notice(out, notice, ui);
    }
    if let Some((doctor_view, verbose)) = repairs {
        render_doctor_repairs(out, doctor_view, ui, verbose);
    }
}

fn repair_reason(reason: &str) -> &str {
    match reason {
        "retained_refusal_not_proven" => {
            "retained_refusal_not_proven (saved evidence does not prove refusal)"
        }
        "acceptance_or_linkage_evidence" => {
            "acceptance_or_linkage_evidence (possible acceptance or linked work)"
        }
        "existing_resolution" => "existing_resolution (resolution already recorded)",
        _ => reason,
    }
}

pub(super) fn render_doctor_repairs(out: &mut String, view: &DoctorView, ui: &Ui, verbose: bool) {
    let repairs = &view.repairs;
    let counts = &repairs.counts;
    if view.repair_requested == Some(false)
        && counts.eligible == Some(0)
        && counts.ineligible == Some(0)
        && counts.applied == Some(0)
        && counts.skipped == Some(0)
        && repairs.failure.as_ref().is_none_or(Value::is_null)
        && matches!(
            repairs
                .restoration
                .as_ref()
                .and_then(|r| r.manager_action.as_deref()),
            None | Some("none")
        )
    {
        let _ = writeln!(out, "{} not requested (0 eligible).", ui.bold("Repairs:"));
        return;
    }
    if view.repair_requested == Some(false)
        && counts.eligible == Some(0)
        && counts.applied == Some(0)
        && counts.skipped == Some(0)
        && let Some(ineligible) = counts.ineligible.filter(|&n| n > 0)
    {
        let _ = writeln!(
            out,
            "{} not requested (0 eligible; {ineligible} outside local repair scope)",
            ui.bold("Repairs:")
        );
    } else {
        let _ = writeln!(
            out,
            "{} requested={}; eligible={}, ineligible={}, applied={}, skipped={}",
            ui.bold("Repairs:"),
            fmt_opt_bool(view.repair_requested),
            opt_u64(counts.eligible, "unknown"),
            opt_u64(counts.ineligible, "unknown"),
            opt_u64(counts.applied, "unknown"),
            opt_u64(counts.skipped, "unknown")
        );
    }
    if let Some(shown) = repairs.eligible_shown {
        let _ = writeln!(
            out,
            "Preview: {shown} eligible shown · {} omitted",
            opt_u64(repairs.eligible_omitted, "unknown")
        );
    }
    if repairs.execution_receipt_fits == Some(false) {
        let _ = writeln!(
            out,
            "Repair unavailable: the candidate set exceeds the execution receipt limit."
        );
    }
    if view.repair_requested == Some(true)
        && let Some(state) = &repairs.execution
    {
        let _ = writeln!(out, "Execution: {state}");
    }
    if let Some(failure) = repairs.failure.as_ref().filter(|v| !v.is_null()) {
        let _ = writeln!(out, "Repair failure: {}", fmt_json(failure));
    }
    if let Some(rest) = &repairs.restoration
        && (rest.runtime.as_deref().is_some_and(|r| r != "unchanged")
            || rest.manager_action.as_deref().is_some_and(|a| a != "none"))
    {
        let runtime = rest.runtime.as_deref().unwrap_or("unknown");
        let verified = match rest.verified {
            Some(true) => "verified",
            Some(false) => "unverified",
            None => "verification unknown",
        };
        let _ = writeln!(
            out,
            "Restoration: runtime={runtime} manager={}; {verified}",
            rest.manager_action.as_deref().unwrap_or("unknown")
        );
        if runtime == "restored"
            && rest.verified == Some(true)
            && view.diag.intervention.controller.ready != Some(true)
        {
            let _ = writeln!(
                out,
                "Fresh controller observation is still pending; applied repairs never imply participation."
            );
        }
    }
    let collapse_ineligible = !verbose && view.repair_requested == Some(false);
    let candidates = if repairs.applied.is_empty() && repairs.skipped.is_empty() {
        repairs.eligible.as_slice()
    } else {
        &[]
    };
    let all_buckets: [(&str, &[RepairRowView]); 4] = [
        ("applied", &repairs.applied),
        ("eligible", candidates),
        ("skipped", &repairs.skipped),
        ("ineligible", &repairs.ineligible),
    ];
    let buckets = if collapse_ineligible {
        &all_buckets[..3]
    } else {
        &all_buckets[..]
    };
    for &(key, rows) in buckets {
        for row in rows {
            let _ = write!(out, "  {key}: ");
            if let Some(id) = row.operation_id {
                let _ = write!(out, "op #{id} ");
            }
            let classification = row.classification.as_deref();
            if classification == Some("legacy_429_policy_refusal") {
                let _ = write!(
                    out,
                    "{} legacy 429 policy refusal; original response body was not retained",
                    row.kind.as_deref().unwrap_or("unknown")
                );
            } else if let Some(class) = classification {
                out.push_str(class);
            } else if let Some(kind) = &row.kind {
                out.push_str(kind);
            }
            if let Some(reason) = row
                .reason
                .as_deref()
                .filter(|r| *r != "eligible" && Some(*r) != classification)
            {
                let _ = write!(out, " · {}", repair_reason(reason));
            }
            if let Some(at) = row.retry_not_before {
                let _ = write!(out, " · retry no earlier than {}", ui.format_datetime(at));
            }
            out.push('\n');
        }
    }
    for (class, limit) in &repairs.evidence_limit {
        let _ = writeln!(out, "  Evidence ({class}): {limit}");
    }
    let ineligible_omitted = if collapse_ineligible {
        let n = counts
            .ineligible
            .unwrap_or(repairs.ineligible.len() as u64)
            .max(repairs.ineligible.len() as u64);
        if n > 0 {
            let breakdown: Vec<String> = repairs
                .ineligible_summary
                .iter()
                .filter_map(|item| {
                    let reason = item.reason.as_deref()?;
                    let count = item.count.filter(|&c| c > 0)?;
                    Some(format!("{count} {}", repair_reason(reason)))
                })
                .collect();
            if breakdown.is_empty() {
                let _ = writeln!(
                    out,
                    "  ineligible: {n} non-repair items omitted (re-run with --verbose to list all)"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  ineligible: {n} non-repair items omitted ({}; re-run with --verbose to list all)",
                    breakdown.join(", ")
                );
            }
        }
        n
    } else {
        0
    };
    if !repairs.skipped.is_empty() || !repairs.ineligible.is_empty() || ineligible_omitted > 0 {
        let _ = writeln!(
            out,
            "Skipped and ineligible outcomes remain unresolved evidence."
        );
    }
    if view.repair_requested == Some(true) {
        let _ = writeln!(
            out,
            "Repair counts are local outcomes, not proof of participation or remote success."
        );
    }
}
