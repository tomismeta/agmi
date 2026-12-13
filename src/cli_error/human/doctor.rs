use super::common::{
    anchor_ui, fmt_json, fmt_opt_bool, opt_u64, render_answerloop_strip, render_core_row,
    render_lane_row, render_next, render_release_notice, render_risk_caveat,
    render_unrepresented_issues, unattended_label,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{self, DiagnosticView, DoctorView, RepairRowView};
use agmi::capability::LaneId;
use serde_json::Value;
use std::collections::HashSet;
use std::fmt::Write as _;

pub(super) fn render_doctor(out: &mut String, data: &Value, ui: &Ui, verbose: bool) {
    let view: DoctorView = views::from_value(data);
    let ui = &anchor_ui(view.diag.checked_at, ui);
    let outcome =
        view.repair_outcome
            .as_deref()
            .unwrap_or(if view.repair_requested == Some(false) {
                "not_requested"
            } else {
                "unknown"
            });
    let _ = writeln!(
        out,
        "{} local assessment {}; unattended={}; repair_outcome={}",
        ui.bold("Doctor:"),
        ui.dim("(local evidence only)"),
        unattended_label(view.diag.intervention.unattended),
        ui.status_badge(outcome)
    );
    for (section, label, disabled_label, default_note) in [
        (
            &view.linger,
            "Linger",
            Some("disabled"),
            "systemd user linger disabled; run `loginctl enable-linger`",
        ),
        (
            &view.service_autostart,
            "Autostart",
            None,
            "agmi.service not enabled for boot; run `agmi service enable`",
        ),
    ] {
        if section.checked == Some(true) {
            let state = disabled_label
                .unwrap_or_else(|| section.unit_file_state.as_deref().unwrap_or("unknown"));
            if section.enabled == Some(false) {
                let _ = writeln!(
                    out,
                    "{label}: {} — {}",
                    ui.warn(state),
                    section.note.as_deref().unwrap_or(default_note)
                );
            } else if section.enabled == Some(true) {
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
    if let Some(al) = &diag.work.answer.answerloop {
        render_answerloop_strip(out, al, ui);
    }
    for lane in LaneId::NAMES {
        render_lane_row(out, diag, lane, ui);
    }
    render_unrepresented_issues(out, diag);
    render_risk_caveat(out, diag, ui);
    if let Some(notice) = &diag.release_advisory {
        render_release_notice(out, notice, ui);
    }
    if let Some((doctor_view, verbose)) = repairs {
        render_doctor_repairs(out, doctor_view, ui, verbose);
    }
    render_next(out, diag, ui);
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
            "{} not requested (eligible=0, outside_repair_scope={ineligible})",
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
    if let Some(failure) = repairs.failure.as_ref().filter(|v| !v.is_null()) {
        let _ = writeln!(out, "Repair failure: {}", fmt_json(failure));
    }
    if let Some(rest) = &repairs.restoration {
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
    let mut seen = HashSet::<String>::new();
    let all_buckets: [(&str, &[RepairRowView]); 4] = [
        ("applied", &repairs.applied),
        ("eligible", &repairs.eligible),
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
            let op_prefix = row
                .operation_id
                .map_or_else(String::new, |id| format!("op #{id} "));
            if row.classification.as_deref() == Some("legacy_429_policy_refusal") {
                let line = format!(
                    "  {key}: {op_prefix}{} legacy 429 policy refusal; original response body was not retained",
                    row.kind.as_deref().unwrap_or("")
                );
                if seen.insert(line.clone()) {
                    let _ = writeln!(out, "{line}");
                }
            }
            for field in [
                row.classification.as_deref(),
                row.reason.as_deref(),
                row.evidence_limit.as_deref(),
            ] {
                if let Some(v) = field.filter(|v| *v != "eligible") {
                    let line = format!("  {key}: {op_prefix}{v}");
                    if seen.insert(line.clone()) {
                        let _ = writeln!(out, "{line}");
                    }
                }
            }
        }
    }
    let ineligible_omitted = if collapse_ineligible {
        let n = counts
            .ineligible
            .unwrap_or(repairs.ineligible.len() as u64)
            .max(repairs.ineligible.len() as u64);
        if n > 0 {
            let _ = writeln!(
                out,
                "  ineligible: {n} non-repair items omitted (re-run with --verbose to list all)"
            );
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
    let _ = writeln!(
        out,
        "{}",
        ui.dim("Repair counts are local outcomes, not proof of current participation or remote success. Identity normalization retains uncertainty; it does not verify identity or repair credentials.")
    );
}
