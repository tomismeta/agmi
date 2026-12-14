use super::common::{
    fmt_opt_i64, fmt_opt_u64, format_naturalness_flags, format_quality_telemetry,
    format_route_short, op_hash, opt_dur,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    self, RouteView, SimulateAnswerView, SimulateBatchView, SimulateFailedSlotView,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(super) fn render_stage_routes(out: &mut String, routes: &BTreeMap<String, RouteView>) {
    for stage in ["pitch", "sharpen", "select"] {
        if let Some(r) = routes.get(stage) {
            let _ = writeln!(out, "  Route {stage:<7}: {}", format_route_short(Some(r)));
        }
    }
}

pub(super) fn render_report_path_line(
    out: &mut String,
    report_path: Option<&str>,
    durability_confirmed: Option<bool>,
    failure_stage: Option<&str>,
    default_stage: &str,
) {
    if let Some(path) = report_path {
        if durability_confirmed == Some(false) {
            let _ = writeln!(
                out,
                "  Report:     {path} (installed, durability unconfirmed; stage={})",
                failure_stage.unwrap_or(default_stage)
            );
        } else {
            let _ = writeln!(out, "  Report:     {path} (private 0600)");
        }
    }
}

fn format_failed_slot(slot: &SimulateFailedSlotView) -> String {
    let idx = slot
        .slot_index
        .map_or_else(|| "?".to_owned(), |i| i.to_string());
    let stage = slot.stage.as_deref().unwrap_or("unknown");
    let exec = slot.execution.as_deref().unwrap_or("unknown");
    let outcome = slot.outcome.as_deref().unwrap_or("unknown");
    let mut out = format!("slot #{idx} ({stage}) {exec}/{outcome}");
    if let Some(rc) = slot.reason_code.as_deref() {
        let _ = write!(out, " reason={rc}");
    }
    if let Some(secs) = slot.timeout_seconds {
        let _ = write!(out, " timeout={secs}s");
    }
    if let Some(elapsed) = slot.elapsed_seconds {
        let _ = write!(out, " elapsed={elapsed}s");
    }
    if let Some(effective) = slot.effective_deadline_seconds
        && Some(effective) != slot.timeout_seconds
    {
        let _ = write!(out, " effective_budget={effective}s");
    }
    out
}

pub(super) fn render_simulate_answer_batch(out: &mut String, data: &Value, ui: &Ui) {
    let view: SimulateBatchView = views::from_value(data);
    let confirmed = view.confirmed == Some(true);
    let halted = view.halted_after_unknown == Some(true);
    let partial = view.partial == Some(true);
    let failed = view.all_failed == Some(true)
        || view.aggregate_report_published == Some(false)
        || view.aggregate_durability_confirmed == Some(false);
    let header = if confirmed {
        if failed {
            if halted {
                ui.err("AnswerLoop batch simulation failed (halted after unknown slot):")
            } else {
                ui.err("AnswerLoop batch simulation failed:")
            }
        } else if halted {
            ui.warn("AnswerLoop batch simulation halted (partial; halted after unknown slot):")
        } else if partial {
            ui.warn("AnswerLoop batch simulation partially complete:")
        } else {
            ui.ok("AnswerLoop batch simulation complete:")
        }
    } else {
        ui.accent("AnswerLoop batch simulation preview (dry run):")
    };
    let unmatched = view.skipped_epochs.len();
    let skipped_after_unknown = view.skipped_after_unknown.unwrap_or_else(|| {
        view.runs
            .iter()
            .filter(|r| r.verdict.as_deref() == Some("skipped"))
            .count() as u64
    });
    let skipped_clause = if skipped_after_unknown > 0 {
        format!("unmatched_epochs={unmatched} · skipped_after_unknown={skipped_after_unknown}")
    } else {
        format!("unmatched_epochs={unmatched}")
    };
    let _ = writeln!(
        out,
        "{header} epochs {}-{} · start_from={} · {skipped_clause} · submits_to_minepoa=false · mutates_production_journal=false",
        fmt_opt_u64(view.epoch_range.start),
        fmt_opt_u64(view.epoch_range.end),
        view.start_from.as_deref().unwrap_or("fresh"),
    );
    if confirmed {
        let calls_summary = if let Some(exact) = view.total_calls {
            format!("total_calls={exact}")
        } else {
            format!(
                "calls_used={}+unknown({}) · attempted={}",
                fmt_opt_u64(view.total_calls_used_known),
                fmt_opt_u64(view.epochs_with_unknown_calls_used),
                fmt_opt_u64(view.total_calls_attempted)
            )
        };
        let ident = view.identical_unassessed.unwrap_or(0);
        let assessed_ties = view
            .assessed_ties
            .or_else(|| view.ties.map(|t| t.saturating_sub(ident)));
        let skipped_part = if skipped_after_unknown > 0 {
            format!(" · skipped_after_unknown={skipped_after_unknown}")
        } else {
            String::new()
        };
        let assessed_part = view
            .assessed_comparisons
            .map_or_else(String::new, |n| format!(" · assessed_comparisons={n}"));
        let _ = writeln!(
            out,
            "  Summary:    simulated={} · wins={} losses={} assessed_ties={} identical_unassessed={} undecided={} errors={}{skipped_part}{assessed_part} (local Select, not official) · {calls_summary} · duration={}",
            fmt_opt_u64(view.epochs_simulated),
            fmt_opt_u64(view.wins),
            fmt_opt_u64(view.losses),
            fmt_opt_u64(assessed_ties),
            ident,
            fmt_opt_u64(view.undecided),
            fmt_opt_u64(view.errors),
            opt_dur(view.total_duration_seconds, "?")
        );
        if let Some(qt) = view
            .quality_telemetry
            .as_ref()
            .and_then(format_quality_telemetry)
        {
            let _ = writeln!(out, "  Quality:    {qt}");
        }
        for run in &view.runs {
            let verdict = run.verdict.as_deref().unwrap_or("unknown");
            let calls = match run.calls_used {
                Some(n) => n.to_string(),
                None => run
                    .calls_attempted
                    .map_or_else(|| "?".to_owned(), |n| format!("?({n} attempted)")),
            };
            let rdur = opt_dur(run.duration_seconds, "?");
            let (ep, op) = (fmt_opt_u64(run.epoch), op_hash(run.operation_id));
            let failed_slot_part = run.failed_slot.as_ref().map_or_else(String::new, |slot| {
                format!(" · failed_slot={}", format_failed_slot(slot))
            });
            let qt_part = run
                .quality_telemetry
                .as_ref()
                .filter(|qt| {
                    qt.select_tie_count.unwrap_or(0) > 0
                        || qt.invalid_slot_count.unwrap_or(0) > 0
                        || !qt.lint_tags.is_empty()
                })
                .and_then(format_quality_telemetry)
                .map_or_else(String::new, |qt| format!(" · quality({qt})"));
            if verdict == "error" {
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {} · stage={} · calls={calls} · {rdur}{failed_slot_part}{qt_part}",
                    ui.status_badge(verdict),
                    run.failure_stage.as_deref().unwrap_or("failed")
                );
            } else if verdict == "skipped" {
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {} · reason={} · calls={calls} · {rdur}",
                    ui.warn("skipped"),
                    run.failure_stage
                        .as_deref()
                        .unwrap_or("halted_after_unknown_slot")
                );
            } else {
                let is_identical_unassessed = run.identical_unassessed == Some(true)
                    || (run.eligibility_assessed == Some(false)
                        && run.comparison_basis.as_deref()
                            == Some("identical_to_historical_baseline"));
                let is_assessed_tie = !is_identical_unassessed
                    && (run.assessed_tie == Some(true) || verdict == "tie");
                let verdict_badge = if is_identical_unassessed {
                    ui.warn("identical_unassessed")
                } else if is_assessed_tie {
                    ui.accent("assessed_tie")
                } else {
                    ui.status_badge(verdict)
                };
                let _ = writeln!(
                    out,
                    "  - epoch {ep:<6} op {op:<6} {verdict_badge} · calls={calls} · {rdur} · stop={} · route={}{failed_slot_part}{qt_part}",
                    run.stop_reason.as_deref().unwrap_or("-"),
                    format_route_short(run.generation_requested_route.as_ref())
                );
            }
        }
        if view.report_path.is_some() {
            render_report_path_line(
                out,
                view.report_path.as_deref(),
                view.aggregate_durability_confirmed,
                view.failure_stage.as_deref(),
                "aggregate_report_durability_unconfirmed",
            );
        } else if view.aggregate_report_published == Some(false) {
            let _ = writeln!(
                out,
                "  Report:     publication failed (stage={})",
                view.failure_stage
                    .as_deref()
                    .unwrap_or("aggregate_report_publication_failed")
            );
        }
        if let Some(dir) = view.child_report_dir.as_deref() {
            let _ = writeln!(out, "  Per-epoch:  {dir} (private 0600)");
        }
    } else {
        let _ = writeln!(
            out,
            "  Plan:       matched={}/{} epochs · planned_total_calls={} · errors={}",
            fmt_opt_u64(view.epochs_matched),
            fmt_opt_u64(view.epochs_requested),
            fmt_opt_u64(view.planned_total_calls),
            fmt_opt_u64(view.errors)
        );
        render_stage_routes(out, &view.stage_routes);
        for run in &view.runs {
            let _ = writeln!(
                out,
                "  - epoch {:<6} op {:<6} {} · planned_calls={}",
                fmt_opt_u64(run.epoch),
                op_hash(run.operation_id),
                run.status.as_deref().unwrap_or("unknown"),
                fmt_opt_u64(run.planned_max_calls)
            );
        }
        if let Some(agg) = view.aggregate_output.as_deref() {
            let _ = writeln!(out, "  Report:     {agg} (private 0600)");
        } else if let Some(dir) = view.child_report_dir.as_deref() {
            let _ = writeln!(out, "  Report:     {dir}/sim-batch-*.json (private 0600)");
        }
        if let Some(dir) = view.child_report_dir.as_deref() {
            let _ = writeln!(out, "  Per-epoch:  {dir} (private 0600)");
        }
        if let Some(next) = view.next_action.as_deref() {
            let _ = writeln!(out, "  Next:       {next}");
        }
    }
}

pub(super) fn render_simulate_answer(out: &mut String, data: &Value, ui: &Ui) {
    if data.get("batch").and_then(Value::as_bool) == Some(true) {
        render_simulate_answer_batch(out, data, ui);
        return;
    }
    let view: SimulateAnswerView = views::from_value(data);
    let confirmed = view.confirmed == Some(true);
    let refused = confirmed
        && (view.execution_disposition.as_deref() == Some("execution_refused")
            || view.report_durability_confirmed == Some(false));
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
        op_hash(view.operation_id),
        view.start_from.as_deref().unwrap_or("fresh")
    );
    if confirmed {
        if let Some(run_id) = view.run_id.as_deref() {
            let _ = writeln!(out, "  Run ID:     {run_id}");
        }
        let stage_part = view.failure_stage.as_deref().map_or_else(String::new, |s| {
            if let Some(detail) = view.select_failure.as_deref() {
                format!(" · stage={s} ({detail})")
            } else {
                format!(" · stage={s}")
            }
        });
        let dur_part = view.duration_seconds.map_or_else(String::new, |s| {
            format!(" · duration={}", Ui::format_duration(s))
        });
        let _ = writeln!(
            out,
            "  Outcome:    stop={}{stage_part} · calls_used={}{dur_part} · winner_slot_id={}",
            view.stop_reason.as_deref().unwrap_or("unknown"),
            fmt_opt_u64(view.calls_used),
            fmt_opt_i64(view.winner_slot_id)
        );
        if let Some(slot) = &view.failed_slot {
            let _ = writeln!(out, "  Failed slot: {}", format_failed_slot(slot));
        }
        if let Some(wn) = &view.winner_naturalness {
            let nat = format_naturalness_flags(wn).map_or_else(|| ui.ok("clean"), |f| ui.warn(&f));
            let _ = writeln!(out, "  Naturalness: {nat}");
        }
        if let Some(qt) = view
            .quality_telemetry
            .as_ref()
            .and_then(format_quality_telemetry)
        {
            let _ = writeln!(out, "  Quality:    {qt}");
        }
        if let Some(cmp) = &view.simulated_local_comparison {
            let rc = match (cmp.reason_code.as_deref(), cmp.select_failure.as_deref()) {
                (Some(code), Some(detail)) => format!("{code} ({detail})"),
                (Some(code), None) => code.to_owned(),
                _ => "-".to_owned(),
            };
            let is_identical_unassessed = view.identical_unassessed == Some(true)
                || (cmp.eligibility_assessed == Some(false)
                    && cmp.basis.as_deref() == Some("identical_to_historical_baseline"));
            if is_identical_unassessed {
                let _ = writeln!(
                    out,
                    "  Comparison: {} · identical to historical baseline (eligibility not independently assessed; local Select, not official; official_grade=false)",
                    ui.warn("identical_unassessed")
                );
            } else {
                let preferred = if view.assessed_tie == Some(true) {
                    "assessed_tie"
                } else {
                    cmp.preferred.as_deref().unwrap_or("undecided")
                };
                let _ = writeln!(
                    out,
                    "  Comparison: preferred={} · decision={} · reason={rc} · route={} (local Select, not official; official_grade=false)",
                    ui.status_badge(preferred),
                    cmp.decision.as_deref().unwrap_or("-"),
                    format_route_short(cmp.requested_route.as_ref())
                );
            }
        }
        render_report_path_line(
            out,
            view.report_path.as_deref(),
            view.report_durability_confirmed,
            view.failure_stage.as_deref(),
            "report_durability_unconfirmed",
        );
    } else {
        let limits = &view.effective_limits;
        let cmp_note = if limits.comparison_select_planned == Some(true) {
            " (includes +1 comparison Select)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  Plan:       pitches={} · max_sharpen_rounds={} · loop_calls={} (derived={}) · total_planned={}{cmp_note} · run_timeout={}s",
            fmt_opt_u64(view.pitch_count),
            fmt_opt_u64(view.max_sharpen_rounds),
            fmt_opt_u64(limits.loop_max_calls),
            fmt_opt_u64(limits.derived_calls),
            fmt_opt_u64(limits.planned_total_calls),
            fmt_opt_u64(limits.run_timeout_seconds)
        );
        if view.budget_override {
            let _ = writeln!(
                out,
                "  {}   simulation CLI flags override configured call cap.",
                ui.accent("Override:")
            );
        }
        if let Some(clamped) = &view.budget_clamped {
            let _ = writeln!(
                out,
                "  {}    derived plan needs {} calls but effective loop cap is {} (later pitches/sharpening may be skipped).",
                ui.warn("Budget:"),
                fmt_opt_u64(clamped.derived_calls.or(limits.derived_calls)),
                fmt_opt_u64(clamped.effective_loop_max_calls.or(limits.loop_max_calls))
            );
        }
        render_stage_routes(out, &view.stage_routes);
        if let Some(next) = view.next_action.as_deref() {
            let _ = writeln!(out, "  Next:       {next}");
        }
    }
}
