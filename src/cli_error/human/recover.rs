use super::common::{fmt_opt_bool, format_route_short, op_hash, opt_dur, opt_u64};
use crate::cli_error::ui::{self, Ui};
use crate::cli_error::views::{
    self, RecoveryAckView, RecoveryInspectView, RecoveryTriageView, RouteView,
};
use serde_json::Value;
use std::fmt::Write as _;

fn format_observed_route_short(route: Option<&RouteView>) -> String {
    let Some(route) = route else {
        return "-".to_owned();
    };
    if route.model.is_some() {
        return format_route_short(Some(route));
    }
    let winner = match (
        route.winner_provider.as_deref().filter(|s| !s.is_empty()),
        route.winner_model.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(wp), Some(wm)) => Some(format!("{wp}:{wm}")),
        (None, Some(wm)) => Some(wm.to_owned()),
        _ => None,
    };
    let provider = route.provider.as_deref().or(route.harness.as_deref());
    match (provider, winner) {
        (Some(p), Some(w)) => format!("{p}(model=unreported, winner={w})"),
        (Some(p), None) => format!("{p}(model=unreported)"),
        (None, Some(w)) => format!("winner:{w}"),
        (None, None) => "-".to_owned(),
    }
}

fn fmt_rubric_grade(val: Option<&Value>) -> String {
    match val {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => "?".to_owned(),
    }
}

pub(super) fn render_recovery_inspect(out: &mut String, data: &Value, ui: &Ui) {
    let view: RecoveryInspectView = views::from_value(data);
    let _ = writeln!(
        out,
        "{} {} ({}) · state={} {}",
        ui.bold("Private operation inspection:"),
        op_hash(view.operation_id),
        view.kind.as_deref().unwrap_or("unknown"),
        ui.status_badge(view.state.as_deref().unwrap_or("unknown")),
        ui.dim("(contains private evidence — do not publish)")
    );
    if let Some(work_key) = view.work_key.as_deref() {
        let _ = writeln!(out, "  Work key:  {work_key}");
    }
    for (ts, lbl) in [
        (view.attempt_started_at, "Started"),
        (view.last_transition_at, "Updated"),
    ] {
        if let Some(ts) = ts {
            let _ = writeln!(out, "  {lbl}:   {}", ui.format_datetime(ts));
        }
    }
    let _ = writeln!(
        out,
        "  Bindings:  job_id={} · txid={}",
        view.job_id.as_deref().unwrap_or("none"),
        view.txid.as_deref().unwrap_or("none")
    );
    if let Some(retry_of) = view.retry_of {
        let _ = writeln!(
            out,
            "  Lineage:   retry_of=#{retry_of} · payload_reused={}",
            fmt_opt_bool(view.payload_reused)
        );
    }
    if !view.risk_admissions.is_empty() {
        let _ = writeln!(out, "  Risk admissions: {}", view.risk_admissions.len());
    }
    if let Some(al) = &view.answerloop {
        let slots_arr = al.slots.as_deref();
        let executed = slots_arr.map_or(0, |rows| {
            rows.iter()
                .filter(|s| {
                    matches!(s.execution.as_deref(), Some("completed" | "unknown"))
                        || (s.execution.as_deref() == Some("reserved") && s.launch_at.is_some())
                })
                .count()
        });
        let _ = write!(
            out,
            "{} epoch {} · status={}",
            ui.bold("AnswerLoop timeline:"),
            opt_u64(al.epoch, "?"),
            ui.status_badge(al.status.as_deref().unwrap_or("unknown"))
        );
        if let Some(stop) = al.stop_reason.as_deref() {
            let _ = write!(out, " · stop={stop}");
        }
        if let Some(winner) = al.winner_slot_id {
            let _ = write!(out, " · winner=slot_id #{winner}");
        }
        if let Some(max_c) = al.plan.as_ref().and_then(|p| p.max_calls_per_run) {
            let _ = write!(out, " · slots={executed}/{max_c}");
        } else if let Some(rows) = slots_arr {
            let _ = write!(out, " · slots={executed}/{}", rows.len());
        }
        if let Some(dl) = al.run_deadline_at {
            let _ = write!(out, " · deadline={}", ui.format_datetime(dl));
        }
        let _ = writeln!(out);
        for slot in slots_arr.into_iter().flatten() {
            let stage = slot.stage.as_deref().unwrap_or("?");
            let exec = slot.execution.as_deref().unwrap_or("?");
            let dur = match (slot.launch_at, slot.completed_at) {
                (Some(s), Some(e)) if e >= s => format!(" {}", Ui::format_duration(e.abs_diff(s))),
                _ => String::new(),
            };
            let _ = write!(
                out,
                "  slot {} (#{}) {stage:<7} r{} · {}/{}{dur}",
                slot.slot_index.unwrap_or(-1),
                slot.slot_id.unwrap_or(-1),
                slot.round.unwrap_or(0),
                ui.status_badge(exec),
                slot.outcome.as_deref().unwrap_or("?")
            );
            if stage == "sharpen"
                && let Some(parent) = slot.parent_slot_id
            {
                let _ = write!(out, " · parent=#{parent}");
            } else if stage == "select"
                && let (Some(inc), Some(chal)) = (slot.incumbent_slot_id, slot.challenger_slot_id)
            {
                let order = match slot.presentation_order.as_deref() {
                    Some("incumbent_first") => " (A=inc,B=chal)",
                    Some("challenger_first") => " (A=chal,B=inc)",
                    _ => "",
                };
                let _ = write!(out, " · inc=#{inc} vs chal=#{chal}{order}");
            }
            if let Some(dec) = slot.decision.as_deref() {
                let _ = write!(out, " · decision={dec}");
            }
            if let Some(rc) = slot.reason_code.as_deref() {
                let _ = write!(out, " · reason={rc}");
            }
            let (req_r, obs_r) = (
                format_route_short(slot.requested_route.as_ref()),
                format_observed_route_short(slot.observed_route.as_ref()),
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
            if let Some(v) = &slot.rubric_verdict {
                let rf = |b: Option<bool>| if b == Some(false) { "(rule_fail)" } else { "" };
                let _ = write!(
                    out,
                    " · rubric=A:{}{}/B:{}{}",
                    fmt_rubric_grade(v.grade_a.as_ref()),
                    rf(v.preserves_rules_a),
                    fmt_rubric_grade(v.grade_b.as_ref()),
                    rf(v.preserves_rules_b)
                );
            } else if stage == "select" && exec == "completed" {
                let _ = write!(out, " · rubric={}", ui.warn("missing_or_invalid"));
            }
            let _ = writeln!(out);
        }
        if !al.materials.is_empty() {
            let _ = writeln!(
                out,
                "  Materials retained: {} (use --json for full drafts/rationales)",
                al.materials.len()
            );
            for mat in &al.materials {
                let red = mat
                    .redacted_reason
                    .as_deref()
                    .map_or_else(String::new, |r| format!(" [redacted:{r}]"));
                let _ = writeln!(
                    out,
                    "    · #{} {} ({}){red}",
                    mat.material_id.unwrap_or(-1),
                    mat.role.as_deref().unwrap_or("?"),
                    ui::format_bytes(mat.byte_len.unwrap_or(0))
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

pub(super) fn render_recovery_ack(out: &mut String, data: &Value, ui: &Ui) {
    let view: RecoveryAckView = views::from_value(data);
    if view.batch == Some(true) {
        let dry_run = view.dry_run == Some(true);
        let matched = match view.matched_count {
            Some(n) => n.to_string(),
            None if view.truncated == Some(true) => {
                format!("{}+", view.max_batch.unwrap_or(500))
            }
            None => "0".to_owned(),
        };
        let mut filters = Vec::new();
        if let Some(lane) = view.filters.lane.as_deref() {
            filters.push(format!("lane={lane}"));
        }
        if let Some(secs) = view.filters.older_than_seconds {
            filters.push(format!("older_than={}", Ui::format_duration(secs)));
        }
        let filter_str = if filters.is_empty() {
            String::new()
        } else {
            format!(" · filters=[{}]", filters.join(", "))
        };
        let count_value = if dry_run {
            view.selected_count.unwrap_or(0)
        } else {
            view.applied.unwrap_or(0)
        };
        let _ = writeln!(
            out,
            "{} bucket={} · matched={matched} · {}={count_value}{filter_str}",
            if dry_run {
                ui.accent("Bulk acknowledgement preview (dry run):")
            } else {
                ui.ok("Bulk acknowledged uncertain operations:")
            },
            view.bucket
                .as_deref()
                .unwrap_or("historical_unbound_unacknowledged"),
            if dry_run { "would_ack" } else { "applied" },
        );
        if view.truncated == Some(true) {
            let _ = writeln!(
                out,
                "  Batch capped at {} operations; rerun to process remaining matching operations.",
                view.max_batch.unwrap_or(500)
            );
        }
        if !view.operation_ids.is_empty() {
            let shown: Vec<String> = view
                .operation_ids
                .iter()
                .take(16)
                .map(|id| format!("#{id}"))
                .collect();
            let _ = writeln!(
                out,
                "  Operations: [{}{}]",
                shown.join(", "),
                if view.operation_ids.len() > 16 {
                    "…"
                } else {
                    ""
                }
            );
        }
        if let Some(at) = view.operator_acknowledged_at {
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
        op_hash(view.operation_id),
        view.kind.as_deref().unwrap_or("unknown"),
        if view.already_acknowledged == Some(true) {
            " (already acknowledged)"
        } else {
            ""
        }
    );
    if let Some(at) = view.operator_acknowledged_at {
        let _ = writeln!(out, "  Acknowledged at: {}", ui.format_datetime(at));
    }
    let _ = writeln!(
        out,
        "  Ledger state remains 'unknown' (ledger_mutated=false, replay_authorized=false)."
    );
}

pub(super) fn render_recovery_triage(out: &mut String, data: &Value, ui: &Ui) {
    let view: RecoveryTriageView = views::from_value(data);
    let total = view.total_unresolved.unwrap_or(0);
    let reviewable = view.actionable_count.unwrap_or_else(|| {
        [
            "current_bound",
            "current_unbound",
            "current_model_unknown",
            "historical_unbound_unacknowledged",
        ]
        .iter()
        .map(|k| view.buckets.get(*k).and_then(|b| b.count).unwrap_or(0))
        .sum()
    });
    let retained = view
        .retained_count
        .unwrap_or_else(|| total.saturating_sub(reviewable));
    let ep_part = view
        .latest_observed_epoch
        .map_or_else(String::new, |ep| format!(" · latest_epoch={ep}"));
    let mut filters = Vec::new();
    if let Some(lane) = view.filters.lane.as_deref() {
        filters.push(format!("lane={lane}"));
    }
    if let Some(ep) = view.filters.epoch {
        filters.push(format!("epoch={ep}"));
    }
    if view.filters.unacknowledged == Some(true) {
        filters.push("unacknowledged=true".to_owned());
    }
    let filter_part = if filters.is_empty() {
        String::new()
    } else {
        format!(" · filters=[{}]", filters.join(", "))
    };
    let _ = writeln!(
        out,
        "{} reviewable={reviewable} · retained={retained} · total_unresolved={total}{ep_part}{filter_part} {}",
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
        let Some(bucket) = view.buckets.get(key) else {
            continue;
        };
        let count = bucket.count.unwrap_or(0);
        if count == 0 {
            continue;
        }
        let past = bucket.past_epoch_count.unwrap_or(0);
        let label = match (key, past) {
            ("current_unbound", p) if p > 0 && p == count => {
                "Past-epoch · unbound (retry-eligible or unassessed; no safe auto-reconcile)"
                    .to_owned()
            }
            ("current_unbound", p) if p > 0 => {
                format!("Current & past-epoch · unbound ({p} past-epoch; no safe auto-reconcile)")
            }
            ("current_bound", p) if p > 0 && p == count => {
                "Past-epoch · bound (reconcilable)".to_owned()
            }
            ("current_bound", p) if p > 0 => {
                format!("Current & past-epoch · bound ({p} past-epoch; reconcilable)")
            }
            ("current_model_unknown", p) if p > 0 && p == count => {
                "Past-epoch · model_unknown (unassessed)".to_owned()
            }
            ("current_model_unknown", p) if p > 0 => {
                format!("Current & past-epoch · model_unknown ({p} past-epoch)")
            }
            _ => base_label.to_owned(),
        };
        let lanes: Vec<String> = bucket
            .by_lane
            .iter()
            .map(|(k, n)| format!("{k}={n}"))
            .collect();
        let ids: Vec<String> = bucket
            .sample_operation_ids
            .iter()
            .map(|id| format!("#{id}"))
            .collect();
        let retired = bucket
            .missing_job_retired_count
            .filter(|n| *n > 0)
            .map_or_else(String::new, |n| format!(" · retired_404={n}"));
        let _ = writeln!(
            out,
            "  - {} count={count} ({}) · oldest={}{retired} · ids=[{}{}]",
            ui.bold(&label),
            lanes.join(", "),
            opt_dur(bucket.oldest_age_seconds, "?"),
            ids.join(", "),
            if bucket.sample_truncated == Some(true) {
                "…"
            } else {
                ""
            }
        );
        if !bucket.sample_items.is_empty() {
            let bits: Vec<String> = bucket
                .sample_items
                .iter()
                .take(3)
                .filter_map(|item| {
                    let id = item.operation_id?;
                    let ep = (key.starts_with("current_")
                        && item.epoch_relation.as_deref() == Some("past"))
                    .then(|| item.epoch.map(|e| format!("ep={e} ")))
                    .flatten()
                    .unwrap_or_default();
                    let detail = if item.category_history.len() > 1 {
                        format!("{ep}{}", item.category_history.join(" -> "))
                    } else {
                        match (item.last_http_status, item.last_error_category.as_deref()) {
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
        if let Some(path) = bucket.recovery_path.as_deref() {
            let _ = writeln!(out, "    path: {}", ui.dim(path));
        }
    }
    if let Some(note) = view.note.as_deref() {
        let _ = writeln!(out, "{}", ui.dim(note));
    }
}
