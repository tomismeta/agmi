use super::common::{
    fmt_opt_bool, format_linked_retries, format_operational_disposition, format_route_short,
    format_timing_diagnostics, linked_answer_retry_clause, op_hash, opt_dur, opt_u64,
};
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
        (Some(p), Some(w)) => format!("winner:{w} (observed: unverified by {p})"),
        (Some(p), None) => format!("observed: unverified by {p}"),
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
    if let Some(linked) = format_linked_retries(&view.linked_retries) {
        let _ = writeln!(out, "  Retries:   linked_retries=[{linked}]");
    }
    if let Some(timings) = format_timing_diagnostics(
        view.capture_to_dispatch_seconds,
        view.dispatch_to_queue_seconds,
        view.dispatch_to_confirm_seconds,
    ) {
        let _ = writeln!(out, "  Timings:   {timings}");
    }
    if let Some(reason) = view.active_restriction_reason.as_deref() {
        let until = view
            .active_restriction_not_before
            .map_or_else(String::new, |ts| {
                format!(" (not before {})", ui.format_ts(ts))
            });
        let _ = writeln!(out, "  Wait:      {reason}{until}");
    }
    if !view.risk_admissions.is_empty() {
        let _ = writeln!(
            out,
            "  Risk admissions: {} (retained history)",
            view.risk_admissions.len()
        );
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
                    if obs_r.starts_with("observed: ") {
                        let _ = write!(out, " · route={req_r} ({obs_r})");
                    } else {
                        let _ = write!(out, " · route={req_r} -> {obs_r}");
                    }
                } else {
                    let _ = write!(out, " · route={req_r}");
                }
            } else if obs_r != "-" {
                let _ = write!(out, " · {obs_r}");
            }
            if let Some(v) = &slot.rubric_verdict {
                let rf = |b: Option<bool>| if b == Some(false) { "(rule_fail)" } else { "" };
                let _ = write!(
                    out,
                    " · rubric=A:{}{}/B:{}{} (local Select)",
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
        if view.binding_scoped == Some(true) {
            let _ = writeln!(
                out,
                "  Ledger state remains unchanged (binding-scoped acknowledgement; automatically resurfaces if retirement clears; ledger_mutated=false, replay_authorized=false)."
            );
        } else {
            let _ = writeln!(
                out,
                "  Ledger state remains 'unknown' (ledger_mutated=false, replay_authorized=false)."
            );
        }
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

pub(super) fn render_resolve(out: &mut String, data: &Value, ui: &Ui) {
    let text = |key: &str| data[key].as_str().unwrap_or("unknown");
    let _ = writeln!(
        out,
        "Resolve {}: {} · resolved={} · no replay authorized",
        op_hash(data["operation_id"].as_i64()),
        text("state"),
        fmt_opt_bool(data["resolved"].as_bool())
    );
    if data["target_request_attempted"] == true {
        out.push_str("Target request: attempted\n");
    } else {
        let _ = writeln!(out, "Target request: skipped ({})", text("skip_reason"));
    }
    let _ = writeln!(
        out,
        "Evidence: {} · finality={} · network requests reset={}",
        text("evidence"),
        text("finality"),
        fmt_opt_bool(data["network_requests_reset"].as_bool())
    );
    let _ = write!(
        out,
        "Active restriction: {}",
        data["active_restriction"]
            .as_str()
            .unwrap_or("none recorded")
    );
    if let Some(at) = data["retry_at"].as_i64() {
        let _ = write!(out, " · retry eligible {}", ui.format_ts(at));
    }
    out.push('\n');
}

pub(super) fn render_recovery_triage(out: &mut String, data: &Value, ui: &Ui) {
    let view: RecoveryTriageView = views::from_value(data);
    if view.journal_initialized == Some(false) {
        out.push_str("Uncertainty triage: journal not initialized; no retained evidence to assess. No replay authorized.\n");
        return;
    }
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
    if view.filters.hide_retired == Some(true) {
        filters.push("hide_retired=true (samples hidden; totals unchanged)".to_owned());
    }
    let filter_part = if filters.is_empty() {
        String::new()
    } else {
        format!(" · filters=[{}]", filters.join(", "))
    };
    let in_flight = view
        .in_flight_count
        .or_else(|| view.buckets.get("live_dispatching").and_then(|b| b.count))
        .unwrap_or(0);
    let in_flight_part = if in_flight > 0 {
        format!(" · in_flight={in_flight}")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{} reviewable={reviewable} · retained={retained}{in_flight_part} · total_unresolved={total}{ep_part}{filter_part} {}",
        ui.bold("Uncertainty triage:"),
        ui.dim("(read-only · replay_authorized=false)")
    );
    if let Some(summary) = &view.uncertainty_summary {
        let _ = writeln!(
            out,
            "Tracked: {} = {} unresolved remote effects + {} unresolved model attempts + {} confirmed awaiting checkpoint finality",
            opt_u64(summary.total_tracked, "unknown"),
            opt_u64(summary.unresolved_effects, "unknown"),
            opt_u64(summary.unresolved_model_attempts, "unknown"),
            opt_u64(summary.awaiting_checkpoint_finality, "unknown")
        );
    }
    if total == 0 {
        if view.total_unresolved.is_none() {
            out.push_str("  Tracked operation count unavailable.\n");
        } else if view.filters.lane.is_some()
            || view.filters.epoch.is_some()
            || view.filters.unacknowledged == Some(true)
        {
            out.push_str(
                "  No tracked operations match these filters; other records may remain.\n",
            );
        } else {
            out.push_str("  No unresolved operations retained.\n");
        }
        return;
    }
    if reviewable == 0 {
        out.push_str(
            "  No reviewable work in this view. Retain the evidence; no acknowledgement needed.\n",
        );
    } else {
        out.push_str("  Investigation: reviewable + retained partition these records independently of disposition. Reviewable does not necessarily mean blocked.\n");
    }
    if let Some(disp) = view
        .operational_disposition
        .as_ref()
        .and_then(format_operational_disposition)
    {
        let _ = writeln!(out, "  {} {disp}", ui.bold("Disposition:"));
    }
    if view.active_background_bound_count.is_some() || view.retired_bound_count.is_some() {
        let active_bg = view.active_background_bound_count.unwrap_or(0);
        let retired_bg = view.retired_bound_count.unwrap_or(0);
        let retired_ack = view.retired_acknowledged_count.unwrap_or(0);
        let ack_part = if retired_ack > 0 {
            format!(" ({retired_ack} binding-acked)")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  {} active_background={active_bg} · retired_404={retired_bg}{ack_part} {}",
            ui.bold("Bound polling breakdown:"),
            ui.dim("(eligible follow-ups incl. checkpoint receipts, not active reads; retired jobs perform 0 automatic polls)")
        );
    }
    if let Some(clause) = linked_answer_retry_clause(
        view.linked_answer_retry_mode.as_deref(),
        view.linked_answer_retry_enabled,
    ) {
        let _ = writeln!(out, "  {} {clause}", ui.bold("Policy note:"));
    }
    for (key, base_label) in [
        ("live_dispatching", "In-flight · dispatching (active write)"),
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
        let retired_404 = bucket.missing_job_retired_count.unwrap_or(0);
        let active_bound = bucket
            .active_bound_count
            .unwrap_or_else(|| count.saturating_sub(retired_404));
        let all_retired_bound = matches!(key, "current_bound" | "historical_bound")
            && ((retired_404 > 0 && active_bound == 0)
                || (bucket.automatic_eligible == Some(false)
                    && !bucket.sample_items.is_empty()
                    && bucket.sample_items.iter().all(|item| {
                        item.polling_retired == Some(true)
                            || item.polling_status.as_deref() == Some("retired")
                    })));
        let mixed_retired_bound = matches!(key, "current_bound" | "historical_bound")
            && retired_404 > 0
            && active_bound > 0;
        let label = match (key, past) {
            ("current_unbound", p) if p > 0 && p == count => {
                "Past-epoch · unbound (retry-eligible or unassessed; no safe auto-reconcile)"
                    .to_owned()
            }
            ("current_unbound", p) if p > 0 => {
                format!("Current & past-epoch · unbound ({p} past-epoch; no safe auto-reconcile)")
            }
            ("current_bound", p) if all_retired_bound && p > 0 && p == count => {
                "Past-epoch · bound (polling retired: 14d 404; 0 automatic polls; on-demand resolve available)"
                    .to_owned()
            }
            ("current_bound", p) if all_retired_bound && p > 0 => {
                format!(
                    "Current & past-epoch · bound ({p} past-epoch; polling retired: 14d 404; 0 automatic polls; on-demand resolve available)"
                )
            }
            ("current_bound", _) if all_retired_bound => {
                "Current · bound (polling retired: 14d 404; 0 automatic polls; on-demand resolve available)"
                    .to_owned()
            }
            ("current_bound", p) if mixed_retired_bound && p > 0 && p == count => {
                format!(
                    "Past-epoch · bound ({active_bound} poll-eligible, {retired_404} retired (14d 404))"
                )
            }
            ("current_bound", p) if mixed_retired_bound && p > 0 => {
                format!(
                    "Current & past-epoch · bound ({p} past-epoch; {active_bound} poll-eligible, {retired_404} retired (14d 404))"
                )
            }
            ("current_bound", _) if mixed_retired_bound => {
                format!(
                    "Current · bound ({active_bound} poll-eligible, {retired_404} retired (14d 404))"
                )
            }
            ("current_bound", p) if p > 0 && p == count => {
                "Past-epoch · bound (reconcilable)".to_owned()
            }
            ("current_bound", p) if p > 0 => {
                format!("Current & past-epoch · bound ({p} past-epoch; reconcilable)")
            }
            ("historical_bound", _)
                if all_retired_bound && bucket.active_bound_count.is_some() =>
            {
                "Historical · bound (retained · polling retired: 14d 404; 0 automatic polls; on-demand resolve available)"
                    .to_owned()
            }
            ("historical_bound", _) if mixed_retired_bound => {
                format!(
                    "Historical · bound (retained · {active_bound} poll-eligible, {retired_404} retired (14d 404))"
                )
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
        let retired = if retired_404 > 0 {
            if all_retired_bound && key == "historical_bound" && bucket.active_bound_count.is_none()
            {
                format!(
                    " · retired_404={retired_404} · polling retired (14d 404; 0 automatic polls; on-demand resolve available)"
                )
            } else {
                format!(" · retired_404={retired_404}")
            }
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  - {} count={count} ({}) · oldest={}{retired} · ids=[{}]",
            ui.bold(&label),
            lanes.join(", "),
            opt_dur(bucket.oldest_age_seconds, "?"),
            ids.join(", ")
        );
        let omitted = count.saturating_sub(ids.len() as u64);
        if omitted > 0 || bucket.sample_truncated == Some(true) {
            let _ = writeln!(
                out,
                "    Sample: {} shown · {omitted} IDs omitted; totals unchanged.",
                ids.len()
            );
        }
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
                    let mut parts = Vec::new();
                    if let Some(n) = item.corrupt_evidence_count.filter(|n| *n > 0) {
                        parts.push(format!("{n} corrupt evidence records"));
                    }
                    let base = if item.category_history.len() > 1 {
                        let formatted: Vec<String> = item
                            .category_history
                            .iter()
                            .map(|entry| format_history_entry(entry))
                            .collect();
                        if item.observations_ordered == Some(false) {
                            Some(format!("{ep}unordered: {}", formatted.join("; ")))
                        } else {
                            Some(format!("{ep}{}", formatted.join(" -> ")))
                        }
                    } else if let Some(err) = item.last_error_category.as_deref() {
                        match item.last_http_status {
                            Some(s)
                                if err == "invalid_json"
                                    && super::reads::http_status_error_class(s).is_some() =>
                            {
                                let status_cls =
                                    super::reads::http_status_error_class(s).expect("checked");
                                Some(format!("{ep}HTTP {s} · {status_cls} (body: invalid_json)"))
                            }
                            Some(s) => Some(format!("{ep}HTTP {s} · {err}")),
                            None => Some(format!("{ep}{err}")),
                        }
                    } else if let Some(outcome) = item.last_outcome_reason.as_deref() {
                        match item.last_http_status {
                            Some(s) => Some(format!("{ep}HTTP {s} · outcome={outcome}")),
                            None => Some(format!("{ep}outcome={outcome}")),
                        }
                    } else {
                        match item.last_http_status {
                            Some(s) => Some(format!("{ep}HTTP {s}")),
                            None if !ep.is_empty() => Some(ep.trim_end().to_owned()),
                            None => None,
                        }
                    };
                    if let Some(base) = base {
                        parts.push(base);
                    }
                    if item.polling_retired == Some(true)
                        || item.polling_status.as_deref() == Some("retired")
                    {
                        if item.retired_acknowledged == Some(true) {
                            parts.push("polling retired (14d 404; binding-acked)".to_owned());
                        } else {
                            parts.push("polling retired (14d 404)".to_owned());
                        }
                    }
                    if let Some(parent) = item.retry_of {
                        parts.push(format!("retry_of=#{parent}"));
                    }
                    if !item.linked_retry_ids.is_empty() {
                        let ids_str: Vec<String> = item
                            .linked_retry_ids
                            .iter()
                            .map(|rid| format!("#{rid}"))
                            .collect();
                        let state_suffix = item
                            .linked_retry_state
                            .as_deref()
                            .map_or_else(String::new, |st| format!(" ({st})"));
                        parts.push(format!(
                            "linked_retries=[{}]{state_suffix}",
                            ids_str.join(", ")
                        ));
                    }
                    (!parts.is_empty()).then(|| format!("#{id} ({})", parts.join(" · ")))
                })
                .collect();
            if !bits.is_empty() {
                let _ = writeln!(out, "    diagnostics: {}", bits.join(", "));
            }
            if bucket.sample_items.len() > 3 {
                let _ = writeln!(
                    out,
                    "    {} more sample details in --json.",
                    bucket.sample_items.len() - 3
                );
            }
        }
        if let Some(path) = bucket.recovery_path.as_deref() {
            let _ = writeln!(out, "    path: {}", ui.dim(path));
        }
        match key {
            "live_dispatching" => out.push_str("    Wait for bounded completion; never replay.\n"),
            "current_bound" | "historical_bound" | "awaiting_checkpoint" if !all_retired_bound => {
                out.push_str("    Check `agmi reads --all` for each operation's poll eligibility and deadline. Eligibility is not an active read.\n");
            }
            "current_unbound" => out.push_str("    Inspect privately and preserve the unknown outcome. Check current lane admission separately; do not resubmit.\n"),
            "historical_unbound_acknowledged" => out.push_str("    No capacity released. Use --unacknowledged to omit reviewed history.\n"),
            "settlement_window_closed" => out.push_str("    Confirmation remains on record; checkpoint finality was not verified.\n"),
            _ => {}
        }
    }
    let unack_hist = view
        .buckets
        .get("historical_unbound_unacknowledged")
        .and_then(|b| b.count)
        .unwrap_or(0);
    if unack_hist > 0 {
        let _ = writeln!(
            out,
            "Historical review alone does not require stopping. Live bulk preview: `agmi recover ack --bucket historical_unbound_unacknowledged --dry-run`."
        );
    }
    let retired_total = view.retired_bound_count.unwrap_or(0);
    let retired_acked = view.retired_acknowledged_count.unwrap_or(0);
    if retired_total > 0 {
        let ack_hint = if retired_acked < retired_total {
            ", or preview binding-scoped acknowledgement with `agmi recover ack --bucket retired_404 --dry-run`"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "Hint: hide retired 14d-404 samples with `agmi recover triage --hide-retired`{ack_hint}."
        );
    }
    if unack_hist > 0 || retired_acked < retired_total {
        out.push_str("Bulk preview is safe while running. Triage filters do not carry over: narrow with --lane/--older-than and review each batch of up to 500. Use `agmi recover inspect --operation <id>` for single-operation review.\n");
        out.push_str("After private review, only with authorization and the writer stopped: apply the reviewed bulk selection without --dry-run, or use recover ack --operation <id>. Audit-only local write; outcome, capacity and routing fences unchanged.\n");
    }
    out.push_str("Unknown outcomes never expire by age. Triage and acknowledgement never authorize replay.\n");
}

pub(super) fn render_recovery_rebind(out: &mut String, data: &Value, ui: &Ui) {
    let applied = data["applied"] == true;
    let cls = data["classification"].as_str().unwrap_or("unknown");
    let header = if applied {
        format!(
            "{} {}",
            ui.bold("Authority rebind applied:"),
            ui.status_badge(data["scenario"].as_str().unwrap_or(cls))
        )
    } else {
        format!(
            "{} {} {}",
            ui.bold("Authority rebind preview:"),
            ui.status_badge(cls),
            ui.dim("(preview only; SQLite may create shared memory)")
        )
    };
    let _ = writeln!(out, "{header}");
    if let Some(reason) = data["refuse_reason"].as_str() {
        let detail = data["reason_detail"]
            .as_str()
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        let _ = writeln!(out, "  Refused:   {reason}{detail}");
    }
    if data["journal"]["valid"] == true {
        let db_id = data["journal"]["database_id"].as_str().unwrap_or("?");
        let seq = data["journal"]["dispatch_sequence"].as_i64().unwrap_or(-1);
        let generation = data["generation"]
            .as_i64()
            .or_else(|| data["journal"]["generation"].as_i64())
            .unwrap_or(-1);
        let paused = data["paused"]
            .as_bool()
            .or_else(|| data["journal"]["paused"].as_bool())
            .unwrap_or(false);
        let db_short: String = db_id.chars().take(12).collect();
        let _ = writeln!(
            out,
            "  Journal:   db={db_short} · dispatch_seq={seq} · generation={generation} · paused={paused}",
        );
        let ws = &data["journal"]["work_summary"];
        if ws.is_object() {
            let _ = writeln!(
                out,
                "  Work:      dispatching={} (liveness not assessed) · unresolved_effects={} · unresolved_model={} · preparing={} (loop_active={}) · sealed={} (preserved untouched)",
                ws["raw_dispatching"].as_i64().unwrap_or(0),
                ws["unresolved_effects"].as_i64().unwrap_or(0),
                ws["unresolved_model_attempts"].as_i64().unwrap_or(0),
                ws["active_preparation"].as_i64().unwrap_or(0),
                ws["loop_active"].as_i64().unwrap_or(0),
                ws["sealed_candidates"].as_i64().unwrap_or(0),
            );
        }
    } else if let Some(jreason) = data["journal"]["reason"].as_str() {
        let _ = writeln!(out, "  Journal:   invalid ({jreason})");
    }
    if applied {
        out.push_str(
            "  Account remains paused. Review ownership and health before any authorized resume.\n",
        );
    } else if cls == "use_existing_adopt" {
        out.push_str("  Adoption writes local authority. Externally stop and fence all controllers, timers and supervisors and verify this is the latest consistent journal including WAL before authorizing it.\n");
    } else if data["eligible"] == true {
        out.push_str("  Applying writes local authority. Before authorizing, verify:\n");
        for assumption in data["fencing_assumptions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let _ = writeln!(out, "  - {assumption}");
        }
    } else if let Some(hint) = data["next_hint"].as_str() {
        let _ = writeln!(out, "  {hint}");
    }
    if data["next_actions"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        out.push_str("Next:\n");
    }
}

fn format_history_entry(entry: &str) -> String {
    if let Some((status_str, cat)) = entry.split_once(':')
        && cat == "invalid_json"
        && let Ok(code) = status_str.parse::<u64>()
        && let Some(status_cls) = super::reads::http_status_error_class(code)
    {
        return format!("{code}:{status_cls}(body:invalid_json)");
    }
    entry.to_owned()
}
