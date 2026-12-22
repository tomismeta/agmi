use super::common::{
    fmt_opt_bool, fmt_opt_u64, format_answerloop_observability, format_linked_retries,
    format_naturalness_flags, format_quality_telemetry, format_timeout_attribution,
    format_timing_diagnostics, op_hash, opt_u64, short_chars,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    self, AgentsView, EpochUsageView, EpochView, LogRowView, OperationsListView, RecentEpochsView,
    RouteView,
};
use agmi::capability::LaneId;
use serde_json::Value;
use std::fmt::Write as _;

fn accumulate_opt(dst: &mut Option<u64>, src: Option<u64>) {
    if let Some(v) = src {
        *dst = Some(dst.unwrap_or(0).saturating_add(v));
    }
}

fn format_usage_fields(u: &EpochUsageView) -> Option<String> {
    let mut parts: Vec<String> = [
        (u.input_tokens, "in"),
        (u.output_tokens, "out"),
        (u.cache_read_tokens, "cache_read"),
        (u.cache_write_tokens, "cache_write"),
        (u.reasoning_tokens, "reasoning"),
    ]
    .into_iter()
    .filter_map(|(val, label)| val.map(|n| format!("{label}={n}")))
    .collect();
    if parts.is_empty() {
        return None;
    }
    match (u.reported_calls, u.executed_calls) {
        (Some(rep), Some(exec)) => parts.push(format!("reported_calls={rep}/{exec}")),
        (Some(rep), None) => parts.push(format!("reported_calls={rep}")),
        _ => {}
    }
    Some(parts.join(" · "))
}

pub(super) fn render_epoch(out: &mut String, data: &Value, ui: &Ui) {
    if data.get("recent").and_then(Value::as_bool) == Some(true) {
        let recent: RecentEpochsView = views::from_value(data);
        let _ = writeln!(
            out,
            "{} {}/{} local work epoch(s) {}",
            ui.bold("Recent local epochs:"),
            fmt_opt_u64(recent.returned_epochs),
            fmt_opt_u64(recent.requested_epochs),
            ui.dim("(local journal page per epoch; no close-epoch guessing)")
        );
        if recent.epochs.is_empty() {
            let _ = writeln!(out, "  no local work epochs recorded yet.");
        } else {
            for ep in &recent.epochs {
                let s = &ep.summary;
                let rows = ep.rows.len();
                let answers = s.answer_rows.unwrap_or(0);
                let dispatched = s.dispatched_answer_rows.unwrap_or(answers);
                let unsent = s.unsent_answer_rows.unwrap_or(0);
                let cov = s
                    .usage_summary
                    .as_ref()
                    .and_then(|u| u.coverage.as_deref())
                    .unwrap_or("none");
                let mut line = format!(
                    "  work={:<6} page_rows={rows:<3} answers={answers} (dispatched={dispatched}, unsent={unsent}) · usage_coverage={cov}",
                    fmt_opt_u64(ep.work_epoch)
                );
                if s.graded.is_some() || s.passed.is_some() || s.failed.is_some() {
                    let _ = write!(
                        line,
                        " · graded={} (passed={}, failed={})",
                        fmt_opt_u64(s.graded),
                        fmt_opt_u64(s.passed),
                        fmt_opt_u64(s.failed)
                    );
                }
                if ep.truncated == Some(true) || ep.next_before.is_some() {
                    if let (Some(epoch), Some(nb)) = (ep.work_epoch, ep.next_before) {
                        let _ = write!(
                            line,
                            " · truncated · next: agmi epoch --work-epoch {epoch} --before {nb}"
                        );
                        if let Some(limit) = recent.per_epoch_limit {
                            let _ = write!(line, " --limit {limit}");
                        }
                        if recent.private == Some(true) {
                            line.push_str(" --private");
                        }
                    } else {
                        let _ = write!(line, " · truncated");
                    }
                }
                if !s.observability_highlights.is_empty() {
                    let _ = write!(
                        line,
                        " · highlights=[{}]",
                        s.observability_highlights.join(", ")
                    );
                }
                let _ = writeln!(out, "{line}");
            }
        }
        let _ = writeln!(
            out,
            "Keep the same account selector. Absence remains unknown; `agmi epoch --work-epoch <E> --refresh` probes up to 4 closes (public network reads + private report-cache writes)."
        );
        return;
    }
    let view: EpochView = views::from_value(data);
    let _ = writeln!(
        out,
        "{} work={} close_report={} {}",
        ui.bold("Epoch evidence:"),
        fmt_opt_u64(view.work_epoch),
        fmt_opt_u64(view.close_epoch),
        ui.dim("(local journal page for selected epoch)")
    );
    let s = &view.summary;
    let _ = write!(
        out,
        "Answers: graded={} passed={} failed={} expired={} pending_as_of_close={} unknown_outcomes={} (attempt-scoped, not unique challenges or the unresolved ledger count in `agmi recover triage`)",
        fmt_opt_u64(s.graded),
        fmt_opt_u64(s.passed),
        fmt_opt_u64(s.failed),
        fmt_opt_u64(s.expired),
        fmt_opt_u64(s.pending_as_of_close),
        fmt_opt_u64(s.unknown_answer_outcomes)
    );
    if s.unsent_answer_rows.is_some_and(|n| n > 0) {
        let _ = write!(
            out,
            " (dispatched={}, unsent={}, dispatched_unknown={})",
            fmt_opt_u64(s.dispatched_answer_rows),
            fmt_opt_u64(s.unsent_answer_rows),
            fmt_opt_u64(s.dispatched_unknown_answer_outcomes),
        );
    }
    let _ = writeln!(out);
    if s.unknown_answer_outcomes.is_some_and(|n| n > 0)
        && s.challenge_observed_answered == Some(true)
    {
        let _ = writeln!(
            out,
            "  {} local challenge observation reports answered=true for this epoch (challenge observation only; separate from settlement or journal outcomes).",
            ui.dim("Note:")
        );
    }
    if let Some(qt) = s
        .quality_telemetry
        .as_ref()
        .and_then(format_quality_telemetry)
    {
        let _ = writeln!(out, "Quality telemetry (local): {qt}");
    }
    if !s.observability_highlights.is_empty() {
        let _ = writeln!(
            out,
            "Observability (local, non-gating): {}",
            s.observability_highlights.join(", ")
        );
    }
    let reward = &view.account_close_reward;
    let _ = write!(
        out,
        "Account close reward: {}",
        reward.status.as_deref().unwrap_or("unknown")
    );
    if let Some(amount) = reward.amount.as_deref() {
        let _ = write!(
            out,
            " {amount} (node-reported; ledger not independently verified)"
        );
    }
    let _ = writeln!(out);

    if let Some(us) = &s.usage_summary {
        let exec = us.executed_calls.unwrap_or(0);
        let rep = us.reported_calls.unwrap_or(0);
        let cov = us.coverage.as_deref().unwrap_or("unavailable");
        if rep > 0 {
            let totals = EpochUsageView {
                input_tokens: us.input_tokens,
                output_tokens: us.output_tokens,
                cache_read_tokens: us.cache_read_tokens,
                cache_write_tokens: us.cache_write_tokens,
                reasoning_tokens: us.reasoning_tokens,
                reported_calls: us.reported_calls,
                executed_calls: us.executed_calls,
            };
            if let Some(line) = format_usage_fields(&totals) {
                if cov == "complete" {
                    let _ = writeln!(out, "Tokens (reported): {line}");
                } else {
                    let missing = us
                        .missing_usage_calls
                        .unwrap_or_else(|| exec.saturating_sub(rep));
                    let _ = writeln!(
                        out,
                        "Tokens (reported): {line} (coverage={cov}; missing_usage_calls={missing})"
                    );
                }
            }
        } else if exec > 0 {
            let _ = writeln!(
                out,
                "Tokens (reported): unavailable (0/{exec} executed calls reported)"
            );
        }
    } else {
        let mut page_rep = 0u64;
        let mut totals = EpochUsageView::default();
        for row in &view.rows {
            let Some(u) = row
                .answerloop
                .as_ref()
                .and_then(|al| al.usage.as_ref())
                .or(row.usage.as_ref())
            else {
                continue;
            };
            page_rep = page_rep.saturating_add(u.reported_calls.unwrap_or(1));
            accumulate_opt(&mut totals.input_tokens, u.input_tokens);
            accumulate_opt(&mut totals.output_tokens, u.output_tokens);
            accumulate_opt(&mut totals.cache_read_tokens, u.cache_read_tokens);
            accumulate_opt(&mut totals.cache_write_tokens, u.cache_write_tokens);
            accumulate_opt(&mut totals.reasoning_tokens, u.reasoning_tokens);
        }
        if page_rep > 0 {
            totals.reported_calls = Some(page_rep);
            if let Some(line) = format_usage_fields(&totals) {
                let _ = writeln!(out, "Tokens (reported): {line}");
            }
        }
    }
    if let Some(du) = s
        .discarded_usage
        .as_ref()
        .filter(|d| d.discarded_attempts.unwrap_or(0) > 0)
    {
        let attempts = du.discarded_attempts.unwrap_or(0);
        let reasons: Vec<String> = du
            .by_supersession_reason
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let reason_str = if reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", reasons.join(", "))
        };
        let du_usage = EpochUsageView {
            input_tokens: du.input_tokens,
            output_tokens: du.output_tokens,
            cache_read_tokens: du.cache_read_tokens,
            cache_write_tokens: du.cache_write_tokens,
            reasoning_tokens: du.reasoning_tokens,
            reported_calls: du.reported_calls,
            executed_calls: du.executed_calls,
        };
        let cov = du.coverage.as_deref().unwrap_or("unavailable");
        if du.attempts_with_usage.unwrap_or(0) > 0
            && let Some(line) = format_usage_fields(&du_usage)
        {
            let _ = writeln!(
                out,
                "Discarded unsent work (page): {attempts} attempt(s){reason_str} · reported usage: {line} (coverage={cov})"
            );
        } else {
            let _ = writeln!(
                out,
                "Discarded unsent work (page): {attempts} attempt(s){reason_str} · reported usage unavailable"
            );
        }
    }
    if let Some(disc) = &view.close_discovery {
        let status = disc.status.as_deref().unwrap_or("unknown");
        let probed: Vec<String> = disc
            .probed_close_epochs
            .iter()
            .map(ToString::to_string)
            .collect();
        let matched: Vec<String> = disc
            .matched_close_epochs
            .iter()
            .map(ToString::to_string)
            .collect();
        let _ = writeln!(
            out,
            "Close discovery: {status} (probed=[{}], matched=[{}])",
            probed.join(", "),
            matched.join(", ")
        );
    }
    if let Some(complete) = view.refresh_ok {
        let _ = writeln!(
            out,
            "Refresh: {}",
            if complete {
                ui.ok("complete")
            } else {
                ui.warn("incomplete; inspect --json source errors")
            }
        );
    }
    if view
        .delivery
        .as_ref()
        .is_some_and(|d| d.alternate_used == Some(true))
    {
        let _ = writeln!(out, "Delivery: alternate official mirror");
    }
    let mut has_unsettled_local_final = false;
    if view.rows.is_empty() {
        let msg = if view.work_epoch.is_none() && view.close_epoch.is_none() {
            "Rows: no local work epochs recorded yet."
        } else {
            "Rows: none recorded for this page."
        };
        let _ = writeln!(out, "{msg}");
    } else {
        let _ = writeln!(out, "Rows ({}):", view.rows.len());
        for row in &view.rows {
            let kind = row.kind.as_deref().unwrap_or("unknown");
            let local_effect = row.local_effect.as_deref().unwrap_or("unknown");
            let settlement = row.settlement.status.as_deref().unwrap_or("unknown");
            if local_effect == "final" && settlement == "unknown" {
                has_unsettled_local_final = true;
            }
            let local_badge = if local_effect == "confirmed" {
                format!(
                    "{} {}",
                    ui.status_badge(local_effect),
                    ui.dim("(receipt confirmed; checkpoint not recorded)")
                )
            } else {
                ui.status_badge(local_effect)
            };
            let _ = write!(
                out,
                "  {:<6} {:<6} epoch={:<6} local={local_badge} · settlement={}",
                op_hash(row.operation_id),
                kind,
                opt_u64(row.work_epoch, "-"),
                ui.status_badge(settlement)
            );
            if kind == "answer" {
                let mode_label = match row.mode.as_deref() {
                    Some("answerloop_reused") => match row.reused_from_operation_id {
                        Some(origin) => format!("answerloop (reused from #{origin})"),
                        None => "answerloop (reused)".to_owned(),
                    },
                    Some("answerloop") => "answerloop".to_owned(),
                    Some("single-shot") => {
                        if row.payload_reused == Some(true)
                            && let Some(origin) = row.reused_from_operation_id
                        {
                            format!("single-shot (reused from #{origin})")
                        } else {
                            "single-shot".to_owned()
                        }
                    }
                    Some(other) => other.to_owned(),
                    None => {
                        if row.answerloop.is_some() {
                            "answerloop".to_owned()
                        } else {
                            "single-shot".to_owned()
                        }
                    }
                };
                let _ = write!(out, " · mode={mode_label}");
            }
            if let Some(sub_reason) = row.supersession_reason.as_deref() {
                let _ = write!(out, " · reason={sub_reason}");
            }
            if let Some(retry_of) = row.retry_of {
                let _ = write!(out, " · retry_of=#{retry_of}");
            }
            if let Some(linked) = format_linked_retries(&row.linked_retries) {
                let _ = write!(out, " · linked retries: {linked}");
            }
            if let Some(attested) = row.mining.attested {
                let _ = write!(out, " · attested={attested}");
            }
            if let Some(txid) = row.private.txid.as_deref() {
                let _ = write!(out, " · tx={}", short_chars(txid, 14, true));
            }
            if let Some(flags) = row.naturalness.as_ref().and_then(format_naturalness_flags) {
                let _ = write!(out, " · {}", ui.warn(&format!("lint=[{flags}]")));
            }
            let _ = writeln!(out);
            if let Some(timings) = format_timing_diagnostics(
                row.capture_to_dispatch_seconds,
                row.dispatch_to_queue_seconds,
                row.dispatch_to_confirm_seconds,
            ) {
                let _ = writeln!(out, "    timing: {timings}");
            }
            if let Some(reason) = row.active_restriction_reason.as_deref() {
                let until = row
                    .active_restriction_not_before
                    .map_or_else(String::new, |ts| {
                        format!(" (not before {})", ui.format_ts(ts))
                    });
                let _ = writeln!(out, "    wait: {reason}{until}");
            }
            if let Some(timeout_line) = row
                .timeout_attribution
                .as_ref()
                .and_then(format_timeout_attribution)
            {
                let _ = writeln!(out, "    timeout: {timeout_line}");
            }
            if let Some(al) = &row.answerloop {
                let stage_count = |k: &str| al.stages.get(k).copied().unwrap_or(0);
                let stop = al
                    .stop_reason
                    .as_deref()
                    .or(al.status.as_deref())
                    .unwrap_or("unknown");
                let dur = al
                    .duration_seconds
                    .map_or_else(String::new, |s| format!(" · {}", Ui::format_duration(s)));
                let headroom = al
                    .loop_headroom_at_finish_seconds
                    .or(al.deadline_headroom_seconds)
                    .map_or_else(String::new, |h| {
                        let sign = if h >= 0 { '+' } else { '-' };
                        format!(
                            " · loop headroom at finish={sign}{}",
                            Ui::format_duration(h.unsigned_abs())
                        )
                    });
                let grade = al.winner_local_select_grade.map_or_else(String::new, |g| {
                    format!(" · local Select grade={g}/3 (not jury score)")
                });
                let rej: Vec<String> = al
                    .validation_rejections
                    .iter()
                    .map(|(c, v)| format!("{v} {c}"))
                    .collect();
                let rej_str = if rej.is_empty() {
                    String::new()
                } else {
                    format!(" · invalid=[{}]", rej.join(", "))
                };
                let _ = writeln!(
                    out,
                    "    loop: {}/{} slots ({} pitch, {} sharpen, {} select) · stop={stop}{dur}{headroom}{grade}{rej_str}",
                    al.slots_executed.unwrap_or(0),
                    opt_u64(al.max_calls_per_run, "?"),
                    stage_count("pitch"),
                    stage_count("sharpen"),
                    stage_count("select"),
                );
                if let Some(qt) = al
                    .quality_telemetry
                    .as_ref()
                    .and_then(format_quality_telemetry)
                {
                    let _ = writeln!(out, "    quality: {qt}");
                }
                if !al.stage_routes.is_empty() {
                    let route_parts: Vec<String> = ["pitch", "sharpen", "select"]
                        .into_iter()
                        .filter_map(|stage| {
                            let entry = al.stage_routes.get(stage)?;
                            let req = entry.requested.as_ref().and_then(|r| {
                                match (r.harness.as_deref(), r.model.as_deref()) {
                                    (Some(h), Some(m)) => Some(format!("{h}:{m}")),
                                    (None, Some(m)) => Some(m.to_owned()),
                                    (Some(h), None) => Some(h.to_owned()),
                                    (None, None) => None,
                                }
                            });
                            let obs = entry.observed.as_ref().map(|o| {
                                if let Some(m) = o.model.as_deref() {
                                    (true, m.to_owned())
                                } else if let Some(w) = o.winner_model.as_deref() {
                                    let suffix =
                                        o.provider.as_deref().map_or_else(String::new, |p| {
                                            format!(" (observed: unverified by {p})")
                                        });
                                    (true, format!("winner:{w}{suffix}"))
                                } else if let Some(p) = o.provider.as_deref() {
                                    (false, format!("observed: unverified by {p}"))
                                } else {
                                    (false, "observed: unverified".to_owned())
                                }
                            });
                            match (req, obs) {
                                (Some(r), Some((true, served))) => {
                                    Some(format!("{stage}: requested {r} -> served {served}"))
                                }
                                (Some(r), Some((false, unverified))) => {
                                    Some(format!("{stage}: requested {r} ({unverified})"))
                                }
                                (Some(r), None) => Some(format!("{stage}: requested {r}")),
                                (None, Some((true, served))) => {
                                    Some(format!("{stage}: served {served}"))
                                }
                                (None, Some((false, unverified))) => {
                                    Some(format!("{stage}: {unverified}"))
                                }
                                (None, None) => None,
                            }
                        })
                        .collect();
                    if !route_parts.is_empty() {
                        let _ = writeln!(out, "    routes: {}", route_parts.join(" · "));
                    }
                }
                if !al.slots.is_empty() {
                    let parts: Vec<String> = al
                        .slots
                        .iter()
                        .map(|sl| {
                            let d = sl.duration_seconds.map_or_else(String::new, |s| {
                                format!(" {}", Ui::format_duration(s))
                            });
                            let mut meta = Vec::new();
                            if let Some(reason) = &sl.reason_code {
                                meta.push(reason.to_owned());
                            }
                            if let Some(ta) = sl
                                .timeout_attribution
                                .as_ref()
                                .and_then(format_timeout_attribution)
                            {
                                meta.push(format!("timeout={ta}"));
                            }
                            if let Some(chars) = sl.rationale_chars {
                                if let Some(limit) = sl.rationale_limit {
                                    meta.push(format!("rationale={chars}/{limit} chars"));
                                } else {
                                    meta.push(format!("rationale={chars} chars"));
                                }
                            }
                            let meta_str = if meta.is_empty() {
                                String::new()
                            } else {
                                format!(" [{}]", meta.join("; "))
                            };
                            format!(
                                "#{} {} {}{d}{meta_str}",
                                sl.slot_index.unwrap_or(-1),
                                sl.stage.as_deref().unwrap_or("?"),
                                sl.outcome.as_deref().unwrap_or("?")
                            )
                        })
                        .collect();
                    let _ = writeln!(out, "    slots: {}", parts.join(" · "));
                }
                if let Some(obs_line) = al
                    .observability
                    .as_ref()
                    .and_then(format_answerloop_observability)
                {
                    let _ = writeln!(out, "    observability: {obs_line}");
                }
                if let Some(u) = al.usage.as_ref().and_then(format_usage_fields) {
                    if let Some(cov) = al.usage_coverage.as_deref().filter(|c| *c != "complete") {
                        let _ = writeln!(out, "    usage: {u} (coverage={cov})");
                    } else {
                        let _ = writeln!(out, "    usage: {u}");
                    }
                } else if al.usage_coverage.as_deref() == Some("unavailable") {
                    let _ = writeln!(
                        out,
                        "    usage: unavailable (0/{} executed calls reported)",
                        al.slots_executed.unwrap_or(0)
                    );
                }
            } else if let Some(u) = row.usage.as_ref().and_then(format_usage_fields) {
                let _ = writeln!(out, "    usage: {u}");
            } else if row.usage_coverage.as_deref() == Some("unavailable") {
                let _ = writeln!(out, "    usage: unavailable (0/1 executed calls reported)");
            }
        }
    }
    if let Some(next_before) = view.next_before {
        let _ = writeln!(out, "Next page: --before {next_before}");
    }
    if view.close_epoch.is_none() && view.work_epoch.is_some() {
        let _ = writeln!(
            out,
            "Hint: `agmi epoch --refresh` discovers up to 4 published closes (public network reads + private report-cache writes); use --close-epoch <published-close> to select one. `agmi epoch --recent N` lists local work epochs."
        );
    }
    if has_unsettled_local_final {
        let _ = writeln!(out, "Local finality does not establish public settlement.");
    }
    let _ = writeln!(
        out,
        "Absence remains unknown; reports never authorize replay."
    );
}

pub(super) fn render_operations_list(out: &mut String, data: &Value, ui: &Ui) {
    let view: OperationsListView = views::from_value(data);
    let mut counts = std::collections::BTreeMap::new();
    for op in &view.operations {
        let state = op.state.as_deref().unwrap_or("unknown");
        *counts.entry(state).or_insert(0) += 1;
    }
    let _ = write!(out, "{} {}", ui.bold("Operations:"), view.operations.len());
    for (state, count) in counts {
        let _ = write!(out, " · {state}={count}");
    }
    out.push_str("\nMatching operation rows only. `agmi recover triage` partitions the full tracked ledger, including retained and model records.\n");
    if view.operations.is_empty() {
        let _ = writeln!(out, "  no operations matched");
        return;
    }
    let mut has_lint = false;
    let mut has_ids = false;
    for op in &view.operations {
        has_ids |= op.has_job_id == Some(true) || op.has_txid == Some(true);
        let updated = op
            .updated_at
            .map_or_else(|| "unknown".to_owned(), |ts| ui.format_ts(ts));
        let mut flags = Vec::new();
        for (present, tag) in [
            (op.has_job_id, "job"),
            (op.has_txid, "tx"),
            (op.acknowledged, "acked"),
        ] {
            if present == Some(true) {
                flags.push(tag.to_owned());
            }
        }
        if let Some(retry_of) = op.retry_of {
            flags.push(format!("retry_of=#{retry_of}"));
        }
        if let Some(reason) = op.wait.reason.as_deref() {
            flags.push(
                if reason == "operation_backoff" && op.state.as_deref() == Some("confirmed") {
                    "checkpoint poll cadence (operation_backoff)".to_owned()
                } else {
                    format!("wait={reason}")
                },
            );
        }
        let rec_reason = op
            .reconciliation
            .cadence_reason
            .as_deref()
            .filter(|s| !matches!(*s, "ordinary_reconciliation" | "none"))
            .or_else(|| {
                op.reconciliation
                    .reason
                    .as_deref()
                    .filter(|s| !matches!(*s, "none" | "terminal_evidence"))
            })
            .or_else(|| op.reconciliation.status.as_deref().filter(|s| *s != "none"));
        if let Some(rec) = rec_reason {
            flags.push(format!("reconcile={rec}"));
        }
        let state_raw = op.state.as_deref().unwrap_or("unknown");
        let state_badge = if state_raw == "confirmed" {
            format!(
                "{} {}",
                ui.status_badge(state_raw),
                ui.dim("(receipt confirmed; checkpoint not recorded)")
            )
        } else {
            ui.status_badge(state_raw)
        };
        let _ = write!(
            out,
            "  {:<6} {:<6} epoch={:<6} {state_badge} · updated {updated}",
            op_hash(op.operation_id),
            op.kind.as_deref().unwrap_or("unknown"),
            opt_u64(op.epoch, "-"),
        );
        if !flags.is_empty() {
            let _ = write!(out, " · [{}]", flags.join(", "));
        }
        if let Some(lint) = op.naturalness.as_ref().and_then(format_naturalness_flags) {
            has_lint = true;
            let _ = write!(out, " · {}", ui.warn(&format!("lint=[{lint}]")));
        }
        let _ = writeln!(out);
    }
    if let Some(next_before) = view.next_before {
        let _ = writeln!(
            out,
            "Next page: rerun with --before {next_before} (preserving any --config/--kind/--state/--outstanding/--epoch/--since/--unacknowledged/--limit filters)"
        );
    }
    if has_ids {
        out.push_str("job/tx: recorded identifiers, not settlement.\n");
    }
    if has_lint {
        out.push_str("Lint (non-gating; not a rejection or jury score): crammed = all required words in one sentence; triplet = one-word sentence triplet; overlap = history trigram overlap.\n");
    }
}

pub(super) fn render_logs(out: &mut String, data: &Value, ui: &Ui, reverse: bool) {
    let mut events: Vec<LogRowView> = views::from_array_value(data);
    if events.is_empty() {
        let _ = writeln!(out, "No sanitized events recorded.");
        let _ = writeln!(
            out,
            "{}",
            ui.dim("Transition events only; use `agmi reads --all` for per-read backoff/404 status and `agmi status` (or `agmi status --verbose` if compacted) for rolling network windows.")
        );
        return;
    }
    // `Store::events()` fetches the newest `limit` rows in DESC order; print chronologically
    // (oldest-first) by default to match `--follow` and `journalctl`, unless `--reverse` is set.
    if !reverse {
        events.reverse();
    }
    for row in &events {
        let ts = row
            .at
            .map_or_else(|| "unknown".to_owned(), |t| ui.format_datetime(t));
        let raw_event = row.event.as_deref().unwrap_or("unknown");
        let event = if raw_event == "bound_job_poll_outcome_unknown" {
            "bound_job_poll_outcome_unknown (bound job poll uncertain)"
        } else {
            raw_event
        };
        let kind = row.kind.as_deref().unwrap_or("-");
        let mut details = Vec::new();
        if let Some(parent) = row.retry_of {
            if row.payload_reused == Some(true) {
                details.push(format!("retry_of=#{parent} (reused)"));
            } else {
                details.push(format!("retry_of=#{parent}"));
            }
        }
        if let Some(stage) = row.stage.as_deref() {
            details.push(format!("stage={stage}"));
        }
        match (
            row.http_status,
            row.failure_class.as_deref(),
            row.body_failure.as_deref(),
        ) {
            (Some(status), Some(class), Some(body)) => {
                details.push(format!("HTTP {status} ({class}; body: {body})"))
            }
            (Some(status), Some(class), None) => details.push(format!("HTTP {status} ({class})")),
            (Some(status), None, Some(body)) => {
                details.push(format!("HTTP {status} (body: {body})"))
            }
            (Some(status), None, None) => details.push(format!("HTTP {status}")),
            (None, Some(class), Some(body)) => {
                details.push(format!("failure={class} (body: {body})"))
            }
            (None, Some(class), None) => details.push(format!("failure={class}")),
            (None, None, Some(body)) => details.push(format!("body_failure={body}")),
            (None, None, None) => {}
        }
        match (
            row.retry_decision.as_deref(),
            row.retry_reason.as_deref(),
            row.supersession_reason.as_deref(),
        ) {
            (Some(dec), Some(reason), Some(sub)) => {
                details.push(format!("retry={dec} ({reason}: {sub})"))
            }
            (Some(dec), Some(reason), None) => details.push(format!("retry={dec} ({reason})")),
            (Some(dec), None, Some(sub)) => details.push(format!("retry={dec} ({sub})")),
            (Some(dec), None, None) => details.push(format!("retry={dec}")),
            (None, Some(reason), Some(sub)) => details.push(format!("reason={reason} ({sub})")),
            (None, Some(reason), None) => details.push(format!("reason={reason}")),
            (None, None, Some(sub)) => details.push(format!("supersession={sub}")),
            (None, None, None) => {}
        }
        let suffix = if details.is_empty() {
            String::new()
        } else {
            format!(" · {}", details.join(" · "))
        };
        if let Some(op_id) = row.operation_id {
            let _ = writeln!(
                out,
                "{}  {kind:<6}  #{op_id:<6}  {event}{suffix}",
                ui.dim(&ts)
            );
        } else {
            let _ = writeln!(out, "{}  {kind:<6}  {event}{suffix}", ui.dim(&ts));
        }
    }
    let _ = writeln!(
        out,
        "{}",
        ui.dim("Transition events only; use `agmi reads --all` for per-read backoff/404 status and `agmi status` (or `agmi status --verbose` if compacted) for rolling network windows.")
    );
}

pub(super) fn render_agents(out: &mut String, data: &Value, ui: &Ui) {
    let view: AgentsView = views::from_value(data);
    let _ = writeln!(
        out,
        "{} state={} · runtime_application={}",
        ui.bold("Configured agent routes:"),
        view.configuration_state.as_deref().unwrap_or("unknown"),
        view.runtime_application.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(
        out,
        "Compare saved effective_revision (`agmi config check`) with fresh effective_runtime.revision (`agmi status`); a match does not prove per-call application."
    );
    let fmt_route_line = |r: &RouteView| {
        format!(
            "{}:{} (reasoning={})",
            r.harness.as_deref().unwrap_or("unknown"),
            r.model.as_deref().unwrap_or("default"),
            r.reasoning.as_deref().unwrap_or("-")
        )
    };
    for lane in LaneId::NAMES {
        if let Some(route) = view.routes.get(lane) {
            let _ = writeln!(out, "  - {lane:<6} {}", fmt_route_line(route));
        } else {
            let _ = writeln!(out, "  - {lane:<6} {}", ui.dim("model-free / unconfigured"));
        }
    }
    if let Some(al) = &view.answer_loop {
        let _ = writeln!(
            out,
            "  AnswerLoop: enabled={} pitches={} max_sharpen_rounds={}",
            fmt_opt_bool(al.enabled),
            fmt_opt_u64(al.pitch_count),
            fmt_opt_u64(al.max_sharpen_rounds)
        );
        for stage in ["pitch", "sharpen", "select"] {
            if let Some(route) = al.stage_routes.get(stage) {
                let _ = writeln!(out, "    · {stage:<7} {}", fmt_route_line(route));
            }
        }
    }
    if let Some(note) = view.note.as_deref() {
        let _ = writeln!(out, "{}", ui.dim(note));
    }
}
