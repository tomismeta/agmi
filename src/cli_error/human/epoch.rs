use super::common::{
    fmt_opt_bool, fmt_opt_u64, format_naturalness_flags, op_hash, opt_u64, short_chars,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    self, AgentsView, EpochUsageView, EpochView, LogRowView, OperationsListView, RouteView,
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
    let view: EpochView = views::from_value(data);
    let _ = writeln!(
        out,
        "{} work={} close={} {}",
        ui.bold("Epoch evidence:"),
        fmt_opt_u64(view.work_epoch),
        fmt_opt_u64(view.close_epoch),
        ui.dim("(selected local page)")
    );
    let s = &view.summary;
    let _ = writeln!(
        out,
        "Answers: graded={} passed={} failed={} expired={} pending_as_of_close={} unknown={}",
        fmt_opt_u64(s.graded),
        fmt_opt_u64(s.passed),
        fmt_opt_u64(s.failed),
        fmt_opt_u64(s.expired),
        fmt_opt_u64(s.pending_as_of_close),
        fmt_opt_u64(s.unknown_answer_outcomes)
    );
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
            let _ = write!(
                out,
                "  {:<6} {:<6} epoch={:<6} local={} · settlement={}",
                op_hash(row.operation_id),
                kind,
                opt_u64(row.work_epoch, "-"),
                ui.status_badge(local_effect),
                ui.status_badge(settlement)
            );
            if kind == "answer" {
                let _ = write!(
                    out,
                    " · mode={}",
                    if row.answerloop.is_some() {
                        "answerloop"
                    } else {
                        "single-shot"
                    }
                );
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
                let headroom = al.deadline_headroom_seconds.map_or_else(String::new, |h| {
                    let sign = if h >= 0 { '+' } else { '-' };
                    format!(
                        " · headroom_est={sign}{}",
                        Ui::format_duration(h.unsigned_abs())
                    )
                });
                let grade = al
                    .winner_local_select_grade
                    .map_or_else(String::new, |g| format!(" · local_select={g}/3 (not jury)"));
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
                                    m.to_owned()
                                } else if let Some(w) = o.winner_model.as_deref() {
                                    format!("winner:{w}")
                                } else if let Some(p) = o.provider.as_deref() {
                                    format!("{p}(model=unreported)")
                                } else {
                                    "unreported".to_owned()
                                }
                            });
                            match (req, obs) {
                                (Some(r), Some(o)) => Some(format!("{stage}=req({r})/obs({o})")),
                                (Some(r), None) => Some(format!("{stage}=req({r})")),
                                (None, Some(o)) => Some(format!("{stage}=obs({o})")),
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
                            format!(
                                "#{} {} {}{d}",
                                sl.slot_index.unwrap_or(-1),
                                sl.stage.as_deref().unwrap_or("?"),
                                sl.outcome.as_deref().unwrap_or("?")
                            )
                        })
                        .collect();
                    let _ = writeln!(out, "    slots: {}", parts.join(" · "));
                }
                if let Some(u) = al.usage.as_ref().and_then(format_usage_fields) {
                    let _ = writeln!(out, "    usage: {u}");
                }
            } else if let Some(u) = row.usage.as_ref().and_then(format_usage_fields) {
                let _ = writeln!(out, "    usage: {u}");
            }
        }
    }
    if let Some(next_before) = view.next_before {
        let _ = writeln!(out, "Next page: --before {next_before}");
    }
    if view.close_epoch.is_none() && view.work_epoch.is_some() {
        let _ = writeln!(
            out,
            "Hint: re-run with --close-epoch <published-close> --refresh to check public close-report settlement."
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
    let _ = writeln!(out, "{} {}", ui.bold("Operations:"), view.operations.len());
    if view.operations.is_empty() {
        let _ = writeln!(out, "  no operations matched");
        return;
    }
    for op in &view.operations {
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
            flags.push(format!("wait={reason}"));
        }
        if let Some(rec) = op.reconciliation.status.as_deref().filter(|s| *s != "none") {
            flags.push(format!("reconcile={rec}"));
        }
        let _ = write!(
            out,
            "  {:<6} {:<6} epoch={:<6} {} · updated {updated}",
            op_hash(op.operation_id),
            op.kind.as_deref().unwrap_or("unknown"),
            opt_u64(op.epoch, "-"),
            ui.status_badge(op.state.as_deref().unwrap_or("unknown"))
        );
        if !flags.is_empty() {
            let _ = write!(out, " · [{}]", flags.join(", "));
        }
        if let Some(lint) = op.naturalness.as_ref().and_then(format_naturalness_flags) {
            let _ = write!(out, " · {}", ui.warn(&format!("lint=[{lint}]")));
        }
        let _ = writeln!(out);
    }
    if let Some(next_before) = view.next_before {
        let _ = writeln!(
            out,
            "Next page: rerun with --before {next_before} (preserving any --config/--kind/--state/--epoch/--since/--unacknowledged/--limit filters)"
        );
    }
}

pub(super) fn render_logs(out: &mut String, data: &Value, ui: &Ui) {
    let events: Vec<LogRowView> = views::from_array_value(data);
    if events.is_empty() {
        let _ = writeln!(out, "No sanitized events recorded.");
        return;
    }
    for row in &events {
        let ts = row
            .at
            .map_or_else(|| "unknown".to_owned(), |t| ui.format_datetime(t));
        let event = row.event.as_deref().unwrap_or("unknown");
        let kind = row.kind.as_deref().unwrap_or("-");
        if let Some(op_id) = row.operation_id {
            let _ = writeln!(out, "{}  {kind:<6}  #{op_id:<6}  {event}", ui.dim(&ts));
        } else {
            let _ = writeln!(out, "{}  {kind:<6}  {event}", ui.dim(&ts));
        }
    }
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
