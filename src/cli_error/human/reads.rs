use super::common::{
    anchor_ui, format_operational_disposition, render_origin_delivery,
    render_origin_delivery_windows, render_request_activity, short_chars,
};
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{self, ReadRowView, ReadsView};
use serde_json::Value;
use std::fmt::Write as _;

fn format_confirming_404_label(streak: u8, required: u8) -> String {
    if streak == 0 {
        format!("re-confirming 404 {streak}/{required} after restart")
    } else {
        format!("confirming 404 {streak}/{required}")
    }
}

pub(super) fn http_status_error_class(code: u64) -> Option<&'static str> {
    match code {
        300..=399 => Some("redirect_refused"),
        429 => Some("http_429"),
        400..=499 => Some("http_4xx"),
        500..=599 => Some("http_5xx"),
        _ => None,
    }
}

fn format_http_category(status: Option<u64>, category: &str) -> String {
    if category == "invalid_json"
        && let Some(status_cls) = status.and_then(http_status_error_class)
    {
        return format!("{status_cls}; body: invalid_json");
    }
    category.to_owned()
}

fn read_floor_source_label(source: &str) -> Option<&'static str> {
    Some(match source {
        "operation_cadence" => "operation cadence",
        "operation_backoff" => "operation retry floor",
        "reconciliation_service" => "reconciliation service",
        "server_restriction" => "server restriction",
        "read_backoff" => "local backoff",
        "retained_floor" => "retained floor",
        "shared_restriction" => "shared restriction",
        _ => return None,
    })
}

pub(super) fn render_read_row(out: &mut String, row: &ReadRowView, ui: &Ui) {
    let purpose = row.purpose.as_deref().unwrap_or("unknown");
    let op_part = if let Some(id) = row.operation_id {
        format!(" op #{id}")
    } else if let Some(res) = row
        .resource
        .as_deref()
        .filter(|s| !s.is_empty() && *s != purpose)
    {
        format!(" {}", short_chars(res, 12, true))
    } else {
        String::new()
    };
    let _ = write!(
        out,
        "  {}/{purpose}{op_part} · {}",
        row.owner.as_deref().unwrap_or("unknown"),
        ui.status_badge(row.state.as_deref().unwrap_or("unknown"))
    );
    let failures = row.failures.unwrap_or(0);
    let retired_with_separate_transient = row.is_retired()
        && (row.status.is_some_and(|s| s != 404)
            || row
                .failure_category
                .as_deref()
                .is_some_and(|c| c != "not_found"));
    if retired_with_separate_transient {
        let mut latest = Vec::new();
        if let Some(status) = row.status {
            latest.push(format!("HTTP {status}"));
        }
        if let Some(cat) = row.failure_category.as_deref() {
            let display_cat = format_http_category(row.status, cat);
            latest.push(ui.err(&display_cat));
        }
        if !latest.is_empty() {
            let _ = write!(out, " · latest failure: {}", latest.join(" "));
        }
        if failures > 0 {
            let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
        }
    } else if row.is_in_flight() {
        if let Some(status) = row.status {
            let _ = write!(out, " · last_completed: HTTP {status}");
        }
        if failures > 0 {
            let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
        }
        if let Some(cat) = row.failure_category.as_deref() {
            let display_cat = format_http_category(row.status, cat);
            let _ = write!(out, " · last_error={}", ui.err(&display_cat));
        }
    } else {
        if let Some(status) = row.status {
            let _ = write!(out, " · HTTP {status}");
        }
        if failures > 0 {
            let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
        }
        if let Some(cat) = row.failure_category.as_deref() {
            let display_cat = format_http_category(row.status, cat);
            let _ = write!(out, " ({})", ui.err(&display_cat));
        }
    }
    let cadence = row.cadence_reason.as_deref();
    if row.is_in_flight() {
        let started_note = row
            .started_at
            .filter(|&ts| ts > 0)
            .map_or_else(String::new, |ts| {
                format!(" (started {})", ui.format_relative(ts))
            });
        let _ = write!(out, " · {}{started_note}", ui.accent("in flight"));
    } else if row.is_retired() {
        let _ = write!(out, " · {}", ui.dim("polling retired (14d 404)"));
        if row.retirement_basis.as_deref() == Some("14d_404_streak")
            || retired_with_separate_transient
        {
            let mut basis_meta = Vec::new();
            if let Some(c) = row.consecutive_404 {
                basis_meta.push(format!("404_streak={c}"));
            }
            if let Some(age) = row.binding_age_seconds.filter(|&s| s >= 0) {
                basis_meta.push(format!("binding_age={}", Ui::format_duration(age as u64)));
            }
            if basis_meta.is_empty() {
                let _ = write!(out, " · {}", ui.dim("retired: 14d 404 streak"));
            } else {
                let _ = write!(
                    out,
                    " · {}",
                    ui.dim(&format!(
                        "retired: 14d 404 streak ({})",
                        basis_meta.join(", ")
                    ))
                );
            }
        }
    } else if row.is_settlement_closed() {
        let _ = write!(out, " · {}", ui.dim("settlement window closed"));
    } else if let Some(next_at) = row.polling_next_at() {
        let base_note = if cadence == Some("historical_missing_binding") {
            Some(row.decay_cadence_seconds.filter(|&c| c > 0).map_or_else(
                || "decay-eligible".to_owned(),
                |c| format!("decay-eligible {}", Ui::format_duration(c)),
            ))
        } else {
            row.reconfirming_404()
                .map(|(streak, required)| format_confirming_404_label(streak, required))
        };
        let is_future =
            next_at > ui.now_unix || row.effective_due_in_seconds.is_some_and(|secs| secs > 0);
        let floor_note = is_future
            .then(|| {
                if row.confirmed_finality == Some(true)
                    && row.floor_source.as_deref() == Some("operation_cadence")
                {
                    Some("checkpoint poll cadence")
                } else {
                    row.floor_source
                        .as_deref()
                        .and_then(read_floor_source_label)
                }
            })
            .flatten();
        let note = match (base_note, floor_note) {
            (Some(b), Some(f)) => format!(" ({b}) [{f}]"),
            (Some(b), None) => format!(" ({b})"),
            (None, Some(f)) => format!(" ({f})"),
            (None, None) => String::new(),
        };
        if is_future {
            let _ = write!(out, " · next {}{note}", ui.format_ts(next_at));
        } else if purpose == "identity" && row.status == Some(200) && failures == 0 {
            let _ = write!(out, " · eligible on demand{note}");
        } else if next_at > 0 {
            let _ = write!(out, " · due now{note}");
        } else if let Some((streak, required)) = row.reconfirming_404() {
            let _ = write!(out, " · {}", format_confirming_404_label(streak, required));
        }
    } else if let Some((streak, required)) = row.reconfirming_404() {
        let _ = write!(out, " · {}", format_confirming_404_label(streak, required));
    }
    if let Some(last_ok) = row.last_success_at {
        let _ = write!(out, " · last_ok {}", ui.format_relative(last_ok));
    }
    let _ = writeln!(out);
}

pub(super) fn render_reads(out: &mut String, data: &Value, ui: &Ui, show_all: bool) {
    let view: ReadsView = views::from_value(data);
    let ui = &anchor_ui(view.sampled_at, ui);
    let truncated = if view.reads_truncated == Some(true) {
        " (truncated)"
    } else {
        ""
    };
    let sampled = view.sampled_at.map_or_else(String::new, |ts| {
        format!(" · sampled {}", ui.format_datetime(ts))
    });
    let _ = writeln!(
        out,
        "{} {}{truncated}{sampled}",
        ui.bold("Recorded reads:"),
        view.reads.len()
    );
    if let Some(delivery) = &view.origin_delivery {
        render_origin_delivery(out, delivery, ui);
    }
    if let Some(windows) = &view.origin_delivery_windows {
        render_origin_delivery_windows(out, windows, ui);
    }
    if let Some(activity) = &view.request_activity {
        render_request_activity(out, activity, ui);
    }
    if view.request_activity.is_none() {
        let _ = writeln!(out, "Read pressure: unavailable (no recorded telemetry).");
    }
    let _ = writeln!(
        out,
        "Read schedule: advisory idle wakes and historical rechecks; omitted when unavailable or empty. Eligibility is not a dispatch promise."
    );
    if !view.read_schedule.is_empty() {
        let mut idle_parts = Vec::new();
        let mut hist_parts = Vec::new();
        for row in &view.read_schedule {
            let Some(lane) = row.lane.as_deref() else {
                continue;
            };
            let hist = row
                .historical_count
                .filter(|&n| n > 0)
                .map(|n| format!(" historical={n}"))
                .unwrap_or_default();
            if let Some(wake_at) = row.wake_at {
                let paired = if row.paired == Some(true) {
                    " paired"
                } else {
                    ""
                };
                idle_parts.push(format!(
                    "{lane} until {}{paired}{hist}",
                    ui.format_relative(wake_at)
                ));
            } else if let Some(n) = row.historical_count.filter(|&n| n > 0) {
                let next = row
                    .earliest_historical_recheck_at
                    .map(|ts| format!(" next {}", ui.format_relative(ts)))
                    .unwrap_or_default();
                hist_parts.push(format!("{lane} {n} deferred{next}"));
            }
        }
        if !idle_parts.is_empty() {
            let _ = writeln!(
                out,
                "{} {} {}",
                ui.bold("Scheduled idle:"),
                idle_parts.join(" · "),
                ui.dim("(advisory)")
            );
        }
        if !hist_parts.is_empty() {
            let _ = writeln!(
                out,
                "{} {} {}",
                ui.bold("Historical reads:"),
                hist_parts.join(" · "),
                ui.dim("(advisory)")
            );
        }
    }
    if let Some(disp) = view
        .operational_disposition
        .as_ref()
        .and_then(format_operational_disposition)
    {
        let _ = writeln!(
            out,
            "{} {disp} {}",
            ui.bold("Disposition:"),
            ui.dim("(all tracked operations)")
        );
    }
    if view.reads.is_empty() {
        let _ = writeln!(out, "  none recorded");
        return;
    }
    let (mut primary, mut bg) = (Vec::new(), Vec::new());
    for row in &view.reads {
        let proven_bg = row.dependency.as_deref() == Some("background_remote_work")
            && (row.historical == Some(true) || row.confirmed_finality == Some(true))
            && row.nonblocking_for_fresh_work == Some(true)
            && row.operation_id.is_some()
            && row.binding_revision.is_some()
            && !row.is_in_flight()
            && matches!(row.purpose.as_deref(), Some("job" | "receipt"));
        if proven_bg {
            bg.push(row);
        } else {
            primary.push(row);
        }
    }
    if show_all || bg.len() <= 3 {
        for row in &view.reads {
            render_read_row(out, row, ui);
        }
        return;
    }
    for row in primary {
        render_read_row(out, row, ui);
    }
    let jobs = bg
        .iter()
        .filter(|r| r.purpose.as_deref() == Some("job"))
        .count();
    let receipts = bg.len().saturating_sub(jobs);
    let http_404 = bg.iter().filter(|r| r.status == Some(404)).count();
    let retired_404 = bg.iter().filter(|r| r.is_retired()).count();
    let closed_settlement = bg
        .iter()
        .filter(|r| !r.is_retired() && r.is_settlement_closed())
        .count();
    let decayed = bg
        .iter()
        .filter(|r| {
            !r.is_retired()
                && !r.is_settlement_closed()
                && r.cadence_reason.as_deref() == Some("historical_missing_binding")
        })
        .count();
    let reconfirming_restart_404 = bg
        .iter()
        .filter(|r| {
            r.cadence_reason.as_deref() != Some("historical_missing_binding")
                && matches!(r.reconfirming_404(), Some((0, _)))
        })
        .count();
    let confirming_404 = bg
        .iter()
        .filter(|r| {
            r.cadence_reason.as_deref() != Some("historical_missing_binding")
                && matches!(r.reconfirming_404(), Some((s, _)) if s > 0)
        })
        .count();
    let effective_ts = |r: &&ReadRowView| -> Option<(i64, Option<i64>)> {
        Some((r.polling_next_at()?, r.operation_id))
    };
    let due_now_op = bg
        .iter()
        .filter_map(effective_ts)
        .filter(|(ts, _)| *ts > 0 && *ts <= ui.now_unix)
        .min_by_key(|(ts, _)| *ts);
    let earliest_next = bg
        .iter()
        .filter_map(effective_ts)
        .filter(|(ts, _)| *ts > ui.now_unix)
        .min_by_key(|(ts, _)| *ts);
    let worst = |retired: bool| {
        bg.iter()
            .filter(|r| r.is_retired() == retired)
            .filter_map(|r| Some((r.failures?, r.operation_id?)))
            .filter(|(f, _)| *f > 0)
            .max_by_key(|(f, _)| *f)
    };
    let _ = write!(
        out,
        "  {} ({} idle: {jobs} job, {receipts} receipt · {http_404} HTTP 404",
        ui.bold("Background operation reads:"),
        bg.len()
    );
    if retired_404 > 0 {
        let _ = write!(out, " · {retired_404} retired (14d 404)");
    }
    if closed_settlement > 0 {
        let _ = write!(out, " · {closed_settlement} settlement closed");
    }
    if decayed > 0 {
        let _ = write!(out, " · {decayed} decay-eligible");
    }
    if reconfirming_restart_404 > 0 {
        let _ = write!(
            out,
            " · {reconfirming_restart_404} re-confirming 404 after restart"
        );
    }
    if confirming_404 > 0 {
        let _ = write!(out, " · {confirming_404} confirming 404");
    }
    if let Some((f, op)) = worst(false) {
        let _ = write!(out, " · max_failures={f} on op #{op}");
    } else if let Some((f, op)) = worst(true) {
        let _ = write!(out, " · max_failures={f} on op #{op} (retired)");
    }
    if let Some((_, op)) = due_now_op {
        if let Some(op_id) = op {
            let _ = write!(out, " · next due now on op #{op_id}");
        } else {
            let _ = write!(out, " · next due now");
        }
    } else if let Some((ts, op)) = earliest_next {
        if let Some(op_id) = op {
            let _ = write!(out, " · earliest next {} on op #{op_id}", ui.format_ts(ts));
        } else {
            let _ = write!(out, " · earliest next {}", ui.format_ts(ts));
        }
    } else if retired_404 == bg.len() {
        let _ = write!(out, " · polling retired");
    } else if retired_404 + closed_settlement == bg.len() {
        let _ = write!(out, " · polling inactive");
    }
    let _ = writeln!(out, ")");
    let mut shown = 0;
    for row in bg
        .iter()
        .copied()
        .filter(|r| r.failures.unwrap_or(0) > 0 && r.status != Some(404))
        .take(3)
    {
        render_read_row(out, row, ui);
        shown += 1;
    }
    let _ = writeln!(
        out,
        "  {}",
        ui.dim(&format!(
            "{shown} sample rows shown · {} omitted. Re-run with --all to list all {} background operation reads.",
            bg.len() - shown, bg.len()
        ))
    );
}
