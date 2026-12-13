use super::common::{render_origin_delivery, short_chars};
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
    if let Some(status) = row.status {
        let _ = write!(out, " · HTTP {status}");
    }
    let failures = row.failures.unwrap_or(0);
    if failures > 0 {
        let _ = write!(out, " · failures={}", ui.warn(&failures.to_string()));
    }
    if let Some(cat) = row.failure_category.as_deref() {
        let _ = write!(out, " ({})", ui.err(cat));
    }
    let cadence = row.cadence_reason.as_deref();
    if row.is_retired() {
        let _ = write!(out, " · {}", ui.dim("polling retired (14d 404)"));
    } else if row.is_settlement_closed() {
        let _ = write!(out, " · {}", ui.dim("settlement window closed"));
    } else if let Some(next_at) = row.polling_next_at() {
        let note = if cadence == Some("historical_missing_binding") {
            row.decay_cadence_seconds.filter(|&c| c > 0).map_or_else(
                || " (decay-eligible)".to_owned(),
                |c| format!(" (decay-eligible {})", Ui::format_duration(c)),
            )
        } else if let Some((streak, required)) = row.reconfirming_404() {
            format!(" ({})", format_confirming_404_label(streak, required))
        } else {
            String::new()
        };
        if next_at > ui.now_unix {
            let _ = write!(out, " · next {}{note}", ui.format_ts(next_at));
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
    let truncated = if view.reads_truncated == Some(true) {
        " (truncated)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "{} {}{truncated}",
        ui.bold("Recorded reads:"),
        view.reads.len()
    );
    if let Some(delivery) = &view.origin_delivery {
        render_origin_delivery(out, delivery, ui);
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
            && row.state.as_deref() != Some("in_flight")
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
    let effective_ts = |r: &&ReadRowView| -> Option<i64> { r.polling_next_at() };
    let any_due_now = bg
        .iter()
        .filter_map(effective_ts)
        .any(|ts| ts > 0 && ts <= ui.now_unix);
    let earliest_next = bg
        .iter()
        .filter_map(effective_ts)
        .filter(|&ts| ts > ui.now_unix)
        .min();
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
    if any_due_now {
        let _ = write!(out, " · next due now");
    } else if let Some(ts) = earliest_next {
        let _ = write!(out, " · next {}", ui.format_ts(ts));
    } else if retired_404 == bg.len() {
        let _ = write!(out, " · polling retired");
    } else if retired_404 + closed_settlement == bg.len() {
        let _ = write!(out, " · polling inactive");
    }
    let _ = writeln!(out, ")");
    for row in bg
        .iter()
        .copied()
        .filter(|r| r.failures.unwrap_or(0) > 0 && r.status != Some(404))
        .take(3)
    {
        render_read_row(out, row, ui);
    }
    let _ = writeln!(
        out,
        "  {}",
        ui.dim(&format!(
            "Re-run with --all to list all {} background operation reads.",
            bg.len()
        ))
    );
}
