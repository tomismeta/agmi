use super::{render_wait, sanitized_step};
use crate::cli_error::render_argv;
use crate::cli_error::ui::Ui;
use crate::cli_error::views::{
    ActivityRestrictionCounts, ActivityWindowTotalsView, AnswerLoopObservabilityView,
    AnswerLoopStripView, ComponentView, DiagnosticView, InterventionView, LinkedRetryView,
    NaturalnessView, OperationalDispositionView, OriginDeliveryView, OriginDeliveryWindowsView,
    OriginLatencyHistogramView, OriginWindowSummaryView, QualityTelemetryView, ReadinessView,
    ReleaseAdvisoryView, RequestActivityView, RouteView, TimeoutAttributionView,
};
use agmi::capability::LaneId;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt::Write as _;

pub(super) const RETIREMENT_BASIS: &str = "binding age ≥14d; 404 streak 2/2, capped";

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

fn axis(data: &Value, name: &str) -> &'static str {
    match (name, data[name]["state"].as_str()) {
        ("admission", Some("not_applicable")) => "inactive",
        ("admission", Some("fenced" | "closed")) => "fenced",
        ("admission", _) if data[name]["allowed"] == false => "fenced",
        ("admission", Some("not_fenced" | "open")) if data[name]["allowed"] == true => "not fenced",
        ("admission", _) if data[name]["allowed"] == true => "allowed",
        ("continuation", Some("ready")) => "ready",
        ("continuation", Some("waiting_automatically")) => "automatic",
        ("continuation", Some("needs_operator")) => "needs review",
        ("continuation", Some("intentionally_inactive")) => "inactive",
        _ => "unknown",
    }
}

pub(super) fn identity_label(data: &Value) -> Option<&str> {
    let hosted = data["hosted_identity"]["status"]
        .as_str()
        .or_else(|| data["participation"]["hosted_identity"].as_str());
    match data["components"]["api"]["identity"]["credential_validity"].as_str() {
        Some("unknown") => Some(match hosted {
            Some(
                status @ ("unavailable" | "invalid_response" | "legacy_unknown" | "unobserved"),
            ) => status,
            _ => "unknown",
        }),
        Some(validity) => Some(validity),
        None => hosted,
    }
}

pub(super) fn render_operator(out: &mut String, data: &Value, ui: &Ui) {
    let decision = &data["operator_decision"];
    let iv = &data["intervention"];
    let action = match decision["action"].as_str() {
        Some("act") => ui.err("ACT"),
        Some("review") => ui.warn("REVIEW"),
        Some("wait") => ui.accent("WAIT"),
        Some("none") => ui.ok("CLEAR"),
        Some("monitor") => ui.warn("MONITOR"),
        _ if iv["status"] == "operator_required" => ui.err("ACT"),
        _ if iv["status"] == "undetermined" => ui.warn("REVIEW"),
        _ => ui.warn("MONITOR"),
    };
    let scope = str_or(&decision["scope"], str_or(&iv["owner"], "unknown"));
    let reason = str_or(
        &decision["reason"],
        str_or(&iv["reason"], "evidence unavailable"),
    );
    let epoch = &data["current_epoch"];
    let _ = write!(
        out,
        "Decision: {action} · {scope} · {reason}{} · epoch {}",
        if reason == "continuing_owner_unverified" {
            " (continuous controller not confirmed)"
        } else {
            ""
        },
        fmt_opt_u64(epoch["epoch"].as_u64())
    );
    if let Some(answered) = epoch["answered"].as_bool() {
        let freshness = match epoch["evidence_fresh"].as_bool() {
            Some(true) => "fresh",
            Some(false) => "stale",
            None => "freshness unknown",
        };
        let _ = write!(out, " (observed answered={answered}, {freshness})");
    }
    out.push('\n');
    let summary = !data["work"].is_object() && data["participation"]["lanes"].is_object();
    let lanes = if summary {
        &data["participation"]["lanes"]
    } else {
        &data["work"]
    };
    let ctrl = data
        .get("controller")
        .filter(|v| v.is_object())
        .unwrap_or(&iv["controller"]);
    let process = str_or(&ctrl["state"], "unverified");
    let identity = identity_label(data).unwrap_or("unknown");
    let _ = write!(out, "Process: {process}");
    if process == "unknown" {
        out.push_str(" (no verified process evidence)");
    }
    if let Some(owner) = ctrl["owner"].as_str() {
        let mode = str_or(&ctrl["run_mode"], "mode unknown");
        if owner != "unknown" || mode != "unknown" {
            let _ = write!(out, " ({owner}, {mode})");
        }
    }
    let _ = write!(out, " · identity={identity}");
    let account = &data["components"]["api"]["identity"];
    if let Some(availability) = account["read_availability"].as_str() {
        out.push_str(" (on demand");
        if let Some(age) = account["credential_age_seconds"].as_u64() {
            let _ = write!(out, ", checked {} ago", Ui::format_duration(age));
        }
        let _ = write!(out, "; API read availability={availability})");
    } else if account["state"] == "unknown" {
        out.push_str(" (account; API read check stale/unknown)");
    }
    for name in ["admission", "continuation"] {
        let _ = write!(out, " · {name}=");
        if LaneId::NAMES.contains(&scope) {
            out.push_str(axis(&lanes[scope], name));
        } else {
            for (index, lane) in LaneId::NAMES.into_iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{lane}:{}", axis(&lanes[lane], name));
            }
        }
    }
    out.push('\n');
    let _ = write!(out, "{}", ui.bold("Next:"));
    let steps = &data["next_actions"];
    let reviewable = data["risk"]["operational_disposition"]["blocker"]
        .as_u64()
        .or_else(|| {
            data["historical_reconciliation"]["operational_disposition"]["blocker"].as_u64()
        })
        .or_else(|| data["operational_disposition"]["blocker"].as_u64())
        .unwrap_or(0);
    if decision["action"] == "none"
        && (reviewable > 0
            || data["attention_required"] == true
            || data["warnings"].as_array().is_some_and(|w| !w.is_empty()))
    {
        out.push_str(" no immediate controller action; historical review remains (");
        if reviewable > 0 {
            let _ = write!(out, "{reviewable} reviewable; ");
        }
        out.push_str("never replay).\n");
        render_action_list(out, steps, Some(ui), true);
    } else if steps.as_array().is_some_and(|steps| !steps.is_empty()) {
        out.push('\n');
        render_action_list(out, steps, Some(ui), true);
    } else {
        match decision["action"].as_str() {
            Some("none") => out.push_str(" no intervention now.\n"),
            Some("wait") => {
                if let Some(at) = decision["next_at"].as_i64().filter(|at| *at > ui.now_unix) {
                    let _ = write!(out, " {scope} eligible {}", ui.format_ts(at));
                } else if data["participation"]["wait_kind"] == "active_in_flight" {
                    out.push_str(" Upstream request in flight; await bounded response");
                } else {
                    out.push_str(" await fresh local evidence");
                }
                out.push_str("; escalate on controller loss or missed progress. Do not replay.\n");
            }
            Some("monitor") => out.push_str(" inspect recorded reads and ownership; escalate on rejection or missed progress.\n"),
            _ => out.push_str(" inspect full local evidence with --verbose. Do not replay.\n"),
        }
    }
    if let Some(required) = data["operator_action_required"].as_bool() {
        let note = if required {
            " (operator required or undetermined; see decision above)"
        } else {
            " (see decision above)"
        };
        let _ = writeln!(out, "Legacy operator_action_required={required}{note}.");
    }
    if data["presentation"]["truncated"] == true {
        out.push_str(
            "Compact view: some detail fields omitted. Pass --verbose for the full report.\n",
        );
    }
    if data["request_activity"].is_null()
        && data["presentation"]["omitted_sections"]
            .as_array()
            .is_some_and(|sections| {
                sections
                    .iter()
                    .any(|s| s == "request_activity" || s == "extended_details")
            })
    {
        out.push_str("Read pressure: omitted; inspect `agmi reads`.\n");
    }
    if lanes["judge"]["same_assignment_unknown"] == true {
        out.push_str("Judge: same assignment outcome unknown; never replay.");
        let admission = &lanes["judge"]["admission"];
        if admission["allowed"] == true && admission["state"] == "not_fenced" {
            out.push_str(" This attempt does not fence other assignments.");
        }
        out.push('\n');
    }
    if reason == "lane_unresolved_capacity" || reason == "account_uncertainty" {
        let _ = writeln!(out, "{scope}: admission fenced by unresolved work.");
    }
    let answer = &lanes["answer"];
    let lineage = &answer["retry_lineage"];
    if let Some(prior) = lineage["prior_operation_id"].as_i64() {
        let _ = write!(
            out,
            "Answer: #{prior} {}",
            str_or(&lineage["prior_state"], "unknown")
        );
        if let Some(id) = lineage["operation_id"].as_i64() {
            let _ = write!(
                out,
                " → linked #{id} {}",
                str_or(&lineage["state"], "unknown")
            );
        }
        if lineage["reason"] == "answer_already_accepted" {
            out.push_str(" · accepted; no further linked retries, earlier uncertainty retained");
        }
        out.push('\n');
    }
    let run = if summary {
        &data["answerloop"]
    } else {
        &answer["answerloop"]
    };
    let confirmed = |v: &Value| matches!(v.as_str(), Some("confirmed" | "final"));
    if epoch["answered"] == false
        && epoch["evidence_fresh"] == true
        && (confirmed(&lineage["state"])
            || (answer["model"]["scope"] == "current_work" && confirmed(&answer["model"]["state"]))
            || (run["epoch"].is_u64()
                && run["epoch"] == epoch["epoch"]
                && (confirmed(&run["operation_state"]) || confirmed(&run["linked_retry_state"]))))
    {
        out.push_str("Disagreement: fresh challenge says answered=false despite a confirmed receipt. Preserve both observations; never replay.\n");
    }
    if let Some(flags) = answer["lint"].as_array() {
        let tags: Vec<_> = flags
            .iter()
            .filter_map(|flag| match flag.as_str()? {
                "one_word_sentence_triplet" => Some("triplet"),
                "crammed_all_words_single_sentence" => Some("crammed"),
                "high_history_overlap" => Some("overlap"),
                _ => None,
            })
            .collect();
        if !tags.is_empty() {
            let _ = writeln!(
                out,
                "Answer {} lint=[{}] (non-gating advisory): {}not a rejection or jury score.",
                op_hash(answer["lint_operation_id"].as_i64()),
                tags.join(","),
                if tags == ["crammed"] {
                    "all required words occur in one sentence; "
                } else {
                    ""
                }
            );
        }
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

pub(super) fn format_quality_telemetry(qt: &QualityTelemetryView) -> Option<String> {
    if qt.select_tie_count.is_none() && qt.invalid_slot_count.is_none() && qt.lint_tags.is_empty() {
        return None;
    }
    let ties = qt.select_tie_count.unwrap_or(0);
    let invalid = qt.invalid_slot_count.unwrap_or(0);
    let lint = if qt.lint_tags.is_empty() {
        "none".to_owned()
    } else {
        qt.lint_tags.join(",")
    };
    let mut text = format!("ties={ties}, invalid_slots={invalid}, lint={lint}");
    if let Some(count) = qt.unknown_artifact_count.filter(|&n| n > 0) {
        let _ = write!(text, ", unknown_artifacts={count}");
    }
    Some(text)
}

pub(super) fn format_timing_diagnostics(
    capture_to_dispatch: Option<i64>,
    dispatch_to_queue: Option<i64>,
    dispatch_to_confirm: Option<i64>,
) -> Option<String> {
    let mut parts = Vec::new();
    for (val, label) in [
        (capture_to_dispatch, "capture->dispatch"),
        (dispatch_to_queue, "dispatch->queue"),
        (dispatch_to_confirm, "dispatch->confirm"),
    ] {
        if let Some(secs) = val.filter(|&s| s >= 0) {
            parts.push(format!("{label} {}", Ui::format_duration(secs as u64)));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

pub(super) fn format_operational_disposition(disp: &OperationalDispositionView) -> Option<String> {
    let total = disp.total?;
    let in_flight = fmt_opt_u64(disp.in_flight);
    let blocker = fmt_opt_u64(disp.blocker);
    let auto_wait = fmt_opt_u64(disp.auto_wait);
    let retained_risk = fmt_opt_u64(disp.retained_risk);
    let unassessed = disp.unassessed.unwrap_or(0);
    if unassessed > 0 {
        Some(format!(
            "dispatch_in_flight={in_flight} · review_or_blocking={blocker} · auto_wait={auto_wait} · retained_risk={retained_risk} · unassessed={unassessed} (total={total})"
        ))
    } else {
        Some(format!(
            "dispatch_in_flight={in_flight} · review_or_blocking={blocker} · auto_wait={auto_wait} · retained_risk={retained_risk} (total={total})"
        ))
    }
}

pub(super) fn format_timeout_attribution(attr: &TimeoutAttributionView) -> Option<String> {
    let limit = attr.controlling_limit.as_deref()?;
    let via = match (attr.adapter.as_deref(), attr.stage.as_deref()) {
        (Some(a), Some(s)) => format!(" via {a}/{s}"),
        (Some(a), None) => format!(" via {a}"),
        (None, Some(s)) => format!(" ({s})"),
        (None, None) => String::new(),
    };
    Some(format!("{limit}{via}"))
}

pub(super) fn format_answerloop_observability(obs: &AnswerLoopObservabilityView) -> Option<String> {
    if obs.highlights.is_empty() {
        return None;
    }
    let mut details = Vec::new();
    if obs.highlights.iter().any(|h| h == "slow_slot")
        && let Some(ms) = obs.max_slot_duration_seconds
    {
        details.push(format!(
            "max_slot={} (slow_slot >=90s)",
            Ui::format_duration(ms)
        ));
    }
    if obs.highlights.iter().any(|h| h == "high_output_tokens")
        && let Some(out) = obs.output_tokens
    {
        details.push(format!("output_tokens={out} (high_output_tokens >=6,000)"));
    }
    if obs
        .highlights
        .iter()
        .any(|h| h == "missing_usage_telemetry")
        && let Some(cov) = obs.usage_coverage.as_deref()
    {
        match (obs.reported_calls, obs.executed_calls) {
            (Some(rep), Some(exec)) => details.push(format!("usage_coverage={cov} ({rep}/{exec})")),
            _ => details.push(format!("usage_coverage={cov}")),
        }
    }
    if let Some(dur) = obs.duration_seconds
        && details.is_empty()
    {
        details.push(format!("duration={}", Ui::format_duration(dur)));
    }
    if details.is_empty() {
        Some(obs.highlights.join(", "))
    } else {
        Some(format!(
            "{} ({})",
            obs.highlights.join(", "),
            details.join(", ")
        ))
    }
}

pub(super) fn format_linked_retries(retries: &[LinkedRetryView]) -> Option<String> {
    let items: Vec<String> = retries
        .iter()
        .filter_map(|r| {
            let id = r.operation_id?;
            let mut tags = Vec::new();
            if let Some(state) = r.state.as_deref() {
                tags.push(state);
            }
            if r.payload_reused == Some(true) {
                tags.push("reused");
            }
            if tags.is_empty() {
                Some(format!("#{id}"))
            } else {
                Some(format!("#{id} ({})", tags.join(", ")))
            }
        })
        .collect();
    (!items.is_empty()).then(|| items.join(", "))
}

fn terminal_slot_outcome_label(outcome: &str) -> &str {
    match outcome {
        "identical_to_incumbent" => "identical to incumbent",
        "not_started" => "not started",
        other => other,
    }
}

pub(super) fn render_answerloop_strip(out: &mut String, al: &AnswerLoopStripView, ui: &Ui) {
    let status = al.status.as_deref().unwrap_or("unknown");
    let op_part = match al.operation_state.as_deref() {
        Some(op_state) => format!(
            "{} ({})",
            op_hash(al.operation_id),
            ui.status_badge(op_state)
        ),
        None => op_hash(al.operation_id),
    };
    let executed = al.executed_slots.or(al.slots_executed).unwrap_or(0);
    let planned = opt_u64(al.planned_slots.or(al.max_calls_per_run), "?");
    let _ = write!(
        out,
        "{} op {op_part} · epoch {} · {}",
        ui.bold("AnswerLoop:"),
        opt_u64(al.epoch, "?"),
        ui.status_badge(status),
    );
    if al.stop_reason.is_some()
        && let (Some(term_stage), Some(term_outcome)) = (
            al.terminal_slot_stage.as_deref(),
            al.terminal_slot_outcome.as_deref(),
        )
    {
        let _ = write!(
            out,
            " · {executed}/{planned} executed; last: {term_stage} {}",
            terminal_slot_outcome_label(term_outcome)
        );
        if al.winner_retained == Some(true) {
            out.push_str("; winner retained");
        }
    } else {
        let _ = write!(
            out,
            " · slot {executed}/{planned} ({}) · incumbent={}",
            al.current_stage.as_deref().unwrap_or("pending"),
            if al.has_incumbent == Some(true) {
                "yes"
            } else {
                "no"
            }
        );
    }
    if al.stop_reason.is_none()
        && matches!(status, "active" | "running" | "pending")
        && let Some(deadline) = al.run_deadline_at
    {
        let _ = write!(out, " · deadline {}", ui.format_ts(deadline));
    }
    if let Some(stop) = al.stop_reason.as_deref() {
        let _ = write!(out, " · stop={stop}");
    }
    if let Some(retry_id) = al.linked_retry_operation_id {
        let _ = write!(out, " · linked retry #{retry_id}");
        if let Some(retry_state) = al.linked_retry_state.as_deref() {
            let _ = write!(out, " ({})", ui.status_badge(retry_state));
        }
        if al.linked_retry_payload_reused == Some(true) {
            out.push_str(" [payload reused]");
        }
    }
    if let Some(fault) = al.last_prelaunch_fault.as_deref() {
        let _ = write!(out, " · prelaunch_fault={}", ui.err(fault));
    }
    let _ = writeln!(out);
    if let Some(obs_line) = al
        .observability
        .as_ref()
        .and_then(format_answerloop_observability)
    {
        let _ = writeln!(
            out,
            "  {} {obs_line} {}",
            ui.bold("Observability:"),
            ui.dim("(read-only; non-gating)")
        );
    }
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

fn origin_role_label(role: Option<&str>, index: u64) -> &'static str {
    match role {
        Some("primary") => "primary",
        Some("fallback") => "fallback",
        _ if index == 0 => "primary",
        _ => "fallback",
    }
}

fn origin_endpoint_class_label(class: Option<&str>) -> Option<&'static str> {
    match class {
        Some("read") => Some("read"),
        Some("effect") => Some("effect"),
        _ => None,
    }
}

pub(super) fn render_origin_delivery(out: &mut String, delivery: &OriginDeliveryView, ui: &Ui) {
    if delivery.enabled != Some(true) {
        return;
    }
    let preferred = delivery.preferred_index.unwrap_or(0);
    let failovers = delivery.failover_count.unwrap_or(0);
    let attempting = delivery.logical_requests_attempting_fallback.unwrap_or(0);
    let usable = delivery
        .usable_fallback_completions
        .unwrap_or(0)
        .min(attempting);
    let any_origin_failure = delivery
        .origins
        .iter()
        .any(|ep| ep.last_failure_at.is_some());
    if preferred == 0 && failovers == 0 && attempting == 0 && !any_origin_failure {
        return;
    }
    if preferred > 0 {
        let fallback_count = delivery
            .configured_origins
            .unwrap_or(preferred.saturating_add(1))
            .saturating_sub(1)
            .max(preferred);
        let _ = write!(
            out,
            "{} fallback #{preferred} ({preferred}/{fallback_count}) preferred",
            ui.bold("Network:")
        );
    } else {
        let _ = write!(out, "{} primary (#0) preferred", ui.bold("Network:"));
    }
    if let Some(label) = delivery
        .last_switch_reason
        .as_deref()
        .and_then(origin_switch_reason_label)
    {
        let _ = write!(out, " · {label}");
    }
    if failovers > 0 {
        let _ = write!(out, " · failovers={failovers}");
    }
    if attempting > 0 {
        let pct = (usable as f64 / attempting as f64) * 100.0;
        let _ = write!(out, " · fallback_success={usable}/{attempting} ({pct:.1}%)");
    } else {
        out.push_str(" · fallback_success=unavailable (0 attempts)");
    }
    out.push_str(" logical requests since router start");
    if let Some(ts) = delivery.last_failover_at {
        let _ = write!(out, " · last_failover {}", ui.format_ts(ts));
    }
    if let Some(sw) = delivery.last_switch_at
        && Some(sw) != delivery.last_failover_at
    {
        let _ = write!(out, " · last_switch {}", ui.format_ts(sw));
    }
    let _ = writeln!(out);
    if preferred > 0
        && let Some(until) = delivery.preference_until.filter(|&ts| ts > ui.now_unix)
    {
        let remaining = until.saturating_sub(ui.now_unix) as u64;
        let _ = writeln!(
            out,
            "         automatic primary check on eligible read in {}",
            Ui::format_duration(remaining)
        );
    }
    if !delivery.origins.is_empty() {
        let parts: Vec<String> = delivery
            .origins
            .iter()
            .take(4)
            .filter_map(|ep| {
                let idx = ep.index?;
                let role = origin_role_label(ep.role.as_deref(), idx);
                let mut details = Vec::new();
                if let Some(ok_at) = ep.last_success_at {
                    details.push(format!("ok {}", ui.format_relative(ok_at)));
                }
                if let Some(fail_at) = ep.last_failure_at {
                    let reason = ep
                        .last_failure_reason
                        .as_deref()
                        .and_then(origin_switch_reason_label)
                        .map_or_else(String::new, |r| format!(" {r}"));
                    details.push(format!("fail {}{reason}", ui.format_relative(fail_at)));
                }
                if let Some(cls) = origin_endpoint_class_label(ep.last_endpoint_class.as_deref()) {
                    details.push(cls.to_owned());
                }
                if let Some(count) = ep.usable_completions.filter(|&c| c > 0) {
                    details.push(format!("usable={count}"));
                }
                if details.is_empty() {
                    Some(format!("#{idx} {role}"))
                } else {
                    Some(format!("#{idx} {role} ({})", details.join(", ")))
                }
            })
            .collect();
        if !parts.is_empty() {
            let _ = writeln!(out, "         origins: {}", parts.join(" · "));
        }
    }
}

fn preference_explanation_label(explanation: Option<&str>) -> &'static str {
    match explanation {
        Some("primary_only_configured") => "primary only",
        Some("primary_preferred") => "primary preferred",
        Some("sticky_fallback_active") => "sticky fallback active",
        Some("primary_reprobe_due") => "primary reprobe due",
        Some("primary_probe_in_flight") => "primary probe in flight",
        _ => "unknown",
    }
}

fn format_latency_histogram(hist: &OriginLatencyHistogramView) -> Option<String> {
    let buckets: Vec<String> = [
        (hist.le_250, "<=250ms"),
        (hist.le_1000, "250ms-1s"),
        (hist.le_3000, "1-3s"),
        (hist.le_10000, "3-10s"),
        (hist.gt_10000, ">10s"),
    ]
    .into_iter()
    .filter_map(|(count, label)| count.filter(|&c| c > 0).map(|c| format!("{label}:{c}")))
    .collect();
    (!buckets.is_empty()).then(|| buckets.join(" "))
}

fn format_origin_window_summary(window: &OriginWindowSummaryView) -> Option<String> {
    let parts: Vec<String> = window
        .origins
        .iter()
        .filter(|ep| ep.requests.unwrap_or(0) > 0)
        .take(4)
        .map(|ep| {
            let idx = ep.index.unwrap_or(0);
            let role = origin_role_label(ep.role.as_deref(), idx);
            let req = ep.requests.unwrap_or(0);
            let ok = ep.successes.unwrap_or(0);
            let fail = ep.failures.unwrap_or(0);
            let mut s = format!("#{idx} {role} {ok}/{req} ok");
            if fail > 0 && !ep.failures_by_reason.is_empty() {
                let reasons: Vec<String> = ep
                    .failures_by_reason
                    .iter()
                    .filter(|(_, c)| **c > 0)
                    .map(|(k, c)| format!("{k}={c}"))
                    .collect();
                if !reasons.is_empty() {
                    let _ = write!(s, " [{}]", reasons.join(", "));
                }
            }
            if let Some(lat) = ep
                .latency_ms_histogram
                .as_ref()
                .and_then(format_latency_histogram)
            {
                let _ = write!(s, " ({lat})");
            }
            s
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

pub(super) fn render_origin_delivery_windows(
    out: &mut String,
    windows: &OriginDeliveryWindowsView,
    ui: &Ui,
) {
    if !windows.has_activity() {
        return;
    }
    let pref = preference_explanation_label(windows.preference_explanation.as_deref());
    let mut segments = vec![pref.to_owned()];
    if let Some(w15) = format_origin_window_summary(&windows.window_15m) {
        segments.push(format!("15m: {w15}"));
    } else {
        segments.push("15m: idle".to_owned());
    }
    if let Some(w1h) = format_origin_window_summary(&windows.window_1h) {
        segments.push(format!("1h: {w1h}"));
    }
    let _ = writeln!(
        out,
        "{} per-origin wire attempts (latency includes failures) · {}",
        ui.bold("Network windows:"),
        segments.join(" · ")
    );
}

fn format_activity_window_summary(
    w: &ActivityWindowTotalsView,
    split: Option<&ActivityRestrictionCounts>,
) -> Option<String> {
    let (logical, dispatches, attempts, joined, usable, changed, restricted, deferred) = w.summed();
    if [
        logical, dispatches, attempts, joined, usable, changed, restricted, deferred,
    ] == [0; 8]
    {
        return None;
    }
    let mut text = format!(
        "{logical} logical, {dispatches} dispatches, {attempts} wire attempts, {usable} usable (accepted locally; {changed} changed)"
    );
    if joined > 0 {
        let _ = write!(text, ", {joined} joined");
    }
    if restricted > 0 {
        let _ = write!(text, ", {restricted} restricted");
        if let Some(counts) = split {
            let _ = write!(
                text,
                " (server minima: {}, malformed Retry-After: {}, bare 429: {})",
                counts.server_minimum, counts.malformed_retry_after, counts.bare_429
            );
        }
    }
    if deferred > 0 {
        let _ = write!(text, ", {deferred} deferred");
    }
    Some(text)
}

pub(super) fn render_request_activity(out: &mut String, activity: &RequestActivityView, ui: &Ui) {
    let observed = activity
        .started_at
        .zip(activity.sampled_at)
        .map(|(start, at)| (start, at.saturating_sub(start) as u64));
    let split = activity.restrictions.as_ref();
    for (span, seconds, window, counts) in [
        (
            "15m",
            900,
            &activity.window_15m,
            split.map(|s| &s.window_15m),
        ),
        ("1h", 3600, &activity.window_1h, split.map(|s| &s.window_1h)),
    ] {
        if let Some(text) = format_activity_window_summary(window, counts) {
            let _ = write!(out, "Requests · last {span}");
            if let Some((start, elapsed)) = observed.filter(|&(_, elapsed)| elapsed < seconds) {
                let _ = write!(
                    out,
                    " (partial; {} observed since {})",
                    Ui::format_duration(elapsed),
                    ui.format_datetime(start)
                );
            }
            let _ = writeln!(out, ": {text}");
        }
    }
    if activity.saturated == Some(true) {
        let _ = writeln!(
            out,
            "Warning: request counters saturated (counter overflow, not capacity)."
        );
    }
    render_pressure(out, activity, ui);
}

pub(super) fn render_pressure(out: &mut String, activity: &RequestActivityView, ui: &Ui) {
    let p = &activity.pressure;
    let aggregate = match p.aggregate_open {
        Some(true) => "open (reads slowed by breaker)",
        Some(false) => "closed (normal pacing)",
        None => "unknown",
    };
    let classes = if !p.open_classes.is_empty() {
        p.open_classes.join(", ")
    } else if p.aggregate_open.is_some() {
        "none".to_owned()
    } else {
        "unknown".to_owned()
    };
    let _ = write!(
        out,
        "Read pressure: aggregate {aggregate} · open endpoint classes: {classes} · background {}/{} slots",
        opt_u64(p.background_in_flight, "?"),
        opt_u64(p.background_limit, "?")
    );
    if let Some(running) = p.probe_in_flight {
        out.push_str(if running {
            " · probe in flight"
        } else {
            " · no probe running"
        });
    }
    if let Some(at) = p.next_probe_at {
        let eligible = if at <= ui.now_unix {
            "now".to_owned()
        } else {
            ui.format_ts(at)
        };
        let _ = write!(
            out,
            " · earliest probe eligible {eligible} (requires demand)"
        );
    }
    if let Some(at) = activity.sampled_at {
        let _ = write!(out, " · sampled {}", ui.format_datetime(at));
    }
    out.push('\n');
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
    let availability = if notice.reason.as_deref() == Some("installed_version_newer") {
        "installed newer than latest recorded"
    } else {
        notice.availability.as_deref().unwrap_or("unknown")
    };
    let freshness = notice.freshness.as_deref().unwrap_or("unavailable");
    let _ = write!(out, "Update check: {availability}; cache={freshness}");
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
            Some("; agmi update (changes installation; explicit authorization required)")
        }
        Some("inspect_service") => Some("; inspect service with agmi service status"),
        Some("use_install_owner") => Some("; use installation owner"),
        Some("check") => Some("; agmi update --check (network read + passive user-cache write)"),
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
        .or_else(|| diag.work.lane(lane).intent.effective_mode.as_deref())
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
        "operation_backoff" => "operation retry floor",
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
                | "lane_control_state_missing"
                | "lane_control_continuity"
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
        let _ = write!(out, "Core: {}", ui.status_badge(severity(state)));
        if state != "ok" {
            let _ = write!(out, " ({})", join_reasons(component));
        }
    } else if c.ready == Some(true)
        && c.status.as_deref() == Some("none_required")
        && diag.inspection_gate().is_none()
        && !has_core_issue(&diag.issues)
    {
        let _ = write!(out, "Core: {}", ui.status_badge("clear"));
    } else {
        let _ = write!(out, "Core: ready={}", fmt_opt_bool(c.ready));
    }
    if let Some(reason) = c.reason.as_deref() {
        let _ = writeln!(
            out,
            "; {} ({reason}); owner={} mode={} process={}",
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
    let scoped = work.assignment_only(lane);
    let _ = write!(
        out,
        "- {}: {}; {}; {}",
        ui.bold(lane),
        lane_mode_human(diag, lane),
        ui.status_badge(if scoped {
            "assignment unknown"
        } else {
            work.progress.as_deref().unwrap_or("unknown")
        }),
        if scoped {
            "review this assignment only"
        } else {
            intervention_label(iv.status.as_deref())
        }
    );
    if !scoped && iv.status.as_deref() != Some("none_required") {
        let _ = write!(out, " ({})", intervention_reason(iv));
    }
    if !scoped && let Some(state) = comp.state.as_deref() {
        let _ = write!(out, "; {}", ui.status_badge(severity(state)));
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
        if state == "unknown" {
            out.push_str(" (automatic progress unverified)");
        }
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
    if let Some(oldest) = work.queue_oldest_pending_at {
        let _ = write!(out, "; oldest_pending={}", ui.format_relative(oldest));
    }
    if let Some(prog) = work.last_progress_at {
        let _ = write!(out, "; last_progress={}", ui.format_relative(prog));
    }
    if let Some(sched) = work.observation_schedule.as_ref()
        && sched.state.as_deref() == Some("scheduled_idle")
        && let Some(wake_at) = sched.wake_at
    {
        let paired_note = if sched.paired == Some(true) {
            ", paired"
        } else {
            ""
        };
        let _ = write!(
            out,
            "; scheduled_idle until {} (advisory{paired_note})",
            ui.format_relative(wake_at)
        );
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
                let _ = write!(out, "; polling retired ({RETIREMENT_BASIS})");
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
                let _ = write!(out, "; polling retired ({RETIREMENT_BASIS})");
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
        && iv.reason.as_deref() != Some("uncertain_answer_retry_delay")
        && let Some(lbl) = retry_floor_label(iv)
    {
        let _ = write!(out, "; {lbl}");
    }
    let obs_floor = obs.and_then(|o| o.not_before.zip(o.floor_kind.as_deref()));
    for (at, lbl, kind_key) in [
        (
            iv.server_floor_at,
            "server restriction",
            "server_restriction",
        ),
        (iv.local_retry_at, "local backoff", "local_backoff"),
        (iv.retained_floor_at, "retained floor", "retained_floor"),
        (
            iv.unattributed_shared_floor_at,
            "shared restriction (source unknown)",
            "shared_restriction",
        ),
    ] {
        if let Some(at) = at
            && obs_floor != Some((at, kind_key))
        {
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

pub(super) fn severity(state: &str) -> &str {
    match state {
        "ok" | "healthy" => "clear",
        "warn" => "warning",
        "error" | "failed" => "degraded",
        _ => state,
    }
}

pub(super) fn render_findings(
    out: &mut String,
    issues: &[String],
    warnings: &[String],
    count: Option<u64>,
    ui: &Ui,
) {
    let total = count.unwrap_or(issues.len() as u64);
    let _ = write!(out, "Issues ({total}):");
    if total > issues.len() as u64 {
        let _ = write!(out, " {} shown;", issues.len());
    } else if issues.is_empty() {
        out.push_str(" none");
    }
    for code in issues {
        let _ = write!(out, " {}", ui.err(code));
    }
    out.push('\n');
    for level in 0..3 {
        for code in warnings {
            let priority = match code.as_str() {
                "state_disk_headroom_low" | "origin_policy_reload_pending" => 0,
                "participation_risk_admitted"
                | "acknowledged_historical_uncertainty"
                | "settlement_window_closed"
                | "background_remote_work_retained" => 2,
                _ => 1,
            };
            if priority == level {
                let note = match code.as_str() {
                    "participation_risk_admitted" => {
                        " · fresh work admitted despite retained uncertainty; not replay authority"
                    }
                    "outside_repair_scope" => {
                        " · retained evidence is not eligible for local repair"
                    }
                    "settlement_window_closed" => {
                        " · receipt polling ended; confirmed is not final"
                    }
                    _ => "",
                };
                let _ = writeln!(out, "Warning: {}{note}", ui.warn(code));
            }
        }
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
    if let Some(n) = diag.participation.risk_admissions.filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "Risk admissions: {n} (retained history; not active blockers)."
        );
    }
    let bg = diag.risk.background_remote_work.or_else(|| {
        diag.pending_work_totals
            .as_ref()
            .and_then(|p| p.nonblocking_background)
    });
    super::health::render_uncertainty(
        out,
        diag.risk
            .uncertainty_summary
            .as_ref()
            .or(diag.uncertainty_summary.as_ref()),
        effects,
        models,
        bg,
        diag.pending_work_totals
            .as_ref()
            .and_then(|p| p.settlement_window_closed),
        diag.risk
            .operational_disposition
            .as_ref()
            .or(diag.operational_disposition.as_ref()),
    );
    if let Some(pt) = &diag.pending_work_totals
        && let Some(total) = pt.total.filter(|&t| t > 0)
        && (pt.blocker.is_some_and(|b| b > 0) || pt.current.is_some_and(|c| c > 0))
    {
        let retired_suffix = pt
            .historical_retired_404
            .filter(|&r| r > 0)
            .map_or_else(String::new, |r| {
                format!(" ({r} retired: {RETIREMENT_BASIS})")
            });
        let _ = writeln!(
            out,
            "Pending work: total={total} · current={} · blocking={} · retained_background={}{retired_suffix}",
            opt_u64(pt.current, "unknown"),
            opt_u64(pt.blocker, "unknown"),
            opt_u64(pt.nonblocking_background, "unknown")
        );
    }
    if diag.healthy == Some(true) && diag.attention_required == Some(true) {
        let _ = writeln!(
            out,
            "No immediate controller fault; retained risk or warnings are listed above for review, not replay."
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
        let retry_mode = diag
            .participation
            .linked_answer_retry_mode
            .as_deref()
            .or_else(|| {
                diag.participation
                    .lanes
                    .get("answer")
                    .and_then(|l| l.linked_answer_retry_mode.as_deref())
            });
        let linked_retry_enabled = diag.participation.linked_answer_retry_enabled.or_else(|| {
            diag.participation
                .lanes
                .get("answer")
                .and_then(|l| l.linked_answer_retry_enabled)
        });
        let clause = linked_answer_retry_clause(retry_mode, linked_retry_enabled).unwrap_or(
            "same-operation replay remains fenced; linked Answer retries are disabled under current Answer policy.",
        );
        let _ = writeln!(
            out,
            "Risk policy: retained uncertainty does not block distinct fresh work in {}; {clause}",
            nonblocking.join(" ")
        );
    }
    if diag.origin_delivery.is_none()
        && diag
            .presentation
            .omitted_sections
            .iter()
            .any(|s| s == "origin_delivery")
    {
        let _ = writeln!(
            out,
            "Network: origin delivery summary omitted due to compact budget (use --verbose or --json)."
        );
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

pub(super) fn linked_answer_retry_clause(
    mode: Option<&str>,
    enabled: Option<bool>,
) -> Option<&'static str> {
    match mode {
        Some("manual_grant_required") => Some(
            "same-operation replay remains fenced; configured linked Answer retries require an explicit manual authorization grant.",
        ),
        Some("automatic") => Some(
            "same-operation replay remains fenced; configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk.",
        ),
        Some("disabled") => Some(
            "same-operation replay remains fenced; linked Answer retries are disabled under current Answer policy.",
        ),
        None => match enabled {
            Some(true) => Some(
                "same-operation replay remains fenced; configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk.",
            ),
            Some(false) => Some(
                "same-operation replay remains fenced; linked Answer retries are disabled under current Answer policy.",
            ),
            None => None,
        },
        Some(_) => Some(
            "same-operation replay remains fenced; linked Answer retries are disabled under current Answer policy.",
        ),
    }
}

pub(super) fn render_lane_control(out: &mut String, control: &Value, ui: &Ui) {
    let desired = &control["desired"];
    let _ = writeln!(
        out,
        "Lane {}: desired paused={}, control revision={}, token={}",
        str_or(&desired["lane_id"], "unknown"),
        desired["paused"],
        desired["control_revision"],
        if desired["control_token"].is_string() {
            "redacted (use --json to read data.desired.control_token)"
        } else {
            "unavailable"
        }
    );
    let closure = &control["authoritative_closure"];
    let state = match closure["state"].as_str() {
        Some("not_closed") => "not closed",
        Some(state) => state,
        None => "unknown",
    };
    let _ = write!(out, "  Journal closure: {state}");
    if let Some(reasons) = join_strs(&closure["reasons"], ", ") {
        let _ = write!(out, " ({reasons})");
    }
    let admission = &control["observed_admission"];
    let freshness = str_or(&admission["freshness"], "unobserved");
    let source = str_or(&admission["source"], "none");
    let _ = write!(
        out,
        "; runtime observed admission: {} ({freshness}, source={source})",
        str_or(&admission["state"], "unknown")
    );
    if source == "runtime_snapshot" && freshness == "stale" {
        out.push_str(" (snapshot scope; see agmi status for current admission)");
    }
    out.push('\n');
    let date = |v: &Value| {
        v.as_i64()
            .map_or_else(|| "unknown".to_owned(), |ts| ui.format_datetime(ts))
    };
    let _ = write!(out, "  Observation: {} · ", date(&admission["observed_at"]));
    if let Some(until) = admission["valid_until"].as_i64() {
        let _ = write!(out, "valid until {}", ui.format_datetime(until));
    } else {
        out.push_str("no expiry recorded");
    }
    let _ = writeln!(
        out,
        " · control revision={} · accepted lane config revision={}",
        admission["observed_control_revision"],
        admission["accepted_config_revision"]
            .as_str()
            .and_then(super::health::short_revision)
            .unwrap_or("unknown")
    );
    if control["fence_ack"].is_object() {
        let _ = writeln!(
            out,
            "  Local admission fence: acknowledged={}, changed={}, committed_at={}",
            control["fence_ack"]["acknowledged"],
            control["fence_ack"]["changed"],
            date(&control["fence_ack"]["committed_at"])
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
        "  A missing closure does not grant admission. Only a live permit authorizes work; a fence does not cancel or settle earlier work."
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
            iv.next_at
                .map_or_else(|| "unknown".to_owned(), |ts| ui.format_ts(ts))
        );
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
    for raw in actions.as_array().into_iter().flatten() {
        let step = if sanitize && super::token_lane(&raw["argv"]).is_some() {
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
        let index = seen.len() + 1;
        let _ = writeln!(
            out,
            "{index}. {desc}{}",
            if step["authorization_required"] == true {
                " [explicit authorization required]"
            } else {
                ""
            }
        );
        seen.push(desc);
    }
}
