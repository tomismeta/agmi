//! Read-only, local health evidence with a bounded component contract.
//! Component readiness is separate from retained effect risk and never authorizes
//! replay. Effective modes and fresh local evidence are not live remote probes.
use crate::store::{JudgeInventory, OperationState, judge_inventory};
use crate::{capability::LaneId, config::Config, runtime, store::now};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use std::path::Path;

mod api;
mod assessment;
mod compact;
mod intervention;
pub(crate) mod vocabulary;
pub use compact::compact_diagnostics;
pub(crate) use compact::minimal_hosted_identity;
pub use intervention::lane_intervention_uses_synthetic_checked_at;

/// A bounded view of canonical evidence, not an upstream-response classifier.
/// Only structured evidence establishes identity state.
pub(crate) struct HostedIdentity<'a> {
    evidence: &'a Value,
    status: &'a str,
    rejection: Option<&'a str>,
    legacy_failure: bool,
}

pub(crate) fn hosted_identity(status: &Value) -> HostedIdentity<'_> {
    let evidence = &status["hosted_identity"];
    let state = if status["initialized"] == false {
        "unobserved"
    } else {
        evidence["status"]
            .as_str()
            .filter(|state| {
                matches!(
                    *state,
                    "verified"
                        | "unavailable"
                        | "authentication_failed"
                        | "identity_mismatch"
                        | "invalid_response"
                        | "legacy_unknown"
                        | "unobserved"
                )
            })
            .unwrap_or("unobserved")
    };
    let rejection = if status["initialized"] == false {
        None
    } else {
        evidence["rejection"]
            .as_str()
            .filter(|value| matches!(*value, "authentication_failed" | "identity_mismatch"))
            .or_else(|| {
                matches!(state, "authentication_failed" | "identity_mismatch").then_some(state)
            })
    };
    HostedIdentity {
        evidence,
        status: state,
        rejection,
        legacy_failure: status["initialized"] != false && evidence["legacy_failure"] == true,
    }
}

impl HostedIdentity<'_> {
    fn rejected(&self) -> bool {
        self.rejection.is_some()
    }

    pub(crate) fn verified(&self) -> Option<bool> {
        if self.rejected() {
            Some(false)
        } else {
            (self.status == "verified").then_some(true)
        }
    }

    fn reason(&self) -> &'static str {
        match self.rejection.unwrap_or(self.status) {
            "authentication_failed" => "hosted_identity_authentication_failed",
            "identity_mismatch" => "hosted_identity_mismatch",
            "unavailable" => "hosted_identity_unavailable",
            "invalid_response" => "hosted_identity_invalid_response",
            "legacy_unknown" => "hosted_identity_legacy_unknown",
            _ => "hosted_identity_unobserved",
        }
    }

    pub(crate) fn value(&self) -> Value {
        let timestamp = |key: &str| self.evidence[key].as_i64().filter(|time| *time >= 0);
        json!({"status":self.status,"rejection":self.rejection,
            "observed_at":timestamp("observed_at"),"last_verified_at":timestamp("last_verified_at"),
            "legacy_failure":self.legacy_failure})
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub stale_seconds: u64,
    pub work_seconds: u64,
    pub answer_grace_seconds: u64,
    pub expect_participation: bool,
    pub min_free_mib: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            stale_seconds: 180,
            work_seconds: 1800,
            answer_grace_seconds: 900,
            expect_participation: true,
            min_free_mib: 128,
        }
    }
}

fn sanitize_origin_failure_reason(code: &str) -> Option<&'static str> {
    match code {
        "connect" => Some("connect"),
        "header_timeout" => Some("header_timeout"),
        "stale_connection" => Some("stale_connection"),
        "edge_unavailable" => Some("edge_unavailable"),
        _ => None,
    }
}

fn sanitize_origin_endpoint_class(code: &str) -> Option<&'static str> {
    match code {
        "read" => Some("read"),
        "effect" => Some("effect"),
        _ => None,
    }
}

/// Strictly allowlist sanitized origin-delivery fields (bounded indices, counts,
/// timestamps, and static failure codes — never raw URLs, credentials, or HTTP text).
pub(crate) fn sanitize_origin_delivery(value: &Value) -> Option<Value> {
    let obj = value.as_object()?;
    let enabled = obj.get("enabled")?.as_bool()?;
    let configured_origins = obj
        .get("configured_origins")
        .and_then(Value::as_u64)
        .filter(|&n| (1..=crate::net::origins::MAX_CANDIDATE_ORIGINS as u64).contains(&n))?;
    let preferred_index = obj
        .get("preferred_index")
        .and_then(Value::as_u64)
        .filter(|&idx| idx < configured_origins)
        .unwrap_or(0);
    let policy_revision = obj
        .get("policy_revision")
        .and_then(Value::as_str)
        .filter(|s| crate::fs_util::is_lower_hex(s, 64))
        .map(str::to_owned);
    let last_switch_at = obj
        .get("last_switch_at")
        .and_then(Value::as_i64)
        .filter(|&ts| ts >= 0);
    let preference_until = obj
        .get("preference_until")
        .and_then(Value::as_i64)
        .filter(|&ts| ts >= 0);
    let last_switch_reason = obj
        .get("last_switch_reason")
        .and_then(Value::as_str)
        .and_then(sanitize_origin_failure_reason);
    let failover_count = obj
        .get("failover_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let last_failover_at = obj
        .get("last_failover_at")
        .and_then(Value::as_i64)
        .filter(|&ts| ts >= 0);
    let logical_requests_attempting_fallback = obj
        .get("logical_requests_attempting_fallback")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let usable_fallback_completions = obj
        .get("usable_fallback_completions")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(logical_requests_attempting_fallback);

    let mut sanitized = serde_json::Map::new();
    sanitized.insert("enabled".to_owned(), json!(enabled));
    sanitized.insert("policy_revision".to_owned(), json!(policy_revision));
    sanitized.insert("configured_origins".to_owned(), json!(configured_origins));
    sanitized.insert(
        "preferred_index".to_owned(),
        json!(if enabled { preferred_index } else { 0 }),
    );
    sanitized.insert("last_switch_at".to_owned(), json!(last_switch_at));
    sanitized.insert("preference_until".to_owned(), json!(preference_until));
    sanitized.insert("last_switch_reason".to_owned(), json!(last_switch_reason));
    sanitized.insert("failover_count".to_owned(), json!(failover_count));
    if let Some(ts) = last_failover_at {
        sanitized.insert("last_failover_at".to_owned(), json!(ts));
    }
    if logical_requests_attempting_fallback > 0 {
        sanitized.insert(
            "logical_requests_attempting_fallback".to_owned(),
            json!(logical_requests_attempting_fallback),
        );
    }
    if usable_fallback_completions > 0 {
        sanitized.insert(
            "usable_fallback_completions".to_owned(),
            json!(usable_fallback_completions),
        );
    }
    if enabled && let Some(raw_origins) = obj.get("origins").and_then(Value::as_array) {
        let mut seen = [false; crate::net::origins::MAX_CANDIDATE_ORIGINS];
        let mut origins = Vec::new();
        for entry in raw_origins
            .iter()
            .take(crate::net::origins::MAX_CANDIDATE_ORIGINS)
        {
            let Some(ep) = entry.as_object() else {
                continue;
            };
            let Some(index) = ep
                .get("index")
                .and_then(Value::as_u64)
                .filter(|&idx| idx < configured_origins)
            else {
                continue;
            };
            let idx_slot = index as usize;
            if idx_slot >= seen.len() || seen[idx_slot] {
                continue;
            }
            let expected_role = if index == 0 { "primary" } else { "fallback" };
            if ep.get("role").and_then(Value::as_str) != Some(expected_role) {
                continue;
            }
            seen[idx_slot] = true;
            let mut ep_out = serde_json::Map::new();
            ep_out.insert("index".to_owned(), json!(index));
            ep_out.insert("role".to_owned(), json!(expected_role));
            if let Some(ts) = ep
                .get("last_success_at")
                .and_then(Value::as_i64)
                .filter(|&ts| ts >= 0)
            {
                ep_out.insert("last_success_at".to_owned(), json!(ts));
            }
            if let Some(ts) = ep
                .get("last_failure_at")
                .and_then(Value::as_i64)
                .filter(|&ts| ts >= 0)
            {
                ep_out.insert("last_failure_at".to_owned(), json!(ts));
            }
            if let Some(reason) = ep
                .get("last_failure_reason")
                .and_then(Value::as_str)
                .and_then(sanitize_origin_failure_reason)
            {
                ep_out.insert("last_failure_reason".to_owned(), json!(reason));
            }
            if let Some(class) = ep
                .get("last_endpoint_class")
                .and_then(Value::as_str)
                .and_then(sanitize_origin_endpoint_class)
            {
                ep_out.insert("last_endpoint_class".to_owned(), json!(class));
            }
            if let Some(count) = ep
                .get("usable_completions")
                .and_then(Value::as_u64)
                .filter(|&c| c > 0)
            {
                ep_out.insert("usable_completions".to_owned(), json!(count));
            }
            origins.push(Value::Object(ep_out));
        }
        if !origins.is_empty() {
            sanitized.insert("origins".to_owned(), Value::Array(origins));
        }
    }
    Some(Value::Object(sanitized))
}

/// Sanitize `origin_delivery`, optionally omitting the per-origin array when
/// compacting under tight diagnostic byte budgets.
pub(crate) fn compact_origin_delivery(value: &Value, include_origins: bool) -> Option<Value> {
    let mut delivery = sanitize_origin_delivery(value)?;
    if !include_origins && let Some(obj) = delivery.as_object_mut() {
        obj.remove("origins");
    }
    Some(delivery)
}

/// Extract the store-validated top-level `origin_delivery` snapshot.
/// Never falls back to raw `effective_runtime.policy.origin_delivery`, because
/// store projection deliberately omits the top-level field whenever authority,
/// account generation, runtime instance, or schema validation rejects it.
pub(crate) fn extract_origin_delivery(status: &Value) -> Option<Value> {
    if status["controller_stopped"] == true
        || matches!(
            status["process_identity"].as_str(),
            Some("stopped" | "mismatch")
        )
    {
        return None;
    }
    status
        .get("origin_delivery")
        .and_then(sanitize_origin_delivery)
}

pub(crate) fn sanitize_origin_delivery_windows(value: &Value) -> Option<Value> {
    let snapshot: crate::net::origins::OriginDeliveryWindowsSnapshot =
        serde_json::from_value(value.clone()).ok()?;
    snapshot
        .is_valid()
        .then(|| serde_json::to_value(&snapshot).ok())
        .flatten()
}

pub(crate) fn extract_origin_delivery_windows(status: &Value) -> Option<Value> {
    const MAX_WINDOW_SNAPSHOT_STALE_SECONDS: i64 = 300;
    if status["controller_stopped"] == true
        || matches!(
            status["process_identity"].as_str(),
            Some("stopped" | "mismatch")
        )
        || matches!(
            status["components"]["controller"]["state"].as_str(),
            Some("stale" | "stopped" | "unobserved")
        )
    {
        return None;
    }
    let sanitized = status
        .get("origin_delivery_windows")
        .and_then(sanitize_origin_delivery_windows)?;
    let reference_at = status["sampled_at"]
        .as_i64()
        .or_else(|| status["checked_at"].as_i64());
    if let (Some(at), Some(win_at)) = (reference_at, sanitized["sampled_at"].as_i64())
        && (at.saturating_sub(win_at) > MAX_WINDOW_SNAPSHOT_STALE_SECONDS
            || win_at > at.saturating_add(60))
    {
        return None;
    }
    Some(sanitized)
}

/// Strip internal disposable root telemetry siblings (`request_activity`, `read_schedule`)
/// from public `effective_runtime.policy` projections while preserving legacy policy fields.
pub(crate) fn strip_internal_runtime_policy_fields(value: &mut Value) {
    if let Some(policy) = value
        .get_mut("effective_runtime")
        .and_then(|er| er.get_mut("policy"))
        .and_then(Value::as_object_mut)
    {
        policy.remove("request_activity");
        policy.remove("read_schedule");
    }
}

pub(crate) fn sanitize_request_activity(value: &Value, reference_at: Option<i64>) -> Option<Value> {
    let snapshot: crate::net::traffic::RequestActivitySnapshot =
        serde_json::from_value(value.clone()).ok()?;
    if !snapshot.validate_with_reference(
        crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
        &crate::protocol::ACTIVITY_KIND_NAMES,
        &crate::protocol::ACTIVITY_CLASS_NAMES,
        reference_at,
    ) {
        return None;
    }
    serde_json::to_value(&snapshot).ok()
}

pub(crate) fn sanitize_request_activity_compact(
    value: &Value,
    reference_at: Option<i64>,
) -> Option<Value> {
    if let Ok(snapshot) =
        serde_json::from_value::<crate::net::traffic::RequestActivitySnapshot>(value.clone())
        && snapshot.validate_with_reference(
            crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
            &crate::protocol::ACTIVITY_KIND_NAMES,
            &crate::protocol::ACTIVITY_CLASS_NAMES,
            reference_at,
        )
    {
        return serde_json::to_value(snapshot.compact_summary()).ok();
    }
    let summary = serde_json::from_value::<crate::net::traffic::CompactRequestActivitySnapshot>(
        value.clone(),
    )
    .ok()?;
    summary
        .validate_with_reference(
            crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
            &crate::protocol::ACTIVITY_CLASS_NAMES,
            reference_at,
        )
        .then(|| serde_json::to_value(&summary).ok())
        .flatten()
}

/// Return `Some(wake_at)` when `status["work"][lane]["observation_schedule"]` is a
/// validated, unexpired C6 `scheduled_idle` advisory (`at < wake_at`) and no controller/lane
/// pause, reload block, future clock, or failed/in-flight discovery invalidates it.
/// At `at == wake_at`, returns `None` so original health/intervention behavior restores.
pub(super) fn scheduled_idle_wake(status: &Value, lane: &str, at: i64) -> Option<i64> {
    if status["paused"] == true
        || status["controller_stopped"] == true
        || status["effective_runtime"]["reload_blocked"] == true
        || lane_mode(status, lane) != Some("active")
        || status["lane_controls"][lane]["authoritative_closure"]["state"] == "closed"
        || status["work"][lane]["admission"]["allowed"] != true
    {
        return None;
    }
    let sched = status["work"][lane]["observation_schedule"].as_object()?;
    let expected_reason = if lane == "judge" { "empty" } else { "settled" };
    if sched.get("state").and_then(Value::as_str) != Some("scheduled_idle")
        || sched.get("reason").and_then(Value::as_str) != Some(expected_reason)
        || sched.get("no_dispatch_authority").and_then(Value::as_bool) != Some(true)
    {
        return None;
    }
    let wake_at = sched.get("wake_at").and_then(Value::as_i64)?;
    let evidence_until = sched.get("evidence_until").and_then(Value::as_i64)?;
    if wake_at <= 0 || evidence_until < 0 || at >= wake_at {
        return None;
    }
    if lane == "judge" {
        if status["work"]["judge"]["assessment"]["observed_at"]
            .as_i64()
            .is_some_and(|t| t > at)
        {
            return None;
        }
    } else if observation(status, lane)["observed_at"]
        .as_i64()
        .is_some_and(|t| t > at)
    {
        return None;
    }
    if let Some(row) = api::discovery(status, lane)
        && (intervention::read_failed(row)
            || row["in_flight"] == true
            || row["state"] == "in_flight")
    {
        return None;
    }
    Some(wake_at)
}

/// Extract the store-validated top-level `request_activity` snapshot.
/// Never falls back to `effective_runtime.policy.request_activity`.
pub(crate) fn extract_request_activity(status: &Value) -> Option<Value> {
    if status["controller_stopped"] == true
        || matches!(
            status["process_identity"].as_str(),
            Some("stopped" | "mismatch")
        )
        || matches!(
            status["components"]["controller"]["state"].as_str(),
            Some("stale" | "stopped" | "unobserved")
        )
    {
        return None;
    }
    let reference_at = status["sampled_at"]
        .as_i64()
        .or_else(|| status["checked_at"].as_i64());
    status
        .get("request_activity")
        .and_then(|raw| sanitize_request_activity(raw, reference_at))
}

/// Extract aggregate-only compact `request_activity` summary (no per-kind `rows`).
/// Never falls back to `effective_runtime.policy.request_activity`.
pub(crate) fn extract_request_activity_compact(status: &Value) -> Option<Value> {
    if status["controller_stopped"] == true
        || matches!(
            status["process_identity"].as_str(),
            Some("stopped" | "mismatch")
        )
        || matches!(
            status["components"]["controller"]["state"].as_str(),
            Some("stale" | "stopped" | "unobserved")
        )
    {
        return None;
    }
    let reference_at = status["sampled_at"]
        .as_i64()
        .or_else(|| status["checked_at"].as_i64());
    status
        .get("request_activity")
        .and_then(|raw| sanitize_request_activity_compact(raw, reference_at))
}

/// Project the same local readiness/risk evaluation as health and doctor.
/// Status does not probe filesystem capacity; health qualifies that separately.
pub fn enrich_status(status: &mut Value, options: Options, at: i64) {
    strip_internal_runtime_policy_fields(status);
    let mut report = evaluate_evidence(options, status, at);
    assessment::attach(&mut report, status);
    for field in [
        "work",
        "intervention",
        "components",
        "healthy",
        "operational",
        "risk",
        "issues",
        "warnings",
        "attention_required",
        "checked_at",
        "evidence",
        "thresholds",
        "expect_participation",
        "assessment_scope",
        "operational_now",
        "historical_uncertainty",
        "operator_action_required",
        "severity",
        "heartbeat_age_seconds",
        "observation_age_seconds",
        "current_epoch",
    ] {
        status[field] = report[field].take();
    }
    if let Some(delivery) = report.get("origin_delivery").filter(|v| v.is_object()) {
        status["origin_delivery"] = delivery.clone();
    } else if let Some(obj) = status.as_object_mut() {
        obj.remove("origin_delivery");
    }
    if let Some(windows) = report
        .get("origin_delivery_windows")
        .filter(|v| v.is_object())
    {
        status["origin_delivery_windows"] = windows.clone();
    } else if let Some(obj) = status.as_object_mut() {
        obj.remove("origin_delivery_windows");
    }
    if let Some(activity) = report.get("request_activity").filter(|v| v.is_object()) {
        status["request_activity"] = activity.clone();
    } else if let Some(obj) = status.as_object_mut() {
        obj.remove("request_activity");
    }
    // `status` / `health` expose per-lane `work.<lane>.observation_schedule`; top-level
    // `read_schedule` is reserved for `reads` projections.
    if let Some(obj) = status.as_object_mut() {
        obj.remove("read_schedule");
    }
}

/// Stable diagnostic shapes when configuration or journal evidence is unavailable.
pub fn unknown_intervention(reason: &str) -> Value {
    intervention::unknown(reason)
}

pub fn unknown_work(reason: &str) -> Value {
    intervention::unknown_work(reason)
}

pub fn unknown_risk() -> Value {
    json!({"status":"unknown","attention_required":null,"unresolved_effects":null,
        "historical_eligible_answers":null,"capacity_exempt_answers":null,
        "unresolved_model_attempts":null,"background_remote_work":null,
        "retained_uncertainty_nonblocking_lanes":null})
}

/// Doctor supplies lifecycle facts; health owns their effect on existing evidence.
pub(crate) fn qualify_doctor(report: &mut Value, repairs: &Value) {
    if repairs["restoration"]["verified"] == true && repairs["restoration"]["runtime"] == "restored"
    {
        let reason = "runtime_restored_observation_pending";
        let mut superseded = false;
        for name in ["controller", "answer", "judge", "mine"] {
            let row = &mut report["components"][name];
            if let Some(reasons) = row["reasons"].as_array_mut()
                && reasons.iter().any(|reason| reason == "controller_stopped")
            {
                superseded = true;
                reasons.retain(|reason| reason != "controller_stopped");
                if !reasons.iter().any(|item| item == reason) {
                    reasons.push(json!(reason));
                }
                if reasons.iter().all(|reason| {
                    reason
                        .as_str()
                        .is_some_and(|code| unknown_issue(code) || code == "state_disk_space_low")
                }) {
                    row["state"] = json!(if reasons
                        .iter()
                        .any(|reason| reason == "state_disk_space_low")
                    {
                        "degraded"
                    } else {
                        "unknown"
                    });
                }
                row["next_actions"] = inspection_actions();
            }
        }
        if superseded {
            report["issues"]
                .as_array_mut()
                .expect("health issues array")
                .retain(|issue| issue != "controller_stopped");
            push_issue(report, reason);
            finalize_readiness(report);
            sync_work_components(report);
        }
        if superseded
            || report["intervention"]["controller"]["reason"] == "controller_stopped"
            || LANES.iter().any(|lane| {
                let work = &report["work"][*lane];
                work["intervention"]["reason"] == "controller_stopped"
                    || work["next_action"] == "start_controller"
            })
        {
            intervention::qualify_restoration(report);
        }
        let controller = &mut report["intervention"]["controller"];
        if controller["reason"] == reason {
            controller["state"] = json!("unknown");
            controller["run_mode"] = json!("unknown");
        }
        for lane in LANES {
            let work = &mut report["work"][lane];
            if work["continuation"]["reason"] == "controller_stopped" {
                work["continuation"] = assessment::unknown_step(reason);
                work["automatic_step"] = Value::Null;
            }
            if let Some(findings) = work["findings"]["items"].as_array_mut() {
                for finding in findings {
                    if finding["reason"] == "controller_stopped" {
                        finding["reason"] = json!(reason);
                        finding["state"] = json!("unknown");
                    }
                }
            }
        }
        if report["intervention"]["controller"].get("state").is_some() {
            assessment::qualify_unattended(report);
        }
    }
    if !repairs["failure"].is_null() {
        intervention::qualify_repair_failure(report);
    }
    operational_summary(report);
}

pub fn check(config_path: &Path, config: &Config, options: Options) -> Result<Value> {
    check_with(config_path, config, options, false)
}

pub fn check_compact(config_path: &Path, config: &Config, options: Options) -> Result<Value> {
    check_with(config_path, config, options, true)
}

fn check_with(
    config_path: &Path,
    config: &Config,
    options: Options,
    compact: bool,
) -> Result<Value> {
    let at = now();
    let loaded = if compact {
        local_status_compact(config_path, config, at)
    } else {
        local_status(config_path, config, at)
    };
    let status = match loaded {
        Ok(status) => status,
        Err(err) => {
            let reason = match err
                .downcast_ref::<crate::store::LaneControlError>()
                .or_else(|| {
                    err.chain()
                        .find_map(|cause| cause.downcast_ref::<crate::store::LaneControlError>())
                }) {
                Some(crate::store::LaneControlError::MissingState) => "lane_control_state_missing",
                Some(crate::store::LaneControlError::Continuity) => "lane_control_continuity",
                _ => "local_evidence_unavailable",
            };
            let mut report = json!({
                "components":unknown_components(),
                "work":unknown_work(reason),
                "intervention":unknown_intervention(reason),
                "healthy":false,"attention_required":true,
                "issues":[reason],"warnings":[],
                "operational":{"status":"unknown","issues":[reason]},
                "risk":unknown_risk(),
                "request_restrictions":Value::Null,
                "assessment_scope":{"evidence":"local_only","state_filesystem":"not_assessed"},
                "evidence":"local_only","mutations":false,"process_identity":"not_assessed",
                "process_observation":{"state":"not_assessed","reason":reason,
                    "evidence_scope":"managed_invocation_and_stable_file_object_not_checksum_attestation"}
            });
            operational_summary(&mut report);
            return Ok(report);
        }
    };
    let mut result = evaluate(config, options, &status, at);
    if options.min_free_mib != 0 {
        let available = available_mib(&config.state_dir).ok();
        let issue = match available {
            Some(mib) if mib < options.min_free_mib => Some("state_disk_space_low"),
            None => Some("state_disk_space_unavailable"),
            _ => None,
        };
        result["state_free_mib"] = json!(available);
        if available.is_some_and(|mib| mib < options.min_free_mib.saturating_mul(4).max(512)) {
            result["warnings"]
                .as_array_mut()
                .expect("health warnings array")
                .push(json!("state_disk_headroom_low"));
        }
        if let Some(code) = issue {
            apply_disk_issue(&mut result, code);
        }
        result["assessment_scope"]["state_filesystem"] = json!("assessed");
    }
    result["thresholds"]["min_free_mib"] = json!(options.min_free_mib);
    result["thresholds"]["warn_free_mib"] = json!(if options.min_free_mib == 0 {
        0
    } else {
        options.min_free_mib.saturating_mul(4).max(512)
    });
    result["attention_required"] = json!(
        result["healthy"].as_bool() != Some(true)
            || result["warnings"]
                .as_array()
                .is_some_and(|warnings| !warnings.is_empty())
    );
    operational_summary(&mut result);
    qualify_refresh(&mut result, &status, options, at);
    assessment::attach(&mut result, &status);
    Ok(result)
}

fn status_evidence_compact(config: &Config) -> Result<Value> {
    match crate::store::Store::read_only(config)? {
        Some(store) => store.status_compact(config),
        None => runtime::status_evidence(config),
    }
}

pub fn local_status(config_path: &Path, config: &Config, at: i64) -> Result<Value> {
    local_status_with(config_path, config, at, || runtime::status_evidence(config))
}

pub(crate) fn local_status_compact(config_path: &Path, config: &Config, at: i64) -> Result<Value> {
    local_status_with(config_path, config, at, || status_evidence_compact(config))
}

fn local_status_with(
    config_path: &Path,
    config: &Config,
    at: i64,
    load: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    let (mut status, process) =
        crate::installer::observe_status_process(config_path, config, load)?;
    if let Some(object) = status.as_object_mut() {
        object.remove("journal_identity");
    }
    let process = serde_json::to_value(process)?;
    let selected = serde_json::to_value(crate::installer::observe_selected(config_path))?;
    status["process_identity"] = process["state"].clone();
    status["release_advisory"] =
        crate::update::advisory::diagnostic_view(config_path, &selected, &process, at);
    let effective = &status["effective_runtime"];
    let recorded = &effective["policy"]["process"];
    let background = &effective["policy"]["update_background"];
    let current = status["controller_stopped"] == false
        && !matches!(process["state"].as_str(), Some("stopped" | "mismatch"))
        && effective["runtime_instance"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
        && effective["authority_epoch"].as_u64().is_some()
        && recorded["runtime_instance"] == effective["runtime_instance"]
        && recorded["authority_epoch"] == effective["authority_epoch"]
        && recorded["account_generation"] == status["generation"]
        && controller_floor(&status).is_some_and(|floor| {
            fresh(
                effective["observed_at"].as_i64(),
                at,
                floor.max(Options::default().stale_seconds),
            )
        });
    status["release_advisory"]["background"] = if current && background["enabled"].is_boolean() {
        json!({"enabled":background["enabled"],"reason":background["reason"]})
    } else {
        json!({"enabled":null,"reason":"current_runtime_policy_unavailable"})
    };
    strip_internal_runtime_policy_fields(&mut status);
    if status["controller_stopped"] == true
        || matches!(process["state"].as_str(), Some("stopped" | "mismatch"))
    {
        if let Some(object) = status.as_object_mut() {
            object.remove("origin_delivery");
            object.remove("origin_delivery_windows");
            object.remove("request_activity");
            object.remove("read_schedule");
        }
        for lane in LANES {
            if let Some(lane_obj) = status["work"][lane].as_object_mut() {
                lane_obj.remove("observation_schedule");
            }
        }
    }
    status["process_observation"] = process;
    status["selected_image"] = selected;
    Ok(status)
}

pub fn reads_projection(config: &Config) -> Result<Value> {
    reads_projection_with(config, false)
}

pub fn reads_projection_compact(config: &Config) -> Result<Value> {
    reads_projection_with(config, true)
}

fn reads_projection_with(config: &Config, compact: bool) -> Result<Value> {
    let loaded = if compact {
        status_evidence_compact(config)
    } else {
        runtime::status_evidence(config)
    };
    match loaded {
        Ok(status) => {
            let mut reads = status["reads"].clone();
            api::annotate_read_dependencies(&mut reads, &status);
            let mut out = json!({
                "reads": reads,
                "reads_truncated": status["reads_truncated"] == true
            });
            if let Some(sampled_at) = status["sampled_at"].as_i64().filter(|&ts| ts >= 0) {
                out["sampled_at"] = json!(sampled_at);
            }
            if let Some(delivery) = extract_origin_delivery(&status) {
                out["origin_delivery"] = delivery;
            }
            if let Some(windows) = extract_origin_delivery_windows(&status) {
                out["origin_delivery_windows"] = windows;
            }
            if let Some(activity) = extract_request_activity(&status) {
                out["request_activity"] = activity;
            }
            if status["controller_stopped"] != true
                && !matches!(
                    status["process_identity"].as_str(),
                    Some("stopped" | "mismatch")
                )
                && let Some(sched) = status["read_schedule"]
                    .as_array()
                    .filter(|arr| !arr.is_empty())
            {
                out["read_schedule"] = Value::Array(sched.clone());
            }
            if status["operational_disposition"].is_object() {
                out["operational_disposition"] = status["operational_disposition"].clone();
            }
            Ok(out)
        }
        Err(_) => {
            let mut data = runtime::reads(config)?;
            api::annotate_read_dependencies(&mut data["reads"], &json!({}));
            if let Some(raw_delivery) = data.get("origin_delivery").cloned() {
                if let Some(sanitized) = sanitize_origin_delivery(&raw_delivery) {
                    data["origin_delivery"] = sanitized;
                } else if let Some(obj) = data.as_object_mut() {
                    obj.remove("origin_delivery");
                }
            }
            if let Some(raw_windows) = data.get("origin_delivery_windows").cloned() {
                if let Some(sanitized) = sanitize_origin_delivery_windows(&raw_windows) {
                    data["origin_delivery_windows"] = sanitized;
                } else if let Some(obj) = data.as_object_mut() {
                    obj.remove("origin_delivery_windows");
                }
            }
            if let Some(raw_activity) = data.get("request_activity").cloned() {
                let reference_at = data["sampled_at"].as_i64();
                if let Some(sanitized) = sanitize_request_activity(&raw_activity, reference_at) {
                    data["request_activity"] = sanitized;
                } else if let Some(obj) = data.as_object_mut() {
                    obj.remove("request_activity");
                }
            }
            Ok(data)
        }
    }
}

#[cfg(unix)]
fn available_mib(path: &std::path::Path) -> Result<u64> {
    let mut existing = path;
    while !existing.exists() {
        existing = existing
            .parent()
            .ok_or_else(|| anyhow!("state filesystem unavailable"))?;
    }
    let bytes = crate::os::account::available_bytes(existing)
        .map_err(|_| anyhow!("state filesystem unavailable"))?;
    Ok(bytes / (1024 * 1024))
}

#[cfg(not(unix))]
fn available_mib(_path: &std::path::Path) -> Result<u64> {
    Err(anyhow!("state filesystem unavailable"))
}
fn age(value: &Value, at: i64) -> Option<u64> {
    value
        .as_i64()
        .map(|time| at.saturating_sub(time).max(0) as u64)
}

fn model_awaiting_admission(work: &Value) -> bool {
    let awaiting_evidence = work["diagnostic"]["stage"] == "model_preflight"
        && work["diagnostic"]["execution"] == "not_started"
        && work["diagnostic"]["state"] == "awaiting_admission";
    let has_pending = work["pending_execution_deadline"].as_i64().is_some() || awaiting_evidence;
    (work["state"] == "generating" && work["model_deadline"].is_null() && has_pending)
        || (work["state"] == "loop_active" && has_pending)
}

fn model_overdue(work: &Value, at: i64, poll: u64, fallback: Option<u64>) -> Option<bool> {
    if model_awaiting_admission(work) {
        return work["pending_execution_deadline"]
            .as_i64()
            .map(|deadline| at >= deadline);
    }
    if let Some(deadline) = work["model_deadline"].as_i64() {
        return Some(at > deadline.saturating_add(poll as i64));
    }
    Some(age(&work["created_at"], at)? > fallback?)
}

struct WorkTiming {
    http: u64,
    shutdown: u64,
    poll: u64,
    model: Option<u64>,
    pending: u64,
}

impl WorkTiming {
    fn issue(&self, work: &Value, at: i64) -> Option<&'static str> {
        match work["state"].as_str().and_then(OperationState::parse) {
            Some(OperationState::Unknown) => None,
            Some(state) if state.is_preparing() => (model_overdue(work, at, self.poll, self.model)
                == Some(true))
            .then_some(if model_awaiting_admission(work) {
                "pending_model_execution_expired"
            } else {
                "model_work_overdue"
            }),
            Some(OperationState::Dispatching)
                if work["http_deadline"].as_i64().map_or(
                    age(&work["updated_at"], at).is_some_and(|seconds| {
                        seconds > self.http.saturating_add(self.shutdown).saturating_add(1)
                    }),
                    |deadline| at > deadline.saturating_add(self.shutdown as i64),
                ) =>
            {
                Some("dispatch_outcome_uncertain")
            }
            Some(OperationState::Generated | OperationState::Prepared | OperationState::Retry)
                if age(&work["created_at"], at).is_some_and(|seconds| seconds > self.pending) =>
            {
                Some("pending_work_overdue")
            }
            _ => None,
        }
    }
}

const LANES: [&str; LaneId::COUNT] = LaneId::NAMES;

fn lane_policy<'a>(status: &'a Value, lane: &str) -> &'a Value {
    &status["effective_runtime"]["policy"]["capabilities"][lane]
}

fn lane_mode<'a>(status: &'a Value, lane: &str) -> Option<&'a str> {
    lane_policy(status, lane)["mode"].as_str()
}

fn observation<'a>(status: &'a Value, lane: &str) -> &'a Value {
    &status["observations"][lane]
}

fn cycle_floor(status: &Value, lane: &str) -> Option<u64> {
    let policy = lane_policy(status, lane);
    Some(
        policy["timeouts"]["http_seconds"]
            .as_u64()?
            .max(policy["timeouts"]["read_http_seconds"].as_u64()?)
            .saturating_add(policy["schedule"]["poll_seconds"].as_u64()?)
            .saturating_add(policy["schedule"]["jitter_seconds"].as_u64()?)
            .saturating_add(
                status["effective_runtime"]["policy"]["runtime"]["shutdown_seconds"].as_u64()?,
            )
            .saturating_add(1),
    )
}

fn controller_floor(status: &Value) -> Option<u64> {
    LANES.into_iter().try_fold(0_u64, |floor, lane| {
        Some(floor.max(cycle_floor(status, lane)?))
    })
}

fn work_timing(status: &Value, lane: &str, options: Options) -> Option<WorkTiming> {
    let policy = lane_policy(status, lane);
    let floor = cycle_floor(status, lane)?;
    let shutdown = status["effective_runtime"]["policy"]["runtime"]["shutdown_seconds"].as_u64()?;
    let poll = policy["schedule"]["poll_seconds"].as_u64()?;
    Some(WorkTiming {
        http: policy["timeouts"]["http_seconds"].as_u64()?,
        shutdown,
        poll,
        model: policy["timeouts"]["model_seconds"].as_u64().map(|model| {
            model
                .saturating_add(shutdown)
                .saturating_add(poll)
                .saturating_add(policy["schedule"]["jitter_seconds"].as_u64().unwrap_or(0))
                .saturating_add(1)
        }),
        pending: options.work_seconds.max(floor),
    })
}

pub(crate) fn evaluate(config: &Config, options: Options, status: &Value, at: i64) -> Value {
    let mut result = evaluate_evidence(options, status, at);
    result["captured_work"] = status["captured_work"].clone();
    result["pending_work"] = status["pending_work"].clone();
    if status.get("pending_work_totals").is_some() {
        result["pending_work_totals"] = status["pending_work_totals"].clone();
    }
    result["desired_capabilities"] = json!(
        LaneId::ALL
            .into_iter()
            .map(|lane| (lane.as_str(), config.mode(lane)))
            .collect::<std::collections::BTreeMap<_, _>>()
    );
    result
}

fn evaluate_evidence(options: Options, status: &Value, at: i64) -> Value {
    // Desired configuration never substitutes for missing applied evidence.
    let effective = &status["effective_runtime"];
    let floor = controller_floor(status);
    let stale = options.stale_seconds.max(floor.unwrap_or(0));
    let answer_floor = cycle_floor(status, "answer");
    let answer_stale = options.stale_seconds.max(answer_floor.unwrap_or(0));
    let grace = options.answer_grace_seconds.max(answer_floor.unwrap_or(0));
    let initialized = status["initialized"] == true;
    let paused = status["paused"] != false;
    let active = LANES
        .into_iter()
        .any(|lane| lane_mode(status, lane) == Some("active"));
    let modes_known = LANES.into_iter().all(|lane| {
        matches!(
            lane_mode(status, lane),
            Some("active" | "read_only" | "off")
        )
    });
    let heartbeat_age = age(&effective["observed_at"], at);
    let answer = observation(status, "answer");
    let observation_age = age(&answer["observed_at"], at);
    let epoch_age = age(&answer["first_observed_at"], at);
    let answer_fresh = answer_floor.and_then(|_| {
        observation_fresh(
            status,
            "answer",
            answer["observed_at"].as_i64(),
            at,
            answer_stale,
        )
    });
    let mut issues = Vec::<&str>::new();
    let mut warnings = Vec::<&str>::new();
    if !initialized {
        issues.push("not_initialized");
    }
    if initialized && (floor.is_none() || !modes_known) {
        issues.push("effective_policy_unavailable");
    }
    if status["migration"]["pending"] == true {
        issues.push("migration_pending");
    }
    if status["identity_matches_config"] == false {
        issues.push("identity_mismatch");
    }
    if status["network_routing"]["matches_config"] == false {
        issues.push("api_routing_mismatch");
    }
    let identity = hosted_identity(status);
    if active && (identity.rejected() || (!paused && identity.verified() != Some(true))) {
        issues.push(identity.reason());
    }
    if status["controller_stopped"] == true {
        issues.push("controller_stopped");
    }
    if status["process_identity"] == "stopped" && !issues.contains(&"controller_stopped") {
        issues.push("controller_stopped");
    }
    if status["process_identity"] == "mismatch" {
        issues.push("process_identity_mismatch");
    }
    match heartbeat_age {
        None => issues.push("controller_unobserved"),
        Some(seconds) if floor.is_some() && seconds > stale => issues.push("controller_stale"),
        _ => {}
    }
    if effective["observed_at"]
        .as_i64()
        .is_some_and(|time| time > at)
        || LANES.into_iter().any(|lane| {
            let required = current_work(status, lane)
                || lane_mode(status, lane) == Some("read_only")
                || (options.expect_participation && lane_mode(status, lane) == Some("active"));
            let observed = if lane == "judge" {
                &status["work"][lane]["assessment"]["observed_at"]
            } else {
                &observation(status, lane)["observed_at"]
            };
            required && observed.as_i64().is_some_and(|time| time > at)
        })
    {
        issues.push("clock_regressed");
    }
    if options.expect_participation {
        if paused {
            issues.push("participation_paused");
        }
        if effective["reload_blocked"] == true {
            issues.push("reload_blocked");
        }
        if modes_known && !active {
            issues.push("no_active_capabilities");
        }
    }
    for work in std::iter::once(&status["pending"])
        .chain(status["pending_work"].as_array().into_iter().flatten())
        .chain(status["captured_work"].as_array().into_iter().flatten())
    {
        let acknowledged_historical = work["operator_acknowledged_at"].as_i64().is_some()
            && work["historical_unbound_unknown"] == true;
        if work["state"] == "unknown" {
            let code = if acknowledged_historical {
                "acknowledged_historical_uncertainty"
            } else if work["historical_uncertainty_aged"] == true {
                "historical_outcome_uncertain"
            } else {
                "pending_outcome_uncertain"
            };
            if !warnings.contains(&code) {
                warnings.push(code);
            }
        }
        if work["settlement_status"] == "settlement_window_closed" {
            if !warnings.contains(&"settlement_window_closed") {
                warnings.push("settlement_window_closed");
            }
            continue;
        }
        // Remote follow-up retains risk without becoming a dependency of
        // canonical distinct or already completed participation.
        if work["nonblocking_for_fresh_work"] == true {
            if !acknowledged_historical && !warnings.contains(&"background_remote_work_retained") {
                warnings.push("background_remote_work_retained");
            }
            continue;
        }
        if work["state"] != "unknown"
            && ["created_at", "updated_at"]
                .into_iter()
                .any(|field| work[field].as_i64().is_some_and(|time| time > at))
            && !issues.contains(&"clock_regressed")
        {
            issues.push("clock_regressed");
        }
        let timing = work["kind"]
            .as_str()
            .and_then(|lane| work_timing(status, lane, options));
        if work["state"]
            .as_str()
            .and_then(OperationState::parse)
            .is_some_and(OperationState::is_preparing)
            && let Some(timing) = timing.as_ref()
            && model_overdue(work, at, timing.poll, timing.model).is_none()
        {
            if !warnings.contains(&"model_deadline_unavailable") {
                warnings.push("model_deadline_unavailable");
            }
            if !issues.contains(&"model_deadline_unavailable") {
                issues.push("model_deadline_unavailable");
            }
        }
        if let Some(issue) = timing.as_ref().and_then(|timing| timing.issue(work, at))
            && !issues.contains(&issue)
        {
            issues.push(issue);
        }
    }
    if let Some(totals) = status["pending_work_totals"].as_object() {
        let acked = totals
            .get("historical_acknowledged_unknown")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let aged = totals
            .get("historical_uncertainty_aged")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let closed = totals
            .get("settlement_window_closed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let retained = totals
            .get("background_retained")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let unknowns = totals
            .get("by_status")
            .and_then(|map| map.get("unknown"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let unacked_aged = totals
            .get("historical_unacknowledged_aged_unknown")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| aged.saturating_sub(acked));
        let live_unknown = totals
            .get("live_unknown")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| unknowns.saturating_sub(acked.saturating_add(unacked_aged)));
        if acked > 0 && !warnings.contains(&"acknowledged_historical_uncertainty") {
            warnings.push("acknowledged_historical_uncertainty");
        }
        if unacked_aged > 0 && !warnings.contains(&"historical_outcome_uncertain") {
            warnings.push("historical_outcome_uncertain");
        }
        if live_unknown > 0 && !warnings.contains(&"pending_outcome_uncertain") {
            warnings.push("pending_outcome_uncertain");
        }
        if closed > 0 && !warnings.contains(&"settlement_window_closed") {
            warnings.push("settlement_window_closed");
        }
        if retained > 0 && !warnings.contains(&"background_remote_work_retained") {
            warnings.push("background_remote_work_retained");
        }
    }
    if options.expect_participation && lane_mode(status, "answer") == Some("active") {
        match (observation_age, answer_fresh) {
            (None, _) => issues.push("challenge_unobserved"),
            (_, Some(false)) => {
                if scheduled_idle_wake(status, "answer", at).is_none() {
                    issues.push("challenge_observation_stale");
                }
            }
            (_, None) if !issues.contains(&"effective_policy_unavailable") => {
                issues.push("effective_policy_unavailable");
            }
            _ => {}
        }
        if answer_floor.is_some()
            && answer["answered"] == false
            && epoch_age.is_some_and(|seconds| seconds > grace)
            && answer_fresh == Some(true)
        {
            issues.push("current_epoch_unanswered");
        }
        if answer["answered"].as_bool().is_none() {
            issues.push("answer_evidence_unavailable");
        }
    }
    let unresolved_models = status["operations"].as_array().map(|rows| {
        rows.iter()
            .filter(|row| {
                row["state"]
                    .as_str()
                    .and_then(OperationState::parse)
                    .is_some_and(OperationState::is_unresolved_model)
            })
            .fold(0_u64, |total, row| {
                total.saturating_add(row["count"].as_u64().unwrap_or(0))
            })
    });
    if unresolved_models.is_some_and(|count| count > 0) {
        warnings.push("model_execution_unresolved");
    }
    if status["participation"]["unresolved_count"]
        .as_u64()
        .unwrap_or(0)
        > 0
        && status["participation"]["risk_admissions"]
            .as_u64()
            .unwrap_or(0)
            > 0
    {
        warnings.push("participation_risk_admitted");
    }
    let preparing = status["operations"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|row| {
            row["state"]
                .as_str()
                .and_then(OperationState::parse)
                .is_some_and(OperationState::is_preparing)
                && row["count"].as_u64().unwrap_or(0) > 0
        });
    let admission = status["admission_blocked"].as_bool();
    // Final readiness is reduced only after required component findings are known.
    if admission == Some(true) && options.expect_participation {
        issues.push("admission_blocked");
    } else if admission.is_none() {
        issues.push("admission_unobserved");
    }
    let acknowledged_unknowns = status["pending_work_totals"]["historical_acknowledged_unknown"]
        .as_u64()
        .unwrap_or_else(|| {
            status["pending_work"].as_array().map_or(0u64, |rows| {
                rows.iter()
                    .filter(|work| {
                        work["state"] == "unknown"
                            && work["operator_acknowledged_at"].as_i64().is_some()
                            && work["historical_unbound_unknown"] == true
                    })
                    .count() as u64
            })
        });
    let unacknowledged_unresolved = status["participation"]["unresolved_count"]
        .as_u64()
        .unwrap_or(0)
        .saturating_sub(acknowledged_unknowns);
    let risk_attention = unacknowledged_unresolved > 0
        || issues.contains(&"dispatch_outcome_uncertain")
        || warnings.iter().any(|code| {
            matches!(
                *code,
                "pending_outcome_uncertain"
                    | "historical_outcome_uncertain"
                    | "model_execution_unresolved"
                    | "participation_risk_admitted"
                    | "background_remote_work_retained"
            )
        });
    let (work, intervention) = intervention::project(status, options, at);
    let mut thresholds = json!({});
    for lane in LANES {
        let policy = lane_policy(status, lane);
        let timing = work_timing(status, lane, options);
        thresholds[lane] = json!({
            "stale_seconds":cycle_floor(status,lane).map(|floor| options.stale_seconds.max(floor)),
            "work_seconds":timing.as_ref().map(|timing| timing.pending),
            "model_seconds":timing.as_ref().and_then(|timing| timing.model),
            "read_http_seconds":policy["timeouts"]["read_http_seconds"].as_u64(),
            "write_http_seconds":policy["timeouts"]["http_seconds"].as_u64(),
            "model_attempt_limit":policy["preparation"]["max_attempts_per_work"],
            "max_uncertain_replacements_per_work":policy["preparation"]["max_uncertain_replacements_per_work"].as_u64().unwrap_or(1),
            "timing_source":if timing.is_some() {"effective"} else {"unavailable"}
        });
    }
    let mut result = json!({
        "healthy":issues.is_empty(),"checked_at":at,
        "issues":issues,"warnings":warnings,"attention_required":!issues.is_empty() || !warnings.is_empty(),
        "unresolved_model_attempts":unresolved_models,"initialized":initialized,"paused":paused,
        "expect_participation":options.expect_participation,
        "reload_blocked":effective["reload_blocked"].as_bool(),
        "controller_stopped":status["controller_stopped"].as_bool().unwrap_or(false),
        "hosted_identity_verified":identity.verified(),"hosted_identity":identity.value(),
        "heartbeat_age_seconds":heartbeat_age,"observation_age_seconds":observation_age,
        "heartbeat_recent":fresh(effective["observed_at"].as_i64(),at,stale),
        "observing":fresh(answer["observed_at"].as_i64(),at,answer_stale),"preparing":preparing,
        "last_safety_observation_at":status["last_safety_observation_at"],
        "work":work,"intervention":intervention,"epoch_observed_age_seconds":epoch_age,
        "pending_age_seconds":age(&status["pending"]["created_at"],at),"admission_blocked":admission,
    });
    result["oldest_unresolved_operation"] = status["oldest_unresolved_operation"].clone();
    if let Some(sampled_at) = status["sampled_at"].as_i64().filter(|&ts| ts >= 0) {
        result["sampled_at"] = json!(sampled_at);
    }
    result["oldest_unresolved_since"] = status["oldest_unresolved_since"].clone();
    result["oldest_unresolved_age_seconds"] = json!(age(&status["oldest_unresolved_since"], at));
    result["affected_capabilities"] = status["affected_capabilities"].clone();
    result["progress_age_seconds"] = json!(age(&status["last_progress_at"], at));
    result["effective_capabilities"] = effective["policy"]["capabilities"].clone();
    result["effective_runtime"] = json!({
        "revision": effective["revision"].as_str(),
        "reload_blocked": effective["reload_blocked"].as_bool(),
    });
    // Store owns control freshness, closure and uncertainty; never infer them
    // from desired files or a successful resume.
    result["lane_controls"] = status["lane_controls"].clone();
    result["lane_participation"] = status["lane_participation"].clone();
    result["participation"] = status["participation"].clone();
    result["request_restrictions"] = status["request_restrictions"].clone();
    result["migration"] = status["migration"].clone();
    result["legacy_observation"] = status["legacy_observation"].clone();
    result["observations"] = status["observations"].clone();
    result["last_reported_build"] = status["last_reported_build"].clone();
    result["process_identity"] = json!(
        status["process_identity"]
            .as_str()
            .unwrap_or("not_assessed")
    );
    result["process_observation"] = status["process_observation"].clone();
    result["selected_image"] = status["selected_image"].clone();
    result["release_advisory"] = status["release_advisory"].clone();
    if let Some(delivery) = extract_origin_delivery(status) {
        result["origin_delivery"] = delivery;
    }
    if let Some(windows) = extract_origin_delivery_windows(status) {
        result["origin_delivery_windows"] = windows;
    }
    if let Some(activity) = extract_request_activity(status) {
        result["request_activity"] = activity;
    }
    result["evidence"] = json!("local_only");
    result["notifications"] = json!("local_exit_status_and_journal");
    result["assessment_scope"] = json!({"evidence":"local_only","state_filesystem":"not_assessed"});
    result["current_epoch"] = json!({
        "epoch":answer["epoch"].as_u64(),"answered":answer["answered"].as_bool(),
        "source":"answer","evidence_fresh":answer_fresh,
        "evidence":"last_local_observation_not_a_live_remote_check"
    });
    let identity_read_http_seconds = effective["policy"]["identity"]["read_http_seconds"].as_u64();
    result["thresholds"] = json!({
        "stale_seconds":stale,"answer_grace_seconds":grace,
        "cycle_floor_seconds":floor,"identity_read_http_seconds":identity_read_http_seconds,
        "timing_source":if floor.is_some() {"effective"} else {"unavailable"}
    });
    result["thresholds"]["lanes"] = thresholds;
    result["operational"] = json!({
        "status":"unknown","issues":issues,"evidence":"local_only_not_a_submission_guarantee"
    });
    result["risk"] = json!({
        "attention_required":risk_attention,
        "unresolved_effects":status["participation"]["unresolved_count"].as_u64(),
        "historical_eligible_answers":status["participation"]["lanes"]["answer"]["historical_eligible_count"].as_u64(),
        "capacity_exempt_answers":status["participation"]["lanes"]["answer"]["capacity_exempt_count"].as_u64(),
        "unresolved_model_attempts":unresolved_models,
        "uncertainty_summary":status["uncertainty_summary"].clone(),
        "operational_disposition":status["operational_disposition"].clone(),
        "retained_uncertainty_nonblocking_lanes":LANES.into_iter().filter(|lane|status["participation"]["lanes"][*lane]["retained_uncertainty_nonblocking"]==true).collect::<Vec<_>>(),
    });
    if status["operational_disposition"].is_object() {
        result["operational_disposition"] = status["operational_disposition"].clone();
    }
    result["risk"]["background_remote_work"] = json!(
        status["pending_work_totals"]["nonblocking_background"]
            .as_u64()
            .or_else(|| {
                status["pending_work"].as_array().map(|rows| {
                    rows.iter()
                        .filter(|work| work["nonblocking_for_fresh_work"] == true)
                        .count() as u64
                })
            })
    );
    result["components"] = components(status, &result, at, stale, options);
    qualify_components(&mut result, status, options);
    finalize_readiness(&mut result);
    intervention::qualify_operational(&mut result, status);
    sync_work_components(&mut result);
    operational_summary(&mut result);
    qualify_refresh(&mut result, status, options, at);
    result
}

/// Typed classification of an automatic managed health wait (exit 3), keeping
/// proven future retry deadlines distinct from bounded active in-flight I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitClass {
    None,
    TimedWait,
    ActiveInFlight,
}

impl WaitClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TimedWait => "timed_wait",
            Self::ActiveInFlight => "active_in_flight",
        }
    }
}

/// Classify a failed health check as a managed wait only when every issue
/// is covered by that lane's own fresh, bounded automatic admission path.
pub fn managed_health_wait(report: &Value) -> bool {
    classify_managed_wait(report) != WaitClass::None
}

/// Classify a failed health check into `TimedWait`, `ActiveInFlight`, or `None`.
pub fn classify_managed_wait(report: &Value) -> WaitClass {
    let Some(at) = report["checked_at"].as_i64() else {
        return WaitClass::None;
    };
    let Some(issues) = report["issues"]
        .as_array()
        .filter(|issues| !issues.is_empty())
    else {
        return WaitClass::None;
    };
    let stale_limit = report["thresholds"]["stale_seconds"]
        .as_i64()
        .filter(|&s| s > 0)
        .unwrap_or(Options::default().stale_seconds as i64);
    let identity_read_timeout = report["thresholds"]["identity_read_http_seconds"]
        .as_i64()
        .filter(|&s| s > 0)
        .unwrap_or(120);
    let identity_api = &report["components"]["api"]["identity"];
    let identity_retry = identity_api["retry_at"].as_i64().filter(|&next| next > at);
    let identity_in_flight_bounded =
        identity_api["in_flight_started_at"]
            .as_i64()
            .is_some_and(|started| {
                started <= at && at.saturating_sub(started) <= identity_read_timeout
            });
    let identity_in_flight = report["intervention"]["next_observation"]["owner"] == "account"
        && report["intervention"]["next_observation"]["purpose"] == "identity"
        && report["intervention"]["next_observation"]["status"] == "in_flight"
        && matches!(identity_api["state"].as_str(), Some("degraded" | "unknown"))
        && identity_in_flight_bounded;
    let identity_timed = identity_api["state"] == "degraded"
        && identity_retry.is_some_and(|next| next.saturating_sub(at) <= stale_limit.max(60));
    let transient_identity_wait = report["hosted_identity"]["status"] == "unavailable"
        && report["hosted_identity"]["rejection"].is_null()
        && report["hosted_identity"]["last_verified_at"]
            .as_i64()
            .is_some_and(|ts| ts <= at && at.saturating_sub(ts) <= 86_400)
        && (identity_timed || identity_in_flight);
    let mut uses_active_in_flight =
        transient_identity_wait && !identity_timed && identity_in_flight;
    let ctrl_only_identity_unavailable = report["components"]["controller"]["state"] == "unknown"
        && report["components"]["controller"]["reasons"]
            .as_array()
            .is_some_and(|r| !r.is_empty() && r.iter().all(|c| c == "hosted_identity_unavailable"));
    let controller_ok_for_wait = report["components"]["controller"]["state"] == "ok"
        || (transient_identity_wait && ctrl_only_identity_unavailable);

    let judge_stale_limit = report["thresholds"]["lanes"]["judge"]["stale_seconds"]
        .as_i64()
        .or_else(|| report["thresholds"]["stale_seconds"].as_i64())
        .filter(|&s| s > 0)
        .unwrap_or(Options::default().stale_seconds as i64);
    let judge_comp = &report["components"]["judge"];
    let judge_int = &report["work"]["judge"]["intervention"];
    let judge_assessment = &report["work"]["judge"]["assessment"];
    let in_flight_judge_assessment =
        matches!(judge_comp["mode"].as_str(), Some("active" | "read_only"))
            && judge_assessment["assessment_reason"] == "assessment_pending"
            && judge_assessment["observed_at"]
                .as_i64()
                .is_some_and(|ts| ts <= at && at.saturating_sub(ts) <= judge_stale_limit.max(60))
            && judge_assessment["valid_until"]
                .as_i64()
                .is_some_and(|until| until > at)
            && judge_int["status"] == "undetermined"
            && judge_int["reason"] == "work_evidence_unavailable"
            && judge_comp["reasons"].as_array().is_some_and(|r| {
                !r.is_empty() && r.iter().all(|c| c == "work_evidence_unavailable")
            });
    let judge_pending_unattended = in_flight_judge_assessment
        && report["paused"] == false
        && report["intervention"]["unattended"].is_null()
        && report["intervention"]["owner"] == "judge"
        && report["intervention"]["status"] == "undetermined";

    let identity_pending_unattended = transient_identity_wait
        && report["paused"] == false
        && report["intervention"]["unattended"].is_null()
        && report["intervention"]["status"] == "undetermined"
        && report["intervention"]["reason"] == "hosted_identity_unavailable";

    if !assessment::managed_controller_ready(report)
        || (report["intervention"]["unattended"] != true
            && !judge_pending_unattended
            && !identity_pending_unattended)
        || !controller_ok_for_wait
        || (report["hosted_identity_verified"] != true && !transient_identity_wait)
    {
        return WaitClass::None;
    }
    let timed_reason = |reason: &Value| {
        reason
            .as_str()
            .and_then(|reason| intervention::floor_kind(reason, &Value::Null))
            .is_some()
    };
    let mut explained: Vec<&str> = Vec::new();
    if transient_identity_wait {
        explained.push("hosted_identity_unavailable");
    }
    let mut aggregate_covered = false;
    for lane in LANES {
        let component = &report["components"][lane];
        let intervention = &report["work"][lane]["intervention"];
        let admission = &report["participation"]["lanes"][lane];
        let lane_blocked = component["mode"] == "active" && admission["allowed"] == false;
        if intervention["resolution"] == "polling_not_guaranteed"
            || report["work"][lane]["required_missing_observation"].is_object()
        {
            return WaitClass::None;
        }
        if matches!(component["state"].as_str(), Some("ok" | "disabled")) && !lane_blocked {
            continue;
        }
        let Some(reasons) = component["reasons"].as_array() else {
            return WaitClass::None;
        };
        if reasons.is_empty() {
            return WaitClass::None;
        }
        if transient_identity_wait
            && !lane_blocked
            && reasons.iter().all(|r| r == "hosted_identity_unavailable")
            && intervention["reason"] == "hosted_identity_unavailable"
            && matches!(
                intervention["status"].as_str(),
                Some("automatic_recovery" | "undetermined")
            )
        {
            continue;
        }
        // Use the failing lane's own stale threshold rather than the controller-wide max.
        let lane_stale_limit = report["thresholds"]["lanes"][lane]["stale_seconds"]
            .as_i64()
            .or_else(|| report["thresholds"]["stale_seconds"].as_i64())
            .filter(|&s| s > 0)
            .unwrap_or(Options::default().stale_seconds as i64);
        let lane_read_timeout = report["thresholds"]["lanes"][lane]["read_http_seconds"]
            .as_i64()
            .filter(|&s| s > 0)
            .unwrap_or(120);
        let lane_write_timeout = report["thresholds"]["lanes"][lane]["write_http_seconds"]
            .as_u64()
            .filter(|&s| s > 0)
            .unwrap_or(90);
        let next = intervention["next_at"].as_i64().filter(|&next| next > at);
        let discovery_started_bounded =
            report["components"]["api"]["lanes"][lane]["in_flight_started_at"]
                .as_i64()
                .is_some_and(|started| {
                    started <= at && at.saturating_sub(started) <= lane_read_timeout
                });
        let in_flight_discovery = intervention["status"] == "none_required"
            && intervention["reason"] == "read_in_flight"
            && matches!(
                intervention["next_action"].as_str(),
                Some("await_challenge" | "await_assignments")
            )
            && intervention["read_dependency"]
                .as_str()
                .is_none_or(intervention::is_discovery_dependency)
            && discovery_started_bounded;
        let in_flight_next_obs = intervention["status"] == "automatic_recovery"
            && intervention["next_observation"]["status"] == "in_flight";
        let is_judge_pending = lane == "judge" && in_flight_judge_assessment;
        let dispatching_in_flight_bounded = report["pending_work"].as_array().is_some_and(|rows| {
            let target_id = (report["work"][lane]["state"].as_str() == Some("dispatching"))
                .then(|| report["work"][lane]["operation_id"].as_i64())
                .flatten();
            let mut matched = 0u64;
            let mut target_matched = target_id.is_none();
            for row in rows {
                if row["state"].as_str() != Some("dispatching") {
                    continue;
                }
                let Some(owner_lane) = row["kind"].as_str() else {
                    return false;
                };
                if let Some(tid) = target_id
                    && owner_lane == lane
                    && row["operation_id"].as_i64() == Some(tid)
                {
                    target_matched = true;
                }
                let owner_write_timeout =
                    report["thresholds"]["lanes"][owner_lane]["write_http_seconds"]
                        .as_u64()
                        .filter(|&s| s > 0)
                        .unwrap_or(lane_write_timeout);
                let within_budget = row["http_deadline"].as_i64().map_or_else(
                    || age(&row["updated_at"], at).is_some_and(|s| s <= owner_write_timeout),
                    |deadline| at <= deadline,
                );
                if !within_budget {
                    return false;
                }
                matched = matched.saturating_add(1);
            }
            let expected = report["pending_work_totals"]["by_status"]["dispatching"].as_u64();
            let all_observed = expected.is_none_or(|exp| matched >= exp);
            matched > 0 && target_matched && all_observed
        });
        let is_active_effect_wait = component["mode"] == "active"
            && lane_blocked
            && admission["reason"] == "effect_in_flight"
            && admission["structural_blocker"].is_null()
            && (report["work"][lane]["state"].as_str() == Some("dispatching")
                || admission["own_remaining"].as_u64() != Some(0))
            && matches!(
                intervention["status"].as_str(),
                Some("none_required" | "automatic_recovery")
            )
            && intervention["reason"] == "effect_in_flight"
            && intervention["next_action"] == "await_effect"
            && dispatching_in_flight_bounded
            && reasons
                .iter()
                .all(|r| matches!(r.as_str(), Some("admission_blocked" | "effect_in_flight")));
        if !matches!(component["mode"].as_str(), Some("active" | "read_only")) {
            return WaitClass::None;
        }
        if !in_flight_discovery
            && !is_judge_pending
            && !is_active_effect_wait
            && (intervention["status"] != "automatic_recovery"
                || (next.is_none() && !in_flight_next_obs))
        {
            return WaitClass::None;
        }
        let is_strict_blocked_wait = component["mode"] == "active"
            && next.is_some()
            && reasons.len() == 1
            && component["state"] == "blocked"
            && intervention["reason"] == reasons[0]
            && intervention["next_action"] == "await_retry_eligibility"
            && intervention["observation_fresh"] == true
            && timed_reason(&reasons[0]);
        // When waiting on a per-assignment hydration read (`candidate_wait` for discovery or
        // `read_dependency == "assignment"`), use the exact assignment read's `read_last_success_at`
        // emitted by `intervention::project` so healthy inventory refreshes never excuse a broken
        // assignment hydration read.
        let is_assignment_read_wait = (intervention["candidate_wait"].is_object()
            && intervention["candidate_wait"]["target"] != "preparation")
            || intervention["read_dependency"] == "assignment";
        let last_success_at = if is_assignment_read_wait {
            intervention["read_last_success_at"].as_i64()
        } else if lane == "judge" {
            report["work"]["judge"]["assessment"]["observed_at"]
                .as_i64()
                .or_else(|| report["components"]["api"]["lanes"][lane]["last_success_at"].as_i64())
        } else {
            report["observations"][lane]["observed_at"]
                .as_i64()
                .or_else(|| report["components"]["api"]["lanes"][lane]["last_success_at"].as_i64())
        };
        let bounded_outage_age = (!is_assignment_read_wait
            && intervention["observation_fresh"] == true)
            || last_success_at.is_some_and(|ts| {
                ts <= at
                    && at.saturating_sub(ts) as u64
                        <= (lane_stale_limit.max(60) as u64).saturating_mul(2)
            });
        let within_next_window = if in_flight_discovery || in_flight_next_obs || is_judge_pending {
            true
        } else {
            next.is_some_and(|next_at| next_at.saturating_sub(at) <= lane_stale_limit.max(60))
        };
        let is_transient_upstream_wait = !is_strict_blocked_wait
            && bounded_outage_age
            && within_next_window
            && (in_flight_discovery
                || is_judge_pending
                || (matches!(
                    intervention["reason"].as_str(),
                    Some("read_backoff" | "shared_server_restriction")
                ) && matches!(
                    intervention["next_action"].as_str(),
                    Some("observe_challenge" | "observe_assignments" | "await_retry_eligibility")
                )))
            && (matches!(component["state"].as_str(), Some("degraded" | "blocked"))
                || ((is_judge_pending || in_flight_discovery) && component["state"] == "unknown"))
            && reasons.iter().all(|reason| {
                matches!(
                    reason.as_str(),
                    Some(
                        "api_dependency_unavailable"
                            | "challenge_observation_stale"
                            | "shared_server_restriction"
                            | "work_evidence_unavailable"
                            | "admission_blocked"
                    )
                )
            });
        if !is_strict_blocked_wait && !is_transient_upstream_wait && !is_active_effect_wait {
            return WaitClass::None;
        }
        if is_active_effect_wait
            || (is_transient_upstream_wait
                && next.is_none()
                && (in_flight_discovery || in_flight_next_obs || is_judge_pending))
        {
            uses_active_in_flight = true;
        }
        for reason in reasons {
            if let Some(code) = reason.as_str() {
                explained.push(code);
            }
        }
        if is_transient_upstream_wait && lane == "answer" {
            // `components.answer.reasons` carries only the highest-priority finding
            // (e.g. `api_dependency_unavailable`), while top-level `issues` also
            // records `challenge_observation_stale` for the same bounded wait.
            explained.push("challenge_observation_stale");
        }
        if lane_blocked {
            if is_active_effect_wait {
                aggregate_covered = true;
                explained.push("effect_in_flight");
            } else {
                let reason = &admission["reason"];
                let deadline = admission["not_before"]
                    .as_i64()
                    .max(admission["request_restriction_at"].as_i64());
                if !timed_reason(reason)
                    || deadline.is_none_or(|until| until <= at || Some(until) > next)
                {
                    return WaitClass::None;
                }
                aggregate_covered = true;
                if let Some(code) = reason.as_str() {
                    explained.push(code);
                }
            }
        }
    }
    let all_explained = issues.iter().all(|issue| {
        issue.as_str().is_some_and(|code| {
            (code == "admission_blocked"
                && aggregate_covered
                && report["admission_blocked"] == true)
                || explained.contains(&code)
        })
    });
    if !all_explained {
        WaitClass::None
    } else if uses_active_in_flight {
        WaitClass::ActiveInFlight
    } else {
        WaitClass::TimedWait
    }
}

/// Compact 3-axis operator summary for `agmi health --summary`: separates
/// controller liveness, current participation posture, and retained historical risk.
/// Preserves `unknown` / `null` / `intentionally_inactive` honestly rather than
/// turning missing evidence into positive "clear" or "operational" claims (M5).
pub fn summary_report(report: &Value) -> Value {
    let controller_state = report["intervention"]["controller"]["state"]
        .as_str()
        .or_else(|| {
            if report["controller_stopped"] == true {
                Some("stopped")
            } else {
                report["components"]["controller"]["state"].as_str()
            }
        })
        .unwrap_or("unknown");
    let all_lanes_inactive = LANES.iter().all(|lane| {
        matches!(
            report["components"][lane]["state"].as_str(),
            Some("disabled")
        ) || matches!(report["components"][lane]["mode"].as_str(), Some("off"))
    });
    let any_lane_active = LANES
        .iter()
        .any(|lane| report["components"][lane]["mode"] == "active");
    let any_lane_read_only = LANES
        .iter()
        .any(|lane| report["components"][lane]["mode"] == "read_only");
    let reload_is_blocked =
        report["reload_blocked"] == true || report["effective_runtime"]["reload_blocked"] == true;
    let wait_class = if report["healthy"] == true {
        WaitClass::None
    } else {
        classify_managed_wait(report)
    };
    let participation_status = if report["healthy"] == true {
        if report["paused"] == true || all_lanes_inactive {
            "intentionally_inactive"
        } else if !any_lane_active && any_lane_read_only {
            "read_only"
        } else if reload_is_blocked {
            "degraded"
        } else {
            "operational"
        }
    } else if wait_class != WaitClass::None {
        "degraded_waiting_automatically"
    } else if report["intervention"]["status"] == "automatic_recovery" {
        "degraded"
    } else if report["healthy"].as_bool().is_none()
        || report["components"]["controller"]["state"] == "unknown"
    {
        "unknown"
    } else {
        "blocked"
    };
    let unresolved = report["risk"]["unresolved_effects"].as_u64();
    let models = report["risk"]["unresolved_model_attempts"].as_u64();
    let background = report["risk"]["background_remote_work"].as_u64();
    let historical_status = if report["risk"]["attention_required"] == true {
        if report["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|c| c == "pending_outcome_uncertain"))
        {
            "needs_triage"
        } else {
            "retained"
        }
    } else if let (Some(u), Some(m), Some(b)) = (unresolved, models, background) {
        if u == 0 && m == 0 && b == 0 {
            "clear"
        } else {
            "retained"
        }
    } else {
        "unknown"
    };
    let reload_blocked: Value = report["reload_blocked"]
        .as_bool()
        .or_else(|| report["effective_runtime"]["reload_blocked"].as_bool())
        .map_or(Value::Null, Value::from);
    let mut lanes = serde_json::Map::new();
    for lane in LANES {
        lanes.insert(
            lane.to_owned(),
            json!({
                "mode": report["components"][lane]["mode"],
                "state": report["components"][lane]["state"],
                "reasons": report["components"][lane]["reasons"],
                "progress": report["work"][lane]["progress"],
                "intervention": report["work"][lane]["intervention"]["status"],
                "reason": report["work"][lane]["intervention"]["reason"],
                "next_at": report["work"][lane]["intervention"]["next_at"],
            }),
        );
    }
    let mut summary = json!({
        "summary": true,
        "healthy": report["healthy"],
        "attention_required": report["attention_required"],
        "checked_at": report["checked_at"],
        "operational_now": report["operational"]["status"],
        "controller": {
            "state": controller_state,
            "component_state": report["components"]["controller"]["state"],
            "component_reasons": report["components"]["controller"]["reasons"],
            "owner": report["intervention"]["controller"]["owner"],
            "run_mode": report["intervention"]["controller"]["run_mode"],
            "process_reason": report["process_observation"]["reason"],
            "runtime_revision": report["effective_runtime"]["revision"],
            "heartbeat_age_seconds": report["heartbeat_age_seconds"],
            "state_free_mib": report["state_free_mib"],
            "reload_blocked": reload_blocked,
        },
        "participation": {
            "status": participation_status,
            "wait_kind": wait_class.as_str(),
            "paused": report["paused"],
            "hosted_identity": report["hosted_identity"]["status"],
            "lanes": lanes,
        },
        "historical_reconciliation": {
            "status": historical_status,
            "unresolved_effects": report["risk"]["unresolved_effects"],
            "unresolved_model_attempts": report["risk"]["unresolved_model_attempts"],
            "background_remote_work": report["risk"]["background_remote_work"],
            "attention_required": report["risk"]["attention_required"],
            "uncertainty_summary": report["risk"]["uncertainty_summary"],
            "operational_disposition": report["risk"]["operational_disposition"],
        },
        "current_epoch": report["current_epoch"],
        "answerloop": report["work"]["answer"]["answerloop"],
        "issues": report["issues"],
        "warnings": report["warnings"],
        "next_actions": report["next_actions"],
        "evidence": "local_only",
    });
    if let Some(sampled_at) = report["sampled_at"].as_i64().filter(|&ts| ts >= 0) {
        summary["sampled_at"] = json!(sampled_at);
    }
    if let Some(delivery) = extract_origin_delivery(report)
        && delivery["enabled"] == true
        && (delivery["preferred_index"].as_u64().unwrap_or(0) > 0
            || delivery["failover_count"].as_u64().unwrap_or(0) > 0
            || delivery["logical_requests_attempting_fallback"]
                .as_u64()
                .unwrap_or(0)
                > 0)
    {
        summary["origin_delivery"] = delivery;
    }
    if let Some(windows) = extract_origin_delivery_windows(report) {
        summary["origin_delivery_windows"] = windows;
    }
    if let Some(activity) = extract_request_activity_compact(report) {
        summary["request_activity"] = activity;
    }
    summary
}

fn operational_summary(report: &mut Value) {
    report["operational_now"] = report["operational"]["status"].clone();
    let historical = report["risk"]["historical_eligible_answers"].as_u64();
    let unresolved = report["risk"]["unresolved_effects"].as_u64();
    report["historical_uncertainty"] = json!({
        "status":if historical.is_some_and(|count| count > 0) {"retained"}
            else if unresolved == Some(0) && report["risk"]["unresolved_model_attempts"] == 0 {
                "none"
            } else {"not_assessed"},
        "historical_eligible_answers":historical,
        "other_unresolved_scope":"not_assessed"
    });
    report["operator_action_required"] = json!(matches!(
        report["intervention"]["status"].as_str(),
        Some("operator_required" | "undetermined")
    ));
    report["severity"] = json!(match report["operational"]["status"].as_str() {
        Some("clear")
            if report["attention_required"] == true
                || report["operator_action_required"] == true =>
            "warning",
        Some("clear") => "clear",
        Some("blocked") => "blocked",
        Some("degraded") => "degraded",
        _ => "unknown",
    });
}

/// Presentation only: the original completion and readiness predicates decide
/// safety, and every deadline comes from the same lane's original evidence.
fn qualify_refresh(report: &mut Value, status: &Value, options: Options, at: i64) {
    for lane in LANES {
        let stale = cycle_floor(status, lane).map(|floor| options.stale_seconds.max(floor));
        let observed = if lane == "judge" {
            status["work"][lane]["assessment"]["observed_at"].as_i64()
        } else {
            observation(status, lane)["observed_at"].as_i64()
        };
        let mut original_deadline = None::<i64>;
        let mut retain_deadline = |value: i64| {
            original_deadline =
                Some(original_deadline.map_or(value, |previous| previous.min(value)));
        };
        if let Some((observed, stale)) = observed.zip(stale) {
            retain_deadline(
                observed
                    .saturating_add(i64::try_from(stale).unwrap_or(i64::MAX))
                    .saturating_add(1),
            );
            if lane != "judge"
                && let Some(maximum) =
                    lane_policy(status, lane)["schedule"]["observation_max_age_seconds"].as_u64()
            {
                retain_deadline(
                    observed.saturating_add(i64::try_from(maximum).unwrap_or(i64::MAX)),
                );
            }
        }
        for assessment in [
            &status["work"][lane]["assessment"],
            &status["lane_participation"][lane]["assessment"],
        ] {
            if assessment["observed_at"].as_i64() == observed
                && let Some(deadline) = assessment["valid_until"].as_i64()
            {
                retain_deadline(deadline);
            }
        }
        if lane == "mine"
            && lane_policy(status, lane)["schedule"]["each_epoch"] != true
            && let Some(deadline) = status["work"][lane]["completion_valid_until"].as_i64()
        {
            retain_deadline(deadline);
        }
        let row = api::discovery(status, lane);
        let failed = row.is_some_and(intervention::read_failed);
        let in_flight =
            row.is_some_and(|row| row["in_flight"] == true || row["state"] == "in_flight");
        let safe = lane_mode(status, lane) == Some("active")
            && report["components"]["controller"]["state"] == "ok"
            && report["components"][lane]["state"] == "ok"
            && report["work"][lane]["intervention"]["status"] == "none_required"
            && stale.is_some_and(|stale| work_complete(status, lane, at, stale));
        let (state, reason) = if (failed || in_flight) && safe {
            if in_flight {
                ("refreshing", "completed_work_discovery_in_flight")
            } else {
                ("transient", "completed_work_discovery_failed")
            }
        } else if failed || in_flight {
            ("blocked", "required_evidence_or_action_outstanding")
        } else if row.is_none() {
            ("unknown", "discovery_evidence_unavailable")
        } else {
            ("idle", "no_refresh_outstanding")
        };
        report["work"][lane]["refresh"] = json!({
            "state":state,"reason":reason,"observed_at":observed,
            "valid_until":original_deadline,
            "evidence":"same_lane_original_completion_not_retry_authority"
        });
    }
}

fn sync_work_components(report: &mut Value) {
    for lane in LANES {
        report["work"][lane]["operational"] = json!({
            "state":report["components"][lane]["state"],
            "reasons":report["components"][lane]["reasons"],
        });
    }
}

fn settled_inventory(assessment: &Value) -> bool {
    let settled = assessment["exclusions"]["already_settled"].as_u64();
    settled.is_some_and(|count| count > 0)
        && settled == assessment["observed_opportunities"].as_u64()
}

fn work_complete(status: &Value, lane: &str, at: i64, stale: u64) -> bool {
    if status["lane_participation"][lane]["freshness"] == "stale" {
        return false;
    }
    let work = &status["work"][lane];
    if lane == "judge" {
        judge_inventory_fresh(status, at, stale)
            && matches!(
                judge_inventory(&work["assessment"]),
                JudgeInventory::Idle | JudgeInventory::Exhausted
            )
            && model_route_fault(&work["model"]).is_none()
            && !judge_model_relevance_unknown(&work["model"])
            && !current_remote_work(status, lane)
            && !status["pending_work"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|row| {
                    row["kind"] == lane
                        && row.get("nonblocking_for_fresh_work") == Some(&Value::Null)
                })
    } else {
        let observed = observation(status, lane);
        observation_fresh(status, lane, observed["observed_at"].as_i64(), at, stale) == Some(true)
            && if lane == "answer" {
                observed["answered"] == true
            } else {
                work["phase"] == "completed"
                    && observed["epoch"].as_u64().is_some()
                    && work["operation_epoch"] == observed["epoch"]
                    && (lane_policy(status, lane)["schedule"]["each_epoch"] == true
                        || work["completion_valid_until"]
                            .as_i64()
                            .is_some_and(|deadline| at < deadline))
            }
    }
}

fn push_issue(result: &mut Value, code: &str) {
    let issues = result["issues"]
        .as_array_mut()
        .expect("health issues array");
    if !issues.iter().any(|issue| issue == code) {
        issues.push(json!(code));
    }
}

pub(crate) fn judge_model_relevance_unknown(model: &Value) -> bool {
    model["scope"] == "unassessed_assignment"
        && model["state"]
            .as_str()
            .and_then(OperationState::parse)
            .is_some_and(OperationState::is_judge_unassessed_model)
}

fn judge_inventory_fresh(status: &Value, at: i64, stale: u64) -> bool {
    status["lane_participation"]["judge"]["freshness"] != "stale"
        && assessment_fresh(&status["work"]["judge"]["assessment"], at, stale)
}

pub(crate) fn model_route_fault(model: &Value) -> Option<&'static str> {
    if model["current_route"] != true {
        return None;
    }
    match model["failure_category"].as_str()? {
        "native_auth_unavailable" => Some("model_authentication_failed"),
        "native_api_unsupported"
        | "native_route_mismatch"
        | "executable_unavailable"
        | "core_guidance_missing"
        | "invalid_solver_setup"
        | "unsupported_harness_version"
        // Legacy retired reason codes retained for SQLite journal backward compatibility.
        | "native_qualification_failed"
        | "native_qualification_unavailable"
        | "invalid_model_deadline" => Some("model_configuration_failed"),
        _ => None,
    }
}

fn current_remote_work(status: &Value, lane: &str) -> bool {
    std::iter::once(&status["pending"])
        .chain(status["pending_work"].as_array().into_iter().flatten())
        .any(|work| {
            work["kind"] == lane
                && work
                    .get("nonblocking_for_fresh_work")
                    .is_none_or(|flag| flag == false)
                && work["state"]
                    .as_str()
                    .and_then(OperationState::parse)
                    .is_some_and(OperationState::is_current_remote_work)
        })
}

fn current_work(status: &Value, lane: &str) -> bool {
    std::iter::once(&status["pending"])
        .chain(status["pending_work"].as_array().into_iter().flatten())
        .chain(status["captured_work"].as_array().into_iter().flatten())
        .any(|work| {
            work["kind"] == lane
                && work
                    .get("nonblocking_for_fresh_work")
                    .is_none_or(|flag| flag == false)
                && work["state"]
                    .as_str()
                    .and_then(OperationState::parse)
                    .is_some_and(OperationState::is_current_work)
        })
        || (matches!(
            status["work"][lane]["read_key"]["purpose"].as_str(),
            Some("job" | "receipt")
        ) && status["work"][lane]["operation_id"].as_i64().is_some())
}

fn expectation_only(code: &str) -> bool {
    matches!(
        code,
        "participation_paused"
            | "admission_paused"
            | "lane_paused"
            | "reload_blocked"
            | "config_reload_rejected"
            | "capability_not_active"
            | "no_active_capabilities"
    )
}

fn qualify_components(result: &mut Value, status: &Value, options: Options) {
    for name in ["controller", "answer", "judge", "mine"] {
        let mode = lane_mode(status, name);
        let current = name != "controller" && current_work(status, name);
        let required = name == "controller"
            || mode == Some("read_only")
            || current
            || (options.expect_participation && mode == Some("active"));
        if mode == Some("active") {
            let admission = &status["participation"]["lanes"][name];
            if !options.expect_participation {
                match admission.get("pre_intent_blocker") {
                    Some(Value::Null) => {}
                    Some(blocker) => push_issue(
                        result,
                        blocker["reason"]
                            .as_str()
                            .unwrap_or("admission_evidence_unavailable"),
                    ),
                    None => push_issue(result, "admission_evidence_unavailable"),
                }
            } else if admission["allowed"] == false {
                push_issue(
                    result,
                    admission["reason"].as_str().unwrap_or("admission_blocked"),
                );
            }
        }
        if result["work"][name]["required_missing_observation"].is_object() {
            push_issue(result, "api_dependency_unavailable");
            let component = &mut result["components"][name];
            if let Some(reasons) = component["reasons"].as_array_mut()
                && !reasons
                    .iter()
                    .any(|reason| reason == "api_dependency_unavailable")
            {
                reasons.push(json!("api_dependency_unavailable"));
            }
            if component["state"] == "ok" {
                component["state"] = json!("degraded");
            }
        }
        if current
            && let Some(dependency) = api::bound(status, &status["work"][name])
            && matches!(dependency["purpose"].as_str(), Some("job" | "receipt"))
            // Bound 404s already use the causal, page-independent decision
            // above. Selection for display does not make a receipt required.
            && dependency["status"] != 404
        {
            let stale = cycle_floor(status, name)
                .unwrap_or(0)
                .max(options.stale_seconds);
            let at = result["checked_at"]
                .as_i64()
                .expect("health observation time");
            if api::has_future_observation(dependency, at) {
                push_issue(result, "clock_regressed");
            } else if intervention::read_failed(dependency)
                && fresh(dependency["last_failure_at"].as_i64(), at, stale)
            {
                push_issue(result, "api_dependency_unavailable");
            }
        }
        if !required
            || matches!(
                result["components"][name]["state"].as_str(),
                Some("ok" | "disabled")
            )
        {
            continue;
        }
        let reasons = result["components"][name]["reasons"].take();
        for reason in reasons
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if options.expect_participation || !expectation_only(reason) {
                push_issue(result, reason);
            }
        }
        result["components"][name]["reasons"] = reasons;
    }
}

fn unknown_issue(code: &str) -> bool {
    matches!(
        code,
        "effective_policy_unavailable"
            | "effective_mode_unavailable"
            | "clock_regressed"
            | "controller_unobserved"
            | "controller_stale"
            | "controller_evidence_unavailable"
            | "challenge_unobserved"
            | "challenge_observation_stale"
            | "answer_evidence_unavailable"
            | "admission_unobserved"
            | "model_deadline_unavailable"
            | "state_disk_space_unavailable"
            | "runtime_restored_observation_pending"
            | "local_evidence_unavailable"
            | "lane_control_state_missing"
            | "lane_control_continuity"
            | "work_evidence_unavailable"
            | "admission_evidence_unavailable"
            | "reconciliation_evidence_unavailable"
            | "reconciliation_evidence_truncated"
            | "hosted_identity_unobserved"
            | "hosted_identity_unavailable"
            | "hosted_identity_invalid_response"
            | "hosted_identity_legacy_unknown"
    )
}

fn issue_state(result: &Value, code: &str) -> &'static str {
    if unknown_issue(code) {
        return "unknown";
    }
    match code {
        "admission_blocked" | "admission_paused" | "lane_paused" => return "blocked",
        "not_initialized"
        | "migration_pending"
        | "identity_mismatch"
        | "api_routing_mismatch"
        | "controller_stopped"
        | "process_identity_mismatch"
        | "participation_paused"
        | "reload_blocked"
        | "state_disk_space_low"
        | "api_dependency_unavailable"
        | "model_work_overdue"
        | "dispatch_outcome_uncertain"
        | "pending_work_overdue"
        | "pending_model_execution_expired"
        | "hosted_identity_authentication_failed"
        | "hosted_identity_mismatch" => return "degraded",
        _ => {}
    }
    for name in ["controller", "answer", "judge", "mine"] {
        let admission = &result["participation"]["lanes"][name];
        if admission["pre_intent_blocker"]["reason"] == code
            || (admission["allowed"] == false && admission["reason"] == code)
        {
            return "blocked";
        }
        let row = &result["components"][name];
        if row["reasons"]
            .as_array()
            .is_some_and(|reasons| reasons.iter().any(|reason| reason == code))
        {
            return match row["state"].as_str() {
                Some("degraded") => "degraded",
                Some("blocked") => "blocked",
                _ => "unknown",
            };
        }
        if row["admission"]["allowed"] == false && row["admission"]["reason"] == code {
            return "blocked";
        }
    }
    "degraded"
}

fn finalize_readiness(result: &mut Value) {
    let issues = result["issues"].as_array().expect("health issues array");
    let mut state = "clear";
    let rank = |state| match state {
        "degraded" => 3,
        "blocked" => 2,
        "unknown" => 1,
        _ => 0,
    };
    for code in issues.iter().filter_map(Value::as_str) {
        let finding = issue_state(result, code);
        if rank(finding) > rank(state) {
            state = finding;
        }
    }
    result["healthy"] = json!(issues.is_empty());
    result["operational"]["status"] = json!(state);
    result["operational"]["issues"] = result["issues"].clone();
    result["attention_required"] = json!(
        result["healthy"] != true
            || result["warnings"]
                .as_array()
                .is_some_and(|warnings| !warnings.is_empty())
    );
}

fn apply_disk_issue(result: &mut Value, code: &str) {
    push_issue(result, code);
    let row = &mut result["components"]["controller"];
    if row["state"] == "ok" || (code == "state_disk_space_low" && row["state"] == "unknown") {
        row["state"] = json!(if code == "state_disk_space_low" {
            "degraded"
        } else {
            "unknown"
        });
        row["next_actions"] = inspection_actions();
    }
    let reasons = row["reasons"].as_array_mut().expect("component reasons");
    reasons.retain(|reason| reason != "controller_recent");
    if !reasons.iter().any(|reason| reason == code) {
        reasons.push(json!(code));
    }
    intervention::qualify_disk(result, code);
    finalize_readiness(result);
}

fn component(state: &str, reason: &str, observed: Option<i64>, at: i64) -> Value {
    json!({
        "state":state,"reasons":[reason],"observed_at":observed,
        "age_seconds":observed.filter(|time| *time <= at).map(|time| at.saturating_sub(time) as u64),
        "next_actions":if state == "ok" || state == "disabled" {
            json!([])
        } else {
            inspection_actions()
        }
    })
}

fn inspection_actions() -> Value {
    json!([{"kind":"instruction","authorization_required":false,
        "message":"Inspect agmi status and agmi health using the same selected configuration; these commands read local evidence only."}])
}

/// A stable shape for unavailable local evidence; this grants no replay authority.
pub fn unknown_components() -> Value {
    let mut value = json!({"api":api::unknown()});
    for name in ["controller", "answer", "judge", "mine"] {
        value[name] = component("unknown", "local_evidence_unavailable", None, 0);
        if name != "controller" {
            value[name]["mode"] = Value::Null;
        }
    }
    value
}

fn fresh(timestamp: Option<i64>, at: i64, stale: u64) -> bool {
    timestamp.is_some_and(|time| time <= at && at.saturating_sub(time) as u64 <= stale)
}

fn observation_fresh(
    status: &Value,
    lane: &str,
    timestamp: Option<i64>,
    at: i64,
    stale: u64,
) -> Option<bool> {
    let maximum_age = lane_policy(status, lane)["schedule"]["observation_max_age_seconds"]
        .as_u64()
        .filter(|seconds| *seconds > 0)?;
    let assessment = &status["lane_participation"][lane]["assessment"];
    // A later policy must not extend an already recorded observation deadline.
    let recorded_bound = assessment.is_null()
        || assessment["observed_at"].as_i64() != timestamp
        || assessment_fresh(assessment, at, stale);
    Some(
        fresh(timestamp, at, stale)
            && timestamp.is_some_and(|time| (at.saturating_sub(time) as u64) < maximum_age)
            && status["lane_participation"][lane]["freshness"] != "stale"
            && recorded_bound,
    )
}

fn assessment_fresh(assessment: &Value, at: i64, stale: u64) -> bool {
    // Aggregate inventory validity expires at its earliest page, not its last.
    fresh(assessment["observed_at"].as_i64(), at, stale)
        && assessment["valid_until"]
            .as_i64()
            .is_some_and(|until| until > at)
}

fn components(status: &Value, health: &Value, at: i64, stale: u64, options: Options) -> Value {
    let effective = &status["effective_runtime"];
    let observed = effective["observed_at"].as_i64();
    let active = LANES
        .iter()
        .any(|name| lane_mode(status, name) == Some("active"));
    let identity = hosted_identity(status);
    // Participation gates must not conceal independent intrinsic core evidence.
    let controller_findings = [
        (status["initialized"] != true, "unknown", "not_initialized"),
        (
            status["migration"]["pending"] == true,
            "blocked",
            "migration_pending",
        ),
        (
            status["identity_matches_config"] == false,
            "blocked",
            "identity_mismatch",
        ),
        (
            status["network_routing"]["matches_config"] == false,
            "blocked",
            "api_routing_mismatch",
        ),
        (
            status["process_identity"] == "mismatch",
            "blocked",
            "process_identity_mismatch",
        ),
        (
            status["controller_stopped"] == true || status["process_identity"] == "stopped",
            "blocked",
            "controller_stopped",
        ),
        (
            status["paused"] == true && active,
            "blocked",
            "participation_paused",
        ),
        (
            effective["reload_blocked"] == true,
            "blocked",
            "reload_blocked",
        ),
        (
            health["thresholds"]["timing_source"] != "effective"
                || LANES.iter().any(|name| {
                    !matches!(
                        lane_mode(status, name),
                        Some("active" | "read_only" | "off")
                    )
                }),
            "unknown",
            "effective_policy_unavailable",
        ),
        (
            observed.is_some_and(|time| time > at),
            "unknown",
            "clock_regressed",
        ),
        (observed.is_none(), "unknown", "controller_unobserved"),
        (
            observed.is_some_and(|time| time <= at) && !fresh(observed, at, stale),
            "unknown",
            "controller_stale",
        ),
        (
            active
                && (identity.rejected()
                    || (status["paused"] == false && identity.verified() != Some(true))),
            if identity.rejected() {
                "blocked"
            } else {
                "unknown"
            },
            identity.reason(),
        ),
        (
            status["paused"].as_bool().is_none()
                || status["identity_matches_config"].as_bool().is_none()
                || status["controller_stopped"].as_bool().is_none(),
            "unknown",
            "controller_evidence_unavailable",
        ),
    ];
    let intrinsic = controller_findings.iter().find(|(applies, _, _)| *applies);
    let (state, reason) = intrinsic
        .map(|(_, state, reason)| (*state, *reason))
        .unwrap_or(("ok", "controller_recent"));
    let mut controller = component(state, reason, observed, at);
    if intrinsic.is_some() {
        controller["reasons"] = controller_findings
            .iter()
            .filter(|(applies, _, _)| *applies)
            .map(|(_, _, reason)| json!(reason))
            .collect();
    }
    let apis = api::evaluate(status, at, options.stale_seconds);
    let mut value = json!({"controller":controller,"api":apis});
    for name in LANES {
        let mode = lane_mode(status, name);
        let stale = cycle_floor(status, name)
            .unwrap_or(0)
            .max(options.stale_seconds);
        let timing = work_timing(status, name, options);
        let work = &status["work"][name];
        let primary = &value["api"]["lanes"][name];
        let observation = if name == "judge" {
            work["assessment"]["observed_at"].as_i64()
        } else {
            observation(status, name)["observed_at"].as_i64()
        };
        let evidence_at = observation.or(primary["observed_at"].as_i64());
        // Decide with borrowed codes; allocate each JSON component only once.
        let mut finding = ("unknown", "work_evidence_unavailable", evidence_at);
        let mut concurrent_read_issue = None;
        if mode == Some("off") {
            finding = ("disabled", "capability_off", observed);
        } else if observation.is_some_and(|time| time > at) {
            finding = ("unknown", "clock_regressed", observation);
        } else if mode == Some("active")
            && status["lane_controls"][name]["authoritative_closure"]["state"] == "closed"
        {
            let closure = &status["lane_controls"][name]["authoritative_closure"];
            let has_reason = |code| {
                closure["reasons"]
                    .as_array()
                    .is_some_and(|reasons| reasons.iter().any(|reason| reason == code))
            };
            finding = (
                "blocked",
                if has_reason("global_paused") {
                    "admission_paused"
                } else if has_reason("lane_paused") {
                    "lane_paused"
                } else {
                    "admission_blocked"
                },
                status["lane_controls"][name]["authoritative_closure"]["observed_at"].as_i64(),
            );
        } else if !matches!(mode, Some("active" | "read_only")) {
            finding = ("unknown", "effective_mode_unavailable", observed);
        } else {
            let read_only = mode == Some("read_only");
            let admission = work["admission"]["allowed"]
                .as_bool()
                .map(|allowed| !allowed);
            if !read_only && (admission == Some(true) || work["phase"] == "blocked") {
                finding = (
                    "blocked",
                    work["admission"]["reason"]
                        .as_str()
                        .unwrap_or("admission_blocked"),
                    evidence_at,
                );
                // An admission timer or cross-lane write does not explain a separate failed discovery.
                if (finding.1 == "effect_in_flight"
                    || intervention::floor_kind(finding.1, &work["admission"]["restriction_basis"])
                        .is_some())
                    && let Some(dependency) = api::discovery(status, name)
                {
                    concurrent_read_issue = if api::has_future_observation(dependency, at) {
                        Some("clock_regressed")
                    } else if primary["state"] == "degraded" {
                        Some("api_dependency_unavailable")
                    } else {
                        None
                    };
                }
            } else if !read_only && admission.is_none() {
                finding = ("unknown", "admission_evidence_unavailable", evidence_at);
            } else {
                let complete = work_complete(status, name, at, stale);
                let usable_observation = if name == "judge" {
                    judge_inventory_fresh(status, at, stale)
                } else {
                    observation_fresh(status, name, observation, at, stale) == Some(true)
                };
                if read_only {
                    if primary["state"] == "ok"
                        && observation_fresh(
                            status,
                            name,
                            primary["observed_at"].as_i64(),
                            at,
                            stale,
                        ) == Some(true)
                    {
                        finding = (
                            "ok",
                            "read_only_observation_recent",
                            primary["observed_at"].as_i64(),
                        );
                    }
                } else if complete {
                    finding = (
                        "ok",
                        match name {
                            "answer" => "current_epoch_answered",
                            "judge" if work["assessment"]["capped_work_proven"] == true => {
                                "model_attempts_exhausted_for_observed_work"
                            }
                            "judge" if settled_inventory(&work["assessment"]) => {
                                "observed_judgments_already_settled"
                            }
                            "judge" => "no_eligible_assignments_observed",
                            _ => "current_epoch_completed",
                        },
                        observation,
                    );
                } else if !read_only
                    && admission == Some(false)
                    && primary["state"] == "ok"
                    && usable_observation
                    && work["phase"] == "observing"
                    && match name {
                        "judge" => {
                            judge_inventory(&work["assessment"]) == JudgeInventory::Available
                        }
                        "answer" => status["observations"][name]["answered"] == false,
                        _ => status["observations"][name]["epoch"].as_u64().is_some(),
                    }
                {
                    finding = ("ok", "fresh_work_available", observation);
                }
                if !read_only
                    && !complete
                    && usable_observation
                    && current_remote_work(status, name)
                    && matches!(
                        work["phase"].as_str(),
                        Some("unknown" | "queued" | "included_pending")
                    )
                {
                    finding = ("blocked", "current_work_outcome_unresolved", observation);
                }
                if !read_only
                    && name == "judge"
                    && usable_observation
                    && let JudgeInventory::Blocked(reason) = judge_inventory(&work["assessment"])
                {
                    finding = (
                        if reason == "api_dependency_unavailable" {
                            "degraded"
                        } else {
                            "blocked"
                        },
                        reason,
                        observation,
                    );
                }
                // Completed current work or idle inventory cannot hide another
                // overdue operation. Share the overall health deadline authority.
                for pending in std::iter::once(&status["pending"])
                    .chain(status["pending_work"].as_array().into_iter().flatten())
                    .chain(status["captured_work"].as_array().into_iter().flatten())
                    .filter(|pending| {
                        pending["kind"] == name && pending["nonblocking_for_fresh_work"] != true
                    })
                {
                    let timestamp = pending["updated_at"]
                        .as_i64()
                        .or(pending["created_at"].as_i64());
                    if model_awaiting_admission(pending)
                        && pending["pending_execution_deadline"].as_i64().is_none()
                    {
                        finding = ("unknown", "model_deadline_unavailable", timestamp);
                        break;
                    }
                    if let Some(issue) =
                        timing.as_ref().and_then(|timing| timing.issue(pending, at))
                    {
                        finding = ("degraded", issue, timestamp);
                        break;
                    }
                    let timely = match pending["state"].as_str().and_then(OperationState::parse) {
                        Some(state) if state.is_preparing() => {
                            timing.as_ref().and_then(|timing| {
                                model_overdue(pending, at, timing.poll, timing.model)
                            }) == Some(false)
                        }
                        Some(OperationState::Dispatching) => {
                            pending["http_deadline"].as_i64().is_some()
                                || pending["updated_at"].as_i64().is_some()
                        }
                        Some(
                            OperationState::Generated
                            | OperationState::Prepared
                            | OperationState::Retry,
                        ) => pending["created_at"].as_i64().is_some(),
                        _ => false,
                    };
                    if !complete
                        && !read_only
                        && timely
                        && timestamp.is_some_and(|time| time <= at)
                        && admission == Some(false)
                    {
                        finding = ("ok", "work_in_progress", timestamp);
                    }
                }
                // A dependency is selected by owner and exact binding, never by
                // the first job/receipt/hydration error in the account.
                let bound = match work["next_action"].as_str() {
                    Some("read_job" | "read_receipt") => api::bound(status, work),
                    _ if !read_only
                        && matches!(
                            work["reason"].as_str(),
                            Some("identity_backoff" | "identity_in_flight")
                        ) =>
                    {
                        api::identity(status)
                    }
                    _ if work["read_key"]["purpose"] == "assignment" => {
                        api::keyed(status, &work["read_key"])
                    }
                    _ => None,
                };
                for (dependency, bound_read) in
                    [(api::discovery(status, name), false), (bound, true)]
                {
                    let Some(dependency) = dependency else {
                        continue;
                    };
                    if api::has_future_observation(dependency, at) {
                        finding = ("unknown", "clock_regressed", evidence_at);
                        break;
                    }
                    // Current completion or timely work supersedes older discovery
                    // failures; unrelated recorded history is not a dependency.
                    if !read_only
                        && ((!bound_read
                            && complete
                            && !matches!(dependency["status"].as_u64(), Some(401 | 403)))
                            || ((complete || (!bound_read && finding.1 == "work_in_progress"))
                                && dependency["last_failure_at"]
                                    .as_i64()
                                    .zip(finding.2)
                                    .is_none_or(|(failure, observed)| failure <= observed)))
                    {
                        continue;
                    }
                    let dependency = api::project(Some(dependency), at, stale);
                    if dependency["state"] == "degraded" {
                        finding = (
                            "degraded",
                            "api_dependency_unavailable",
                            dependency["observed_at"].as_i64(),
                        );
                        break;
                    }
                }
                if name == "answer"
                    && health["issues"].as_array().is_some_and(|issues| {
                        issues
                            .iter()
                            .any(|issue| issue == "current_epoch_unanswered")
                    })
                {
                    finding = ("degraded", "current_epoch_unanswered", observation);
                }
                if !read_only
                    && admission == Some(false)
                    && primary["state"] == "ok"
                    && finding.1 == "work_evidence_unavailable"
                    && scheduled_idle_wake(status, name, at).is_some()
                {
                    finding = ("ok", "scheduled_idle", observation);
                }
            }
        }
        // Intent does not cancel native execution or an unsettled dispatch.
        // Keep its deadline visible even when admission/mode overlays win above.
        for pending in std::iter::once(&status["pending"])
            .chain(status["pending_work"].as_array().into_iter().flatten())
            .chain(status["captured_work"].as_array().into_iter().flatten())
            .filter(|pending| {
                pending["kind"] == name && pending["nonblocking_for_fresh_work"] != true
            })
        {
            if pending["state"]
                .as_str()
                .and_then(OperationState::parse)
                .is_some_and(OperationState::is_preparing)
                && let Some(timing) = timing.as_ref()
                && model_overdue(pending, at, timing.poll, timing.model).is_none()
            {
                finding = (
                    "unknown",
                    "model_deadline_unavailable",
                    pending["updated_at"].as_i64(),
                );
                continue;
            }
            if let Some(issue) = timing.as_ref().and_then(|timing| timing.issue(pending, at)) {
                finding = ("degraded", issue, pending["updated_at"].as_i64());
                break;
            }
        }
        let intervention_reason = health["work"][name]["intervention"]["reason"].as_str();
        if mode == Some("active")
            && matches!(
                intervention_reason,
                Some(
                    "model_authentication_failed"
                        | "model_configuration_failed"
                        | "native_workspace_unavailable"
                        | "native_workspace_capacity"
                        | "native_workspace_permission"
                        | "native_workspace_failure"
                        | "model_attempt_budget_exhausted"
                        | "model_uncertain"
                        | "model_uncertain_retry_disabled"
                        | "model_uncertain_replacement_exhausted"
                        | "model_retry_unavailable"
                )
            )
            && finding.0 != "degraded"
        {
            finding = ("degraded", intervention_reason.unwrap(), evidence_at);
        }
        let inherited = controller_findings
            .iter()
            .filter(|(applies, _, _)| *applies)
            .map(|(_, state, reason)| (*state, *reason))
            .find(|(_, reason)| {
                mode != Some("read_only")
                    || (!reason.starts_with("hosted_identity_")
                        && *reason != "participation_paused")
            })
            .filter(|_| mode != Some("off"));
        let local = finding;
        if let Some((state, reason)) = inherited
            && matches!(finding.0, "ok" | "unknown")
            && (finding.0 == "ok" || state == "blocked")
        {
            finding = (state, reason, observed);
        }
        let mut row = component(finding.0, finding.1, finding.2, at);
        if local.1 != finding.1 && !matches!(local.0, "ok" | "disabled") {
            row["reasons"].as_array_mut().unwrap().push(json!(local.1));
        }
        if let Some(issue) = concurrent_read_issue
            && issue != finding.1
            && issue != local.1
        {
            row["reasons"].as_array_mut().unwrap().push(json!(issue));
        }
        row["mode"] = json!(mode);
        row["admission"] = work["admission"].clone();
        row["control"] = status["lane_controls"][name].clone();
        value[name] = row;
    }
    value
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod hardening_tests;

#[cfg(test)]
mod origin_delivery_tests {
    use super::*;

    fn sample_delivery() -> Value {
        json!({
            "enabled": true,
            "policy_revision": "a".repeat(64),
            "configured_origins": 2,
            "preferred_index": 1,
            "last_switch_at": 9990,
            "preference_until": 10290,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 2,
        })
    }

    #[test]
    fn rejected_nested_origin_delivery_is_never_resurrected_from_raw_policy() {
        let (_, options, mut status) = tests::fixture();
        status["generation"] = json!(2);
        status["effective_runtime"]["policy"]["process"] = json!({
            "account_generation": 1,
        });
        status["effective_runtime"]["policy"]["origin_delivery"] = sample_delivery();
        assert!(status.get("origin_delivery").is_none());

        assert!(extract_origin_delivery(&status).is_none());

        let report = evaluate_evidence(options, &status, 10000);
        assert!(report.get("origin_delivery").is_none());
        assert!(report["components"]["api"].get("origin_delivery").is_none());
        assert!(summary_report(&report).get("origin_delivery").is_none());

        enrich_status(&mut status, options, 10000);
        assert!(status.get("origin_delivery").is_none());
        assert!(status["components"]["api"].get("origin_delivery").is_none());
    }

    #[test]
    fn store_validated_top_level_origin_delivery_surfaces_only_when_controller_active() {
        let (_, options, mut status) = tests::fixture();
        let expected = sample_delivery();
        status["origin_delivery"] = expected.clone();
        status["process_identity"] = json!("observed_match");

        assert_eq!(extract_origin_delivery(&status), Some(expected.clone()));

        let report = evaluate_evidence(options, &status, 10000);
        assert_eq!(report.get("origin_delivery"), Some(&expected));
        assert_eq!(
            report["components"]["api"].get("origin_delivery"),
            Some(&expected)
        );
        assert_eq!(
            summary_report(&report).get("origin_delivery"),
            Some(&expected)
        );

        let mut active = status.clone();
        enrich_status(&mut active, options, 10000);
        assert_eq!(active.get("origin_delivery"), Some(&expected));

        let mut stopped = status.clone();
        stopped["controller_stopped"] = json!(true);
        stopped["effective_runtime"]["policy"]["origin_delivery"] = expected.clone();
        assert!(extract_origin_delivery(&stopped).is_none());
        let stopped_report = evaluate_evidence(options, &stopped, 10000);
        assert!(stopped_report.get("origin_delivery").is_none());
        assert!(
            stopped_report["components"]["api"]
                .get("origin_delivery")
                .is_none()
        );
        assert!(
            summary_report(&stopped_report)
                .get("origin_delivery")
                .is_none()
        );
        enrich_status(&mut stopped, options, 10000);
        assert!(stopped.get("origin_delivery").is_none());

        for process_state in ["stopped", "mismatch"] {
            let mut observed = status.clone();
            observed["process_identity"] = json!(process_state);
            assert!(extract_origin_delivery(&observed).is_none());
            let observed_report = evaluate_evidence(options, &observed, 10000);
            assert!(observed_report.get("origin_delivery").is_none());
            assert!(
                observed_report["components"]["api"]
                    .get("origin_delivery")
                    .is_none()
            );
            enrich_status(&mut observed, options, 10000);
            assert!(observed.get("origin_delivery").is_none());
        }
    }

    #[test]
    fn sanitize_origin_delivery_clamps_additive_fields_bounds_origins_and_strips_raw_urls() {
        let raw = json!({
            "enabled": true,
            "policy_revision": "b".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 9995,
            "preference_until": null,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 3,
            "last_failover_at": 9950,
            "logical_requests_attempting_fallback": 10,
            "usable_fallback_completions": 99,
            "raw_url": "https://secret-origin.invalid/api",
            "origins": [
                {
                    "index": 0,
                    "role": "primary",
                    "last_success_at": 9995,
                    "last_failure_at": 9940,
                    "last_failure_reason": "edge_unavailable",
                    "last_endpoint_class": "read",
                    "usable_completions": 12,
                    "url": "https://primary.secret.invalid"
                },
                {
                    "index": 1,
                    "role": "fallback",
                    "last_success_at": 9960,
                    "last_endpoint_class": "effect",
                    "usable_completions": 8,
                    "host": "mirror.secret.invalid"
                },
                {
                    "index": 1,
                    "role": "fallback",
                    "usable_completions": 999
                },
                {
                    "index": 0,
                    "role": "fallback",
                    "usable_completions": 1
                },
                {
                    "index": 2,
                    "role": "fallback",
                    "usable_completions": 1
                }
            ]
        });
        let sanitized = sanitize_origin_delivery(&raw).expect("valid origin_delivery");
        let serialized = sanitized.to_string();
        assert!(!serialized.contains("secret"));
        assert!(!serialized.contains("https://"));
        assert_eq!(sanitized["last_failover_at"], 9950);
        assert_eq!(sanitized["logical_requests_attempting_fallback"], 10);
        // Usable fallback completions MUST be clamped to <= logical_requests_attempting_fallback.
        assert_eq!(sanitized["usable_fallback_completions"], 10);
        let origins = sanitized["origins"].as_array().unwrap();
        assert_eq!(origins.len(), 2);
        assert_eq!(origins[0]["index"], 0);
        assert_eq!(origins[0]["role"], "primary");
        assert_eq!(origins[0]["last_failure_reason"], "edge_unavailable");
        assert_eq!(origins[0]["last_endpoint_class"], "read");
        assert_eq!(origins[0]["usable_completions"], 12);
        assert!(origins[0].get("url").is_none());
        assert_eq!(origins[1]["index"], 1);
        assert_eq!(origins[1]["role"], "fallback");
        assert_eq!(origins[1]["last_endpoint_class"], "effect");
        assert!(origins[1].get("host").is_none());

        let compact = compact_origin_delivery(&raw, false).unwrap();
        assert!(compact.get("origins").is_none());
        assert_eq!(compact["failover_count"], 3);
        assert_eq!(compact["usable_fallback_completions"], 10);
    }

    #[test]
    fn summary_report_retains_origin_delivery_on_primary_after_failover_without_resurrecting_raw_policy()
     {
        let (_, options, mut status) = tests::fixture();
        status["process_identity"] = json!("observed_match");
        // Clean primary with zero failovers and zero fallback attempts stays omitted in summary.
        status["origin_delivery"] = json!({
            "enabled": true,
            "policy_revision": "c".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": null,
            "preference_until": null,
            "last_switch_reason": null,
            "failover_count": 0
        });
        let quiet_report = evaluate_evidence(options, &status, 10000);
        assert!(
            summary_report(&quiet_report)
                .get("origin_delivery")
                .is_none()
        );

        // Returning to primary (`preferred_index == 0`) with nonzero failover_count retains summary.
        status["origin_delivery"] = json!({
            "enabled": true,
            "policy_revision": "c".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 9990,
            "preference_until": null,
            "last_switch_reason": null,
            "failover_count": 2,
            "last_failover_at": 9900,
            "logical_requests_attempting_fallback": 5,
            "usable_fallback_completions": 4
        });
        let recovered_report = evaluate_evidence(options, &status, 10000);
        let summary = summary_report(&recovered_report);
        assert_eq!(summary["origin_delivery"]["preferred_index"], 0);
        assert_eq!(summary["origin_delivery"]["failover_count"], 2);
        assert_eq!(summary["origin_delivery"]["last_failover_at"], 9900);
        assert_eq!(
            summary["origin_delivery"]["logical_requests_attempting_fallback"],
            5
        );
        assert_eq!(summary["origin_delivery"]["usable_fallback_completions"], 4);

        // Even with nonzero fallback attempts and failover_count == 0, retain in summary.
        status["origin_delivery"]["failover_count"] = json!(0);
        let attempt_report = evaluate_evidence(options, &status, 10000);
        assert_eq!(
            summary_report(&attempt_report)["origin_delivery"]["logical_requests_attempting_fallback"],
            5
        );

        // Rejected nested raw policy is still never resurrected.
        status.as_object_mut().unwrap().remove("origin_delivery");
        status["effective_runtime"]["policy"]["origin_delivery"] = json!({
            "enabled": true,
            "policy_revision": "c".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 9990,
            "preference_until": null,
            "last_switch_reason": null,
            "failover_count": 4,
            "logical_requests_attempting_fallback": 6,
            "usable_fallback_completions": 6
        });
        let rejected_report = evaluate_evidence(options, &status, 10000);
        assert!(rejected_report.get("origin_delivery").is_none());
        assert!(
            summary_report(&rejected_report)
                .get("origin_delivery")
                .is_none()
        );
    }
}
