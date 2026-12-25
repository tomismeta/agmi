use crate::{config::Config, health, lifecycle, store};
use serde_json::{Value, json};
use std::path::Path;

pub(crate) const DIAGNOSTIC_CHILD_LIMIT: usize = 2 * 1024 * 1024;
pub(crate) const REPAIR_ARRAYS: [&str; 4] = ["eligible", "ineligible", "applied", "skipped"];
const COMPACT_BODY_RESERVE: usize = 128 * 1024;
const REPAIR_ROW_BYTES: usize = 256;
const REPAIR_ROW_BUDGET: usize = (DIAGNOSTIC_CHILD_LIMIT - COMPACT_BODY_RESERVE) / REPAIR_ROW_BYTES;

pub(crate) struct LegacyRepairArrays {
    arrays: [Value; REPAIR_ARRAYS.len()],
    details_truncated: Value,
}

impl LegacyRepairArrays {
    pub(crate) fn restore(self, report: &mut Value) {
        let repairs = &mut report["repairs"];
        for (key, array) in REPAIR_ARRAYS.into_iter().zip(self.arrays) {
            repairs[key] = array;
        }
        repairs["details_truncated"] = self.details_truncated;
    }
}

pub(crate) fn take_legacy_repair_arrays(report: &mut Value) -> Option<LegacyRepairArrays> {
    if report["repair_requested"] != true {
        return None;
    }
    let repairs = &mut report["repairs"];
    Some(LegacyRepairArrays {
        arrays: REPAIR_ARRAYS.map(|key| repairs[key].take()),
        details_truncated: repairs["details_truncated"].take(),
    })
}

const COMPACT_DIAGNOSTIC_BUDGET: usize = 15 * 1024;

fn compact_release_advisory_summary(advisory: &Value, minimal_only: bool) -> Option<Value> {
    let obj = advisory.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let mut summary = serde_json::Map::new();
    let str_keys: &[&str] = if minimal_only {
        &["availability", "freshness", "reason"]
    } else {
        &["availability", "freshness", "reason", "latest_version"]
    };
    for &key in str_keys {
        if let Some(text) = obj
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 160)
        {
            summary.insert(key.to_owned(), json!(text));
        }
    }
    if !minimal_only {
        if let Some(ts) = obj.get("checked_at").and_then(Value::as_i64) {
            summary.insert("checked_at".to_owned(), json!(ts));
        }
        if let Some(kind) = obj
            .get("next_action")
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 64)
        {
            summary.insert("next_action".to_owned(), json!({"kind": kind}));
        }
        if let Some(enabled) = obj
            .get("background")
            .and_then(|v| v.get("enabled"))
            .and_then(Value::as_bool)
        {
            summary.insert("background".to_owned(), json!({"enabled": enabled}));
        }
    }
    (!summary.is_empty()).then_some(Value::Object(summary))
}

fn json_serialized_len(value: &Value) -> usize {
    crate::net::traffic::json_serialized_len(value).unwrap_or(usize::MAX)
}

fn json_fits_compact_budget(value: &Value) -> bool {
    json_serialized_len(value) <= COMPACT_DIAGNOSTIC_BUDGET
}

fn compact_origin_policy_summary(policy: &Value) -> Option<Value> {
    let obj = policy.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let mut summary = serde_json::Map::new();
    for key in [
        "status",
        "reason",
        "field",
        "file_revision",
        "effective_revision",
        "runtime_policy_revision",
        "runtime_application",
        "note",
    ] {
        if let Some(text) = obj
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 320)
        {
            summary.insert(key.to_owned(), json!(text));
        }
    }
    for key in [
        "configured",
        "enabled",
        "actionable_error",
        "runtime_matches_configured",
        "multi_origin_trust_without_companion",
        "shipped_minepoa",
    ] {
        if let Some(flag) = obj.get(key).and_then(Value::as_bool) {
            summary.insert(key.to_owned(), json!(flag));
        }
    }
    for key in [
        "fallback_count",
        "max_attempts",
        "connect_timeout_seconds",
        "read_attempt_seconds",
        "sticky_seconds",
    ] {
        if let Some(num) = obj.get(key).and_then(Value::as_u64) {
            summary.insert(key.to_owned(), json!(num));
        }
    }
    (!summary.is_empty()).then_some(Value::Object(summary))
}

fn trim_non_essential_for_budget(report: &mut Value, limit: usize) -> bool {
    if json_serialized_len(report) <= limit {
        return true;
    }
    let removed_policy_note = report
        .get_mut("origin_policy")
        .and_then(Value::as_object_mut)
        .is_some_and(|policy| policy.remove("note").is_some());
    if removed_policy_note && json_serialized_len(report) <= limit {
        return true;
    }
    let had_advisory = report
        .get("release_advisory")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    if had_advisory {
        if let Some(advisory) = report
            .get_mut("release_advisory")
            .and_then(Value::as_object_mut)
        {
            for key in [
                "next_action",
                "background",
                "last_good",
                "checked_at",
                "latest_version",
            ] {
                advisory.remove(key);
            }
        }
        if json_serialized_len(report) <= limit {
            return true;
        }
        report["release_advisory"] = json!({});
        if json_serialized_len(report) <= limit {
            return true;
        }
    }
    if report
        .get("warnings")
        .and_then(Value::as_array)
        .is_some_and(|w| !w.is_empty())
    {
        report["warnings"] = json!([]);
        if json_serialized_len(report) <= limit {
            return true;
        }
    }
    for lane in crate::capability::LaneId::NAMES {
        for key in [
            "findings",
            "assessment",
            "automatic_step",
            "continuation",
            "intent",
            "retry",
            "model",
            "answerloop",
            "operational",
            "refresh",
        ] {
            let removed = report
                .get_mut("work")
                .and_then(|w| w.get_mut(lane))
                .and_then(Value::as_object_mut)
                .is_some_and(|wl| wl.remove(key).is_some());
            if removed && json_serialized_len(report) <= limit {
                return true;
            }
        }
        let trimmed_bg = report
            .get_mut("work")
            .and_then(|w| w.get_mut(lane))
            .and_then(|wl| wl.get_mut("background_recovery"))
            .and_then(Value::as_object_mut)
            .is_some_and(|bg| {
                let mut changed = false;
                for key in [
                    "next_actions",
                    "next_observation",
                    "missing_observation",
                    "required_missing_observation",
                ] {
                    changed |= bg.remove(key).is_some();
                }
                changed
            });
        if trimmed_bg && json_serialized_len(report) <= limit {
            return true;
        }
    }
    for key in ["diagnostics", "prelaunch_storms"] {
        if report
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty())
        {
            report[key] = json!([]);
            if json_serialized_len(report) <= limit {
                return true;
            }
        }
    }
    for section in ["linger", "service_autostart"] {
        let removed = report
            .get_mut(section)
            .and_then(Value::as_object_mut)
            .is_some_and(|obj| obj.remove("note").is_some());
        if removed && json_serialized_len(report) <= limit {
            return true;
        }
    }
    for key in [
        "lane_controls",
        "lane_participation",
        "migration",
        "desired_capabilities",
        "selected_image",
        "last_reported_build",
        "hosted_identity",
        "thresholds",
        "observations",
        "assessment_scope",
        "effects",
        "process_observation",
        "historical_uncertainty",
        "uncertainty_summary",
    ] {
        let cleared = report
            .as_object_mut()
            .and_then(|obj| obj.get_mut(key))
            .is_some_and(|val| {
                if key == "hosted_identity" {
                    let trimmed =
                        health::minimal_hosted_identity(&json!({ "hosted_identity": val }))
                            .unwrap_or_else(|| json!({}));
                    if *val != trimmed {
                        *val = trimmed;
                        true
                    } else {
                        false
                    }
                } else if val.as_object().is_some_and(|m| !m.is_empty()) {
                    *val = json!({});
                    true
                } else {
                    false
                }
            });
        if cleared && json_serialized_len(report) <= limit {
            return true;
        }
    }
    for lane in crate::capability::LaneId::NAMES {
        let cleared = report
            .get_mut("work")
            .and_then(|w| w.get_mut(lane))
            .and_then(|wl| wl.get_mut("next_actions"))
            .and_then(Value::as_array_mut)
            .is_some_and(|list| {
                if !list.is_empty() && !list.iter().any(|a| a["authorization_required"] == true) {
                    list.clear();
                    true
                } else {
                    false
                }
            });
        if cleared && json_serialized_len(report) <= limit {
            return true;
        }
    }
    for key in [
        "next_observation",
        "missing_observation",
        "required_missing_observation",
    ] {
        let removed = report
            .get_mut("intervention")
            .and_then(Value::as_object_mut)
            .is_some_and(|iv| iv.remove(key).is_some());
        if removed && json_serialized_len(report) <= limit {
            return true;
        }
    }
    json_serialized_len(report) <= limit
}

fn set_presentation_truncated_within_budget(report: &mut Value, limit: usize) {
    let prev_trunc = report
        .get_mut("presentation")
        .and_then(Value::as_object_mut)
        .map(|pres| pres.insert("truncated".to_owned(), json!(true)));
    if let Some(prev) = prev_trunc
        && json_serialized_len(report) > limit
        && let Some(pres) = report
            .get_mut("presentation")
            .and_then(Value::as_object_mut)
    {
        match prev {
            Some(old) => {
                pres.insert("truncated".to_owned(), old);
            }
            None => {
                pres.remove("truncated");
            }
        }
    }
}

fn push_omitted_section_within_budget(report: &mut Value, section: &str, limit: usize) -> bool {
    let Some(pres) = report.get("presentation").and_then(Value::as_object) else {
        return false;
    };
    let already_present = pres
        .get("omitted_sections")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|item| item == section));
    let already_truncated = pres.get("truncated") == Some(&Value::Bool(true));
    if already_present && already_truncated {
        return trim_non_essential_for_budget(report, limit);
    }

    let saved_presentation = report["presentation"].clone();
    if let Some(pres_mut) = report
        .get_mut("presentation")
        .and_then(Value::as_object_mut)
    {
        pres_mut.insert("truncated".to_owned(), json!(true));
        let omitted = pres_mut
            .entry("omitted_sections".to_owned())
            .or_insert_with(|| json!([]));
        if let Some(list) = omitted.as_array_mut()
            && !list.iter().any(|item| item == section)
        {
            list.push(json!(section));
        }
    }
    if json_serialized_len(report) <= limit || trim_non_essential_for_budget(report, limit) {
        return true;
    }

    report["presentation"] = saved_presentation;
    set_presentation_truncated_within_budget(report, limit);
    false
}

pub fn compact_diagnostics_with_release_advisory(report: &mut Value) {
    let saved_full = compact_release_advisory_summary(&report["release_advisory"], false);
    let saved_min = compact_release_advisory_summary(&report["release_advisory"], true);
    let validated_delivery = health::extract_origin_delivery(report);
    let saved_delivery_full = validated_delivery
        .as_ref()
        .and_then(|v| health::compact_origin_delivery(v, true));
    let saved_delivery_compact = validated_delivery
        .as_ref()
        .and_then(|v| health::compact_origin_delivery(v, false));
    let saved_origin_policy = report
        .get("origin_policy")
        .filter(|policy| policy["status"] != "invalid")
        .and_then(compact_origin_policy_summary);
    health::compact_diagnostics(report);
    if report["release_advisory"]
        .as_object()
        .is_some_and(serde_json::Map::is_empty)
    {
        for candidate in [saved_full, saved_min].into_iter().flatten() {
            report["release_advisory"] = candidate;
            if json_fits_compact_budget(report) {
                break;
            }
            report["release_advisory"] = json!({});
        }
    }
    if saved_delivery_full.is_some() || saved_delivery_compact.is_some() {
        let mut kept = false;
        let mut dropped_endpoints = false;
        if let Some(full) = saved_delivery_full {
            let had_origins = full.get("origins").is_some();
            report["origin_delivery"] = full;
            if json_fits_compact_budget(report) {
                kept = true;
                if had_origins
                    && let Some(omitted) = report
                        .get_mut("presentation")
                        .and_then(|p| p.get_mut("omitted_sections"))
                        .and_then(Value::as_array_mut)
                {
                    omitted.retain(|v| v.as_str() != Some("origin_delivery_endpoints"));
                }
            } else {
                dropped_endpoints = had_origins;
                if let Some(obj) = report.as_object_mut() {
                    obj.remove("origin_delivery");
                }
            }
        }
        if !kept && let Some(compact) = saved_delivery_compact {
            report["origin_delivery"] = compact;
            if json_fits_compact_budget(report) {
                kept = true;
                if dropped_endpoints {
                    push_omitted_section_within_budget(
                        report,
                        "origin_delivery_endpoints",
                        COMPACT_DIAGNOSTIC_BUDGET,
                    );
                }
            } else if let Some(obj) = report.as_object_mut() {
                obj.remove("origin_delivery");
            }
        }
        if !kept {
            push_omitted_section_within_budget(
                report,
                "origin_delivery",
                COMPACT_DIAGNOSTIC_BUDGET,
            );
        }
    }
    if let Some(policy) = saved_origin_policy {
        report["origin_policy"] = policy;
        if !json_fits_compact_budget(report) {
            let trimmed_note_non_empty = report
                .get_mut("origin_policy")
                .and_then(Value::as_object_mut)
                .is_some_and(|pobj| pobj.remove("note").is_some() && !pobj.is_empty());
            if trimmed_note_non_empty && json_fits_compact_budget(report) {
                set_presentation_truncated_within_budget(report, COMPACT_DIAGNOSTIC_BUDGET);
            } else {
                if let Some(obj) = report.as_object_mut() {
                    obj.remove("origin_policy");
                }
                push_omitted_section_within_budget(
                    report,
                    "origin_policy",
                    COMPACT_DIAGNOSTIC_BUDGET,
                );
            }
        }
    }
    if !json_fits_compact_budget(report) {
        let _ = trim_non_essential_for_budget(report, COMPACT_DIAGNOSTIC_BUDGET);
    }
    if !json_fits_compact_budget(report) {
        if let Some(obj) = report.as_object_mut() {
            if obj
                .get("origin_policy")
                .is_some_and(|policy| policy["status"] != "invalid")
            {
                obj.remove("origin_policy");
            }
            obj.remove("origin_delivery");
            obj.remove("release_advisory");
        }
        if !json_fits_compact_budget(report) {
            health::compact_diagnostics(report);
        }
    }
}

pub fn compact_report(report: &mut Value) {
    let legacy = take_legacy_repair_arrays(report);
    compact_diagnostics_with_release_advisory(report);
    if let Some(legacy) = legacy {
        legacy.restore(report);
    }
}

pub fn failed_repairs(code: &'static str, repair: bool) -> Value {
    json!({"eligible":[],"ineligible":[],"applied":[],"skipped":[],"failure":code,
        "counts":{"eligible":null,"ineligible":null,"applied":null,"skipped":null},
        "preview":"unavailable","execution":if repair {"not_started"} else {"not_requested"},
        "details_truncated":false,
        "restoration":{"manager_action":"none","runtime":"unchanged","verified":null}})
}

pub(crate) fn known_repair_reason(reason: &str) -> Option<&str> {
    matches!(
        reason,
        "eligible"
            | "not_unknown"
            | "retry_after_pending"
            | "acceptance_or_linkage_evidence"
            | "existing_resolution"
            | "retained_refusal_not_proven"
            | "historical_refusal_retired"
            | "legacy_identity_evidence_normalized"
            | "not_legacy_identity_failure"
            | "already_resolved"
            | "earlier_repair_failed"
            | "repair_report_invalid"
            | "repair_action_failed"
            | "repair_runtime_unavailable"
            | "origin_policy_invalid"
            | "repair_runtime_stop_failed"
            | "repair_runtime_restore_failed"
            | "repair_interrupted"
            | "doctor_recovery_unavailable"
            | "doctor_account_unavailable"
            | "refusal_recovery_schema"
            | "refusal_recovery_conflict"
            | "refusal_recovery_failed"
            | "identity_evidence_changed"
            | "identity_normalization_failed"
            | "refusal_recovery_ineligible"
            | "repair_receipt_too_large"
    )
    .then_some(reason)
}

fn repair_row(row: &Value) -> Value {
    let mut projected = json!({
        "kind":row["kind"].as_str().filter(|kind|
            matches!(*kind, "answer" | "judge" | "mine" | "identity")).unwrap_or("unknown"),
        "classification":row["classification"].as_str().filter(|class| matches!(*class,
            "legacy_429_policy_refusal" | "submit_429_pre_enqueue" | "submit_503_halt_middleware"
            | "legacy_identity_evidence_normalization")),
        "eligible":row["eligible"].as_bool(),
        "applied":row["applied"].as_bool(),
        "reason":row["reason"].as_str().and_then(known_repair_reason).unwrap_or("unavailable"),
    });
    if let Some(id) = row["operation_id"].as_i64() {
        projected["operation_id"] = json!(id);
    }
    if let Some(floor) = row["retry_not_before"].as_i64().filter(|ts| *ts > 0) {
        projected["retry_not_before"] = json!(floor);
    }
    projected
}

fn rows<'a>(repairs: &'a Value, key: &str) -> &'a [Value] {
    repairs[key].as_array().map_or(&[], Vec::as_slice)
}

fn finish_repairs(
    mut preview: Value,
    repair: bool,
    execute: impl FnOnce(&Value) -> anyhow::Result<Value>,
) -> Value {
    let eligible = rows(&preview, "eligible").len();
    let ineligible = rows(&preview, "ineligible").len();
    let fits = eligible.saturating_mul(2).saturating_add(ineligible) <= REPAIR_ROW_BUDGET;
    let oversized = repair && !fits;
    preview["execution_receipt_fits"] = json!(fits);
    preview["eligible_shown"] = json!(if oversized { 0 } else { eligible });
    preview["eligible_omitted"] = json!(if oversized { eligible } else { 0 });
    preview["preview"] = json!("complete");
    preview["execution"] = json!(if !repair {
        "not_requested"
    } else if eligible == 0 && !oversized {
        "not_needed"
    } else {
        "not_started"
    });
    preview["details_truncated"] = json!(oversized);
    let mut by_reason = std::collections::BTreeMap::<&str, u64>::new();
    for row in rows(&preview, "ineligible") {
        let reason = row["reason"]
            .as_str()
            .and_then(known_repair_reason)
            .unwrap_or("unavailable");
        *by_reason.entry(reason).or_insert(0) += 1;
    }
    if !by_reason.is_empty() {
        let mut grouped: Vec<_> = by_reason.into_iter().collect();
        grouped.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        preview["ineligible_summary"] = Value::Array(
            grouped
                .into_iter()
                .take(8)
                .map(|(reason, count)| json!({"reason": reason, "count": count}))
                .collect(),
        );
    }
    if oversized {
        preview["failure"] = json!("repair_receipt_too_large");
        for key in REPAIR_ARRAYS {
            preview[key] = Value::Null;
        }
    } else if repair && eligible != 0 {
        let actual = match execute(&preview) {
            Ok(mut report) => Some(report["repairs"].take()),
            Err(error) => {
                let recovery = recovery_code(&error);
                if let Ok(failure) = error.downcast::<lifecycle::RepairRuntimeError>() {
                    preview["failure"] = json!(if failure.code == "repair_action_failed" {
                        recovery
                    } else {
                        failure.code
                    });
                    preview["restoration"] = failure.restoration;
                    failure.report.and_then(|mut report| {
                        report["repairs"]
                            .is_object()
                            .then(|| report["repairs"].take())
                    })
                } else {
                    preview["failure"] = json!(recovery);
                    None
                }
            }
        };
        if let Some(mut actual) = actual {
            for key in ["applied", "skipped", "execution", "restoration"] {
                preview[key] = actual[key].take();
            }
            if preview["failure"].is_null() {
                preview["failure"] = actual["failure"].take();
            }
        } else {
            let reason = preview["failure"]
                .as_str()
                .unwrap_or("doctor_recovery_unavailable");
            preview["skipped"] = Value::Array(
                rows(&preview, "eligible")
                    .iter()
                    .map(|row| store::skipped_doctor_repair(row, reason))
                    .collect(),
            );
        }
    }
    preview["counts"] = json!({"eligible":eligible,"ineligible":ineligible,
        "applied":rows(&preview,"applied").len(),"skipped":rows(&preview,"skipped").len()});
    preview
        .as_object_mut()
        .expect("store repair preview object")
        .remove("config_revision");
    let mut limits = serde_json::Map::new();
    for key in REPAIR_ARRAYS {
        for row in preview[key].as_array_mut().into_iter().flatten() {
            *row = repair_row(row);
            if let Some(class) = row["classification"].as_str()
                && !limits.contains_key(class)
            {
                let limit = match class {
                    "legacy_429_policy_refusal" => {
                        "Legacy 429 policy: original body not retained; hidden contradictions cannot be ruled out. No new network verification."
                    }
                    "legacy_identity_evidence_normalization" => {
                        "Ambiguous local legacy failure; cause unknown. No identity verification or credential repair."
                    }
                    _ => {
                        "Retained positive submit-refusal classification; original body not retained. No new network verification."
                    }
                };
                limits.insert(class.to_owned(), json!(limit));
            }
        }
    }
    if !limits.is_empty() {
        preview["evidence_limit"] = Value::Object(limits);
    }
    preview
}

fn recovery_code(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<store::RefusalRecoveryError>()
        .map_or("doctor_recovery_unavailable", |error| error.0)
}

fn unknown_report(reason: &str) -> Value {
    json!({"components":health::unknown_components(),
        "healthy":false,"attention_required":true,"issues":[reason],
        "warnings":[],"initialized":null,"paused":null,"evidence":"local_only",
        "assessment_scope":{"evidence":"local_only","state_filesystem":"not_assessed"},
        "operational":{"status":"unknown","issues":[reason]},
        "risk":health::unknown_risk(),
        "work":health::unknown_work(reason),"intervention":health::unknown_intervention(reason)})
}

fn push_unique_str(target: &mut Value, code: &str) {
    if let Some(list) = target.as_array_mut()
        && !list.iter().any(|item| item == code)
    {
        list.push(json!(code));
    }
}

fn attach_origin_policy(path: &Path, config: &Config, report: &mut Value) {
    let runtime_policy_revision = health::extract_origin_delivery(report)
        .and_then(|d| d["policy_revision"].as_str().map(str::to_owned));
    let shipped_minepoa = config.network.is_shipped_minepoa();
    match config.load_origin_policy(path) {
        Err(err) => {
            let diag_json = err
                .downcast_ref::<crate::config::ConfigDiagnostic>()
                .and_then(|diag| serde_json::to_value(diag).ok());
            let reason = diag_json
                .as_ref()
                .and_then(|v| v["reason"].as_str())
                .unwrap_or("origin_policy_invalid")
                .to_owned();
            let field = diag_json
                .as_ref()
                .and_then(|v| v["field"].as_str())
                .map(str::to_owned);
            report["origin_policy"] = json!({
                "status": "invalid",
                "configured": true,
                "enabled": false,
                "reason": reason,
                "field": field,
                "actionable_error": true,
                "shipped_minepoa": shipped_minepoa,
                "note": "Saved .origins.toml is invalid or mismatched. Have its owner restore a valid companion before restarting or authorizing repair.",
            });
            push_unique_str(&mut report["issues"], "origin_policy_invalid");
            push_unique_str(
                &mut report["operational"]["issues"],
                "origin_policy_invalid",
            );
            report["healthy"] = json!(false);
            report["attention_required"] = json!(true);
            if report["operational"]["status"] == "clear" {
                report["operational"]["status"] = json!("degraded");
                report["operational_now"] = json!("degraded");
                report["severity"] = json!("degraded");
            }
            let mut root = report["intervention"].take();
            let mut controller = root["controller"].take();
            controller["ready"] = json!(false);
            controller["reason"] = json!("origin_policy_invalid");
            controller["status"] = json!("operator_required");
            controller["next_action"] = json!("repair_config");
            controller["next_at"] = Value::Null;
            report["intervention"] = json!({
                "status":"operator_required","reason":"origin_policy_invalid","owner":"controller",
                "unattended":false,"next_action":"repair_config","next_at":null,"retry_floor":null,
                "observed_at":null,"evidence_fresh":null,"evidence":"local_only_not_a_success_guarantee",
                "controller":controller,"lanes":root["lanes"]
            });
            report["operator_action_required"] = json!(true);
        }
        Ok(loaded) => {
            let runtime_matches = runtime_policy_revision
                .as_deref()
                .map(|rt| rt == loaded.effective_revision);
            let runtime_mismatch = runtime_matches == Some(false);
            if loaded.multi_origin_trust_without_companion {
                push_unique_str(
                    &mut report["warnings"],
                    "multi_origin_trust_without_companion",
                );
                report["attention_required"] = json!(true);
                if report["severity"] == "clear" {
                    report["severity"] = json!("warning");
                }
                let drift_note = "Saved config trusts multiple origins but .origins.toml is missing. Saved policy is primary-only; review origin trust with the owner.";
                report["origin_policy"] = json!({
                    "status": "warning",
                    "reason": "multi_origin_trust_without_companion",
                    "configured": false,
                    "enabled": false,
                    "fallback_count": 0,
                    "file_revision": loaded.file_revision,
                    "effective_revision": loaded.effective_revision,
                    "runtime_policy_revision": runtime_policy_revision,
                    "runtime_matches_configured": runtime_matches,
                    "multi_origin_trust_without_companion": true,
                    "shipped_minepoa": shipped_minepoa,
                    "note": drift_note,
                });
            } else if loaded.plan.has_fallbacks() {
                if runtime_mismatch {
                    push_unique_str(&mut report["warnings"], "origin_policy_reload_pending");
                    report["attention_required"] = json!(true);
                    if report["severity"] == "clear" {
                        report["severity"] = json!("warning");
                    }
                }
                let fallback_count = loaded.plan.origins().len().saturating_sub(1);
                let mut obj = json!({
                    "status": "enabled",
                    "configured": true,
                    "enabled": true,
                    "fallback_count": fallback_count,
                    "max_attempts": loaded.plan.max_attempts(),
                    "connect_timeout_seconds": loaded.plan.connect_timeout_seconds(),
                    "read_attempt_seconds": loaded.plan.read_attempt_seconds(),
                    "sticky_seconds": loaded.plan.sticky_seconds(),
                    "file_revision": loaded.file_revision,
                    "effective_revision": loaded.effective_revision,
                    "runtime_policy_revision": runtime_policy_revision,
                    "runtime_matches_configured": runtime_matches,
                    "multi_origin_trust_without_companion": false,
                    "shipped_minepoa": shipped_minepoa,
                });
                if runtime_mismatch {
                    obj["reason"] = json!("origin_policy_reload_pending");
                    obj["note"] = json!(
                        "Saved .origins.toml differs from the last reported revision; runtime application unverified."
                    );
                } else {
                    obj["note"] = json!(
                        "Saved fallbacks cover reads and pre-dispatch failover only; no replay of uncertain writes. Runtime application unverified."
                    );
                }
                report["origin_policy"] = obj;
            } else {
                if runtime_mismatch {
                    push_unique_str(&mut report["warnings"], "origin_policy_reload_pending");
                    report["attention_required"] = json!(true);
                    if report["severity"] == "clear" {
                        report["severity"] = json!("warning");
                    }
                }
                let note = if runtime_mismatch {
                    "Saved primary-only policy differs from the last reported revision; runtime application unverified."
                } else if loaded.configured {
                    "Saved .origins.toml has zero fallbacks; primary-only policy. Runtime application unverified."
                } else {
                    "No saved companion; primary-only trust avoids second-origin exposure. Mirror optional, never replaying uncertain writes. Runtime application unverified."
                };
                let mut obj = json!({
                    "status": "disabled",
                    "configured": loaded.configured,
                    "enabled": false,
                    "fallback_count": 0,
                    "file_revision": loaded.file_revision,
                    "effective_revision": loaded.effective_revision,
                    "runtime_policy_revision": runtime_policy_revision,
                    "runtime_matches_configured": runtime_matches,
                    "multi_origin_trust_without_companion": false,
                    "shipped_minepoa": shipped_minepoa,
                    "note": note,
                });
                if runtime_mismatch {
                    obj["reason"] = json!("origin_policy_reload_pending");
                }
                report["origin_policy"] = obj;
            }
        }
    }
    report["origin_policy"]["runtime_application"] = json!("unverified");
}

pub(crate) fn validate_repair_origins(path: &Path) -> anyhow::Result<()> {
    let _guard = crate::admin::lock_config_directory(path)?;
    Config::load_metadata(path)?
        .load_origin_policy(path)
        .map_err(|_| store::RefusalRecoveryError("origin_policy_invalid"))?;
    Ok(())
}

pub fn check(path: &Path, repair: bool) -> Value {
    let repairs = match store::doctor_repairs(path, None) {
        Ok(preview) => finish_repairs(preview, repair, |preview| {
            validate_repair_origins(path)?;
            lifecycle::with_repair_runtime(path, || {
                validate_repair_origins(path)?;
                let mut report = json!({});
                report["repairs"] = store::doctor_repairs(path, Some(preview))?;
                Ok(report)
            })
        }),
        Err(error) => failed_repairs(recovery_code(&error), repair),
    };
    let mut prelaunch_storms = Vec::new();
    let mut loaded_config: Option<Config> = None;
    let mut report = match Config::load_metadata(path) {
        Ok(current) => {
            if let Ok(Some(store)) = store::Store::read_only(&current)
                && let Ok(storms) = store.prelaunch_storms()
            {
                prelaunch_storms = storms;
            }
            let checked = health::check_for_doctor(path, &current)
                .unwrap_or_else(|_| unknown_report("local_evidence_unavailable"));
            loaded_config = Some(current);
            checked
        }
        Err(_) => unknown_report("config_changed_during_doctor"),
    };
    report["repair_requested"] = json!(repair);
    report["repair_outcome"] = json!(if !repair {
        "not_requested"
    } else if !repairs["failure"].is_null() {
        "failed"
    } else if repairs["applied"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        "applied"
    } else if repairs["skipped"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        "skipped"
    } else {
        "no_eligible_repairs"
    });
    report["effects"] = json!({"direct_network_requests":false,"direct_model_calls":false,
        "unknown_submissions_replayed":false,"model_attempts_abandoned":false,
        "configuration_changed":false,"pause_state_changed":false,
        "identity_verified":false,"read_deadlines_reset":false,
        "restored_runtime_may_participate":repairs["restoration"]["manager_action"]
            .as_str().is_some_and(|action| action != "none")});
    health::qualify_doctor(&mut report, &repairs);
    report["repairs"] = repairs;
    if let Some(current) = &loaded_config {
        attach_origin_policy(path, current, &mut report);
        report["credential_custody"] = assess_credential_custody(current);
        if let Ok(home) = crate::profile::account_home()
            && let Ok(active) = crate::profile::active_target_in_home(&home)
            && let Ok(Some(profile_name)) =
                crate::profile::registered_profile_for_config_in_home(&home, path)
        {
            report["profile"] = json!({
                "name": profile_name,
                "active": active.profile == profile_name,
                "active_profile": active.profile,
                "selection_generation": active.selection_generation,
            });
        }
    }
    if let Some(count) = prelaunch_storms
        .last()
        .and_then(|row| row["corrupt_evidence_count"].as_u64())
    {
        report["prelaunch_corrupt_evidence_count"] = json!(count);
        prelaunch_storms.pop();
    }
    if !prelaunch_storms.is_empty() {
        report["prelaunch_storms"] = Value::Array(prelaunch_storms);
    }
    if cfg!(target_os = "linux")
        && report["selected_image"]["ownership"] == "managed"
        && report["selected_image"]["state"] == "observed"
    {
        report["supervision"] = json!("systemd_user");
        if let Some(linger) = check_systemd_linger() {
            report["linger"] = linger;
        }
        if let Some(autostart) = check_systemd_autostart() {
            report["service_autostart"] = autostart;
        }
    } else {
        report["supervision"] = json!("caller_managed");
    }
    health::finalize_diagnostics(&mut report);
    report
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn capture_command_stdout_bounded(
    cmd: std::process::Command,
    timeout: std::time::Duration,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let out = crate::os::process::run_bounded_probe(
        cmd,
        crate::os::process::ProbeOptions {
            timeout,
            max_bytes,
            capture_stderr: false,
            fail_on_truncation: false,
            cancel: None,
        },
    )
    .ok()?;
    out.status.success().then_some(out.stdout)
}

fn assess_credential_custody(config: &Config) -> Value {
    use crate::config::{Harness, Mode};
    use crate::spool::CredentialSeparation;
    use std::collections::BTreeSet;

    let private_file_verified = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::fs::symlink_metadata(&config.network.credential_file).is_ok_and(|meta| {
                meta.file_type().is_file()
                    && meta.nlink() == 1
                    && meta.len() <= 4096
                    && meta.uid() == crate::os::account::euid()
                    && meta.permissions().mode() & 0o077 == 0
            })
        }
        #[cfg(not(unix))]
        {
            false
        }
    };

    let mut active_native = BTreeSet::new();
    let mut active_spool_os_enforced = false;
    let mut active_spool_unseparated = false;
    let mut inspect_model = |model: &crate::config::ModelConfig| match model.harness {
        Harness::Hermes => {
            active_native.insert("hermes");
        }
        Harness::Openclaw => {
            active_native.insert("openclaw");
        }
        Harness::Omp => {
            active_native.insert("omp");
        }
        Harness::Spool => {
            let sep = model
                .spool
                .as_ref()
                .map_or(CredentialSeparation::OsEnforced, |s| {
                    s.credential_separation
                });
            if sep == CredentialSeparation::OsEnforced {
                active_spool_os_enforced = true;
            } else {
                active_spool_unseparated = true;
            }
        }
    };

    if config.capabilities.answer.mode == Mode::Active {
        if let Some(loop_cfg) = config.effective_answer_loop() {
            inspect_model(&loop_cfg.pitch_model);
            if loop_cfg.max_sharpen_rounds > 0 {
                inspect_model(&loop_cfg.sharpen_model);
            }
            inspect_model(&loop_cfg.select_model);
        } else {
            inspect_model(&config.capabilities.answer.model);
        }
    }
    if config.capabilities.judge.mode == Mode::Active {
        inspect_model(&config.capabilities.judge.model);
    }

    let active_native_list: Vec<&str> = active_native.into_iter().collect();
    let (status, note) = if !private_file_verified {
        (
            "unavailable",
            "credential file metadata is missing, non-regular, multi-linked, oversized, wrong owner, or readable outside owner UID",
        )
    } else if !active_native_list.is_empty() {
        (
            "single_uid_fence_only",
            "owner-only private regular file and child env/argv hygiene reduce accidental exposure, but active native harness children inherit this OS UID",
        )
    } else if active_spool_unseparated {
        (
            "single_uid_fence_only",
            "active spool lane declares credential_separation=none; same-UID spool workers share OS account privileges",
        )
    } else if active_spool_os_enforced {
        (
            "two_uid_configured",
            "credential file is an owner-only private regular file and active model lanes declare an os_enforced spool boundary (checked at launch; worker UID isolation is enforced by the host OS)",
        )
    } else {
        (
            "single_uid_fence_only",
            "credential file is an owner-only private regular file with no active separate-UID model boundary",
        )
    };

    json!({
        "status": status,
        "private_file_verified": private_file_verified,
        "active_native_harnesses": active_native_list,
        "note": note,
    })
}

fn check_systemd_linger() -> Option<Value> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        use std::time::Duration;

        let uid = crate::os::account::euid();
        let loginctl = crate::solver::resolve_trusted_executable(Path::new("loginctl")).ok()?;
        let mut cmd = Command::new(loginctl);
        cmd.args(["show-user", &uid.to_string(), "-p", "Linger", "--value"]);
        let buf = capture_command_stdout_bounded(cmd, Duration::from_secs(3), 16 * 1024)?;
        let text = String::from_utf8_lossy(&buf).trim().to_ascii_lowercase();
        let enabled = match text.as_str() {
            "yes" => true,
            "no" => false,
            _ => return None,
        };
        Some(json!({
            "checked": true,
            "enabled": enabled,
            "note": if enabled {
                "systemd user linger enabled"
            } else {
                "systemd user linger disabled; background agmi.service may stop on logout (run `loginctl enable-linger`)"
            },
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn dangling_wants_links_at(units_dir: &Path) -> Vec<&'static str> {
    let mut dangling = Vec::new();
    for (unit, wants_dir) in [
        ("agmi.service", "default.target.wants"),
        ("agmi-health.timer", "timers.target.wants"),
    ] {
        let link = units_dir.join(wants_dir).join(unit);
        if let Ok(meta) = std::fs::symlink_metadata(&link)
            && meta.file_type().is_symlink()
            && matches!(
                std::fs::metadata(&link),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
        {
            dangling.push(unit);
        }
    }
    dangling
}

#[cfg(any(target_os = "linux", test))]
fn parse_systemd_unit_active_state(stdout: &str) -> Option<(bool, &str)> {
    let mut active: Option<&str> = None;
    let mut unit_file_state: Option<&str> = None;
    for line in stdout.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let val = val.trim();
        match key {
            "ActiveState" => active = Some(val),
            "UnitFileState" => unit_file_state = Some(val),
            _ => {}
        }
    }
    let state = match unit_file_state {
        Some(
            s @ ("enabled" | "enabled-runtime" | "linked" | "linked-runtime" | "disabled"
            | "static" | "masked" | "masked-runtime" | "indirect" | "generated" | "transient"
            | "alias" | "bad"),
        ) => s,
        _ => return None,
    };
    Some((
        matches!(active, Some("active" | "activating" | "reloading")),
        state,
    ))
}

#[cfg(any(target_os = "linux", test))]
fn parse_systemd_autostart_full(
    service_stdout: &str,
    timer_stdout: Option<&str>,
    dangling_wants: &[&'static str],
) -> Option<Value> {
    let service_parsed = parse_systemd_unit_active_state(service_stdout);
    let service_active = service_parsed.is_some_and(|(active, _)| active);
    let state = service_parsed.map(|(_, s)| s);
    let timer_parsed = timer_stdout.and_then(parse_systemd_unit_active_state);
    let timer_state = timer_parsed.map(|(_, s)| s);
    let timer_not_enabled = timer_parsed.is_some_and(|(active, s)| active && s != "enabled");
    let has_dangling = !dangling_wants.is_empty();
    if !service_active && !timer_not_enabled && !has_dangling {
        return None;
    }
    let service_problem = service_active && state.is_some_and(|s| s != "enabled");
    let enabled = !service_problem && !timer_not_enabled && !has_dangling;
    let mut problems = Vec::new();
    if let Some(s) = state.filter(|_| service_problem) {
        problems.push(format!(
            "agmi.service is active but UnitFileState is '{s}'; it will not auto-start after reboot"
        ));
    }
    if let Some(t_state) = timer_state.filter(|_| timer_not_enabled) {
        problems.push(format!(
            "agmi-health.timer is active but UnitFileState is '{t_state}'"
        ));
    }
    if has_dangling {
        problems.push(format!(
            "dangling systemd wants symlink(s): {}",
            dangling_wants.join(", ")
        ));
    }
    let any_masked = state.is_some_and(|s| matches!(s, "masked" | "masked-runtime"))
        || timer_parsed.is_some_and(|(_, s)| matches!(s, "masked" | "masked-runtime"));
    let note = if problems.is_empty() {
        "agmi.service enabled for boot autostart".to_owned()
    } else if any_masked {
        format!("{} (unmask unit before enabling)", problems.join("; "))
    } else {
        format!(
            "{} (review with the installation owner)",
            problems.join("; ")
        )
    };
    let mut out = json!({
        "checked": true,
        "enabled": enabled,
        "status": if enabled { "enabled" } else { "needs_review" },
        "unit_file_state": state.unwrap_or("unavailable"),
        "timer_active": timer_parsed.map(|(active, _)| active),
        "note": note,
    });
    if let Some(t_state) = timer_state {
        out["timer_unit_file_state"] = json!(t_state);
    }
    if has_dangling {
        out["dangling_wants_links"] = json!(dangling_wants);
    }
    Some(out)
}

#[cfg(test)]
fn parse_systemd_autostart(stdout: &str) -> Option<Value> {
    parse_systemd_autostart_full(stdout, None, &[])
}

fn check_systemd_autostart() -> Option<Value> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        use std::time::Duration;

        let systemctl = crate::solver::resolve_trusted_executable(Path::new("systemctl")).ok()?;
        let show_unit = |unit: &str| -> Option<String> {
            let mut cmd = Command::new(&systemctl);
            cmd.args([
                "--user",
                "show",
                unit,
                "--no-pager",
                "--property=ActiveState,UnitFileState",
            ]);
            crate::installer::apply_verified_user_dbus_env(&mut cmd);
            let buf = capture_command_stdout_bounded(cmd, Duration::from_secs(3), 16 * 1024)?;
            String::from_utf8(buf).ok()
        };
        let service_text = show_unit("agmi.service")?;
        let timer_text = show_unit("agmi-health.timer");
        let dangling = dirs::home_dir()
            .map(|h| dangling_wants_links_at(&h.join(".config/systemd/user")))
            .unwrap_or_default();
        parse_systemd_autostart_full(&service_text, timer_text.as_deref(), &dangling)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_saved_policy_supersedes_any_lane_wait_even_when_unattended_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(crate::fs_util::origins_companion_path(&path), b"invalid [").unwrap();
        for unattended in [Value::Null, json!(false), json!(true)] {
            let mut report = unknown_report("local_evidence_unavailable");
            report["intervention"] = json!({
                "unattended":unattended,"owner":"judge","status":"automatic_recovery",
                "reason":"read_backoff","next_at":123,"retry_floor":"server",
                "next_observation":{"operation_id":123},"resolution":"polling_not_guaranteed",
                "controller":{"owner":"managed","ready":true}
            });
            attach_origin_policy(&path, &Config::default(), &mut report);
            health::finalize_diagnostics(&mut report);
            compact_report(&mut report);
            assert_eq!(
                report["operator_decision"],
                json!({"action":"act","scope":"controller",
                "reason":"origin_policy_invalid","next_at":null})
            );
            let root = &report["intervention"];
            assert_eq!(root["owner"], "controller");
            assert_eq!(root["unattended"], false);
            for key in ["next_at", "retry_floor", "next_observation", "resolution"] {
                assert!(root[key].is_null(), "{key}");
            }
            assert_eq!(report["origin_policy"]["status"], "invalid");
            assert_eq!(report["operator_action_required"], true);
        }
    }

    #[test]
    fn preview_reports_hidden_candidates_and_retained_legacy_evidence_without_authorizing_execution()
     {
        let mut preview = failed_repairs("unused", false);
        preview["failure"] = Value::Null;
        preview["eligible"] = Value::Array((1..=6).map(|id| json!({
            "operation_id":id,"kind":"judge","classification":"legacy_429_policy_refusal",
            "eligible":true,"applied":false,"reason":"eligible","retry_not_before":42
        })).collect());
        let mut report = unknown_report("local_evidence_unavailable");
        report["repairs"] = finish_repairs(preview, false, |_| unreachable!());
        compact_report(&mut report);
        let repairs = &report["repairs"];
        assert_eq!(repairs["counts"]["eligible"], 6);
        assert_eq!(repairs["eligible_shown"], 4);
        assert_eq!(repairs["eligible_omitted"], 2);
        assert_eq!(repairs["eligible"][0]["retry_not_before"], 42);
        assert!(
            repairs["evidence_limit"]["legacy_429_policy_refusal"]
                .as_str()
                .unwrap()
                .contains("hidden contradictions")
        );
        assert_eq!(repairs["execution_receipt_fits"], true);
        let mut preview = failed_repairs("unused", false);
        preview["failure"] = Value::Null;
        preview["eligible"] = Value::Array(vec![Value::Null; REPAIR_ROW_BUDGET / 2 + 1]);
        let repairs = finish_repairs(preview, false, |_| unreachable!());
        assert!(repairs["failure"].is_null());
        assert_eq!(repairs["execution_receipt_fits"], false);
    }

    #[test]
    fn failed_scan_without_requested_repair_retains_failure_and_diagnostic_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-config.toml");
        for requested in [false, true] {
            let report = check(&path, requested);
            assert_eq!(
                report["repair_outcome"],
                if requested { "failed" } else { "not_requested" }
            );
            assert!(report["repairs"]["failure"].is_string());
            for key in REPAIR_ARRAYS {
                assert_eq!(report["repairs"]["counts"][key], Value::Null);
            }
            assert_eq!(report["intervention"]["status"], "operator_required");
            assert_eq!(report["intervention"]["unattended"], false);
            assert_eq!(
                report["intervention"]["next_action"],
                "inspect_repair_failure"
            );
            assert_eq!(report["intervention"]["controller"]["ready"], Value::Null);
            for lane in crate::capability::LaneId::NAMES {
                assert_eq!(report["intervention"]["lanes"][lane], "undetermined");
                assert_eq!(
                    report["work"][lane]["intervention"]["status"],
                    "undetermined"
                );
            }
            assert_eq!(report["issues"], report["operational"]["issues"]);
            assert_eq!(report["risk"]["unresolved_effects"], Value::Null);
        }
        assert!(!path.exists());
    }

    #[test]
    fn repair_arrays_outlive_the_ordinary_compact_budget() {
        let candidates: Vec<_> = (1..=180)
            .map(|id| {
                json!({"operation_id":id,"kind":"judge","eligible":true,"applied":false,
                "classification":"legacy_429_policy_refusal","reason":"eligible",
                "preview_token":"private-token"})
            })
            .collect();
        let mut preview = failed_repairs("unused", true);
        preview["failure"] = Value::Null;
        preview["eligible"] = Value::Array(candidates);
        preview["ineligible"] = json!([{"operation_id":181,"kind":"mine","eligible":false,
            "reason":"retained_refusal_not_proven"}]);
        let mut report = unknown_report("local_evidence_unavailable");
        report["repair_requested"] = json!(true);
        report["repairs"] = finish_repairs(preview, true, |preview| {
            let (skipped, applied) = rows(preview, "eligible").split_at(7);
            let applied: Vec<_> = applied.iter().map(|row| {
                json!({"operation_id":row["operation_id"],"kind":"judge","eligible":false,"applied":true,
                    "classification":"legacy_429_policy_refusal","reason":"historical_refusal_retired"})
            }).collect();
            let skipped: Vec<_> = skipped
                .iter()
                .map(|row| store::skipped_doctor_repair(row, "refusal_recovery_conflict"))
                .collect();
            Ok(
                json!({"repairs":{"applied":applied,"skipped":skipped,"failure":null,
                "execution":"complete","restoration":{"manager_action":"runtime_stop","runtime":"restored","verified":true}}}),
            )
        });
        compact_report(&mut report);
        for (key, count) in REPAIR_ARRAYS.into_iter().zip([180, 1, 173, 7]) {
            assert_eq!(rows(&report["repairs"], key).len(), count);
            assert_eq!(
                report["repairs"]["counts"][key].as_u64(),
                Some(count as u64)
            );
        }
        assert_eq!(report["repairs"]["details_truncated"], false);
        let serialized = report.to_string();
        assert!((15 * 1024..DIAGNOSTIC_CHILD_LIMIT).contains(&serialized.len()));
        assert!(!serialized.contains("private-token"));
    }

    #[test]
    fn oversized_receipt_refuses_before_runtime_or_store_execution() {
        let count = REPAIR_ROW_BUDGET / 2 + 1;
        let mut preview = failed_repairs("unused", true);
        preview["eligible"] = Value::Array(vec![Value::Null; count]);
        let repairs = finish_repairs(preview, true, |_| {
            panic!("runtime entered for oversized receipt")
        });
        assert_eq!(repairs["failure"], "repair_receipt_too_large");
        assert_eq!(repairs["execution"], "not_started");
        assert_eq!(repairs["restoration"]["manager_action"], "none");
        assert_eq!(repairs["counts"]["eligible"], count as u64);
        assert_eq!(repairs["counts"]["applied"], 0);
        assert_eq!(repairs["details_truncated"], true);
        assert!(REPAIR_ARRAYS.iter().all(|key| repairs[*key].is_null()));
    }

    #[cfg(unix)]
    #[test]
    fn capture_command_stdout_bounded_handles_cap_and_inherited_idle_pipe() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf 'yes\\n'"]);
        let out = capture_command_stdout_bounded(ok_cmd, Duration::from_secs(2), 1024).unwrap();
        assert_eq!(out, b"yes\n");

        let mut big_cmd = Command::new("sh");
        big_cmd.args(["-c", "head -c 65536 /dev/zero | tr '\\0' 'A'"]);
        let big = capture_command_stdout_bounded(big_cmd, Duration::from_secs(2), 1024).unwrap();
        assert_eq!(big.len(), 1024);
        assert!(big.iter().all(|&b| b == b'A'));

        let mut leak_cmd = Command::new("sh");
        leak_cmd.args(["-c", "printf 'yes\\n'; sleep 30 & exit 0"]);
        let started = Instant::now();
        let leaked = capture_command_stdout_bounded(leak_cmd, Duration::from_millis(200), 1024);
        assert!(leaked.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "inherited idle pipe must not block past bounded deadline (elapsed={:?})",
            started.elapsed()
        );
        let mut flood_cmd = Command::new("sh");
        flood_cmd.args([
            "-c",
            "while true; do printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n'; done",
        ]);
        let started_flood = Instant::now();
        let flooded = capture_command_stdout_bounded(flood_cmd, Duration::from_millis(200), 1024);
        assert!(flooded.is_none());
        assert!(
            started_flood.elapsed() < Duration::from_secs(2),
            "continuous stdout flood must not postpone bounded deadline (elapsed={:?})",
            started_flood.elapsed()
        );
    }

    #[test]
    fn parse_systemd_autostart_detects_active_unenabled_units() {
        let linked = parse_systemd_autostart("ActiveState=active\nUnitFileState=linked\n").unwrap();
        assert_eq!(linked["checked"], true);
        assert_eq!(linked["enabled"], false);
        assert_eq!(linked["unit_file_state"], "linked");
        assert!(
            linked["note"]
                .as_str()
                .unwrap()
                .contains("installation owner")
        );

        let enabled =
            parse_systemd_autostart("ActiveState=active\nUnitFileState=enabled\n").unwrap();
        assert_eq!(enabled["enabled"], true);
        assert_eq!(enabled["unit_file_state"], "enabled");

        let runtime =
            parse_systemd_autostart("ActiveState=active\nUnitFileState=enabled-runtime\n").unwrap();
        assert_eq!(runtime["enabled"], false);
        assert_eq!(runtime["unit_file_state"], "enabled-runtime");
        assert!(
            runtime["note"]
                .as_str()
                .unwrap()
                .contains("will not auto-start after reboot")
        );

        assert!(parse_systemd_autostart("ActiveState=inactive\nUnitFileState=linked\n").is_none());
        assert!(parse_systemd_autostart("ActiveState=active\nUnitFileState=weird;rm\n").is_none());

        let timer_linked = parse_systemd_autostart_full(
            "ActiveState=active\nUnitFileState=enabled\n",
            Some("ActiveState=active\nUnitFileState=linked\n"),
            &[],
        )
        .unwrap();
        assert_eq!(timer_linked["enabled"], false);
        assert_eq!(timer_linked["timer_unit_file_state"], "linked");
        assert!(
            timer_linked["note"]
                .as_str()
                .unwrap()
                .contains("agmi-health.timer is active but UnitFileState is 'linked'")
        );

        let dangling_dir = tempfile::tempdir().unwrap();
        let wants = dangling_dir.path().join("default.target.wants");
        std::fs::create_dir(&wants).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                dangling_dir.path().join("pruned-release/agmi.service"),
                wants.join("agmi.service"),
            )
            .unwrap();
            let found = dangling_wants_links_at(dangling_dir.path());
            assert_eq!(found, vec!["agmi.service"]);
            let broken = parse_systemd_autostart_full(
                "ActiveState=active\nUnitFileState=enabled\n",
                Some("ActiveState=active\nUnitFileState=enabled\n"),
                &found,
            )
            .unwrap();
            assert_eq!(broken["enabled"], false);
            assert_eq!(broken["dangling_wants_links"], json!(["agmi.service"]));
            assert!(
                broken["note"]
                    .as_str()
                    .unwrap()
                    .contains("dangling systemd wants symlink(s): agmi.service")
            );
            let stopped_timer = parse_systemd_autostart_full(
                "ActiveState=inactive\nUnitFileState=enabled\n",
                Some("ActiveState=active\nUnitFileState=linked\n"),
                &found,
            )
            .unwrap();
            assert_eq!(stopped_timer["enabled"], false);
            assert_eq!(stopped_timer["timer_unit_file_state"], "linked");
            assert_eq!(
                stopped_timer["dangling_wants_links"],
                json!(["agmi.service"])
            );
            let missing_service_ufs = parse_systemd_autostart_full(
                "ActiveState=inactive\n",
                Some("ActiveState=active\nUnitFileState=linked\n"),
                &found,
            )
            .unwrap();
            assert_eq!(missing_service_ufs["enabled"], false);
            assert_eq!(missing_service_ufs["unit_file_state"], "unavailable");
            assert_eq!(missing_service_ufs["timer_unit_file_state"], "linked");
            assert_eq!(
                missing_service_ufs["dangling_wants_links"],
                json!(["agmi.service"])
            );
            let masked_service = parse_systemd_autostart_full(
                "ActiveState=inactive\nUnitFileState=masked\n",
                Some("ActiveState=active\nUnitFileState=linked\n"),
                &[],
            )
            .unwrap();
            assert_eq!(masked_service["enabled"], false);
            assert!(
                masked_service["note"]
                    .as_str()
                    .unwrap()
                    .contains("unmask unit before enabling")
            );
        }
    }

    #[test]
    fn compact_report_protects_origin_delivery_and_preserves_lane_modes_under_15kib() {
        let pad = "p".repeat(150);
        let pad_reasons = vec![pad.clone(); 8];
        let mut report = json!({
            "checked_at": 1_700_000_000,
            "sampled_at": 1_700_000_000,
            "healthy": true,
            "attention_required": false,
            "issues": [],
            "warnings": [],
            "repair_requested": false,
            "repair_outcome": "not_requested",
            "process_identity": "observed_match",
            "controller_stopped": false,
            "operational": {"status": "clear", "issues": []},
            "effective_capabilities": {
                "answer": {"mode": "active"},
                "judge": {"mode": "read_only"},
                "mine": {"mode": "off"}
            },
            "components": {
                "controller": {"state": "ok", "reasons": ["controller_recent"]},
                "api": {"state": "ok", "identity": {"state": "ok"}},
                "database": {"state": "ok"},
                "answer": {"state": "ok", "mode": "active", "reasons": pad_reasons},
                "judge": {"state": "ok", "mode": "read_only", "reasons": pad_reasons},
                "mine": {"state": "disabled", "mode": "off", "reasons": pad_reasons}
            },
            "origin_delivery": {
                "enabled": true,
                "policy_revision": "d".repeat(64),
                "configured_origins": 2,
                "preferred_index": 0,
                "last_switch_at": 1_699_999_900,
                "preference_until": null,
                "last_switch_reason": "edge_unavailable",
                "failover_count": 3,
                "last_failover_at": 1_699_999_500,
                "logical_requests_attempting_fallback": 14,
                "usable_fallback_completions": 12,
                "origins": [
                    {"index": 0, "role": "primary", "last_success_at": 1_699_999_990, "last_failure_at": 1_699_999_500, "last_failure_reason": "edge_unavailable", "last_endpoint_class": "read", "usable_completions": 50},
                    {"index": 1, "role": "fallback", "last_success_at": 1_699_999_600, "last_endpoint_class": "read", "usable_completions": 12}
                ]
            },
            "lane_controls": {
                "answer": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
                "judge": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
                "mine": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}}
            },
            "migration": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
            "legacy_observation": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
            "desired_capabilities": {"answer": pad, "judge": pad, "mine": pad, "reason": pad, "issues": pad_reasons},
            "intervention": {"status": "none_required", "unattended": true, "controller": {"ready": true, "status": "none_required", "reason": "controller_recent"}},
            "work": {
                "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
                "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
                "mine": {"progress": "disabled", "admission": {"state": "closed"}, "intervention": {"status": "none_required"}}
            },
            "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0}
        });

        compact_report(&mut report);
        assert!(
            serde_json::to_vec(&report).unwrap().len() <= COMPACT_DIAGNOSTIC_BUDGET,
            "compact doctor report must fit within 15 KiB budget"
        );
        assert_eq!(report["effective_capabilities"]["answer"]["mode"], "active");
        assert_eq!(
            report["effective_capabilities"]["judge"]["mode"],
            "read_only"
        );
        assert_eq!(report["effective_capabilities"]["mine"]["mode"], "off");
        assert_eq!(report["components"]["controller"]["state"], "ok");
        assert_eq!(report["components"]["api"]["state"], "ok");
        assert_eq!(report["components"]["database"]["state"], "ok");
        assert_eq!(report["components"]["answer"]["state"], "ok");
        assert_eq!(report["components"]["answer"]["mode"], "active");
        assert_eq!(report["components"]["judge"]["state"], "ok");
        assert_eq!(report["components"]["judge"]["mode"], "read_only");
        assert_eq!(report["components"]["mine"]["state"], "disabled");
        assert_eq!(report["components"]["mine"]["mode"], "off");
        assert_eq!(report["origin_delivery"]["failover_count"], 3);
        assert_eq!(
            report["origin_delivery"]["logical_requests_attempting_fallback"],
            14
        );
        assert_eq!(report["origin_delivery"]["usable_fallback_completions"], 12);
        assert_eq!(report["origin_delivery"]["last_failover_at"], 1_699_999_500);

        let mut stopped = json!({
            "controller_stopped": true,
            "process_identity": "stopped",
            "effective_runtime": {
                "policy": {
                    "origin_delivery": {
                        "enabled": true,
                        "policy_revision": "e".repeat(64),
                        "configured_origins": 2,
                        "preferred_index": 1,
                        "failover_count": 2
                    }
                }
            }
        });
        compact_report(&mut stopped);
        assert!(stopped.get("origin_delivery").is_none());
    }

    #[test]
    fn origin_policy_notes_clarify_opt_in_tradeoffs_and_mismatch_without_exposing_urls() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg = Config::default();
        let mut report = unknown_report("local_evidence_unavailable");
        attach_origin_policy(&cfg_path, &cfg, &mut report);
        let policy_text = report["origin_policy"].to_string();
        assert!(
            policy_text.contains("avoids second-origin exposure")
                && policy_text.contains("never replaying uncertain writes"),
            "{policy_text}"
        );
        assert!(
            !policy_text.contains("https://") && !policy_text.contains("minepoa.org"),
            "origin_policy must never leak raw origin URLs: {policy_text}"
        );
    }

    #[test]
    fn origin_policy_guidance_distinguishes_missing_vs_existing_zero_fallback_companion() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let single_cfg = Config::default();
        let mut single_report = unknown_report("local_evidence_unavailable");
        attach_origin_policy(&cfg_path, &single_cfg, &mut single_report);
        assert_eq!(single_report["origin_policy"]["configured"], false);
        assert_eq!(single_report["origin_policy"]["file_revision"], "missing");
        let single_note = single_report["origin_policy"]["note"].as_str().unwrap();
        assert!(
            single_note.contains("No saved companion")
                && single_note.contains("application unverified"),
            "{single_note}"
        );

        let multi_cfg = Config::for_onboarding();
        let mut drift_report = unknown_report("local_evidence_unavailable");
        attach_origin_policy(&cfg_path, &multi_cfg, &mut drift_report);
        assert_eq!(
            drift_report["origin_policy"]["multi_origin_trust_without_companion"],
            true
        );
        let drift_note = drift_report["origin_policy"]["note"].as_str().unwrap();
        assert!(
            drift_note.contains(".origins.toml is missing") && drift_note.contains("primary-only"),
            "{drift_note}"
        );

        let companion = crate::fs_util::origins_companion_path(&cfg_path);
        let zero_fallback_toml =
            b"base_url = \"https://minepoa.com\"\nchain = \"poa-mainnet-1\"\nfallback_origins = []\n";
        std::fs::write(&companion, zero_fallback_toml).unwrap();
        let expected_rev = crate::fs_util::sha256_hex(zero_fallback_toml);

        let mut existing_report = unknown_report("local_evidence_unavailable");
        attach_origin_policy(&cfg_path, &single_cfg, &mut existing_report);
        assert_eq!(existing_report["origin_policy"]["status"], "disabled");
        assert_eq!(existing_report["origin_policy"]["configured"], true);
        assert_eq!(
            existing_report["origin_policy"]["file_revision"],
            expected_rev
        );
        let existing_note = existing_report["origin_policy"]["note"].as_str().unwrap();
        assert!(
            existing_note.contains("zero fallbacks")
                && existing_note.contains("application unverified"),
            "{existing_note}"
        );
        assert!(
            !existing_note.contains("https://") && !existing_note.contains("minepoa.org"),
            "{existing_note}"
        );
        compact_report(&mut existing_report);
        assert_eq!(
            existing_report["origin_policy"]["file_revision"],
            expected_rev
        );
        assert!(
            existing_report["origin_policy"]["note"]
                .as_str()
                .unwrap()
                .contains("zero fallbacks"),
            "note must stay within compact_origin_policy_summary length cap: {}",
            existing_report["origin_policy"]
        );
    }

    #[test]
    fn compact_report_keeps_omission_markers_within_15kib_boundary() {
        let mut base = json!({
            "checked_at": 1_700_000_000,
            "sampled_at": 1_700_000_000,
            "healthy": true,
            "attention_required": false,
            "issues": [],
            "warnings": [],
            "repair_requested": false,
            "repair_outcome": "not_requested",
            "process_identity": "observed_match",
            "controller_stopped": false,
            "operational": {"status": "clear", "issues": []},
            "effective_capabilities": {
                "answer": {"mode": "active"},
                "judge": {"mode": "read_only"},
                "mine": {"mode": "off"}
            },
            "components": {
                "controller": {"state": "ok", "reasons": ["controller_recent"]},
                "api": {"state": "ok", "identity": {"state": "ok"}},
                "database": {"state": "ok"},
                "answer": {"state": "ok", "mode": "active", "reasons": []},
                "judge": {"state": "ok", "mode": "read_only", "reasons": []},
                "mine": {"state": "disabled", "mode": "off", "reasons": []}
            },
            "lane_controls": {
                "answer": {"paused": false, "authoritative_closure": {"state": "not_closed", "reasons": []}},
                "judge": {"paused": false, "authoritative_closure": {"state": "not_closed", "reasons": []}},
                "mine": {"paused": false, "authoritative_closure": {"state": "not_closed", "reasons": []}}
            },
            "migration": {"issues": []},
            "legacy_observation": {"issues": []},
            "desired_capabilities": {"issues": []},
            "intervention": {"status": "none_required", "unattended": true, "controller": {"ready": true, "status": "none_required", "reason": "controller_recent"}},
            "work": {
                "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}, "findings": {"items": []}},
                "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}, "findings": {"items": []}},
                "mine": {"progress": "disabled", "admission": {"state": "closed"}, "intervention": {"status": "none_required"}, "findings": {"items": []}}
            },
            "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0}
        });

        let measure_compact = |val: &Value| -> usize {
            let mut probe = val.clone();
            health::compact_diagnostics(&mut probe);
            json_serialized_len(&probe)
        };

        let target = COMPACT_DIAGNOSTIC_BUDGET - 12;
        let pad_140 = "a".repeat(140);
        let mut cur_len = measure_compact(&base);
        assert!(
            cur_len < target,
            "initial base unexpectedly large: {cur_len}"
        );

        'pack: for lane in crate::capability::LaneId::NAMES {
            for field in [
                "status",
                "reason",
                "progress",
                "next_action",
                "evidence",
                "failure_category",
                "resolution",
                "retry_floor",
            ] {
                if target.saturating_sub(cur_len) <= 175 {
                    break 'pack;
                }
                base["lane_controls"][lane]["authoritative_closure"][field] = json!(pad_140);
                cur_len = measure_compact(&base);
            }
            for _ in 0..8 {
                if target.saturating_sub(cur_len) <= 175 {
                    break 'pack;
                }
                base["lane_controls"][lane]["authoritative_closure"]["reasons"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(pad_140));
                cur_len = measure_compact(&base);
            }
        }
        'pack_sec: for (section, keys) in [
            ("migration", ["status", "reason", "source", "evidence"]),
            (
                "legacy_observation",
                ["status", "reason", "source", "evidence"],
            ),
            (
                "desired_capabilities",
                ["answer", "judge", "mine", "reason"],
            ),
        ] {
            for field in keys {
                if target.saturating_sub(cur_len) <= 175 {
                    break 'pack_sec;
                }
                base[section][field] = json!(pad_140);
                cur_len = measure_compact(&base);
            }
            for _ in 0..8 {
                if target.saturating_sub(cur_len) <= 175 {
                    break 'pack_sec;
                }
                base[section]["issues"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(pad_140));
                cur_len = measure_compact(&base);
            }
        }
        'pack_findings: for lane in crate::capability::LaneId::NAMES {
            for _ in 0..4 {
                if target.saturating_sub(cur_len) <= 370 {
                    break 'pack_findings;
                }
                base["work"][lane]["findings"]["items"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                        "target": "reconciliation",
                        "state": "unknown",
                        "reason": pad_140,
                        "dependency": pad_140
                    }));
                cur_len = measure_compact(&base);
            }
        }
        let mut warnings: Vec<String> = Vec::new();
        while target.saturating_sub(cur_len) > 150 && warnings.len() < 7 {
            warnings.push("w".repeat(140));
            base["warnings"] = json!(warnings);
            cur_len = measure_compact(&base);
        }
        if target.saturating_sub(cur_len) > 120 && warnings.len() < 7 {
            warnings.push("w".repeat(80));
            base["warnings"] = json!(warnings);
            cur_len = measure_compact(&base);
        }
        let gap = target.saturating_sub(cur_len);
        let overhead = if warnings.is_empty() { 2 } else { 3 };
        if gap >= overhead {
            warnings.push("w".repeat(gap - overhead));
            base["warnings"] = json!(warnings);
        }
        let boundary_len = measure_compact(&base);
        assert!(
            (COMPACT_DIAGNOSTIC_BUDGET - 25..=COMPACT_DIAGNOSTIC_BUDGET - 10)
                .contains(&boundary_len),
            "fixture must land 10..=25 bytes below 15 KiB before origin attachment, got {boundary_len}"
        );

        let check_essentials = |rep: &Value| {
            let final_len = serde_json::to_vec(rep).unwrap().len();
            assert!(
                final_len <= COMPACT_DIAGNOSTIC_BUDGET,
                "final compacted doctor report must stay <= 15 KiB, got {final_len}"
            );
            assert_eq!(rep["presentation"]["truncated"], true);
            assert_eq!(rep["effective_capabilities"]["answer"]["mode"], "active");
            assert_eq!(rep["effective_capabilities"]["judge"]["mode"], "read_only");
            assert_eq!(rep["effective_capabilities"]["mine"]["mode"], "off");
            assert_eq!(rep["components"]["controller"]["state"], "ok");
            assert_eq!(rep["components"]["api"]["state"], "ok");
            assert_eq!(rep["components"]["database"]["state"], "ok");
            assert_eq!(rep["components"]["answer"]["state"], "ok");
            assert_eq!(rep["components"]["answer"]["mode"], "active");
            assert_eq!(rep["components"]["judge"]["state"], "ok");
            assert_eq!(rep["components"]["judge"]["mode"], "read_only");
            assert_eq!(rep["components"]["mine"]["state"], "disabled");
            assert_eq!(rep["components"]["mine"]["mode"], "off");
        };

        let mut with_policy = base.clone();
        with_policy["origin_policy"] = json!({
            "status": "enabled",
            "configured": true,
            "enabled": true,
            "fallback_count": 1,
            "file_revision": "b".repeat(64),
            "effective_revision": "c".repeat(64),
            "shipped_minepoa": true,
            "note": "Fallback origins are active for reads and pre-dispatch failover; uncertain writes are never replayed across origins."
        });
        compact_report(&mut with_policy);
        check_essentials(&with_policy);
        assert!(
            with_policy.get("origin_policy").is_none(),
            "oversized origin_policy should be omitted at tight boundary"
        );
        assert!(
            with_policy["presentation"]["omitted_sections"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "origin_policy"),
            "omission marker should fit after trimming non-essential verbose fields: {}",
            with_policy["presentation"]
        );

        let mut both_input = base;
        both_input["origin_policy"] = json!({
            "status": "enabled",
            "configured": true,
            "enabled": true,
            "fallback_count": 1,
            "file_revision": "b".repeat(64),
            "effective_revision": "c".repeat(64),
            "shipped_minepoa": true,
            "note": "Fallback origins are active for reads and pre-dispatch failover; uncertain writes are never replayed across origins."
        });
        both_input["origin_delivery"] = json!({
            "enabled": true,
            "policy_revision": "d".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 1_699_999_900,
            "preference_until": null,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 3,
            "last_failover_at": 1_699_999_500,
            "logical_requests_attempting_fallback": 14,
            "usable_fallback_completions": 12,
            "origins": [
                {"index": 0, "role": "primary", "last_success_at": 1_699_999_990, "usable_completions": 50},
                {"index": 1, "role": "fallback", "last_success_at": 1_699_999_600, "usable_completions": 12}
            ]
        });
        compact_report(&mut both_input);
        check_essentials(&both_input);

        let mut no_trim = json!({
            "healthy": true,
            "operational": {"status": "clear", "issues": []},
            "presentation": {
                "truncated": false,
                "omitted_sections": [],
                "scope": "allowlisted_summary_not_admission_evidence",
                "resource_details_omitted": false
            }
        });
        let strict_limit = json_serialized_len(&no_trim) + 4;
        let pushed =
            push_omitted_section_within_budget(&mut no_trim, "origin_delivery", strict_limit);
        assert!(
            !pushed,
            "must roll back omission marker when nothing trimmable can reclaim budget"
        );
        assert!(json_serialized_len(&no_trim) <= strict_limit);
        assert_eq!(no_trim["presentation"]["truncated"], true);
    }

    #[test]
    fn doctor_aggregates_ineligible_summary_before_compaction_and_explains_null_unattended() {
        let mut preview = json!({
            "eligible": [],
            "ineligible": [
                {"operation_id": 1, "kind": "answer", "classification": "legacy_429_policy_refusal", "eligible": false, "applied": false, "reason": "historical_refusal_retired"},
                {"operation_id": 2, "kind": "answer", "classification": "legacy_429_policy_refusal", "eligible": false, "applied": false, "reason": "historical_refusal_retired"},
                {"operation_id": 3, "kind": "answer", "classification": "legacy_429_policy_refusal", "eligible": false, "applied": false, "reason": "historical_refusal_retired"},
                {"operation_id": 4, "kind": "answer", "classification": "legacy_429_policy_refusal", "eligible": false, "applied": false, "reason": "historical_refusal_retired"},
                {"operation_id": 5, "kind": "answer", "classification": "legacy_429_policy_refusal", "eligible": false, "applied": false, "reason": "historical_refusal_retired"},
                {"operation_id": 6, "kind": "judge", "classification": "submit_429_pre_enqueue", "eligible": false, "applied": false, "reason": "retained_refusal_not_proven"},
                {"operation_id": 7, "kind": "judge", "classification": "submit_429_pre_enqueue", "eligible": false, "applied": false, "reason": "retained_refusal_not_proven"}
            ],
            "applied": [],
            "skipped": [],
            "failure": null,
            "restoration": {"manager_action": "none", "runtime": "unchanged", "verified": null}
        });
        let finished = finish_repairs(preview.take(), false, |_| unreachable!());
        assert_eq!(
            finished["ineligible_summary"],
            json!([
                {"reason": "historical_refusal_retired", "count": 5},
                {"reason": "retained_refusal_not_proven", "count": 2}
            ])
        );
        let mut report = json!({
            "healthy": true,
            "repair_requested": false,
            "repair_outcome": "not_requested",
            "repairs": finished,
            "intervention": {
                "status": "none_required",
                "unattended": null,
                "unattended_reason": "process_identity_unverified",
                "controller": {"ready": true, "status": "none_required", "reason": "controller_recent"}
            }
        });
        compact_report(&mut report);
        assert_eq!(
            report["repairs"]["ineligible"].as_array().unwrap().len(),
            4,
            "compact projection still truncates row list to 4"
        );
        assert_eq!(
            report["repairs"]["ineligible_summary"],
            json!([
                {"reason": "historical_refusal_retired", "count": 5},
                {"reason": "retained_refusal_not_proven", "count": 2}
            ]),
            "grouped ineligible_summary must survive compaction with full pre-compaction counts"
        );
        assert_eq!(
            report["intervention"]["unattended_reason"],
            "process_identity_unverified"
        );

        let oversized_rows: Vec<Value> = (0..=REPAIR_ROW_BUDGET)
            .map(|i| {
                json!({
                    "operation_id": i as i64 + 1,
                    "kind": "judge",
                    "classification": "submit_429_pre_enqueue",
                    "eligible": false,
                    "applied": false,
                    "reason": "retained_refusal_not_proven"
                })
            })
            .collect();
        let oversized_preview = json!({
            "eligible": [],
            "ineligible": oversized_rows,
            "applied": [],
            "skipped": [],
            "failure": null,
            "restoration": {"manager_action": "none", "runtime": "unchanged", "verified": null}
        });
        let oversized_done = finish_repairs(oversized_preview, true, |_| unreachable!());
        assert_eq!(oversized_done["failure"], "repair_receipt_too_large");
        assert!(oversized_done["ineligible"].is_null());
        assert_eq!(
            oversized_done["ineligible_summary"],
            json!([{"reason": "retained_refusal_not_proven", "count": REPAIR_ROW_BUDGET as u64 + 1}])
        );
    }

    #[test]
    fn wave5_secondary_trim_preserves_hosted_identity_status_and_rejection() {
        let mut report = json!({
            "hosted_identity": {
                "status": "authentication_failed",
                "rejection": "authentication_failed",
                "observed_at": 1_797_378_038_i64,
                "reason": "r".repeat(200)
            },
            "presentation": {"truncated": false, "omitted_sections": []}
        });
        assert!(trim_non_essential_for_budget(&mut report, 180));
        assert_eq!(
            report["hosted_identity"],
            json!({
                "status": "authentication_failed",
                "rejection": "authentication_failed"
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn credential_custody_distinguishes_single_uid_native_from_two_uid_spool_without_reading_key() {
        use crate::config::{Harness, Mode, SpoolConfig};
        use crate::spool::CredentialSeparation;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("api.key");
        // Write a sentinel that is never read; test also verifies non-0600 fails closed.
        std::fs::write(&key_path, b"poa_custody_never_read_0123456789").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut cfg = Config::default();
        cfg.network.credential_file = key_path.clone();
        cfg.capabilities.answer.mode = Mode::Active;
        cfg.capabilities.answer.model.harness = Harness::Hermes;
        cfg.capabilities.judge.mode = Mode::Off;

        let loose = assess_credential_custody(&cfg);
        assert_eq!(loose["status"], "unavailable");
        assert_eq!(loose["private_file_verified"], false);

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let native = assess_credential_custody(&cfg);
        assert_eq!(native["status"], "single_uid_fence_only");
        assert_eq!(native["private_file_verified"], true);
        assert_eq!(native["active_native_harnesses"], json!(["hermes"]));

        // Switching the active lane to an OS-enforced spool boundary elevates custody honestly.
        cfg.capabilities.answer.model.harness = Harness::Spool;
        cfg.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: dir.path().join("spool"),
            credential_separation: CredentialSeparation::OsEnforced,
            ..SpoolConfig::default()
        });
        let two_uid = assess_credential_custody(&cfg);
        assert_eq!(two_uid["status"], "two_uid_configured");
        assert_eq!(two_uid["private_file_verified"], true);
        assert_eq!(two_uid["active_native_harnesses"], json!([]));

        // W3-10: Disabled sharpen stage (max_sharpen_rounds == 0) with a native override
        // must not count as active native exposure when pitch/select use spool.
        let mut loop_cfg = crate::config::AnswerLoopConfig {
            enabled: true,
            pitch_count: 2,
            max_sharpen_rounds: 0,
            ..Default::default()
        };
        loop_cfg.sharpen_model = Some(crate::config::StageModelOverride {
            harness: Harness::Hermes,
            executable: std::path::PathBuf::from("hermes"),
            provider: None,
            model: "gpt-5".into(),
            reasoning: "medium".into(),
            hermes_api_url: String::new(),
            omp: None,
            spool: None,
        });
        cfg.capabilities.answer.preparation.answer_loop = Some(loop_cfg);
        let no_sharpen = assess_credential_custody(&cfg);
        assert_eq!(no_sharpen["status"], "two_uid_configured");
        assert_eq!(no_sharpen["active_native_harnesses"], json!([]));
        cfg.capabilities.answer.preparation.answer_loop = None;

        // W3-09: Multi-linked or oversized (>4096B) owner-only files fail verification.
        let hardlink = dir.path().join("api.key.link");
        std::fs::hard_link(&key_path, &hardlink).unwrap();
        let multi = assess_credential_custody(&cfg);
        assert_eq!(multi["status"], "unavailable");
        assert_eq!(multi["private_file_verified"], false);
        std::fs::remove_file(&hardlink).unwrap();

        let big_key = dir.path().join("big.key");
        std::fs::write(&big_key, vec![b'a'; 4097]).unwrap();
        std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        cfg.network.credential_file = big_key;
        let oversized = assess_credential_custody(&cfg);
        assert_eq!(oversized["status"], "unavailable");
        assert_eq!(oversized["private_file_verified"], false);
        cfg.network.credential_file = key_path;

        // Spool with credential_separation=none stays honestly single_uid_fence_only.
        cfg.capabilities
            .answer
            .model
            .spool
            .as_mut()
            .unwrap()
            .credential_separation = CredentialSeparation::None;
        let same_uid_spool = assess_credential_custody(&cfg);
        assert_eq!(same_uid_spool["status"], "single_uid_fence_only");

        // Activating Type=notify unit also keeps autostart check active.
        let activating =
            parse_systemd_autostart("ActiveState=activating\nUnitFileState=linked\n").unwrap();
        assert_eq!(activating["enabled"], false);
        assert_eq!(activating["status"], "needs_review");
    }
}
