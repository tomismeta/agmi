//! Local diagnosis and guarded refusal recovery / legacy identity normalization.
use crate::{config::Config, health, lifecycle, store};
use serde_json::{Value, json};
use std::path::Path;

pub(crate) const DIAGNOSTIC_CHILD_LIMIT: usize = 2 * 1024 * 1024;
pub(crate) const REPAIR_ARRAYS: [&str; 4] = ["eligible", "ineligible", "applied", "skipped"];
// The 15 KiB compact target, repair metadata, and CLI envelope fit in this reserve.
const COMPACT_BODY_RESERVE: usize = 128 * 1024;
// repair_row emits six fixed keys, a signed 64-bit ID, two booleans, and fixed
// ASCII enums (no escaped text). 256 bytes covers the largest row and its comma.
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

/// Move the bounded compatibility receipt outside ordinary compact projection.
/// Only the repair constructor and the preflight failure constructor supply it.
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

fn json_fits_compact_budget(value: &Value) -> bool {
    struct ByteCount(usize);
    impl std::io::Write for ByteCount {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, value).is_ok() && count.0 <= COMPACT_DIAGNOSTIC_BUDGET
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
        "note",
    ] {
        if let Some(text) = obj
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 240)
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

/// Compact ordinary diagnostics while preserving a bounded `release_advisory`
/// summary (including refusal `reason`, e.g. `update_signature_missing`) and
/// bounded `origin_delivery` / `origin_policy` summaries when budget remains.
pub fn compact_diagnostics_with_release_advisory(report: &mut Value) {
    let saved_full = compact_release_advisory_summary(&report["release_advisory"], false);
    let saved_min = compact_release_advisory_summary(&report["release_advisory"], true);
    let saved_delivery = report
        .get("origin_delivery")
        .and_then(health::sanitize_origin_delivery);
    let saved_origin_policy = report
        .get("origin_policy")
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
    if let Some(delivery) = saved_delivery {
        report["origin_delivery"] = delivery;
        if !json_fits_compact_budget(report)
            && let Some(obj) = report.as_object_mut()
        {
            obj.remove("origin_delivery");
        }
    }
    if let Some(policy) = saved_origin_policy {
        report["origin_policy"] = policy;
        if !json_fits_compact_budget(report)
            && let Some(obj) = report.as_object_mut()
        {
            obj.remove("origin_policy");
        }
    }
}

/// Compact ordinary diagnostics without shortening the legacy repair receipt.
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
    // The frozen preview has one result slot per eligible row, even when
    // runtime preflight fails. Reserve all those slots before invoking it.
    let oversized =
        repair && eligible.saturating_mul(2).saturating_add(ineligible) > REPAIR_ROW_BUDGET;
    preview["preview"] = json!("complete");
    preview["execution"] = json!(if !repair {
        "not_requested"
    } else if eligible == 0 && !oversized {
        "not_needed"
    } else {
        "not_started"
    });
    preview["details_truncated"] = json!(oversized);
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
    for key in REPAIR_ARRAYS {
        for row in preview[key].as_array_mut().into_iter().flatten() {
            *row = repair_row(row);
        }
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

/// Purely local origin-fallback policy inspection (zero network calls, zero raw URLs).
/// Disabled mirror or active alternate preference never fails doctor; only an invalid
/// or mismatched companion produces an actionable error finding.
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
                "note": "Companion .origins.toml is invalid or does not match config.toml; inspect `agmi config check` and repair or remove it with `agmi config apply --origins`.",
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
            if report["intervention"]["unattended"] == true {
                report["intervention"]["unattended"] = json!(false);
                report["intervention"]["status"] = json!("operator_required");
                report["intervention"]["reason"] = json!("origin_policy_invalid");
                report["intervention"]["next_action"] = json!("repair_config");
                report["operator_action_required"] = json!(true);
            }
            let fix_step = json!({
                "kind": "instruction",
                "disposition": "inspect",
                "authorization_required": false,
                "message": "Repair or remove the invalid .origins.toml companion with `agmi config apply --origins --expected-revision <file_revision> --expected-origins-revision <origins_file_revision>`."
            });
            if let Some(actions) = report["next_actions"].as_array_mut() {
                if !actions.contains(&fix_step) {
                    actions.push(fix_step);
                }
            } else {
                report["next_actions"] = json!([fix_step]);
            }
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
                    "note": "Multiple origins are trusted in config.toml but the .origins.toml companion is missing (possible incomplete backup/restore); failover is disabled and primary-only operation is active.",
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
                        "Saved .origins.toml policy revision differs from the running controller's loaded policy revision; wait for the next reload cycle or inspect controller status."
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
                    "Saved primary-only origin policy differs from the running controller's loaded policy revision; wait for the next reload cycle or inspect controller status."
                } else if shipped_minepoa && !loaded.configured {
                    "Only the canonical origin is authorized; enable official mirror failover with `agmi config apply --minepoa-mirror enable --expected-revision <file_revision> --expected-origins-revision missing`."
                } else if loaded.configured {
                    "Companion .origins.toml is present with zero fallback origins; primary-only operation is active."
                } else {
                    "Only the canonical origin is authorized; primary-only operation is active."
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
}

/// No network/model calls. Repair may restore a previously running managed service;
/// that service resumes its existing participation policy, not a doctor replay.
pub fn check(path: &Path, repair: bool) -> Value {
    let repairs = match store::doctor_repairs(path, None) {
        Ok(preview) => finish_repairs(preview, repair, |preview| {
            lifecycle::with_repair_runtime(path, || {
                let mut report = json!({});
                report["repairs"] = store::doctor_repairs(path, Some(preview))?;
                Ok(report)
            })
        }),
        Err(error) => failed_repairs(recovery_code(&error), repair),
    };
    // Refresh after repair/restoration. A changed or invalid configuration is not
    // silently diagnosed using the old account's state.
    let mut prelaunch_storms = Vec::new();
    let mut loaded_config: Option<Config> = None;
    let mut report = match Config::load_metadata(path) {
        Ok(current) => {
            if let Ok(Some(store)) = store::Store::read_only(&current)
                && let Ok(storms) = store.prelaunch_storms()
            {
                prelaunch_storms = storms;
            }
            let checked = health::check(path, &current, health::Options::default())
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
    }
    if !prelaunch_storms.is_empty() {
        report["prelaunch_storms"] = Value::Array(prelaunch_storms);
    }
    if let Some(linger) = check_systemd_linger() {
        report["linger"] = linger;
    }
    if let Some(autostart) = check_systemd_autostart() {
        report["service_autostart"] = autostart;
    }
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

fn check_systemd_linger() -> Option<Value> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        use std::time::Duration;

        let uid = crate::os::account::euid();
        let mut cmd = Command::new("loginctl");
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
    Some((active == Some("active"), state))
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
    let timer_state = timer_parsed.filter(|(active, _)| *active).map(|(_, s)| s);
    let timer_not_enabled = timer_state.is_some_and(|s| s != "enabled");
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
    if let Some(t_state) = timer_state.filter(|s| *s != "enabled") {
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
        format!("{} (run `agmi service enable`)", problems.join("; "))
    };
    let mut out = json!({
        "checked": true,
        "enabled": enabled,
        "unit_file_state": state.unwrap_or("unavailable"),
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

        let show_unit = |unit: &str| -> Option<String> {
            let mut cmd = Command::new("systemctl");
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

        // 1. Normal fast command.
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf 'yes\\n'"]);
        let out = capture_command_stdout_bounded(ok_cmd, Duration::from_secs(2), 1024).unwrap();
        assert_eq!(out, b"yes\n");

        // 2. Output larger than capture cap is truncated cleanly without blocking.
        let mut big_cmd = Command::new("sh");
        big_cmd.args(["-c", "head -c 65536 /dev/zero | tr '\\0' 'A'"]);
        let big = capture_command_stdout_bounded(big_cmd, Duration::from_secs(2), 1024).unwrap();
        assert_eq!(big.len(), 1024);
        assert!(big.iter().all(|&b| b == b'A'));

        // 3. Inherited idle stdout pipe held open by a grandchild after parent exits must
        //    return None cleanly right at the deadline without hanging or leaking a reader thread.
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
        // 4. Continuous infinite stdout producer must still respect the deadline even after
        //    the capture buffer is full (inner read loop must be time-bounded).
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
                .contains("agmi service enable")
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

        // Active timer with linked UnitFileState or dangling .wants/ symlinks marks autostart disabled.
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
            // Stopped controller still surfaces active unenabled timer and dangling .wants/ links.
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
            // Missing controller UnitFileState still surfaces active timer and dangling links.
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
            // Inactive masked controller + active linked timer requires unmask before enable.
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
}
