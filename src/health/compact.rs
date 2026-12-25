use super::LANES;
use serde_json::{Value, json};

const TOP_FIELDS: &str = "healthy,checked_at,sampled_at,issues,warnings,attention_required,initialized,paused,reload_blocked,controller_stopped,hosted_identity_verified,heartbeat_age_seconds,observation_age_seconds,heartbeat_recent,observing,preparing,pending_age_seconds,epoch_observed_age_seconds,admission_blocked,unresolved_model_attempts,oldest_unresolved_operation,oldest_unresolved_since,oldest_unresolved_age_seconds,affected_capabilities,progress_age_seconds,last_safety_observation_at,process_identity,evidence,notifications,mutations,expect_participation,state_free_mib,operational_now,operator_action_required,severity,repair_requested,repair_outcome,next_before,reads_truncated";
const FINDING: &str = "status,state,reason,reasons,observed_at,age_seconds,progress,next_action,next_at,unattended,unattended_reason,evidence_fresh,observation_fresh,requires_fresh_eligibility,ready,owner,run_mode,mode,process_identity,last_http_status,last_http_status_observed_at,last_success_at,last_failure_at,failure_category,retry_at,server_floor_at,local_retry_at,retained_floor_at,unattributed_shared_floor_at,blocker_ids,required_release,release_scope,release_truncated,bound_missing,bound_read_status,bound_read_category,resolution,retry_floor,evidence,valid_until,count,bound_count,unbound_count,required_for_participation,completeness,locally_judgeable,observed_opportunities,eligible_candidates,assessment_reason";
const ADMISSION: &str = "state,allowed,reason,structural_blocker,scope,own_count,own_limit,own_remaining,account_unresolved,required_release,blocker_ids,blocker_ids_truncated,not_before,restriction_basis,request_restriction_at,retained_uncertainty_nonblocking,linked_answer_retry_enabled,linked_answer_retry_mode,historical_eligible_count,capacity_exempt_count,unresolved_count";
const OBSERVATION_FIELDS: &str = "status,owner,purpose,operation_id,binding_revision,not_before,floor_kind,http_status,scope,historical_cadence_qualified,cadence_seconds,binding_age_seconds,consecutive_404";
const UNCERTAINTY_SUMMARY_FIELDS: &str = "unresolved_effects,unresolved_model_attempts,awaiting_checkpoint_finality,active_awaiting_checkpoint,settlement_window_closed,total_tracked";
const OPERATIONAL_DISPOSITION_FIELDS: &str =
    "scope,in_flight,blocker,auto_wait,retained_risk,unassessed,total";
const AUTHORIZATION_FIELDS: &str = "required,source,confirmed,dry_run,applies_to";
const SECTION_FIELDS: &str = "status,issues,evidence,evidence_fresh,attention_required,unresolved_effects,historical_eligible_answers,capacity_exempt_answers,unresolved_model_attempts,background_remote_work,retained_uncertainty_nonblocking_lanes,other_unresolved_scope,state_filesystem,epoch,answered,source,version,commit,target,dirty,build_profile,build_timestamp,observed_at,last_verified_at,rejection,legacy_failure,answer,judge,mine,pending,required,format,reason,direct_network_requests,direct_model_calls,unknown_submissions_replayed,model_attempts_abandoned,configuration_changed,pause_state_changed,identity_verified,read_deadlines_reset,restored_runtime_may_participate";
const POLICY_SECTION_FIELDS: &str = "read_http_seconds,http_seconds,model_seconds,poll_seconds,retry_seconds,backoff_max_seconds,jitter_seconds,observation_max_age_seconds,each_epoch,max_attempts_per_work,max_uncertain_replacements_per_work,while_blocked,retry_uncertain,mode,max_unresolved_operations,uncertainty_grace_seconds,retry_uncertain_answers,uncertain_answer_retry_seconds,max_answer_attempts_per_epoch,max_historical_unknown_answers,historical_unknown_answer_capacity,interval_seconds,discovery_retry_seconds,discovery_backoff_max_seconds";
const OBS_KEYS: [&str; 3] = [
    "next_observation",
    "missing_observation",
    "required_missing_observation",
];
const REPAIR_BUCKETS: [&str; 4] = ["eligible", "ineligible", "applied", "skipped"];

const COMPACT_LIMIT: usize = 15 * 1024;

fn json_byte_len(value: &Value) -> usize {
    crate::net::traffic::json_serialized_len(value).unwrap_or(usize::MAX)
}

fn within_budget(value: &Value) -> bool {
    json_byte_len(value) <= COMPACT_LIMIT
}

fn push_omitted_unique(omitted: &mut Vec<&'static str>, section: &'static str) {
    if !omitted.contains(&section) {
        omitted.push(section);
    }
}

fn presentation_value(truncated: bool, omitted: &[&str], resource_details_omitted: bool) -> Value {
    json!({
        "truncated": truncated,
        "omitted_sections": omitted,
        "scope": "allowlisted_summary_not_admission_evidence",
        "resource_details_omitted": resource_details_omitted
    })
}

fn fits_with_presentation(
    value: &Value,
    truncated: bool,
    omitted: &[&str],
    resource_details_omitted: bool,
) -> bool {
    let base = json_byte_len(value);
    if base > COMPACT_LIMIT {
        return false;
    }
    let pres = presentation_value(truncated, omitted, resource_details_omitted);
    base.saturating_add(16).saturating_add(json_byte_len(&pres)) <= COMPACT_LIMIT
}

fn minimal_participation(source: &Value, current: &Value) -> Option<Value> {
    let enabled = current["participation"]["linked_answer_retry_enabled"]
        .as_bool()
        .or_else(|| source["participation"]["linked_answer_retry_enabled"].as_bool())
        .or_else(|| {
            current["participation"]["lanes"]["answer"]["linked_answer_retry_enabled"].as_bool()
        })
        .or_else(|| {
            source["participation"]["lanes"]["answer"]["linked_answer_retry_enabled"].as_bool()
        });
    let mode = current["participation"]["linked_answer_retry_mode"]
        .as_str()
        .or_else(|| source["participation"]["linked_answer_retry_mode"].as_str())
        .or_else(|| {
            current["participation"]["lanes"]["answer"]["linked_answer_retry_mode"].as_str()
        })
        .or_else(|| source["participation"]["lanes"]["answer"]["linked_answer_retry_mode"].as_str())
        .filter(|m| matches!(*m, "automatic" | "manual_grant_required" | "disabled"));
    let mut part = serde_json::Map::new();
    if let Some(enabled) = enabled {
        part.insert("linked_answer_retry_enabled".to_owned(), json!(enabled));
    }
    if let Some(mode) = mode {
        part.insert("linked_answer_retry_mode".to_owned(), json!(mode));
    }
    let mut lanes = serde_json::Map::new();
    for lane in LANES {
        let src_lane = current["participation"]["lanes"]
            .get(lane)
            .or_else(|| source["participation"]["lanes"].get(lane));
        if let Some(blocker) = src_lane.and_then(|v| v.get("pre_intent_blocker")) {
            let mut lane_obj = serde_json::Map::new();
            lane_obj.insert(
                "pre_intent_blocker".to_owned(),
                if blocker.is_null() {
                    Value::Null
                } else {
                    let mut dummy = false;
                    fields(blocker, "reason,not_before", &mut dummy)
                },
            );
            lanes.insert(lane.to_owned(), Value::Object(lane_obj));
        }
    }
    if !lanes.is_empty() {
        part.insert("lanes".to_owned(), Value::Object(lanes));
    }
    (!part.is_empty()).then_some(Value::Object(part))
}

fn truncate_str(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn fields(value: &Value, names: &str, truncated: &mut bool) -> Value {
    let mut out = serde_json::Map::new();
    let mut trunc_flag = None;
    for name in names.split(',') {
        if matches!(name, "release_truncated" | "blocker_ids_truncated") && trunc_flag.is_none() {
            trunc_flag = Some(name);
        }
        let Some(v) = value.get(name) else { continue };
        let projected = match v {
            Value::String(text) if text.len() > 160 => {
                *truncated = true;
                if matches!(
                    name,
                    "message" | "instruction" | "note" | "recovery_prerequisite"
                ) {
                    json!(SAFE_INSPECTION)
                } else {
                    json!(format!("{}…", truncate_str(text, 160)))
                }
            }
            Value::Array(rows) => {
                let max = if name == "issues" { 48 } else { 8 };
                if rows.len() > max {
                    *truncated = true;
                }
                Value::Array(
                    rows.iter()
                        .take(max)
                        .filter_map(|row| {
                            if row.is_object() || row.is_array() {
                                *truncated = true;
                                None
                            } else if row.as_str().is_some_and(|t| t.len() > 160) {
                                *truncated = true;
                                Some(json!("presentation_value_truncated"))
                            } else {
                                Some(row.clone())
                            }
                        })
                        .collect(),
                )
            }
            Value::Object(_) => continue,
            _ => v.clone(),
        };
        out.insert(name.to_owned(), projected);
    }
    if let Some(flag) = trunc_flag
        && matches!(
            (value["blocker_ids"].as_array(), out.get("blocker_ids").and_then(Value::as_array)),
            (Some(orig), Some(compact)) if orig.len() > compact.len()
        )
    {
        out.insert(flag.to_owned(), Value::Bool(true));
    }
    Value::Object(out)
}

fn observation(out: &mut Value, source: &Value, truncated: &mut bool) {
    for key in OBS_KEYS {
        if let Some(v) = source.get(key).filter(|v| v.is_object()) {
            out[key] = fields(v, OBSERVATION_FIELDS, truncated);
        }
    }
}

fn scoped_work(out: &mut Value, source: &Value, truncated: &mut bool) {
    observation(out, source, truncated);
    for key in ["same_assignment_unknown", "lint_operation_id"] {
        if let Some(value) = source.get(key).filter(|v| v.is_boolean() || v.is_i64()) {
            out[key] = value.clone();
        }
    }
    if let Some(tags) = source["lint"].as_array() {
        out["lint"] = Value::Array(
            tags.iter()
                .filter(|tag| {
                    matches!(
                        tag.as_str(),
                        Some(
                            "one_word_sentence_triplet"
                                | "crammed_all_words_single_sentence"
                                | "high_history_overlap"
                        )
                    )
                })
                .take(3)
                .cloned()
                .collect(),
        );
    }
    if source["retry_lineage"].is_object() {
        out["retry_lineage"] = fields(
            &source["retry_lineage"],
            "prior_operation_id,prior_state,operation_id,state,reason",
            truncated,
        );
    }
    if out.get("model").is_none() && source["model"].is_object() {
        out["model"] = fields(
            &source["model"],
            "scope,state,operation_id,corrupt_completion",
            truncated,
        );
    }
    if out.get("answerloop").is_none() && source["answerloop"]["corrupt_plan"] == true {
        out["answerloop"] = fields(
            &source["answerloop"],
            "operation_id,epoch,corrupt_plan",
            truncated,
        );
    }
    for (key, cols) in [
        (
            "intent",
            "configuration,requested_mode,effective_mode,paused,lane_paused,global_paused,reason",
        ),
        (
            "continuation",
            "state,condition,reason,target,not_before,operation_id",
        ),
        (
            "automatic_step",
            "action,state,condition,reason,target,not_before,operation_id,evidence",
        ),
    ] {
        if let Some(v) = source.get(key) {
            out[key] = if v.is_object() {
                fields(v, cols, truncated)
            } else {
                Value::Null
            };
        }
    }
    if let Some(items) = source["findings"]["items"].as_array() {
        let cut = items.len() > 4;
        *truncated |= cut;
        let projected: Vec<Value> = items
            .iter()
            .take(4)
            .map(|item| {
                fields(
                    item,
                    "target,state,reason,dependency,binding_revision,http_status,observed_at,not_before,valid_until,operation_id,count",
                    truncated,
                )
            })
            .collect();
        out["findings"] = json!({"items": projected, "truncated": cut});
    }
    let mut assessment = fields(
        &source["assessment"],
        "observed_at,valid_until,completeness,observed_opportunities,eligible_candidates,locally_judgeable,locally_eligible,exclusion_reason,assessment_reason,capped_work_proven",
        truncated,
    );
    if source["assessment"]["exclusions"].is_object() {
        assessment["exclusions"] = fields(
            &source["assessment"]["exclusions"],
            "already_attempted,already_settled,configured_exclusion,model_budget_exhausted,model_retry_cooldown,assignment_read_backoff,assignment_resource_restricted,model_uncertain_retry_disabled,model_uncertain_replacement_exhausted,model_preparation_reserved,observation_stale",
            truncated,
        );
    }
    out["assessment"] = assessment;
    if out.get("admission").is_none() {
        out["admission"] = fields(
            &source["admission"],
            "state,allowed,reason,scope,not_before",
            truncated,
        );
    }
}

fn admission(value: &Value, truncated: &mut bool) -> Value {
    let mut out = fields(value, ADMISSION, truncated);
    if let Some(blocker) = value.get("pre_intent_blocker") {
        out["pre_intent_blocker"] = if blocker.is_null() {
            Value::Null
        } else {
            fields(blocker, "reason,not_before", truncated)
        };
    }
    out
}

const SAFE_INSPECTION: &str = "Inspect --verbose before acting. Do not replay writes.";

fn verbose_command() -> Value {
    json!({"kind":"instruction","disposition":"inspect","authorization_required":false,"message":SAFE_INSPECTION})
}

fn actions(value: &Value, truncated: &mut bool) -> Value {
    let Some(rows) = value.as_array() else {
        return json!([]);
    };
    if rows.iter().any(|row| {
        row["message"].as_str().is_some_and(|s| s.len() > 160)
            || (row["kind"] == "command"
                && !row["argv"].as_array().is_some_and(|args| {
                    (1..=8).contains(&args.len())
                        && args
                            .iter()
                            .all(|a| a.as_str().is_some_and(|s| s.len() <= 160))
                }))
    }) {
        *truncated = true;
        return json!([verbose_command()]);
    }
    let is_auth = |r: &Value| r["kind"] == "command" && r["authorization_required"] == true;
    let is_qual = |r: &Value| r["kind"] == "instruction" && r["authorization_required"] != true;
    let mut selected = Vec::new();
    let mut idx = 0;
    while idx < rows.len() {
        let len = if idx + 1 < rows.len()
            && ((is_auth(&rows[idx]) && is_qual(&rows[idx + 1]))
                || (is_qual(&rows[idx]) && is_auth(&rows[idx + 1])))
        {
            2
        } else {
            1
        };
        if selected.len() + len <= 4 {
            selected.extend(&rows[idx..idx + len]);
        } else {
            *truncated = true;
        }
        idx += len;
    }
    json!(
        selected
            .into_iter()
            .map(|row| {
                let mut act = fields(
                    row,
                    "kind,disposition,authorization_required,message,until,clock,evidence",
                    truncated,
                );
                if row["kind"] == "command" {
                    act["argv"] = row["argv"].clone();
                }
                act
            })
            .collect::<Vec<_>>()
    )
}

fn bound_value(value: &mut Value) -> bool {
    match value {
        Value::String(text) if text.len() > 64 => {
            let end = truncate_str(text, 64).len();
            text.truncate(end);
            false
        }
        Value::Object(obj)
            if obj
                .get("kind")
                .is_some_and(|v| v == "command" || v == "instruction") =>
        {
            *value = verbose_command();
            false
        }
        Value::Array(rows) => {
            let has_auth = rows
                .iter()
                .any(|r| r.get("authorization_required") == Some(&Value::Bool(true)));
            let shortened = if has_auth && rows.len() > 2 {
                *rows = vec![verbose_command()];
                true
            } else if rows.len() > 2 {
                rows.truncate(2);
                true
            } else {
                false
            };
            rows.iter_mut().for_each(|r| {
                bound_value(r);
            });
            shortened
        }
        Value::Object(obj) => {
            let mut shortened = false;
            for (k, child) in obj.iter_mut() {
                if matches!(
                    k.as_str(),
                    "operator_decision"
                        | "writer_authority"
                        | "origin_policy"
                        | "ineligible_summary"
                        | "evidence_limit"
                        | "request_activity"
                        | "issues"
                        | "lint"
                        | "corrupt_snapshots"
                        | "dangling_wants_links"
                ) {
                    continue;
                }
                if matches!(k.as_str(), "message" | "instruction" | "note")
                    && child.as_str().is_some_and(|s| s.len() > 64)
                {
                    *child = json!(SAFE_INSPECTION);
                } else if k != "truncated" && k != "details_truncated" && bound_value(child) {
                    shortened = true;
                }
            }
            if shortened {
                for flag in ["truncated", "details_truncated"] {
                    if obj.get(flag).is_some_and(Value::is_boolean) {
                        obj.insert(flag.into(), json!(true));
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn minimal_effective_capabilities(source: &Value, current: &Value) -> Option<Value> {
    let policy = source
        .get("effective_capabilities")
        .unwrap_or(&source["effective_runtime"]["policy"]["capabilities"]);
    let mut caps = serde_json::Map::new();
    for lane in LANES {
        let mode = current["effective_capabilities"][lane]["mode"]
            .as_str()
            .or_else(|| policy[lane]["mode"].as_str())
            .or_else(|| source["components"][lane]["mode"].as_str())
            .filter(|m| !m.is_empty() && m.len() <= 32);
        if let Some(mode) = mode {
            caps.insert(lane.to_owned(), json!({"mode": mode}));
        }
    }
    (!caps.is_empty()).then_some(Value::Object(caps))
}

fn minimal_component_entry(source_entry: &Value, include_mode: bool) -> Option<Value> {
    let obj = source_entry.as_object()?;
    let mut out = serde_json::Map::new();
    let state = obj
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 32);
    if let Some(state) = state {
        out.insert("state".to_owned(), json!(state));
    }
    if include_mode
        && let Some(mode) = obj
            .get("mode")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty() && m.len() <= 32)
    {
        out.insert("mode".to_owned(), json!(mode));
    }
    if state.is_some_and(|s| !matches!(s, "ok" | "disabled"))
        && let Some(reasons) = obj.get("reasons").and_then(Value::as_array)
    {
        let short_reasons: Vec<Value> = reasons
            .iter()
            .filter_map(Value::as_str)
            .take(2)
            .map(|r| json!(truncate_str(r, 64)))
            .collect();
        if !short_reasons.is_empty() {
            out.insert("reasons".to_owned(), Value::Array(short_reasons));
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

pub(crate) fn minimal_hosted_identity(source: &Value) -> Option<Value> {
    let hi = source.get("hosted_identity")?.as_object()?;
    let mut out = serde_json::Map::new();
    if let Some(status) = hi
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 32)
    {
        out.insert("status".to_owned(), json!(status));
    }
    if let Some(rej) = hi
        .get("rejection")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 64)
    {
        out.insert("rejection".to_owned(), json!(rej));
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

fn identity_evidence(id: &Value, out: &mut Value) {
    for key in [
        "read_availability",
        "credential_validity",
        "credential_check_policy",
    ] {
        if let Some(text) = id[key].as_str().filter(|s| !s.is_empty() && s.len() <= 32) {
            out[key] = json!(text);
        }
    }
    for key in [
        "observed_at",
        "age_seconds",
        "credential_checked_at",
        "credential_age_seconds",
    ] {
        if let Some(value) = id.get(key).filter(|v| v.is_null() || v.is_u64()) {
            out[key] = value.clone();
        }
    }
}

pub(super) fn minimal_api_identity(id: &Value) -> Option<Value> {
    let state = id["state"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 32)?;
    let mut out = json!({"state":state});
    identity_evidence(id, &mut out);
    if let Some(reasons) = id["reasons"].as_array() {
        let kept: Vec<Value> = reasons
            .iter()
            .filter_map(Value::as_str)
            .filter(|r| !r.is_empty() && r.len() <= 48)
            .take(2)
            .map(|r| json!(r))
            .collect();
        if !kept.is_empty() {
            out["reasons"] = Value::Array(kept);
        }
    }
    Some(out)
}

fn minimal_api_identity_and_lanes(
    source: &Value,
    current: &Value,
) -> (Option<Value>, Option<Value>) {
    let api_src = source.get("components").and_then(|c| c.get("api"));
    let api_cur = current.get("components").and_then(|c| c.get("api"));
    let identity = api_src
        .and_then(|a| a.get("identity"))
        .or_else(|| api_cur.and_then(|a| a.get("identity")))
        .and_then(minimal_api_identity);
    let lanes_src = api_src
        .and_then(|a| a.get("lanes"))
        .or_else(|| api_cur.and_then(|a| a.get("lanes")));
    let lanes = lanes_src.and_then(Value::as_object).and_then(|map| {
        let mut out = serde_json::Map::new();
        for lane in LANES {
            if let Some(state) = map
                .get(lane)
                .and_then(|v| v.get("state"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 32)
            {
                out.insert(lane.to_owned(), json!({ "state": state }));
            }
        }
        (!out.is_empty()).then_some(Value::Object(out))
    });
    (identity, lanes)
}

fn minimal_components(source: &Value, current: &Value, background: Value) -> Value {
    let mut comps = serde_json::Map::new();
    if let Some(ctrl) = minimal_component_entry(&source["components"]["controller"], false)
        .or_else(|| minimal_component_entry(&current["components"]["controller"], false))
    {
        comps.insert("controller".to_owned(), ctrl);
    }
    for lane in LANES {
        if let Some(entry) = minimal_component_entry(&source["components"][lane], true)
            .or_else(|| minimal_component_entry(&current["components"][lane], true))
        {
            comps.insert(lane.to_owned(), entry);
        }
    }
    if let Some(db) = minimal_component_entry(&source["components"]["database"], false)
        .or_else(|| minimal_component_entry(&current["components"]["database"], false))
    {
        comps.insert("database".to_owned(), db);
    }
    let mut api = serde_json::Map::new();
    if let Some(state) = source["components"]["api"]["state"]
        .as_str()
        .or_else(|| current["components"]["api"]["state"].as_str())
        .filter(|s| !s.is_empty() && s.len() <= 32)
    {
        api.insert("state".to_owned(), json!(state));
    }
    let (api_id, api_lanes) = minimal_api_identity_and_lanes(source, current);
    if let Some(id) = api_id {
        api.insert("identity".to_owned(), id);
    }
    if let Some(lanes) = api_lanes {
        api.insert("lanes".to_owned(), lanes);
    }
    if let Some(truncated) = source["components"]["api"]["resources_truncated"]
        .as_bool()
        .or_else(|| current["components"]["api"]["resources_truncated"].as_bool())
    {
        api.insert("resources_truncated".to_owned(), json!(truncated));
    }
    api.insert("background_resources".to_owned(), background);
    api.insert("details_omitted".to_owned(), json!(true));
    comps.insert("api".to_owned(), Value::Object(api));
    Value::Object(comps)
}

pub(super) fn finish_summary(summary: &mut Value, next_actions: &Value) {
    let mut truncated = false;
    summary["next_actions"] = actions(next_actions, &mut truncated);
    if truncated {
        summary["presentation"] = presentation_value(true, &["verbose_actions"], false);
    }
    if !within_budget(summary) {
        summary["next_actions"] = json!([verbose_command()]);
        summary["presentation"] = presentation_value(true, &["verbose_actions"], false);
        for name in ["origin_delivery_windows", "answerloop", "origin_delivery"] {
            if within_budget(summary) {
                break;
            }
            if summary
                .as_object_mut()
                .expect("summary")
                .remove(name)
                .is_some()
            {
                summary["presentation"]["omitted_sections"]
                    .as_array_mut()
                    .expect("omissions")
                    .push(json!(name));
            }
        }
    }
}

pub fn compact_diagnostics(data: &mut Value) {
    if data.get("operator_action_required").is_none() {
        super::operational_summary(data);
    }
    let source = &*data;
    let mut truncated = false;
    let mut out = fields(source, TOP_FIELDS, &mut truncated);
    if let Some(count) = source["issue_count"]
        .as_u64()
        .or_else(|| source["issues"].as_array().map(|a| a.len() as u64))
    {
        out["issue_count"] = json!(count);
    }
    if let Some(owner) = source["supervision"]
        .as_str()
        .filter(|s| matches!(*s, "caller_managed" | "systemd_user"))
    {
        out["supervision"] = json!(owner);
    }
    if let Some(n) = source["prelaunch_corrupt_evidence_count"].as_u64() {
        out["prelaunch_corrupt_evidence_count"] = json!(n);
    }
    if let Some(rows) = source["corrupt_snapshots"].as_array() {
        out["corrupt_snapshots"] = Value::Array(
            rows.iter()
                .filter(|r| {
                    matches!(
                        r.as_str(),
                        Some(
                            "origin_delivery"
                                | "origin_delivery_windows"
                                | "request_activity"
                                | "read_schedule"
                        )
                    )
                })
                .take(4)
                .cloned()
                .collect(),
        );
    }
    if source["origin_policy"]["status"] == "invalid" {
        out["origin_policy"] = fields(
            &source["origin_policy"],
            "status,reason,field,configured,enabled,actionable_error,shipped_minepoa,runtime_application,note",
            &mut truncated,
        );
    }
    if let Some(root_actions) = source.get("next_actions") {
        out["next_actions"] = actions(root_actions, &mut truncated);
    }
    for name in [
        "operational",
        "risk",
        "historical_uncertainty",
        "assessment_scope",
        "current_epoch",
        "last_reported_build",
        "hosted_identity",
        "desired_capabilities",
        "migration",
        "effects",
    ] {
        if source.get(name).is_some() {
            out[name] = fields(&source[name], SECTION_FIELDS, &mut truncated);
            if name == "risk" && source["risk"]["uncertainty_summary"].is_object() {
                out["risk"]["uncertainty_summary"] = fields(
                    &source["risk"]["uncertainty_summary"],
                    UNCERTAINTY_SUMMARY_FIELDS,
                    &mut truncated,
                );
            }
            if name == "risk" && source["risk"]["operational_disposition"].is_object() {
                out["risk"]["operational_disposition"] = fields(
                    &source["risk"]["operational_disposition"],
                    OPERATIONAL_DISPOSITION_FIELDS,
                    &mut truncated,
                );
            }
        }
    }
    for (name, cols) in [
        ("uncertainty_summary", UNCERTAINTY_SUMMARY_FIELDS),
        ("operational_disposition", OPERATIONAL_DISPOSITION_FIELDS),
        ("authorization", AUTHORIZATION_FIELDS),
        ("operator_decision", "action,scope,reason,next_at"),
        ("writer_authority", "state,recovery_prerequisite"),
        ("pending_work_totals", "settlement_window_closed"),
        ("linger", "checked,enabled,note"),
        (
            "service_autostart",
            "checked,enabled,status,unit_file_state,timer_unit_file_state,timer_active,dangling_wants_links,note",
        ),
        (
            "credential_custody",
            "status,private_file_verified,active_native_harnesses,note",
        ),
    ] {
        if source[name].is_object() {
            out[name] = fields(&source[name], cols, &mut truncated);
        }
    }
    if let Some(storms) = source["prelaunch_storms"]
        .as_array()
        .filter(|r| !r.is_empty())
    {
        if storms.len() > 10 {
            truncated = true;
        }
        out["prelaunch_storms"] = Value::Array(
            storms
                .iter()
                .take(10)
                .map(|r| {
                    fields(
                        r,
                        "kind,reason,attempts,first_at,last_at,window_seconds",
                        &mut truncated,
                    )
                })
                .collect(),
        );
    }
    for name in [
        "pending_work",
        "captured_work",
        "reads",
        "request_restrictions",
    ] {
        if let Some(v) = source.get(name) {
            let total = if name == "pending_work" {
                source["pending_work_totals"]["total"].as_u64()
            } else {
                None
            };
            out[format!("{name}_count")] =
                json!(total.or_else(|| v.as_array().map(|a| a.len() as u64)));
        }
    }
    for (name, cols) in [
        (
            "process_observation",
            "state,reason,inspected_at,pid,start_ticks,image_relation,evidence_scope",
        ),
        (
            "selected_image",
            "ownership,state,reason,inspected_at,release,digest",
        ),
        (
            "release_advisory",
            "availability,freshness,checked_at,latest_version,reason,storage,adoption_required,retry_not_before,next_due_at,owner,selected_running_relation,installability,next_action",
        ),
        (
            "thresholds",
            "stale_seconds,answer_grace_seconds,cycle_floor_seconds,timing_source,min_free_mib,warn_free_mib",
        ),
        (
            "participation",
            "unresolved_count,risk_admissions,allowed,reason,scope,linked_answer_retry_enabled,linked_answer_retry_mode",
        ),
    ] {
        out[name] = fields(&source[name], cols, &mut truncated);
    }
    for name in ["background", "last_good", "next_action"] {
        if source["release_advisory"][name].is_object() {
            out["release_advisory"][name] = fields(
                &source["release_advisory"][name],
                "enabled,reason,availability,checked_at,latest_version,kind,instruction,argv,authorization_required",
                &mut truncated,
            );
        }
    }
    out["intervention"] = fields(&source["intervention"], FINDING, &mut truncated);
    observation(
        &mut out["intervention"],
        &source["intervention"],
        &mut truncated,
    );
    for name in ["controller", "lanes"] {
        out["intervention"][name] = fields(
            &source["intervention"][name],
            "ready,reason,status,state,owner,run_mode,next_action,next_at,observed_at,evidence_fresh,process_identity,answer,judge,mine",
            &mut truncated,
        );
    }
    out["observations"] = if source["observations"].is_null() {
        Value::Null
    } else {
        json!({})
    };
    let policy = source
        .get("effective_capabilities")
        .unwrap_or(&source["effective_runtime"]["policy"]["capabilities"]);
    for lane in LANES {
        if let Some(obs) = source["observations"].get(lane) {
            out["observations"][lane] = if obs.is_null() {
                Value::Null
            } else {
                fields(
                    obs,
                    "observed_at,first_observed_at,epoch,answered",
                    &mut truncated,
                )
            };
        }
        out["work"][lane] = fields(
            &source["work"][lane],
            "phase,reason,next_action,next_at,progress,operation_epoch,completion_valid_until,binding_revision,queue_oldest_pending_at,last_progress_at",
            &mut truncated,
        );
        for name in [
            "intervention",
            "operational",
            "refresh",
            "background_recovery",
        ] {
            out["work"][lane][name] = fields(&source["work"][lane][name], FINDING, &mut truncated);
            observation(
                &mut out["work"][lane][name],
                &source["work"][lane][name],
                &mut truncated,
            );
        }
        out["work"][lane]["model"] = fields(
            &source["work"][lane]["model"],
            "operation_id,corrupt_completion,failure_category,grade_failure,select_failure,current_route,current_runtime,budget_used,budget_limit,scope,unresolved_attempts,attempts,max_attempts,execution,state,pending_execution_deadline",
            &mut truncated,
        );
        if source["work"][lane]["answerloop"].is_object() {
            let mut al_compact = fields(
                &source["work"][lane]["answerloop"],
                "operation_id,operation_state,epoch,status,stop_reason,corrupt_plan,slots_executed,executed_slots,planned_slots,max_calls_per_run,pitch_count,max_sharpen_rounds,current_stage,current_slot_index,terminal_slot_stage,terminal_slot_outcome,winner_committed,winner_retained,has_incumbent,run_deadline_at,last_prelaunch_fault,linked_retry_operation_id,linked_retry_state,linked_retry_txid_present,linked_retry_payload_reused",
                &mut truncated,
            );
            if source["work"][lane]["answerloop"]["observability"].is_object() {
                let mut obs_compact = fields(
                    &source["work"][lane]["answerloop"]["observability"],
                    "usage_coverage,reported_calls,executed_calls,duration_seconds,max_slot_duration_seconds,output_tokens",
                    &mut truncated,
                );
                if let Some(hl) =
                    source["work"][lane]["answerloop"]["observability"]["highlights"].as_array()
                {
                    let bounded: Vec<Value> = hl
                        .iter()
                        .filter_map(Value::as_str)
                        .take(8)
                        .map(|s| json!(s))
                        .collect();
                    if hl.len() > bounded.len() {
                        truncated = true;
                    }
                    obs_compact["highlights"] = Value::Array(bounded);
                }
                al_compact["observability"] = obs_compact;
            }
            out["work"][lane]["answerloop"] = al_compact;
        }
        out["work"][lane]["retry"] = fields(
            &source["work"][lane]["retry"],
            "original_operation_id,policy_eligible,requires_fresh_eligibility,reason,next_at,eligible",
            &mut truncated,
        );
        out["work"][lane]["next_actions"] =
            actions(&source["work"][lane]["next_actions"], &mut truncated);
        out["work"][lane]["background_recovery"]["next_actions"] = actions(
            &source["work"][lane]["background_recovery"]["next_actions"],
            &mut truncated,
        );
        if source["work"][lane]["observation_schedule"].is_object() {
            out["work"][lane]["observation_schedule"] = fields(
                &source["work"][lane]["observation_schedule"],
                "state,reason,wake_at,evidence_until,evidence_expired,no_dispatch_authority,ordinary_at,next_ordinary_at,paired,historical_count,earliest_historical_recheck_at",
                &mut truncated,
            );
        }
        out["work"][lane]["admission"] =
            admission(&source["work"][lane]["admission"], &mut truncated);
        scoped_work(
            &mut out["work"][lane],
            &source["work"][lane],
            &mut truncated,
        );
        out["participation"]["lanes"][lane] =
            admission(&source["participation"]["lanes"][lane], &mut truncated);
        out["thresholds"]["lanes"][lane] = fields(
            &source["thresholds"]["lanes"][lane],
            "stale_seconds,work_seconds,model_seconds,read_http_seconds,write_http_seconds,model_attempt_limit,max_uncertain_replacements_per_work,timing_source",
            &mut truncated,
        );
        out["lane_participation"][lane] = fields(
            &source["lane_participation"][lane],
            "freshness,state,reason,epoch",
            &mut truncated,
        );
        out["lane_controls"][lane] = fields(
            &source["lane_controls"][lane],
            "paused,reason",
            &mut truncated,
        );
        out["lane_controls"][lane]["authoritative_closure"] = fields(
            &source["lane_controls"][lane]["authoritative_closure"],
            FINDING,
            &mut truncated,
        );
        out["components"][lane] = fields(&source["components"][lane], FINDING, &mut truncated);
        out["components"][lane]["admission"] = out["work"][lane]["admission"].clone();
        out["effective_capabilities"][lane] = fields(&policy[lane], "mode", &mut truncated);
        for section in ["timeouts", "schedule", "preparation", "participation"] {
            out["effective_capabilities"][lane][section] = fields(
                &policy[lane][section],
                POLICY_SECTION_FIELDS,
                &mut truncated,
            );
        }
        out["components"]["api"]["lanes"][lane] = fields(
            &source["components"]["api"]["lanes"][lane],
            FINDING,
            &mut truncated,
        );
    }
    for (name, cols) in [
        ("legacy_observation", "epoch,observed_at,basis"),
        (
            "effective_runtime",
            "revision,reload_blocked,observed_at,authority_epoch",
        ),
    ] {
        if let Some(value) = source.get(name) {
            out[name] = if value.is_object() {
                fields(value, cols, &mut truncated)
            } else {
                Value::Null
            };
        }
    }
    out["components"]["controller"] =
        fields(&source["components"]["controller"], FINDING, &mut truncated);
    if source["components"]["database"].is_object() {
        out["components"]["database"] = fields(
            &source["components"]["database"],
            "state,reasons",
            &mut truncated,
        );
    }
    if let Some(api_state) = source["components"]["api"]["state"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 32)
    {
        out["components"]["api"]["state"] = json!(api_state);
    }
    let identity = &source["components"]["api"]["identity"];
    let mut projected = fields(identity, FINDING, &mut truncated);
    identity_evidence(identity, &mut projected);
    out["components"]["api"]["identity"] = projected;
    if let Some(delivery) = super::extract_origin_delivery(source) {
        out["origin_delivery"] = delivery;
    }
    if let Some(windows) = super::extract_origin_delivery_windows(source) {
        out["origin_delivery_windows"] = windows;
    }
    if let Some(activity) = super::extract_request_activity_compact(source) {
        out["request_activity"] = activity;
    }
    let resources = source["components"]["api"]["resources"]
        .as_array()
        .filter(|rows| {
            !rows.is_empty() || source["components"]["api"]["resources_truncated"].is_boolean()
        });
    out["components"]["api"]["resources"] = json!([]);
    out["components"]["api"]["resources_count"] = json!(resources.map(Vec::len));
    out["components"]["api"]["resources_truncated"] =
        source["components"]["api"]["resources_truncated"].clone();
    let (mut bg_count, mut bg_degraded, mut bg_unknown) = (
        resources.map(|_| 0u64),
        resources.map(|_| 0u64),
        resources.map(|_| 0u64),
    );
    for row in resources.into_iter().flatten() {
        if row["dependency"] == "background_remote_work" {
            bg_count = Some(bg_count.unwrap_or(0) + 1);
            match row["health"]["state"].as_str() {
                Some("degraded") => bg_degraded = Some(bg_degraded.unwrap_or(0) + 1),
                Some("unknown") => bg_unknown = Some(bg_unknown.unwrap_or(0) + 1),
                _ => {}
            }
        }
    }
    out["components"]["api"]["background_resources"] =
        json!({"count": bg_count, "degraded": bg_degraded, "unknown": bg_unknown});
    if source["repairs"].is_object() {
        out["repairs"] = fields(
            &source["repairs"],
            "failure,preview,execution,details_truncated,execution_receipt_fits,eligible_shown,eligible_omitted",
            &mut truncated,
        );
        out["repairs"]["counts"] = fields(
            &source["repairs"]["counts"],
            "eligible,ineligible,applied,skipped",
            &mut truncated,
        );
        if source["repairs"]["evidence_limit"].is_object() {
            out["repairs"]["evidence_limit"] = fields(
                &source["repairs"]["evidence_limit"],
                "legacy_429_policy_refusal,submit_429_pre_enqueue,submit_503_halt_middleware,legacy_identity_evidence_normalization",
                &mut truncated,
            );
        }
        if let Some(summary) = source["repairs"]["ineligible_summary"].as_array() {
            out["repairs"]["ineligible_summary"] = Value::Array(
                summary
                    .iter()
                    .take(8)
                    .map(|r| fields(r, "reason,count", &mut truncated))
                    .collect(),
            );
        }
        for name in REPAIR_BUCKETS {
            if let Some(rows) = source["repairs"][name].as_array() {
                if rows.len() > 4 {
                    truncated = true;
                    out["repairs"]["details_truncated"] = json!(true);
                }
                out["repairs"][name] = Value::Array(
                    rows.iter()
                        .take(4)
                        .map(|r| {
                            fields(
                                r,
                                "operation_id,kind,classification,eligible,reason,applied,retry_not_before",
                                &mut truncated,
                            )
                        })
                        .collect(),
                );
            }
        }
        out["repairs"]["restoration"] = fields(
            &source["repairs"]["restoration"],
            "manager_action,runtime,verified",
            &mut truncated,
        );
    }
    if let Some(rows) = source["diagnostics"].as_array() {
        if rows.len() > 4 {
            truncated = true;
        }
        out["diagnostics"] = json!(
            rows.iter()
                .take(4)
                .map(|row| {
                    let mut d = fields(row, "code,severity,message,scope", &mut truncated);
                    d["next_actions"] = actions(&row["next_actions"], &mut truncated);
                    d
                })
                .collect::<Vec<_>>()
        );
    }

    let resource_details_omitted = resources.is_some_and(|rows| !rows.is_empty());
    let mut omitted = Vec::new();
    let mut fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
    if !fits {
        let trim_list = |list: &mut Vec<Value>| -> bool {
            let has_auth = list.iter().any(|i| i["authorization_required"] == true);
            let before = list.len();
            list.retain(|i| {
                i["kind"] != "instruction"
                    || has_auth
                    || i["authorization_required"] == true
                    || i["message"] == SAFE_INSPECTION
            });
            list.len() != before
        };
        let mut trimmed = false;
        for row in out["diagnostics"].as_array_mut().into_iter().flatten() {
            if let Some(list) = row["next_actions"].as_array_mut() {
                trimmed |= trim_list(list);
            }
        }
        for lane in LANES {
            if let Some(list) = out["work"][lane]["next_actions"].as_array_mut() {
                trimmed |= trim_list(list);
            }
            if let Some(list) =
                out["work"][lane]["background_recovery"]["next_actions"].as_array_mut()
                && !list.is_empty()
                && !list.iter().any(|i| i["authorization_required"] == true)
            {
                list.clear();
                trimmed = true;
            }
        }
        if trimmed {
            truncated = true;
            push_omitted_unique(&mut omitted, "verbose_actions");
            fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
        }
    }
    for name in ["effective_capabilities", "lane_participation"] {
        if fits {
            break;
        }
        if out[name].is_object() {
            if name == "effective_capabilities" {
                for lane in LANES {
                    out[name][lane] = fields(&out[name][lane], "mode", &mut truncated);
                }
            } else {
                out[name] = json!({});
            }
            push_omitted_unique(&mut omitted, name);
            truncated = true;
            fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
        }
    }
    if !fits {
        for lane in LANES {
            let bg = &source["work"][lane]["background_recovery"];
            out["work"][lane]["retry"] = json!({});
            // Keep the full admission breakdown under participation.lanes before
            // dropping lane controls or the pause reason for lack of space.
            out["work"][lane]["admission"] = fields(
                &out["work"][lane]["admission"],
                "state,allowed,reason,scope,not_before",
                &mut truncated,
            );
            out["work"][lane]["background_recovery"] = fields(
                bg,
                "count,bound_count,unbound_count,required_for_participation,next_at",
                &mut truncated,
            );
            observation(
                &mut out["work"][lane]["background_recovery"],
                bg,
                &mut truncated,
            );
            out["work"][lane]["background_recovery"]["next_actions"] = json!([]);
            out["components"][lane] = fields(
                &out["components"][lane],
                "state,reasons,mode,observed_at,age_seconds",
                &mut truncated,
            );
        }
        let background = out
            .get_mut("components")
            .and_then(|c| c.get_mut("api"))
            .and_then(|a| a.get_mut("background_resources"))
            .map(Value::take)
            .unwrap_or(Value::Null);
        let api_state = source["components"]["api"]["state"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 32);
        let (api_id, api_lanes) = minimal_api_identity_and_lanes(source, &out);
        let mut api_compact = json!({
            "resources": [],
            "resources_count": resources.map(Vec::len),
            "resources_truncated": source["components"]["api"]["resources_truncated"],
            "background_resources": background,
            "details_omitted": true,
        });
        if let Some(state) = api_state {
            api_compact["state"] = json!(state);
        }
        if let Some(id) = api_id {
            api_compact["identity"] = id;
        }
        if let Some(lanes) = api_lanes {
            api_compact["lanes"] = lanes;
        }
        out["components"]["api"] = api_compact;
        push_omitted_unique(&mut omitted, "work_detail_and_api");
        truncated = true;
        fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
    }
    if !fits && out.get("origin_delivery_windows").is_some() {
        if let Some(obj) = out.as_object_mut() {
            obj.remove("origin_delivery_windows");
        }
        push_omitted_unique(&mut omitted, "origin_delivery_windows");
        truncated = true;
        fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
    }
    if !fits
        && let Some(delivery) = out
            .get_mut("origin_delivery")
            .and_then(Value::as_object_mut)
        && delivery.remove("origins").is_some()
    {
        push_omitted_unique(&mut omitted, "origin_delivery_endpoints");
        truncated = true;
        fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
    }
    for name in [
        "selected_image",
        "last_reported_build",
        "hosted_identity",
        "thresholds",
        "prelaunch_storms",
    ] {
        if fits {
            break;
        }
        if name == "hosted_identity" && out[name].is_object() {
            let trimmed = minimal_hosted_identity(source).unwrap_or_else(|| json!({}));
            if out[name] != trimmed {
                out[name] = trimmed;
                push_omitted_unique(&mut omitted, name);
                truncated = true;
                fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
            }
        } else if out[name].is_object() {
            out[name] = json!({});
            push_omitted_unique(&mut omitted, name);
            truncated = true;
            fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
        } else if name == "prelaunch_storms" && out[name].is_array() {
            out[name] = json!([]);
            push_omitted_unique(&mut omitted, name);
            truncated = true;
            fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
        }
    }
    if !fits {
        let background = out
            .get_mut("components")
            .and_then(|c| c.get_mut("api"))
            .and_then(|a| a.get_mut("background_resources"))
            .map(Value::take)
            .unwrap_or(Value::Null);
        let preserved_caps = minimal_effective_capabilities(source, &out);
        let preserved_comps = minimal_components(source, &out, background);
        let preserved_participation = minimal_participation(source, &out);
        let preserved_identity = minimal_hosted_identity(source);
        for (name, value) in out.as_object_mut().expect("compact object") {
            if value.is_object()
                && !matches!(
                    name.as_str(),
                    "operational"
                        | "operator_decision"
                        | "writer_authority"
                        | "origin_policy"
                        | "pending_work_totals"
                        | "request_activity"
                        | "effective_runtime"
                        | "legacy_observation"
                        | "current_epoch"
                        | "risk"
                        | "uncertainty_summary"
                        | "operational_disposition"
                        | "authorization"
                        | "historical_uncertainty"
                        | "intervention"
                        | "work"
                        | "repairs"
                        | "linger"
                        | "service_autostart"
                        | "credential_custody"
                        | "origin_delivery"
                        | "origin_delivery_windows"
                )
            {
                *value = json!({});
            }
        }
        if let Some(caps) = preserved_caps {
            out["effective_capabilities"] = caps;
        }
        if let Some(part) = preserved_participation {
            out["participation"] = part;
        }
        if let Some(hi) = preserved_identity {
            out["hosted_identity"] = hi;
        }
        out["components"] = preserved_comps;
        for lane in LANES {
            let work = &source["work"][lane];
            let mut iv = fields(
                &work["intervention"],
                "status,reason,next_action,next_at,release_scope,required_release,release_truncated",
                &mut truncated,
            );
            if work["intervention"]["blocker_ids"]
                .as_array()
                .is_some_and(|ids| !ids.is_empty())
            {
                iv["release_truncated"] = json!(true);
                truncated = true;
            }
            observation(&mut iv, &work["intervention"], &mut truncated);
            let mut bg = fields(
                &work["background_recovery"],
                "count,bound_count,unbound_count,required_for_participation",
                &mut truncated,
            );
            observation(&mut bg, &work["background_recovery"], &mut truncated);
            bg["next_actions"] = json!([]);
            let lane_phase = out["work"][lane]
                .get("phase")
                .cloned()
                .unwrap_or(Value::Null);
            let lane_progress = out["work"][lane]
                .get("progress")
                .cloned()
                .unwrap_or(Value::Null);
            let lane_reason = out["work"][lane]
                .get("reason")
                .cloned()
                .unwrap_or(Value::Null);
            let lane_next_at = out["work"][lane]
                .get("next_at")
                .cloned()
                .unwrap_or(Value::Null);
            let lane_actions = out["work"][lane]["next_actions"].take();
            out["work"][lane] = json!({
                "intervention": iv,
                "background_recovery": bg,
                "phase": lane_phase,
                "progress": lane_progress,
                "reason": lane_reason,
                "next_at": lane_next_at,
                "next_actions": lane_actions
            });
            scoped_work(&mut out["work"][lane], work, &mut truncated);
        }
        push_omitted_unique(&mut omitted, "extended_details");
        truncated = true;
        fits = fits_with_presentation(&out, truncated, &omitted, resource_details_omitted);
    }
    if !fits {
        if out["next_actions"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            out["next_actions"] = json!([verbose_command()]);
        }
        bound_value(&mut out);
        push_omitted_unique(&mut omitted, "long_strings_and_lists");
        truncated = true;
    }
    let attach_presentation = |target: &mut Value, trunc: bool, omit: &[&str]| {
        target["presentation"] = presentation_value(trunc, omit, resource_details_omitted);
    };
    attach_presentation(&mut out, truncated, &omitted);
    if !within_budget(&out) {
        if out.get("diagnostics").is_some() {
            out["diagnostics"] = json!([]);
        }
        if out["repairs"].is_object() {
            for name in REPAIR_BUCKETS {
                if out["repairs"].get(name).is_some() {
                    out["repairs"][name] = json!([]);
                }
            }
            out["repairs"]["details_truncated"] = json!(true);
        }
        for lane in LANES {
            if let Some(wl) = out["work"][lane].as_object_mut() {
                for key in ["findings", "assessment"] {
                    wl.remove(key);
                }
                for key in OBS_KEYS {
                    wl.remove(key);
                }
                if let Some(rec) = wl
                    .get_mut("background_recovery")
                    .and_then(Value::as_object_mut)
                {
                    for key in OBS_KEYS {
                        rec.remove(key);
                    }
                }
            }
        }
        push_omitted_unique(&mut omitted, "hard_budget_floor");
        truncated = true;
        attach_presentation(&mut out, truncated, &omitted);
        if !within_budget(&out)
            && let Some(delivery) = out
                .get_mut("origin_delivery")
                .and_then(Value::as_object_mut)
            && delivery.remove("origins").is_some()
        {
            push_omitted_unique(&mut omitted, "origin_delivery_endpoints");
            attach_presentation(&mut out, truncated, &omitted);
        }
        if !within_budget(&out)
            && let Some(obj) = out.as_object_mut()
            && obj.remove("origin_delivery").is_some()
        {
            push_omitted_unique(&mut omitted, "origin_delivery");
            attach_presentation(&mut out, truncated, &omitted);
        }
        trim_hard_floor_to_budget(&mut out, source, &mut omitted, resource_details_omitted);
    }
    if source["repair_requested"] != true
        && let Some(total) = out["repairs"]["counts"]["eligible"].as_u64()
    {
        let shown = out["repairs"]["eligible"]
            .as_array()
            .map_or(0, |rows| rows.len() as u64);
        out["repairs"]["eligible_shown"] = json!(shown);
        out["repairs"]["eligible_omitted"] = json!(total.saturating_sub(shown));
        if !within_budget(&out) {
            trim_hard_floor_to_budget(&mut out, source, &mut omitted, resource_details_omitted);
        }
    }
    *data = out;
}

fn trim_hard_floor_to_budget(
    out: &mut Value,
    source: &Value,
    omitted: &mut Vec<&'static str>,
    resource_details_omitted: bool,
) {
    if within_budget(out) {
        return;
    }
    if let Some(caps) = minimal_effective_capabilities(source, out) {
        out["effective_capabilities"] = caps;
    }
    let background = out
        .get_mut("components")
        .and_then(|c| c.get_mut("api"))
        .and_then(|a| a.get_mut("background_resources"))
        .map(Value::take)
        .unwrap_or(Value::Null);
    out["components"] = minimal_components(source, out, background);
    if within_budget(out) {
        return;
    }
    let preserved_participation = minimal_participation(source, out);
    let preserved_identity = minimal_hosted_identity(source);
    if let Some(obj) = out.as_object_mut() {
        for name in [
            "release_advisory",
            "prelaunch_storms",
            "lane_controls",
            "lane_participation",
            "thresholds",
            "observations",
            "migration",
            "desired_capabilities",
            "assessment_scope",
            "last_reported_build",
            "hosted_identity",
            "process_observation",
            "selected_image",
            "effects",
            "participation",
        ] {
            if let Some(val) = obj.get_mut(name) {
                if val.is_array() {
                    *val = json!([]);
                } else if val.is_object() {
                    *val = json!({});
                }
            }
        }
    }
    if let Some(part) = preserved_participation {
        out["participation"] = part;
    }
    if let Some(hi) = preserved_identity {
        out["hosted_identity"] = hi;
    }
    if within_budget(out) {
        return;
    }
    if out.get("warnings").is_some_and(Value::is_array) {
        out["warnings"] = json!([]);
        if within_budget(out) {
            return;
        }
    }
    for section in ["linger", "service_autostart"] {
        let removed = out
            .get_mut(section)
            .and_then(Value::as_object_mut)
            .is_some_and(|obj| obj.remove("note").is_some());
        if removed && within_budget(out) {
            return;
        }
    }
    for lane in LANES {
        if let Some(wl) = out
            .get_mut("work")
            .and_then(|w| w.get_mut(lane))
            .and_then(Value::as_object_mut)
        {
            for key in [
                "automatic_step",
                "continuation",
                "intent",
                "admission",
                "background_recovery",
                "model",
                "answerloop",
                "operational",
                "refresh",
                "retry",
                "next_actions",
            ] {
                wl.remove(key);
            }
            if let Some(iv) = wl.get("intervention") {
                let mut min_iv = serde_json::Map::new();
                for k in ["status", "reason", "next_action"] {
                    if let Some(v) = iv.get(k) {
                        min_iv.insert(k.to_owned(), v.clone());
                    }
                }
                wl.insert("intervention".to_owned(), Value::Object(min_iv));
            }
        }
        if within_budget(out) {
            return;
        }
    }
    if let Some(iv) = out.get_mut("intervention").and_then(Value::as_object_mut) {
        for key in OBS_KEYS {
            iv.remove(key);
        }
    }
    for key in [
        "historical_uncertainty",
        "uncertainty_summary",
        "operational_disposition",
    ] {
        if out.get(key).is_some_and(Value::is_object) {
            out[key] = json!({});
        }
    }
    if out["next_actions"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        out["next_actions"] = json!([verbose_command()]);
    }
    if within_budget(out) {
        return;
    }
    let saved_pres = out.as_object_mut().and_then(|o| o.remove("presentation"));
    bound_value(out);
    if let Some(pres) = saved_pres {
        out["presentation"] = pres;
    }
    if within_budget(out) {
        return;
    }
    if let Some(comps) = out.get_mut("components").and_then(Value::as_object_mut) {
        for (name, comp) in comps.iter_mut() {
            if let Some(cobj) = comp.as_object_mut() {
                cobj.remove("reasons");
                if name == "api" {
                    cobj.remove("background_resources");
                }
            }
        }
    }
    if within_budget(out) {
        return;
    }
    omitted.clear();
    omitted.push("hard_budget_floor");
    out["presentation"] = presentation_value(true, omitted, resource_details_omitted);
    if within_budget(out) {
        return;
    }
    for lane in LANES {
        let phase = out["work"][lane]["phase"].clone();
        let progress = out["work"][lane]["progress"].clone();
        let reason = out["work"][lane]["reason"].clone();
        out["work"][lane] = json!({
            "phase": phase,
            "progress": progress,
            "reason": reason,
        });
    }
    if let Some(risk) = out.get("risk") {
        let attention = risk["attention_required"].clone();
        let unresolved = risk["unresolved_effects"].clone();
        out["risk"] = json!({
            "attention_required": attention,
            "unresolved_effects": unresolved,
        });
    }
    if within_budget(out) {
        return;
    }
    let minimal_caps = minimal_effective_capabilities(source, out);
    let minimal_comps = minimal_components(source, out, Value::Null);
    let minimal_part = minimal_participation(source, out);
    let mut shell = json!({
        "healthy": out["healthy"].clone(),
        "ready": out["ready"].clone(),
        "operational": {
            "status": out["operational"]["status"].clone(),
        },
        "components": minimal_comps,
        "presentation": presentation_value(true, &["hard_budget_floor"], resource_details_omitted),
    });
    if let Some(caps) = minimal_caps {
        shell["effective_capabilities"] = caps;
    }
    if let Some(part) = minimal_part {
        shell["participation"] = part;
    }
    let mut truncated = true;
    shell["intervention"] = fields(
        &out["intervention"],
        "status,reason,owner,unattended,unattended_reason,next_action,next_at",
        &mut truncated,
    );
    shell["next_actions"] = json!([verbose_command()]);
    if out["repairs"].is_object() {
        for name in REPAIR_BUCKETS {
            out["repairs"][name] = json!([]);
        }
        out["repairs"]["details_truncated"] = json!(true);
    }
    for key in [
        "operator_decision",
        "operator_action_required",
        "operational_now",
        "severity",
        "issue_count",
        "writer_authority",
        "request_activity",
        "effective_runtime",
        "legacy_observation",
        "pending_work_totals",
        "origin_policy",
        "supervision",
        "service_autostart",
        "repair_requested",
        "repair_outcome",
        "repairs",
        "checked_at",
        "sampled_at",
        "corrupt_snapshots",
        "prelaunch_corrupt_evidence_count",
        "current_epoch",
        "issues",
        "risk",
    ] {
        if let Some(value) = out.get_mut(key) {
            shell[key] = value.take();
        }
    }
    if !within_budget(&shell) {
        for key in [
            "issues",
            "risk",
            "current_epoch",
            "participation",
            "components",
            "effective_capabilities",
        ] {
            shell.as_object_mut().expect("compact shell").remove(key);
            if within_budget(&shell) {
                break;
            }
        }
    }
    if !within_budget(&shell) {
        let mut remaining = COMPACT_LIMIT - 2;
        shell
            .as_object_mut()
            .expect("compact shell")
            .retain(|key, value| {
                let bytes = json_byte_len(value).saturating_add(key.len() + 4);
                if bytes > 3072 || bytes > remaining {
                    return false;
                }
                remaining -= bytes;
                true
            });
    }
    *out = shell;
}
