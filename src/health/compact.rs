use super::{LANES, operational_summary};
use serde_json::{Value, json};

const TOP_FIELDS: &str = "healthy,checked_at,issues,warnings,attention_required,initialized,paused,reload_blocked,controller_stopped,hosted_identity_verified,heartbeat_age_seconds,observation_age_seconds,heartbeat_recent,observing,preparing,pending_age_seconds,epoch_observed_age_seconds,admission_blocked,unresolved_model_attempts,oldest_unresolved_operation,oldest_unresolved_since,oldest_unresolved_age_seconds,affected_capabilities,progress_age_seconds,last_safety_observation_at,process_identity,evidence,notifications,mutations,expect_participation,state_free_mib,operational_now,operator_action_required,severity,repair_requested,repair_outcome,next_before,reads_truncated";
const FINDING: &str = "status,state,reason,reasons,observed_at,age_seconds,progress,next_action,next_at,unattended,evidence_fresh,observation_fresh,requires_fresh_eligibility,ready,owner,run_mode,mode,process_identity,last_http_status,last_http_status_observed_at,last_success_at,last_failure_at,failure_category,retry_at,server_floor_at,local_retry_at,retained_floor_at,unattributed_shared_floor_at,blocker_ids,required_release,release_scope,release_truncated,bound_missing,bound_read_status,bound_read_category,resolution,retry_floor,evidence,valid_until,count,bound_count,unbound_count,required_for_participation,completeness,locally_judgeable,observed_opportunities,eligible_candidates,assessment_reason";
const ADMISSION: &str = "state,allowed,reason,scope,own_count,own_limit,own_remaining,account_unresolved,required_release,blocker_ids,blocker_ids_truncated,not_before,restriction_basis,request_restriction_at,retained_uncertainty_nonblocking,historical_eligible_count,capacity_exempt_count,unresolved_count";
const OBSERVATION_FIELDS: &str = "status,owner,purpose,operation_id,binding_revision,not_before,floor_kind,http_status,scope,historical_cadence_qualified,cadence_seconds,binding_age_seconds,consecutive_404";
const UNCERTAINTY_SUMMARY_FIELDS: &str =
    "unresolved_effects,unresolved_model_attempts,awaiting_checkpoint_finality,total_tracked";
const SECTION_FIELDS: &str = "status,issues,evidence,evidence_fresh,attention_required,unresolved_effects,historical_eligible_answers,capacity_exempt_answers,unresolved_model_attempts,background_remote_work,retained_uncertainty_nonblocking_lanes,other_unresolved_scope,state_filesystem,epoch,answered,source,version,commit,target,dirty,build_profile,build_timestamp,observed_at,last_verified_at,rejection,legacy_failure,answer,judge,mine,pending,required,format,reason,direct_network_requests,direct_model_calls,unknown_submissions_replayed,model_attempts_abandoned,configuration_changed,pause_state_changed,identity_verified,read_deadlines_reset,restored_runtime_may_participate";
const POLICY_SECTION_FIELDS: &str = "read_http_seconds,http_seconds,model_seconds,poll_seconds,retry_seconds,backoff_max_seconds,jitter_seconds,observation_max_age_seconds,each_epoch,max_attempts_per_work,max_uncertain_replacements_per_work,while_blocked,retry_uncertain,mode,max_unresolved_operations,uncertainty_grace_seconds,retry_uncertain_answers,uncertain_answer_retry_seconds,max_answer_attempts_per_epoch,max_historical_unknown_answers,historical_unknown_answer_capacity,interval_seconds,discovery_retry_seconds,discovery_backoff_max_seconds";
const OBS_KEYS: [&str; 3] = [
    "next_observation",
    "missing_observation",
    "required_missing_observation",
];
const REPAIR_BUCKETS: [&str; 4] = ["eligible", "ineligible", "applied", "skipped"];

fn within_budget(value: &Value) -> bool {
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
    serde_json::to_writer(&mut count, value).is_ok() && count.0 <= 15 * 1024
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
                json!(format!("{}…", truncate_str(text, 160)))
            }
            Value::Array(rows) => {
                if rows.len() > 8 {
                    *truncated = true;
                }
                Value::Array(
                    rows.iter()
                        .take(8)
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

fn verbose_command() -> Value {
    json!({"kind": "instruction", "authorization_required": false, "message": "Use --verbose to see the full command for this configuration."})
}

fn actions(value: &Value, truncated: &mut bool) -> Value {
    let Some(rows) = value.as_array() else {
        return json!([]);
    };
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
                    let argv = &row["argv"];
                    if argv.as_array().is_some_and(|args| {
                        (1..=8).contains(&args.len())
                            && args
                                .iter()
                                .all(|a| a.as_str().is_some_and(|s| s.len() <= 160))
                    }) {
                        act["argv"] = argv.clone();
                    } else {
                        *truncated = true;
                        return verbose_command();
                    }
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
        Value::Object(obj) if obj.get("kind").is_some_and(|v| v == "command") => {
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
                if k != "truncated" && k != "details_truncated" && bound_value(child) {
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

pub fn compact_diagnostics(data: &mut Value) {
    operational_summary(data);
    let source = &*data;
    let mut truncated = false;
    let mut out = fields(source, TOP_FIELDS, &mut truncated);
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
        "writer_authority",
        "desired_capabilities",
        "migration",
        "legacy_observation",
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
        }
    }
    for (name, cols) in [
        ("uncertainty_summary", UNCERTAINTY_SUMMARY_FIELDS),
        ("linger", "checked,enabled,note"),
        (
            "service_autostart",
            "checked,enabled,unit_file_state,timer_unit_file_state,dangling_wants_links,note",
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
            out[format!("{name}_count")] = json!(v.as_array().map(Vec::len));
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
            "unresolved_count,risk_admissions,allowed,reason,scope",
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
            "phase,reason,next_action,next_at,progress,operation_epoch,completion_valid_until,binding_revision",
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
            "operation_id,failure_category,grade_failure,select_failure,current_route,current_runtime,budget_used,budget_limit,scope,unresolved_attempts,attempts,max_attempts,execution,state,pending_execution_deadline",
            &mut truncated,
        );
        if source["work"][lane]["answerloop"].is_object() {
            out["work"][lane]["answerloop"] = fields(
                &source["work"][lane]["answerloop"],
                "operation_id,epoch,status,stop_reason,slots_executed,max_calls_per_run,pitch_count,max_sharpen_rounds,current_stage,current_slot_index,has_incumbent,run_deadline_at,last_prelaunch_fault",
                &mut truncated,
            );
        }
        out["work"][lane]["retry"] = fields(
            &source["work"][lane]["retry"],
            "policy_eligible,requires_fresh_eligibility,reason,next_at,eligible",
            &mut truncated,
        );
        out["work"][lane]["next_actions"] =
            actions(&source["work"][lane]["next_actions"], &mut truncated);
        out["work"][lane]["background_recovery"]["next_actions"] = actions(
            &source["work"][lane]["background_recovery"]["next_actions"],
            &mut truncated,
        );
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
    if source.get("effective_runtime").is_some() {
        out["effective_runtime"] = fields(
            &source["effective_runtime"],
            "revision,reload_blocked,observed_at,authority_epoch",
            &mut truncated,
        );
    }
    out["components"]["controller"] =
        fields(&source["components"]["controller"], FINDING, &mut truncated);
    out["components"]["api"]["identity"] = fields(
        &source["components"]["api"]["identity"],
        FINDING,
        &mut truncated,
    );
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
            "failure,preview,execution,details_truncated",
            &mut truncated,
        );
        out["repairs"]["counts"] = fields(
            &source["repairs"]["counts"],
            "eligible,ineligible,applied,skipped",
            &mut truncated,
        );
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
                                "operation_id,kind,classification,eligible,reason,applied",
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

    let mut omitted = Vec::new();
    let mut fits = within_budget(&out);
    if !fits {
        let trim_list = |list: &mut Vec<Value>| -> bool {
            let has_auth = list.iter().any(|i| i["authorization_required"] == true);
            let before = list.len();
            list.retain(|i| {
                i["kind"] != "instruction"
                    || has_auth
                    || i["authorization_required"] == true
                    || i["message"]
                        == "Use --verbose to see the full command for this configuration."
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
            omitted.push("verbose_actions");
            fits = within_budget(&out);
        }
    }
    for name in [
        "effective_capabilities",
        "lane_participation",
        "effective_runtime",
        "writer_authority",
    ] {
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
            omitted.push(name);
            truncated = true;
            fits = within_budget(&out);
        }
    }
    if !fits {
        for lane in LANES {
            let bg = &source["work"][lane]["background_recovery"];
            out["work"][lane]["retry"] = json!({});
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
        let background = out["components"]["api"]["background_resources"].take();
        out["components"]["api"] = json!({
            "resources": [],
            "resources_count": resources.map(Vec::len),
            "resources_truncated": source["components"]["api"]["resources_truncated"],
            "background_resources": background,
            "details_omitted": true,
        });
        omitted.push("work_detail_and_api");
        truncated = true;
        fits = within_budget(&out);
    }
    for name in [
        "selected_image",
        "last_reported_build",
        "hosted_identity",
        "prelaunch_storms",
    ] {
        if fits {
            break;
        }
        if out[name].is_object() {
            out[name] = json!({});
            omitted.push(name);
            truncated = true;
            fits = within_budget(&out);
        } else if name == "prelaunch_storms" && out[name].is_array() {
            out[name] = json!([]);
            omitted.push(name);
            truncated = true;
            fits = within_budget(&out);
        }
    }
    if !fits {
        let background = out["components"]["api"]["background_resources"].take();
        for (name, value) in out.as_object_mut().expect("compact object") {
            if value.is_object()
                && !matches!(
                    name.as_str(),
                    "operational"
                        | "risk"
                        | "uncertainty_summary"
                        | "historical_uncertainty"
                        | "intervention"
                        | "work"
                        | "repairs"
                        | "linger"
                        | "service_autostart"
                )
            {
                *value = json!({});
            }
        }
        out["components"]["api"]["background_resources"] = background;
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
            let lane_actions = out["work"][lane]["next_actions"].take();
            out["work"][lane] = json!({
                "intervention": iv,
                "background_recovery": bg,
                "phase": work["phase"],
                "progress": work["progress"],
                "reason": work["reason"],
                "next_actions": lane_actions
            });
            scoped_work(&mut out["work"][lane], work, &mut truncated);
        }
        omitted.push("extended_details");
        truncated = true;
        fits = within_budget(&out);
    }
    if !fits {
        bound_value(&mut out);
        omitted.push("long_strings_and_lists");
        truncated = true;
    }
    let attach_presentation = |target: &mut Value, trunc: bool, omit: &[&str]| {
        target["presentation"] = json!({
            "truncated": trunc,
            "omitted_sections": omit,
            "scope": "allowlisted_summary_not_admission_evidence",
            "resource_details_omitted": resources.is_some_and(|rows| !rows.is_empty())
        });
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
        omitted.push("hard_budget_floor");
        truncated = true;
        attach_presentation(&mut out, truncated, &omitted);
    }
    *data = out;
}
