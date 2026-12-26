use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn from_value<T: DeserializeOwned + Default>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap_or_default()
}

pub(super) fn from_array_value<T: DeserializeOwned>(value: &Value) -> Vec<T> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| serde_json::from_value(item.clone()).ok())
        .collect()
}

fn de_obj<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    let value = Value::deserialize(d)?;
    Ok(if value.is_object() {
        serde_json::from_value(value).ok()
    } else {
        None
    })
}

fn de_default<'de, D: Deserializer<'de>, T: Default + DeserializeOwned>(
    d: D,
) -> Result<T, D::Error> {
    Ok(de_obj(d)?.unwrap_or_default())
}

fn de_is_obj<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Value::deserialize(d)?.is_object())
}

fn de_opt_vec<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> Result<Option<Vec<T>>, D::Error> {
    let value = Value::deserialize(d)?;
    Ok(value.is_array().then(|| from_array_value(&value)))
}

fn de_vec<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(from_array_value(&Value::deserialize(d)?))
}

fn de_opt_map<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> Result<Option<BTreeMap<String, T>>, D::Error> {
    let Value::Object(obj) = Value::deserialize(d)? else {
        return Ok(None);
    };
    Ok(Some(
        obj.into_iter()
            .filter_map(|(k, v)| {
                if !v.is_object() {
                    return None;
                }
                Some((k, serde_json::from_value(v).ok()?))
            })
            .collect(),
    ))
}

fn de_map<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> Result<BTreeMap<String, T>, D::Error> {
    Ok(de_opt_map(d)?.unwrap_or_default())
}

fn de_u64_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, u64>, D::Error> {
    let Value::Object(obj) = Value::deserialize(d)? else {
        return Ok(BTreeMap::new());
    };
    Ok(obj
        .into_iter()
        .filter_map(|(k, v)| v.as_u64().map(|n| (k, n)))
        .collect())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct StatusFieldView {
    pub(super) status: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ComponentView {
    pub(super) state: Option<String>,
    pub(super) mode: Option<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) reasons: Vec<String>,
    pub(super) age_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ApiComponentView {
    pub(super) state: Option<String>,
    pub(super) resources_truncated: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) identity: ComponentView,
    #[serde(deserialize_with = "de_opt_map")]
    pub(super) lanes: Option<BTreeMap<String, ComponentView>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ComponentsView {
    #[serde(deserialize_with = "de_default")]
    pub(super) controller: ComponentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) answer: ComponentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) judge: ComponentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) mine: ComponentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) database: ComponentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) api: ApiComponentView,
}

impl ComponentsView {
    pub(super) fn component(&self, name: &str) -> &ComponentView {
        match name {
            "answer" => &self.answer,
            "judge" => &self.judge,
            "mine" => &self.mine,
            _ => &self.controller,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ControllerInterventionView {
    pub(super) ready: Option<bool>,
    pub(super) status: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) run_mode: Option<String>,
    pub(super) state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ObservationView {
    pub(super) status: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) purpose: Option<String>,
    pub(super) operation_id: Option<i64>,
    pub(super) not_before: Option<i64>,
    pub(super) floor_kind: Option<String>,
    pub(super) http_status: Option<u64>,
    pub(super) scope: Option<String>,
    pub(super) historical_cadence_qualified: Option<bool>,
    pub(super) cadence_seconds: Option<u64>,
    pub(super) polling_retired: Option<bool>,
    pub(super) retired: Option<bool>,
}

impl ObservationView {
    pub(super) fn is_retired(&self) -> bool {
        self.polling_retired == Some(true)
            || self.retired == Some(true)
            || self.status.as_deref() == Some("retired")
            || self.floor_kind.as_deref() == Some("missing_job_retired")
            || self.cadence_seconds == Some(0)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InterventionView {
    pub(super) status: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) unattended: Option<bool>,
    pub(super) unattended_reason: Option<String>,
    pub(super) evidence_fresh: Option<bool>,
    pub(super) observation_fresh: Option<bool>,
    pub(super) next_action: Option<String>,
    pub(super) next_at: Option<i64>,
    pub(super) retry_floor: Option<String>,
    pub(super) server_floor_at: Option<i64>,
    pub(super) local_retry_at: Option<i64>,
    pub(super) retained_floor_at: Option<i64>,
    pub(super) unattributed_shared_floor_at: Option<i64>,
    pub(super) resolution: Option<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) blocker_ids: Vec<i64>,
    pub(super) release_truncated: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) next_observation: Option<ObservationView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) missing_observation: Option<ObservationView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) controller: ControllerInterventionView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct TimeoutAttributionView {
    pub(super) controlling_limit: Option<String>,
    pub(super) adapter: Option<String>,
    pub(super) stage: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AnswerLoopObservabilityView {
    pub(super) usage_coverage: Option<String>,
    pub(super) reported_calls: Option<u64>,
    pub(super) executed_calls: Option<u64>,
    pub(super) duration_seconds: Option<u64>,
    pub(super) max_slot_duration_seconds: Option<u64>,
    pub(super) output_tokens: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) highlights: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AnswerLoopStripView {
    pub(super) operation_id: Option<i64>,
    pub(super) operation_state: Option<String>,
    pub(super) epoch: Option<u64>,
    pub(super) status: Option<String>,
    pub(super) slots_executed: Option<u64>,
    pub(super) executed_slots: Option<u64>,
    pub(super) planned_slots: Option<u64>,
    pub(super) max_calls_per_run: Option<u64>,
    pub(super) current_stage: Option<String>,
    pub(super) terminal_slot_stage: Option<String>,
    pub(super) terminal_slot_outcome: Option<String>,
    pub(super) winner_retained: Option<bool>,
    pub(super) has_incumbent: Option<bool>,
    pub(super) run_deadline_at: Option<i64>,
    pub(super) stop_reason: Option<String>,
    pub(super) last_prelaunch_fault: Option<String>,
    pub(super) linked_retry_operation_id: Option<i64>,
    pub(super) linked_retry_state: Option<String>,
    pub(super) linked_retry_txid_present: Option<bool>,
    pub(super) linked_retry_payload_reused: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) observability: Option<AnswerLoopObservabilityView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct LaneIntentView {
    pub(super) effective_mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AdmissionView {
    pub(super) allowed: Option<bool>,
    pub(super) state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ContinuationView {
    pub(super) state: Option<String>,
    pub(super) target: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AssessmentExclusionsView {
    pub(super) model_budget_exhausted: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AssessmentView {
    pub(super) completeness: Option<String>,
    pub(super) observed_opportunities: Option<u64>,
    pub(super) eligible_candidates: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) exclusions: AssessmentExclusionsView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct BackgroundRecoveryView {
    #[serde(deserialize_with = "de_obj")]
    pub(super) missing_observation: Option<ObservationView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) next_observation: Option<ObservationView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ModelStateView {
    pub(super) current_route: Option<bool>,
    pub(super) failure_category: Option<String>,
    pub(super) grade_failure: Option<String>,
    pub(super) select_failure: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ObservationScheduleView {
    pub(super) lane: Option<String>,
    pub(super) state: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) wake_at: Option<i64>,
    pub(super) evidence_until: Option<i64>,
    pub(super) evidence_expired: Option<bool>,
    pub(super) ordinary_at: Option<i64>,
    pub(super) next_ordinary_at: Option<i64>,
    pub(super) paired: Option<bool>,
    pub(super) historical_count: Option<u16>,
    pub(super) earliest_historical_recheck_at: Option<i64>,
    pub(super) no_dispatch_authority: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct LaneWorkView {
    pub(super) same_assignment_unknown: Option<bool>,
    pub(super) progress: Option<String>,
    pub(super) queue_oldest_pending_at: Option<i64>,
    pub(super) last_progress_at: Option<i64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) observation_schedule: Option<ObservationScheduleView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) intent: LaneIntentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) intervention: InterventionView,
    #[serde(deserialize_with = "de_default")]
    pub(super) admission: AdmissionView,
    #[serde(deserialize_with = "de_default")]
    pub(super) continuation: ContinuationView,
    #[serde(deserialize_with = "de_default")]
    pub(super) assessment: AssessmentView,
    #[serde(deserialize_with = "de_default")]
    pub(super) background_recovery: BackgroundRecoveryView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) required_missing_observation: Option<ObservationView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) model: ModelStateView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) answerloop: Option<AnswerLoopStripView>,
}

impl LaneWorkView {
    pub(super) fn assignment_only(&self, lane: &str) -> bool {
        lane == "judge"
            && self.same_assignment_unknown == Some(true)
            && self.admission.state.as_deref() == Some("not_fenced")
            && self.admission.allowed == Some(true)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct WorkLanesView {
    #[serde(deserialize_with = "de_default")]
    pub(super) answer: LaneWorkView,
    #[serde(deserialize_with = "de_default")]
    pub(super) judge: LaneWorkView,
    #[serde(deserialize_with = "de_default")]
    pub(super) mine: LaneWorkView,
}

impl WorkLanesView {
    pub(super) fn lane(&self, lane: &str) -> &LaneWorkView {
        match lane {
            "answer" => &self.answer,
            "judge" => &self.judge,
            _ => &self.mine,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EffectiveCapabilityView {
    pub(super) mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EffectiveRuntimePolicyView {
    #[serde(deserialize_with = "de_map")]
    pub(super) capabilities: BTreeMap<String, EffectiveCapabilityView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EffectiveRuntimeView {
    pub(super) revision: Option<String>,
    pub(super) reload_blocked: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) policy: EffectiveRuntimePolicyView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationalDispositionView {
    pub(super) in_flight: Option<u64>,
    pub(super) blocker: Option<u64>,
    pub(super) auto_wait: Option<u64>,
    pub(super) retained_risk: Option<u64>,
    pub(super) unassessed: Option<u64>,
    pub(super) total: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RiskView {
    #[serde(deserialize_with = "de_obj")]
    pub(super) uncertainty_summary: Option<UncertaintySummaryView>,
    pub(super) unresolved_effects: Option<u64>,
    pub(super) unresolved_model_attempts: Option<u64>,
    pub(super) background_remote_work: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) operational_disposition: Option<OperationalDispositionView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) retained_uncertainty_nonblocking_lanes: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ParticipationLaneRiskView {
    pub(super) retained_uncertainty_nonblocking: Option<bool>,
    pub(super) linked_answer_retry_enabled: Option<bool>,
    #[serde(default)]
    pub(super) linked_answer_retry_mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ParticipationView {
    pub(super) unresolved_count: Option<u64>,
    pub(super) risk_admissions: Option<u64>,
    pub(super) linked_answer_retry_enabled: Option<bool>,
    #[serde(default)]
    pub(super) linked_answer_retry_mode: Option<String>,
    #[serde(deserialize_with = "de_map")]
    pub(super) lanes: BTreeMap<String, ParticipationLaneRiskView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationCountView {
    pub(super) state: Option<String>,
    pub(super) count: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct PendingTotalsView {
    pub(super) settlement_window_closed: Option<u64>,
    pub(super) total: Option<u64>,
    pub(super) current: Option<u64>,
    pub(super) blocker: Option<u64>,
    pub(super) nonblocking_background: Option<u64>,
    pub(super) historical_retired_404: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleaseNextActionView {
    pub(super) kind: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleaseBackgroundView {
    pub(super) enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleaseAdvisoryView {
    pub(super) availability: Option<String>,
    pub(super) freshness: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) latest_version: Option<String>,
    pub(super) checked_at: Option<i64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) next_action: ReleaseNextActionView,
    #[serde(deserialize_with = "de_default")]
    pub(super) background: ReleaseBackgroundView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginEndpointStatusView {
    pub(super) index: Option<u64>,
    pub(super) role: Option<String>,
    pub(super) last_success_at: Option<i64>,
    pub(super) last_failure_at: Option<i64>,
    pub(super) last_failure_reason: Option<String>,
    pub(super) last_endpoint_class: Option<String>,
    pub(super) usable_completions: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginDeliveryView {
    pub(super) enabled: Option<bool>,
    pub(super) configured_origins: Option<u64>,
    pub(super) preferred_index: Option<u64>,
    pub(super) last_switch_at: Option<i64>,
    pub(super) preference_until: Option<i64>,
    pub(super) last_switch_reason: Option<String>,
    pub(super) failover_count: Option<u64>,
    pub(super) last_failover_at: Option<i64>,
    pub(super) logical_requests_attempting_fallback: Option<u64>,
    pub(super) usable_fallback_completions: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) origins: Vec<OriginEndpointStatusView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginLatencyHistogramView {
    pub(super) le_250: Option<u64>,
    pub(super) le_1000: Option<u64>,
    pub(super) le_3000: Option<u64>,
    pub(super) le_10000: Option<u64>,
    pub(super) gt_10000: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginWindowEndpointView {
    pub(super) index: Option<u64>,
    pub(super) role: Option<String>,
    pub(super) requests: Option<u64>,
    pub(super) successes: Option<u64>,
    pub(super) failures: Option<u64>,
    #[serde(deserialize_with = "de_u64_map")]
    pub(super) failures_by_reason: BTreeMap<String, u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) latency_ms_histogram: Option<OriginLatencyHistogramView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginWindowSummaryView {
    #[serde(deserialize_with = "de_vec")]
    pub(super) origins: Vec<OriginWindowEndpointView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginDeliveryWindowsView {
    pub(super) preference_explanation: Option<String>,
    #[serde(deserialize_with = "de_default")]
    pub(super) window_15m: OriginWindowSummaryView,
    #[serde(deserialize_with = "de_default")]
    pub(super) window_1h: OriginWindowSummaryView,
}

impl OriginDeliveryWindowsView {
    pub(super) fn has_activity(&self) -> bool {
        self.window_15m
            .origins
            .iter()
            .any(|o| o.requests.unwrap_or(0) > 0)
            || self
                .window_1h
                .origins
                .iter()
                .any(|o| o.requests.unwrap_or(0) > 0)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ActivityRowView {
    pub(super) logical: Option<u64>,
    pub(super) joined: Option<u64>,
    pub(super) dispatches: Option<u64>,
    pub(super) attempts: Option<u64>,
    pub(super) usable: Option<u64>,
    pub(super) changed: Option<u64>,
    pub(super) deferred: Option<u64>,
    pub(super) restricted: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ActivityWindowTotalsView {
    pub(super) logical: Option<u64>,
    pub(super) dispatches: Option<u64>,
    pub(super) attempts: Option<u64>,
    pub(super) joined: Option<u64>,
    pub(super) usable: Option<u64>,
    pub(super) changed: Option<u64>,
    pub(super) restricted: Option<u64>,
    pub(super) deferred: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) rows: Vec<ActivityRowView>,
}

impl ActivityWindowTotalsView {
    pub(super) fn summed(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64) {
        if self.rows.is_empty() {
            (
                self.logical.unwrap_or(0),
                self.dispatches.unwrap_or(0),
                self.attempts.unwrap_or(0),
                self.joined.unwrap_or(0),
                self.usable.unwrap_or(0),
                self.changed.unwrap_or(0),
                self.restricted.unwrap_or(0),
                self.deferred.unwrap_or(0),
            )
        } else {
            self.rows.iter().fold((0, 0, 0, 0, 0, 0, 0, 0), |acc, r| {
                (
                    acc.0.saturating_add(r.logical.unwrap_or(0)),
                    acc.1.saturating_add(r.dispatches.unwrap_or(0)),
                    acc.2.saturating_add(r.attempts.unwrap_or(0)),
                    acc.3.saturating_add(r.joined.unwrap_or(0)),
                    acc.4.saturating_add(r.usable.unwrap_or(0)),
                    acc.5.saturating_add(r.changed.unwrap_or(0)),
                    acc.6.saturating_add(r.restricted.unwrap_or(0)),
                    acc.7.saturating_add(r.deferred.unwrap_or(0)),
                )
            })
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ActivityPressureView {
    pub(super) background_limit: Option<u64>,
    pub(super) background_in_flight: Option<u64>,
    pub(super) aggregate_open: Option<bool>,
    pub(super) probe_in_flight: Option<bool>,
    pub(super) next_probe_at: Option<i64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) open_classes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ActivityRestrictionCounts {
    pub(super) server_minimum: u64,
    pub(super) malformed_retry_after: u64,
    pub(super) bare_429: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct ActivityRestrictions {
    pub(super) window_15m: ActivityRestrictionCounts,
    pub(super) window_1h: ActivityRestrictionCounts,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RequestActivityView {
    pub(super) started_at: Option<i64>,
    pub(super) sampled_at: Option<i64>,
    pub(super) saturated: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) window_15m: ActivityWindowTotalsView,
    #[serde(deserialize_with = "de_default")]
    pub(super) window_1h: ActivityWindowTotalsView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) restrictions: Option<ActivityRestrictions>,
    #[serde(deserialize_with = "de_default")]
    pub(super) pressure: ActivityPressureView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OriginPolicyView {
    pub(super) status: Option<String>,
    pub(super) configured: Option<bool>,
    pub(super) enabled: Option<bool>,
    pub(super) fallback_count: Option<u64>,
    pub(super) reason: Option<String>,
    pub(super) file_revision: Option<String>,
    pub(super) effective_revision: Option<String>,
    pub(super) runtime_policy_revision: Option<String>,
    pub(super) runtime_matches_configured: Option<bool>,
    pub(super) multi_origin_trust_without_companion: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct PresentationView {
    #[serde(deserialize_with = "de_vec")]
    pub(super) omitted_sections: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochDeliveryView {
    pub(super) alternate_used: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct DiagnosticView {
    pub(super) issue_count: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) uncertainty_summary: Option<UncertaintySummaryView>,
    pub(super) checked_at: Option<i64>,
    pub(super) sampled_at: Option<i64>,
    pub(super) healthy: Option<bool>,
    pub(super) attention_required: Option<bool>,
    pub(super) reads_truncated: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) presentation: PresentationView,
    #[serde(deserialize_with = "de_default")]
    pub(super) operational: StatusFieldView,
    #[serde(deserialize_with = "de_default")]
    pub(super) components: ComponentsView,
    #[serde(deserialize_with = "de_default")]
    pub(super) intervention: InterventionView,
    #[serde(deserialize_with = "de_default")]
    pub(super) work: WorkLanesView,
    #[serde(deserialize_with = "de_map")]
    pub(super) effective_capabilities: BTreeMap<String, EffectiveCapabilityView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) effective_runtime: EffectiveRuntimeView,
    #[serde(deserialize_with = "de_default")]
    pub(super) risk: RiskView,
    #[serde(deserialize_with = "de_default")]
    pub(super) participation: ParticipationView,
    #[serde(deserialize_with = "de_opt_vec")]
    pub(super) operations: Option<Vec<OperationCountView>>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) pending_work_totals: Option<PendingTotalsView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) issues: Vec<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) warnings: Vec<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) release_advisory: Option<ReleaseAdvisoryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery: Option<OriginDeliveryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery_windows: Option<OriginDeliveryWindowsView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) request_activity: Option<RequestActivityView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) operational_disposition: Option<OperationalDispositionView>,
}

impl DiagnosticView {
    pub(super) fn inspection_gate(&self) -> Option<&'static str> {
        if self.intervention.next_action.as_deref() == Some("inspect_state_filesystem")
            || self.components.controller.reasons.iter().any(|r| {
                matches!(
                    r.as_str(),
                    "state_disk_space_low" | "state_disk_space_unavailable"
                )
            })
        {
            Some("inspect filesystem first")
        } else if self.intervention.next_action.as_deref() == Some("inspect_repair_failure") {
            Some("inspect repair failure first")
        } else {
            None
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct StatusView {
    pub(super) initialized: Option<bool>,
    pub(super) paused: Option<bool>,
    pub(super) heartbeat_age_seconds: Option<u64>,
    pub(super) observation_age_seconds: Option<u64>,
    #[serde(flatten)]
    pub(super) diag: DiagnosticView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AssessmentScopeView {
    pub(super) state_filesystem: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct HealthView {
    pub(super) expect_participation: Option<bool>,
    pub(super) state_free_mib: Option<u64>,
    pub(super) reload_blocked: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) assessment_scope: AssessmentScopeView,
    pub(super) request_restrictions_count: Option<u64>,
    #[serde(deserialize_with = "de_opt_vec")]
    pub(super) request_restrictions: Option<Vec<Value>>,
    #[serde(flatten)]
    pub(super) diag: DiagnosticView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UncertaintySummaryView {
    pub(super) unresolved_effects: Option<u64>,
    pub(super) unresolved_model_attempts: Option<u64>,
    pub(super) awaiting_checkpoint_finality: Option<u64>,
    pub(super) active_awaiting_checkpoint: Option<u64>,
    pub(super) settlement_window_closed: Option<u64>,
    pub(super) total_tracked: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct HistoricalUncertaintyView {
    pub(super) status: Option<String>,
    pub(super) unresolved_effects: Option<u64>,
    pub(super) unresolved_model_attempts: Option<u64>,
    pub(super) background_remote_work: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) uncertainty_summary: Option<UncertaintySummaryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) operational_disposition: Option<OperationalDispositionView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SummaryControllerView {
    pub(super) state: Option<String>,
    pub(super) process_reason: Option<String>,
    pub(super) runtime_revision: Option<String>,
    pub(super) heartbeat_age_seconds: Option<u64>,
    pub(super) state_free_mib: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SummaryLaneView {
    pub(super) state: Option<String>,
    pub(super) progress: Option<String>,
    pub(super) intervention: Option<String>,
    pub(super) reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SummaryParticipationView {
    #[serde(deserialize_with = "de_map")]
    pub(super) lanes: BTreeMap<String, SummaryLaneView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct HealthSummaryView {
    pub(super) checked_at: Option<i64>,
    pub(super) sampled_at: Option<i64>,
    pub(super) issue_count: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) pending_work_totals: Option<PendingTotalsView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) controller: SummaryControllerView,
    #[serde(deserialize_with = "de_default")]
    pub(super) participation: SummaryParticipationView,
    #[serde(deserialize_with = "de_default")]
    pub(super) historical_reconciliation: HistoricalUncertaintyView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) answerloop: Option<AnswerLoopStripView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery: Option<OriginDeliveryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery_windows: Option<OriginDeliveryWindowsView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) request_activity: Option<RequestActivityView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) issues: Vec<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) warnings: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ServiceCheckView {
    pub(super) timer_active: Option<bool>,
    pub(super) checked: Option<bool>,
    pub(super) enabled: Option<bool>,
    pub(super) unit_file_state: Option<String>,
    pub(super) timer_unit_file_state: Option<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) dangling_wants_links: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct PrelaunchStormView {
    pub(super) kind: Option<String>,
    pub(super) attempts: Option<u64>,
    pub(super) reason: Option<String>,
    pub(super) last_at: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RepairCountsView {
    pub(super) eligible: Option<u64>,
    pub(super) ineligible: Option<u64>,
    pub(super) applied: Option<u64>,
    pub(super) skipped: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RepairRestorationView {
    pub(super) prior_runtime: Option<String>,
    pub(super) health_timer: Option<String>,
    pub(super) enablement: Option<String>,
    pub(super) pause_state: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) failure_code: Option<String>,
    pub(super) runtime: Option<String>,
    pub(super) manager_action: Option<String>,
    pub(super) verified: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RepairRowView {
    pub(super) operation_id: Option<i64>,
    pub(super) kind: Option<String>,
    pub(super) classification: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) retry_not_before: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct IneligibleSummaryRowView {
    pub(super) reason: Option<String>,
    pub(super) count: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RepairsView {
    pub(super) execution: Option<String>,
    pub(super) execution_receipt_fits: Option<bool>,
    pub(super) eligible_shown: Option<u64>,
    pub(super) eligible_omitted: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) evidence_limit: BTreeMap<String, String>,
    #[serde(deserialize_with = "de_default")]
    pub(super) counts: RepairCountsView,
    pub(super) failure: Option<Value>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) restoration: Option<RepairRestorationView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) ineligible_summary: Vec<IneligibleSummaryRowView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) applied: Vec<RepairRowView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) eligible: Vec<RepairRowView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) skipped: Vec<RepairRowView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) ineligible: Vec<RepairRowView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CredentialCustodyView {
    pub(super) status: Option<String>,
    pub(super) private_file_verified: Option<bool>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) active_native_harnesses: Vec<String>,
    pub(super) note: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct DoctorView {
    pub(super) supervision: Option<String>,
    pub(super) prelaunch_corrupt_evidence_count: Option<u64>,
    pub(super) repair_requested: Option<bool>,
    pub(super) repair_outcome: Option<String>,
    #[serde(deserialize_with = "de_default")]
    pub(super) linger: ServiceCheckView,
    #[serde(deserialize_with = "de_default")]
    pub(super) service_autostart: ServiceCheckView,
    #[serde(deserialize_with = "de_vec")]
    pub(super) prelaunch_storms: Vec<PrelaunchStormView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) repairs: RepairsView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_policy: Option<OriginPolicyView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) credential_custody: Option<CredentialCustodyView>,
    #[serde(flatten)]
    pub(super) diag: DiagnosticView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct NaturalnessView {
    pub(super) one_word_sentence_triplet: Option<bool>,
    pub(super) crammed_all_words_single_sentence: Option<bool>,
    pub(super) high_history_overlap: Option<bool>,
    pub(super) max_history_trigram_overlap_pct: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RouteView {
    pub(super) harness: Option<String>,
    pub(super) provider: Option<String>,
    pub(super) model: Option<String>,
    pub(super) winner_provider: Option<String>,
    pub(super) winner_model: Option<String>,
    pub(super) reasoning: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochUsageView {
    pub(super) input_tokens: Option<u64>,
    pub(super) output_tokens: Option<u64>,
    pub(super) cache_read_tokens: Option<u64>,
    pub(super) cache_write_tokens: Option<u64>,
    pub(super) reasoning_tokens: Option<u64>,
    pub(super) reported_calls: Option<u64>,
    pub(super) executed_calls: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct QualityTelemetryView {
    pub(super) select_tie_count: Option<u64>,
    pub(super) invalid_slot_count: Option<u64>,
    pub(super) unknown_artifact_count: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) lint_tags: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct LinkedRetryView {
    pub(super) operation_id: Option<i64>,
    pub(super) state: Option<String>,
    pub(super) payload_reused: Option<bool>,
    pub(super) created_at: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct DiscardedUsageView {
    pub(super) discarded_attempts: Option<u64>,
    pub(super) attempts_with_usage: Option<u64>,
    pub(super) reported_calls: Option<u64>,
    pub(super) executed_calls: Option<u64>,
    pub(super) coverage: Option<String>,
    pub(super) input_tokens: Option<u64>,
    pub(super) output_tokens: Option<u64>,
    pub(super) cache_read_tokens: Option<u64>,
    pub(super) cache_write_tokens: Option<u64>,
    pub(super) reasoning_tokens: Option<u64>,
    #[serde(deserialize_with = "de_u64_map")]
    pub(super) by_supersession_reason: BTreeMap<String, u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochUsageSummaryView {
    pub(super) executed_calls: Option<u64>,
    pub(super) reported_calls: Option<u64>,
    pub(super) missing_usage_calls: Option<u64>,
    pub(super) coverage: Option<String>,
    pub(super) input_tokens: Option<u64>,
    pub(super) output_tokens: Option<u64>,
    pub(super) cache_read_tokens: Option<u64>,
    pub(super) cache_write_tokens: Option<u64>,
    pub(super) reasoning_tokens: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochSummaryView {
    pub(super) answer_rows: Option<u64>,
    pub(super) dispatched_answer_rows: Option<u64>,
    pub(super) unsent_answer_rows: Option<u64>,
    pub(super) graded: Option<u64>,
    pub(super) passed: Option<u64>,
    pub(super) failed: Option<u64>,
    pub(super) expired: Option<u64>,
    pub(super) pending_as_of_close: Option<u64>,
    pub(super) unknown_answer_outcomes: Option<u64>,
    pub(super) dispatched_unknown_answer_outcomes: Option<u64>,
    pub(super) challenge_observed_answered: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) usage_summary: Option<EpochUsageSummaryView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) observability_highlights: Vec<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) quality_telemetry: Option<QualityTelemetryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) discarded_usage: Option<DiscardedUsageView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AccountCloseRewardView {
    pub(super) status: Option<String>,
    pub(super) amount: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochMiningView {
    pub(super) attested: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochPrivateView {
    pub(super) txid: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochStageRouteObsView {
    pub(super) model: Option<String>,
    pub(super) winner_model: Option<String>,
    pub(super) provider: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochStageRouteEntryView {
    #[serde(deserialize_with = "de_obj")]
    pub(super) requested: Option<RouteView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) observed: Option<EpochStageRouteObsView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochSlotSummaryView {
    pub(super) slot_index: Option<i64>,
    pub(super) stage: Option<String>,
    pub(super) outcome: Option<String>,
    pub(super) reason_code: Option<String>,
    pub(super) duration_seconds: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) timeout_attribution: Option<TimeoutAttributionView>,
    pub(super) rationale_chars: Option<u64>,
    pub(super) rationale_limit: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochAnswerLoopView {
    pub(super) status: Option<String>,
    pub(super) stop_reason: Option<String>,
    pub(super) slots_executed: Option<u64>,
    pub(super) max_calls_per_run: Option<u64>,
    #[serde(deserialize_with = "de_u64_map")]
    pub(super) stages: BTreeMap<String, u64>,
    pub(super) duration_seconds: Option<u64>,
    pub(super) deadline_headroom_seconds: Option<i64>,
    pub(super) loop_headroom_at_finish_seconds: Option<i64>,
    pub(super) winner_local_select_grade: Option<u64>,
    #[serde(deserialize_with = "de_u64_map")]
    pub(super) validation_rejections: BTreeMap<String, u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) quality_telemetry: Option<QualityTelemetryView>,
    #[serde(deserialize_with = "de_map")]
    pub(super) stage_routes: BTreeMap<String, EpochStageRouteEntryView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) slots: Vec<EpochSlotSummaryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) usage: Option<EpochUsageView>,
    pub(super) usage_coverage: Option<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) observability: Option<AnswerLoopObservabilityView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochRowView {
    pub(super) operation_id: Option<i64>,
    pub(super) kind: Option<String>,
    pub(super) work_epoch: Option<u64>,
    pub(super) local_effect: Option<String>,
    pub(super) supersession_reason: Option<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) timeout_attribution: Option<TimeoutAttributionView>,
    pub(super) mode: Option<String>,
    pub(super) payload_reused: Option<bool>,
    pub(super) reused_from_operation_id: Option<i64>,
    pub(super) retry_of: Option<i64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) linked_retries: Vec<LinkedRetryView>,
    pub(super) capture_to_dispatch_seconds: Option<i64>,
    pub(super) dispatch_to_queue_seconds: Option<i64>,
    pub(super) dispatch_to_confirm_seconds: Option<i64>,
    pub(super) active_restriction_reason: Option<String>,
    pub(super) active_restriction_not_before: Option<i64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) settlement: StatusFieldView,
    #[serde(deserialize_with = "de_default")]
    pub(super) mining: EpochMiningView,
    #[serde(deserialize_with = "de_default")]
    pub(super) private: EpochPrivateView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) naturalness: Option<NaturalnessView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) answerloop: Option<EpochAnswerLoopView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) usage: Option<EpochUsageView>,
    pub(super) usage_coverage: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CloseDiscoveryView {
    pub(super) status: Option<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) probed_close_epochs: Vec<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) matched_close_epochs: Vec<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct EpochView {
    pub(super) work_epoch: Option<u64>,
    pub(super) close_epoch: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) summary: EpochSummaryView,
    #[serde(deserialize_with = "de_default")]
    pub(super) account_close_reward: AccountCloseRewardView,
    pub(super) refresh_ok: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) close_discovery: Option<CloseDiscoveryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) delivery: Option<EpochDeliveryView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) rows: Vec<EpochRowView>,
    pub(super) truncated: Option<bool>,
    pub(super) next_before: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RecentEpochsView {
    pub(super) per_epoch_limit: Option<u64>,
    pub(super) private: Option<bool>,
    pub(super) requested_epochs: Option<u64>,
    pub(super) returned_epochs: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) epochs: Vec<EpochView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationWaitView {
    pub(super) reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationReconciliationView {
    pub(super) status: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) cadence_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationRowView {
    pub(super) operation_id: Option<i64>,
    pub(super) kind: Option<String>,
    pub(super) epoch: Option<u64>,
    pub(super) state: Option<String>,
    pub(super) updated_at: Option<i64>,
    pub(super) has_job_id: Option<bool>,
    pub(super) has_txid: Option<bool>,
    pub(super) acknowledged: Option<bool>,
    pub(super) retry_of: Option<i64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) wait: OperationWaitView,
    #[serde(deserialize_with = "de_default")]
    pub(super) reconciliation: OperationReconciliationView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) naturalness: Option<NaturalnessView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OperationsListView {
    #[serde(deserialize_with = "de_vec")]
    pub(super) operations: Vec<OperationRowView>,
    pub(super) next_before: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct LogRowView {
    pub(super) at: Option<i64>,
    pub(super) event: Option<String>,
    pub(super) kind: Option<String>,
    pub(super) operation_id: Option<i64>,
    pub(super) retry_of: Option<i64>,
    pub(super) payload_reused: Option<bool>,
    pub(super) stage: Option<String>,
    pub(super) failure_class: Option<String>,
    pub(super) body_failure: Option<String>,
    pub(super) http_status: Option<u16>,
    pub(super) retry_decision: Option<String>,
    pub(super) retry_reason: Option<String>,
    pub(super) supersession_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AgentsAnswerLoopView {
    pub(super) enabled: Option<bool>,
    pub(super) pitch_count: Option<u64>,
    pub(super) max_sharpen_rounds: Option<u64>,
    #[serde(deserialize_with = "de_map")]
    pub(super) stage_routes: BTreeMap<String, RouteView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct AgentsView {
    pub(super) configuration_state: Option<String>,
    pub(super) runtime_application: Option<String>,
    #[serde(deserialize_with = "de_map")]
    pub(super) routes: BTreeMap<String, RouteView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) answer_loop: Option<AgentsAnswerLoopView>,
    pub(super) note: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReadRowView {
    pub(super) owner: Option<String>,
    pub(super) purpose: Option<String>,
    pub(super) resource: Option<String>,
    pub(super) operation_id: Option<i64>,
    pub(super) binding_revision: Option<i64>,
    pub(super) dependency: Option<String>,
    pub(super) historical: Option<bool>,
    pub(super) confirmed_finality: Option<bool>,
    pub(super) nonblocking_for_fresh_work: Option<bool>,
    pub(super) state: Option<String>,
    pub(super) in_flight: Option<bool>,
    pub(super) started_at: Option<i64>,
    pub(super) status: Option<u64>,
    pub(super) failures: Option<u64>,
    pub(super) failure_category: Option<String>,
    pub(super) last_failure_at: Option<i64>,
    pub(super) cadence_reason: Option<String>,
    pub(super) decay_cadence_seconds: Option<u64>,
    pub(super) polling_retired: Option<bool>,
    pub(super) retirement_basis: Option<String>,
    pub(super) consecutive_404: Option<u8>,
    pub(super) binding_age_seconds: Option<i64>,
    pub(super) settlement_window_closed: Option<bool>,
    pub(super) automatic_eligible: Option<bool>,
    pub(super) effective_next_at: Option<i64>,
    pub(super) effective_due_in_seconds: Option<i64>,
    pub(super) floor_source: Option<String>,
    pub(super) operation_next_at: Option<i64>,
    pub(super) reconciliation_service_not_before: Option<i64>,
    pub(super) next_at: Option<i64>,
    pub(super) last_success_at: Option<i64>,
    pub(super) reconfirming_404_streak: Option<u8>,
    pub(super) reconfirming_404_required: Option<u8>,
}

impl ReadRowView {
    pub(super) fn is_in_flight(&self) -> bool {
        self.in_flight == Some(true) || self.state.as_deref() == Some("in_flight")
    }

    pub(super) fn is_retired(&self) -> bool {
        self.polling_retired.unwrap_or_else(|| {
            self.cadence_reason.as_deref() == Some("missing_job_retired")
                || self.retirement_basis.as_deref() == Some("14d_404_streak")
                || self.decay_cadence_seconds == Some(0)
        })
    }

    pub(super) fn is_settlement_closed(&self) -> bool {
        self.cadence_reason.as_deref() == Some("settlement_window_closed")
            || self.settlement_window_closed == Some(true)
    }

    pub(super) fn reconfirming_404(&self) -> Option<(u8, u8)> {
        if self.is_in_flight() || self.is_retired() || self.is_settlement_closed() {
            return None;
        }
        Some((
            self.reconfirming_404_streak?,
            self.reconfirming_404_required?,
        ))
    }

    pub(super) fn polling_next_at(&self) -> Option<i64> {
        if self.is_in_flight() || self.is_retired() || self.is_settlement_closed() {
            return None;
        }
        if let Some(ts) = self.effective_next_at {
            return Some(ts);
        }
        if self.automatic_eligible == Some(false) {
            return None;
        }
        self.next_at
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReadsView {
    pub(super) sampled_at: Option<i64>,
    pub(super) reads_truncated: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery: Option<OriginDeliveryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) origin_delivery_windows: Option<OriginDeliveryWindowsView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) request_activity: Option<RequestActivityView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) read_schedule: Vec<ObservationScheduleView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) operational_disposition: Option<OperationalDispositionView>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) reads: Vec<ReadRowView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct TriageFiltersView {
    pub(super) lane: Option<String>,
    pub(super) epoch: Option<u64>,
    pub(super) unacknowledged: Option<bool>,
    pub(super) hide_retired: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct TriageSampleItemView {
    pub(super) corrupt_evidence_count: Option<u64>,
    pub(super) operation_id: Option<i64>,
    pub(super) epoch: Option<u64>,
    pub(super) epoch_relation: Option<String>,
    pub(super) last_http_status: Option<u64>,
    pub(super) last_error_category: Option<String>,
    pub(super) last_outcome_reason: Option<String>,
    pub(super) observations_ordered: Option<bool>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) category_history: Vec<String>,
    pub(super) polling_retired: Option<bool>,
    pub(super) retired_acknowledged: Option<bool>,
    pub(super) polling_status: Option<String>,
    pub(super) retry_of: Option<i64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) linked_retry_ids: Vec<i64>,
    pub(super) linked_retry_state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct TriageBucketView {
    pub(super) count: Option<u64>,
    pub(super) past_epoch_count: Option<u64>,
    #[serde(deserialize_with = "de_u64_map")]
    pub(super) by_lane: BTreeMap<String, u64>,
    pub(super) oldest_age_seconds: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) sample_operation_ids: Vec<i64>,
    pub(super) sample_truncated: Option<bool>,
    pub(super) active_bound_count: Option<u64>,
    pub(super) missing_job_retired_count: Option<u64>,
    pub(super) automatic_eligible: Option<bool>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) sample_items: Vec<TriageSampleItemView>,
    pub(super) recovery_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RecoveryTriageView {
    #[serde(deserialize_with = "de_obj")]
    pub(super) uncertainty_summary: Option<UncertaintySummaryView>,
    pub(super) journal_initialized: Option<bool>,
    pub(super) total_unresolved: Option<u64>,
    pub(super) actionable_count: Option<u64>,
    pub(super) in_flight_count: Option<u64>,
    pub(super) active_background_bound_count: Option<u64>,
    pub(super) retired_bound_count: Option<u64>,
    pub(super) retired_acknowledged_count: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) operational_disposition: Option<OperationalDispositionView>,
    pub(super) linked_answer_retry_enabled: Option<bool>,
    #[serde(default)]
    pub(super) linked_answer_retry_mode: Option<String>,
    pub(super) latest_observed_epoch: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) filters: TriageFiltersView,
    #[serde(deserialize_with = "de_map")]
    pub(super) buckets: BTreeMap<String, TriageBucketView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RubricVerdictView {
    pub(super) grade_a: Option<Value>,
    pub(super) grade_b: Option<Value>,
    pub(super) preserves_rules_a: Option<bool>,
    pub(super) preserves_rules_b: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InspectSlotView {
    pub(super) slot_index: Option<i64>,
    pub(super) slot_id: Option<i64>,
    pub(super) stage: Option<String>,
    pub(super) round: Option<i64>,
    pub(super) execution: Option<String>,
    pub(super) outcome: Option<String>,
    pub(super) launch_at: Option<i64>,
    pub(super) completed_at: Option<i64>,
    pub(super) parent_slot_id: Option<i64>,
    pub(super) incumbent_slot_id: Option<i64>,
    pub(super) challenger_slot_id: Option<i64>,
    pub(super) presentation_order: Option<String>,
    pub(super) decision: Option<String>,
    pub(super) reason_code: Option<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) requested_route: Option<RouteView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) observed_route: Option<RouteView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) rubric_verdict: Option<RubricVerdictView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InspectMaterialView {
    pub(super) material_id: Option<i64>,
    pub(super) role: Option<String>,
    pub(super) byte_len: Option<u64>,
    pub(super) redacted_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InspectPlanView {
    pub(super) max_calls_per_run: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InspectAnswerLoopView {
    pub(super) epoch: Option<u64>,
    pub(super) status: Option<String>,
    pub(super) stop_reason: Option<String>,
    pub(super) winner_slot_id: Option<i64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) plan: Option<InspectPlanView>,
    pub(super) run_deadline_at: Option<i64>,
    #[serde(deserialize_with = "de_opt_vec")]
    pub(super) slots: Option<Vec<InspectSlotView>>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) materials: Vec<InspectMaterialView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RecoveryInspectView {
    pub(super) operation_id: Option<i64>,
    pub(super) kind: Option<String>,
    pub(super) state: Option<String>,
    pub(super) work_key: Option<String>,
    pub(super) attempt_started_at: Option<i64>,
    pub(super) last_transition_at: Option<i64>,
    pub(super) job_id: Option<String>,
    pub(super) txid: Option<String>,
    pub(super) retry_of: Option<i64>,
    pub(super) payload_reused: Option<bool>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) linked_retries: Vec<LinkedRetryView>,
    pub(super) capture_to_dispatch_seconds: Option<i64>,
    pub(super) dispatch_to_queue_seconds: Option<i64>,
    pub(super) dispatch_to_confirm_seconds: Option<i64>,
    pub(super) active_restriction_reason: Option<String>,
    pub(super) active_restriction_not_before: Option<i64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) risk_admissions: Vec<Value>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) answerloop: Option<InspectAnswerLoopView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RecoveryAckFiltersView {
    pub(super) lane: Option<String>,
    pub(super) older_than_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RecoveryAckView {
    pub(super) batch: Option<bool>,
    pub(super) dry_run: Option<bool>,
    pub(super) bucket: Option<String>,
    pub(super) matched_count: Option<u64>,
    pub(super) selected_count: Option<u64>,
    pub(super) applied: Option<u64>,
    pub(super) truncated: Option<bool>,
    pub(super) max_batch: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) filters: RecoveryAckFiltersView,
    #[serde(deserialize_with = "de_vec")]
    pub(super) operation_ids: Vec<i64>,
    pub(super) operation_id: Option<i64>,
    pub(super) kind: Option<String>,
    pub(super) already_acknowledged: Option<bool>,
    pub(super) operator_acknowledged_at: Option<i64>,
    pub(super) binding_scoped: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateFailedSlotView {
    pub(super) slot_index: Option<u32>,
    pub(super) stage: Option<String>,
    pub(super) execution: Option<String>,
    pub(super) outcome: Option<String>,
    pub(super) reason_code: Option<String>,
    pub(super) timeout_seconds: Option<u64>,
    pub(super) elapsed_seconds: Option<u64>,
    pub(super) effective_deadline_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateComparisonView {
    pub(super) preferred: Option<String>,
    pub(super) decision: Option<String>,
    pub(super) reason_code: Option<String>,
    pub(super) select_failure: Option<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) requested_route: Option<RouteView>,
    pub(super) eligibility_assessed: Option<bool>,
    pub(super) basis: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateEffectiveLimitsView {
    pub(super) derived_calls: Option<u64>,
    pub(super) loop_max_calls: Option<u64>,
    pub(super) comparison_select_planned: Option<bool>,
    pub(super) planned_total_calls: Option<u64>,
    pub(super) run_timeout_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateBudgetClampedView {
    pub(super) derived_calls: Option<u64>,
    pub(super) effective_loop_max_calls: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateAnswerView {
    pub(super) confirmed: Option<bool>,
    pub(super) operation_id: Option<i64>,
    pub(super) start_from: Option<String>,
    pub(super) execution_disposition: Option<String>,
    pub(super) report_durability_confirmed: Option<bool>,
    pub(super) report_path: Option<String>,
    pub(super) run_id: Option<String>,
    pub(super) failure_stage: Option<String>,
    pub(super) select_failure: Option<String>,
    pub(super) stop_reason: Option<String>,
    pub(super) calls_used: Option<u64>,
    pub(super) duration_seconds: Option<u64>,
    pub(super) winner_slot_id: Option<i64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) winner_naturalness: Option<NaturalnessView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) quality_telemetry: Option<QualityTelemetryView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) simulated_local_comparison: Option<SimulateComparisonView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) failed_slot: Option<SimulateFailedSlotView>,
    pub(super) assessed_tie: Option<bool>,
    pub(super) identical_unassessed: Option<bool>,
    pub(super) pitch_count: Option<u64>,
    pub(super) max_sharpen_rounds: Option<u64>,
    #[serde(deserialize_with = "de_default")]
    pub(super) effective_limits: SimulateEffectiveLimitsView,
    #[serde(deserialize_with = "de_is_obj")]
    pub(super) budget_override: bool,
    #[serde(deserialize_with = "de_obj")]
    pub(super) budget_clamped: Option<SimulateBudgetClampedView>,
    #[serde(deserialize_with = "de_map")]
    pub(super) stage_routes: BTreeMap<String, RouteView>,
    pub(super) next_action: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateEpochRangeView {
    pub(super) start: Option<u64>,
    pub(super) end: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateRunRowView {
    pub(super) epoch: Option<u64>,
    pub(super) operation_id: Option<i64>,
    pub(super) verdict: Option<String>,
    pub(super) status: Option<String>,
    pub(super) failure_stage: Option<String>,
    pub(super) stop_reason: Option<String>,
    pub(super) calls_used: Option<u64>,
    pub(super) calls_attempted: Option<u64>,
    pub(super) planned_max_calls: Option<u64>,
    pub(super) duration_seconds: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) generation_requested_route: Option<RouteView>,
    pub(super) comparison_basis: Option<String>,
    pub(super) eligibility_assessed: Option<bool>,
    pub(super) assessed_tie: Option<bool>,
    pub(super) identical_unassessed: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) failed_slot: Option<SimulateFailedSlotView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) quality_telemetry: Option<QualityTelemetryView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SimulateBatchView {
    pub(super) confirmed: Option<bool>,
    pub(super) all_failed: Option<bool>,
    pub(super) partial: Option<bool>,
    pub(super) halted_after_unknown: Option<bool>,
    pub(super) skipped_after_unknown: Option<u64>,
    pub(super) aggregate_report_published: Option<bool>,
    pub(super) aggregate_durability_confirmed: Option<bool>,
    #[serde(deserialize_with = "de_default")]
    pub(super) epoch_range: SimulateEpochRangeView,
    pub(super) start_from: Option<String>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) skipped_epochs: Vec<u64>,
    pub(super) epochs_simulated: Option<u64>,
    pub(super) epochs_matched: Option<u64>,
    pub(super) epochs_requested: Option<u64>,
    pub(super) planned_total_calls: Option<u64>,
    pub(super) wins: Option<u64>,
    pub(super) losses: Option<u64>,
    pub(super) ties: Option<u64>,
    pub(super) assessed_ties: Option<u64>,
    pub(super) identical_unassessed: Option<u64>,
    pub(super) assessed_comparisons: Option<u64>,
    pub(super) undecided: Option<u64>,
    pub(super) errors: Option<u64>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) quality_telemetry: Option<QualityTelemetryView>,
    pub(super) total_calls: Option<u64>,
    pub(super) total_calls_used_known: Option<u64>,
    pub(super) epochs_with_unknown_calls_used: Option<u64>,
    pub(super) total_calls_attempted: Option<u64>,
    pub(super) total_duration_seconds: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) runs: Vec<SimulateRunRowView>,
    #[serde(deserialize_with = "de_map")]
    pub(super) stage_routes: BTreeMap<String, RouteView>,
    pub(super) report_path: Option<String>,
    pub(super) failure_stage: Option<String>,
    pub(super) child_report_dir: Option<String>,
    pub(super) aggregate_output: Option<String>,
    pub(super) next_action: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UpdateIdentityView {
    pub(super) version: Option<String>,
    pub(super) commit: Option<String>,
    pub(super) source_dirty: Option<String>,
    pub(super) target: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UpdateDetailsView {
    pub(super) status: Option<String>,
    pub(super) reason: Option<String>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) current: Option<UpdateIdentityView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) published: Option<UpdateIdentityView>,
    pub(super) doctor_status: Option<String>,
    pub(super) doctor_release: Option<String>,
    pub(super) dry_run: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UpdateRepairView {
    pub(super) receipt_status: Option<String>,
    pub(super) execution: Option<String>,
    pub(super) eligible_count: Option<u64>,
    pub(super) ineligible_count: Option<u64>,
    pub(super) applied_count: Option<u64>,
    pub(super) skipped_count: Option<u64>,
    pub(super) details_truncated: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) omitted: Option<RepairCountsView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) restoration: Option<RepairRestorationView>,
    pub(super) evidence_limit: Option<String>,
    pub(super) status: Option<String>,
    pub(super) reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UpdateInstallationView {
    pub(super) activation: Value,
    pub(super) service: Value,
    pub(super) failure_code: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReadinessView {
    #[serde(deserialize_with = "de_default")]
    pub(super) intervention: InterventionView,
    #[serde(deserialize_with = "de_default")]
    pub(super) work: WorkLanesView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UpdateView {
    #[serde(deserialize_with = "de_obj")]
    pub(super) release_advisory: Option<ReleaseAdvisoryView>,
    #[serde(deserialize_with = "de_default")]
    pub(super) update: UpdateDetailsView,
    #[serde(deserialize_with = "de_default")]
    pub(super) repair: UpdateRepairView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) installation: Option<UpdateInstallationView>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) readiness: Option<ReadinessView>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CommandEffect {
    Flag(bool),
    Conditional(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CommandRowView {
    pub(super) name: Option<String>,
    pub(super) network_reads: Option<CommandEffect>,
    pub(super) network_writes: Option<CommandEffect>,
    pub(super) model_calls: Option<CommandEffect>,
    pub(super) local_writes: Option<CommandEffect>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CommandsView {
    #[serde(deserialize_with = "de_vec")]
    pub(super) commands: Vec<CommandRowView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleaseRowView {
    pub(super) id: Option<String>,
    pub(super) version: Option<String>,
    pub(super) target: Option<String>,
    pub(super) size_bytes: Option<u64>,
    pub(super) modified_at: Option<i64>,
    pub(super) current: Option<bool>,
    pub(super) rollback_target: Option<bool>,
    pub(super) active_process: Option<bool>,
    pub(super) unit_or_bin_referenced: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleasesListView {
    pub(super) count: Option<u64>,
    pub(super) root: Option<String>,
    pub(super) total_bytes: Option<u64>,
    pub(super) update_in_progress: Option<bool>,
    pub(super) references_verified: Option<bool>,
    pub(super) process_scan_verified: Option<bool>,
    pub(super) reclaimable_count: Option<u64>,
    pub(super) reclaimable_bytes: Option<u64>,
    pub(super) orphaned_temp_count: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) releases: Vec<ReleaseRowView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ReleasesPruneView {
    pub(super) dry_run: Option<bool>,
    pub(super) keep: Option<u64>,
    pub(super) kept_count: Option<u64>,
    #[serde(deserialize_with = "de_opt_vec")]
    pub(super) kept: Option<Vec<Value>>,
    pub(super) pruned_count: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub(super) pruned: Vec<ReleaseRowView>,
    pub(super) reclaimed_bytes: Option<u64>,
    pub(super) unowned_temp_entries: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ServicePlanView {
    #[serde(deserialize_with = "de_vec")]
    pub(super) arguments: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InstallationStageView {
    pub(super) stage: Value,
    pub(super) activation: Value,
    pub(super) service: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ServiceUnitView {
    pub(super) active: Option<String>,
    pub(super) substate: Option<String>,
    pub(super) unit_file_state: Option<String>,
    pub(super) loaded_release: Option<String>,
    pub(super) pid: Option<u64>,
    pub(super) result: Option<String>,
    pub(super) exit_code: Option<i64>,
    pub(super) error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ServiceManagerView {
    pub(super) installed_release: Option<String>,
    #[serde(deserialize_with = "de_default")]
    pub(super) controller: ServiceUnitView,
    #[serde(deserialize_with = "de_default")]
    pub(super) health_probe: ServiceUnitView,
    #[serde(deserialize_with = "de_default")]
    pub(super) health_timer: ServiceUnitView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct InstallServiceView {
    #[serde(deserialize_with = "de_default")]
    pub(super) plan: ServicePlanView,
    #[serde(deserialize_with = "de_obj")]
    pub(super) installation: Option<InstallationStageView>,
    pub(super) stage: Value,
    pub(super) activation: Value,
    pub(super) service: Value,
    pub(super) dry_run: Option<bool>,
    #[serde(deserialize_with = "de_obj")]
    pub(super) manager: Option<ServiceManagerView>,
}
