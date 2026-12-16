//! Operator recovery inspection, refusal handling, and paged operation listing.
use super::*;

struct BatchAckResponse<'a> {
    bucket: BulkAckBucket,
    selected: &'a [AckCandidate],
    total_matching: Option<usize>,
    truncated: bool,
    lane: Option<LaneId>,
    older_than_seconds: Option<u64>,
    dry_run: bool,
    ack_at: Option<i64>,
}

/// Hard ceiling on operations acknowledged in a single `recover ack --bucket` batch.
pub const MAX_BULK_ACK_BATCH: usize = 500;
const MAX_DURATION_SECONDS: u64 = 3_650 * 86_400;
const MAX_PRELAUNCH_STORMS: usize = 10;
const PRELAUNCH_STORM_MIN_ATTEMPTS: u64 = 5;
const PRELAUNCH_STORM_WINDOW_SECONDS: i64 = 86_400;

/// Parse a strict positive human duration string such as `30s`, `15m`, `6h`, `7d`, or bare seconds.
pub fn parse_human_duration_seconds(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!(
            "invalid duration; expected positive integer with optional s/m/h/d suffix (e.g. 30m, 6h, 7d)"
        );
    }
    let last = trimmed.as_bytes()[trimmed.len() - 1];
    let (digits, mult) = match last {
        b's' | b'S' => (&trimmed[..trimmed.len() - 1], 1u64),
        b'm' | b'M' => (&trimmed[..trimmed.len() - 1], 60u64),
        b'h' | b'H' => (&trimmed[..trimmed.len() - 1], 3_600u64),
        b'd' | b'D' => (&trimmed[..trimmed.len() - 1], 86_400u64),
        b'0'..=b'9' => (trimmed, 1u64),
        _ => bail!(
            "invalid duration; expected positive integer with optional s/m/h/d suffix (e.g. 30m, 6h, 7d)"
        ),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "invalid duration; expected positive integer with optional s/m/h/d suffix (e.g. 30m, 6h, 7d)"
        );
    }
    let count: u64 = digits
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid duration; numeric value exceeds supported range"))?;
    if count == 0 {
        bail!("invalid duration; value must be at least 1 second");
    }
    let secs = count
        .checked_mul(mult)
        .filter(|total| *total <= MAX_DURATION_SECONDS)
        .ok_or_else(|| {
            anyhow::anyhow!("invalid duration; exceeds maximum supported lookback (3650d)")
        })?;
    Ok(secs)
}

/// Parse `--since` against the current wall-clock Unix timestamp.
pub fn parse_since_timestamp_now(raw: &str) -> Result<i64> {
    parse_since_timestamp(raw, now())
}

/// Parse `--since` accepting either a relative lookback duration with unit (`30m`, `6h`, `7d`, `3600s`)
/// or an explicit non-negative Unix timestamp in seconds.
pub fn parse_since_timestamp(raw: &str, reference_now: i64) -> Result<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!(
            "invalid --since value; expected Unix timestamp seconds or lookback duration (e.g. 30m, 6h, 7d)"
        );
    }
    let last = trimmed.as_bytes()[trimmed.len() - 1];
    if last.is_ascii_alphabetic() {
        let secs = parse_human_duration_seconds(trimmed)?;
        let delta = i64::try_from(secs).unwrap_or(i64::MAX);
        return Ok(reference_now.saturating_sub(delta).max(0));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "invalid --since value; expected Unix timestamp seconds or lookback duration (e.g. 30m, 6h, 7d)"
        );
    }
    let ts: i64 = trimmed.parse().map_err(|_| {
        anyhow::anyhow!("invalid --since Unix timestamp; value exceeds supported range")
    })?;
    Ok(ts)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoricalPayloadStatus {
    None,
    PreparedOnly,
    PossiblySent,
    ConfirmedSubmitted,
}

impl HistoricalPayloadStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PreparedOnly => "prepared_only",
            Self::PossiblySent => "possibly_sent",
            Self::ConfirmedSubmitted => "confirmed_submitted",
        }
    }

    pub(crate) const fn baseline_label(self) -> &'static str {
        match self {
            Self::ConfirmedSubmitted => "historical_submitted",
            Self::PossiblySent => "historical_possibly_sent",
            Self::PreparedOnly | Self::None => "historical_prepared",
        }
    }

    pub(crate) fn classify(op: &Operation, has_answer: bool) -> Self {
        if !has_answer {
            return Self::None;
        }
        match OperationState::parse(&op.state) {
            Some(
                OperationState::Queued
                | OperationState::IncludedPending
                | OperationState::Confirmed
                | OperationState::Completed
                | OperationState::Final,
            ) => Self::ConfirmedSubmitted,
            Some(
                OperationState::Rejected
                | OperationState::Refused
                | OperationState::Expired
                | OperationState::Stale,
            ) if op.job_id.is_some() || op.txid.is_some() => Self::ConfirmedSubmitted,
            Some(OperationState::Dispatching | OperationState::Unknown) => Self::PossiblySent,
            _ => Self::PreparedOnly,
        }
    }
}

pub(crate) fn classify_historical_answer_payload(
    op: &Operation,
    has_answer: bool,
) -> HistoricalPayloadStatus {
    HistoricalPayloadStatus::classify(op, has_answer)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OperationsFilter<'a> {
    pub kind: Option<LaneId>,
    pub state: Option<&'a str>,
    pub outstanding: bool,
    pub epoch: Option<u64>,
    pub since: Option<i64>,
    pub unacknowledged: bool,
    pub before: Option<i64>,
    pub limit: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TriageFilter {
    pub lane: Option<LaneId>,
    pub epoch: Option<u64>,
    pub unacknowledged: bool,
    pub hide_retired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkAckBucket {
    HistoricalUnboundUnacknowledged,
    Retired404,
}

impl BulkAckBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HistoricalUnboundUnacknowledged => "historical_unbound_unacknowledged",
            Self::Retired404 => "retired_404",
        }
    }
}

pub(super) fn parse_lane_id(raw: &str) -> Option<LaneId> {
    LaneId::ALL.into_iter().find(|lane| lane.as_str() == raw)
}

fn safe_native_reason_code(value: &Value) -> Option<&'static str> {
    serde_json::from_value::<crate::solver::contract::NativeReasonCode>(value.clone())
        .ok()
        .map(crate::solver::contract::NativeReasonCode::as_str)
}

/// Closed allowlist for `operation_evidence.evidence` (`error_category` / `reason`)
/// so unrecognized or corrupted journal text can never leak onto public diagnostic views.
fn is_positive_outcome_label(label: &str) -> bool {
    matches!(
        label,
        "queued" | "included" | "completed" | "confirmed" | "final" | "checkpoint_reported"
    )
}

struct TriageDiagnosticTail {
    last_http_status: Option<u16>,
    last_error_category: Option<&'static str>,
    last_error_source: Option<&'static str>,
    last_outcome_reason: Option<&'static str>,
    last_outcome_source: Option<&'static str>,
    category_history: Vec<String>,
    observations_ordered: bool,
    last_observed_at: Option<i64>,
}

fn triage_source_name(seq: u8) -> &'static str {
    match seq {
        0 => "operation_evidence",
        1 => "read_state",
        _ => "model_attempt",
    }
}

fn safe_operation_evidence_label(raw: &str) -> &'static str {
    match raw {
        "queued" => "queued",
        "included" => "included",
        "confirmed" => "confirmed",
        "final" => "final",
        "checkpoint_reported" => "checkpoint_reported",
        "unresolved" => "unresolved",
        "proven_not_accepted" => "proven_not_accepted",
        "bound_job_expired" => "bound_job_expired",
        "completed" => "completed",
        "transport_unknown" => "transport_unknown",
        "unknown" => "unknown",
        "rejected" => "rejected",
        "refused" => "refused",
        "policy_refusal" => "policy_refusal",
        "pre_enqueue_refusal" => "pre_enqueue_refusal",
        "rate_limited" => "rate_limited",
        "not_found" => "not_found",
        "service_unavailable" => "service_unavailable",
        "bad_gateway" => "bad_gateway",
        "gateway_timeout" => "gateway_timeout",
        "upstream_error" => "upstream_error",
        "upstream_rejected" => "upstream_rejected",
        "authentication_rejected" => "authentication_rejected",
        "permission_denied" => "permission_denied",
        "endpoint_halted" => "endpoint_halted",
        "redirect_refused" => "redirect_refused",
        "request_timeout" => "request_timeout",
        "request_rejected" => "request_rejected",
        "gone" => "gone",
        "timeout" => "timeout",
        "connect" => "connect",
        "request" => "request",
        "body_interrupted" => "body_interrupted",
        "response_too_large" => "response_too_large",
        "invalid_json" => "invalid_json",
        "credential_echo_redacted" => "credential_echo_redacted",
        "http_status" => "http_status",
        crate::protocol::BOUND_JOB_EXPIRY_CONFLICT => crate::protocol::BOUND_JOB_EXPIRY_CONFLICT,
        _ => "unrecognized_reason",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BulkAckChangeWitness {
    database_id: String,
    journal_device: Option<u64>,
    journal_inode: Option<u64>,
    dispatch_sequence: i64,
    control_generation: i64,
    paused: bool,
    max_operation_id: Option<i64>,
    max_event_id: Option<i64>,
    routing_profile_digest: Option<String>,
    runtime_policy_digest: Option<String>,
    lane_participation_digest: Option<String>,
    lane_observations_digest: String,
    judge_observed_at: Option<i64>,
    judge_valid_until: Option<i64>,
}

#[derive(Clone, Debug)]
struct PlannedAckCandidate {
    id: i64,
    kind: LaneId,
    work_key: String,
    epoch: Option<u64>,
    created_at: i64,
    updated_at: i64,
    binding_revision: Option<i64>,
}

/// Read-only preselected bulk-ack plan bound to verified journal file identity, an
/// independent SQLite `PRAGMA data_version` change observer, and an O(1) change witness
/// covering all eligibility inputs so writer-locked apply performs strictly O(<= 500) PK checks.
pub struct BulkAckPlan {
    bucket: BulkAckBucket,
    candidates: Vec<PlannedAckCandidate>,
    truncated: bool,
    has_judge_candidates: bool,
    precomputed_lane_totals: [Option<UncertaintyAccounting>; LaneId::COUNT],
    precomputed_strict_blocked: Option<bool>,
    witness: BulkAckChangeWitness,
    observer: Store,
    observer_data_version: i64,
}

struct RetiredAckCheckContext {
    facts_snapshot: Option<inspection::SnapshotFacts>,
    policy: Option<Value>,
    effective_config: Option<Config>,
    decay_contexts: [Option<projection::RemoteWorkContext>; LaneId::COUNT],
    per_lane_totals: [Option<UncertaintyAccounting>; LaneId::COUNT],
    finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]>,
    strict_blocked: Option<bool>,
}

struct Retired404Collection {
    selected: Vec<AckCandidate>,
    total_matching: Option<usize>,
    truncated: bool,
    per_lane_totals: [Option<UncertaintyAccounting>; LaneId::COUNT],
    strict_blocked: Option<bool>,
}

struct AckCandidate {
    id: i64,
    kind: LaneId,
    work_key: String,
    epoch: Option<u64>,
    created_at: i64,
    updated_at: i64,
    binding_revision: Option<i64>,
}

pub fn recovery_refusal(config_path: &Path, operation: i64, apply: Option<&str>) -> Result<Value> {
    recovery_refusal_with_guard(config_path, operation, apply, None)
}

pub fn recovery_refusal_with_guard(
    config_path: &Path,
    operation: i64,
    apply: Option<&str>,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let _configuration = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load_metadata(config_path)?;
    let store = Store::read_only(&config)?.context("journal not initialized")?;
    store.routing_change_allowed(&config)?;
    let revision = digest(Config::read_file_bytes(config_path)?);
    let (mut preview, audit) = {
        let snapshot = store.db.unchecked_transaction()?;
        let out = Store::refusal_preview(&snapshot, operation, &revision)?;
        snapshot.commit()?;
        out
    };
    let Some(token) = apply else {
        return Ok(preview);
    };
    if preview["state"] == "refused"
        && audit.as_ref().is_some_and(|audit| {
            audit["source"] == "operator_retained_refusal"
                && audit["preview_token"].as_str() == Some(token)
        })
    {
        preview["dry_run"] = json!(false);
        preview["resolved"] = json!(true);
        preview["already_resolved"] = json!(true);
        preview["reason"] = json!("already_resolved");
        return Ok(preview);
    }
    if preview["eligible"] != true {
        return Err(RefusalRecoveryError("refusal_recovery_ineligible").into());
    }
    if preview["preview_token"].as_str() != Some(token) {
        return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
    }
    drop(store);
    let (_account, _gate, mut store) = AccountLock::acquire_existing_nonmutating(&config)?;
    store.routing_change_allowed(&config)?;
    store.resolve_refusal_with_guard(operation, &revision, token, guard)
}

/// Apply only the frozen preview. The stopped-writer guards and each operation's
/// token determine whether that exact candidate can still be repaired.
pub(crate) fn doctor_repairs(config_path: &Path, apply: Option<&Value>) -> Result<Value> {
    let _configuration = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load_metadata(config_path)?;
    let revision = digest(Config::read_file_bytes(config_path)?);
    if apply.is_some_and(|expected| expected["config_revision"].as_str() != Some(revision.as_str()))
    {
        return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
    }
    let mut report = json!({"config_revision":revision,"eligible":[],"ineligible":[],
        "applied":[],"skipped":[],"failure":null,
        "restoration":{"manager_action":"none","runtime":"unchanged","verified":null}});
    let Some(store) = Store::read_only(&config)? else {
        if apply.is_some() {
            return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
        }
        return Ok(report);
    };
    store.routing_change_allowed(&config)?;
    let Some(apply) = apply else {
        let snapshot = store.db.unchecked_transaction()?;
        let (mut eligible, ineligible) = Store::refusal_candidates(&snapshot, &revision)?;
        let (identity, _) = Store::identity_normalization_preview(&snapshot, &revision)?;
        if identity["eligible"] == true {
            eligible.push(identity);
        }
        report["eligible"] = Value::Array(eligible);
        report["ineligible"] = Value::Array(ineligible);
        snapshot.commit()?;
        return Ok(report);
    };
    let eligible = apply["eligible"]
        .as_array()
        .context(RefusalRecoveryError("repair_report_invalid"))?;
    // Writer acquisition may bind a new routing profile. That must not reset
    // observations as a side effect of local identity normalization.
    if eligible.iter().any(|row| row["kind"] == "identity")
        && store.routing_status(&config)?["matches_config"] != true
    {
        return Err(RefusalRecoveryError("identity_evidence_changed").into());
    }
    drop(store);
    let (_account, mut store) = AccountLock::acquire(&config)
        .map_err(|error| error.context(RefusalRecoveryError("doctor_account_unavailable")))?;
    let _gate = AccountAdmissionGuard::acquire(&config)?;
    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    let mut failure = None;
    for preview in eligible {
        if failure.is_some() {
            skipped.push(skipped_doctor_repair(preview, "earlier_repair_failed"));
            continue;
        }
        let identity = preview["kind"] == "identity";
        let result = match (
            identity,
            preview["operation_id"].as_i64(),
            preview["preview_token"].as_str(),
        ) {
            (true, _, Some(token)) => store.normalize_legacy_identity(&revision, token),
            (false, Some(id), Some(token)) => store.resolve_refusal(id, &revision, token),
            _ => Err(RefusalRecoveryError("repair_report_invalid").into()),
        };
        match result {
            Ok(result) if result["applied"] == true => applied.push(result),
            Ok(result) => skipped.push(result),
            Err(error) => {
                let code = if let Some(error) = error.downcast_ref::<RefusalRecoveryError>() {
                    error.0
                } else if identity {
                    "identity_normalization_failed"
                } else if error.downcast_ref::<MissingRefusalOperation>().is_some() {
                    "refusal_recovery_ineligible"
                } else {
                    "refusal_recovery_failed"
                };
                if !matches!(
                    code,
                    "identity_evidence_changed"
                        | "refusal_recovery_conflict"
                        | "refusal_recovery_ineligible"
                ) {
                    failure = Some(code);
                }
                skipped.push(skipped_doctor_repair(preview, code));
            }
        }
    }
    report["applied"] = Value::Array(applied);
    report["skipped"] = Value::Array(skipped);
    report["failure"] = json!(failure);
    report["execution"] = json!(if failure.is_some() {
        "partial"
    } else {
        "complete"
    });
    Ok(report)
}

pub(crate) fn skipped_doctor_repair(preview: &Value, reason: &str) -> Value {
    json!({"operation_id":preview["operation_id"],"kind":preview["kind"],
        "classification":preview["classification"],"eligible":false,"applied":false,"reason":reason})
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SimulationSelectionOverrides<'a> {
    pub(crate) user_guidance: Option<&'a str>,
    pub(crate) rubric: Option<&'a str>,
    pub(crate) sharpen_guidance: Option<&'a str>,
    pub(crate) select_guidance: Option<&'a str>,
    pub(crate) default_rubric: Option<&'a str>,
    pub(crate) default_rubric_unavailable: bool,
    pub(crate) default_sharpen_guidance: Option<&'a str>,
    pub(crate) default_sharpen_unavailable: bool,
    pub(crate) require_submitted: bool,
}

impl Store {
    #[cfg(test)]
    pub(crate) fn inspect(&self, id: i64) -> Result<Value> {
        self.inspect_with_config(None, id)
    }

    pub(crate) fn inspect_with_config(&self, config: Option<&Config>, id: i64) -> Result<Value> {
        let op = self.operation(id)?.context("operation not found")?;
        let policy = self.db.query_row("SELECT policy,evidence,dispatch_sequence,blocked_since,resolution FROM operation_evidence WHERE operation_id=?1",
            [id], |r| Ok(json!({"captured_policy":r.get::<_,Option<String>>(0)?,
                "evidence":r.get::<_,Option<String>>(1)?,"dispatch_sequence":r.get::<_,Option<i64>>(2)?,
                "blocked_since":r.get::<_,Option<i64>>(3)?,"resolution":r.get::<_,Option<String>>(4)?}))).optional()?;
        let candidates = self
            .db
            .query_row(
                "SELECT candidates,truncated FROM operation_candidates WHERE operation_id=?1",
                [id],
                |r| {
                    Ok(json!({"untrusted":true,"candidates":r.get::<_,String>(0)?,
                "truncated":r.get::<_,bool>(1)?}))
                },
            )
            .optional()?;
        let window: (i64, i64) = self.db.query_row(
            "SELECT created_at,updated_at FROM operations WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let identity_text: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity_text)?;
        let mut admissions = if self.has_table("risk_admissions")? {
            let mut statement = self.db.prepare(
                "SELECT dispatch_sequence,policy,revision,blocker_ids,retry_of,manual_grant_id,admitted_at
                FROM risk_admissions WHERE operation_id=?1 ORDER BY dispatch_sequence",
            )?;
            statement.query_map([id], |r| Ok(json!({
                "dispatch_sequence":r.get::<_,i64>(0)?,"policy":r.get::<_,String>(1)?,
                "revision":r.get::<_,String>(2)?,"blocker_ids":r.get::<_,String>(3)?,
                "retry_of":r.get::<_,Option<i64>>(4)?,"manual_grant_id":r.get::<_,Option<i64>>(5)?,
                "admitted_at":r.get::<_,i64>(6)?,
            })))?.collect::<std::result::Result<Vec<_>,_>>()?
        } else {
            Vec::new()
        };
        if self.has_table("risk_historical_answers")? {
            let mut query = self.db.prepare(
                "SELECT operation_id,accepted_answer_id FROM risk_historical_answers
                WHERE dispatch_sequence=?1 ORDER BY operation_id",
            )?;
            for admission in &mut admissions {
                let links = query
                    .query_map(
                        [admission["dispatch_sequence"]
                            .as_i64()
                            .context("risk sequence missing")?],
                        |row| {
                            Ok(HistoricalAnswer {
                                operation_id: row.get(0)?,
                                accepted_answer_id: row.get(1)?,
                            })
                        },
                    )?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                admission["historical_unknown_answers"] = serde_json::to_value(links)?;
            }
        }
        if self.has_table("risk_accounting_snapshots")? {
            for admission in &mut admissions {
                let sequence = admission["dispatch_sequence"]
                    .as_i64()
                    .context("risk sequence missing")?;
                let snapshot: Option<(i64, u64, u64, u64)> = self
                    .db
                    .query_row(
                        "SELECT witness_revision,unresolved_count,eligible_count,exempt_count
                     FROM risk_accounting_snapshots WHERE dispatch_sequence=?1",
                        [sequence],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                if let Some((revision, total, eligible, exempt)) = snapshot {
                    let mut query = self.db.prepare(
                        "SELECT e.original_id,e.accepted_answer_id
                         FROM historical_answer_accounting_events e
                         WHERE e.revision<=?1 AND e.accepted_answer_id IS NOT NULL AND ?2>0
                         AND NOT EXISTS(SELECT 1 FROM historical_answer_accounting_events newer
                            WHERE newer.original_id=e.original_id
                            AND newer.revision>e.revision AND newer.revision<=?1)
                         ORDER BY e.original_id LIMIT ?3",
                    )?;
                    let examples = query
                        .query_map(
                            params![revision, exempt, HISTORICAL_EXAMPLE_LIMIT as i64],
                            |r| {
                                Ok(HistoricalAnswer {
                                    operation_id: r.get(0)?,
                                    accepted_answer_id: r.get(1)?,
                                })
                            },
                        )?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    admission["accounting"] = json!({
                        "witness_revision":revision,"unresolved_count":total,
                        "historical_eligible_count":eligible,"capacity_exempt_count":exempt,
                        "own_charged_count":total-exempt,"blocker_ids_scope":"account_uncertainty",
                    });
                    admission["historical_unknown_answers_truncated"] =
                        json!(exempt > examples.len() as u64);
                    admission["historical_unknown_answer_count"] = json!(exempt);
                    admission["historical_unknown_answers"] = serde_json::to_value(examples)?;
                }
            }
        }
        let linkage: Option<(i64, bool)> = if self.has_table("operation_links")? {
            self.db
                .query_row(
                    "SELECT retry_of,payload_reused FROM operation_links WHERE operation_id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
        } else {
            None
        };
        let linked_retries = if self.has_table("operation_links")? {
            inspection::linked_retries_for_operation(&self.db, id)?
        } else {
            Vec::new()
        };
        let has_timing = self.has_table("operation_timing")?;
        let has_events = self.has_table("events")?;
        let has_restrictions = self.has_table("request_restrictions")?;
        let has_read_state = self.has_table("read_state")?;
        let timing_diag = inspection::load_operation_timing_diagnostics(
            &self.db, has_timing, has_events, id, &op.state, window.1,
        )?;
        let id_keys = inspection::diagnostic_identity_keys(self);
        let inspect_at = now();
        let needs_bound_ctx = (op.txid.is_some() || op.job_id.is_some())
            && matches!(
                op.state.as_str(),
                "loop_active"
                    | "generating"
                    | "generated"
                    | "prepared"
                    | "retry"
                    | "queued"
                    | "unknown"
                    | "confirmed"
            );
        let snapshot = if needs_bound_ctx {
            inspection::SnapshotFacts::load(&self.db, inspect_at).ok()
        } else {
            None
        };
        let lane_contexts = match (config, snapshot.as_ref()) {
            (Some(cfg), Some(_)) => {
                let accounting = accounting::AccountingReadSnapshot::load(&self.db, cfg)?;
                Some([
                    self.remote_work_context(cfg, LaneId::Answer, inspect_at, &accounting)?,
                    self.remote_work_context(cfg, LaneId::Judge, inspect_at, &accounting)?,
                    self.remote_work_context(cfg, LaneId::Mine, inspect_at, &accounting)?,
                ])
            }
            _ => None,
        };
        let active_restriction = inspection::load_active_operation_restriction(
            &self.db,
            inspection::ActiveRestrictionQuery {
                has_timing,
                has_restrictions,
                has_read_state,
                identity: id_keys.as_ref(),
                bound: snapshot
                    .as_ref()
                    .map(|snap| inspection::BoundRestrictionContext {
                        store: self,
                        snapshot: snap,
                        config,
                        lane_contexts: lane_contexts.as_ref(),
                    }),
                operation_id: id,
                kind: op.kind.as_str(),
                state: &op.state,
                next_at: op.next_at,
                job_id: op.job_id.as_deref(),
                txid: op.txid.as_deref(),
                at: inspect_at,
            },
        )?;
        let mut out = json!({"private":true,"operation_id":id,"kind":op.kind,"state":op.state,
            "identity":{"chain":identity["chain"],"address":identity["address"],"origin":identity["base_url"]},
            "input_digest":digest(serde_json::to_vec(&op.request)?),
            "work_key":op.key,"request":op.request,"result":op.result,"payload":op.payload,
            "payload_digest":op.payload.as_ref().map(serde_json::to_vec).transpose()?.map(digest),
            "job_id":op.job_id,"txid":op.txid,"attempt_started_at":window.0,"last_transition_at":window.1,
            "capture_to_dispatch_seconds":timing_diag.capture_to_dispatch_seconds,
            "dispatch_to_queue_seconds":timing_diag.dispatch_to_queue_seconds,
            "dispatch_to_confirm_seconds":timing_diag.dispatch_to_confirm_seconds,
            "untrusted_identifier_candidates":candidates,
            "risk_admissions":admissions,"retry_of":linkage.map(|l| l.0),
            "payload_reused":linkage.map(|l| l.1).unwrap_or(false),
            "linked_retries":linked_retries,
            "details":policy,"binding_requirement":"persisted request identifier and authoritative terminal response; similarity is insufficient"});
        if let Some((reason, not_before)) = active_restriction {
            out["active_restriction_reason"] = json!(reason);
            out["active_restriction_not_before"] = json!(not_before);
        }
        if let Some(answerloop) = self.answerloop_inspection(id)? {
            out["answerloop"] = answerloop;
        }
        Ok(out)
    }

    pub(crate) fn epoch_range_has_native_answer_candidate(
        &self,
        start_epoch: u64,
        end_epoch: u64,
    ) -> Result<bool> {
        let start = i64::try_from(start_epoch).unwrap_or(i64::MAX);
        let end = i64::try_from(end_epoch).unwrap_or(i64::MAX);
        let strict_ep = sql_strict_solver_epoch_expr("o.request");
        let sql = format!(
            "SELECT EXISTS(
                SELECT 1 FROM operations o
                WHERE o.kind='answer'
                  AND {strict_ep} BETWEEN ?1 AND ?2
                  AND NOT EXISTS(SELECT 1 FROM answerloop_run r WHERE r.operation_id=o.id)
             )"
        );
        Ok(self.db.query_row(&sql, params![start, end], |r| r.get(0))?)
    }

    pub(crate) fn canonical_answer_operation_for_epoch_with_overrides(
        &self,
        epoch: u64,
        overrides: SimulationSelectionOverrides<'_>,
    ) -> Result<Option<i64>> {
        let ep = i64::try_from(epoch).map_err(|_| {
            anyhow::anyhow!("epoch {epoch} exceeds supported range (max {})", i64::MAX)
        })?;
        let strict_epoch = sql_strict_solver_epoch_expr("request");
        let mut stmt = self.db.prepare(&format!(
            "SELECT id
             FROM operations
             WHERE kind='answer'
               AND {strict_epoch}=?1
               AND json_type(CASE WHEN json_valid(request) THEN request ELSE '{{}}' END,'$.solver.words')='array'
             ORDER BY id DESC"
        ))?;
        let mut best: Option<(u8, i64)> = None;
        let mut rows = stmt.query([ep])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let Ok(Some(op)) = self.operation(id) else {
                continue;
            };
            let submitted_answer = op
                .payload
                .as_ref()
                .and_then(|p| p.get("answer"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let payload_status =
                classify_historical_answer_payload(&op, submitted_answer.is_some());
            if overrides.require_submitted
                && payload_status != HistoricalPayloadStatus::ConfirmedSubmitted
            {
                continue;
            }
            let Ok(origin_id) = self.payload_origin_operation_id(id) else {
                continue;
            };
            let origin_op = if origin_id == id {
                None
            } else {
                let Ok(Some(origin)) = self.operation(origin_id) else {
                    continue;
                };
                Some(origin)
            };
            let is_answerloop_origin = Self::is_answerloop_operation_in(&self.db, origin_id)?;
            let effective_guidance: Option<(String, String, String, String)> =
                if is_answerloop_origin {
                    if !matches!(self.answerloop_run(origin_id), Ok(Some(_))) {
                        continue;
                    }
                    let Ok(mats) = self.answerloop_materials_by_role(origin_id) else {
                        continue;
                    };
                    let core = mats
                        .get("guidance_core")
                        .and_then(|v| v.as_deref())
                        .filter(|s| !s.trim().is_empty());
                    let role_ok = |role: &str, overridden: bool| {
                        overridden || matches!(mats.get(role), Some(Some(_)))
                    };
                    let user = overrides
                        .user_guidance
                        .or_else(|| mats.get("guidance_user").and_then(|v| v.as_deref()));
                    let rubric = overrides
                        .rubric
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            mats.get("rubric")
                                .and_then(|v| v.as_deref())
                                .filter(|s| !s.trim().is_empty())
                        });
                    let sharpen = overrides
                        .sharpen_guidance
                        .or_else(|| mats.get("guidance_sharpen").and_then(|v| v.as_deref()));
                    if let (Some(core), Some(user), Some(rubric), Some(sharpen)) =
                        (core, user, rubric, sharpen)
                        && role_ok("guidance_select", overrides.select_guidance.is_some())
                    {
                        Some((
                            core.to_owned(),
                            user.to_owned(),
                            rubric.to_owned(),
                            sharpen.to_owned(),
                        ))
                    } else {
                        None
                    }
                } else {
                    let core = origin_op
                        .as_ref()
                        .and_then(|origin| {
                            origin.request["solver"]
                                .get("core_guidance")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            op.request["solver"]
                                .get("core_guidance")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        });
                    let user = overrides.user_guidance.unwrap_or_else(|| {
                        origin_op
                            .as_ref()
                            .and_then(|origin| {
                                origin.request["solver"]
                                    .get("guidance")
                                    .and_then(Value::as_str)
                            })
                            .or_else(|| {
                                op.request["solver"].get("guidance").and_then(Value::as_str)
                            })
                            .unwrap_or("")
                    });
                    if (overrides.rubric.is_none() && overrides.default_rubric_unavailable)
                        || (overrides.sharpen_guidance.is_none()
                            && overrides.default_sharpen_unavailable)
                    {
                        None
                    } else {
                        let rubric = overrides
                            .rubric
                            .or(overrides.default_rubric)
                            .unwrap_or(crate::answerloop::BUNDLED_RUBRIC);
                        let sharpen = overrides
                            .sharpen_guidance
                            .or(overrides.default_sharpen_guidance)
                            .unwrap_or(crate::answerloop::BUNDLED_SHARPEN_GUIDANCE);
                        core.map(|c| {
                            (
                                c.to_owned(),
                                user.to_owned(),
                                rubric.to_owned(),
                                sharpen.to_owned(),
                            )
                        })
                    }
                };
            let Some((
                effective_core_guidance,
                effective_user_guidance,
                effective_rubric,
                effective_sharpen_guidance,
            )) = effective_guidance
            else {
                continue;
            };
            let solver_val = &op.request["solver"];
            let words: Option<Vec<String>> = solver_val["words"]
                .as_array()
                .and_then(|arr| arr.iter().map(|v| v.as_str().map(str::to_owned)).collect());
            let history: Option<Vec<String>> = match solver_val.get("history") {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(arr)) => {
                    arr.iter().map(|v| v.as_str().map(str::to_owned)).collect()
                }
                Some(_) => None,
            };
            let (Some(min_chars), Some(max_chars), Some(words), Some(history)) = (
                solver_val["min_chars"]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok()),
                solver_val["max_chars"]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok()),
                words,
                history,
            ) else {
                continue;
            };
            let task_eligible = if overrides.require_submitted {
                submitted_answer.is_some_and(|incumbent| {
                    crate::solver::contract::SharpenTask::new(crate::solver::SharpenRequest {
                        id: "x".repeat(256),
                        epoch,
                        words,
                        min_chars,
                        max_chars,
                        history,
                        incumbent_draft: incumbent.to_owned(),
                        round: 1,
                        rubric: effective_rubric,
                        guidance: effective_user_guidance,
                        core_guidance: effective_core_guidance,
                        sharpen_guidance: effective_sharpen_guidance,
                        critique_context: String::new(),
                    })
                    .is_ok()
                })
            } else {
                crate::solver::contract::AnswerTask::new_answerloop_pitch(
                    crate::solver::SolverRequest {
                        id: "x".repeat(256),
                        kind: LaneId::Answer,
                        epoch,
                        words,
                        min_chars,
                        max_chars,
                        assignment: None,
                        candidate: None,
                        history,
                        guidance: effective_user_guidance,
                        core_guidance: effective_core_guidance,
                        candidate_author: None,
                        author_history: None,
                    },
                )
                .is_ok()
            };
            if !task_eligible {
                continue;
            }
            let tier = match payload_status {
                HistoricalPayloadStatus::ConfirmedSubmitted => 0,
                HistoricalPayloadStatus::PossiblySent => 1,
                HistoricalPayloadStatus::PreparedOnly => 2,
                HistoricalPayloadStatus::None => 3,
            };
            if best.is_none_or(|(best_tier, _)| tier < best_tier) {
                best = Some((tier, id));
                if tier == 0 {
                    break;
                }
            }
        }
        Ok(best.map(|(_, id)| id))
    }

    #[cfg(test)]
    pub(crate) fn operations_list(
        &self,
        config: &Config,
        kind: Option<LaneId>,
        state: Option<&str>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Value> {
        self.operations_list_filtered(config, kind, state, None, before, limit)
    }

    #[cfg(test)]
    pub(crate) fn operations_list_filtered(
        &self,
        config: &Config,
        kind: Option<LaneId>,
        state: Option<&str>,
        epoch: Option<u64>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Value> {
        self.operations_list_query(
            config,
            OperationsFilter {
                kind,
                state,
                outstanding: false,
                epoch,
                since: None,
                unacknowledged: false,
                before,
                limit,
            },
        )
    }

    pub(crate) fn operations_list_query(
        &self,
        config: &Config,
        filter: OperationsFilter<'_>,
    ) -> Result<Value> {
        let OperationsFilter {
            kind,
            state,
            outstanding,
            epoch,
            since,
            unacknowledged,
            before,
            limit,
        } = filter;
        validate_page(before, limit)?;
        if outstanding && state.is_some() {
            bail!("--outstanding cannot be combined with --state");
        }
        if since.is_some_and(|ts| ts < 0) {
            bail!("invalid --since timestamp; must be non-negative");
        }
        if state.is_some_and(|state| {
            state.is_empty()
                || state.len() > 64
                || !state.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) {
            bail!("invalid operation state filter");
        }
        let snapshot = self.db.unchecked_transaction()?;
        let current = now();
        let waits = self.wait_evidence()?;
        let (link_columns, link_join) = if self.has_table("operation_links")? {
            (
                "l.retry_of,COALESCE(l.payload_reused,0)",
                "LEFT JOIN operation_links l ON l.operation_id=o.id",
            )
        } else {
            ("NULL,0", "")
        };
        let (evidence_columns, evidence_join, model_column, ack_expr, policy_col) = if self
            .has_table("operation_evidence")?
        {
            (
                "e.blocked_since,e.model_deadline,e.http_deadline",
                "LEFT JOIN operation_evidence e ON e.operation_id=o.id",
                "e.model_attempt",
                "CASE WHEN e.policy IS NOT NULL AND json_valid(e.policy) AND json_type(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END)='object' AND json_type(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.operator_acknowledged_at')='integer' AND typeof(json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.operator_acknowledged_at'))='integer' THEN json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.operator_acknowledged_at') ELSE NULL END",
                "e.policy",
            )
        } else {
            ("NULL,NULL,NULL", "", "NULL", "NULL", "NULL")
        };
        let (timing_column, timing_join) = if self.has_table("operation_timing")? {
            (
                "t.retry_not_before",
                "LEFT JOIN operation_timing t ON t.operation_id=o.id",
            )
        } else {
            ("NULL", "")
        };
        let epoch_i64 = match epoch {
            Some(ep) => Some(i64::try_from(ep).map_err(|_| {
                anyhow::anyhow!(
                    "epoch filter {ep} exceeds supported range (max {})",
                    i64::MAX
                )
            })?),
            None => None,
        };
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        let non_terminal_sql = OperationState::NON_TERMINAL_SQL_IN_LIST;
        let mut statement = self.db.prepare(&format!(
            "SELECT o.id,o.kind,o.state,
                {strict_epoch},
                o.created_at,o.updated_at,o.next_at,o.generation,
                o.job_id IS NOT NULL,o.txid IS NOT NULL,{link_columns},{evidence_columns},{timing_column},{model_column},({ack_expr}),
                CASE WHEN o.kind='answer' THEN json_object(
                    'answer',json_extract(CASE WHEN json_valid(o.payload) THEN o.payload ELSE '{{}}' END,'$.answer'),
                    'words',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.words'),
                    'history',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.history')
                ) ELSE NULL END,
                {policy_col},o.binding_revision
            FROM operations o {link_join} {evidence_join} {timing_join}
            WHERE (?1 IS NULL OR o.kind=?1) AND (?2 IS NULL OR o.state=?2)
                AND (?3 IS NULL OR o.id<?3)
                AND (?5 IS NULL OR {strict_epoch}=?5)
                AND (?6 IS NULL OR o.created_at>=?6)
                AND (?7 = 0 OR ({ack_expr}) IS NULL)
                AND (?8 = 0 OR o.state IN ({non_terminal_sql}))
            ORDER BY o.id DESC LIMIT ?4",
        ))?;
        let mut retired_check: Option<RetiredAckCheckContext> = None;
        let mut operations = Vec::with_capacity(limit);
        let mut more = false;
        let mut cursor_before = before;
        let batch_limit = if unacknowledged {
            (limit + 1).max(32) as i64
        } else {
            (limit + 1) as i64
        };
        loop {
            let mut batch_rows = Vec::new();
            {
                let mut rows = statement.query(params![
                    kind.map(|k| k.as_str()),
                    state,
                    cursor_before,
                    batch_limit,
                    epoch_i64,
                    since,
                    i64::from(unacknowledged),
                    i64::from(outstanding),
                ])?;
                while let Some(r) = rows.next()? {
                    let ack_at: Option<i64> = r.get(17)?;
                    batch_rows.push((
                        json!({
                            "operation_id":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,
                            "state":r.get::<_,String>(2)?,"epoch":r.get::<_,Option<u64>>(3)?,
                            "created_at":r.get::<_,i64>(4)?,
                            "updated_at":r.get::<_,i64>(5)?,"next_at":r.get::<_,i64>(6)?,
                            "generation":r.get::<_,i64>(7)?,"has_job_id":r.get::<_,bool>(8)?,
                            "has_txid":r.get::<_,bool>(9)?,"retry_of":r.get::<_,Option<i64>>(10)?,
                            "payload_reused":r.get::<_,bool>(11)?,"blocked_since":r.get::<_,Option<i64>>(12)?,
                            "model_deadline":r.get::<_,Option<i64>>(13)?,"http_deadline":r.get::<_,Option<i64>>(14)?,
                            "retry_not_before":r.get::<_,Option<i64>>(15)?,
                            "acknowledged": ack_at.is_some(),
                            "operator_acknowledged_at": ack_at,
                        }),
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(18)?,
                        r.get::<_, Option<String>>(19)?,
                        r.get::<_, i64>(20)?,
                    ));
                }
            }
            let raw_count = batch_rows.len();
            if raw_count == 0 {
                break;
            }
            let mut last_seen_id = None;
            for (mut operation, model_attempt, raw_naturalness_ctx, policy_raw, binding_revision) in
                batch_rows
            {
                let op_id = operation["operation_id"].as_i64().unwrap_or(-1);
                last_seen_id = Some(op_id);
                if unacknowledged
                    && operation["has_job_id"] == true
                    && operation["has_txid"] == false
                    && matches!(operation["state"].as_str(), Some("queued" | "unknown"))
                    && policy_raw.is_some()
                    && matches!(
                        parse_policy_retired_binding_ack(policy_raw.as_deref(), op_id),
                        Ok((_, Some((ack_rev, _)))) if ack_rev == binding_revision
                    )
                    && self.is_op_currently_retired_404(
                        config,
                        op_id,
                        current,
                        &mut retired_check,
                    )?
                {
                    continue;
                }
                if operations.len() == limit {
                    more = true;
                    break;
                }
                operation["model_attempt"] = model_attempt
                    .map(|value| serde_json::from_str::<Value>(&value))
                    .transpose()?
                    .unwrap_or(Value::Null);
                if let Some(report) =
                    super::epoch::analyze_answer_row_naturalness(raw_naturalness_ctx.as_deref())
                {
                    operation["naturalness"] = serde_json::to_value(&report)?;
                }
                let empty = WaitEvidence::default();
                operation["wait"] = waits.get(&op_id).unwrap_or(&empty).projection(
                    operation["state"].as_str().unwrap_or_default(),
                    operation["blocked_since"].as_i64(),
                    current,
                );
                operations.push(operation);
            }
            if more || !unacknowledged || raw_count < batch_limit as usize {
                break;
            }
            cursor_before = last_seen_id;
        }
        let ids: Vec<_> = operations
            .iter()
            .filter_map(|row| row["operation_id"].as_i64())
            .collect();
        let inspections = self.operation_inspection(config, &ids, current)?;
        if inspections.len() != operations.len() {
            bail!("operation inspection snapshot is incomplete");
        }
        for (row, inspection) in operations.iter_mut().zip(inspections) {
            if row["operation_id"].as_i64() != Some(inspection.operation_id) {
                bail!("operation inspection snapshot mismatch");
            }
            row["mining"] = inspection.mining;
            row["reconciliation"] = inspection.reconciliation;
        }
        let next_before = more
            .then(|| operations.last().and_then(|op| op["operation_id"].as_i64()))
            .flatten();
        snapshot.commit()?;
        Ok(json!({"operations":operations,"next_before":next_before}))
    }

    /// Lazily evaluate whether a single bound `queued`/`unknown` operation is currently
    /// dynamically retired after 14d+ 404 streak inside an already-open read snapshot.
    fn is_op_currently_retired_404(
        &self,
        config: &Config,
        op_id: i64,
        at: i64,
        ctx_slot: &mut Option<RetiredAckCheckContext>,
    ) -> Result<bool> {
        if ctx_slot.is_none() {
            let has_ev = self.has_table("operation_evidence")?;
            let has_read_state = self.has_table("read_state")?;
            let policy = if has_ev
                && has_read_state
                && self.has_table("runtime_policy")?
                && self.has_table("runtime_state")?
            {
                self.diagnostic_runtime_policy()?
            } else {
                None
            };
            let effective_config = if let Some(ref p) = policy {
                let (_, stored) = self.diagnostic_journal_identity()?;
                Self::diagnostic_applied_config(config, &stored, Some(p))?
            } else {
                None
            };
            let facts_snapshot = if effective_config.is_some() {
                Some(inspection::SnapshotFacts::load(&self.db, at)?)
            } else {
                None
            };
            *ctx_slot = Some(RetiredAckCheckContext {
                facts_snapshot,
                policy,
                effective_config,
                decay_contexts: std::array::from_fn(|_| None),
                per_lane_totals: std::array::from_fn(|_| None),
                finite_totals: None,
                strict_blocked: None,
            });
        }
        let ctx = ctx_slot
            .as_mut()
            .expect("initialized retired check context");
        let (Some(facts), Some(eff), Some(revs)) = (
            ctx.facts_snapshot.as_ref(),
            ctx.effective_config.as_ref(),
            ctx.policy.as_ref().map(|p| &p["lane_revisions"]),
        ) else {
            return Ok(false);
        };
        let Some(fact) = self.load_page_fact_by_id(op_id)? else {
            return Ok(false);
        };
        let idx = inspection::lane_index(fact.kind);
        if ctx.decay_contexts[idx].is_none() {
            ctx.decay_contexts[idx] = Some(self.lane_decay_context_cached(
                eff,
                fact.kind,
                at,
                revs[fact.kind.as_str()].as_str(),
                projection::LaneDecayCache {
                    per_lane_totals: &mut ctx.per_lane_totals,
                    finite_totals: &mut ctx.finite_totals,
                    strict_blocked: &mut ctx.strict_blocked,
                },
            )?);
        }
        let disp = facts.eval_polling_disposition(
            &fact,
            Some((
                eff,
                ctx.decay_contexts[idx]
                    .as_ref()
                    .expect("initialized decay context"),
            )),
        )?;
        Ok(disp.retired)
    }

    pub(crate) fn grants(&self, before: Option<i64>, limit: usize) -> Result<Value> {
        validate_page(before, limit)?;
        let snapshot = self.db.unchecked_transaction()?;
        let control = self.control()?;
        let mut statement = self.db.prepare(
            "SELECT g.id,g.epoch,g.kind,g.generation,g.created_at,g.consumed_by,r.revoked_at,
                g.lane_control_revision,COALESCE(g.lane_control_revision=l.control_revision,0)
            FROM manual_grants g LEFT JOIN lane_control l ON l.lane=g.kind
            LEFT JOIN manual_grant_revocations r ON r.grant_id=g.id
            WHERE (?1 IS NULL OR g.id<?1) ORDER BY g.id DESC LIMIT ?2",
        )?;
        let mut grants = statement.query_map(params![before,(limit+1) as i64], |r| {
            let generation: i64 = r.get(3)?;
            let consumed_by: Option<i64> = r.get(5)?;
            let revoked_at: Option<i64> = r.get(6)?;
            let current_lane_control: bool = r.get(8)?;
            Ok(json!({"grant_id":r.get::<_,i64>(0)?,"epoch":r.get::<_,u64>(1)?,
                "kind":r.get::<_,String>(2)?,"generation":generation,"created_at":r.get::<_,i64>(4)?,
                "consumed_by":consumed_by,"revoked_at":revoked_at,
                "state":if revoked_at.is_some() {"revoked"} else if consumed_by.is_some() {"consumed"}
                    else if generation!=control.generation || !current_lane_control {"expired"} else {"pending"},
                "lane_control_revision":r.get::<_,Option<i64>>(7)?,"current_lane_control":current_lane_control,
                "current_generation":generation==control.generation}))
        })?.collect::<std::result::Result<Vec<_>,_>>()?;
        let more = grants.len() > limit;
        grants.truncate(limit);
        let next_before = more
            .then(|| grants.last().and_then(|g| g["grant_id"].as_i64()))
            .flatten();
        snapshot.commit()?;
        Ok(json!({"grants":grants,"next_before":next_before}))
    }

    #[cfg(test)]
    pub(crate) fn revoke_grant(&mut self, grant_id: i64) -> Result<Value> {
        self.revoke_grant_with_guard(grant_id, None)
    }

    pub(crate) fn revoke_grant_with_guard(
        &mut self,
        grant_id: i64,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Value> {
        self.continuity()?;
        if grant_id <= 0 {
            bail!("grant ID must be positive");
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let consumed: Option<Option<i64>> = tx
            .query_row(
                "SELECT consumed_by FROM manual_grants WHERE id=?1",
                [grant_id],
                |r| r.get(0),
            )
            .optional()?;
        if consumed.context("manual grant not found")?.is_some() {
            bail!("a consumed manual grant cannot be revoked");
        }
        let existing_revoked_at: Option<i64> = tx
            .query_row(
                "SELECT revoked_at FROM manual_grant_revocations WHERE grant_id=?1",
                [grant_id],
                |r| r.get(0),
            )
            .optional()?;
        let revoked_at = if let Some(existing) = existing_revoked_at {
            existing
        } else {
            if let Some(g) = guard {
                g.cancel_before_effect()?;
            }
            let at = now();
            let changed = tx.execute(
                "INSERT OR IGNORE INTO manual_grant_revocations VALUES (?1,?2)",
                params![grant_id, at],
            )?;
            if changed == 1 {
                tx.execute(
                    "INSERT INTO events(at,code) VALUES (?1,'participation_authorization_revoked')",
                    [at],
                )?;
            }
            tx.query_row(
                "SELECT revoked_at FROM manual_grant_revocations WHERE grant_id=?1",
                [grant_id],
                |r| r.get(0),
            )?
        };
        tx.commit()?;
        Ok(json!({"grant_id":grant_id,"revoked":true,"revoked_at":revoked_at}))
    }

    /// Capture an O(1) change witness covering every journal input that can affect bulk-ack
    /// eligibility (authority, control, routing, applied runtime policy, judge participation,
    /// lane observations, and PK high-water marks on operations and events).
    fn capture_bulk_ack_witness(&self) -> Result<BulkAckChangeWitness> {
        let identity = self.journal_identity()?;
        let (database_id, dispatch_sequence) = self.database_identity()?;
        let journal_device = identity["device"].as_u64();
        let journal_inode = identity["inode"].as_u64();
        let control = self.control()?;
        let max_operation_id: Option<i64> =
            self.db
                .query_row("SELECT MAX(id) FROM operations", [], |r| r.get(0))?;
        let max_event_id: Option<i64> = if self.has_table("events")? {
            self.db
                .query_row("SELECT MAX(id) FROM events", [], |r| r.get(0))?
        } else {
            None
        };
        let routing_profile_digest = self.routing_profile()?.map(digest);
        let runtime_policy_digest: Option<String> = if self.has_table("runtime_policy")? {
            self.db
                .query_row(
                    "SELECT policy FROM runtime_policy WHERE singleton=1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(digest)
        } else {
            None
        };
        let lane_participation_raw: Option<String> = if self.has_table("runtime_state")? {
            self.db
                .query_row(
                    "SELECT lane_participation FROM runtime_state WHERE singleton=1",
                    [],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
        } else {
            None
        };
        let judge_assessment = self.judge_assessment_snapshot()?;
        let judge_observed_at = judge_assessment["observed_at"].as_i64();
        let judge_valid_until = judge_assessment["valid_until"].as_i64();
        let lane_participation_digest = lane_participation_raw.map(digest);
        let lane_observations_digest = if self.has_table("lane_observations")? {
            let mut stmt = self.db.prepare(
                "SELECT lane, authority_epoch, generation, request_sequence, observed_at, epoch
                 FROM lane_observations
                 ORDER BY lane ASC",
            )?;
            let mut buf = String::new();
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let lane: String = r.get(0)?;
                let auth_ep: i64 = r.get(1)?;
                let obs_gen: i64 = r.get(2)?;
                let seq: i64 = r.get(3)?;
                let obs: i64 = r.get(4)?;
                let ep: i64 = r.get(5)?;
                buf.push_str(&format!("{lane}:{auth_ep}:{obs_gen}:{seq}:{obs}:{ep};"));
            }
            digest(buf)
        } else {
            String::new()
        };
        Ok(BulkAckChangeWitness {
            database_id,
            journal_device,
            journal_inode,
            dispatch_sequence,
            control_generation: control.generation,
            paused: control.paused,
            max_operation_id,
            max_event_id,
            routing_profile_digest,
            runtime_policy_digest,
            lane_participation_digest,
            lane_observations_digest,
            judge_observed_at,
            judge_valid_until,
        })
    }

    fn collect_historical_ack_candidates(
        &self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
        at: i64,
        count_all: bool,
    ) -> Result<(Vec<AckCandidate>, Option<usize>, bool)> {
        let latest_epoch = Self::latest_observed_epoch_in(&self.db)?;
        let judge_assessment = self.judge_assessment_snapshot()?;
        let effective_config = self.applied_policy_config(config)?;
        let (policy_col, ev_join) = if self.has_table("operation_evidence")? {
            (
                "e.policy",
                "LEFT JOIN operation_evidence e ON e.operation_id=o.id",
            )
        } else {
            ("NULL", "")
        };
        let min_age_i64 = older_than_seconds.map(|secs| i64::try_from(secs).unwrap_or(i64::MAX));
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        let sql = format!(
            "SELECT o.id, o.kind, o.work_key,
                {strict_epoch},
                o.created_at, o.updated_at, {policy_col}
             FROM operations o {ev_join}
             WHERE o.state='unknown' AND o.job_id IS NULL AND o.txid IS NULL
               AND (?1 IS NULL OR o.kind=?1)
             ORDER BY o.id ASC"
        );
        let mut stmt = self.db.prepare(&sql)?;
        let mut selected = Vec::new();
        let mut total_matching = 0usize;
        let mut truncated = false;
        // Memoize per-epoch Answer permanent-ineligibility checks during read-only scan so
        // multiple candidates in the same epoch never repeat epoch-wide sibling aggregates.
        let mut answer_epoch_ineligible: std::collections::HashMap<u64, bool> =
            std::collections::HashMap::new();
        let mut rows = stmt.query(params![lane.map(|l| l.as_str())])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let kind_raw: String = r.get(1)?;
            let work_key: String = r.get(2)?;
            let epoch: Option<u64> = r.get(3)?;
            let created_at: i64 = r.get(4)?;
            let updated_at: i64 = r.get(5)?;
            let policy_raw: Option<String> = r.get(6)?;

            // Cheap exclusions FIRST before any expensive retry/history checks.
            let Some(kind) = parse_lane_id(&kind_raw) else {
                continue;
            };
            if let Some(min_age) = min_age_i64
                && at.saturating_sub(created_at) < min_age
            {
                continue;
            }
            // Fast-path skip ONLY cleanly valid, duplicate-free, already-acknowledged policies
            // (JSON null, strings, floats, booleans, oversized integers, or malformed JSON fail closed).
            if policy_raw.is_some()
                && matches!(
                    parse_policy_ack_timestamp(policy_raw.as_deref(), id),
                    Ok((_, Some(_)))
                )
            {
                continue;
            }

            let eligible = if kind == LaneId::Answer {
                match (epoch, latest_epoch, effective_config.as_ref()) {
                    (Some(op_ep), Some(latest_ep), Some(policy)) if latest_ep > op_ep => {
                        if let Some(&cached) = answer_epoch_ineligible.get(&op_ep) {
                            cached
                        } else {
                            let computed =
                                self.is_historical_unbound_unknown_op(HistoricalUnboundCheck {
                                    config: Some(policy),
                                    kind: kind.as_str(),
                                    work_key: &work_key,
                                    op_epoch: epoch,
                                    op_updated_at: updated_at,
                                    latest_observed_epoch: latest_epoch,
                                    judge_assessment: &judge_assessment,
                                    at,
                                })?;
                            answer_epoch_ineligible.insert(op_ep, computed);
                            computed
                        }
                    }
                    _ => false,
                }
            } else {
                self.is_historical_unbound_unknown_op(HistoricalUnboundCheck {
                    config: effective_config.as_ref(),
                    kind: kind.as_str(),
                    work_key: &work_key,
                    op_epoch: epoch,
                    op_updated_at: updated_at,
                    latest_observed_epoch: latest_epoch,
                    judge_assessment: &judge_assessment,
                    at,
                })?
            };
            if !eligible {
                continue;
            }

            // Strictly validate policy JSON, unique top-level keys, & absent-vs-present ack
            // timestamp on every eligible historical op (refuses malformed JSON, non-object,
            // JSON null, strings, floats, booleans, and oversized integers).
            let (_, existing_ack) = parse_policy_ack_timestamp(policy_raw.as_deref(), id)?;
            if existing_ack.is_some() {
                continue;
            }

            total_matching = total_matching.saturating_add(1);
            if selected.len() < MAX_BULK_ACK_BATCH {
                selected.push(AckCandidate {
                    id,
                    kind,
                    work_key,
                    epoch,
                    created_at,
                    updated_at,
                    binding_revision: None,
                });
            } else {
                truncated = true;
                if !count_all {
                    break;
                }
            }
        }
        Ok((selected, count_all.then_some(total_matching), truncated))
    }

    /// Collect bound `queued`/`unknown` operations whose current `binding_revision` is
    /// dynamically retired after 14d+ 404 streak under canonical `SnapshotFacts::eval_polling_disposition`,
    /// excluding bindings already acknowledged for the exact same `binding_revision`.
    fn collect_retired_404_ack_candidates(
        &self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
        at: i64,
        count_all: bool,
    ) -> Result<Retired404Collection> {
        let empty = |count_all: bool| Retired404Collection {
            selected: Vec::new(),
            total_matching: count_all.then_some(0),
            truncated: false,
            per_lane_totals: std::array::from_fn(|_| None),
            strict_blocked: None,
        };
        let facts_snapshot = inspection::SnapshotFacts::load(&self.db, at)?;
        let policy = if self.has_table("runtime_policy")? && self.has_table("runtime_state")? {
            self.diagnostic_runtime_policy()?
        } else {
            None
        };
        let effective_config = if let Some(ref policy) = policy {
            let (_, stored) = self.diagnostic_journal_identity()?;
            Self::diagnostic_applied_config(config, &stored, Some(policy))?
        } else {
            None
        };
        let Some(eff) = effective_config.as_ref() else {
            return Ok(empty(count_all));
        };
        let Some(revs) = policy.as_ref().map(|p| &p["lane_revisions"]) else {
            return Ok(empty(count_all));
        };
        let has_ev = self.has_table("operation_evidence")?;
        let has_read_state = self.has_table("read_state")?;
        if !has_ev || !has_read_state {
            return Ok(empty(count_all));
        }
        let min_age_i64 = older_than_seconds.map(|secs| i64::try_from(secs).unwrap_or(i64::MAX));
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
        let prov_col = inspection::SQL_RECONCILIATION_PROVENANCE_EXPR;
        let read_cols = inspection::SQL_PAGE_FACT_READ_COLUMNS;
        let read_join = inspection::SQL_READ_STATE_JOIN;
        let sql = format!(
            "SELECT o.id, o.kind, o.work_key, o.state, {strict_epoch}, {decay_epoch},
                    o.created_at, o.updated_at, o.job_id, o.txid, o.next_at, o.binding_revision,
                    e.policy, {prov_col}, {read_cols}
             FROM operations o
             LEFT JOIN operation_evidence e ON e.operation_id=o.id
             {read_join}
             WHERE o.state IN ('queued','unknown') AND o.job_id IS NOT NULL AND o.txid IS NULL
               AND (?1 IS NULL OR o.kind=?1)
             ORDER BY o.id ASC"
        );
        let mut stmt = self.db.prepare(&sql)?;
        let mut decay_contexts: [Option<projection::RemoteWorkContext>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        let mut per_lane_totals: [Option<UncertaintyAccounting>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        let mut finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]> = None;
        let mut strict_blocked: Option<bool> = None;
        let mut selected = Vec::new();
        let mut total_matching = 0usize;
        let mut truncated = false;
        let mut rows = stmt.query(params![lane.map(|l| l.as_str())])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let kind_raw: String = r.get(1)?;
            let work_key: String = r.get(2)?;
            let state_raw: String = r.get(3)?;
            let epoch: Option<u64> = r.get(4)?;
            let decay_ep: Option<u64> = r.get(5)?;
            let created_at: i64 = r.get(6)?;
            let updated_at: i64 = r.get(7)?;
            let job_id: Option<String> = r.get(8)?;
            let txid: Option<String> = r.get(9)?;
            let next_at: i64 = r.get(10)?;
            let binding_revision: i64 = r.get(11)?;
            let policy_raw: Option<String> = r.get(12)?;
            let raw_provenance: Option<String> = r.get(13)?;
            let read = inspection::PageReadState::from_row(r, 14)?;

            let Some(kind) = parse_lane_id(&kind_raw) else {
                continue;
            };
            if let Some(min_age) = min_age_i64
                && at.saturating_sub(created_at) < min_age
            {
                continue;
            }
            let parsed_ack = parse_policy_retired_binding_ack(policy_raw.as_deref(), id);
            if matches!(
                parsed_ack,
                Ok((_, Some((ack_rev, _)))) if ack_rev == binding_revision
            ) {
                continue;
            }
            let idx = inspection::lane_index(kind);
            if decay_contexts[idx].is_none() {
                decay_contexts[idx] = Some(self.lane_decay_context_cached(
                    eff,
                    kind,
                    at,
                    revs[kind.as_str()].as_str(),
                    projection::LaneDecayCache {
                        per_lane_totals: &mut per_lane_totals,
                        finite_totals: &mut finite_totals,
                        strict_blocked: &mut strict_blocked,
                    },
                )?);
            }
            let fact = inspection::PageFact {
                id,
                kind,
                key: work_key.clone(),
                state: state_raw,
                job_id,
                txid,
                next_at,
                binding_revision,
                epoch: decay_ep,
                settlement_epoch: epoch,
                created_at,
                updated_at,
                provenance: inspection::parse_reconciliation_provenance(
                    raw_provenance.as_deref(),
                    binding_revision,
                )?,
                read,
            };
            let disp = facts_snapshot.eval_polling_disposition(
                &fact,
                Some((
                    eff,
                    decay_contexts[idx]
                        .as_ref()
                        .expect("initialized decay context"),
                )),
            )?;
            if !disp.retired {
                continue;
            }
            parsed_ack?;
            total_matching = total_matching.saturating_add(1);
            if selected.len() < MAX_BULK_ACK_BATCH {
                selected.push(AckCandidate {
                    id,
                    kind,
                    work_key,
                    epoch,
                    created_at,
                    updated_at,
                    binding_revision: Some(binding_revision),
                });
            } else {
                truncated = true;
                if !count_all {
                    break;
                }
            }
        }
        Ok(Retired404Collection {
            selected,
            total_matching: count_all.then_some(total_matching),
            truncated,
            per_lane_totals,
            strict_blocked,
        })
    }

    fn format_batch_ack_response(response: BatchAckResponse<'_>) -> Value {
        let BatchAckResponse {
            bucket,
            selected,
            total_matching,
            truncated,
            lane,
            older_than_seconds,
            dry_run,
            ack_at,
        } = response;
        let operation_ids: Vec<i64> = selected.iter().map(|c| c.id).collect();
        let items: Vec<Value> = selected
            .iter()
            .map(|c| {
                let mut item = json!({
                    "operation_id": c.id,
                    "kind": c.kind.as_str(),
                    "epoch": c.epoch,
                    "created_at": c.created_at,
                });
                if let Some(rev) = c.binding_revision {
                    item["binding_revision"] = json!(rev);
                }
                item
            })
            .collect();
        let matched_count = if truncated {
            total_matching.map(Value::from).unwrap_or(Value::Null)
        } else {
            json!(selected.len())
        };
        json!({
            "batch": true,
            "bucket": bucket.as_str(),
            "dry_run": dry_run,
            "filters": {
                "lane": lane.map(|l| l.as_str()),
                "older_than_seconds": older_than_seconds,
            },
            "matched_count": matched_count,
            "selected_count": selected.len(),
            "applied": if dry_run { 0 } else { selected.len() },
            "truncated": truncated,
            "max_batch": MAX_BULK_ACK_BATCH,
            "operation_ids": operation_ids,
            "items": items,
            "operator_acknowledged_at": ack_at,
            "binding_scoped": bucket == BulkAckBucket::Retired404,
            "ledger_mutated": false,
            "replay_authorized": false,
        })
    }

    /// Enforce exact binding-witness parity between preview, preselection, and bounded apply
    /// whenever an independent `.binding` exists for this account.
    fn check_bulk_ack_binding_parity(&self, config: &Config) -> Result<()> {
        if let Some(binding) = authority::read_binding(config)? {
            let state_location = fs::canonicalize(&config.state_dir)?
                .to_string_lossy()
                .into_owned();
            anyhow::ensure!(
                binding.location == state_location && binding.identity == digest(identity(config)?),
                "account binding does not match configured journal state; recover before acknowledging"
            );
            let (db_id, db_seq) = self.database_identity()?;
            anyhow::ensure!(
                db_id == binding.database_id && db_seq == binding.dispatch_sequence,
                "journal dispatch witness changed; recover or rerun to reselect before acknowledging"
            );
        }
        Ok(())
    }

    /// Read-only pre-selection of at most `MAX_BULK_ACK_BATCH` candidates bound to verified
    /// journal file identity, a dedicated SQLite `PRAGMA data_version` change observer, and
    /// an O(1) change witness covering every eligibility input. Executed OUTSIDE managed,
    /// config-directory, admission, and writer locks so sparse or multi-epoch scans never
    /// hold mutation locks.
    #[cfg(test)]
    pub(crate) fn preselect_historical_ack_plan_for_config(
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<BulkAckPlan> {
        Self::preselect_ack_plan_for_config(
            config,
            BulkAckBucket::HistoricalUnboundUnacknowledged,
            lane,
            older_than_seconds,
        )
    }

    pub(crate) fn preselect_ack_plan_for_config(
        config: &Config,
        bucket: BulkAckBucket,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<BulkAckPlan> {
        let observer = Self::read_only(config)?.context("journal not initialized")?;
        let (
            candidates,
            truncated,
            has_judge_candidates,
            precomputed_lane_totals,
            precomputed_strict_blocked,
            witness,
            observer_data_version,
        ) = {
            let snapshot = observer.db.unchecked_transaction()?;
            // Run read queries first to pin the exact WAL read snapshot before reading
            // `PRAGMA data_version`, journal file identity, witness, and candidates.
            observer.check_config_identity(config)?;
            anyhow::ensure!(
                observer.routing_matches_config(config)?,
                "configured API routing does not match recorded journal routing; apply or revert routing separately before acknowledging"
            );
            observer.check_bulk_ack_binding_parity(config)?;
            let observer_data_version: i64 =
                observer
                    .db
                    .query_row("PRAGMA data_version", [], |r| r.get(0))?;
            let witness = observer.capture_bulk_ack_witness()?;
            let at = now();
            let (selected, truncated, precomputed_lane_totals, precomputed_strict_blocked) =
                match bucket {
                    BulkAckBucket::HistoricalUnboundUnacknowledged => {
                        let (sel, _, trunc) = observer.collect_historical_ack_candidates(
                            config,
                            lane,
                            older_than_seconds,
                            at,
                            false,
                        )?;
                        (sel, trunc, std::array::from_fn(|_| None), None)
                    }
                    BulkAckBucket::Retired404 => {
                        let col = observer.collect_retired_404_ack_candidates(
                            config,
                            lane,
                            older_than_seconds,
                            at,
                            false,
                        )?;
                        (
                            col.selected,
                            col.truncated,
                            col.per_lane_totals,
                            col.strict_blocked,
                        )
                    }
                };
            snapshot.commit()?;
            let has_judge_candidates = selected.iter().any(|c| c.kind == LaneId::Judge);
            let candidates = selected
                .into_iter()
                .map(|c| PlannedAckCandidate {
                    id: c.id,
                    kind: c.kind,
                    work_key: c.work_key,
                    epoch: c.epoch,
                    created_at: c.created_at,
                    updated_at: c.updated_at,
                    binding_revision: c.binding_revision,
                })
                .collect();
            (
                candidates,
                truncated,
                has_judge_candidates,
                precomputed_lane_totals,
                precomputed_strict_blocked,
                witness,
                observer_data_version,
            )
        };
        Ok(BulkAckPlan {
            bucket,
            candidates,
            truncated,
            has_judge_candidates,
            precomputed_lane_totals,
            precomputed_strict_blocked,
            witness,
            observer,
            observer_data_version,
        })
    }

    #[cfg(test)]
    pub(crate) fn preselect_historical_ack_plan(
        &self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<BulkAckPlan> {
        Self::preselect_historical_ack_plan_for_config(config, lane, older_than_seconds)
    }

    /// Read-only preview of `recover ack --bucket <bucket> --dry-run`.
    /// Validates account identity AND API routing match inside the read snapshot so preview
    /// refuses whenever apply would.
    #[cfg(test)]
    pub(crate) fn preview_acknowledge_historical_batch(
        &self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<Value> {
        self.preview_acknowledge_batch(
            config,
            BulkAckBucket::HistoricalUnboundUnacknowledged,
            lane,
            older_than_seconds,
        )
    }

    pub(crate) fn preview_acknowledge_batch(
        &self,
        config: &Config,
        bucket: BulkAckBucket,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<Value> {
        let snapshot = self.db.unchecked_transaction()?;
        self.check_config_identity(config)?;
        anyhow::ensure!(
            self.routing_matches_config(config)?,
            "configured API routing does not match recorded journal routing; apply or revert routing separately before acknowledging"
        );
        self.check_bulk_ack_binding_parity(config)?;
        let at = now();
        let (selected, total_matching, truncated) = match bucket {
            BulkAckBucket::HistoricalUnboundUnacknowledged => {
                self.collect_historical_ack_candidates(config, lane, older_than_seconds, at, true)?
            }
            BulkAckBucket::Retired404 => {
                let col = self.collect_retired_404_ack_candidates(
                    config,
                    lane,
                    older_than_seconds,
                    at,
                    true,
                )?;
                (col.selected, col.total_matching, col.truncated)
            }
        };
        snapshot.commit()?;
        Ok(Self::format_batch_ack_response(BatchAckResponse {
            bucket,
            selected: &selected,
            total_matching,
            truncated,
            lane,
            older_than_seconds,
            dry_run: true,
            ack_at: None,
        }))
    }

    /// Verify the preselected `BulkAckPlan` file identity, SQLite `PRAGMA data_version`
    /// change observer, change witness, and time-sensitive Judge expiry, then point-check
    /// strictly the frozen `<= MAX_BULK_ACK_BATCH` candidate PKs inside `BEGIN IMMEDIATE`
    /// (strictly O(<= 500) PK rows examined under writer lock; zero epoch-wide sibling scans,
    /// zero index backfills, and zero unbounded event-log pruning). Fails closed with zero
    /// mutations on any database write, file replacement, expired Judge proof, malformed
    /// policy or non-`i64` ack fields.
    #[cfg(test)]
    pub(crate) fn acknowledge_historical_batch_with_plan(
        &mut self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
        plan: BulkAckPlan,
    ) -> Result<Value> {
        self.acknowledge_historical_batch_with_plan_guarded(
            config,
            lane,
            older_than_seconds,
            plan,
            None,
        )
    }

    pub(crate) fn acknowledge_historical_batch_with_plan_guarded(
        &mut self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
        plan: BulkAckPlan,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Value> {
        let BulkAckPlan {
            bucket,
            candidates: planned_candidates,
            truncated,
            has_judge_candidates,
            mut precomputed_lane_totals,
            mut precomputed_strict_blocked,
            witness: plan_witness,
            observer,
            observer_data_version,
        } = plan;
        anyhow::ensure!(
            planned_candidates.len() <= MAX_BULK_ACK_BATCH,
            "preselected candidate batch exceeds maximum size {MAX_BULK_ACK_BATCH}"
        );
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.check_config_identity(config)?;
        anyhow::ensure!(
            self.routing_matches_config(config)?,
            "configured API routing does not match recorded journal routing; apply or revert routing separately before acknowledging"
        );
        let live_witness = self.capture_bulk_ack_witness()?;
        anyhow::ensure!(
            live_witness == plan_witness,
            "journal state changed during bulk acknowledgement preselection; rerun to reselect"
        );
        // Verify that the preselection observer still points to the exact same un-moved
        // file object AND that ZERO SQLite writes (including eventless in-place sibling
        // updates such as `bound_job_expiry_conflict_revision`) committed since preselection.
        let observer_identity = observer.journal_identity().with_context(
            || "journal state changed during bulk acknowledgement preselection; rerun to reselect",
        )?;
        anyhow::ensure!(
            observer_identity["database_id"].as_str() == Some(live_witness.database_id.as_str())
                && observer_identity["device"].as_u64() == live_witness.journal_device
                && observer_identity["inode"].as_u64() == live_witness.journal_inode,
            "journal state changed during bulk acknowledgement preselection; rerun to reselect"
        );
        let live_data_version: i64 = observer
            .db
            .query_row("PRAGMA data_version", [], |r| r.get(0))?;
        anyhow::ensure!(
            live_data_version == observer_data_version,
            "journal state changed during bulk acknowledgement preselection; rerun to reselect"
        );
        // Release the read-only observer connection before mutating or committing.
        drop(observer);

        let at = now();
        if has_judge_candidates && bucket == BulkAckBucket::HistoricalUnboundUnacknowledged {
            anyhow::ensure!(
                live_witness
                    .judge_valid_until
                    .is_some_and(|until| until > at)
                    && live_witness
                        .judge_observed_at
                        .is_some_and(|obs| obs >= 0 && obs <= at),
                "judge inventory freshness expired during bulk acknowledgement preselection; rerun to reselect"
            );
        }
        let min_age_i64 = older_than_seconds.map(|secs| i64::try_from(secs).unwrap_or(i64::MAX));
        let mut updates: Vec<(AckCandidate, String)> = Vec::with_capacity(planned_candidates.len());
        if !planned_candidates.is_empty() {
            let (policy_col, ev_join, prov_col) = if self.has_table("operation_evidence")? {
                (
                    "e.policy",
                    "LEFT JOIN operation_evidence e ON e.operation_id=o.id",
                    inspection::SQL_RECONCILIATION_PROVENANCE_EXPR,
                )
            } else {
                ("NULL", "", "NULL")
            };
            let (read_cols, read_join) = if self.has_table("read_state")? {
                (
                    inspection::SQL_PAGE_FACT_READ_COLUMNS,
                    inspection::SQL_READ_STATE_JOIN,
                )
            } else {
                ("0,NULL,NULL,NULL,NULL,NULL,0,0,0,0,0", "")
            };
            let strict_epoch = sql_strict_solver_epoch_expr("o.request");
            let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
            let mut sql = format!(
                "SELECT o.id, o.kind, o.work_key,
                        {strict_epoch}, {decay_epoch},
                        o.state, o.job_id, o.txid, o.next_at, o.binding_revision,
                        o.created_at, o.updated_at, {policy_col}, {prov_col}, {read_cols}
                 FROM operations o {ev_join} {read_join}
                 WHERE o.id IN ("
            );
            let mut bound_params: Vec<rusqlite::types::Value> =
                Vec::with_capacity(planned_candidates.len());
            for (idx, planned) in planned_candidates.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push('?');
                bound_params.push(rusqlite::types::Value::Integer(planned.id));
            }
            sql.push_str(") ORDER BY o.id ASC");
            struct LiveAckRow {
                kind: String,
                work_key: String,
                epoch: Option<u64>,
                decay_epoch: Option<u64>,
                state: String,
                job_id: Option<String>,
                txid: Option<String>,
                next_at: i64,
                binding_revision: i64,
                created_at: i64,
                updated_at: i64,
                policy_raw: Option<String>,
                raw_provenance: Option<String>,
                read: Option<inspection::PageReadState>,
            }
            let mut by_id: std::collections::HashMap<i64, LiveAckRow> =
                std::collections::HashMap::with_capacity(planned_candidates.len());
            {
                let mut stmt = tx.prepare(&sql)?;
                let mut rows = stmt.query(rusqlite::params_from_iter(bound_params.iter()))?;
                while let Some(r) = rows.next()? {
                    by_id.insert(
                        r.get(0)?,
                        LiveAckRow {
                            kind: r.get(1)?,
                            work_key: r.get(2)?,
                            epoch: r.get(3)?,
                            decay_epoch: r.get(4)?,
                            state: r.get(5)?,
                            job_id: r.get(6)?,
                            txid: r.get(7)?,
                            next_at: r.get(8)?,
                            binding_revision: r.get(9)?,
                            created_at: r.get(10)?,
                            updated_at: r.get(11)?,
                            policy_raw: r.get(12)?,
                            raw_provenance: r.get(13)?,
                            read: inspection::PageReadState::from_row(r, 14)?,
                        },
                    );
                }
            }
            // For Retired404, revalidate dynamic retirement inside the write transaction at commit time `at`.
            let retired_eval = if bucket == BulkAckBucket::Retired404 {
                let facts_snapshot = inspection::SnapshotFacts::load(&tx, at)?;
                let rt_policy =
                    if self.has_table("runtime_policy")? && self.has_table("runtime_state")? {
                        self.diagnostic_runtime_policy()?
                    } else {
                        None
                    };
                let eff_cfg = if let Some(ref p) = rt_policy {
                    let (_, stored) = self.diagnostic_journal_identity()?;
                    Self::diagnostic_applied_config(config, &stored, Some(p))?
                } else {
                    None
                };
                Some((facts_snapshot, rt_policy, eff_cfg))
            } else {
                None
            };
            let mut decay_contexts: [Option<projection::RemoteWorkContext>; LaneId::COUNT] =
                std::array::from_fn(|_| None);
            let mut finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]> = None;

            for planned in &planned_candidates {
                let Some(row) = by_id.get(&planned.id) else {
                    bail!(
                        "preselected operation #{} disappeared before acknowledgement; rerun to reselect",
                        planned.id
                    );
                };
                anyhow::ensure!(
                    row.kind == planned.kind.as_str()
                        && row.work_key == planned.work_key
                        && row.epoch == planned.epoch
                        && lane.is_none_or(|l| l == planned.kind)
                        && row.created_at == planned.created_at
                        && row.updated_at == planned.updated_at,
                    "preselected operation #{} changed before acknowledgement; rerun to reselect",
                    planned.id
                );
                if let Some(min_age) = min_age_i64 {
                    anyhow::ensure!(
                        at.saturating_sub(row.created_at) >= min_age,
                        "preselected operation #{} no longer satisfies --older-than; rerun to reselect",
                        planned.id
                    );
                }
                let serialized_policy = match bucket {
                    BulkAckBucket::HistoricalUnboundUnacknowledged => {
                        anyhow::ensure!(
                            row.state == "unknown" && row.job_id.is_none() && row.txid.is_none(),
                            "preselected operation #{} changed before acknowledgement; rerun to reselect",
                            planned.id
                        );
                        if planned.kind == LaneId::Judge {
                            anyhow::ensure!(
                                live_witness
                                    .judge_observed_at
                                    .is_some_and(|obs| obs > row.updated_at),
                                "judge inventory no longer strictly postdates operation #{}; rerun to reselect",
                                planned.id
                            );
                        }
                        let (mut policy, existing_ack) =
                            parse_policy_ack_timestamp(row.policy_raw.as_deref(), planned.id)?;
                        anyhow::ensure!(
                            existing_ack.is_none(),
                            "preselected operation #{} was acknowledged concurrently; rerun to reselect",
                            planned.id
                        );
                        policy["operator_acknowledged_at"] = json!(at);
                        serde_json::to_string(&policy)?
                    }
                    BulkAckBucket::Retired404 => {
                        anyhow::ensure!(
                            matches!(row.state.as_str(), "queued" | "unknown")
                                && row.job_id.is_some()
                                && row.txid.is_none()
                                && planned.binding_revision == Some(row.binding_revision),
                            "preselected retired operation #{} changed binding or state before acknowledgement; rerun to reselect",
                            planned.id
                        );
                        let (facts_snapshot, rt_policy, eff_cfg) =
                            retired_eval.as_ref().expect("retired_eval initialized");
                        let (Some(eff), Some(revs)) = (
                            eff_cfg.as_ref(),
                            rt_policy.as_ref().map(|p| &p["lane_revisions"]),
                        ) else {
                            bail!(
                                "effective runtime policy unavailable to revalidate retired operation #{}; rerun to reselect",
                                planned.id
                            );
                        };
                        let idx = inspection::lane_index(planned.kind);
                        if decay_contexts[idx].is_none() {
                            anyhow::ensure!(
                                precomputed_lane_totals[idx].is_some()
                                    && precomputed_strict_blocked.is_some(),
                                "missing preselected accounting inputs for retired operation #{}; rerun to reselect",
                                planned.id
                            );
                            decay_contexts[idx] = Some(self.lane_decay_context_cached(
                                eff,
                                planned.kind,
                                at,
                                revs[planned.kind.as_str()].as_str(),
                                projection::LaneDecayCache {
                                    per_lane_totals: &mut precomputed_lane_totals,
                                    finite_totals: &mut finite_totals,
                                    strict_blocked: &mut precomputed_strict_blocked,
                                },
                            )?);
                        }
                        let fact = inspection::PageFact {
                            id: planned.id,
                            kind: planned.kind,
                            key: row.work_key.clone(),
                            state: row.state.clone(),
                            job_id: row.job_id.clone(),
                            txid: row.txid.clone(),
                            next_at: row.next_at,
                            binding_revision: row.binding_revision,
                            epoch: row.decay_epoch,
                            settlement_epoch: row.epoch,
                            created_at: row.created_at,
                            updated_at: row.updated_at,
                            provenance: inspection::parse_reconciliation_provenance(
                                row.raw_provenance.as_deref(),
                                row.binding_revision,
                            )?,
                            read: row.read,
                        };
                        let disp = facts_snapshot.eval_polling_disposition(
                            &fact,
                            Some((
                                eff,
                                decay_contexts[idx]
                                    .as_ref()
                                    .expect("initialized decay context"),
                            )),
                        )?;
                        anyhow::ensure!(
                            disp.retired,
                            "preselected operation #{} is no longer dynamically retired at commit time; rerun to reselect",
                            planned.id
                        );
                        let (mut policy, existing_ack) = parse_policy_retired_binding_ack(
                            row.policy_raw.as_deref(),
                            planned.id,
                        )?;
                        anyhow::ensure!(
                            existing_ack.is_none_or(|(rev, _)| rev != row.binding_revision),
                            "preselected retired operation #{} was acknowledged concurrently; rerun to reselect",
                            planned.id
                        );
                        policy["retired_binding_acknowledged"] = json!({
                            "binding_revision": row.binding_revision,
                            "acknowledged_at": at,
                        });
                        serde_json::to_string(&policy)?
                    }
                };
                updates.push((
                    AckCandidate {
                        id: planned.id,
                        kind: planned.kind,
                        work_key: planned.work_key.clone(),
                        epoch: planned.epoch,
                        created_at: planned.created_at,
                        updated_at: planned.updated_at,
                        binding_revision: planned.binding_revision,
                    },
                    serialized_policy,
                ));
            }
        }
        let mut selected = Vec::with_capacity(updates.len());
        let ack_event = match bucket {
            BulkAckBucket::HistoricalUnboundUnacknowledged => {
                "operator_uncertainty_acknowledged_batch"
            }
            BulkAckBucket::Retired404 => "operator_retired_binding_acknowledged_batch",
        };
        let ack_at = if !updates.is_empty() {
            Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
            if let Some(g) = guard {
                g.cancel_before_effect()?;
            }
            for (candidate, serialized_policy) in updates {
                tx.execute(
                    "INSERT INTO operation_evidence(operation_id,policy)
                     VALUES (?1,?2)
                     ON CONFLICT(operation_id) DO UPDATE SET policy=excluded.policy",
                    params![candidate.id, serialized_policy],
                )?;
                selected.push(candidate);
            }
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (?1,?2,?3,NULL)",
                params![at, ack_event, lane.map(|l| l.as_str())],
            )?;
            Some(at)
        } else {
            None
        };
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(Self::format_batch_ack_response(BatchAckResponse {
            bucket,
            selected: &selected,
            total_matching: None,
            truncated,
            lane,
            older_than_seconds,
            dry_run: false,
            ack_at,
        }))
    }

    /// Convenience batch ack that pre-selects outside `BEGIN IMMEDIATE` and then applies
    /// via O(1) file-identity + `PRAGMA data_version` + O(<= 500) PK-only verification under
    /// `BEGIN IMMEDIATE`.
    #[cfg(test)]
    pub(crate) fn acknowledge_historical_batch(
        &mut self,
        config: &Config,
        lane: Option<LaneId>,
        older_than_seconds: Option<u64>,
    ) -> Result<Value> {
        let plan = self.preselect_historical_ack_plan(config, lane, older_than_seconds)?;
        self.acknowledge_historical_batch_with_plan(config, lane, older_than_seconds, plan)
    }

    /// Read-only aggregation of recent (24h window) `prelaunch_failed` rows grouped by
    /// `(kind, reason)` when `attempts >= PRELAUNCH_STORM_MIN_ATTEMPTS`. Pre-filters in SQL
    /// and verifies in Rust strictly by retained failure completion timestamp
    /// (`cutoff <= failure_at <= checked_at`) using closed enum allowlists.
    pub(crate) fn prelaunch_storms(&self) -> Result<Vec<Value>> {
        let snapshot = self.db.unchecked_transaction()?;
        let checked_at = now();
        let cutoff = checked_at.saturating_sub(PRELAUNCH_STORM_WINDOW_SECONDS);
        if !self.has_table("operation_evidence")? {
            snapshot.commit()?;
            return Ok(Vec::new());
        }
        // Guarded SQL pre-filter on retained failure timestamp avoids deserializing historical
        // rows outside the 24h window while never falling back to operation creation time.
        let failure_ts_expr = "COALESCE(
            CASE WHEN json_type(e.model_attempt,'$.completion.collected_at')='integer'
                  AND typeof(json_extract(e.model_attempt,'$.completion.collected_at'))='integer'
                 THEN json_extract(e.model_attempt,'$.completion.collected_at') END,
            CASE WHEN json_type(e.model_attempt,'$.completion.preflight_started_at')='integer'
                  AND typeof(json_extract(e.model_attempt,'$.completion.preflight_started_at'))='integer'
                 THEN json_extract(e.model_attempt,'$.completion.preflight_started_at') END
        )";
        let mut stmt = self.db.prepare(&format!(
            "SELECT o.kind, e.model_attempt
             FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id
             WHERE o.state='prelaunch_failed'
               AND e.model_attempt IS NOT NULL
               AND json_valid(e.model_attempt)
               AND ({failure_ts_expr}) BETWEEN ?1 AND ?2",
        ))?;
        struct Group {
            attempts: u64,
            first_at: i64,
            last_at: i64,
        }
        let mut groups = std::collections::BTreeMap::<(&'static str, &'static str), Group>::new();
        let mut rows = stmt.query(params![cutoff, checked_at])?;
        while let Some(r) = rows.next()? {
            let kind_raw: String = r.get(0)?;
            let model_raw: Option<String> = r.get(1)?;
            let Some(model_json) = model_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            else {
                continue;
            };
            let Some(failure_at) = model_json
                .pointer("/completion/collected_at")
                .and_then(Value::as_i64)
                .or_else(|| {
                    model_json
                        .pointer("/completion/preflight_started_at")
                        .and_then(Value::as_i64)
                })
            else {
                continue;
            };
            if failure_at < cutoff || failure_at > checked_at {
                continue;
            }
            let kind = parse_lane_id(&kind_raw).map_or("unknown", LaneId::as_str);
            let reason = model_json
                .pointer("/completion/reason_code")
                .and_then(safe_native_reason_code)
                .unwrap_or("prelaunch_failed");
            groups
                .entry((kind, reason))
                .and_modify(|g| {
                    g.attempts = g.attempts.saturating_add(1);
                    g.first_at = g.first_at.min(failure_at);
                    g.last_at = g.last_at.max(failure_at);
                })
                .or_insert(Group {
                    attempts: 1,
                    first_at: failure_at,
                    last_at: failure_at,
                });
        }
        snapshot.commit()?;
        let mut storms: Vec<((&'static str, &'static str), Group)> = groups
            .into_iter()
            .filter(|(_, g)| g.attempts >= PRELAUNCH_STORM_MIN_ATTEMPTS)
            .collect();
        storms.sort_by(|a, b| {
            b.1.attempts
                .cmp(&a.1.attempts)
                .then_with(|| b.1.last_at.cmp(&a.1.last_at))
                .then_with(|| a.0.cmp(&b.0))
        });
        storms.truncate(MAX_PRELAUNCH_STORMS);
        Ok(storms
            .into_iter()
            .map(|((kind, reason), g)| {
                json!({
                    "kind": kind,
                    "reason": reason,
                    "attempts": g.attempts,
                    "first_at": g.first_at,
                    "last_at": g.last_at,
                    "window_seconds": PRELAUNCH_STORM_WINDOW_SECONDS,
                })
            })
            .collect())
    }

    /// Merge retained diagnostic observations by attributable observation timestamp using
    /// strictly closed enum/static-label allowlists. Observations without an attributable
    /// timestamp retain unknown timing (never synthesized from creation, update, read-start,
    /// or cancellation timestamps) and cannot outrank dated observations; when undated and
    /// dated observations coexist, `observations_ordered` is `false` so renderers do not
    /// present a fake chronological timeline. Positive outcome reasons (`included`, `queued`,
    /// `completed`) are separated into `last_outcome_reason` rather than `last_error_category`.
    fn build_triage_diagnostic_tail(
        evidence_observed_at: Option<i64>,
        evidence_raw: Option<&str>,
        model_attempt_raw: Option<&str>,
        reads: &[(Option<i64>, Option<u16>, Option<String>)],
    ) -> TriageDiagnosticTail {
        type DatedEntry = (
            i64,
            u8,
            Option<u16>,
            Option<&'static str>,
            Option<&'static str>,
        );
        type UndatedEntry = (u8, Option<u16>, Option<&'static str>, Option<&'static str>);
        let mut dated: Vec<DatedEntry> = Vec::new();
        let mut undated: Vec<UndatedEntry> = Vec::new();
        if let Some(ev) = evidence_raw.and_then(|raw| serde_json::from_str::<Value>(raw).ok()) {
            let st = ev["status"].as_u64().and_then(|s| u16::try_from(s).ok());
            let err_cat = ev["error_category"]
                .as_str()
                .map(safe_operation_evidence_label);
            let reason_lbl = ev["reason"].as_str().map(safe_operation_evidence_label);
            let (error_cat, outcome_lbl) = match (err_cat, reason_lbl) {
                (Some(err), Some(r)) if is_positive_outcome_label(r) => (Some(err), Some(r)),
                (Some(err), _) => (Some(err), None),
                (None, Some(r)) if is_positive_outcome_label(r) => (None, Some(r)),
                (None, Some(r)) => (Some(r), None),
                (None, None) => (None, None),
            };
            if st.is_some() || error_cat.is_some() || outcome_lbl.is_some() {
                if let Some(ts) = evidence_observed_at {
                    dated.push((ts, 0, st, error_cat, outcome_lbl));
                } else {
                    undated.push((0, st, error_cat, outcome_lbl));
                }
            }
        }
        for (fail_at, st, cat) in reads {
            let mapped_cat = cat.as_deref().map(safe_read_category);
            if st.is_some() || mapped_cat.is_some() {
                if let Some(ts) = fail_at {
                    dated.push((*ts, 1, *st, mapped_cat, None));
                } else {
                    undated.push((1, *st, mapped_cat, None));
                }
            }
        }
        if let Some(ma) = model_attempt_raw.and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            && ma.pointer("/completion/outcome").and_then(Value::as_str) != Some("captured")
        {
            let ts = ma
                .pointer("/completion/collected_at")
                .and_then(Value::as_i64);
            let rc = ma
                .pointer("/completion/reason_code")
                .map(|val| safe_native_reason_code(val).unwrap_or("unrecognized_reason"));
            if rc.is_some() {
                if let Some(ts) = ts {
                    dated.push((ts, 2, None, rc, None));
                } else {
                    undated.push((2, None, rc, None));
                }
            }
        }
        dated.sort_by_key(|(ts, seq, _, _, _)| (*ts, *seq));
        // Collapse a redundant bare-status `read_state` observation (seq=1, no error/outcome)
        // that shares the exact timestamp and HTTP status with an `operation_evidence` entry
        // (seq=0) so one successful receipt never synthesizes `200:included -> 200`.
        let op_ev_dated_statuses: Vec<(i64, u16)> = dated
            .iter()
            .filter(|(_, seq, _, _, _)| *seq == 0)
            .filter_map(|(ts, _, st, _, _)| st.map(|s| (*ts, s)))
            .collect();
        dated.retain(|(ts, seq, st, err, out)| {
            !(*seq == 1
                && err.is_none()
                && out.is_none()
                && st.is_some_and(|s| op_ev_dated_statuses.contains(&(*ts, s))))
        });
        let last_observed_at = dated.last().map(|(ts, _, _, _, _)| *ts);
        let has_same_second_tie = dated.windows(2).any(|pair| pair[0].0 == pair[1].0);
        let observations_ordered = !has_same_second_tie
            && (undated.is_empty() || (dated.is_empty() && undated.len() <= 1));

        let mut last_status: Option<u16> = None;
        let mut last_cat: Option<&'static str> = None;
        let mut last_err_src: Option<&'static str> = None;
        let mut last_outcome: Option<&'static str> = None;
        let mut last_outcome_src: Option<&'static str> = None;
        let mut history: Vec<String> = Vec::new();
        let ordered = undated.into_iter().chain(
            dated
                .into_iter()
                .map(|(_, seq, st, err, out)| (seq, st, err, out)),
        );
        for (seq, status, err_cat, outcome_lbl) in ordered {
            let source = triage_source_name(seq);
            if let Some(s) = status {
                last_status = Some(s);
            }
            if let Some(c) = err_cat {
                last_cat = Some(c);
                last_err_src = Some(source);
            }
            if let Some(o) = outcome_lbl {
                last_outcome = Some(o);
                last_outcome_src = Some(source);
            }
            let display_lbl = err_cat.or(outcome_lbl);
            let token = match (status, display_lbl) {
                (Some(s), Some(c)) => Some(format!("{s}:{c}")),
                (Some(s), None) => Some(s.to_string()),
                (None, Some(c)) => Some(c.to_owned()),
                (None, None) => None,
            };
            if let Some(tok) = token
                && history.last().map(String::as_str) != Some(tok.as_str())
            {
                history.push(tok);
            }
        }
        if history.len() > 5 {
            history.drain(..history.len() - 5);
        }
        TriageDiagnosticTail {
            last_http_status: last_status,
            last_error_category: last_cat,
            last_error_source: last_err_src,
            last_outcome_reason: last_outcome,
            last_outcome_source: last_outcome_src,
            category_history: history,
            observations_ordered,
            last_observed_at,
        }
    }

    /// Read-only uncertainty triage grouped by current vs. historical, bound vs. unbound,
    /// acknowledgement status, per-lane counts, oldest age, and safe recovery path.
    /// Strictly informational; never mutates the ledger or authorizes replay.
    #[cfg(test)]
    pub(crate) fn uncertainty_triage(&self, config: &Config) -> Result<Value> {
        self.uncertainty_triage_filtered(config, TriageFilter::default())
    }

    pub(crate) fn uncertainty_triage_filtered(
        &self,
        config: &Config,
        filter: TriageFilter,
    ) -> Result<Value> {
        let snapshot = self.db.unchecked_transaction()?;
        let at = now();
        let (report, _) = self.uncertainty_triage_in_tx(config, filter, at, true)?;
        snapshot.commit()?;
        Ok(report)
    }

    /// Compute the exact canonical disjoint `OperationalDisposition` inside an already-open
    /// read snapshot transaction, sharing the exact classification rules of `uncertainty_triage`.
    pub(super) fn operational_disposition_in_tx(
        &self,
        config: &Config,
        at: i64,
    ) -> Result<crate::store::state::OperationalDisposition> {
        let (_, disp) =
            self.uncertainty_triage_in_tx(config, TriageFilter::default(), at, false)?;
        Ok(disp)
    }

    fn uncertainty_triage_in_tx(
        &self,
        config: &Config,
        filter: TriageFilter,
        at: i64,
        include_samples: bool,
    ) -> Result<(Value, crate::store::state::OperationalDisposition)> {
        let facts_snapshot = inspection::SnapshotFacts::load(&self.db, at)?;
        let latest_epoch = facts_snapshot.latest_epoch;
        let judge_assessment = self.judge_assessment_snapshot()?;
        let policy = if self.has_table("runtime_policy")? && self.has_table("runtime_state")? {
            self.diagnostic_runtime_policy()?
        } else {
            None
        };
        let effective_config = if let Some(ref policy) = policy {
            let (_, stored) = self.diagnostic_journal_identity()?;
            Self::diagnostic_applied_config(config, &stored, Some(policy))?
        } else {
            None
        };
        let lane_revisions = policy
            .as_ref()
            .filter(|_| effective_config.is_some())
            .map(|p| &p["lane_revisions"]);
        let has_read_state = self.has_table("read_state")?;
        let has_ev = self.has_table("operation_evidence")?;
        let has_links = self.has_table("operation_links")?;
        let controller_live_for_dispatch = if self.has_table("runtime_state")? {
            self.db
                .query_row(
                    "SELECT observed_at, controller_stopped FROM runtime_state WHERE singleton=1",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?
                .is_some_and(|(obs, stopped)| {
                    stopped == 0 && obs <= at && at.saturating_sub(obs) <= 180
                })
        } else {
            false
        };
        let (ev_cols, ev_join, prov_col) = if has_ev {
            (
                "e.policy, e.evidence, e.model_attempt, e.observed_at, e.http_deadline",
                "LEFT JOIN operation_evidence e ON e.operation_id=o.id",
                inspection::SQL_RECONCILIATION_PROVENANCE_EXPR,
            )
        } else {
            ("NULL, NULL, NULL, NULL, NULL", "", "NULL")
        };
        let (read_cols, read_join) = if has_read_state {
            (
                inspection::SQL_PAGE_FACT_READ_COLUMNS,
                inspection::SQL_READ_STATE_JOIN,
            )
        } else {
            ("0,NULL,NULL,NULL,NULL,NULL,0,0,0,0,0", "")
        };
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
        let accepted_strict_epoch = sql_strict_solver_epoch_expr("accepted.request");
        let direct_witness_expr = if has_links && has_ev {
            format!(
                "CASE WHEN o.kind='answer' AND o.state='unknown' AND o.job_id IS NULL AND o.txid IS NULL AND e.dispatch_sequence IS NOT NULL
                 THEN EXISTS(
                     SELECT 1 FROM operation_links link
                     JOIN operations accepted ON accepted.id=link.operation_id
                     WHERE link.retry_of=o.id
                       AND accepted.id>o.id AND accepted.kind='answer' AND accepted.txid IS NOT NULL
                       AND accepted.state IN ('included_pending','confirmed','final')
                       AND {strict_epoch}={accepted_strict_epoch}
                 ) ELSE 0 END"
            )
        } else {
            "0".to_owned()
        };
        let structural_blockers = effective_config
            .as_ref()
            .map(|eff| self.structural_admission_blockers(eff))
            .transpose()?;
        let mut stmt = self.db.prepare(&format!(
            "SELECT o.id, o.kind, o.work_key, o.state,
                {strict_epoch}, {decay_epoch},
                o.created_at, o.updated_at, o.job_id, o.txid, o.next_at, o.binding_revision,
                {ev_cols}, {prov_col}, {read_cols}, {direct_witness_expr}
             FROM operations o {ev_join} {read_join}
             WHERE o.id < ?1
               AND o.state IN ('unknown','model_unknown','superseded_model_unknown','queued','included_pending','dispatching','confirmed')
             ORDER BY o.id DESC
             LIMIT 256",
        ))?;

        struct SampleSeed {
            id: i64,
            kind: &'static str,
            state: &'static str,
            epoch: Option<u64>,
            acknowledged: bool,
            retired_acknowledged: bool,
            settlement_window_closed: bool,
            polling_retired: bool,
            polling_status: Option<&'static str>,
            evidence_observed_at: Option<i64>,
            evidence_raw: Option<String>,
            model_attempt_raw: Option<String>,
        }
        fn epoch_relation(epoch: Option<u64>, latest_epoch: Option<u64>) -> &'static str {
            match (epoch, latest_epoch) {
                (Some(ep), Some(latest)) if ep < latest => "past",
                (Some(ep), Some(latest)) if ep == latest => "current",
                (Some(ep), Some(latest)) if ep > latest => "future",
                _ => "unknown",
            }
        }
        #[derive(Default)]
        struct Bucket {
            latest_epoch: Option<u64>,
            count: u64,
            past_epoch_count: u64,
            acknowledged_count: u64,
            by_lane: std::collections::BTreeMap<&'static str, u64>,
            oldest_created_at: Option<i64>,
            sample_ids: Vec<i64>,
            sample_seeds: Vec<SampleSeed>,
            ids_truncated: bool,
        }
        impl Bucket {
            fn with_latest_epoch(latest_epoch: Option<u64>) -> Self {
                Self {
                    latest_epoch,
                    ..Self::default()
                }
            }
            fn push(
                &mut self,
                mut seed: SampleSeed,
                created_at: i64,
                acknowledged: bool,
                collect_sample: bool,
            ) {
                seed.acknowledged = acknowledged;
                self.count = self.count.saturating_add(1);
                if epoch_relation(seed.epoch, self.latest_epoch) == "past" {
                    self.past_epoch_count = self.past_epoch_count.saturating_add(1);
                }
                if acknowledged {
                    self.acknowledged_count = self.acknowledged_count.saturating_add(1);
                }
                *self.by_lane.entry(seed.kind).or_insert(0) += 1;
                self.oldest_created_at = Some(
                    self.oldest_created_at
                        .map_or(created_at, |p| p.min(created_at)),
                );
                if collect_sample {
                    if self.sample_ids.len() < 16 {
                        self.sample_ids.push(seed.id);
                        self.sample_seeds.push(seed);
                    } else {
                        self.ids_truncated = true;
                    }
                }
            }
            fn to_json(
                &self,
                db: &Connection,
                has_read_state: bool,
                has_links: bool,
                at: i64,
                reconcilable: bool,
                recovery_path: &'static str,
            ) -> Result<Value> {
                let mut sample_items = Vec::with_capacity(self.sample_seeds.len());
                for seed in &self.sample_seeds {
                    let reads: Vec<(Option<i64>, Option<u16>, Option<String>)> = if has_read_state {
                        let mut rstmt = db.prepare_cached(
                            "SELECT last_http_success_at, status, failure_category
                             FROM read_state
                             WHERE operation_id = ?1
                             ORDER BY purpose ASC",
                        )?;
                        let mut out = Vec::new();
                        let mut rows = rstmt.query([seed.id])?;
                        while let Some(r) = rows.next()? {
                            let http_success_at: Option<i64> = r.get(0)?;
                            let status: Option<u16> = r
                                .get::<_, Option<i64>>(1)?
                                .and_then(|s| u16::try_from(s).ok());
                            let cat: Option<String> = r.get(2)?;
                            // Match `health::api::project` provenance strictly: in `read_state`,
                            // ONLY 2xx HTTP responses have an independent persisted timestamp
                            // (`last_http_success_at`). Non-2xx HTTP status and `failure_category`
                            // are updated across separate finish/evaluate transitions and never
                            // inherit `last_failure_at`, eliminating misattribution under forward,
                            // regressed, or same-second clocks.
                            let is_2xx = status.is_some_and(|s| (200..300).contains(&s));
                            if is_2xx {
                                if cat.is_some() {
                                    out.push((None, None, cat));
                                }
                                out.push((http_success_at, status, None));
                            } else if status.is_some() || cat.is_some() {
                                out.push((None, status, cat));
                            }
                        }
                        out
                    } else {
                        Vec::new()
                    };
                    let tail = Store::build_triage_diagnostic_tail(
                        seed.evidence_observed_at,
                        seed.evidence_raw.as_deref(),
                        seed.model_attempt_raw.as_deref(),
                        &reads,
                    );
                    let mut item = json!({
                        "operation_id": seed.id,
                        "kind": seed.kind,
                        "state": seed.state,
                        "epoch": seed.epoch,
                        "epoch_relation": epoch_relation(seed.epoch, self.latest_epoch),
                        "acknowledged": seed.acknowledged,
                        "last_observed_at": tail.last_observed_at,
                        "last_http_status": tail.last_http_status,
                        "last_error_category": tail.last_error_category,
                        "category_history": tail.category_history,
                        "observations_ordered": tail.observations_ordered,
                    });
                    if let Some(err_source) = tail.last_error_source {
                        item["last_error_source"] = json!(err_source);
                    }
                    if let Some(outcome_reason) = tail.last_outcome_reason {
                        item["last_outcome_reason"] = json!(outcome_reason);
                    }
                    if let Some(outcome_source) = tail.last_outcome_source {
                        item["last_outcome_source"] = json!(outcome_source);
                    }
                    if seed.settlement_window_closed {
                        item["settlement_window_closed"] = json!(true);
                        item["automatic_eligible"] = json!(false);
                        item["next_eligible_at"] = Value::Null;
                    }
                    if let Some(polling_status) = seed.polling_status {
                        item["polling_retired"] = json!(seed.polling_retired);
                        item["polling_status"] = json!(polling_status);
                        if seed.polling_retired {
                            item["automatic_eligible"] = json!(false);
                            item["next_eligible_at"] = Value::Null;
                            if seed.retired_acknowledged {
                                item["retired_acknowledged"] = json!(true);
                            }
                        }
                    }
                    if has_links {
                        let retry_of: Option<i64> = db
                            .prepare_cached(
                                "SELECT retry_of FROM operation_links WHERE operation_id = ?1",
                            )?
                            .query_row([seed.id], |r| r.get(0))
                            .optional()?;
                        if let Some(parent_id) = retry_of {
                            item["retry_of"] = json!(parent_id);
                        }
                        let linked = inspection::linked_retries_for_operation(db, seed.id)?;
                        if !linked.is_empty() {
                            let ids: Vec<i64> = linked
                                .iter()
                                .filter_map(|v| v["operation_id"].as_i64())
                                .collect();
                            let latest_state = linked
                                .last()
                                .and_then(|v| v["state"].as_str())
                                .map(str::to_owned);
                            item["linked_retry_ids"] = json!(ids);
                            item["linked_retry_state"] = json!(latest_state);
                        }
                    }
                    sample_items.push(item);
                }
                Ok(json!({
                    "count": self.count,
                    "past_epoch_count": self.past_epoch_count,
                    "acknowledged_count": self.acknowledged_count,
                    "by_lane": self.by_lane,
                    "oldest_age_seconds": self.oldest_created_at.map(|ts| at.saturating_sub(ts).max(0)),
                    "sample_operation_ids": self.sample_ids,
                    "sample_items": sample_items,
                    "sample_truncated": self.ids_truncated,
                    "reconcilable": reconcilable,
                    "recovery_path": recovery_path,
                }))
            }
        }

        let mut live_dispatching = Bucket::with_latest_epoch(latest_epoch);
        let mut current_bound = Bucket::with_latest_epoch(latest_epoch);
        let mut current_bound_retired_404 = 0u64;
        let mut current_bound_retired_ack = 0u64;
        let mut overdue_bound_dispatching = 0u64;
        let mut operational_disposition = crate::store::state::OperationalDisposition::default();
        let mut current_unbound = Bucket::with_latest_epoch(latest_epoch);
        let mut current_model_unknown = Bucket::with_latest_epoch(latest_epoch);
        let mut superseded_model_unknown = Bucket::with_latest_epoch(latest_epoch);
        let mut awaiting_checkpoint = Bucket::with_latest_epoch(latest_epoch);
        let mut settlement_window_closed = Bucket::with_latest_epoch(latest_epoch);
        let mut historical_bound = Bucket::with_latest_epoch(latest_epoch);
        let mut historical_bound_retired_404 = 0u64;
        let mut historical_bound_retired_ack = 0u64;
        let mut historical_unbound_unack = Bucket::with_latest_epoch(latest_epoch);
        let mut historical_unbound_ack = Bucket::with_latest_epoch(latest_epoch);
        let mut historical_model_unknown = Bucket::with_latest_epoch(latest_epoch);
        let mut total = 0u64;
        struct TriageRowData {
            id: i64,
            kind_raw: String,
            work_key: String,
            state_raw: String,
            epoch: Option<u64>,
            decay_epoch: Option<u64>,
            created_at: i64,
            updated_at: i64,
            job_id: Option<String>,
            txid: Option<String>,
            next_at: i64,
            binding_revision: i64,
            policy_raw: Option<String>,
            evidence_raw: Option<String>,
            model_attempt_raw: Option<String>,
            evidence_observed_at: Option<i64>,
            http_deadline: Option<i64>,
            raw_provenance: Option<String>,
            read: Option<inspection::PageReadState>,
            has_direct_witness: bool,
        }
        let mut decay_contexts: [Option<projection::RemoteWorkContext>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        let mut finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]> = None;
        let mut strict_blocked: Option<bool> = None;
        let mut before_id = i64::MAX;
        loop {
            let mut page: Vec<TriageRowData> = Vec::new();
            {
                let mut rows = stmt.query([before_id])?;
                while let Some(r) = rows.next()? {
                    let id: i64 = r.get(0)?;
                    before_id = id;
                    page.push(TriageRowData {
                        id,
                        kind_raw: r.get(1)?,
                        work_key: r.get(2)?,
                        state_raw: r.get(3)?,
                        epoch: r.get(4)?,
                        decay_epoch: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                        job_id: r.get(8)?,
                        txid: r.get(9)?,
                        next_at: r.get(10)?,
                        binding_revision: r.get(11)?,
                        policy_raw: r.get(12)?,
                        evidence_raw: r.get(13)?,
                        model_attempt_raw: r.get(14)?,
                        evidence_observed_at: r.get(15)?,
                        http_deadline: r.get(16)?,
                        raw_provenance: r.get(17)?,
                        read: inspection::PageReadState::from_row(r, 18)?,
                        has_direct_witness: r.get(29)?,
                    });
                }
            }
            let page_count = page.len();
            if page_count == 0 {
                break;
            }
            let page_answer_blocked = if let Some(eff) = effective_config.as_ref() {
                let epochs: Vec<u64> = page
                    .iter()
                    .filter_map(|row| {
                        let lane_parsed = parse_lane_id(&row.kind_raw);
                        let safe_kind = lane_parsed.map_or("unknown", LaneId::as_str);
                        if let Some(lane_filter) = filter.lane
                            && safe_kind != lane_filter.as_str()
                        {
                            return None;
                        }
                        if let Some(ep_filter) = filter.epoch
                            && row.epoch != Some(ep_filter)
                        {
                            return None;
                        }
                        let bound = row.job_id.is_some() || row.txid.is_some();
                        if row.state_raw == "unknown"
                            && !bound
                            && row.kind_raw == "answer"
                            && crate::store::is_strictly_historical_unbound_unknown(
                                &row.kind_raw,
                                &row.work_key,
                                row.epoch,
                                row.updated_at,
                                latest_epoch,
                                &judge_assessment,
                                at,
                            )
                        {
                            row.epoch
                        } else {
                            None
                        }
                    })
                    .collect();
                if epochs.is_empty() {
                    None
                } else {
                    Some(Self::answer_retry_permanent_policy_blocked_batch(
                        &self.db, eff, &epochs, has_ev, has_links,
                    )?)
                }
            } else {
                None
            };
            for row in page {
                let id = row.id;
                let has_job = row.job_id.is_some();
                let has_tx = row.txid.is_some();
                let lane_parsed = parse_lane_id(&row.kind_raw);
                let safe_kind = lane_parsed.map_or("unknown", LaneId::as_str);
                let safe_state =
                    OperationState::parse(&row.state_raw).map_or("unknown", OperationState::as_str);
                if let Some(lane_filter) = filter.lane
                    && safe_kind != lane_filter.as_str()
                {
                    continue;
                }
                if let Some(ep_filter) = filter.epoch
                    && row.epoch != Some(ep_filter)
                {
                    continue;
                }
                let bound = has_job || has_tx;
                let acknowledged = parse_policy_ack_timestamp(row.policy_raw.as_deref(), id)
                    .ok()
                    .and_then(|(_, ack)| ack)
                    .is_some();
                if filter.unacknowledged && acknowledged {
                    continue;
                }
                let mut polling_retired = false;
                if bound
                    && matches!(row.state_raw.as_str(), "queued" | "unknown")
                    && has_job
                    && !has_tx
                    && let Some(kind) = lane_parsed
                    && let (Some(eff), Some(revs)) = (effective_config.as_ref(), lane_revisions)
                {
                    let idx = inspection::lane_index(kind);
                    if decay_contexts[idx].is_none() {
                        decay_contexts[idx] = Some(self.lane_decay_context(
                            eff,
                            kind,
                            at,
                            revs[kind.as_str()].as_str(),
                            &mut finite_totals,
                            &mut strict_blocked,
                        )?);
                    }
                    let fact = inspection::PageFact {
                        id,
                        kind,
                        key: row.work_key.clone(),
                        state: row.state_raw.clone(),
                        job_id: row.job_id.clone(),
                        txid: row.txid.clone(),
                        next_at: row.next_at,
                        binding_revision: row.binding_revision,
                        epoch: row.decay_epoch,
                        settlement_epoch: row.epoch,
                        created_at: row.created_at,
                        updated_at: row.updated_at,
                        provenance: inspection::parse_reconciliation_provenance(
                            row.raw_provenance.as_deref(),
                            row.binding_revision,
                        )?,
                        read: row.read,
                    };
                    let disp = facts_snapshot.eval_polling_disposition(
                        &fact,
                        Some((
                            eff,
                            decay_contexts[idx]
                                .as_ref()
                                .expect("initialized decay context"),
                        )),
                    )?;
                    polling_retired = disp.retired;
                }
                // Dynamically revalidate binding-scoped retired_404 acknowledgement:
                // honored ONLY while the exact same binding_revision stays dynamically retired.
                let retired_acknowledged = polling_retired
                    && parse_policy_retired_binding_ack(row.policy_raw.as_deref(), id)
                        .ok()
                        .and_then(|(_, ack)| ack)
                        .is_some_and(|(ack_rev, _)| ack_rev == row.binding_revision);
                if filter.unacknowledged && retired_acknowledged {
                    continue;
                }
                let is_historical = if row.state_raw == "unknown" && !bound {
                    self.is_historical_unbound_unknown_with_batch(
                        HistoricalUnboundCheck {
                            config: effective_config.as_ref(),
                            kind: &row.kind_raw,
                            work_key: &row.work_key,
                            op_epoch: row.epoch,
                            op_updated_at: row.updated_at,
                            latest_observed_epoch: latest_epoch,
                            judge_assessment: &judge_assessment,
                            at,
                        },
                        page_answer_blocked.as_ref(),
                    )?
                } else {
                    crate::store::is_strictly_historical_unbound_unknown(
                        &row.kind_raw,
                        &row.work_key,
                        row.epoch,
                        row.updated_at,
                        latest_epoch,
                        &judge_assessment,
                        at,
                    )
                };
                let closed = row.state_raw == "confirmed"
                    && facts_snapshot.eval_settlement_closed_fields(
                        true,
                        has_tx,
                        row.epoch,
                        row.updated_at,
                    );
                let polling_status = if row.state_raw == "confirmed" {
                    Some(if closed { "closed" } else { "active" })
                } else if bound
                    && matches!(
                        row.state_raw.as_str(),
                        "queued" | "unknown" | "included_pending" | "dispatching"
                    )
                {
                    Some(if polling_retired { "retired" } else { "active" })
                } else {
                    None
                };
                let write_timeout = lane_parsed
                    .map(|k| {
                        effective_config
                            .as_ref()
                            .unwrap_or(config)
                            .timeouts(k)
                            .http_seconds as i64
                    })
                    .unwrap_or(90)
                    .max(1);
                let live_dispatching_row = row.state_raw == "dispatching"
                    && crate::store::state::is_live_dispatching_row(
                        controller_live_for_dispatch,
                        row.http_deadline,
                        row.updated_at,
                        write_timeout,
                        at,
                    );
                let admission_blocker = matches!(
                    row.state_raw.as_str(),
                    "dispatching" | "queued" | "unknown" | "included_pending"
                ) && lane_parsed.is_some_and(|kind| {
                    effective_config
                        .as_ref()
                        .zip(structural_blockers.as_ref())
                        .is_some_and(|(eff, (acct_wide, lane_cap, acc))| {
                            *acct_wide
                                || (lane_cap[inspection::lane_index(kind)]
                                    && acc.capacity_counted_row(
                                        eff,
                                        kind,
                                        id,
                                        &row.state_raw,
                                        row.has_direct_witness,
                                    ))
                        })
                });
                operational_disposition.record_tracked(
                    crate::store::state::TrackedRowDispositionInput {
                        state: &row.state_raw,
                        bound,
                        live_dispatching: live_dispatching_row,
                        admission_blocker,
                        polling_retired,
                        settlement_closed: closed,
                        historical_unbound_unknown: row.state_raw == "unknown"
                            && !bound
                            && is_historical,
                        acknowledged,
                        historical_model_unknown: row.state_raw == "model_unknown" && is_historical,
                    },
                );
                let sample_visible = include_samples && !(filter.hide_retired && polling_retired);
                let seed = SampleSeed {
                    id,
                    kind: safe_kind,
                    state: safe_state,
                    epoch: row.epoch,
                    acknowledged: false,
                    retired_acknowledged,
                    settlement_window_closed: closed,
                    polling_retired,
                    polling_status,
                    evidence_observed_at: row.evidence_observed_at,
                    evidence_raw: row.evidence_raw,
                    model_attempt_raw: row.model_attempt_raw,
                };
                total = total.saturating_add(1);
                if row.state_raw == "confirmed" {
                    let target = if closed {
                        &mut settlement_window_closed
                    } else {
                        &mut awaiting_checkpoint
                    };
                    target.push(seed, row.created_at, false, include_samples);
                } else if row.state_raw == "dispatching" {
                    if live_dispatching_row {
                        live_dispatching.push(seed, row.created_at, false, include_samples);
                    } else if bound {
                        overdue_bound_dispatching = overdue_bound_dispatching.saturating_add(1);
                        current_bound.push(seed, row.created_at, acknowledged, include_samples);
                    } else {
                        current_unbound.push(seed, row.created_at, acknowledged, include_samples);
                    }
                } else if row.state_raw == "superseded_model_unknown" {
                    superseded_model_unknown.push(seed, row.created_at, false, include_samples);
                } else if row.state_raw == "model_unknown" {
                    let target = if is_historical {
                        &mut historical_model_unknown
                    } else {
                        &mut current_model_unknown
                    };
                    target.push(seed, row.created_at, false, include_samples);
                } else if !is_historical {
                    if bound {
                        if polling_retired {
                            current_bound_retired_404 = current_bound_retired_404.saturating_add(1);
                            if retired_acknowledged {
                                current_bound_retired_ack =
                                    current_bound_retired_ack.saturating_add(1);
                            }
                        }
                        current_bound.push(seed, row.created_at, acknowledged, sample_visible);
                    } else {
                        current_unbound.push(seed, row.created_at, acknowledged, include_samples);
                    }
                } else if bound {
                    if polling_retired {
                        historical_bound_retired_404 =
                            historical_bound_retired_404.saturating_add(1);
                        if retired_acknowledged {
                            historical_bound_retired_ack =
                                historical_bound_retired_ack.saturating_add(1);
                        }
                    }
                    historical_bound.push(seed, row.created_at, acknowledged, sample_visible);
                } else if row.state_raw != "unknown" {
                    current_unbound.push(seed, row.created_at, false, include_samples);
                } else if acknowledged {
                    historical_unbound_ack.push(seed, row.created_at, true, include_samples);
                } else {
                    historical_unbound_unack.push(seed, row.created_at, false, include_samples);
                }
            }
            if page_count < 256 {
                break;
            }
        }
        let linked_answer_retry_enabled = effective_config
            .as_ref()
            .is_some_and(inspection::linked_answer_retry_enabled);
        let linked_answer_retry_mode = effective_config
            .as_ref()
            .map_or("disabled", inspection::linked_answer_retry_policy_mode);
        let current_bound_active = current_bound
            .count
            .saturating_sub(current_bound_retired_404);
        let current_bound_active_pollable =
            current_bound_active.saturating_sub(overdue_bound_dispatching);
        let historical_bound_active = historical_bound
            .count
            .saturating_sub(historical_bound_retired_404);
        let retired_bound_count =
            current_bound_retired_404.saturating_add(historical_bound_retired_404);
        let retired_acknowledged_count =
            current_bound_retired_ack.saturating_add(historical_bound_retired_ack);
        operational_disposition.recompute_total();
        if !include_samples {
            return Ok((Value::Null, operational_disposition));
        }
        let mut current_bound_json = current_bound.to_json(
            &self.db,
            has_read_state,
            has_links,
            at,
            true,
            if current_bound_retired_404 > 0 && current_bound_active == 0 {
                "Bound job(s) retired after 14d+ HTTP 404; automatic background polling has stopped (0 automatic polls; ledger state remains immutable and routing fence stays active). Explicit `agmi recover resolve --operation <id>` remains available on demand (never replays)."
            } else if current_bound_retired_404 > 0 {
                "Active bound operations remain eligible for background polling, while retired 14d+ HTTP 404 bound jobs have stopped automatic background polling (0 automatic polls; ledger state remains immutable and routing fence stays active). Explicit `agmi recover resolve --operation <id>` remains available on demand (never replays)."
            } else {
                "Bound to a remote job_id/txid; controller polls automatically or inspect with `agmi recover resolve --operation <id>`."
            },
        )?;
        current_bound_json["missing_job_retired_count"] = json!(current_bound_retired_404);
        current_bound_json["retired_acknowledged_count"] = json!(current_bound_retired_ack);
        current_bound_json["active_bound_count"] = json!(current_bound_active);
        if current_bound.count > 0 && current_bound_active == 0 {
            current_bound_json["automatic_eligible"] = json!(false);
            current_bound_json["next_eligible_at"] = Value::Null;
        }
        let mut historical_bound_json = historical_bound.to_json(
            &self.db,
            has_read_state,
            has_links,
            at,
            true,
            if historical_bound_retired_404 > 0 && historical_bound_active == 0 {
                "Older epoch bound operations retired after 14d+ HTTP 404; automatic background polling has stopped (0 automatic polls; ledger state remains immutable 'unknown'/'queued' and routing fence stays active). Explicit `agmi recover resolve --operation <id>` remains available on demand (never replays)."
            } else if historical_bound_retired_404 > 0 {
                "Older epoch bound operations: active bound jobs remain eligible for background polling, while retired 14d+ HTTP 404 bound jobs have stopped automatic background polling (0 automatic polls; ledger state remains immutable 'unknown'/'queued' and routing fence stays active). Explicit `agmi recover resolve --operation <id>` remains available on demand (never replays)."
            } else {
                "Older epoch bound operation; background polling or `agmi recover resolve --operation <id>` can reconcile if upstream retains it."
            },
        )?;
        historical_bound_json["missing_job_retired_count"] = json!(historical_bound_retired_404);
        historical_bound_json["retired_acknowledged_count"] = json!(historical_bound_retired_ack);
        historical_bound_json["active_bound_count"] = json!(historical_bound_active);
        if historical_bound.count > 0 && historical_bound_active == 0 {
            historical_bound_json["automatic_eligible"] = json!(false);
            historical_bound_json["next_eligible_at"] = Value::Null;
        }
        let mut awaiting_checkpoint_json = awaiting_checkpoint.to_json(
            &self.db,
            has_read_state,
            has_links,
            at,
            true,
            "Confirmed on-chain transaction awaiting checkpoint finality; controller polls receipts automatically.",
        )?;
        awaiting_checkpoint_json["active_bound_count"] = json!(awaiting_checkpoint.count);
        let mut settlement_window_closed_json = settlement_window_closed.to_json(
            &self.db,
            has_read_state,
            has_links,
            at,
            true,
            "Historical confirmed transaction past the checkpoint settlement window; automatic receipt polling stopped while ledger state stays immutable 'confirmed'. Use `agmi recover resolve --operation <id>` for an explicit same-route receipt check (never replays).",
        )?;
        settlement_window_closed_json["settlement_window_closed"] = json!(true);
        settlement_window_closed_json["automatic_eligible"] = json!(false);
        settlement_window_closed_json["next_eligible_at"] = Value::Null;
        settlement_window_closed_json["active_bound_count"] = json!(0u64);
        let current_unbound_path = match linked_answer_retry_mode {
            "automatic" => {
                "No remote job_id/txid captured; no safe automatic reconciliation exists. Same-operation replay remains fenced; configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk. Inspect with `agmi recover inspect --operation <id>` and never manually replay."
            }
            "manual_grant_required" => {
                "No remote job_id/txid captured; no safe automatic reconciliation exists. Same-operation replay remains fenced; linked Answer retries are configured but require an explicit manual authorization grant. Inspect with `agmi recover inspect --operation <id>` and never manually replay."
            }
            _ => {
                "No remote job_id/txid captured; no safe automatic reconciliation exists. Same-operation replay remains fenced; linked Answer retries are disabled under the current Answer policy. Inspect with `agmi recover inspect --operation <id>` and never manually replay."
            }
        };
        let buckets = json!({
            "live_dispatching": live_dispatching.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Active submission currently in flight; controller tracks completion automatically. Never manually replay."
            )?,
            "current_bound": current_bound_json,
            "current_unbound": current_unbound.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                current_unbound_path,
            )?,
            "current_model_unknown": current_model_unknown.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Local model execution outcome uncertain; inspect before considering stopped-writer `agmi recover-model`."
            )?,
            "superseded_model_unknown": superseded_model_unknown.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Superseded uncertain local model execution retained for accounting; inspect with `agmi recover inspect --operation <id>`."
            )?,
            "awaiting_checkpoint": awaiting_checkpoint_json,
            "settlement_window_closed": settlement_window_closed_json,
            "historical_bound": historical_bound_json,
            "historical_unbound_unacknowledged": historical_unbound_unack.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Older epoch without job_id/txid; no safe automatic reconciliation exists. Review with `agmi recover inspect --operation <id>`, or preview bulk acknowledgement with `agmi recover ack --bucket historical_unbound_unacknowledged --dry-run` (never replays or mutates ledger state)."
            )?,
            "historical_unbound_acknowledged": historical_unbound_ack.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Already operator-acknowledged; remains immutable 'unknown' in the ledger and fenced from replay."
            )?,
            "historical_model_unknown": historical_model_unknown.to_json(
                &self.db,
                has_read_state,
                has_links,
                at,
                false,
                "Older epoch uncertain model attempt retained as accounting history; does not block fresh epochs."
            )?,
        });
        let uncertainty_summary = crate::store::state::UncertaintySummary {
            unresolved_effects: live_dispatching
                .count
                .saturating_add(current_bound.count)
                .saturating_add(current_unbound.count)
                .saturating_add(historical_bound.count)
                .saturating_add(historical_unbound_unack.count)
                .saturating_add(historical_unbound_ack.count),
            unresolved_model_attempts: current_model_unknown
                .count
                .saturating_add(superseded_model_unknown.count)
                .saturating_add(historical_model_unknown.count),
            awaiting_checkpoint_finality: awaiting_checkpoint
                .count
                .saturating_add(settlement_window_closed.count),
            total_tracked: total,
        };
        let actionable_count = current_bound
            .count
            .saturating_add(current_unbound.count)
            .saturating_add(current_model_unknown.count)
            .saturating_add(historical_unbound_unack.count);
        let retained_count = total.saturating_sub(actionable_count);
        let in_flight_count = live_dispatching.count;
        let active_background_bound_count = current_bound_active_pollable
            .saturating_add(historical_bound_active)
            .saturating_add(awaiting_checkpoint.count);
        let note = match linked_answer_retry_mode {
            "automatic" => {
                "Read-only local triage. Unknown outcomes stay immutable in the ledger and same-operation replay remains fenced; triage never authorizes replay. Configured linked Answer retries (`retry_uncertain_answers`) remain policy-authorized with accepted duplicate-submission risk."
            }
            "manual_grant_required" => {
                "Read-only local triage. Unknown outcomes stay immutable in the ledger and same-operation replay remains fenced; triage never authorizes replay. Linked Answer retries are configured but require an explicit manual authorization grant."
            }
            _ => {
                "Read-only local triage. Unknown outcomes stay immutable in the ledger and same-operation replay remains fenced; triage never authorizes replay. Linked Answer retries are disabled under the current Answer policy."
            }
        };
        Ok((
            json!({
                "checked_at": at,
                "latest_observed_epoch": latest_epoch,
                "total_unresolved": total,
                "actionable_count": actionable_count,
                "retained_count": retained_count,
                "in_flight_count": in_flight_count,
                "active_background_bound_count": active_background_bound_count,
                "retired_bound_count": retired_bound_count,
                "retired_acknowledged_count": retired_acknowledged_count,
                "linked_answer_retry_enabled": linked_answer_retry_enabled,
                "linked_answer_retry_mode": linked_answer_retry_mode,
                "uncertainty_summary": uncertainty_summary,
                "operational_disposition": operational_disposition,
                "replay_authorized": false,
                "filters": {
                    "lane": filter.lane.map(|l| l.as_str()),
                    "epoch": filter.epoch,
                    "unacknowledged": filter.unacknowledged,
                    "hide_retired": filter.hide_retired,
                },
                "buckets": buckets,
                "note": note,
            }),
            operational_disposition,
        ))
    }
}
