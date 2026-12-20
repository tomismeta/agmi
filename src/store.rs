use crate::capability::LaneId;
use crate::config::{
    Config, CountLimit, HistoricalAnswerCapacity, Mode, Participation, ParticipationMode,
};
use crate::journal::CURRENT_JOURNAL_FORMAT;
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

mod accounting;
mod authority;
mod events;
mod rebind;
mod recovery;
pub(crate) use authority::{
    AccountAdmissionGuard, AccountLock, account_home, admin_identity_initialized, validate_page,
};
static DATABASE_OPEN: Mutex<()> = Mutex::new(());
use authority::{
    Binding, WRITER_MARKER, WriterInode, account_lock_path, binding_at, check_sqlite_has_moved,
    create_private_temp_database, device_shift_permitted, dir_device,
    ensure_no_stale_database_artifacts, lock_path, private_dir, private_file,
    publish_new_file_in_dir, read_account_binding, read_binding, read_private_bytes,
    validate_private_dir, validate_private_file, write_binding, write_binding_bytes, writer_marker,
};
#[cfg(test)]
use authority::{
    linux_block_major_shift_devs, linux_dev_major, linux_dev_minor, prepare_database,
    with_test_device_shift,
};
pub(crate) use events::{EventCursorError, JournalEvent};
pub use rebind::{RebindError, recover_rebind_with_guard};
pub use recovery::{
    BulkAckBucket, BulkAckPlan, OperationsFilter, TriageFilter, parse_human_duration_seconds,
    parse_since_timestamp, parse_since_timestamp_now, recovery_refusal_with_guard,
};
pub(crate) use recovery::{
    HistoricalPayloadStatus, SimulationSelectionOverrides, classify_historical_answer_payload,
    doctor_repairs, skipped_doctor_repair,
};
mod admission;
pub(crate) mod answerloop;
mod lane_control;
mod model_attempt;
mod model_retry;
pub(crate) use admission::{
    AdmissionStampSnapshot, EffectCandidate, OperationBinding, PreparationInputs,
};
pub(crate) use lane_control::{AdmissionObservation, LaneAdmissionGuard};
pub use lane_control::{
    LaneControlError, lane_control_status, set_lane_paused, set_lane_paused_with_guard,
};
use lane_control::{
    LaneGateSet, LaneStateMatch, classify_required_lane_state, initialize_lane_state,
    open_required_lane_gates, provision_lane_gates, validate_required_lane_state,
};
pub(crate) use model_attempt::{ModelAttemptRequest, ModelProducerDraft, ModelProducerProvenance};
mod epoch;
pub(crate) use epoch::EpochPageQuery;
mod inspection;
pub mod migration;
mod projection;
pub(crate) use projection::{JudgeInventory, judge_inventory};
mod reads;
mod schema;
pub(crate) mod state;
pub(crate) use reads::{
    ChallengeBatchCandidate, DiscoverySource, HistoricalReceiptTimestamps,
    HistoricalReceiptWitnessKey, HistoricalReceiptWitnessRing, LaneObservation,
    LaneObservationStamp, READ_SCHEDULE_SCHEMA, ReadKey, ReadScheduleLane, ReadScheduleSnapshot,
    ReconciliationPass, ReconciliationReadCompletion, ReconciliationSelectionMeta,
    ReconciliationService,
};
#[cfg(test)]
pub(crate) use reads::{MAX_HISTORICAL_RECEIPT_WITNESSES, MAX_READ_SCHEDULE_BYTES};

use schema::initialize_schema;
pub(crate) use state::OperationState;
#[cfg(test)]
mod answerloop_tests;
#[cfg(test)]
mod atomic_tests;
#[cfg(test)]
mod writer_continuity_tests;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconciliationProvenance {
    binding_revision: i64,
    bound_since: Option<i64>,
    first_observed_at: i64,
    consecutive_404: u8,
    last_result_at: Option<i64>,
    last_status: Option<u16>,
    #[serde(default)]
    observer_authority_epoch: Option<u64>,
    #[serde(default)]
    active_request_sequence: Option<u64>,
}

#[derive(Debug)]
pub struct RoutingProfileError;
impl std::fmt::Display for RoutingProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("API routing differs while unresolved or reusable work remains; restore the prior network.api profile before continuing")
    }
}
impl std::error::Error for RoutingProfileError {}

#[derive(Debug)]
pub struct RefusalRecoveryError(pub &'static str);
impl std::fmt::Display for RefusalRecoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for RefusalRecoveryError {}

#[derive(Debug)]
pub struct AccountLockHeldError(pub &'static str);
impl std::fmt::Display for AccountLockHeldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for AccountLockHeldError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateDirError {
    NotPrivate,
    DatabaseArtifactPresent,
}

impl StateDirError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotPrivate => "state_dir_not_private",
            Self::DatabaseArtifactPresent => "state_database_artifact_present",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::NotPrivate => {
                "State or lock directory must be a real directory owned by this user with mode 0700 (fix permissions with chmod 0700 without deleting existing files)."
            }
            Self::DatabaseArtifactPresent => {
                "Unexpected existing database or sidecar artifact in state directory; preserve existing files and inspect recovery prerequisites."
            }
        }
    }
}

impl std::fmt::Display for StateDirError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}
impl std::error::Error for StateDirError {}

pub fn is_account_lock_held(error: &anyhow::Error) -> bool {
    error.is::<AccountLockHeldError>()
        || error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
}

#[derive(Debug)]
struct MissingRefusalOperation;
impl std::fmt::Display for MissingRefusalOperation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("operation not found")
    }
}
impl std::error::Error for MissingRefusalOperation {}

#[derive(Clone, Copy)]
pub(crate) struct LaneAdmissionContext<'a> {
    pub(crate) config: &'a Config,
    pub(crate) account: &'a AccountAdmissionGuard,
    pub(crate) lane_guard: &'a LaneAdmissionGuard,
    pub(crate) stamp: &'a AdmissionStampSnapshot,
}

pub(crate) struct HistoricalUnboundCheck<'a> {
    pub(crate) config: Option<&'a Config>,
    pub(crate) kind: &'a str,
    pub(crate) work_key: &'a str,
    pub(crate) op_epoch: Option<u64>,
    pub(crate) op_updated_at: i64,
    pub(crate) latest_observed_epoch: Option<u64>,
    pub(crate) judge_assessment: &'a Value,
    pub(crate) at: i64,
}

/// Local-only extension of recover resolve. A preview never opens a writer;
/// application requires its exact snapshot token and excludes a live controller.
pub(crate) fn now() -> i64 {
    crate::fs_util::now_unix_seconds()
}

/// Durable observations are diagnostics, never a submission permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostedIdentityOutcome {
    Verified,
    Unavailable,
    AuthenticationFailed,
    IdentityMismatch,
    InvalidResponse,
}

impl HostedIdentityOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unavailable => "unavailable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::IdentityMismatch => "identity_mismatch",
            Self::InvalidResponse => "invalid_response",
        }
    }

    fn rejection(self) -> Option<&'static str> {
        match self {
            Self::AuthenticationFailed | Self::IdentityMismatch => Some(self.as_str()),
            _ => None,
        }
    }
}
/// Persisted second-resolution deadlines must never expire a fractional second
/// before Retry-After. Rounding upward is conservative across process restarts.
pub(crate) fn not_before(seconds: u64) -> i64 {
    now()
        .saturating_add(seconds.min(i64::MAX as u64) as i64)
        .saturating_add(1)
}

pub(crate) fn digest(bytes: impl AsRef<[u8]>) -> String {
    crate::fs_util::sha256_hex(bytes.as_ref())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DrainJournalSnapshot {
    pub database_id: String,
    pub paused: bool,
    pub generation: i64,
    pub active_answerloops: u64,
    pub generating_ops: u64,
    pub dispatching_ops: u64,
    pub spool_dirs: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Control {
    pub paused: bool,
    pub generation: i64,
}

#[derive(Clone)]
pub(crate) struct Operation {
    pub id: i64,
    pub kind: LaneId,
    pub key: String,
    pub state: String,
    pub request: Value,
    /// Canonical `solver.epoch` decoded from `operations.request` (`0..=i64::MAX`),
    /// matching SQLite `sql_strict_solver_epoch_expr` identically.
    pub(crate) strict_epoch: Option<u64>,
    pub result: Option<Value>,
    pub payload: Option<Value>,
    pub job_id: Option<String>,
    pub txid: Option<String>,
    pub next_at: i64,
    pub binding_revision: i64,
    persisted_binding_revision: std::cell::Cell<i64>,
    persisted_state: std::cell::RefCell<String>,
    pub generation: i64,
}

/// Only retained transition events establish phase starts; updated_at is
/// intentionally not treated as historical phase evidence.
#[derive(Default)]
struct WaitEvidence {
    generating: Option<i64>,
    captured: Option<i64>,
    queued: Option<i64>,
    dispatch: Option<i64>,
}

impl WaitEvidence {
    fn projection(&self, state: &str, effect_since: Option<i64>, current: i64) -> Value {
        let valid = |at: Option<i64>| at.filter(|at| *at >= 0 && *at <= current);
        let generating =
            valid(self.generating).filter(|_| matches!(state, "generating" | "loop_active"));
        let captured = valid(self.captured).filter(|_| {
            matches!(state, "generated" | "prepared")
                && self.dispatch.is_none()
                && effect_since.is_none()
        });
        let queued = valid(self.queued).filter(|_| state == "queued");
        let effect = valid(effect_since.or(self.dispatch)).filter(|_| {
            matches!(
                state,
                "dispatching" | "queued" | "unknown" | "included_pending"
            )
        });
        let age = |at: Option<i64>| at.map(|at| current.saturating_sub(at));
        json!({
            "observed_at":current,
            "generation_started_at":generating,"generation_age_seconds":age(generating),
            "model_captured_at":captured,"unsent_since_capture_seconds":age(captured),
            "queued_since":queued,"queued_age_seconds":age(queued),
            "effect_since":effect,"effect_age_seconds":age(effect),
            "basis":"durable_transition_evidence"
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReadBackoff {
    pub failures: u32,
    pub next_at: i64,
    pub last_failure_at: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AdmissionCutoff {
    pub at: i64,
    pub grant_id: i64,
}
impl AdmissionCutoff {
    fn current() -> Self {
        Self {
            at: now(),
            grant_id: i64::MAX,
        }
    }
}

fn read_delay(failures: u32, base: u64, cap: u64, jitter: u64) -> u64 {
    crate::decision::pacing::read_backoff_delay(failures, base, cap, jitter)
}

pub(crate) fn safe_supersession_reason(reason: &str) -> Option<&'static str> {
    match reason {
        "epoch_changed" => Some("epoch_changed"),
        "already_answered" => Some("already_answered"),
        "challenge_changed" => Some("challenge_changed"),
        "payload_invalid" => Some("payload_invalid"),
        "request_invalid" => Some("request_invalid"),
        "assignment_absent" => Some("assignment_absent"),
        "assignment_changed" => Some("assignment_changed"),
        _ => None,
    }
}

pub(super) fn persist_supersession_reason_in(
    tx: &rusqlite::Transaction<'_>,
    op_id: i64,
    detail: Option<&str>,
) -> Result<()> {
    if let Some(sub_reason) = detail.and_then(safe_supersession_reason) {
        tx.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (?1,json_object('supersession_reason',?2))
             ON CONFLICT(operation_id) DO UPDATE SET policy=json_set(
                CASE WHEN json_valid(operation_evidence.policy) THEN operation_evidence.policy ELSE '{}' END,
                '$.supersession_reason',?2)",
            params![op_id, sub_reason],
        )?;
    }
    Ok(())
}

pub(super) fn persist_timeout_attribution_in(
    tx: &rusqlite::Transaction<'_>,
    op_id: i64,
    attribution: Option<crate::solver::contract::TimeoutAttribution>,
) -> Result<()> {
    if let Some(attr) = attribution {
        let payload = json!({
            "controlling_limit": attr.controlling_limit.as_str(),
            "adapter": attr.adapter,
            "stage": attr.stage,
        });
        tx.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (?1,json_object('timeout_attribution',json(?2)))
             ON CONFLICT(operation_id) DO UPDATE SET policy=json_set(
                CASE WHEN json_valid(operation_evidence.policy) THEN operation_evidence.policy ELSE '{}' END,
                '$.timeout_attribution',json(?2))",
            params![op_id, payload.to_string()],
        )?;
    }
    Ok(())
}

pub(crate) fn safe_read_category(category: &str) -> &'static str {
    match category {
        "timeout" => "timeout",
        "connect" => "connect",
        "request" => "request",
        "body_interrupted" => "body_interrupted",
        "response_too_large" => "response_too_large",
        "invalid_json" => "invalid_json",
        "credential_echo_redacted" => "credential_echo_redacted",
        "http_status" => "http_status",
        "authentication_rejected" => "authentication_rejected",
        "permission_denied" => "permission_denied",
        "endpoint_halted" => "endpoint_halted",
        "redirect_refused" => "redirect_refused",
        "not_found" => "not_found",
        "request_timeout" => "request_timeout",
        crate::protocol::BOUND_JOB_EXPIRY_CONFLICT => crate::protocol::BOUND_JOB_EXPIRY_CONFLICT,
        "gone" => "gone",
        "rate_limited" => "rate_limited",
        "request_rejected" => "request_rejected",
        "bad_gateway" => "bad_gateway",
        "service_unavailable" => "service_unavailable",
        "gateway_timeout" => "gateway_timeout",
        "upstream_error" => "upstream_error",
        "upstream_rejected" => "upstream_rejected",
        _ => "unusable_response",
    }
}

pub(crate) struct Store {
    db: Connection,
    binding: Option<(PathBuf, Binding)>,
    writer_path: Option<(PathBuf, fs::Metadata)>,
    database_file: Option<(PathBuf, fs::Metadata)>,
}

fn same_journal_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (left, right);
        false
    }
}

#[derive(Clone, serde::Serialize)]
struct HistoricalAnswer {
    operation_id: i64,
    accepted_answer_id: i64,
}

struct RiskDecision {
    accounting: UncertaintyAccounting,
    retry_of: Option<i64>,
    grant: Option<i64>,
}

const HISTORICAL_EXAMPLE_LIMIT: usize = 20;

// Operations and direct retry linkage remain authoritative; this query never
// resolves an original or treats age/same-epoch similarity as acceptance.
// Drive from operation_links so SQLite does not scan every finalized answer.
pub(super) fn historical_answers_sql() -> String {
    let orig_ep = sql_strict_solver_epoch_expr("original.request");
    let acc_ep = sql_strict_solver_epoch_expr("accepted.request");
    format!(
        "SELECT original.id AS operation_id,MIN(accepted.id) AS accepted_answer_id
    FROM operation_links link
    CROSS JOIN operations original ON original.id=link.retry_of
    CROSS JOIN operation_evidence evidence ON evidence.operation_id=original.id
    CROSS JOIN operations accepted ON accepted.id=link.operation_id
    WHERE original.kind='answer' AND original.state='unknown'
    AND original.job_id IS NULL AND original.txid IS NULL
    AND evidence.dispatch_sequence IS NOT NULL
    AND accepted.id>original.id AND accepted.kind='answer' AND accepted.txid IS NOT NULL
    AND accepted.state IN ('included_pending','confirmed','final')
    AND {orig_ep}={acc_ep}
    GROUP BY original.id"
    )
}

fn sql_strict_solver_epoch_with_extra(req_col: &str, extra: Option<&str>) -> String {
    let safe = format!("CASE WHEN json_valid({req_col}) THEN {req_col} ELSE '{{}}' END");
    let extra_sql = extra.map(|pred| format!(" AND {pred}")).unwrap_or_default();
    format!(
        "(CASE WHEN json_valid({req_col}) \
         AND json_type({safe})='object' \
         AND json_type({safe},'$.solver')='object' \
         AND json_type({safe},'$.solver.epoch')='integer' \
         AND typeof(json_extract({safe},'$.solver.epoch'))='integer' \
         AND json_extract({safe},'$.solver.epoch')>=0{extra_sql} \
         THEN json_extract({safe},'$.solver.epoch') END)"
    )
}

/// Canonical SQLite expression extracting a strict `solver.epoch` (`0..=i64::MAX`)
/// from an operation's raw JSON `request` column. Returns `NULL` for malformed JSON,
/// non-object roots or `solver` payloads, non-integer / negative epochs, or oversized
/// integers that SQLite widens to `real`.
pub(super) fn sql_strict_solver_epoch_expr(req_col: &str) -> String {
    sql_strict_solver_epoch_with_extra(req_col, None)
}

/// Variant of `sql_strict_solver_epoch_expr` that also requires `solver.kind` to equal `kind_col`.
pub(super) fn sql_strict_solver_epoch_for_kind_expr(req_col: &str, kind_col: &str) -> String {
    let safe = format!("CASE WHEN json_valid({req_col}) THEN {req_col} ELSE '{{}}' END");
    sql_strict_solver_epoch_with_extra(
        req_col,
        Some(&format!("json_extract({safe},'$.solver.kind')={kind_col}")),
    )
}

/// Extract a strict non-negative `i64` `solver.epoch` (`0..=i64::MAX`) from a parsed
/// `operations.request` JSON value, matching `sql_strict_solver_epoch_expr` identically.
pub(crate) fn parse_strict_solver_epoch_value(request: &Value) -> Option<u64> {
    let epoch = request
        .as_object()?
        .get("solver")?
        .as_object()?
        .get("epoch")?
        .as_i64()?;
    u64::try_from(epoch).ok()
}

/// Extract `solver.epoch` (`0..=i64::MAX`) from a raw JSON `operations.request` string.
#[cfg(test)]
pub(crate) fn parse_strict_solver_epoch(raw: &str) -> Option<u64> {
    let value: Value = serde_json::from_str(raw).ok()?;
    parse_strict_solver_epoch_value(&value)
}

#[derive(Clone, Default)]
struct UncertaintyAccounting {
    total: u64,
    /// False when cumulative historical counts and account-wide grace were
    /// deliberately not evaluated (unbounded participation-first fresh work).
    /// Counts read as zero then; evidence must say so instead of implying it.
    history_evaluated: bool,
    own_total: u64,
    own_exempt: u64,
    own_blockers: Vec<i64>,
    restriction_basis: Option<&'static str>,
    eligible: u64,
    exempt: u64,
    historical: Vec<HistoricalAnswer>,
    blockers: Vec<i64>,
    writing: bool,
    own_writing: bool,
    retry_not_before: i64,
    grace_until: i64,
    non_writing_grace_until: i64,
    retry_grace_until: i64,
    restriction_scope: Option<String>,
    retry_origin_floor: i64,
}

impl UncertaintyAccounting {
    fn active(&self) -> u64 {
        self.own_total - self.own_exempt
    }
}

fn identity(config: &Config) -> Result<String> {
    Ok(serde_json::to_string(&json!({
        "chain": config.network.chain,
        "address": config.network.address,
        "base_url": config.network.base_url,
        "credential_file": config.network.credential_file,
    }))?)
}

pub(super) fn canonical_origin(raw: &str) -> Result<String> {
    let origin = reqwest::Url::parse(raw)?.origin().ascii_serialization();
    if origin == "null" {
        bail!("non-tuple restriction origin");
    }
    Ok(origin)
}

pub(super) fn canonical_origin_for_config(config: &Config) -> Result<String> {
    canonical_origin(&config.network.base_url)
}

pub(super) fn origin_lookup_keys(bare: &str) -> (String, String) {
    (bare.to_owned(), format!("{bare}/"))
}

pub(super) fn has_unmaterialized_slash_origin_restrictions(
    db: &Connection,
    config: &Config,
) -> Result<bool> {
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    let bare = canonical_origin_for_config(config)?;
    let (bare, slash) = origin_lookup_keys(&bare);
    Ok(db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM request_restrictions s
            WHERE s.authority=?1 AND s.origin=?3
              AND NOT EXISTS(
                  SELECT 1 FROM request_restrictions b
                  WHERE b.authority=s.authority
                    AND b.origin=?2
                    AND b.scope=s.scope
                    AND b.target=s.target
                    AND b.basis=s.basis
                    AND b.not_before >= s.not_before
                    AND b.read_class >= s.read_class
                    AND b.effect_class >= s.effect_class
              )
        )",
        params![authority, bare, slash],
        |row| row.get(0),
    )?)
}

pub(super) fn materialize_bare_origin_restrictions(
    tx: &rusqlite::Transaction<'_>,
    config: &Config,
) -> Result<()> {
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    let bare = canonical_origin_for_config(config)?;
    let (bare, slash) = origin_lookup_keys(&bare);
    tx.execute(
        "INSERT INTO request_restrictions(
            authority,origin,scope,target,basis,not_before,observed_at,
            request_id,source,read_class,effect_class,server_minimum_seconds,policy
        )
        SELECT
            authority,?2,scope,target,basis,not_before,observed_at,
            request_id,source,read_class,effect_class,server_minimum_seconds,policy
        FROM request_restrictions
        WHERE authority=?1 AND origin=?3
        ON CONFLICT(authority,origin,scope,target,basis) DO UPDATE SET
            not_before=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.not_before
                ELSE request_restrictions.not_before
            END,
            observed_at=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.observed_at
                ELSE request_restrictions.observed_at
            END,
            request_id=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.request_id
                ELSE request_restrictions.request_id
            END,
            source=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.source
                ELSE request_restrictions.source
            END,
            read_class=MAX(request_restrictions.read_class, excluded.read_class),
            effect_class=MAX(request_restrictions.effect_class, excluded.effect_class),
            server_minimum_seconds=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.server_minimum_seconds
                ELSE request_restrictions.server_minimum_seconds
            END,
            policy=CASE
                WHEN excluded.not_before > request_restrictions.not_before THEN excluded.policy
                ELSE request_restrictions.policy
            END
        WHERE excluded.not_before > request_restrictions.not_before
           OR excluded.read_class > request_restrictions.read_class
           OR excluded.effect_class > request_restrictions.effect_class",
        params![authority, bare, slash],
    )?;
    Ok(())
}

impl Store {
    pub(crate) fn challenge_observed_answered(&self, epoch: u64) -> Result<bool> {
        if !self.has_table("lane_observations")? {
            return Ok(false);
        }
        let Ok(epoch_i64) = i64::try_from(epoch) else {
            return Ok(false);
        };
        let observed: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lane_observations WHERE lane='answer' AND epoch=?1 AND answered=1)",
            [epoch_i64],
            |row| row.get(0),
        )?;
        Ok(observed)
    }

    fn schema_version(&self) -> Result<i64> {
        Ok(self
            .db
            .query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
                r.get(0)
            })?)
    }

    pub(crate) fn database_identity(&self) -> Result<(String, i64)> {
        Ok(self.db.query_row(
            "SELECT database_id,dispatch_sequence FROM authority WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    /// Identity of the database file actually read by this store: the
    /// authoritative content id from the open connection plus the file object
    /// identity observed around the open. Diagnostics must match a process
    /// bracket against this identity, never against a path heartbeat alone.
    /// Missing file identity reports nulls and never grants attribution.
    ///
    /// On unix the identity is verified against the actual open handle at
    /// projection time, not just the open-time stat: the bundled unix VFS
    /// reports whether the path was renamed, moved, deleted, or replaced
    /// since this connection opened it (SQLITE_FCNTL_HAS_MOVED), and the live
    /// path must still resolve to the pinned file object. An unavailable
    /// handle answer or any mismatch fails closed instead of attributing a
    /// different database. The content id is selected on this same handle, so
    /// callers holding the snapshot transaction across the projection keep
    /// the rows and the identity describing one view.
    pub(crate) fn journal_identity(&self) -> Result<Value> {
        let (database_id, _) = self.database_identity()?;
        #[cfg(unix)]
        let (device, inode) = match &self.database_file {
            Some((path, expected)) => {
                use std::os::unix::fs::MetadataExt;
                let mut moved: std::os::raw::c_int = 0;
                self.db
                    .file_control(Some("main"), rusqlite::FileControl::HasMoved(&mut moved))
                    .context("journal handle identity unavailable")?;
                if moved != 0 {
                    bail!("journal moved since open; reread local state");
                }
                let current = fs::symlink_metadata(path)?;
                if !same_journal_file(&current, expected) {
                    bail!("journal replaced since open; reread local state");
                }
                (Some(expected.dev()), Some(expected.ino()))
            }
            None => (None, None),
        };
        #[cfg(not(unix))]
        let (device, inode): (Option<u64>, Option<u64>) = (None, None);
        Ok(json!({"database_id": database_id, "device": device, "inode": inode}))
    }

    fn check_config_identity(&self, config: &Config) -> Result<()> {
        let stored: String = self.db.query_row(
            "SELECT identity FROM control WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if stored != identity(config)? {
            bail!("state belongs to a different immutable network identity");
        }
        Ok(())
    }

    fn check_binding(&self, config: &Config) -> Result<()> {
        let stored: String = self.db.query_row(
            "SELECT identity FROM control WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let account: Value = serde_json::from_str(&stored)?;
        let path = account_lock_path(
            account["chain"]
                .as_str()
                .context("stored account chain missing")?,
            account["address"]
                .as_str()
                .context("stored account address missing")?,
            "binding",
        )?;
        if let Some(binding) = read_account_binding(&path)? {
            let (id, sequence) = self.database_identity()?;
            if id != binding.database_id
                || sequence < binding.dispatch_sequence
                || binding.identity != digest(&stored)
                || binding.location != fs::canonicalize(&config.state_dir)?.to_string_lossy()
            {
                return Err(
                    anyhow::anyhow!("bound journal identity or dispatch witness mismatch")
                        .context(LaneControlError::Continuity),
                );
            }
            // Unanchored metadata is inspectable, but never grants mutation.
            if binding.writer_inode.is_some() {
                let writer_path = path.with_extension("writer");
                let writer =
                    lane_control::opened_file(&writer_path, false, false).map_err(|err| {
                        if err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            err.context(LaneControlError::MissingState)
                        } else {
                            err
                        }
                    })?;
                binding.check_writer(&writer_path, &writer.metadata()?)?;
            }
            if binding.admission_inode.is_some() {
                let admission_path = path.with_extension("admission");
                let admission =
                    lane_control::opened_file(&admission_path, false, false).map_err(|err| {
                        if err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            err.context(LaneControlError::MissingState)
                        } else {
                            err
                        }
                    })?;
                binding.check_admission(&admission_path, &admission.metadata()?)?;
            }
        }
        Ok(())
    }

    pub(super) fn writer_authority_status(&self) -> Result<Value> {
        let stored: String = self.db.query_row(
            "SELECT identity FROM control WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let account: Value = serde_json::from_str(&stored)?;
        let path = account_lock_path(
            account["chain"]
                .as_str()
                .context("stored account chain missing")?,
            account["address"]
                .as_str()
                .context("stored account address missing")?,
            "binding",
        )?;
        let binding = read_account_binding(&path)?;
        let marker = read_private_bytes(&path.with_extension("writer"), 64)?;
        let unanchored_admission_intact = binding.as_ref().is_none_or(|binding| {
            binding.admission_inode.is_some()
                || lane_control::opened_file(&path.with_extension("admission"), false, false)
                    .is_ok()
        });
        if let Some(binding) = &binding
            && binding.admission_inode.is_some()
        {
            let admission_path = path.with_extension("admission");
            binding.check_admission(&admission_path, &fs::symlink_metadata(&admission_path)?)?;
        }
        let (state, prerequisite) = match binding {
            Some(_) if !unanchored_admission_intact => (
                "authority_incomplete",
                Some(
                    "Established account-admission gate is missing or unsafe; authoritative recovery is required, not first-anchor adoption.",
                ),
            ),
            Some(binding) if binding.writer_inode.is_some() => {
                let writer_path = path.with_extension("writer");
                let writer = lane_control::opened_file(&writer_path, false, false)?;
                binding.check_writer(&writer_path, &writer.metadata()?)?;
                if marker.as_deref() == Some(WRITER_MARKER) && binding.admission_inode.is_none() {
                    (
                        "admission_unanchored",
                        Some(
                            "Stop all controllers and native work; explicit recover adopt must establish account-admission continuity before ordinary use.",
                        ),
                    )
                } else if marker.as_deref() == Some(WRITER_MARKER) {
                    ("anchored", None)
                } else if marker.as_deref() == Some(b"") {
                    (
                        "initialization_interrupted",
                        Some(
                            "Stop all controllers and native work; explicit recover adopt may finish the marker only on this same anchored inode.",
                        ),
                    )
                } else {
                    bail!("permanent writer marker changed; authoritative recovery required");
                }
            }
            Some(binding)
                if binding.admission_inode.is_some()
                    && marker.as_deref() == Some(WRITER_MARKER) =>
            {
                (
                    "writer_unanchored",
                    Some(
                        "Stop all controllers and native work; explicit recover adopt requires the intact writer and matching admission anchor.",
                    ),
                )
            }
            Some(_) if marker.as_deref() == Some(WRITER_MARKER) => (
                "unanchored",
                Some(
                    "Stop all controllers and native work, then use explicit recover adopt to establish first-inode continuity; pre-adoption history is not proved.",
                ),
            ),
            Some(_) => (
                "authority_incomplete",
                Some(
                    "Established writer marker is missing or changed; authoritative recovery is required, not lock deletion or re-adoption.",
                ),
            ),
            None => (
                "unbound",
                Some(
                    "Explicit stopped recover adopt requires intact initialized journal and lane evidence.",
                ),
            ),
        };
        Ok(json!({"state":state,"recovery_prerequisite":prerequisite}))
    }

    pub(crate) fn continuity(&self) -> Result<()> {
        Self::continuity_in(
            &self.db,
            &self.binding,
            &self.writer_path,
            &self.database_file,
        )
    }

    fn continuity_in(
        db: &Connection,
        binding: &Option<(PathBuf, Binding)>,
        writer_path: &Option<(PathBuf, fs::Metadata)>,
        database_file: &Option<(PathBuf, fs::Metadata)>,
    ) -> Result<()> {
        migration::ensure_complete(db)?;
        check_sqlite_has_moved(db).context("bound journal continuity lost")?;
        if let Some((path, expected)) = database_file {
            lane_control::check_file_identity(path, expected)
                .context("bound journal continuity lost")?;
        }
        if let Some((path, expected)) = writer_path {
            lane_control::check_file_identity(path, expected)
                .context("writer lock inode changed; stopping authority")?;
        }
        if let Some((path, expected)) = binding {
            let current = binding_at(path)?.context("independent account binding disappeared")?;
            let (id, sequence): (String, i64) = db.query_row(
                "SELECT database_id,dispatch_sequence FROM authority WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if current.database_id != id
                || current.database_id != expected.database_id
                || current.dispatch_sequence > sequence
                || current.identity != expected.identity
                || current.dispatch_sequence < expected.dispatch_sequence
                || current.location != expected.location
                || current.writer_inode != expected.writer_inode
                || current.admission_inode != expected.admission_inode
            {
                bail!("account binding continuity lost");
            }
            let (writer, metadata) = writer_path
                .as_ref()
                .context("bound store lacks writer authority")?;
            expected.check_writer(writer, metadata)?;
            current.check_writer(writer, metadata)?;
            let admission_path = path.with_extension("admission");
            let admission_metadata = fs::symlink_metadata(&admission_path)?;
            expected.check_admission(&admission_path, &admission_metadata)?;
            current.check_admission(&admission_path, &admission_metadata)?;
            if read_private_bytes(writer, 64)?.as_deref() != Some(WRITER_MARKER) {
                bail!("permanent writer marker changed");
            }
            let disk = Path::new(&expected.location).join("state.sqlite3");
            let db_path: String = db.query_row(
                "SELECT file FROM pragma_database_list WHERE name='main'",
                [],
                |r| r.get(0),
            )?;
            if !disk.exists() || fs::canonicalize(disk)? != Path::new(&db_path) {
                bail!("bound journal path disappeared");
            }
        }
        Ok(())
    }
    pub(crate) fn read_only(config: &Config) -> Result<Option<Self>> {
        Self::read_only_with_timeout(config, std::time::Duration::from_secs(5))
    }

    pub(crate) fn read_only_with_timeout(
        config: &Config,
        timeout: std::time::Duration,
    ) -> Result<Option<Self>> {
        Ok(Self::read_only_with_version_policy(config, false, timeout)?.map(|(store, _)| store))
    }

    pub(super) fn read_only_for_adoption(config: &Config) -> Result<Option<(Self, i64)>> {
        Self::read_only_with_version_policy(config, true, std::time::Duration::from_secs(5))
    }

    fn read_only_with_version_policy(
        config: &Config,
        allow_format4_authority: bool,
        timeout: std::time::Duration,
    ) -> Result<Option<(Self, i64)>> {
        let path = config.state_dir.join("state.sqlite3");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if read_binding(config)?.is_some()
                    || fs::metadata(lock_path(config, "writer")?).is_ok_and(|m| m.len() != 0)
                {
                    return Err(anyhow::anyhow!("bound journal is missing")
                        .context(LaneControlError::Continuity));
                }
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        validate_private_dir(&config.state_dir)?;
        let path = fs::canonicalize(&config.state_dir)?.join("state.sqlite3");
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("state must be a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != crate::os::account::euid()
                || metadata.mode() & 0o077 != 0
                || metadata.nlink() != 1
            {
                bail!("state must be private and owned by this user");
            }
        }
        let db = {
            let _opening = DATABASE_OPEN
                .lock()
                .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
            Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?
        };
        let clamped_timeout = timeout.max(std::time::Duration::from_millis(50));
        db.busy_timeout(clamped_timeout)?;
        let version_deadline = std::time::Instant::now() + clamped_timeout;
        let version: i64 = {
            let mut attempt = 0_u8;
            loop {
                match db.query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                }) {
                    Ok(version) => break version,
                    Err(rusqlite::Error::SqliteFailure(err, _))
                        if attempt < 20
                            && std::time::Instant::now() < version_deadline
                            && (err.extended_code == rusqlite::ffi::SQLITE_READONLY_RECOVERY
                                || matches!(
                                    err.code,
                                    rusqlite::ErrorCode::DatabaseBusy
                                        | rusqlite::ErrorCode::DatabaseLocked
                                )) =>
                    {
                        attempt += 1;
                        let step = version_deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(std::time::Duration::from_millis(25));
                        std::thread::sleep(step);
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        };
        let format_supported =
            version == CURRENT_JOURNAL_FORMAT || (allow_format4_authority && version == 4);
        if !format_supported {
            bail!("unsupported state schema; stop the runtime and use explicit migration");
        }
        // Pin the file object actually opened: a path swap between the
        // pre-open stat and the first read must fail closed, never attribute
        // the bracket to a different database.
        let reopened = fs::symlink_metadata(&path)?;
        #[cfg(unix)]
        {
            if !same_journal_file(&metadata, &reopened) {
                bail!("journal replaced during open; reread local state");
            }
        }
        check_sqlite_has_moved(&db)?;
        let store = Self {
            db,
            binding: None,
            writer_path: None,
            database_file: Some((path, reopened)),
        };
        store.check_binding(config)?;
        validate_required_lane_state(&store.db)?;
        if version == 4 {
            migration::validate_format4_source(&store.db)?;
        }
        Ok(Some((store, version)))
    }

    #[cfg(test)]
    pub(crate) fn open(config: &Config) -> Result<Self> {
        Self::open_inner_with_routing(config, None, true, false)
    }

    pub(super) fn publish_fresh_database(
        config: &Config,
        bind_initial_routing: bool,
    ) -> Result<(PathBuf, fs::Metadata)> {
        struct TempDatabaseGuard {
            path: PathBuf,
            expected: fs::Metadata,
            armed: bool,
        }
        impl Drop for TempDatabaseGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                if let Ok(meta) = fs::symlink_metadata(&self.path)
                    && same_journal_file(&meta, &self.expected)
                {
                    let _ = fs::remove_file(&self.path);
                }
                for suffix in ["-journal", "-wal", "-shm"] {
                    let mut raw = self.path.as_os_str().to_os_string();
                    raw.push(suffix);
                    let _ = fs::remove_file(PathBuf::from(raw));
                }
            }
        }

        let absent_final = !authority::database_entry_exists(&config.state_dir)?;
        let (absent_binding, empty_marker) = if bind_initial_routing {
            let no_binding = read_binding(config)?.is_none();
            let empty_writer =
                read_private_bytes(&lock_path(config, "writer")?, 64)?.is_none_or(|b| b.is_empty());
            (no_binding, empty_writer)
        } else {
            (true, true)
        };
        let no_seal = migration::ensure_no_pending(config).is_ok();
        let pre_init = if absent_final && absent_binding && empty_marker {
            crate::decision::lifecycle::Init::Fresh
        } else {
            crate::decision::lifecycle::Init::Broken
        };
        anyhow::ensure!(
            Self::evaluate_initialize_step(InitObservation {
                init: pre_init,
                stopped: true,
                authority: false,
                no_seal,
                exact_destination: false,
                absent_binding,
                empty_marker,
                absent_final,
            }) == crate::decision::lifecycle::Step::Initialize,
            "fresh database initialization precondition failed"
        );
        private_dir(&config.state_dir)?;
        let state_dir = fs::canonicalize(&config.state_dir)?;
        validate_private_dir(&state_dir)?;
        ensure_no_stale_database_artifacts(&state_dir)?;
        let final_path = state_dir.join("state.sqlite3");
        let (temp_path, created_meta) = create_private_temp_database(&state_dir)?;
        let mut guard = TempDatabaseGuard {
            path: temp_path.clone(),
            expected: created_meta.clone(),
            armed: true,
        };
        {
            let mut db = {
                let _opening = DATABASE_OPEN
                    .lock()
                    .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
                Connection::open_with_flags(
                    &temp_path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?
            };
            db.busy_timeout(std::time::Duration::from_secs(5))?;
            let live_meta = fs::symlink_metadata(&temp_path)?;
            validate_private_file(&live_meta)?;
            if !same_journal_file(&created_meta, &live_meta) {
                bail!("temporary database replaced during initialization");
            }
            check_sqlite_has_moved(&db)?;
            db.execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
            )?;
            let journal_mode: String = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            if !journal_mode.eq_ignore_ascii_case("delete") {
                bail!("temporary database initialization requires rollback journal mode");
            }
            let database_id: String =
                db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
            let gates = lane_control::provision_unbound_lane_gates(config, &database_id)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            initialize_schema(&tx)?;
            if !schema::query_indexes_present(&tx)? {
                bail!("initialized temporary database is missing required query indexes");
            }
            tx.execute(
                "INSERT INTO control(singleton,paused,generation,identity,version) VALUES (1,1,0,?1,?2)",
                params![identity(config)?, CURRENT_JOURNAL_FORMAT],
            )?;
            tx.execute("INSERT INTO authority VALUES (1,?1,0)", [&database_id])?;
            initialize_lane_state(&tx, &gates)?;
            if bind_initial_routing {
                let profile = serde_json::to_string(&config.network.api)?;
                tx.execute(
                    "INSERT INTO routing_profile(singleton,profile) VALUES (1,?1)",
                    [&profile],
                )?;
            }
            tx.execute(
                "INSERT INTO events(at,code) VALUES (?1,'initialized_paused')",
                [now()],
            )?;
            tx.commit()?;
            check_sqlite_has_moved(&db)?;
            let after_meta = fs::symlink_metadata(&temp_path)?;
            if !same_journal_file(&created_meta, &after_meta) {
                bail!("temporary database replaced before close");
            }
            db.close()
                .map_err(|(_, err)| err)
                .context("cannot close initialized temporary database")?;
            drop(gates);
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut raw = temp_path.as_os_str().to_os_string();
            raw.push(suffix);
            match fs::symlink_metadata(PathBuf::from(raw)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => bail!("unexpected SQLite sidecar remained after temporary database close"),
                Err(error) => return Err(error.into()),
            }
        }
        let temp_file = lane_control::opened_file(&temp_path, true, false)?;
        let detached_meta = temp_file.metadata()?;
        validate_private_file(&detached_meta)?;
        if !same_journal_file(&created_meta, &detached_meta) {
            bail!("temporary database identity changed after close");
        }
        temp_file
            .sync_all()
            .context("cannot fsync initialized temporary database")?;
        lane_control::check_opened_path(&temp_path, &temp_file)?;
        ensure_no_stale_database_artifacts(&state_dir)?;
        let temp_name = temp_path
            .file_name()
            .context("temporary database filename missing")?;
        let pub_absent_final = !authority::database_entry_exists(&state_dir)?;
        let (pub_absent_binding, pub_empty_marker) = if bind_initial_routing {
            let no_binding = read_binding(config)?.is_none();
            let empty_writer =
                read_private_bytes(&lock_path(config, "writer")?, 64)?.is_none_or(|b| b.is_empty());
            (no_binding, empty_writer)
        } else {
            (true, true)
        };
        let pre_publish = if pub_absent_final && pub_absent_binding && pub_empty_marker {
            crate::decision::lifecycle::Init::PrivateReady
        } else {
            crate::decision::lifecycle::Init::Broken
        };
        anyhow::ensure!(
            Self::evaluate_initialize_step(InitObservation {
                init: pre_publish,
                stopped: true,
                authority: false,
                no_seal: true,
                exact_destination: false,
                absent_binding: pub_absent_binding,
                empty_marker: pub_empty_marker,
                absent_final: pub_absent_final,
            }) == crate::decision::lifecycle::Step::Publish,
            "temporary database publication precondition failed"
        );
        publish_new_file_in_dir(&state_dir, temp_name, std::ffi::OsStr::new("state.sqlite3"))?;
        guard.armed = false;
        let published_meta = fs::symlink_metadata(&final_path)?;
        validate_private_file(&published_meta)?;
        if !same_journal_file(&created_meta, &published_meta)
            || !same_journal_file(&temp_file.metadata()?, &published_meta)
        {
            bail!("published database identity mismatch");
        }
        drop(temp_file);
        Ok((final_path, published_meta))
    }

    fn open_inner_with_routing(
        config: &Config,
        authority: Option<((PathBuf, Binding), (PathBuf, fs::Metadata))>,
        ensure_query_indexes: bool,
        bind_initial_routing: bool,
    ) -> Result<Self> {
        migration::ensure_no_pending(config)?;
        let existing = Self::read_only(config)?;
        if let Some(existing) = &existing {
            migration::ensure_complete(&existing.db)?;
            existing.check_config_identity(config)?;
            existing
                .database_identity()
                .context("journal authority is missing or malformed")?;
        }
        if let Some((binding, writer)) = &authority {
            let existing = existing
                .as_ref()
                .context("bound journal disappeared before open")?;
            let accepted = binding_at(&binding.0)?.context("independent binding disappeared")?;
            if accepted != binding.1 {
                bail!("account binding changed before writable open");
            }
            accepted.check_writer(&writer.0, &writer.1)?;
            let admission_path = binding.0.with_extension("admission");
            accepted.check_admission(&admission_path, &fs::symlink_metadata(&admission_path)?)?;
            existing.check_binding(config)?;
            let marker_established =
                read_private_bytes(&writer.0, 64)?.as_deref() == Some(WRITER_MARKER);
            let exact_destination =
                accepted.location == fs::canonicalize(&config.state_dir)?.to_string_lossy();
            let ready_step = Self::evaluate_initialize_step(InitObservation {
                init: if marker_established {
                    crate::decision::lifecycle::Init::Established
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped: false,
                authority: marker_established,
                no_seal: true,
                exact_destination,
                absent_binding: false,
                empty_marker: !marker_established,
                absent_final: false,
            });
            anyhow::ensure!(
                ready_step == crate::decision::lifecycle::Step::Ready,
                "bound journal open precondition failed"
            );
        }
        let mut existing_metadata = existing
            .as_ref()
            .and_then(|s| s.database_file.as_ref().map(|(_, m)| m.clone()));
        let fresh = existing.is_none();
        drop(existing);
        let path = if fresh {
            let (published_path, published_meta) =
                Self::publish_fresh_database(config, bind_initial_routing)?;
            existing_metadata = Some(published_meta);
            published_path
        } else {
            private_dir(&config.state_dir)?;
            fs::canonicalize(&config.state_dir)?.join("state.sqlite3")
        };
        let db = {
            let _opening = DATABASE_OPEN
                .lock()
                .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
            Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?
        };
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let opened_metadata = fs::symlink_metadata(&path)?;
        validate_private_file(&opened_metadata)?;
        if let Some(expected) = &existing_metadata
            && !same_journal_file(expected, &opened_metadata)
        {
            bail!("journal replaced between inspection and writable open");
        }
        check_sqlite_has_moved(&db)?;
        if !fresh {
            migration::ensure_complete(&db)?;
        }
        if let Some((binding, writer)) = &authority {
            binding.1.check_writer(&writer.0, &writer.1)?;
            let admission_path = binding.0.with_extension("admission");
            binding
                .1
                .check_admission(&admission_path, &fs::symlink_metadata(&admission_path)?)?;
        }
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        let post_wal_metadata = fs::symlink_metadata(&path)?;
        if !same_journal_file(&opened_metadata, &post_wal_metadata) {
            bail!("journal replaced while enabling WAL mode");
        }
        check_sqlite_has_moved(&db)?;
        if fresh {
            validate_required_lane_state(&db)?;
            if !schema::query_indexes_present(&db)? {
                bail!("published database is missing required query indexes");
            }
        }
        let (binding, writer_path) = match authority {
            Some((binding, writer)) => (Some(binding), Some(writer)),
            None => (None, None),
        };
        let mut store = Self {
            db,
            binding,
            writer_path,
            database_file: Some((path, post_wal_metadata)),
        };
        store.continuity()?;
        let needs_indexes =
            !fresh && ensure_query_indexes && !schema::query_indexes_present(&store.db)?;
        let needs_bare_origin = !fresh
            && ensure_query_indexes
            && has_unmaterialized_slash_origin_restrictions(&store.db, config)?;
        if needs_indexes || needs_bare_origin {
            let tx = store
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            if needs_indexes {
                schema::initialize_query_indexes(&tx)?;
            }
            if needs_bare_origin {
                materialize_bare_origin_restrictions(&tx, config)?;
            }
            Self::continuity_in(
                &tx,
                &store.binding,
                &store.writer_path,
                &store.database_file,
            )?;
            tx.commit()?;
        }

        Ok(store)
    }

    fn routing_profile(&self) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT profile FROM routing_profile WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }
}

pub(crate) const HISTORICAL_UNCERTAINTY_AGE_SECONDS: i64 = 24 * 3600;

pub(crate) fn confirmed_settlement_window_closed(
    op_epoch: Option<u64>,
    latest_observed_epoch: Option<u64>,
    updated_at: i64,
    at: i64,
) -> bool {
    crate::decision::reconciliation::closed(crate::decision::reconciliation::Settlement {
        confirmed: true,
        tx: true,
        epoch: op_epoch,
        latest: latest_observed_epoch,
        updated: updated_at,
        now: at,
    })
}

/// Returns true only when an unbound `unknown` operation is positively proven
/// historical and no longer active for its lane.
///
/// For Answer/Mine, epoch `E` is the work window (`latest > op_epoch`).
/// For Judge, `answer_epoch` is not assignment expiry; require positive
/// assignment-specific absence from a complete, valid Judge inventory.
pub(crate) fn is_strictly_historical_unbound_unknown(
    kind: &str,
    work_key: &str,
    op_epoch: Option<u64>,
    op_updated_at: i64,
    latest_observed_epoch: Option<u64>,
    judge_assessment: &Value,
    at: i64,
) -> bool {
    let Some(lane) = recovery::parse_lane_id(kind) else {
        return false;
    };
    let (Some(op_ep), Some(latest_ep)) = (op_epoch, latest_observed_epoch) else {
        return false;
    };
    match lane {
        LaneId::Judge => {
            if latest_ep < op_ep.saturating_add(2) {
                return false;
            }
            let postdates_op = judge_assessment["observed_at"]
                .as_i64()
                .is_some_and(|obs| obs > op_updated_at);
            postdates_op
                && projection::judging_assignment_proven_absent(judge_assessment, work_key, at)
        }
        LaneId::Answer | LaneId::Mine => latest_ep > op_ep,
    }
}

fn parse_policy_object(policy_raw: Option<&str>, op_id: i64) -> Result<Value> {
    match policy_raw {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw).with_context(|| {
                format!(
                    "existing operation_evidence.policy for operation #{op_id} is malformed JSON; refusing to overwrite"
                )
            })?;
            if !parsed.is_object() {
                bail!(
                    "existing operation_evidence.policy for operation #{op_id} is not a JSON object; refusing to overwrite"
                );
            }
            Ok(parsed)
        }
        None => Ok(json!({})),
    }
}

/// Decode `operation_evidence.policy` and any existing `operator_acknowledged_at`.
/// Returns `Ok((policy_obj, None))` ONLY when the key is ABSENT; `Ok((policy_obj, Some(ts)))`
/// when it is an exact representable `i64`; and `Err` on malformed JSON, non-object policy,
/// or ANY present non-`i64` `operator_acknowledged_at` (including JSON `null`, strings,
/// booleans, floats, or oversized integers).
pub(super) fn parse_policy_ack_timestamp(
    policy_raw: Option<&str>,
    op_id: i64,
) -> Result<(Value, Option<i64>)> {
    let policy = parse_policy_object(policy_raw, op_id)?;
    let existing_ack = match policy.get("operator_acknowledged_at") {
        None => None,
        Some(Value::Number(n)) if n.as_i64().is_some() => n.as_i64(),
        Some(_) => {
            bail!(
                "existing operation_evidence.policy.operator_acknowledged_at for operation #{op_id} has invalid type; refusing to overwrite"
            );
        }
    };
    Ok((policy, existing_ack))
}

/// Strictly parse sibling `operation_evidence.policy.retired_binding_acknowledged`
/// (`{"binding_revision": i64, "acknowledged_at": i64}`), never overloading `operator_acknowledged_at`.
pub(super) fn parse_policy_retired_binding_ack(
    policy_raw: Option<&str>,
    op_id: i64,
) -> Result<(Value, Option<(i64, i64)>)> {
    let policy = parse_policy_object(policy_raw, op_id)?;
    let existing = match policy.get("retired_binding_acknowledged") {
        None => None,
        Some(Value::Object(obj)) => {
            let rev = obj
                .get("binding_revision")
                .and_then(Value::as_i64)
                .filter(|&r| r >= 0)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "existing operation_evidence.policy.retired_binding_acknowledged.binding_revision for operation #{op_id} has invalid type; refusing to overwrite"
                    )
                })?;
            let at = obj
                .get("acknowledged_at")
                .and_then(Value::as_i64)
                .filter(|&ts| ts >= 0)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "existing operation_evidence.policy.retired_binding_acknowledged.acknowledged_at for operation #{op_id} has invalid type; refusing to overwrite"
                    )
                })?;
            Some((rev, at))
        }
        Some(_) => {
            bail!(
                "existing operation_evidence.policy.retired_binding_acknowledged for operation #{op_id} has invalid type; refusing to overwrite"
            );
        }
    };
    Ok((policy, existing))
}

impl Store {
    #[cfg(test)]
    pub(crate) fn db_for_test_busy_timeout(&self, timeout: std::time::Duration) {
        let _ = self.db.busy_timeout(timeout);
    }

    /// Single authoritative read-time classification for unbound `unknown` operations shared
    /// by `routing_busy`, `status` projection, `uncertainty_triage`, and bulk acknowledgement.
    ///
    /// Returns `Ok(false)` (not permanently historical / still potentially live) whenever:
    /// - lane kind is unrecognized,
    /// - Judge lacks >=2 epoch lag, strictly post-operation complete single-page inventory (`observed_at > updated_at`),
    ///   or positive assignment-specific absence evidence,
    /// - Answer/Mine is not strictly behind `latest_observed_epoch`, or
    /// - an Answer unbound `unknown` lacks applied policy (`config.is_none()`) or is NOT
    ///   permanently ineligible for retry (temporary global pause, timers, and server floors
    ///   never count as permanent ineligibility).
    pub(crate) fn is_historical_unbound_unknown_op(
        &self,
        check: HistoricalUnboundCheck<'_>,
    ) -> Result<bool> {
        self.is_historical_unbound_unknown_with_batch(check, None)
    }

    pub(super) fn is_historical_unbound_unknown_with_batch(
        &self,
        check: HistoricalUnboundCheck<'_>,
        answer_batch: Option<&std::collections::HashMap<u64, bool>>,
    ) -> Result<bool> {
        if !is_strictly_historical_unbound_unknown(
            check.kind,
            check.work_key,
            check.op_epoch,
            check.op_updated_at,
            check.latest_observed_epoch,
            check.judge_assessment,
            check.at,
        ) {
            return Ok(false);
        }
        if check.kind != "answer" {
            return Ok(true);
        }
        let (Some(policy), Some(op_ep)) = (check.config, check.op_epoch) else {
            return Ok(false);
        };
        if let Some(batch) = answer_batch
            && let Some(&blocked) = batch.get(&op_ep)
        {
            return Ok(blocked);
        }
        Ok(Self::answer_retry_permanent_policy_blocker(&self.db, policy, op_ep, None)?.is_some())
    }

    pub(crate) fn latest_observed_epoch_in(db: &Connection) -> Result<Option<u64>> {
        let max_epoch: Option<i64> = db
            .query_row("SELECT MAX(epoch) FROM lane_observations", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(max_epoch.and_then(|epoch| u64::try_from(epoch).ok()))
    }

    pub(crate) fn operation_settlement_window_closed(&self, id: i64, at: i64) -> Result<bool> {
        let latest_epoch = Self::latest_observed_epoch_in(&self.db)?;
        let strict_epoch = sql_strict_solver_epoch_expr("request");
        let row: Option<(String, bool, i64, Option<u64>)> = self
            .db
            .query_row(
                &format!(
                    "SELECT state, txid IS NOT NULL, updated_at, {strict_epoch}
                     FROM operations WHERE id=?1"
                ),
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((state, has_txid, updated_at, op_epoch)) = row else {
            return Ok(false);
        };
        if state != "confirmed" || !has_txid {
            return Ok(false);
        }
        Ok(confirmed_settlement_window_closed(
            op_epoch,
            latest_epoch,
            updated_at,
            at,
        ))
    }

    #[cfg(test)]
    pub(crate) fn acknowledge_uncertain_operation(&mut self, id: i64) -> Result<Value> {
        self.acknowledge_uncertain_operation_with_guard(id, None)
    }

    pub(crate) fn acknowledge_uncertain_operation_with_guard(
        &mut self,
        id: i64,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Value> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT kind,state,work_key FROM operations WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((kind, state, work_key)) = row else {
            bail!("operation #{id} not found");
        };
        anyhow::ensure!(
            state == "unknown",
            "operation #{id} is in state '{state}', not 'unknown'; only uncertain operations can be acknowledged"
        );
        let existing_policy: Option<String> = tx
            .query_row(
                "SELECT policy FROM operation_evidence WHERE operation_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let (mut policy, existing_ack) =
            parse_policy_ack_timestamp(existing_policy.as_deref(), id)?;
        let at = now();
        let (ack_at, already_acknowledged) = if let Some(prev) = existing_ack {
            (prev, true)
        } else {
            Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
            if let Some(g) = guard {
                g.cancel_before_effect()?;
            }
            policy["operator_acknowledged_at"] = json!(at);
            tx.execute(
                "INSERT INTO operation_evidence(operation_id,policy)
                 VALUES (?1,?2)
                 ON CONFLICT(operation_id) DO UPDATE SET policy=excluded.policy",
                params![id, serde_json::to_string(&policy)?],
            )?;
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (?1,'operator_uncertainty_acknowledged',?2,?3)",
                params![at, kind, id],
            )?;
            Self::capture_and_trim_transition_events(&tx)?;
            (at, false)
        };
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(json!({
            "operation_id": id,
            "kind": kind,
            "work_key": work_key,
            "state": "unknown",
            "ledger_mutated": false,
            "replay_authorized": false,
            "operator_acknowledged_at": ack_at,
            "already_acknowledged": already_acknowledged,
        }))
    }
}

impl Store {
    pub(crate) fn routing_busy(&self, config: &Config) -> Result<bool> {
        let latest_epoch = Self::latest_observed_epoch_in(&self.db)?;
        // Active in-flight, local, queued, included, and bound confirmed states always keep
        // routing busy until authoritative terminal evidence (rebind clears lane_observations,
        // so bound confirmed ops must stay fenced to their original receipt route).
        let active_unresolved: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE state IN
            ('loop_active','generating','model_unknown','generated','prepared','retry','dispatching','queued','included_pending','confirmed'))",
            [],
            |row| row.get(0),
        )?;
        if active_unresolved {
            return Ok(true);
        }
        // Bound unknowns (with job_id or txid) still poll configured endpoints.
        let bound_unknown: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE state='unknown'
             AND (job_id IS NOT NULL OR txid IS NOT NULL))",
            [],
            |row| row.get(0),
        )?;
        if bound_unknown {
            return Ok(true);
        }
        // Unbound unknowns (C11): current-epoch, unverified Judge assignments, unobserved-epoch,
        // or eligible uncertain answer retries always keep routing busy regardless of operator
        // acknowledgement (acknowledgement is a note, never a live-routing waiver).
        {
            let judge_assessment = self.judge_assessment_snapshot()?;
            let effective_config = self.applied_policy_config(config)?;
            let check_at = now();
            let strict_epoch = sql_strict_solver_epoch_expr("o.request");
            let mut stmt = self.db.prepare(&format!(
                "SELECT o.id, o.kind, o.work_key, {strict_epoch}, o.updated_at
                 FROM operations o
                 WHERE o.state='unknown' AND o.job_id IS NULL AND o.txid IS NULL"
            ))?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<u64>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows {
                let (_op_id, kind, work_key, op_epoch, updated_at) = row?;
                if !self.is_historical_unbound_unknown_op(HistoricalUnboundCheck {
                    config: effective_config.as_ref(),
                    kind: &kind,
                    work_key: &work_key,
                    op_epoch,
                    op_updated_at: updated_at,
                    latest_observed_epoch: latest_epoch,
                    judge_assessment: &judge_assessment,
                    at: check_at,
                })? {
                    return Ok(true);
                }
            }
        }
        // Reusable payloadless attempts use the canonical model retry assessment.
        let mut statement = self.db.prepare(
            "SELECT kind,work_key FROM operations
            WHERE state IN ('rejected','retry_model','superseded_model_unknown')
            AND payload IS NULL AND job_id IS NULL AND txid IS NULL",
        )?;
        let mut reusable: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for row in statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (kind, key) = row?;
            reusable.insert((kind, key.to_lowercase()));
        }
        drop(statement);
        let at = now();
        for (kind, key) in reusable {
            let lane = match kind.as_str() {
                "answer" => LaneId::Answer,
                "judge" => LaneId::Judge,
                _ => continue,
            };
            if Self::model_retry_assessment_in(
                &self.db,
                lane,
                &key,
                config,
                at,
                model_retry::ExcludedReservation::None,
            )?
            .retry_eligible
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn routing_change_allowed(&self, config: &Config) -> Result<()> {
        let profile = serde_json::to_string(&config.network.api)?;
        let previous = self.routing_profile()?;
        let matches = previous.as_deref().map_or(
            digest(&profile) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |previous| previous == profile,
        );
        if !matches && self.routing_busy(config)? {
            return Err(RoutingProfileError.into());
        }
        Ok(())
    }

    pub(crate) fn bind_routing(&mut self, config: &Config) -> Result<()> {
        self.continuity()?;
        self.routing_change_allowed(config)?;
        let profile = serde_json::to_string(&config.network.api)?;
        let previous = self.routing_profile()?;
        if previous.as_deref() == Some(profile.as_str()) {
            return Ok(());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if previous.is_some() || digest(&profile) != crate::endpoints::LEGACY_API_FINGERPRINT {
            tx.execute_batch("DELETE FROM lane_observations;
                UPDATE control SET generation=generation+1 WHERE singleton=1;
                UPDATE health_evidence SET hosted_identity_verified=NULL,epoch=NULL,first_observed_at=NULL,answered=NULL;
                DELETE FROM hosted_identity_evidence;
                UPDATE read_state SET in_flight=0,started_at=NULL,last_success_at=NULL,last_http_success_at=NULL;")?;
        }
        tx.execute(
            "INSERT INTO routing_profile VALUES(1,?1)
            ON CONFLICT(singleton) DO UPDATE SET profile=excluded.profile",
            [&profile],
        )?;
        tx.execute(
            "INSERT INTO events(at,code) VALUES(?1,'routing_profile_bound')",
            [now()],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.continuity()
    }

    /// O(1) routing equality check comparing only the recorded routing profile against
    /// `config.network.api` without running `routing_busy` or enumerating operations.
    pub(crate) fn routing_matches_config(&self, config: &Config) -> Result<bool> {
        let profile = self.routing_profile()?;
        let configured = serde_json::to_string(&config.network.api)?;
        Ok(profile.as_deref().map_or(
            digest(&configured) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |profile| profile == configured,
        ))
    }

    pub(crate) fn routing_status(&self, config: &Config) -> Result<Value> {
        let profile = self.routing_profile()?;
        let matches = self.routing_matches_config(config)?;
        Ok(json!({
            "matches_config":matches,
            "change_allowed_when_stopped":matches || !self.routing_busy(config)?,
            "bound":profile.is_some(),
            "configured_fingerprint":config.network.api.fingerprint()?,
            "bound_fingerprint":profile.as_ref().map(digest),
            "bound_api":profile.as_deref().map(serde_json::from_str::<Value>).transpose()?,
            "changes_require":"stopped_and_drained"
        }))
    }

    pub(super) fn control_in(conn: &Connection) -> Result<Control> {
        Ok(conn.query_row(
            "SELECT paused,generation FROM control WHERE singleton=1",
            [],
            |row| {
                Ok(Control {
                    paused: row.get(0)?,
                    generation: row.get(1)?,
                })
            },
        )?)
    }

    pub(crate) fn control(&self) -> Result<Control> {
        Self::control_in(&self.db)
    }

    pub(crate) fn set_paused(
        &mut self,
        paused: bool,
        account: &AccountAdmissionGuard,
    ) -> Result<()> {
        self.set_paused_with_guard(paused, account, None)
    }

    pub(crate) fn set_paused_with_guard(
        &mut self,
        paused: bool,
        account: &AccountAdmissionGuard,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<()> {
        self.check_pause_guard(account)?;
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        account.validated_binding()?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        if let Some(g) = guard {
            g.cancel_before_effect()?;
        }
        Self::write_pause(&tx, paused)?;
        account.validated_binding()?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit().context(
            "global control commit uncertain; reread pause state and generation before retrying",
        )?;
        self.check_pause_guard(account)
            .and_then(|()| self.continuity())
            .context("global control commit uncertain; reread pause state and generation before retrying")
    }

    /// Commit only the recorded update transition. Re-entry after an uncertain
    /// acknowledgment accepts its exact post-state without repeating control.
    pub(crate) fn restore_update_pause(
        &mut self,
        database_id: &str,
        expected_generation: i64,
        expected_paused: bool,
        desired_paused: bool,
        account: &AccountAdmissionGuard,
    ) -> Result<Value> {
        if expected_generation < 0 {
            bail!("update restoration has an invalid generation");
        }
        let post_generation = if expected_paused == desired_paused {
            expected_generation
        } else {
            expected_generation
                .checked_add(1)
                .context("update restoration generation exhausted")?
        };
        self.check_pause_guard(account)?;
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        account.validated_binding()?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        let id: String = tx.query_row(
            "SELECT database_id FROM authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if id != database_id {
            bail!("update restoration database identity conflict");
        }
        let (paused, generation): (bool, i64) = tx.query_row(
            "SELECT paused,generation FROM control WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let before = paused == expected_paused && generation == expected_generation;
        let already_applied = !before && paused == desired_paused && generation == post_generation;
        if !before && !already_applied {
            bail!("update restoration control conflict");
        }
        let applied = before && expected_paused != desired_paused;
        if applied {
            Self::write_pause(&tx, desired_paused)?;
        }
        account.validated_binding()?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit().context(
            "update restoration commit uncertain; retry only the same conditional transition",
        )?;
        self.check_pause_guard(account)
            .and_then(|()| self.continuity())
            .context(
                "update restoration commit uncertain; retry only the same conditional transition",
            )?;
        Ok(json!({"paused":desired_paused,"generation":post_generation,
            "applied":applied,"already_applied":already_applied}))
    }

    fn check_pause_guard(&self, account: &AccountAdmissionGuard) -> Result<()> {
        let (path, expected) = self
            .binding
            .as_ref()
            .context("global control requires bound authority")?;
        let accepted = account.validated_binding()?;
        if account.1.with_extension("binding") != *path || !expected.same_authority(&accepted) {
            bail!("global control guard differs from accepted account authority");
        }
        Ok(())
    }

    fn write_pause(tx: &Connection, paused: bool) -> Result<()> {
        tx.execute(
            "UPDATE control SET paused=?1,generation=generation+1 WHERE singleton=1",
            [paused],
        )?;
        tx.execute(
            "INSERT INTO events(at,code) VALUES (?1,?2)",
            params![now(), if paused { "paused" } else { "resumed" }],
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn set_paused_unbound(&mut self, paused: bool) -> Result<()> {
        assert!(
            self.binding.is_none(),
            "bound fixtures must hold account admission"
        );
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_pause(&tx, paused)?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.continuity()
    }

    pub(crate) fn recover(&mut self) -> Result<()> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::recover_interrupted_model(&tx)?;
        Self::recover_legacy_grade_abstention(&tx)?;
        tx.execute(
            "UPDATE read_state SET in_flight=0,finished_at=?1 WHERE in_flight!=0",
            [now()],
        )?;
        for (from, to) in [("generating", "model_unknown"), ("dispatching", "unknown")] {
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                SELECT ?1,?2,kind,id FROM operations WHERE state=?3",
                params![now(), to, from],
            )?;
            tx.execute(
                "UPDATE operations SET state=?1,updated_at=?2 WHERE state=?3",
                params![to, now(), from],
            )?;
        }
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.continuity()
    }

    pub(crate) fn abandon_models(&mut self) -> Result<usize> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Only inference with no dispatch artifact is eligible. Network uncertainty
        // remains untouched, even if the operator invokes this command repeatedly.
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id)
             SELECT ?1,'model_abandoned',kind,id FROM operations
             WHERE state='model_unknown' AND payload IS NULL AND job_id IS NULL AND txid IS NULL",
            [now()],
        )?;
        let count = tx.execute(
            "UPDATE operations SET state='abandoned_model',updated_at=?1
             WHERE state='model_unknown' AND payload IS NULL AND job_id IS NULL AND txid IS NULL",
            [now()],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.continuity()?;
        Ok(count)
    }

    #[cfg(test)]
    fn begin(
        &mut self,
        kind: LaneId,
        key: &str,
        state: &str,
        request: &Value,
        control: Control,
        revision: &str,
    ) -> Result<Operation> {
        self.begin_linked(kind, key, (state, request), control, revision, None)
    }

    #[cfg(test)]
    fn begin_linked(
        &mut self,
        kind: LaneId,
        key: &str,
        intent: (&str, &Value),
        control: Control,
        revision: &str,
        retry: Option<(&Operation, bool)>,
    ) -> Result<Operation> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = Self::begin_linked_in(&tx, kind, key, intent, control, revision, retry)?;
        tx.commit()?;
        self.operation(id)?.context("durable operation missing")
    }

    fn begin_linked_in(
        tx: &Connection,
        kind: LaneId,
        key: &str,
        intent: (&str, &Value),
        control: Control,
        revision: &str,
        retry: Option<(&Operation, bool)>,
    ) -> Result<i64> {
        let (state, request) = intent;
        let event = match state {
            "generating" | "prepared" => state,
            "loop_active" if kind == LaneId::Answer => "answerloop_started",
            "abstained" if kind == LaneId::Judge && retry.is_none() => {
                "assignment_evidence_insufficient"
            }
            _ => bail!("invalid initial operation state"),
        };
        let current = tx.query_row(
            "SELECT paused,generation FROM control WHERE singleton=1",
            [],
            |row| {
                Ok(Control {
                    paused: row.get(0)?,
                    generation: row.get(1)?,
                })
            },
        )?;
        if current.paused || current != control {
            bail!("admission generation changed");
        }
        let unresolved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE kind=?1 AND state IN
            ('loop_active','generating','generated','prepared','retry'))",
            [kind.as_str()],
            |row| row.get(0),
        )?;
        if unresolved {
            bail!("preparation capacity is already occupied");
        }
        // Mining has no model payload; publish its complete prepared intent atomically.
        let payload = (kind == LaneId::Mine && state == "prepared").then_some("{}");
        tx.execute("INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at,payload)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?7,?8)", params![kind.as_str(),key,state,serde_json::to_string(request)?,control.generation,revision,now(),payload])?;
        let id = tx.last_insert_rowid();
        if let Some((original, reuse)) = retry {
            if kind != LaneId::Answer || original.kind != LaneId::Answer {
                bail!("only answer attempts may link an uncertain retry");
            }
            let eligible: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND kind='answer'
                AND state IN ('queued','unknown') AND txid IS NULL AND payload IS NOT NULL)",
                [original.id],
                |r| r.get(0),
            )?;
            if !eligible {
                bail!("retry origin is no longer an uncertain answer");
            }
            if reuse && Self::reuse_child_depth_in(tx, original.id)?.is_none() {
                bail!("retry_lineage_limit");
            }
            tx.execute(
                "INSERT INTO operation_links VALUES (?1,?2,?3)",
                params![id, original.id, reuse],
            )?;
            if reuse {
                let (canonical_key, canonical_request): (String, String) = tx.query_row(
                    "SELECT work_key,request FROM operations WHERE id=?1",
                    [original.id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if state != "prepared"
                    || key != canonical_key
                    || request != &serde_json::from_str::<Value>(&canonical_request)?
                {
                    bail!("captured retry requires matching complete answer");
                }
                tx.execute(
                    "UPDATE operations SET (work_key,request,payload,result)=
                    (SELECT work_key,request,payload,result FROM operations WHERE id=?1)
                    WHERE id=?2",
                    params![original.id, id],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,?2,?3,?4)",
            params![now(), event, kind.as_str(), id],
        )?;
        // Prepared intent alone proves no model capture. An explicit captured
        // retry retains the original capture time (including unknown), never now.
        let reused_model = retry
            .filter(|(_, reuse)| *reuse)
            .map(|(original, _)| original.id);
        tx.execute("INSERT INTO operation_timing(operation_id,retry_not_before,generation_started_at,model_captured_at)
            VALUES(?1,0,CASE WHEN ?2 IN ('generating','loop_active') THEN ?3 END,
                (SELECT model_captured_at FROM operation_timing WHERE operation_id=?4))",
            params![id,state,now(),reused_model])?;
        Ok(id)
    }

    #[cfg(test)]
    fn save(&mut self, op: &Operation, event: &str) -> Result<()> {
        self.save_admitted(op, event, None)
    }

    #[cfg(test)]
    fn dispatch_intent(&mut self, op: &mut Operation, config: &Config) -> Result<bool> {
        let previous = op.state.clone();
        op.state = "dispatching".into();
        if !self.admission_allowed(config, op)? {
            op.state = previous;
            return Ok(false);
        }
        self.save_admitted(op, "dispatch_intent", Some(config))?;
        Ok(true)
    }

    #[cfg(test)]
    fn save_admitted(
        &mut self,
        op: &Operation,
        event: &str,
        config: Option<&Config>,
    ) -> Result<()> {
        self.continuity()?;
        let dispatch = op.state == "dispatching" && *op.persisted_state.borrow() != "dispatching";
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let binding = Self::save_transition_in(&tx, op, event, &op.state, config)?;
        tx.commit()?;
        Self::transition_committed(op, &op.state, binding);
        if dispatch {
            self.publish_dispatch_witness()?;
        }
        Ok(())
    }

    fn transition_committed(op: &Operation, state: &str, binding_revision: i64) {
        *op.persisted_state.borrow_mut() = state.to_owned();
        op.persisted_binding_revision.set(binding_revision);
    }

    pub(crate) fn publish_dispatch_witness(&mut self) -> Result<()> {
        self.continuity()?;
        let (_, sequence) = self.database_identity()?;
        if let Some((path, binding)) = &mut self.binding {
            binding.dispatch_sequence = sequence;
            write_binding(path, binding)?;
        }
        self.continuity()
    }

    fn save_transition_in(
        tx: &Connection,
        op: &Operation,
        event: &str,
        target_state: &str,
        config: Option<&Config>,
    ) -> Result<i64> {
        let predecessor = op.persisted_state.borrow().clone();
        let was_effect = matches!(
            predecessor.as_str(),
            "dispatching" | "queued" | "unknown" | "included_pending"
        );
        if matches!(target_state, "queued" | "unknown" | "included_pending") && !was_effect {
            bail!("effect transition requires durable dispatch intent");
        }
        // Only local static codes enter the public event stream.
        if !event.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            bail!("invalid local event code");
        }
        if target_state == "dispatching" && predecessor != "dispatching" {
            if !matches!(predecessor.as_str(), "generated" | "prepared" | "retry") {
                bail!("invalid dispatch predecessor");
            }
            let decision = if let Some(config) = config {
                if config.mode(op.kind) != Mode::Active {
                    bail!("dispatch capability is not active");
                }
                Some(
                    Self::risk_decision(tx, config, op)?
                        .context("participation admission closed")?,
                )
            } else {
                #[cfg(not(test))]
                bail!("dispatch requires guarded participation admission");
                #[cfg(test)]
                {
                    let occupied: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM operations WHERE id!=?1
                    AND state IN ('dispatching','queued','unknown','included_pending'))",
                        [op.id],
                        |r| r.get(0),
                    )?;
                    if occupied {
                        bail!("wallet effect slot is occupied");
                    }
                    None
                }
            };
            let (paused, generation): (bool, i64) = tx.query_row(
                "SELECT paused,generation FROM control WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if paused || generation != op.generation {
                bail!("dispatch generation changed");
            }
            tx.execute(
                "UPDATE authority SET dispatch_sequence=dispatch_sequence+1 WHERE singleton=1",
                [],
            )?;
            if let Some(config) = config
                && op.kind == LaneId::Mine
                && !config.capabilities.mine.schedule.each_epoch
            {
                // Unsent drafts can fail fresh challenge validation. Consume the
                // interval only with their first durable dispatch, not a retry.
                tx.execute(
                    "INSERT INTO schedule(kind,next_at)
                    SELECT 'mine:participation',?1 WHERE NOT EXISTS(
                        SELECT 1 FROM operation_evidence
                        WHERE operation_id=?2 AND dispatch_sequence IS NOT NULL)
                    ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
                    params![
                        not_before(config.capabilities.mine.schedule.interval_seconds),
                        op.id
                    ],
                )?;
            }
            tx.execute("INSERT INTO operation_evidence(operation_id,dispatch_sequence,blocked_since)
                VALUES (?1,(SELECT dispatch_sequence FROM authority WHERE singleton=1),?2)
                ON CONFLICT(operation_id) DO UPDATE SET dispatch_sequence=excluded.dispatch_sequence,
                blocked_since=excluded.blocked_since", params![op.id,now()])?;
            // Local polling cadence is not a server-imposed admission minimum.
            // Keep an explicit zero so reopening cannot inherit op.next_at.
            tx.execute(
                "INSERT OR IGNORE INTO operation_timing(operation_id,retry_not_before) VALUES (?1,0)",
                [op.id],
            )?;
            if let (Some(config), Some(decision)) = (config, decision) {
                let lane_revision = config.lane_revision(op.kind)?;
                let participation = if op.kind == LaneId::Answer {
                    serde_json::to_value(config.capabilities.answer.participation)?
                } else {
                    serde_json::to_value(config.participation(op.kind))?
                };
                if decision.accounting.total > 0
                    || decision.retry_of.is_some()
                    || !decision.accounting.history_evaluated
                {
                    // A skipped historical scan must not present zero as a
                    // measured count: null counts with history_evaluated=false
                    // say the scan did not run and did not limit this dispatch.
                    let evaluated = decision.accounting.history_evaluated;
                    let own_count = evaluated.then(|| decision.accounting.active());
                    let account_unresolved = evaluated.then_some(decision.accounting.total);
                    tx.execute(
                        "INSERT INTO risk_admissions
                        VALUES ((SELECT dispatch_sequence FROM authority WHERE singleton=1),?1,?2,?3,?4,?5,?6,?7)",
                        params![op.id,serde_json::to_string(&json!({"lane":op.kind,
                            "participation":participation,"history_evaluated":evaluated,
                            "own_count":own_count,
                            "own_limit":config.participation(op.kind).max_unresolved_operations,
                            "account_unresolved":account_unresolved,
                            "blocker_ids_truncated":decision.accounting.total>decision.accounting.blockers.len() as u64}))?,lane_revision,
                            serde_json::to_string(&decision.accounting.blockers)?,decision.retry_of,decision.grant,now()],
                    )?;
                    // Snapshots record evaluated counts only. A skipped scan
                    // reports zeros that would fabricate absence of history.
                    if decision.accounting.history_evaluated
                        && op.kind == LaneId::Answer
                        && config
                            .capabilities
                            .answer
                            .participation
                            .historical_unknown_answer_capacity
                            == HistoricalAnswerCapacity::AcceptedLinked
                    {
                        let revision = Self::capture_historical_revision(tx)?;
                        tx.execute(
                            "INSERT INTO risk_accounting_snapshots VALUES
                             ((SELECT dispatch_sequence FROM authority WHERE singleton=1),?1,?2,?3,?4)",
                            params![revision,decision.accounting.own_total,
                                decision.accounting.eligible,decision.accounting.exempt],
                        )?;
                    } else if decision.accounting.exempt > 0 {
                        // Legacy bounded admissions retain their original representation.
                        let historical_answers = historical_answers_sql();
                        tx.execute(
                            &format!(
                                "INSERT INTO risk_historical_answers
                             SELECT (SELECT dispatch_sequence FROM authority WHERE singleton=1),
                                operation_id,accepted_answer_id FROM ({historical_answers})
                             WHERE operation_id!=?1 ORDER BY operation_id LIMIT ?2"
                            ),
                            params![op.id, decision.accounting.exempt],
                        )?;
                    }
                    if let Some(grant) = decision.grant {
                        let consumed = tx.execute(
                            "UPDATE manual_grants SET consumed_by=?1 WHERE id=?2 AND consumed_by IS NULL
                            AND kind=?3 AND generation=(SELECT generation FROM control WHERE singleton=1)
                            AND lane_control_revision=(SELECT control_revision FROM lane_control WHERE lane=manual_grants.kind)
                            AND NOT EXISTS(SELECT 1 FROM manual_grant_revocations WHERE grant_id=?2)",
                            params![op.id,grant,op.kind.as_str()],
                        )?;
                        if consumed != 1 {
                            bail!("manual participation grant already consumed");
                        }
                    }
                    tx.execute("INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'participation_risk_admitted',?2,?3)",
                        params![now(),op.kind.as_str(),op.id])?;
                }
                let captured: Option<String> = tx
                    .query_row(
                        "SELECT policy FROM operation_evidence WHERE operation_id=?1",
                        [op.id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let mut captured: Value = captured
                    .map(|p| serde_json::from_str(&p))
                    .transpose()?
                    .unwrap_or_else(|| json!({}));
                captured["dispatch_policy"] = json!({"lane":op.kind,
                    "participation":participation,"revision":lane_revision,
                    "http_seconds":config.timeouts(op.kind).http_seconds,
                    "mine_each_epoch":config.capabilities.mine.schedule.each_epoch});
                tx.execute(
                    "INSERT INTO operation_evidence(operation_id,policy,http_deadline) VALUES (?1,?2,?3)
                    ON CONFLICT(operation_id) DO UPDATE SET policy=excluded.policy,http_deadline=excluded.http_deadline",
                    params![op.id,serde_json::to_string(&captured)?,not_before(config.timeouts(op.kind).http_seconds)],
                )?;
            }
        }
        let changed = tx.execute(
            "UPDATE operations SET state=?1,result=?2,payload=?3,job_id=?4,txid=?5,next_at=?6,
            binding_revision=binding_revision+CASE WHEN job_id IS NOT ?4 OR txid IS NOT ?5
                OR (state IN ('queued','unknown','included_pending','confirmed')) !=
                   (?1 IN ('queued','unknown','included_pending','confirmed')) THEN 1 ELSE 0 END,
            updated_at=CASE WHEN state!=?1 THEN ?7 ELSE updated_at END
            WHERE id=?8 AND state=?9 AND binding_revision=?10",
            params![
                target_state,
                op.result.as_ref().map(serde_json::to_string).transpose()?,
                op.payload.as_ref().map(serde_json::to_string).transpose()?,
                op.job_id,
                op.txid,
                op.next_at,
                now(),
                op.id,
                predecessor,
                op.persisted_binding_revision.get()
            ],
        )?;
        if changed != 1 {
            bail!("stale operation transition");
        }
        let binding_revision: i64 = tx.query_row(
            "SELECT binding_revision FROM operations WHERE id=?1",
            [op.id],
            |r| r.get(0),
        )?;
        if binding_revision != op.persisted_binding_revision.get() {
            tx.execute(
                "UPDATE read_state SET retired=1,in_flight=0
                WHERE operation_id=?1 AND binding_revision!=?2 AND retired=0",
                params![op.id, binding_revision],
            )?;
            Self::capture_reconciliation_binding(
                tx,
                op.id,
                binding_revision,
                op.job_id.is_some()
                    && op.txid.is_none()
                    && matches!(target_state, "queued" | "unknown"),
                now(),
            )?;
        }
        if predecessor != target_state {
            if matches!(
                predecessor.as_str(),
                "dispatching" | "queued" | "unknown" | "included_pending"
            ) && !matches!(
                target_state,
                "dispatching" | "queued" | "unknown" | "included_pending"
            ) {
                tx.execute(
                    "INSERT INTO operation_evidence(operation_id,resolution) VALUES (?1,?2)
                    ON CONFLICT(operation_id) DO UPDATE SET resolution=excluded.resolution",
                    params![
                        op.id,
                        serde_json::to_string(
                            &json!({"source":"bound_protocol_result","state":target_state,"at":now()})
                        )?
                    ],
                )?;
            }
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,?2,?3,?4)",
                params![now(), event, op.kind.as_str(), op.id],
            )?;
            let timing = match target_state {
                "generating" => Some("generation_started_at"),
                "generated" => Some("model_captured_at"),
                "queued" => Some("queued_since"),
                "dispatching" => Some("dispatch_started_at"),
                _ => None,
            };
            if let Some(column) = timing {
                tx.execute(&format!("INSERT INTO operation_timing(operation_id,retry_not_before,{column}) VALUES(?1,0,?2)
                    ON CONFLICT(operation_id) DO UPDATE SET {column}=excluded.{column}"), params![op.id,now()])?;
            }
        }
        Self::capture_and_trim_transition_events(tx)?;
        Ok(binding_revision)
    }

    pub(crate) fn record_operation_wait_transition(
        &self,
        op_id: i64,
        kind: LaneId,
        code: &'static str,
    ) -> Result<bool> {
        anyhow::ensure!(
            matches!(
                code,
                "prepared_awaiting_preflight_read"
                    | "prepared_awaiting_preflight_backoff"
                    | "prepared_awaiting_operation_backoff"
                    | "prepared_awaiting_dispatch_slot"
                    | "prepared_awaiting_identity_permit"
                    | "prepared_awaiting_admission"
                    | "prepared_awaiting_effect_restriction"
            ),
            "invalid operation wait transition code"
        );
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let last_code: Option<String> = tx
            .query_row(
                "SELECT code FROM events WHERE operation_id=?1 ORDER BY id DESC LIMIT 1",
                [op_id],
                |r| r.get(0),
            )
            .optional()?;
        if last_code.as_deref() == Some(code) {
            tx.commit()?;
            return Ok(false);
        }
        // Pure diagnostic wait transition: preserve prior real-transition high-water
        // before ring-buffer trim, while `capture_work_revision`/`work_revision`
        // ignore `prepared_awaiting_%` so wait explanations never bump `work_revision`.
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,?2,?3,?4)",
            params![now(), code, kind.as_str(), op_id],
        )?;
        Self::capture_work_revision(&tx)?;
        tx.execute(
            "DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-2000 FROM events)",
            [],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn event(&mut self, code: &str, kind: Option<LaneId>) -> Result<()> {
        self.continuity()?;
        if !code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            bail!("invalid local event code");
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO events(at,code,kind) VALUES (?1,?2,?3)",
            params![now(), code, kind.map(|k| k.as_str())],
        )?;
        if matches!(code, "runtime_stopped" | "controller_running") {
            tx.execute(
                "UPDATE runtime_state SET controller_stopped=?1 WHERE singleton=1",
                [code == "runtime_stopped"],
            )?;
        }
        Self::capture_work_revision(&tx)?;
        tx.execute(
            "DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-2000 FROM events)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Extract `solver.epoch` from the raw stored `operations.request` TEXT using the canonical
    /// decoder (matching SQLite `sql_strict_solver_epoch_expr` identically).
    #[cfg(test)]
    pub(crate) fn operation_strict_solver_epoch(&self, id: i64) -> Result<Option<u64>> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT request FROM operations WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(raw.as_deref().and_then(parse_strict_solver_epoch))
    }

    pub(crate) fn operation(&self, id: i64) -> Result<Option<Operation>> {
        let row = self
            .db
            .query_row(
                "SELECT id,kind,work_key,state,request,result,payload,job_id,txid,next_at,generation,binding_revision
            FROM operations WHERE id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                    ))
                },
            )
            .optional()?;
        row.map(|r| {
            let request: Value = serde_json::from_str(&r.4)?;
            let strict_epoch = parse_strict_solver_epoch_value(&request);
            Ok(Operation {
                id: r.0,
                kind: match r.1.as_str() {
                    "answer" => LaneId::Answer,
                    "judge" => LaneId::Judge,
                    "mine" => LaneId::Mine,
                    _ => bail!("invalid operation kind in state"),
                },
                key: r.2,
                persisted_state: std::cell::RefCell::new(r.3.clone()),
                generation: r.10,
                binding_revision: r.11,
                persisted_binding_revision: std::cell::Cell::new(r.11),
                state: r.3,
                request,
                strict_epoch,
                result: r.5.map(|s| serde_json::from_str(&s)).transpose()?,
                payload: r.6.map(|s| serde_json::from_str(&s)).transpose()?,
                job_id: r.7,
                txid: r.8,
                next_at: r.9,
            })
        })
        .transpose()
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> Result<Option<Operation>> {
        let id: Option<i64> = self.db.query_row("SELECT id FROM operations WHERE state IN
            ('loop_active','generating','generated','prepared','dispatching','queued','unknown','included_pending','retry') ORDER BY id LIMIT 1", [], |r| r.get(0)).optional()?;
        match id {
            Some(id) => self.operation(id),
            None => Ok(None),
        }
    }

    fn has_table_in(db: &Connection, name: &str) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [name],
            |r| r.get(0),
        )?)
    }

    fn has_table(&self, name: &str) -> Result<bool> {
        Self::has_table_in(&self.db, name)
    }

    /// Shared by preparation, transactional admission, and read-only status.
    /// Stream narrow evidence columns; never load historical operation payloads.
    /// Explicit unbounded participation-first skips the cumulative historical
    /// scan for fresh work; the skip path keeps one local effect, server
    /// floors, and the same-work retry ceiling on indexed point lookups.
    fn uncertainty_accounting(
        db: &Connection,
        config: &Config,
        kind: LaneId,
        excluding: Option<i64>,
        retry_of: Option<i64>,
        capture_blockers: bool,
    ) -> Result<UncertaintyAccounting> {
        let policy = config.participation(kind);
        if policy.mode == ParticipationMode::ParticipationFirst
            && policy.max_unresolved_operations == CountLimit::Unbounded
        {
            return accounting::uncertainty_accounting_unbounded(
                db, config, kind, excluding, retry_of,
            );
        }
        accounting::uncertainty_accounting(db, config, kind, excluding, retry_of, capture_blockers)
    }

    /// Append only changed direct witnesses. A NULL witness revokes eligibility.
    /// Called inside the dispatch transaction; captured revisions are immutable.
    fn capture_historical_revision(db: &Connection) -> Result<i64> {
        let historical_answers = historical_answers_sql();
        db.execute(&format!(
            "WITH eligible AS MATERIALIZED ({historical_answers}),
             latest AS MATERIALIZED (
                SELECT e.* FROM historical_answer_accounting_events e
                WHERE NOT EXISTS(SELECT 1 FROM historical_answer_accounting_events newer
                    WHERE newer.original_id=e.original_id AND newer.revision>e.revision))
             INSERT INTO historical_answer_accounting_events(original_id,accepted_answer_id,observed_at)
             SELECT h.operation_id,h.accepted_answer_id,?1 FROM eligible h
             LEFT JOIN latest l ON l.original_id=h.operation_id
             WHERE l.accepted_answer_id IS NOT h.accepted_answer_id
             UNION ALL
             SELECT l.original_id,NULL,?1 FROM latest l
             WHERE l.accepted_answer_id IS NOT NULL
             AND NOT EXISTS(SELECT 1 FROM eligible h WHERE h.operation_id=l.original_id)"
        ), [now()])?;
        Ok(db.query_row(
            "SELECT COALESCE(MAX(revision),0) FROM historical_answer_accounting_events",
            [],
            |r| r.get(0),
        )?)
    }

    fn risk_decision(
        db: &Connection,
        config: &Config,
        op: &Operation,
    ) -> Result<Option<RiskDecision>> {
        Self::risk_decision_at(db, config, op, AdmissionCutoff::current())
    }

    fn risk_decision_at(
        db: &Connection,
        config: &Config,
        op: &Operation,
        cutoff: AdmissionCutoff,
    ) -> Result<Option<RiskDecision>> {
        accounting::risk_decision_at(db, config, op, cutoff)
    }

    pub(crate) fn admission_allowed(&self, config: &Config, op: &Operation) -> Result<bool> {
        self.admission_allowed_at(config, op, AdmissionCutoff::current())
    }

    pub(crate) fn admission_cutoff(&self) -> Result<AdmissionCutoff> {
        Ok(self.db.query_row(
            "SELECT CAST(strftime('%s','now') AS INTEGER),COALESCE(MAX(id),0) FROM manual_grants",
            [],
            |r| {
                Ok(AdmissionCutoff {
                    at: r.get(0)?,
                    grant_id: r.get(1)?,
                })
            },
        )?)
    }

    pub(crate) fn operation_ready_at(&self, id: i64) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT CASE WHEN next_at>0 THEN next_at ELSE created_at END
            FROM operations WHERE id=?1",
            [id],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn admission_allowed_at(
        &self,
        config: &Config,
        op: &Operation,
        cutoff: AdmissionCutoff,
    ) -> Result<bool> {
        let control = self.control()?;
        Ok(!control.paused
            && control.generation == op.generation
            && config.mode(op.kind) == Mode::Active
            && op.next_at <= cutoff.at
            && Self::risk_decision_at(&self.db, config, op, cutoff)?.is_some())
    }

    #[cfg(test)]
    pub(crate) fn authorize(&mut self, config: &Config, epoch: u64, kind: LaneId) -> Result<Value> {
        self.authorize_with_guard(config, epoch, kind, None)
    }

    pub(crate) fn authorize_with_guard(
        &mut self,
        config: &Config,
        epoch: u64,
        kind: LaneId,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Value> {
        self.continuity()?;
        if config.participation(kind).mode != ParticipationMode::Manual
            || config.mode(kind) != Mode::Active
        {
            bail!(
                "manual authorization requires manual participation mode and an allowed active capability"
            );
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (paused, generation): (bool, i64) = tx.query_row(
            "SELECT paused,generation FROM control WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if paused {
            bail!("manual authorization requires resumed state");
        }
        let lane_control = Self::lane_control_in(&tx, kind)?;
        if lane_control.paused {
            bail!("manual authorization requires resumed lane control");
        }
        let fenced: bool = tx.query_row(
            "SELECT COALESCE((SELECT reload_blocked FROM runtime_state WHERE singleton=1),0)
            OR EXISTS(SELECT 1 FROM hosted_identity_evidence WHERE rejection IS NOT NULL)",
            [],
            |r| r.get(0),
        )?;
        if fenced {
            bail!("manual authorization blocked by shared authority");
        }
        let retry_of: Option<i64> = if kind == LaneId::Answer {
            tx.query_row(
                "SELECT id FROM operations WHERE kind='answer' AND work_key LIKE ?1
                AND state IN ('queued','unknown') AND txid IS NULL AND payload IS NOT NULL
                ORDER BY id DESC LIMIT 1",
                [format!("{epoch}:%")],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        let accounting = Self::uncertainty_accounting(&tx, config, kind, None, retry_of, true)?;
        if let Some((reason, _)) =
            Self::account_blocker(config.participation(kind), &accounting, true)
        {
            bail!("manual authorization blocked: {reason}");
        }
        let (attempts,accepted,uncertain): (u32,bool,bool) = tx.query_row(
            "SELECT COUNT(*),COALESCE(MAX(o.txid IS NOT NULL OR o.state IN ('included_pending','confirmed','final')),0),
            COALESCE(MAX(o.state IN ('dispatching','queued','unknown','included_pending')),0)
            FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
            WHERE o.kind=?1 AND o.work_key LIKE ?2
            AND (e.dispatch_sequence IS NOT NULL OR o.job_id IS NOT NULL OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))",
            params![kind.as_str(),format!("{epoch}:%")], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        )?;
        if kind == LaneId::Answer
            && (accepted
                || attempts
                    >= config
                        .capabilities
                        .answer
                        .participation
                        .max_answer_attempts_per_epoch
                || (uncertain
                    && !config
                        .capabilities
                        .answer
                        .participation
                        .retry_uncertain_answers))
        {
            bail!("manual authorization cannot authorize a duplicate or exhausted answer attempt");
        }
        if kind == LaneId::Mine && config.capabilities.mine.schedule.each_epoch && attempts > 0 {
            bail!("manual authorization cannot authorize another mine in the same epoch");
        }
        let pending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM manual_grants WHERE epoch=?1 AND kind=?2 AND generation=?3
            AND lane_control_revision=?4 AND consumed_by IS NULL
            AND NOT EXISTS(SELECT 1 FROM manual_grant_revocations WHERE grant_id=manual_grants.id))",
            params![i64::try_from(epoch)?,kind.as_str(),generation,lane_control.control_revision], |r| r.get(0),
        )?;
        if pending {
            bail!("a pending grant already exists for this epoch, kind and generation");
        }
        let epoch_i64 = i64::try_from(epoch)?;
        if let Some(g) = guard {
            g.cancel_before_effect()?;
        }
        tx.execute(
            "INSERT INTO manual_grants(epoch,kind,generation,created_at,lane_control_revision) VALUES (?1,?2,?3,?4,?5)",
            params![epoch_i64, kind.as_str(), generation, now(), lane_control.control_revision],
        )
        .context("a grant already exists for this epoch, kind and generation")?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO events(at,code,kind) VALUES (?1,'participation_authorized',?2)",
            params![now(), kind.as_str()],
        )?;
        tx.commit()?;
        Ok(
            json!({"grant_id":id,"epoch":epoch,"kind":kind,"generation":generation,"one_dispatch":true}),
        )
    }

    pub(crate) fn uncertain_answer(&self, epoch: u64) -> Result<Option<Operation>> {
        let id: Option<i64> = self.db.query_row(
            "SELECT id FROM operations WHERE kind='answer' AND work_key LIKE ?1
            AND state IN ('queued','unknown') AND txid IS NULL AND payload IS NOT NULL ORDER BY id DESC LIMIT 1",
            [format!("{epoch}:%")], |r| r.get(0),
        ).optional()?;
        id.map(|id| self.operation(id))
            .transpose()
            .map(Option::flatten)
    }

    pub(crate) fn answer_retry_allowed(
        &self,
        config: &Config,
        original: &Operation,
    ) -> Result<bool> {
        Ok(self.answer_retry_blocker(config, original)?.is_none())
    }

    fn answer_retry_permanent_policy_blocker(
        db: &Connection,
        config: &Config,
        epoch: u64,
        reusing: Option<i64>,
    ) -> Result<Option<&'static str>> {
        if config.participation(LaneId::Answer).mode == ParticipationMode::Strict {
            return Ok(Some("account_uncertainty"));
        }
        if !config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers
        {
            return Ok(Some("uncertain_retry_disabled"));
        }
        if config.mode(LaneId::Answer) != Mode::Active {
            return Ok(Some("capability_not_active"));
        }
        if Self::answer_job_expiry_conflict_in(db, epoch)? {
            return Ok(Some(crate::protocol::BOUND_JOB_EXPIRY_CONFLICT));
        }
        let (attempts, accepted): (u32, bool) = db.query_row(
            "SELECT COUNT(CASE WHEN o.id!=COALESCE(?2,-1) THEN 1 END),
            COALESCE(MAX(o.txid IS NOT NULL OR o.state IN ('included_pending','confirmed','final')),0)
            FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
            WHERE o.kind='answer' AND o.work_key>=?1 AND o.work_key<?3
            AND (e.dispatch_sequence IS NOT NULL OR o.job_id IS NOT NULL OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))",
            params![format!("{epoch}:"), reusing, format!("{epoch};")],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if accepted {
            return Ok(Some("answer_already_accepted"));
        }
        if attempts
            >= config
                .capabilities
                .answer
                .participation
                .max_answer_attempts_per_epoch
        {
            return Ok(Some("answer_attempt_budget_exhausted"));
        }
        let latest_uncertain: Option<i64> = db
            .query_row(
                "SELECT id FROM operations WHERE kind='answer' AND work_key LIKE ?1
                 AND state IN ('queued','unknown') AND txid IS NULL AND payload IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                [format!("{epoch}:%")],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(original_id) = latest_uncertain
            && Self::reuse_child_depth_in(db, original_id)?.is_none()
        {
            return Ok(Some("retry_lineage_limit"));
        }
        Ok(None)
    }

    pub(super) fn answer_retry_permanent_policy_blocked_batch(
        db: &Connection,
        config: &Config,
        epochs: &[u64],
        has_ev: bool,
        has_links: bool,
    ) -> Result<std::collections::HashMap<u64, bool>> {
        let mut blocked = std::collections::HashMap::new();
        if epochs.is_empty() {
            return Ok(blocked);
        }
        let mut unique: Vec<u64> = epochs.to_vec();
        unique.sort_unstable();
        unique.dedup();
        if config.participation(LaneId::Answer).mode == ParticipationMode::Strict
            || !config
                .capabilities
                .answer
                .participation
                .retry_uncertain_answers
            || config.mode(LaneId::Answer) != Mode::Active
        {
            for ep in unique {
                blocked.insert(ep, true);
            }
            return Ok(blocked);
        }
        let max_attempts = config
            .capabilities
            .answer
            .participation
            .max_answer_attempts_per_epoch;
        let prefixes_json =
            serde_json::to_string(&unique.iter().map(u64::to_string).collect::<Vec<_>>())?;
        let sql = if has_ev {
            "SELECT j.value,
                    COALESCE(MAX(CASE WHEN o.state IN ('queued','unknown') AND o.job_id IS NOT NULL AND o.txid IS NULL
                        AND e.policy IS NOT NULL AND json_valid(e.policy)
                        AND json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.bound_job_expiry_conflict_revision')=o.binding_revision
                        THEN 1 ELSE 0 END), 0),
                    COUNT(CASE WHEN o.id IS NOT NULL AND (e.dispatch_sequence IS NOT NULL OR o.job_id IS NOT NULL
                        OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))
                        THEN 1 END),
                    COALESCE(MAX(CASE WHEN o.id IS NOT NULL AND (e.dispatch_sequence IS NOT NULL OR o.job_id IS NOT NULL
                        OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))
                        AND (o.txid IS NOT NULL OR o.state IN ('included_pending','confirmed','final'))
                        THEN 1 ELSE 0 END), 0),
                    MAX(CASE WHEN o.state IN ('queued','unknown') AND o.txid IS NULL AND o.payload IS NOT NULL
                        THEN o.id END)
             FROM json_each(?1) j
             LEFT JOIN operations o ON o.kind='answer' AND o.work_key>=(j.value || ':') AND o.work_key<(j.value || ';')
             LEFT JOIN operation_evidence e ON e.operation_id=o.id
             GROUP BY j.value"
        } else {
            "SELECT j.value,
                    0,
                    COUNT(CASE WHEN o.id IS NOT NULL AND (o.job_id IS NOT NULL
                        OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))
                        THEN 1 END),
                    COALESCE(MAX(CASE WHEN o.id IS NOT NULL AND (o.job_id IS NOT NULL
                        OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))
                        AND (o.txid IS NOT NULL OR o.state IN ('included_pending','confirmed','final'))
                        THEN 1 ELSE 0 END), 0),
                    MAX(CASE WHEN o.state IN ('queued','unknown') AND o.txid IS NULL AND o.payload IS NOT NULL
                        THEN o.id END)
             FROM json_each(?1) j
             LEFT JOIN operations o ON o.kind='answer' AND o.work_key>=(j.value || ':') AND o.work_key<(j.value || ';')
             GROUP BY j.value"
        };
        let mut uncertain_by_id: std::collections::HashMap<i64, Vec<u64>> =
            std::collections::HashMap::new();
        {
            let mut stmt = db.prepare(sql)?;
            let mut rows = stmt.query([&prefixes_json])?;
            while let Some(r) = rows.next()? {
                let ep: u64 = r.get_ref(0)?.as_str()?.parse()?;
                let conflict: bool = r.get(1)?;
                let attempts: u32 = r.get(2)?;
                let accepted: bool = r.get(3)?;
                let latest_uncertain: Option<i64> = r.get(4)?;
                let is_blocked = conflict || accepted || attempts >= max_attempts;
                blocked.insert(ep, is_blocked);
                if !is_blocked && let Some(op_id) = latest_uncertain {
                    uncertain_by_id.entry(op_id).or_default().push(ep);
                }
            }
        }
        if has_links && !uncertain_by_id.is_empty() {
            let mut ids: Vec<i64> = uncertain_by_id.keys().copied().collect();
            ids.sort_unstable();
            let ids_json = serde_json::to_string(&ids)?;
            let mut stmt = db.prepare(
                "WITH RECURSIVE chain(start_id, id, depth, path, cycle, missing_parent) AS (
                    SELECT CAST(j.value AS INTEGER), CAST(j.value AS INTEGER), 0,
                           ',' || CAST(j.value AS TEXT) || ',',
                           0,
                           CASE WHEN EXISTS(SELECT 1 FROM operations WHERE id=CAST(j.value AS INTEGER)) THEN 0 ELSE 1 END
                    FROM json_each(?1) j
                    UNION ALL
                    SELECT
                        c.start_id,
                        l.retry_of,
                        c.depth + 1,
                        c.path || CAST(l.retry_of AS TEXT) || ',',
                        CASE WHEN instr(c.path, ',' || CAST(l.retry_of AS TEXT) || ',') > 0 THEN 1 ELSE 0 END,
                        CASE WHEN EXISTS(SELECT 1 FROM operations WHERE id=l.retry_of) THEN 0 ELSE 1 END
                    FROM chain c
                    JOIN operation_links l ON l.operation_id = c.id AND l.payload_reused = 1
                    WHERE c.depth < 64 AND c.cycle = 0 AND c.missing_parent = 0
                 ),
                 ranked AS (
                    SELECT
                        start_id,
                        depth,
                        cycle,
                        missing_parent,
                        EXISTS(SELECT 1 FROM operation_links WHERE operation_id=chain.id AND payload_reused=1) AS has_parent,
                        MAX(depth) OVER (PARTITION BY start_id) AS max_depth
                    FROM chain
                 )
                 SELECT start_id, depth, cycle, missing_parent, has_parent
                 FROM ranked
                 WHERE depth = max_depth",
            )?;
            let mut rows = stmt.query([&ids_json])?;
            while let Some(r) = rows.next()? {
                let start_id: i64 = r.get(0)?;
                let depth: u8 = r.get(1)?;
                let cycle: bool = r.get(2)?;
                let missing_parent: bool = r.get(3)?;
                let has_parent: bool = r.get(4)?;
                let complete = !cycle && !missing_parent && !has_parent;
                if crate::decision::reconciliation::child_depth(depth, complete, cycle).is_none()
                    && let Some(eps) = uncertain_by_id.get(&start_id)
                {
                    for &ep in eps {
                        blocked.insert(ep, true);
                    }
                }
            }
        }
        Ok(blocked)
    }

    pub(crate) fn answer_retry_allowed_at(
        &self,
        config: &Config,
        original: &Operation,
        cutoff: AdmissionCutoff,
    ) -> Result<bool> {
        Ok(self
            .answer_retry_blocker_at(config, original, cutoff)?
            .is_none())
    }

    pub(crate) fn answer_retry_blocker(
        &self,
        config: &Config,
        original: &Operation,
    ) -> Result<Option<(&'static str, Option<i64>)>> {
        self.answer_retry_blocker_at(config, original, AdmissionCutoff::current())
    }

    fn answer_retry_blocker_at(
        &self,
        config: &Config,
        original: &Operation,
        cutoff: AdmissionCutoff,
    ) -> Result<Option<(&'static str, Option<i64>)>> {
        let epoch = original.strict_epoch.context("answer epoch missing")?;
        if let Some(blocker) = Self::answer_retry_policy_blocker(&self.db, config, epoch, None)? {
            return Ok(Some((blocker, None)));
        }
        if Self::reuse_child_depth_in(&self.db, original.id)?.is_none() {
            return Ok(Some(("retry_lineage_limit", None)));
        }
        let accounting = Self::uncertainty_accounting(
            &self.db,
            config,
            LaneId::Answer,
            None,
            Some(original.id),
            false,
        )?;
        self.uncertainty_blocker_with_at(config, LaneId::Answer, Some(epoch), &accounting, cutoff)
    }

    // Domain retry policy is shared by preparation and transactional admission.
    fn answer_retry_policy_blocker(
        db: &Connection,
        config: &Config,
        epoch: u64,
        reusing: Option<i64>,
    ) -> Result<Option<&'static str>> {
        if config.participation(LaneId::Answer).mode == ParticipationMode::Strict {
            return Ok(Some("account_uncertainty"));
        }
        if !config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers
        {
            return Ok(Some("uncertain_retry_disabled"));
        }
        if db.query_row("SELECT paused FROM control WHERE singleton=1", [], |r| {
            r.get(0)
        })? {
            return Ok(Some("admission_paused"));
        }
        Self::answer_retry_permanent_policy_blocker(db, config, epoch, reusing)
    }

    #[cfg(test)]
    fn uncertainty_open(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        retry_of: Option<i64>,
    ) -> Result<bool> {
        let accounting =
            Self::uncertainty_accounting(&self.db, config, kind, None, retry_of, false)?;
        Ok(self
            .uncertainty_blocker_with(config, kind, epoch, &accounting)?
            .is_none())
    }

    fn manual_authorized(&self, kind: LaneId, epoch: Option<u64>) -> Result<Option<bool>> {
        self.manual_authorized_at(kind, epoch, AdmissionCutoff::current())
    }

    fn manual_authorized_at(
        &self,
        kind: LaneId,
        epoch: Option<u64>,
        cutoff: AdmissionCutoff,
    ) -> Result<Option<bool>> {
        let Some(epoch) = epoch else { return Ok(None) };
        Ok(Some(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM manual_grants WHERE epoch=?1 AND kind=?2 AND generation=?3
             AND id<=?4 AND created_at<=?5 AND consumed_by IS NULL
             AND lane_control_revision=(SELECT control_revision FROM lane_control WHERE lane=manual_grants.kind AND paused=0)
             AND NOT EXISTS(SELECT 1 FROM manual_grant_revocations WHERE grant_id=manual_grants.id))",
            params![i64::try_from(epoch)?,kind.as_str(),self.control()?.generation,cutoff.grant_id,cutoff.at],
            |r| r.get(0),
        )?))
    }

    fn account_blocker(
        policy: Participation,
        accounting: &UncertaintyAccounting,
        granted: bool,
    ) -> Option<(&'static str, Option<i64>)> {
        Self::account_blocker_at(policy, accounting, granted, AdmissionCutoff::current())
    }

    fn account_blocker_at(
        policy: Participation,
        accounting: &UncertaintyAccounting,
        granted: bool,
        cutoff: AdmissionCutoff,
    ) -> Option<(&'static str, Option<i64>)> {
        Self::account_blocker_with_occupancy_at(policy, accounting, granted, cutoff, false)
    }

    fn account_blocker_with_occupancy_at(
        policy: Participation,
        accounting: &UncertaintyAccounting,
        granted: bool,
        cutoff: AdmissionCutoff,
        ignore_writer_occupancy: bool,
    ) -> Option<(&'static str, Option<i64>)> {
        if !ignore_writer_occupancy && accounting.writing {
            return Some(("effect_in_flight", None));
        }
        if accounting.retry_origin_floor > cutoff.at {
            return Some((
                "operation_retry_minimum",
                Some(accounting.retry_origin_floor),
            ));
        }
        if accounting.retry_not_before > cutoff.at {
            return Some((
                if accounting.restriction_basis == Some("retained_legacy_floor") {
                    "retained_legacy_floor"
                } else {
                    "shared_server_restriction"
                },
                Some(accounting.retry_not_before),
            ));
        }
        // Unbounded participation-first never charges cumulative history against
        // distinct fresh work: allows() admits any active count, while a finite
        // cap keeps the previous active()+1<=limit admission boundary.
        if !policy.max_unresolved_operations.allows(accounting.active()) {
            return Some(("lane_unresolved_capacity", None));
        }
        // The same-work retry ceiling binds even when cumulative history was
        // not evaluated: a skipped scan always reports total zero, so the
        // grace must be checked before the empty-history fast path. Evaluated
        // histories keep the previous strict-first precedence below.
        if !accounting.history_evaluated && accounting.retry_grace_until > cutoff.at {
            return Some((
                "uncertain_answer_retry_delay",
                Some(accounting.retry_grace_until),
            ));
        }
        if accounting.total == 0 {
            return None;
        }
        if policy.mode == ParticipationMode::Strict {
            return Some(("account_uncertainty", None));
        }
        if accounting.retry_grace_until > cutoff.at {
            return Some((
                "uncertain_answer_retry_delay",
                Some(accounting.retry_grace_until),
            ));
        }
        if policy.mode == ParticipationMode::Manual {
            if !granted {
                return Some(("manual_authorization_required", None));
            }
        } else if policy.max_unresolved_operations.finite().is_some()
            && accounting.grace_until > cutoff.at
        {
            return Some(("account_uncertainty_grace", Some(accounting.grace_until)));
        }
        None
    }

    fn uncertainty_blocker_with(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        accounting: &UncertaintyAccounting,
    ) -> Result<Option<(&'static str, Option<i64>)>> {
        self.uncertainty_blocker_with_at(
            config,
            kind,
            epoch,
            accounting,
            AdmissionCutoff::current(),
        )
    }

    fn uncertainty_blocker_with_at(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        accounting: &UncertaintyAccounting,
        cutoff: AdmissionCutoff,
    ) -> Result<Option<(&'static str, Option<i64>)>> {
        Ok(Self::account_blocker_at(
            config.participation(kind),
            accounting,
            self.manual_authorized_at(kind, epoch, cutoff)?
                .unwrap_or(false),
            cutoff,
        ))
    }

    /// Evaluate structural fresh-work capacity ignoring only temporary
    /// single-writer `effect_in_flight` occupancy. All real blockers (finite
    /// capacity including the live dispatching op, strict/manual modes, retry
    /// and server floors, grace) remain enforced.
    fn uncertainty_blocker_ignoring_occupancy_with_at(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        accounting: &UncertaintyAccounting,
        cutoff: AdmissionCutoff,
    ) -> Result<Option<(&'static str, Option<i64>)>> {
        Ok(Self::account_blocker_with_occupancy_at(
            config.participation(kind),
            accounting,
            self.manual_authorized_at(kind, epoch, cutoff)?
                .unwrap_or(false),
            cutoff,
            true,
        ))
    }

    pub(crate) fn mine_epoch_attempted(&self, epoch: u64) -> Result<bool> {
        Self::mine_epoch_attempted_in(&self.db, epoch, None)
    }

    fn mine_epoch_attempted_in(
        db: &Connection,
        epoch: u64,
        excluding: Option<i64>,
    ) -> Result<bool> {
        // Adopted journals lack dispatch sequences. A retained creation event
        // proves complete later history; missing/pruned history is conservative.
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
            WHERE o.kind='mine' AND o.work_key>=?1 AND o.work_key<?3 AND (?2 IS NULL OR o.id!=?2)
            AND (e.dispatch_sequence IS NOT NULL OR o.state IN
            ('dispatching','retry','queued','unknown','included_pending','confirmed','final','completed','rejected','stale','refused')
            OR (o.state='discarded' AND e.operation_id IS NULL AND
                (EXISTS(SELECT 1 FROM events WHERE operation_id=o.id AND code='dispatch_intent')
                OR NOT EXISTS(SELECT 1 FROM events WHERE operation_id=o.id AND code='prepared')))))",
            params![format!("{epoch}:"),excluding,format!("{epoch};")], |r| r.get(0),
        )?)
    }

    pub(crate) fn effect(&self) -> Result<Option<Operation>> {
        let id: Option<i64> = self
            .db
            .query_row(
                "SELECT id FROM operations WHERE state IN
            ('dispatching','queued','unknown','included_pending') ORDER BY id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|id| self.operation(id))
            .transpose()
            .map(Option::flatten)
    }

    pub(crate) fn preparation(&self, kind: LaneId) -> Result<Option<Operation>> {
        let id: Option<i64> = self
            .db
            .query_row(
                "SELECT id FROM operations WHERE kind=?1 AND state IN
            ('loop_active','generating','generated','prepared','retry') ORDER BY id LIMIT 1",
                [kind.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|id| self.operation(id))
            .transpose()
            .map(Option::flatten)
    }

    pub(crate) fn record_evidence(&self, id: i64, evidence: &Value) -> Result<()> {
        self.continuity()?;
        let text = serde_json::to_string(evidence)?;
        if text.len() > 4096 {
            bail!("diagnostic evidence exceeds bound");
        }
        self.db.execute("INSERT INTO operation_evidence(operation_id,evidence,observed_at) VALUES (?1,?2,?3)
            ON CONFLICT(operation_id) DO UPDATE SET evidence=excluded.evidence,observed_at=excluded.observed_at",
            params![id,text,now()])?;
        Ok(())
    }

    fn capture_reconciliation_binding(
        db: &Connection,
        operation_id: i64,
        binding_revision: i64,
        bound_job: bool,
        at: i64,
    ) -> Result<()> {
        let saved: Option<String> = db
            .query_row(
                "SELECT policy FROM operation_evidence WHERE operation_id=?1",
                [operation_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if !bound_job && saved.is_none() {
            return Ok(());
        }
        let mut policy: Value = saved
            .map(|text| serde_json::from_str(&text))
            .transpose()?
            .unwrap_or_else(|| json!({}));
        let object = policy
            .as_object_mut()
            .context("captured operation policy is not an object")?;
        if bound_job {
            object.insert(
                "reconciliation".into(),
                serde_json::to_value(ReconciliationProvenance {
                    binding_revision,
                    bound_since: Some(at),
                    first_observed_at: at,
                    consecutive_404: 0,
                    last_result_at: None,
                    last_status: None,
                    observer_authority_epoch: None,
                    active_request_sequence: None,
                })?,
            );
        } else if object.remove("reconciliation").is_none() {
            return Ok(());
        }
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (?1,?2)
             ON CONFLICT(operation_id) DO UPDATE SET policy=excluded.policy",
            params![operation_id, serde_json::to_string(&policy)?],
        )?;
        Ok(())
    }

    fn captured_retry_floor(evidence: &Value, observed_at: Option<i64>) -> i64 {
        evidence["retry_after_seconds"]
            .as_u64()
            .map(|seconds| {
                observed_at
                    .filter(|at| *at >= 0)
                    .map(|at| {
                        at.saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
                            .saturating_add(1)
                    })
                    .unwrap_or(i64::MAX)
            })
            .unwrap_or(0)
    }

    pub(crate) fn record_submission_evidence(
        &self,
        id: i64,
        evidence: &Value,
        candidates: &Value,
    ) -> Result<()> {
        // Request-bound restrictions are ingested before this local evidence CAS.
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.record_candidates(id, candidates)?;
        self.record_evidence(id, evidence)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn record_candidates(&self, id: i64, candidates: &Value) -> Result<()> {
        self.continuity()?;
        if candidates["job_id"].is_null()
            && candidates["transaction_ids"]
                .as_array()
                .is_none_or(Vec::is_empty)
        {
            return Ok(());
        }
        let text = serde_json::to_string(candidates)?;
        if text.len() > 4096 {
            bail!("private candidate evidence exceeds bound");
        }
        // Preserve the first nonempty set; differing later sets mark incomplete
        // coverage rather than turning polling into another unbounded journal.
        self.db.execute(
            "INSERT INTO operation_candidates(operation_id,candidates) VALUES (?1,?2)
            ON CONFLICT(operation_id) DO UPDATE SET truncated=CASE
            WHEN candidates!=excluded.candidates THEN 1 ELSE truncated END",
            params![id, text],
        )?;
        Ok(())
    }

    pub(crate) fn attempt_count(&self, kind: LaneId, key: &str) -> Result<u32> {
        Ok(self.db.query_row(
            "SELECT COUNT(*) FROM operations WHERE kind=?1 AND work_key=?2 COLLATE NOCASE",
            params![kind.as_str(), key],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn attempted(&self, kind: LaneId, key: &str) -> Result<bool> {
        Self::attempted_in(&self.db, kind, key)
    }

    fn attempted_in(db: &Connection, kind: LaneId, key: &str) -> Result<bool> {
        Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM operations WHERE kind=?1 AND work_key=?2 COLLATE NOCASE AND state NOT IN ('discarded','stale','prelaunch_failed','abandoned_model','retry_model','superseded_model_unknown'))",
            params![kind.as_str(),key], |r| r.get(0))?)
    }

    pub(crate) fn answer_epoch_attempted(&self, epoch: u64) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE kind='answer' AND work_key LIKE ?1
            AND state NOT IN ('discarded','stale','prelaunch_failed','abandoned_model','retry_model','superseded_model_unknown'))",
            [format!("{epoch}:%")],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn next_at(&self, kind: LaneId) -> Result<i64> {
        Ok(self
            .db
            .query_row(
                "SELECT next_at FROM schedule WHERE kind=?1",
                [kind.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }
    #[cfg(test)]
    pub(crate) fn defer(&self, kind: LaneId, seconds: u64) -> Result<()> {
        self.defer_until(kind, not_before(seconds))
    }

    pub(crate) fn judge_inventory_offset(&self) -> Result<u64> {
        self.db
            .query_row(
                "SELECT cursor FROM schedule WHERE kind='judge:inventory'",
                [],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .map(|cursor| cursor.parse().context("invalid judge inventory cursor"))
            .transpose()
            .map(|cursor| cursor.unwrap_or(0))
    }

    pub(crate) fn set_judge_inventory_offset(&self, offset: u64) -> Result<()> {
        self.continuity()?;
        self.db.execute(
            "INSERT INTO schedule(kind,next_at,cursor) VALUES ('judge:inventory',0,?1)
             ON CONFLICT(kind) DO UPDATE SET cursor=excluded.cursor
             WHERE schedule.cursor IS NOT excluded.cursor",
            [offset.to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn participation_next_at(&self, kind: LaneId) -> Result<i64> {
        Ok(self
            .db
            .query_row(
                "SELECT next_at FROM schedule WHERE kind=?1",
                [format!("{}:participation", kind.as_str())],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    fn capture_and_trim_transition_events(db: &Connection) -> Result<()> {
        Self::capture_work_revision(db)?;
        db.execute(
            "DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-2000 FROM events)",
            [],
        )?;
        Ok(())
    }

    fn capture_work_revision(db: &Connection) -> Result<()> {
        db.execute(
            "UPDATE control SET work_revision=MAX(work_revision,
            COALESCE((SELECT MAX(id) FROM events WHERE operation_id IS NOT NULL AND code NOT LIKE 'prepared_awaiting_%'),0)) WHERE singleton=1",
            [],
        )?;
        Ok(())
    }

    pub(crate) fn work_revision(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT MAX(work_revision,
            COALESCE((SELECT MAX(id) FROM events WHERE operation_id IS NOT NULL AND code NOT LIKE 'prepared_awaiting_%'),0))
            FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn defer_until(&self, kind: LaneId, deadline: i64) -> Result<()> {
        self.continuity()?;
        self.db.execute(
            "INSERT INTO schedule(kind,next_at) VALUES (?1,?2)
            ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
            params![kind.as_str(), deadline],
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn record_assignment_selection(
        &self,
        revision: &str,
        generation: i64,
        observed_count: usize,
        inventory_complete: bool,
        eligible: bool,
    ) -> Result<()> {
        self.db
            .execute("INSERT OR IGNORE INTO runtime_authority VALUES(1,0)", [])?;
        let authority_epoch = self.db.query_row(
            "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let stamp = AdmissionStampSnapshot {
            account_generation: generation,
            lane_control_revision: self.lane_control(LaneId::Judge)?.control_revision,
            authority_epoch,
            lane_config_revision: revision.to_owned(),
        };
        self.record_lane_participation(
            LaneId::Judge,
            &stamp,
            &json!({
            "source":"validated_assignment_inventory","observed_at":now(),"valid_until":now()+60,
            "completeness":if inventory_complete{"complete"}else{"bounded_partial"},
            "negative_proof":if inventory_complete && !eligible { json!("single_page_request_start") } else { Value::Null },
            "observed_opportunities":observed_count,"eligible_candidates":u64::from(eligible),
            "locally_judgeable":eligible,"assessment_reason":null,
            "assessment_creates_model_work":false,"outcome":"unobserved"}),
        )
    }

    pub(crate) fn history(&self) -> Result<Vec<String>> {
        let mut stmt = self.db.prepare("SELECT payload FROM operations WHERE kind='answer' AND payload IS NOT NULL
            AND state IN ('queued','unknown','included_pending','confirmed','final') ORDER BY id DESC LIMIT 8")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut answers = Vec::new();
        for row in rows {
            let payload: Value = serde_json::from_str(&row?)?;
            if let Some(answer) = payload.get("answer").and_then(Value::as_str) {
                answers.push(answer.to_owned());
            }
        }
        answers.reverse();
        Ok(answers)
    }

    #[cfg(test)]
    pub(crate) fn runtime_state(&self, config: &Config, reload_blocked: bool) -> Result<()> {
        self.runtime_state_with_mode(config, reload_blocked, false)
    }

    #[cfg(test)]
    pub(crate) fn runtime_state_with_mode(
        &self,
        config: &Config,
        reload_blocked: bool,
        once: bool,
    ) -> Result<()> {
        self.runtime_state_for_instance(config, reload_blocked, once, None, None)
    }

    pub(crate) fn runtime_state_for_instance(
        &self,
        config: &Config,
        reload_blocked: bool,
        once: bool,
        instance: Option<&str>,
        origin_delivery: Option<&crate::net::origins::OriginDeliverySnapshot>,
    ) -> Result<()> {
        self.runtime_state_for_instance_with_windows(
            config,
            reload_blocked,
            once,
            instance,
            origin_delivery,
            None,
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn runtime_state_for_instance_with_windows(
        &self,
        config: &Config,
        reload_blocked: bool,
        once: bool,
        instance: Option<&str>,
        origin_delivery: Option<&crate::net::origins::OriginDeliverySnapshot>,
        origin_delivery_windows: Option<&crate::net::origins::OriginDeliveryWindowsSnapshot>,
    ) -> Result<()> {
        self.runtime_state_for_instance_with_diagnostics(
            config,
            reload_blocked,
            once,
            instance,
            origin_delivery,
            origin_delivery_windows,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn runtime_state_for_instance_with_diagnostics(
        &self,
        config: &Config,
        reload_blocked: bool,
        once: bool,
        instance: Option<&str>,
        origin_delivery: Option<&crate::net::origins::OriginDeliverySnapshot>,
        origin_delivery_windows: Option<&crate::net::origins::OriginDeliveryWindowsSnapshot>,
        request_activity: Option<&crate::net::traffic::RequestActivitySnapshot>,
        read_schedule: Option<&ReadScheduleSnapshot>,
    ) -> Result<()> {
        self.continuity()?;
        // Reserve the writer before reading metadata that concurrent lane controls can change.
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let mut policy = json!({"capabilities":config.capabilities,
            "identity":config.identity,"runtime":config.runtime,"build":crate::runtime::build_info()});
        let (authority_epoch, stored_instance, account_generation): (
            Option<u64>,
            Option<String>,
            i64,
        ) = tx.query_row(
            "SELECT (SELECT authority_epoch FROM runtime_authority WHERE singleton=1),
                    (SELECT runtime_instance FROM runtime_state WHERE singleton=1),
                    generation FROM control WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let runtime_instance = instance.map(str::to_owned).or(stored_instance);
        policy["process"] = json!({
            "pid":std::process::id(),
            "start_ticks":crate::installer::current_start_ticks(),
            "run_mode": if once { "once" } else { "continuous" },
            "authority_epoch":authority_epoch,
            "runtime_instance":runtime_instance,
            "account_generation":account_generation,
            "invocation_id":std::env::var("INVOCATION_ID").ok().filter(|id|
                id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        });
        policy["update_background"] = crate::update::advisory::background_policy();
        if let Some(delivery) = origin_delivery {
            policy["origin_delivery"] = serde_json::to_value(delivery)?;
        }
        if let Some(windows) = origin_delivery_windows {
            policy["origin_delivery_windows"] = serde_json::to_value(windows)?;
        }
        if let Some(activity) = request_activity {
            policy["request_activity"] = serde_json::to_value(activity)?;
        }
        if let Some(schedule) = read_schedule.filter(|s| s.validate()) {
            policy["read_schedule"] = serde_json::to_value(schedule)?;
        }
        let mut revisions = serde_json::Map::new();
        for lane in LaneId::ALL {
            revisions.insert(
                lane.as_str().into(),
                Value::String(config.lane_revision(lane)?),
            );
        }
        policy["lane_revisions"] = Value::Object(revisions);
        tx.execute("INSERT INTO runtime_policy VALUES (1,?1) ON CONFLICT(singleton) DO UPDATE SET policy=excluded.policy",
            [serde_json::to_string(&policy)?])?;
        tx.execute(
            "INSERT INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at,runtime_instance,controller_stopped)
             VALUES (1,?1,?2,?3,?4,?5,0) ON CONFLICT(singleton) DO UPDATE SET
            effective_revision=excluded.effective_revision,reload_blocked=excluded.reload_blocked,
            capabilities=excluded.capabilities,observed_at=excluded.observed_at,
            runtime_instance=COALESCE(excluded.runtime_instance,runtime_state.runtime_instance),
            controller_stopped=0",
            params![
                config.revision()?,
                reload_blocked,
                serde_json::to_string(&config.capabilities)?,
                now(),
                instance
            ],
        )?;
        tx.execute(
            "INSERT INTO events(at,code) SELECT ?1,'controller_running'
             WHERE COALESCE((SELECT code FROM events WHERE code IN
             ('controller_running','runtime_stopped') ORDER BY id DESC LIMIT 1),'') != 'controller_running'",
            [now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn heartbeat(&self) -> Result<()> {
        self.heartbeat_with_origin_delivery(None, None)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn heartbeat_with_origin_delivery(
        &self,
        origin_delivery: Option<&crate::net::origins::OriginDeliverySnapshot>,
        origin_delivery_windows: Option<&crate::net::origins::OriginDeliveryWindowsSnapshot>,
    ) -> Result<()> {
        self.heartbeat_with_diagnostics(origin_delivery, origin_delivery_windows, None, None)
    }

    pub(crate) fn heartbeat_with_diagnostics(
        &self,
        origin_delivery: Option<&crate::net::origins::OriginDeliverySnapshot>,
        origin_delivery_windows: Option<&crate::net::origins::OriginDeliveryWindowsSnapshot>,
        request_activity: Option<&crate::net::traffic::RequestActivitySnapshot>,
        read_schedule: Option<Option<&ReadScheduleSnapshot>>,
    ) -> Result<()> {
        self.continuity()?;
        if origin_delivery.is_none()
            && origin_delivery_windows.is_none()
            && request_activity.is_none()
            && read_schedule.is_none()
        {
            self.db.execute(
                "UPDATE runtime_state SET observed_at=?1 WHERE singleton=1 AND observed_at<?1",
                [now()],
            )?;
            return Ok(());
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE runtime_state SET observed_at=?1 WHERE singleton=1 AND observed_at<?1",
            [now()],
        )?;
        if let Some(raw_policy) = tx
            .query_row(
                "SELECT policy FROM runtime_policy WHERE singleton=1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            && let Ok(mut policy) = serde_json::from_str::<Value>(&raw_policy)
            && let Some(obj) = policy.as_object_mut()
        {
            if let Some(delivery) = origin_delivery {
                obj.insert("origin_delivery".into(), serde_json::to_value(delivery)?);
            }
            if let Some(windows) = origin_delivery_windows {
                obj.insert(
                    "origin_delivery_windows".into(),
                    serde_json::to_value(windows)?,
                );
            }
            if let Some(activity) = request_activity {
                obj.insert("request_activity".into(), serde_json::to_value(activity)?);
            }
            if let Some(schedule_opt) = read_schedule {
                match schedule_opt.filter(|s| s.validate()) {
                    Some(schedule) => {
                        obj.insert("read_schedule".into(), serde_json::to_value(schedule)?);
                    }
                    None => {
                        obj.remove("read_schedule");
                    }
                }
            }
            tx.execute(
                "UPDATE runtime_policy SET policy=?1 WHERE singleton=1",
                [serde_json::to_string(&policy)?],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Out-of-band update of ONLY the disposable `runtime_policy.read_schedule` sibling (C6).
    /// Strictly leaves `origin_delivery`, `origin_delivery_windows`, `request_activity`, and
    /// `runtime_state.observed_at` untouched, and refuses writes on instance/epoch/generation
    /// mismatch or when the controller is stopped.
    pub(crate) fn update_read_schedule_only(
        &self,
        instance: &str,
        authority_epoch: u64,
        control_generation: i64,
        read_schedule: Option<&ReadScheduleSnapshot>,
    ) -> Result<bool> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let Some((stopped, stored_instance, stored_epoch, stored_generation)): Option<(
            bool,
            Option<String>,
            Option<u64>,
            i64,
        )> = tx
            .query_row(
                "SELECT COALESCE(r.controller_stopped,0),
                        r.runtime_instance,
                        (SELECT authority_epoch FROM runtime_authority WHERE singleton=1),
                        c.generation
                 FROM runtime_state r, control c
                 WHERE r.singleton=1 AND c.singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
        else {
            return Ok(false);
        };
        if stopped
            || stored_instance.as_deref() != Some(instance)
            || stored_epoch != Some(authority_epoch)
            || stored_generation != control_generation
        {
            return Ok(false);
        }
        let Some(raw_policy) = tx
            .query_row(
                "SELECT policy FROM runtime_policy WHERE singleton=1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        else {
            return Ok(false);
        };
        let Ok(mut policy) = serde_json::from_str::<Value>(&raw_policy) else {
            return Ok(false);
        };
        let Some(obj) = policy.as_object_mut() else {
            return Ok(false);
        };
        let next_value = read_schedule
            .filter(|sched| sched.validate())
            .map(serde_json::to_value)
            .transpose()?;
        let changed = obj.get("read_schedule") != next_value.as_ref();
        if !changed {
            return Ok(true);
        }
        match next_value {
            Some(value) => {
                obj.insert("read_schedule".into(), value);
            }
            None => {
                obj.remove("read_schedule");
            }
        }
        tx.execute(
            "UPDATE runtime_policy SET policy=?1 WHERE singleton=1",
            [serde_json::to_string(&policy)?],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Persist the completed read, identity evidence and retry floor together.
    /// A failed write must never leave a durable rejection paired with old identity.
    pub(crate) fn complete_identity_read(
        &self,
        status: Option<u16>,
        category: Option<&str>,
        outcome: HostedIdentityOutcome,
        retry: (u64, u64, u64),
    ) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.read_finished(&ReadKey::Identity, status, category)?;
        Self::write_identity_outcome(&tx, outcome)?;
        if outcome == HostedIdentityOutcome::Verified {
            self.reset_read_in(&tx, &ReadKey::Identity)?;
        } else {
            self.fail_read_in(&tx, &ReadKey::Identity, retry.0, retry.1, retry.2)?;
        }
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn record_identity_outcome(&self, outcome: HostedIdentityOutcome) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        Self::write_identity_outcome(&tx, outcome)?;
        tx.commit()?;
        Ok(())
    }

    // Skipped/cancelled reads never call this; only a match clears rejection.
    fn write_identity_outcome(
        tx: &rusqlite::Transaction<'_>,
        outcome: HostedIdentityOutcome,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO hosted_identity_evidence VALUES(1,?1,?2,
                CASE WHEN ?1='verified' THEN ?2 ELSE
                    (SELECT last_success_at FROM read_state WHERE owner='account' AND purpose='identity' AND resource='identity'
                     AND (SELECT hosted_identity_verified FROM health_evidence WHERE singleton=1)=1)
                END,?3,
                CASE WHEN ?1='verified' THEN 0 ELSE
                    COALESCE((SELECT hosted_identity_verified=0 FROM health_evidence WHERE singleton=1),0)
                END)
             ON CONFLICT(singleton) DO UPDATE SET status=excluded.status,
                observed_at=excluded.observed_at,
                last_verified_at=CASE WHEN excluded.status='verified' THEN excluded.observed_at
                    ELSE hosted_identity_evidence.last_verified_at END,
                rejection=CASE WHEN excluded.status='verified' THEN NULL
                    ELSE COALESCE(excluded.rejection,hosted_identity_evidence.rejection) END,
                legacy_failure=CASE WHEN excluded.status='verified' THEN 0
                    ELSE hosted_identity_evidence.legacy_failure END",
            params![outcome.as_str(), now(), outcome.rejection()],
        )?;
        // The legacy column is a migration input only, not a second classifier.
        tx.execute(
            "UPDATE health_evidence SET hosted_identity_verified=NULL WHERE singleton=1",
            [],
        )?;
        Ok(())
    }

    pub(crate) fn identity_refresh_needed(&self) -> Result<bool> {
        Ok(self
            .db
            .query_row(
                "SELECT rejection IS NULL AND status IN
                 ('legacy_unknown','unavailable','invalid_response')
                 FROM hosted_identity_evidence WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(true))
    }

    fn hosted_identity(db: &Connection) -> Result<Value> {
        let has_table = |name: &str| -> Result<bool> {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
                [name],
                |row| row.get(0),
            )?)
        };
        if has_table("hosted_identity_evidence")?
            && let Some(evidence) = db
                .query_row(
                    "SELECT status,observed_at,last_verified_at,rejection,legacy_failure
                 FROM hosted_identity_evidence WHERE singleton=1",
                    [],
                    |row| {
                        Ok(json!({
                            "status":row.get::<_,String>(0)?,
                            "observed_at":row.get::<_,Option<i64>>(1)?,
                            "last_verified_at":row.get::<_,Option<i64>>(2)?,
                            "rejection":row.get::<_,Option<String>>(3)?,
                            "legacy_failure":row.get::<_,bool>(4)?
                        }))
                    },
                )
                .optional()?
        {
            return Ok(evidence);
        }
        let legacy: Option<bool> = if has_table("health_evidence")? {
            db.query_row(
                "SELECT hosted_identity_verified FROM health_evidence WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten()
        } else {
            None
        };
        let last_verified_at: Option<i64> = if legacy == Some(true) && has_table("read_state")? {
            db.query_row(
                    "SELECT last_success_at FROM read_state WHERE owner='account' AND purpose='identity' AND resource='identity'",
                    [],
                    |row| row.get(0),
                )
                .optional()?
                .flatten()
        } else {
            None
        };
        Ok(
            json!({"status":if legacy.is_some() {"legacy_unknown"} else {"unobserved"},
            "observed_at":null,"last_verified_at":last_verified_at,"rejection":null,
            "legacy_failure":legacy == Some(false)}),
        )
    }

    pub(crate) fn safety_observed(&self, id: i64) -> Result<()> {
        self.continuity()?;
        self.db.execute(
            "INSERT INTO operation_evidence(operation_id,safety_observed_at) VALUES (?1,?2)
            ON CONFLICT(operation_id) DO UPDATE SET safety_observed_at=excluded.safety_observed_at",
            params![id, now()],
        )?;
        Ok(())
    }

    fn wait_evidence(&self) -> Result<std::collections::BTreeMap<i64, WaitEvidence>> {
        // Bound work even on legacy databases whose diagnostic pruning lagged.
        // Filtering happens after LIMIT so absent evidence remains unknown.
        let mut statement = self.db.prepare(
            "SELECT operation_id,code,at FROM
             (SELECT id,operation_id,code,at FROM events ORDER BY id DESC LIMIT 2000)
             WHERE operation_id IS NOT NULL AND code IN
             ('generating','answerloop_started','model_result_captured','answerloop_winner_committed','submission_queued','job_pending','dispatch_intent')
             ORDER BY id DESC",
        )?;
        let mut rows = statement.query([])?;
        let mut evidence = std::collections::BTreeMap::<i64, WaitEvidence>::new();
        while let Some(row) = rows.next()? {
            let entry = evidence.entry(row.get(0)?).or_default();
            let code = row.get_ref(1)?.as_str()?;
            let slot = match code {
                "generating" | "answerloop_started" => &mut entry.generating,
                "model_result_captured" | "answerloop_winner_committed" => &mut entry.captured,
                "submission_queued" | "job_pending" => &mut entry.queued,
                _ => &mut entry.dispatch,
            };
            if slot.is_none() {
                *slot = Some(row.get(2)?);
            }
        }
        let mut statement = self.db.prepare("SELECT t.operation_id,t.generation_started_at,t.model_captured_at,t.queued_since,t.dispatch_started_at
            FROM operations o JOIN operation_timing t ON t.operation_id=o.id
            WHERE o.state IN ('loop_active','generating','generated','prepared','dispatching','queued','unknown','included_pending')")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let entry = evidence.entry(row.get(0)?).or_default();
            entry.generating = row.get::<_, Option<i64>>(1)?.or(entry.generating);
            entry.captured = row.get::<_, Option<i64>>(2)?.or(entry.captured);
            entry.queued = row.get::<_, Option<i64>>(3)?.or(entry.queued);
            entry.dispatch = row.get::<_, Option<i64>>(4)?.or(entry.dispatch);
        }
        Ok(evidence)
    }

    pub(crate) fn operation_poll_timing(&self, id: i64) -> Result<(Option<i64>, i64)> {
        let (queued_since, minimum): (Option<i64>, i64) = self.db.query_row(
            "SELECT
             COALESCE((SELECT queued_since FROM operation_timing WHERE operation_id=o.id AND o.state='queued'),
              (SELECT at FROM
              (SELECT id,operation_id,code,at FROM events ORDER BY id DESC LIMIT 2000)
              WHERE operation_id=o.id AND o.state='queued'
              AND code IN ('submission_queued','job_pending') ORDER BY id DESC LIMIT 1)),
             COALESCE((SELECT retry_not_before FROM operation_timing WHERE operation_id=o.id),o.next_at)
             FROM operations o WHERE o.id=?1",
            [id], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let current = now();
        Ok((
            queued_since.filter(|at| *at >= 0 && *at <= current),
            minimum,
        ))
    }

    fn identity_normalization_preview(db: &Connection, revision: &str) -> Result<(Value, Value)> {
        let exists = |name: &str| -> Result<bool> {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
                [name],
                |row| row.get(0),
            )?)
        };
        let legacy: Option<bool> = if exists("health_evidence")? {
            db.query_row(
                "SELECT hosted_identity_verified FROM health_evidence WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten()
        } else {
            None
        };
        let structured = exists("hosted_identity_evidence")?
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM hosted_identity_evidence WHERE singleton=1)",
                [],
                |row| row.get::<_, bool>(0),
            )?;
        let observation = if exists("read_state")? {
            db.query_row(
                "SELECT in_flight,started_at,finished_at,last_http_success_at,last_success_at,
                 last_failure_at,failure_category,status,local_next_at,server_not_before,
                 retained_conservative_floor FROM read_state WHERE owner='account' AND purpose='identity' AND resource='identity'",
                [], |row| Ok(json!({
                    "in_flight":row.get::<_,bool>(0)?, "started_at":row.get::<_,Option<i64>>(1)?,
                    "finished_at":row.get::<_,Option<i64>>(2)?,
                    "last_http_success_at":row.get::<_,Option<i64>>(3)?,
                    "last_success_at":row.get::<_,Option<i64>>(4)?,
                    "last_failure_at":row.get::<_,Option<i64>>(5)?,
                    "failure_category":row.get::<_,Option<String>>(6)?,
                    "status":row.get::<_,Option<i64>>(7)?,
                    "local_next_at":row.get::<_,i64>(8)?,
                    "server_not_before":row.get::<_,i64>(9)?,
                    "retained_conservative_floor":row.get::<_,i64>(10)?
                })),
            ).optional()?.unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let backoff = db
            .query_row(
                "SELECT failures,MAX(local_next_at,server_not_before,retained_conservative_floor)
                 FROM read_state WHERE owner='account' AND purpose='identity' AND resource='identity'",
                [],
                |row| Ok(json!({"failures":row.get::<_,i64>(0)?,"next_at":row.get::<_,i64>(1)?})),
            )
            .optional()?
            .unwrap_or(Value::Null);
        let binding = db.query_row(
            "SELECT a.database_id,a.dispatch_sequence,c.generation,c.paused
             FROM authority a,control c WHERE a.singleton=1 AND c.singleton=1",
            [],
            |row| {
                Ok(json!({"database_id":row.get::<_,String>(0)?,
                "dispatch_sequence":row.get::<_,i64>(1)?,"generation":row.get::<_,i64>(2)?,
                "paused":row.get::<_,bool>(3)?}))
            },
        )?;
        let routing: Option<String> = if exists("routing_profile")? {
            db.query_row(
                "SELECT profile FROM routing_profile WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
        } else {
            None
        };
        let captured = json!({"hosted_identity_verified":legacy,
            "structured_evidence_present":structured,"read_observation":observation,
            "read_backoff":backoff,"binding":binding,
            "routing_fingerprint":routing.map(digest)
                .unwrap_or_else(|| crate::endpoints::LEGACY_API_FINGERPRINT.to_owned())});
        let eligible = legacy == Some(false) && !structured;
        let token = eligible.then(|| {
            digest(
                json!({"contract":"legacy_identity_normalization_v1",
            "config_revision":revision,"captured":captured})
                .to_string(),
            )
        });
        Ok((
            json!({"kind":"identity","classification":"legacy_identity_evidence_normalization",
            "eligible":eligible,"reason":if eligible {"eligible"} else {"not_legacy_identity_failure"},
            "target_status":"legacy_unknown","legacy_failure":true,
            "preview_token":token,"config_revision":revision,
            "dry_run":true,"resolved":false,"applied":false,"already_resolved":false,
            "network_requests_reset":false,"historical_payload_retried":false,
            "evidence_limit":"Local normalization of an ambiguous legacy failure. Its cause is unknown; this is neither credential repair nor identity verification."}),
            captured,
        ))
    }

    fn normalize_legacy_identity(&mut self, revision: &str, token: &str) -> Result<Value> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut preview, captured) = Self::identity_normalization_preview(&tx, revision)?;
        let previous_audit: Option<String> = tx
            .query_row(
                "SELECT audit FROM identity_normalizations WHERE preview_token=?1",
                [token],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(audit) = previous_audit {
            let audit: Value = serde_json::from_str(&audit)?;
            if captured["hosted_identity_verified"].is_null()
                && Self::hosted_identity(&tx)? == audit["normalized_evidence"]
            {
                preview["dry_run"] = json!(false);
                preview["resolved"] = json!(true);
                preview["already_resolved"] = json!(true);
                preview["reason"] = json!("already_resolved");
                tx.commit()?;
                return Ok(preview);
            }
        }
        if preview["eligible"] != true || preview["preview_token"].as_str() != Some(token) {
            return Err(RefusalRecoveryError("identity_evidence_changed").into());
        }
        let normalized = json!({"status":"legacy_unknown","observed_at":null,
            "last_verified_at":null,"rejection":null,"legacy_failure":true});
        let audit = json!({"source":"doctor_legacy_identity_normalization",
            "contract":"legacy_identity_normalization_v1","at":now(),
            "preview_token":token,"config_revision":revision,
            "classification":preview["classification"],"previous_evidence":captured,
            "normalized_evidence":normalized,"evidence_limit":preview["evidence_limit"]});
        tx.execute(
            "INSERT INTO identity_normalizations(preview_token,audit) VALUES(?1,?2)",
            params![token, serde_json::to_string(&audit)?],
        )?;
        tx.execute(
            "INSERT INTO hosted_identity_evidence VALUES(1,'legacy_unknown',NULL,NULL,NULL,1)",
            [],
        )?;
        let changed = tx.execute(
            "UPDATE health_evidence SET hosted_identity_verified=NULL
             WHERE singleton=1 AND hosted_identity_verified=0",
            [],
        )?;
        if changed != 1 {
            return Err(RefusalRecoveryError("identity_evidence_changed").into());
        }
        tx.execute(
            "INSERT INTO events(at,code) VALUES(?1,'legacy_identity_evidence_normalized')",
            [now()],
        )?;
        tx.commit()?;
        preview["eligible"] = json!(false);
        preview["reason"] = json!("legacy_identity_evidence_normalized");
        preview["dry_run"] = json!(false);
        preview["resolved"] = json!(true);
        preview["applied"] = json!(true);
        Ok(preview)
    }

    fn refusal_candidates(db: &Connection, revision: &str) -> Result<(Vec<Value>, Vec<Value>)> {
        let mut statement =
            db.prepare("SELECT id FROM operations WHERE state='unknown' ORDER BY id")?;
        let mut rows = statement.query([])?;
        let mut eligible = Vec::new();
        let mut ineligible = Vec::new();
        while let Some(row) = rows.next()? {
            let (preview, _) = Self::refusal_preview(db, row.get(0)?, revision)?;
            if preview["eligible"] == true {
                eligible.push(preview);
            } else {
                ineligible.push(preview);
            }
        }
        Ok((eligible, ineligible))
    }

    fn refusal_preview(db: &Connection, id: i64, revision: &str) -> Result<(Value, Option<Value>)> {
        let row = db
            .query_row(
                "SELECT o.kind,o.state,o.job_id IS NOT NULL,o.txid IS NOT NULL,
                e.evidence,e.resolution,
                EXISTS(SELECT 1 FROM operation_candidates WHERE operation_id=o.id),
                EXISTS(SELECT 1 FROM operation_links WHERE operation_id=o.id OR retry_of=o.id),
                EXISTS(SELECT 1 FROM events WHERE operation_id=o.id AND code IN
                    ('submission_queued','job_pending','job_binding_mismatch',
                     'transaction_included_unconfirmed','processed_submission_rejected',
                     'queued_job_expired','unbound_job_expiry','mine_completed',
                     'receipt_included','receipt_rejected','checkpoint_coverage_reported')),
                o.request,o.result,o.payload,o.work_key,o.next_at,o.generation,o.revision,
                o.created_at,o.updated_at,e.dispatch_sequence,e.observed_at,
                (SELECT retry_not_before FROM operation_timing WHERE operation_id=o.id)
             FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, bool>(7)?,
                        r.get::<_, bool>(8)?,
                        json!({
                            "request":r.get::<_,String>(9)?,
                            "result":r.get::<_,Option<String>>(10)?,
                            "payload":r.get::<_,Option<String>>(11)?,
                            "work_key":r.get::<_,String>(12)?,
                            "next_at":r.get::<_,i64>(13)?,
                            "generation":r.get::<_,i64>(14)?,
                            "revision":r.get::<_,String>(15)?,
                            "created_at":r.get::<_,i64>(16)?,
                            "updated_at":r.get::<_,i64>(17)?,
                            "dispatch_sequence":r.get::<_,Option<i64>>(18)?,
                            "observed_at":r.get::<_,Option<i64>>(19)?,
                            "retry_not_before":r.get::<_,Option<i64>>(20)?
                        }),
                    ))
                },
            )
            .optional()?
            .context(MissingRefusalOperation)?;
        let (
            kind,
            state,
            job,
            transaction,
            evidence,
            resolution,
            candidates,
            linked,
            accepted,
            captured,
        ) = row;
        let evidence_value = evidence
            .as_deref()
            .and_then(|text| serde_json::from_str::<Value>(text).ok());
        let diagnostic = evidence_value.as_ref().and_then(|value| {
            serde_json::from_value::<crate::protocol::DiagnosticEvidence>(value.clone()).ok()
        });
        let classification = diagnostic.as_ref().and_then(|e| {
            if e.stage != crate::protocol::ResponseSource::Submit
                || e.route.as_str() != kind
                || e.shape != "object"
                || !matches!(
                    e.reason.as_str(),
                    "route_result_unknown" | "proven_not_accepted"
                )
            {
                return None;
            }
            match (e.status, e.error_category.as_deref()) {
                (
                    Some(429),
                    Some(
                        "rate_limited"
                        | "accept_queue_full"
                        | "grade_queue_full"
                        | "answer_global_ceiling",
                    ),
                ) => Some(if e.reason == "proven_not_accepted" {
                    "submit_429_pre_enqueue"
                } else {
                    "legacy_429_policy_refusal"
                }),
                // Old endpoint_halted also represented broad paused/halted flags
                // and prefix matches. Only the exact middleware category is proof.
                (Some(503), Some("halt_middleware"))
                    if e.route != LaneId::Mine && e.reason == "proven_not_accepted" =>
                {
                    Some("submit_503_halt_middleware")
                }
                _ => None,
            }
        });
        let evidence_limit = match classification {
            Some("legacy_429_policy_refusal") => {
                "Applies the developer's all-429 pre-enqueue refusal contract to retained legacy classification. The original response body was not retained; hidden body contradictions cannot be ruled out. No new network verification."
            }
            Some(_) => {
                "Retained positive submit-refusal classification; original response body not retained and no new network verification."
            }
            None => {
                "Retained evidence does not establish an eligible refusal. Generic or legacy endpoint_halted 503 is insufficient; exact halt503 also requires a positive proven_not_accepted classification."
            }
        };
        // Unknown diagnostic fields may carry newer contradictory evidence. Do
        // not silently discard them when interpreting an older retained record.
        let known_fields = evidence_value
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|fields| {
                fields.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "stage"
                            | "route"
                            | "status"
                            | "reason"
                            | "retry_after_seconds"
                            | "shape"
                            | "error_category"
                    )
                })
            });
        let audit: Option<Value> = resolution
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok());
        // Retirement removes this row from uncertainty accounting. Never make
        // an unexpired server (or legacy conservative) floor inert that way.
        let retained_floor = captured["retry_not_before"]
            .as_i64()
            .or_else(|| captured["next_at"].as_i64())
            .unwrap_or(i64::MAX);
        // Older writers could commit diagnostics before their timing update.
        let diagnostic_floor = evidence_value
            .as_ref()
            .map(|evidence| Self::captured_retry_floor(evidence, captured["observed_at"].as_i64()))
            .unwrap_or(0);
        let retry_not_before = retained_floor.max(diagnostic_floor);
        let reason = if state != "unknown" {
            "not_unknown"
        } else if retry_not_before > now() {
            "retry_after_pending"
        } else if job || transaction || candidates || linked || accepted {
            "acceptance_or_linkage_evidence"
        } else if resolution.is_some() {
            "existing_resolution"
        } else if classification.is_none() || !known_fields {
            "retained_refusal_not_proven"
        } else {
            "eligible"
        };
        let eligible = reason == "eligible";
        let (database_id, dispatch_sequence, generation, paused): (String, i64, i64, bool) = db.query_row(
            "SELECT a.database_id,a.dispatch_sequence,c.generation,c.paused FROM authority a,control c
             WHERE a.singleton=1 AND c.singleton=1", [],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
        )?;
        let token =
            eligible.then(|| {
                digest(json!({
            "contract":"retained_refusal_v2","database_id":database_id,
            "dispatch_sequence":dispatch_sequence,"generation":generation,"paused":paused,
            "config_revision":revision,"operation_id":id,"kind":kind,"state":state,
            "evidence":evidence,"captured":captured,
            "classification":classification,"evidence_limit":evidence_limit
        }).to_string())
            });
        Ok((
            json!({
                "operation_id":id,"kind":kind,"state":state,"eligible":eligible,
                "reason":reason,"classification":classification,"target_state":"refused",
                "preview_token":token,"config_revision":revision,"generation":generation,
                "retry_not_before":retry_not_before,
                "dry_run":true,"resolved":false,"applied":false,"already_resolved":false,
                "network_requests_reset":false,"historical_payload_retried":false,
                "evidence_limit":evidence_limit,
            }),
            audit,
        ))
    }

    fn resolve_refusal(&mut self, id: i64, revision: &str, token: &str) -> Result<Value> {
        self.resolve_refusal_with_guard(id, revision, token, None)
    }

    fn resolve_refusal_with_guard(
        &mut self,
        id: i64,
        revision: &str,
        token: &str,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Value> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut preview, audit) = Self::refusal_preview(&tx, id, revision)?;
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
            tx.commit()?;
            return Ok(preview);
        }
        if preview["eligible"] != true {
            return Err(RefusalRecoveryError("refusal_recovery_ineligible").into());
        }
        if preview["preview_token"].as_str() != Some(token) {
            return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
        }
        if let Some(g) = guard {
            g.cancel_before_effect()?;
        }
        let at = now();
        let resolution = json!({
            "source":"operator_retained_refusal","contract":"retained_refusal_v2",
            "state":"refused","previous_state":"unknown","at":at,
            "authorization":"explicit_preview_token","preview_token":token,
            "config_revision":revision,"generation":preview["generation"],
            "classification":preview["classification"],
            "evidence_limit":preview["evidence_limit"],
            "network_requests_reset":false,"historical_payload_retried":false,
        });
        let changed = tx.execute(
            "UPDATE operation_evidence SET resolution=?1 WHERE operation_id=?2 AND resolution IS NULL",
            params![serde_json::to_string(&resolution)?, id],
        )?;
        if changed != 1 {
            return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
        }
        let changed = tx.execute(
            "UPDATE operations SET state='refused',updated_at=?1 WHERE id=?2 AND state='unknown'
             AND job_id IS NULL AND txid IS NULL",
            params![at, id],
        )?;
        if changed != 1 {
            return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
        }
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES(?1,'historical_refusal_retired',?2,?3)",
            params![at,preview["kind"].as_str(),id],
        )?;
        tx.commit()?;
        preview["state"] = json!("refused");
        preview["eligible"] = json!(false);
        preview["reason"] = json!("historical_refusal_retired");
        preview["dry_run"] = json!(false);
        preview["resolved"] = json!(true);
        preview["applied"] = json!(true);
        Ok(preview)
    }
}

pub(super) struct InitObservation {
    pub(super) init: crate::decision::lifecycle::Init,
    pub(super) stopped: bool,
    pub(super) authority: bool,
    pub(super) no_seal: bool,
    pub(super) exact_destination: bool,
    pub(super) absent_binding: bool,
    pub(super) empty_marker: bool,
    pub(super) absent_final: bool,
}

impl Store {
    pub(super) fn evaluate_initialize_step(
        obs: InitObservation,
    ) -> crate::decision::lifecycle::Step {
        let state = crate::decision::lifecycle::State {
            phase: crate::decision::lifecycle::Phase::None,
            selected: crate::decision::lifecycle::Selection::Same,
            conversion: crate::decision::lifecycle::Conversion::Compatible,
            shift: crate::decision::lifecycle::Shift::Exact,
            init: obs.init,
            cancelled: false,
            pause_pending: false,
            decision: false,
        };
        let evidence = crate::decision::lifecycle::Evidence {
            lease: false,
            nonce: false,
            pins: false,
            compatible: true,
            authority: obs.authority,
            approved: false,
            stopped: obs.stopped,
            inputs: true,
            definitions: false,
            loaded: false,
            ready: false,
            owned_pause: false,
            source_unchanged: false,
            no_seal: obs.no_seal,
            exact_destination: obs.exact_destination,
            shift_proven: false,
            explicit_resume: false,
            absent_binding: obs.absent_binding,
            empty_marker: obs.empty_marker,
            absent_final: obs.absent_final,
            active_intent_current: false,
        };
        crate::decision::lifecycle::initialize(state, &evidence)
    }
}

pub fn set_paused_with_guard(
    config: &Config,
    paused: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<()> {
    if !paused {
        config.validate()?;
        if config.network.address.is_empty()
            || config.network.credential_file.as_os_str().is_empty()
        {
            bail!("resume requires a configured account and credential file");
        }
    }
    let gate = AccountAdmissionGuard::for_control(config)?;
    let mut store = AccountLock::control_store_with_guard(config, &gate, guard.as_deref_mut())?;
    store.set_paused_with_guard(paused, &gate, guard)
}

#[cfg(test)]
mod tests;
