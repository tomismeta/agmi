use super::*;
use crate::decision::reconciliation::{Decay, Observation, Response, Streak};
use crate::endpoints::Endpoint;
use crate::protocol::{
    BOUND_JOB_EXPIRY_CONFLICT, RestrictionBasis, RestrictionEvidence, RestrictionScope,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadPhase {
    Job,
    Receipt,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DiscoverySource {
    Challenge,
    Assignments,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ReadKey {
    Identity,
    Discovery {
        lane: LaneId,
        source: DiscoverySource,
    },
    Assignment {
        assignment_id: String,
    },
    Operation {
        operation_id: i64,
        binding_revision: i64,
        phase: ReadPhase,
    },
}

/// Captured request authority and timing used to fence a lane observation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LaneObservationStamp {
    pub(crate) authority_epoch: u64,
    pub(crate) generation: i64,
    pub(crate) request_sequence: u64,
    pub(crate) started_at: i64,
    pub(crate) completed_at: i64,
}

pub(crate) struct LaneObservation<'a> {
    pub(crate) epoch: u64,
    pub(crate) answered: bool,
    pub(crate) fingerprint: &'a str,
    pub(crate) challenge: &'a Value,
}

pub(super) fn effect_endpoint(kind: LaneId) -> Endpoint {
    match kind {
        LaneId::Answer => Endpoint::Answer,
        LaneId::Judge => Endpoint::Grade,
        LaneId::Mine => Endpoint::Mine,
    }
}
fn endpoint_name(endpoint: Endpoint) -> Result<String> {
    serde_json::to_value(endpoint)?
        .as_str()
        .map(str::to_owned)
        .context("invalid endpoint name")
}
fn resource_target(endpoint: Endpoint, resource: &str) -> Result<String> {
    Ok(format!("{}:{resource}", endpoint_name(endpoint)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReconciliationService {
    Recent,
    Fair,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryHeadOffer {
    /// Exact next claimable candidate `(due_at, blocking)` under normal (`!blocking_only`) dispatch.
    pub(crate) normal: (i64, bool),
    /// Exact first blocking candidate `due_at` under `blocking_only` outside-cap dispatch.
    pub(crate) blocking: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReconciliationCursorMode {
    /// Full claim selection: persist cursor updates and reset ephemeral state when unblocked.
    Persist,
    /// Arbitration peek: zero cursor writes when any eligible candidate exists; persist only
    /// empty-page traversal progress when an entire bounded 64-row page had zero matches.
    PeekAdvanceEmpty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReconciliationCandidate {
    pub(crate) id: i64,
    pub(crate) service: ReconciliationService,
    pub(crate) due_at: i64,
    pub(crate) blocking: bool,
}

pub(crate) struct ChallengeBatchCandidate<'a> {
    pub(crate) lane: LaneId,
    /// `Some(base_deadline)` for ordinary challenge discovery; `None` for targeted preflight.
    pub(crate) ordinary_base_deadline: Option<i64>,
    pub(crate) ordinary_failure_jitter: u64,
    /// True for continuous controller runs; false for explicit `--once` runs so manual
    /// ordinary discovery enforces mandatory floors without the supplemental failure overlay.
    pub(crate) allow_ordinary_failure_overlay: bool,
    pub(crate) expected_stamp: &'a crate::store::AdmissionStampSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdmittedChallenge {
    pub(crate) lane: LaneId,
    pub(crate) ordinary_base_deadline: Option<i64>,
    pub(crate) pre_failures: u32,
}

/// Runtime-only capacity bound for successful historical open-receipt witnesses (Section 7.1).
pub(crate) const MAX_HISTORICAL_RECEIPT_WITNESSES: usize = 256;
pub(crate) const READ_SCHEDULE_SCHEMA: u32 = 1;
pub(crate) const MAX_READ_SCHEDULE_BYTES: usize = 4 * 1024;
pub(crate) const SCHEDULED_IDLE_CHALLENGE_OBJECTIVE_SECONDS: u64 = 210;
pub(crate) const SCHEDULED_IDLE_JUDGE_OBJECTIVE_SECONDS: u64 = 105;

/// Disposable runtime diagnostic row inside `runtime_policy.read_schedule` (Section 8.3).
/// Never admission, freshness, or retry authority; stripped from public `effective_runtime.policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadScheduleLane {
    pub lane: String,
    pub control_revision: i64,
    pub config_revision: String,
    #[serde(default)]
    pub source_seq: Option<u64>,
    pub source_at: i64,
    pub evidence_until: i64,
    pub ordinary_at: i64,
    #[serde(default)]
    pub wake_at: Option<i64>,
    pub reason: String,
    #[serde(default)]
    pub paired: bool,
    pub historical_count: u16,
    #[serde(default)]
    pub earliest_historical_recheck_at: Option<i64>,
}

/// Optional disposable `runtime_policy.read_schedule` root sibling (`<= 4 KiB`, Section 8.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadScheduleSnapshot {
    pub schema: u32,
    pub sampled_at: i64,
    pub lanes: Vec<ReadScheduleLane>,
}

/// Qualified public projection view for a single lane's schedule entry (Section 8.3 / R1-07).
/// Proof-bearing grants carry `wake_at = Some(...)` (`scheduled_idle`); historical-only
/// ordinary summaries carry `wake_at = None` (`ordinary`) for `reads` without promoting
/// `status`/`health` to `scheduled_idle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QualifiedReadScheduleLane {
    pub lane: String,
    pub reason: String,
    pub wake_at: Option<i64>,
    pub evidence_until: Option<i64>,
    pub evidence_expired: bool,
    pub ordinary_at: i64,
    pub next_ordinary_at: Option<i64>,
    pub paired: bool,
    pub historical_count: u16,
    pub earliest_historical_recheck_at: Option<i64>,
}

impl QualifiedReadScheduleLane {
    pub(crate) fn status_view(&self) -> Option<Value> {
        let wake_at = self.wake_at?;
        let evidence_until = self.evidence_until?;
        Some(json!({
            "state": "scheduled_idle",
            "reason": self.reason,
            "wake_at": wake_at,
            "evidence_until": evidence_until,
            "evidence_expired": self.evidence_expired,
            "no_dispatch_authority": true,
        }))
    }

    pub(crate) fn reads_view(&self) -> Value {
        let mut obj =
            if let (Some(wake_at), Some(evidence_until)) = (self.wake_at, self.evidence_until) {
                json!({
                    "lane": self.lane,
                    "state": "scheduled_idle",
                    "reason": self.reason,
                    "wake_at": wake_at,
                    "evidence_until": evidence_until,
                    "evidence_expired": self.evidence_expired,
                    "ordinary_at": self.ordinary_at,
                    "paired": self.paired,
                    "historical_count": self.historical_count,
                    "no_dispatch_authority": true,
                })
            } else {
                json!({
                    "lane": self.lane,
                    "state": "ordinary",
                    "reason": self.reason,
                    "ordinary_at": self.ordinary_at,
                    "paired": false,
                    "historical_count": self.historical_count,
                    "no_dispatch_authority": true,
                })
            };
        if let Some(next) = self.next_ordinary_at {
            obj["next_ordinary_at"] = json!(next);
        }
        if let Some(ts) = self.earliest_historical_recheck_at {
            obj["earliest_historical_recheck_at"] = json!(ts);
        }
        obj
    }
}

pub(crate) fn valid_lowerhex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ReadScheduleSnapshot {
    pub(crate) fn objective_seconds_for(kind: LaneId) -> u64 {
        match kind {
            LaneId::Answer | LaneId::Mine => SCHEDULED_IDLE_CHALLENGE_OBJECTIVE_SECONDS,
            LaneId::Judge => SCHEDULED_IDLE_JUDGE_OBJECTIVE_SECONDS,
        }
    }

    pub(crate) fn validate(&self) -> bool {
        if self.schema != READ_SCHEDULE_SCHEMA
            || self.sampled_at < 0
            || self.lanes.is_empty()
            || self.lanes.len() > 3
        {
            return false;
        }
        let mut prev_lane: Option<&str> = None;
        let mut answer_paired: Option<&ReadScheduleLane> = None;
        let mut mine_paired: Option<&ReadScheduleLane> = None;
        for row in &self.lanes {
            let Some(kind) = LaneId::parse(&row.lane) else {
                return false;
            };
            if prev_lane.is_some_and(|prev| prev >= row.lane.as_str()) {
                return false;
            }
            prev_lane = Some(row.lane.as_str());
            if row.control_revision < 0
                || !valid_lowerhex_64(&row.config_revision)
                || row.ordinary_at < 0
                || row.earliest_historical_recheck_at.is_some_and(|ts| ts < 0)
            {
                return false;
            }
            match row.reason.as_str() {
                "settled" | "empty" => {
                    let Some(wake_at) = row.wake_at else {
                        return false;
                    };
                    // M7: `source_seq` is mandatory (non-null, >0) for proof-bearing challenge
                    // grants (`Answer`/`Mine`); Judge uses stamped assessment (`source_seq: None`).
                    let seq_ok = match kind {
                        LaneId::Answer | LaneId::Mine => {
                            row.reason == "settled" && row.source_seq.is_some_and(|s| s > 0)
                        }
                        LaneId::Judge => row.reason == "empty" && row.source_seq.is_none(),
                    };
                    if !seq_ok
                        || row.source_at < 0
                        || row.evidence_until < row.source_at
                        || wake_at <= row.source_at
                        || wake_at <= row.ordinary_at
                    {
                        return false;
                    }
                }
                "ordinary" | "ordinary_retry" | "pressure" => {
                    // Non-proof entries carry null `source_seq`, zero source/expiry, and no wake_at.
                    if row.source_seq.is_some()
                        || row.source_at != 0
                        || row.evidence_until != 0
                        || row.wake_at.is_some()
                        || row.paired
                    {
                        return false;
                    }
                }
                _ => return false,
            }
            if row.paired {
                match kind {
                    LaneId::Answer => answer_paired = Some(row),
                    LaneId::Mine => mine_paired = Some(row),
                    LaneId::Judge => return false,
                }
            }
        }
        match (answer_paired, mine_paired) {
            (None, None) => {}
            (Some(a), Some(m))
                if a.source_at == m.source_at
                    && a.evidence_until == m.evidence_until
                    && a.wake_at == m.wake_at => {}
            _ => return false,
        }
        crate::net::traffic::json_serialized_len(self)
            .is_some_and(|len| len <= MAX_READ_SCHEDULE_BYTES)
    }
}

/// Exact per-authority composite identity for a verified open-receipt witness.
/// Never persisted or exposed in public diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HistoricalReceiptWitnessKey {
    pub(crate) operation_id: i64,
    pub(crate) binding_revision: i64,
    pub(crate) txid: String,
    pub(crate) authority_epoch: u64,
    pub(crate) control_generation: i64,
    pub(crate) lane_revision: String,
}

/// Committed read-row timestamps captured strictly after `Receipt::Included` settles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalReceiptTimestamps {
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
    pub(crate) now_at: i64,
}

/// Committed post-transition receipt read evidence read back from SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommittedReceiptReadEvidence {
    pub(crate) authority_epoch: u64,
    pub(crate) control_generation: i64,
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalReceiptWitness {
    pub(crate) key: HistoricalReceiptWitnessKey,
    pub(crate) lane: LaneId,
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
    pub(crate) request_sequence: u64,
    pub(crate) repeats: u8,
    pub(crate) verified_due_at: Option<i64>,
}

/// Bounded runtime-only ring of verified open-receipt witnesses per authority (Section 7.1).
/// Deterministic oldest-completion then smallest-ID eviction; zero growth from failures.
#[derive(Default, Debug)]
pub(crate) struct HistoricalReceiptWitnessRing {
    entries: std::collections::BTreeMap<i64, HistoricalReceiptWitness>,
    /// Private in-flight carryover retained only for an exact subsequent automatic open receipt.
    in_flight_prior: std::collections::BTreeMap<(i64, i64, u64), (HistoricalReceiptWitnessKey, u8)>,
}

impl HistoricalReceiptWitnessRing {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn get(&self, operation_id: i64) -> Option<&HistoricalReceiptWitness> {
        self.entries.get(&operation_id)
    }

    /// Clear all witnesses and in-flight priors (authority/credential/origin change or clock anomaly).
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.in_flight_prior.clear();
    }

    /// Invalidate all witnesses belonging to `lane` (config/schedule/mode reload).
    pub(crate) fn invalidate_lane(&mut self, lane: LaneId) {
        self.entries.retain(|_, w| w.lane != lane);
        self.in_flight_prior
            .retain(|(op_id, _, _), _| self.entries.contains_key(op_id));
    }

    /// Remove any active witness and in-flight prior for `operation_id` (manual touch, promotion,
    /// terminal transition, rebind, or invalidation).
    pub(crate) fn invalidate_operation(&mut self, operation_id: i64) {
        self.entries.remove(&operation_id);
        self.in_flight_prior
            .retain(|(op_id, _, _), _| *op_id != operation_id);
    }

    /// Called when a reconciliation read starts for `(operation_id, binding_revision, sequence)`.
    /// Always removes any active witness immediately; for automatic flights retains prior `repeats`
    /// privately only for that exact flight's subsequent open completion.
    pub(crate) fn record_in_flight_start(
        &mut self,
        operation_id: i64,
        binding_revision: i64,
        request_sequence: u64,
        automatic: bool,
    ) {
        let prev = self.entries.remove(&operation_id);
        if !automatic {
            self.in_flight_prior
                .retain(|(op_id, _, _), _| *op_id != operation_id);
            return;
        }
        if let Some(witness) = prev
            && witness.key.binding_revision == binding_revision
        {
            if self.in_flight_prior.len() >= MAX_HISTORICAL_RECEIPT_WITNESSES
                && let Some(oldest_key) = self.in_flight_prior.keys().next().cloned()
            {
                self.in_flight_prior.remove(&oldest_key);
            }
            self.in_flight_prior.insert(
                (operation_id, binding_revision, request_sequence),
                (witness.key, witness.repeats),
            );
        }
    }

    /// Called when an in-flight read finishes with anything other than a verified open receipt
    /// (transport failure, cancel, unresolved, final, rejected, non-200, late/superseded, or job).
    pub(crate) fn finish_non_open(
        &mut self,
        operation_id: i64,
        binding_revision: i64,
        request_sequence: u64,
    ) {
        self.entries.remove(&operation_id);
        self.in_flight_prior
            .remove(&(operation_id, binding_revision, request_sequence));
    }

    /// Record a newly committed `Receipt::Included` open-receipt witness after full transition and
    /// timestamp verification (`0 <= started <= finished == http_success <= usable <= now`).
    pub(crate) fn record_open_receipt(
        &mut self,
        lane: LaneId,
        key: HistoricalReceiptWitnessKey,
        ts: HistoricalReceiptTimestamps,
        request_sequence: u64,
    ) -> bool {
        let valid_ts = ts.started_at >= 0
            && ts.started_at <= ts.finished_at
            && ts.finished_at == ts.last_http_success_at
            && ts.last_http_success_at <= ts.last_success_at
            && ts.last_success_at <= ts.now_at;
        let prior = self.in_flight_prior.remove(&(
            key.operation_id,
            key.binding_revision,
            request_sequence,
        ));
        if !valid_ts {
            self.invalidate_operation(key.operation_id);
            return false;
        }
        let repeats = match prior {
            Some((prior_key, prior_repeats)) if prior_key == key => {
                prior_repeats.saturating_add(1).max(1)
            }
            _ => 1,
        };
        let op_id = key.operation_id;
        self.entries.remove(&op_id);
        if self.entries.len() >= MAX_HISTORICAL_RECEIPT_WITNESSES
            && let Some((&evict_id, _)) = self
                .entries
                .iter()
                .min_by_key(|(_, w)| (w.finished_at, w.key.operation_id))
        {
            self.entries.remove(&evict_id);
        }
        self.entries.insert(
            op_id,
            HistoricalReceiptWitness {
                key,
                lane,
                started_at: ts.started_at,
                finished_at: ts.finished_at,
                last_http_success_at: ts.last_http_success_at,
                last_success_at: ts.last_success_at,
                request_sequence,
                repeats,
                verified_due_at: None,
            },
        );
        true
    }

    /// Cache the verified elective due deadline computed from a full selection/claim proof.
    pub(crate) fn set_verified_due_at(&mut self, operation_id: i64, due_at: Option<i64>) {
        if let Some(w) = self.entries.get_mut(&operation_id) {
            w.verified_due_at = due_at;
        }
    }

    /// Bounded lane-level summary (`historical_count`, `earliest_historical_recheck_at`)
    /// derived strictly from active witnesses with verified future elective deadlines (Section 7.2/8).
    pub(crate) fn lane_summary(&self, lane: LaneId, now_s: i64) -> (u32, Option<i64>) {
        let mut count = 0u32;
        let mut earliest: Option<i64> = None;
        for w in self.entries.values() {
            if w.lane == lane
                && let Some(due) = w.verified_due_at
                && due > now_s
            {
                count = count.saturating_add(1);
                earliest = Some(earliest.map_or(due, |prev| prev.min(due)));
            }
        }
        (count, earliest)
    }

    /// Fast pre-check before Exit #1: whether `fact` is a confirmed receipt with a live witness.
    fn candidate_for_fact(&self, fact: &inspection::PageFact) -> Option<&HistoricalReceiptWitness> {
        if fact.state != "confirmed" {
            return None;
        }
        let txid = fact.txid.as_deref()?;
        let w = self.entries.get(&fact.id)?;
        (w.key.binding_revision == fact.binding_revision && w.key.txid == txid).then_some(w)
    }

    /// Full strict witness + committed read-row validation (Section 7.1 item 1).
    fn validate_for_fact(
        &self,
        fact: &inspection::PageFact,
        snapshot: &inspection::SnapshotFacts,
        stamp: &AdmissionStampSnapshot,
        at: i64,
    ) -> Option<&HistoricalReceiptWitness> {
        let w = self.candidate_for_fact(fact)?;
        fact.settlement_epoch?;
        if snapshot.authority_epoch != Some(stamp.authority_epoch) {
            return None;
        }
        if w.key.authority_epoch != stamp.authority_epoch
            || w.key.control_generation != stamp.account_generation
            || w.key.lane_revision != stamp.lane_config_revision
        {
            return None;
        }
        let read = fact.read?;
        if read.in_flight || read.status != Some(200) || read.failures != 0 {
            return None;
        }
        let p = fact.provenance.as_ref()?;
        if p.binding_revision != fact.binding_revision
            || p.active_request_sequence.is_some()
            || p.observer_authority_epoch != Some(stamp.authority_epoch)
        {
            return None;
        }
        if read.started_at != Some(w.started_at)
            || read.finished_at != Some(w.finished_at)
            || read.last_http_success_at != Some(w.last_http_success_at)
            || read.usable_at != Some(w.last_success_at)
        {
            return None;
        }
        if w.started_at < 0
            || w.started_at > w.finished_at
            || w.finished_at != w.last_http_success_at
            || w.last_http_success_at > w.last_success_at
            || w.last_success_at > at
        {
            return None;
        }
        Some(w)
    }
}

/// Optional selection metadata returned alongside candidate IDs so the runtime can update
/// lane historical summaries and immediately drop witnesses + ephemeral hints on promotion.
#[derive(Default, Debug)]
pub(crate) struct ReconciliationSelectionMeta {
    pub(crate) promoted_ops: Vec<i64>,
    pub(crate) delayed_historical: Vec<(i64, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DelayedEval {
    Ordinary,
    /// Delayed by Job missing-binding decay (`None`) or historical open-receipt elective tier (`Some(due_at)`).
    Delayed(Option<i64>),
    /// A runtime open-receipt witness existed for this op, failed validation/proof, and promoted to ordinary service.
    Promoted(i64),
}

struct ReconciliationClaim<'a> {
    at: i64,
    service: Option<ReconciliationService>,
    flight: Option<(u64, u64)>,
    allow_closed_settlement: bool,
    /// Explicit continuous-controller automatic flag (N-L1): `false` for manual and `once`,
    /// `true` ONLY for continuous automatic `reconciliation_read_claimed`. Never inferred from `service`.
    automatic: bool,
    witnesses: Option<&'a HistoricalReceiptWitnessRing>,
}

#[derive(Default)]
pub(crate) struct ReconciliationReadCompletion<'a> {
    pub(crate) status: Option<u16>,
    pub(crate) category: Option<&'a str>,
    pub(crate) complete: bool,
    pub(crate) usable: bool,
}

struct DelayedFactContext<'a> {
    config: &'a Config,
    lane: LaneId,
    fact: &'a inspection::PageFact,
    snapshot: &'a inspection::SnapshotFacts,
    at: i64,
    automatic: bool,
    witnesses: Option<&'a HistoricalReceiptWitnessRing>,
}

#[derive(Default)]
pub(crate) struct ReconciliationPass {
    finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]>,
    lanes: [Option<ReconciliationLane>; LaneId::COUNT],
    work_revision: Option<i64>,
    policy: Option<(
        [Mode; LaneId::COUNT],
        [Participation; LaneId::COUNT],
        crate::config::AnswerParticipation,
    )>,
    database_stamp: Option<(u64, i64)>,
    invalidated: bool,
}

#[cfg(test)]
impl ReconciliationPass {
    pub(crate) fn lane_cached(&self, lane: LaneId) -> bool {
        self.lanes[inspection::lane_index(lane)].is_some()
    }

    pub(crate) fn is_invalidated(&self) -> bool {
        self.invalidated
    }
}

#[derive(Default)]
struct SelectionDecayTxState {
    stamps_verified: bool,
    admission_evaluated: bool,
}

struct ReconciliationLane {
    stamp: AdmissionStampSnapshot,
    context: super::projection::RemoteWorkContext,
    source: String,
    totals: Option<UncertaintyAccounting>,
}

const RECONCILIATION_PAGE_SIZE: usize = 64;
fn reconciliation_select_sql() -> String {
    let decay_epoch = sql_strict_solver_epoch_for_kind_expr("request", "kind");
    let settlement_epoch = sql_strict_solver_epoch_expr("request");
    let prov = inspection::SQL_RECONCILIATION_PROVENANCE_EXPR;
    let read_cols = inspection::SQL_PAGE_FACT_READ_COLUMNS;
    let read_join = inspection::SQL_READ_STATE_JOIN;
    format!(
        "WITH page AS MATERIALIZED (
    SELECT id,kind,work_key,state,job_id,txid,next_at,binding_revision,
        {decay_epoch} AS decay_epoch,{settlement_epoch} AS settlement_epoch,created_at,updated_at
    FROM operations INDEXED BY operations_reconciliation
    WHERE kind=?1 AND id<=?3 AND state IN ('queued','unknown','included_pending','confirmed')
    AND (job_id IS NOT NULL OR txid IS NOT NULL) ORDER BY id DESC LIMIT ?7)
    SELECT o.id,COALESCE(o.txid IS NULL AND r.status=404 AND r.failures>=2,0),
        o.next_at<=?2 AND COALESCE(r.in_flight,0)=0
        AND MAX(COALESCE(r.local_next_at,0),COALESCE(r.server_not_before,0),COALESCE(r.retained_conservative_floor,0))<=?2
        AND NOT EXISTS(SELECT 1 FROM request_restrictions rr
            WHERE rr.authority=?4 AND rr.origin IN (?5,?6) AND rr.scope='account_authenticated'
            AND rr.read_class!=0 AND rr.not_before>?2)
        AND NOT EXISTS(SELECT 1 FROM request_restrictions rr
            WHERE rr.authority=?4 AND rr.origin IN (?5,?6) AND rr.scope='resource'
            AND rr.target=CASE WHEN o.txid IS NOT NULL THEN 'receipt:'||o.txid ELSE 'job:'||o.job_id END
            AND rr.read_class!=0 AND rr.not_before>?2),
        o.kind,o.work_key,o.state,o.job_id,o.txid,o.next_at,o.binding_revision,
        o.decay_epoch,o.settlement_epoch,o.created_at,o.updated_at,{prov},{read_cols}
    FROM page o LEFT JOIN operation_evidence e ON e.operation_id=o.id {read_join} ORDER BY o.id DESC"
    )
}

pub(super) fn streak_from_i64(value: i64) -> Result<Streak> {
    match value {
        0 => Ok(Streak::Zero),
        1 => Ok(Streak::One),
        2 => Ok(Streak::Two),
        _ => bail!("invalid stored consecutive_404 count: {value}"),
    }
}

pub(super) fn next_consecutive_404(
    prior: i64,
    complete: bool,
    cancel: bool,
    status: Option<u16>,
    category: Option<&str>,
) -> Result<u8> {
    let before = streak_from_i64(prior)?;
    let response = match status {
        Some(404) if matches!(category, None | Some("not_found")) => Response::Missing404,
        Some(404) => Response::Other404,
        Some(code) if code >= 500 => Response::Server5xx,
        None => Response::Transport,
        Some(_) => Response::Other,
    };
    Ok(
        match crate::decision::reconciliation::streak(
            before,
            Observation {
                response,
                complete,
                cancelled: cancel,
            },
        ) {
            Streak::Zero => 0,
            Streak::One => 1,
            Streak::Two => 2,
        },
    )
}

/// Escalate backoff cap for persistently failing bound job/receipt polls
/// (non-discovery) identically on both live failures and startup rescheduling.
/// Never lowers configured caps and never alters `consecutive_404` / retirement.
pub(super) fn effective_read_backoff_cap(purpose: &str, failures: u32, configured_cap: u64) -> u64 {
    if !matches!(purpose, "job" | "receipt") {
        return configured_cap;
    }
    if failures >= 64 {
        configured_cap.max(14_400)
    } else if failures >= 16 {
        configured_cap.max(3_600)
    } else {
        configured_cap
    }
}

impl Store {
    pub(crate) fn operation_read_key(op: &Operation) -> Option<ReadKey> {
        let phase = if op.txid.is_some() {
            ReadPhase::Receipt
        } else if op.job_id.is_some() {
            ReadPhase::Job
        } else {
            return None;
        };
        Some(ReadKey::Operation {
            operation_id: op.id,
            binding_revision: op.persisted_binding_revision.get(),
            phase,
        })
    }

    pub(super) fn read_parts(
        &self,
        key: &ReadKey,
    ) -> Result<(String, &'static str, String, Option<String>)> {
        Ok(match key {
            ReadKey::Identity => ("account".into(), "identity", "identity".into(), None),
            ReadKey::Discovery { lane, source } => (
                lane.as_str().into(),
                "discovery",
                match source {
                    DiscoverySource::Challenge => "challenge",
                    DiscoverySource::Assignments => "assignments",
                }
                .into(),
                None,
            ),
            ReadKey::Assignment { assignment_id } => (
                "judge".into(),
                "assignment",
                assignment_id.clone(),
                Some(assignment_id.clone()),
            ),
            ReadKey::Operation {
                operation_id,
                binding_revision,
                phase,
            } => {
                let (owner, remote): (String, Option<String>) = self.db.query_row(
                    "SELECT kind,CASE WHEN ?2='receipt' THEN txid ELSE job_id END FROM operations WHERE id=?1",
                    params![operation_id, if *phase == ReadPhase::Receipt { "receipt" } else { "job" }],
                    |row| Ok((row.get(0)?,row.get(1)?)))?;
                (
                    owner,
                    if *phase == ReadPhase::Receipt {
                        "receipt"
                    } else {
                        "job"
                    },
                    format!("{operation_id}:{binding_revision}"),
                    remote,
                )
            }
        })
    }

    pub(crate) fn read_key_projection(&self, key: &ReadKey) -> Result<Value> {
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(json!({"owner":owner,"purpose":purpose,"resource":resource}))
    }

    pub(crate) fn read_current(&self, key: &ReadKey) -> Result<bool> {
        let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        else {
            return Ok(true);
        };
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND binding_revision=?2
             AND state IN ('queued','unknown','included_pending','confirmed')
             AND ((?3='receipt' AND txid IS NOT NULL) OR (?3='job' AND txid IS NULL AND job_id IS NOT NULL)))",
            params![operation_id,binding_revision,if *phase == ReadPhase::Receipt {"receipt"} else {"job"}], |r| r.get(0))?)
    }

    fn ensure_read_row(&self, key: &ReadKey) -> Result<bool> {
        if !self.read_current(key)? {
            return Ok(false);
        }
        let (owner, purpose, resource, remote) = self.read_parts(key)?;
        let (id, revision) = match key {
            ReadKey::Operation {
                operation_id,
                binding_revision,
                ..
            } => (Some(*operation_id), Some(*binding_revision)),
            _ => (None, None),
        };
        self.db.execute("INSERT OR IGNORE INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource)
            VALUES (?1,?2,?3,?4,?5,?6)",params![owner,purpose,resource,id,revision,remote])?;
        if let Some(remote) = &remote {
            let endpoint = if purpose == "receipt" {
                Endpoint::Receipt
            } else {
                Endpoint::Job
            };
            if matches!(key, ReadKey::Operation { .. }) {
                let identity: String = self.db.query_row(
                    "SELECT identity FROM control WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )?;
                let identity: Value = serde_json::from_str(&identity)?;
                let origin = canonical_origin(
                    identity["base_url"]
                        .as_str()
                        .context("journal origin missing")?,
                )?;
                let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
                self.db.execute(
                    "UPDATE read_state SET server_not_before=MAX(server_not_before,
                    COALESCE((SELECT MAX(not_before) FROM request_restrictions WHERE scope='resource'
                        AND target=?4 AND origin IN (?5,?6) AND authority=(SELECT json_extract(identity,'$.chain')||char(10)||json_extract(identity,'$.address') FROM control)),0))
                    WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                    params![
                        owner,
                        purpose,
                        resource,
                        resource_target(endpoint, remote)?,
                        origin_bare,
                        origin_slash
                    ],
                )?;
            }
        }
        Ok(true)
    }

    pub(crate) fn read_backoff(&self, key: &ReadKey) -> Result<ReadBackoff> {
        if !self.read_current(key)? {
            return Ok(ReadBackoff {
                failures: 0,
                next_at: i64::MAX,
                last_failure_at: None,
            });
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(self
            .db
            .query_row(
                "SELECT failures,MAX(local_next_at,server_not_before,retained_conservative_floor),last_failure_at
            FROM read_state WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                params![owner, purpose, resource],
                |r| {
                    let failures: u32 = r.get(0)?;
                    let next_at: i64 = r.get(1)?;
                    let last_failure_at = if failures > 0 { r.get(2)? } else { None };
                    Ok(ReadBackoff {
                        failures,
                        next_at,
                        last_failure_at,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub(crate) fn discovery_next_at(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
    ) -> Result<i64> {
        let (success, persisted_next_at) = if backoff.failures > 0 {
            (None, 0)
        } else {
            (self.discovery_last_success_at(lane)?, self.next_at(lane)?)
        };
        let endpoint = if lane == LaneId::Judge {
            Endpoint::Assignments
        } else {
            Endpoint::Challenge
        };
        let server_not_before = self.request_not_before(config, endpoint, None)?;
        Ok(crate::decision::pacing::clamp_durable_deadline(
            crate::decision::pacing::DurableDeadlineInput {
                persisted_next_at,
                last_success_at: success,
                backoff_failures: backoff.failures,
                backoff_next_at: backoff.next_at,
                server_not_before,
                max_ceiling_seconds: config.ordinary_discovery_max_ceiling_seconds(lane),
            },
        ))
    }

    /// Supplemental ordinary discovery failure overlay (Section 6, C4).
    ///
    /// Applies ONLY to ordinary discovery demands when `backoff.failures > 0` and
    /// `backoff.last_failure_at` is a valid non-negative timestamp at or before `now_unix`.
    /// Targeted reads, page continuations, hydration, identity, and bound work NEVER apply this.
    pub(crate) fn ordinary_discovery_failure_overlay(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        jitter: u64,
        now_unix: i64,
    ) -> Option<i64> {
        let schedule = config.schedule(lane);
        let configured_base = schedule
            .discovery_retry_seconds
            .unwrap_or(schedule.retry_seconds);
        let configured_cap = schedule
            .discovery_backoff_max_seconds
            .unwrap_or(schedule.backoff_max_seconds);
        crate::decision::pacing::ordinary_failure_overlay_deadline(
            backoff.last_failure_at,
            backoff.failures,
            configured_base,
            configured_cap,
            schedule.poll_seconds,
            schedule.observation_max_age_seconds,
            jitter,
            now_unix,
        )
    }

    /// Effective ordinary discovery deadline combining mandatory `discovery_next_at`
    /// with the C4 supplemental ordinary failure overlay using the caller-supplied `jitter`.
    pub(crate) fn ordinary_discovery_next_at_with_jitter(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        jitter: u64,
        now_unix: i64,
    ) -> Result<i64> {
        let mandatory = self.discovery_next_at(config, lane, backoff)?;
        let overlay =
            self.ordinary_discovery_failure_overlay(config, lane, backoff, jitter, now_unix);
        Ok(overlay.map_or(mandatory, |gate| mandatory.max(gate)))
    }

    /// Conservative effective ordinary discovery deadline for projections, wake calculation,
    /// and startup/reload (uses max configured jitter on preexisting failures).
    pub(crate) fn ordinary_discovery_next_at(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        now_unix: i64,
    ) -> Result<i64> {
        let max_jitter = config.schedule(lane).jitter_seconds;
        self.ordinary_discovery_next_at_with_jitter(config, lane, backoff, max_jitter, now_unix)
    }

    fn has_stamped_operation_read(&self, key: &ReadKey) -> Result<bool> {
        if let ReadKey::Operation {
            operation_id,
            binding_revision,
            ..
        } = key
        {
            return Ok(self
                .reconciliation_provenance(*operation_id, *binding_revision)?
                .is_some_and(|p| p.active_request_sequence.is_some()));
        }
        Ok(false)
    }

    fn invalidate_untracked_flight(&self, key: &ReadKey) -> Result<()> {
        if let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        {
            let mut p = if *phase == ReadPhase::Job {
                self.binding_provenance_at(*operation_id, *binding_revision, now())?
            } else if let Some(p) =
                self.reconciliation_provenance(*operation_id, *binding_revision)?
            {
                p
            } else {
                return Ok(());
            };
            p.consecutive_404 = 0;
            p.observer_authority_epoch = None;
            p.active_request_sequence = None;
            self.save_reconciliation_provenance(*operation_id, &p)?;
        }
        Ok(())
    }

    pub(crate) fn finish_reconciliation_read(
        &self,
        key: &ReadKey,
        stamp: (u64, u64),
        completion: ReconciliationReadCompletion<'_>,
        evidence: &[RestrictionEvidence],
    ) -> Result<bool> {
        self.finish_reconciliation_read_inner(key, stamp, Some(completion), evidence)
    }

    pub(crate) fn cancel_reconciliation_read(
        &self,
        key: &ReadKey,
        authority_epoch: u64,
        sequence: u64,
    ) -> Result<bool> {
        self.finish_reconciliation_read_inner(key, (authority_epoch, sequence), None, &[])
    }

    fn finish_reconciliation_read_inner(
        &self,
        key: &ReadKey,
        stamp: (u64, u64),
        completion: Option<ReconciliationReadCompletion<'_>>,
        evidence: &[RestrictionEvidence],
    ) -> Result<bool> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.ingest_restrictions_in(&tx, evidence)?;
        let finished = self.write_reconciliation_read_finished(&tx, key, stamp, completion)?;
        // Stale or inactive flights still carry valid request-bound floors.
        tx.commit()?;
        Ok(finished)
    }

    fn write_reconciliation_read_finished(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &ReadKey,
        (epoch, sequence): (u64, u64),
        completion: Option<ReconciliationReadCompletion<'_>>,
    ) -> Result<bool> {
        if !self.read_current(key)? {
            return Ok(false);
        }
        let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        else {
            return Ok(false);
        };
        let Some(mut p) = self.reconciliation_provenance(*operation_id, *binding_revision)? else {
            return Ok(false);
        };
        let purpose = if *phase == ReadPhase::Receipt {
            "receipt"
        } else {
            "job"
        };
        let active: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM read_state
             WHERE operation_id=?1 AND binding_revision=?2 AND purpose=?3
             AND retired=0 AND in_flight=1)",
            params![operation_id, binding_revision, purpose],
            |r| r.get(0),
        )?;
        if !active
            || p.observer_authority_epoch != Some(epoch)
            || p.active_request_sequence != Some(sequence)
        {
            return Ok(false);
        }
        let current: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_authority WHERE singleton=1 AND authority_epoch=?1)",
            [epoch], |r| r.get(0),
        )?;
        if !current {
            // Retire exactly the obsolete flight, without recording its response
            // or refunding the attempt/service floors. A newer flight cannot
            // reach this branch because its sequence/authority differs above.
            p.active_request_sequence = None;
            p.consecutive_404 = 0;
            self.save_reconciliation_provenance(*operation_id, &p)?;
            tx.execute(
                "UPDATE read_state SET in_flight=0 WHERE operation_id=?1
                 AND binding_revision=?2 AND purpose=?3 AND retired=0 AND in_flight=1",
                params![operation_id, binding_revision, purpose],
            )?;
            return Ok(false);
        }
        let cancel = completion.is_none();
        let ReconciliationReadCompletion {
            status,
            category,
            complete,
            usable,
        } = completion.unwrap_or_default();
        if *phase == ReadPhase::Job {
            p.consecutive_404 = next_consecutive_404(
                i64::from(p.consecutive_404),
                complete,
                cancel,
                status,
                category,
            )?;
            p.last_result_at = Some(now());
            p.last_status = status;
            if complete
                && !cancel
                && status == Some(408)
                && category == Some(BOUND_JOB_EXPIRY_CONFLICT)
            {
                tx.execute(
                    "INSERT INTO operation_evidence(operation_id,policy)
                     VALUES(?1,json_object('bound_job_expiry_conflict_revision',?2))
                     ON CONFLICT(operation_id) DO UPDATE SET policy=json_set(
                       COALESCE(operation_evidence.policy,'{}'), '$.bound_job_expiry_conflict_revision',?2)
                     WHERE json_extract(operation_evidence.policy,'$.bound_job_expiry_conflict_revision') IS NOT ?2",
                    params![operation_id, binding_revision],
                )?;
            }
        }
        p.active_request_sequence = None;
        self.save_reconciliation_provenance(*operation_id, &p)?;
        self.write_read_finished(key, status, category, cancel, complete && usable)?;
        Ok(true)
    }

    fn write_read_finished(
        &self,
        key: &ReadKey,
        status: Option<u16>,
        category: Option<&str>,
        cancel: bool,
        record_http_success: bool,
    ) -> Result<()> {
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        self.db.execute(
            "UPDATE read_state SET in_flight=0,finished_at=?4,
            status=CASE WHEN ?7 THEN status ELSE ?5 END,
            failure_category=CASE WHEN ?6 IS NOT NULL THEN ?6 WHEN failures>0 THEN failure_category ELSE NULL END,
            last_http_success_at=CASE WHEN NOT ?7 AND ?8 AND ?5>=200 AND ?5<300 THEN ?4 ELSE last_http_success_at END
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![
                owner,
                purpose,
                resource,
                now(),
                status,
                category.map(safe_read_category),
                cancel,
                record_http_success
            ],
        )?;
        Ok(())
    }

    pub(crate) fn read_started(&self, key: &ReadKey) -> Result<bool> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let started = self.start_read_in(key, now())?;
        if started {
            self.invalidate_untracked_flight(key)?;
        }
        tx.commit()?;
        Ok(started)
    }

    /// Atomically revalidate durable `/challenge` eligibility (ordinary and/or targeted)
    /// and reserve independent `read_state` rows inside one SQLite immediate transaction.
    ///
    /// Ordinary consumers enforce `ordinary_discovery_next_at_with_jitter` (mandatory floors +
    /// C4 supplemental failure overlay) and advance `schedule.next_at` to `base_deadline`.
    /// Targeted consumers enforce ONLY mandatory backoff & endpoint floors and NEVER touch
    /// `schedule.next_at` or apply the ordinary failure overlay.
    pub(crate) fn reserve_challenge_batch(
        &self,
        config: &Config,
        candidates: &[ChallengeBatchCandidate<'_>],
        launch_at: i64,
        eligibility_cutoff: i64,
    ) -> Result<Vec<AdmittedChallenge>> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let endpoint_floor = self.request_not_before(config, Endpoint::Challenge, None)?;
        if endpoint_floor > eligibility_cutoff {
            return Ok(Vec::new());
        }
        let mut admitted = Vec::with_capacity(candidates.len());
        for cand in candidates {
            if !Self::observation_stamp_matches(&self.db, cand.lane, cand.expected_stamp)? {
                continue;
            }
            let key = ReadKey::Discovery {
                lane: cand.lane,
                source: DiscoverySource::Challenge,
            };
            let backoff = self.read_backoff(&key)?;
            if cand.ordinary_base_deadline.is_some() {
                let ordinary_next_at = if cand.allow_ordinary_failure_overlay {
                    self.ordinary_discovery_next_at_with_jitter(
                        config,
                        cand.lane,
                        &backoff,
                        cand.ordinary_failure_jitter,
                        launch_at,
                    )?
                } else {
                    self.discovery_next_at(config, cand.lane, &backoff)?
                };
                if ordinary_next_at > eligibility_cutoff {
                    continue;
                }
            } else if backoff.next_at > eligibility_cutoff {
                continue;
            }
            if !self.start_read_in(&key, launch_at)? {
                continue;
            }
            if let Some(base_deadline) = cand.ordinary_base_deadline {
                self.db.execute(
                    "INSERT INTO schedule(kind,next_at) VALUES (?1,?2)
                     ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
                    params![cand.lane.as_str(), base_deadline],
                )?;
            }
            admitted.push(AdmittedChallenge {
                lane: cand.lane,
                ordinary_base_deadline: cand.ordinary_base_deadline,
                pre_failures: backoff.failures,
            });
        }
        tx.commit()?;
        Ok(admitted)
    }

    fn start_read_in(&self, key: &ReadKey, at: i64) -> Result<bool> {
        if !self.ensure_read_row(key)? || self.read_backoff(key)?.next_at > at {
            return Ok(false);
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(self.db.execute(
            "UPDATE read_state SET in_flight=1,started_at=?4
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0 AND in_flight=0",
            params![owner, purpose, resource, at],
        )? == 1)
    }

    pub(crate) fn cancel_read(&self, key: &ReadKey) -> Result<()> {
        self.continuity()?;
        if self.has_stamped_operation_read(key)? {
            return Ok(());
        }
        if !self.read_current(key)? {
            return Ok(());
        }
        self.invalidate_untracked_flight(key)?;
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        self.db.execute(
            "UPDATE read_state SET in_flight=0,finished_at=?4
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![owner, purpose, resource, now()],
        )?;
        Ok(())
    }

    pub(crate) fn read_finished(
        &self,
        key: &ReadKey,
        status: Option<u16>,
        category: Option<&str>,
    ) -> Result<()> {
        self.continuity()?;
        if self.has_stamped_operation_read(key)? {
            return Ok(());
        }
        if !self.ensure_read_row(key)? {
            return Ok(());
        }
        self.invalidate_untracked_flight(key)?;
        self.write_read_finished(key, status, category, false, true)?;
        Ok(())
    }

    pub(crate) fn fail_read(
        &self,
        key: &ReadKey,
        base: u64,
        cap: u64,
        jitter: u64,
    ) -> Result<ReadBackoff> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let result = self.fail_read_in(&tx, key, base, cap, jitter)?;
        tx.commit()?;
        Ok(result)
    }
    pub(super) fn fail_read_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &ReadKey,
        base: u64,
        cap: u64,
        jitter: u64,
    ) -> Result<ReadBackoff> {
        if !self.ensure_read_row(key)? {
            return self.read_backoff(key);
        }
        let failures = self.read_backoff(key)?.failures.saturating_add(1);
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        let effective_cap = effective_read_backoff_cap(purpose, failures, cap);
        let local = not_before(read_delay(failures, base, effective_cap, jitter));
        tx.execute(
            "UPDATE read_state SET failures=?4,last_failure_at=?5,local_next_at=?6,
            failure_category=COALESCE(failure_category,'unusable_response')
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![owner, purpose, resource, failures, now(), local],
        )?;
        self.read_backoff(key)
    }

    pub(crate) fn discovery_last_success_at(&self, lane: LaneId) -> Result<Option<i64>> {
        let resource = if lane == LaneId::Judge {
            "assignments"
        } else {
            "challenge"
        };
        Ok(self
            .db
            .query_row(
                "SELECT last_success_at FROM read_state
                 WHERE owner=?1 AND purpose='discovery' AND resource=?2 AND retired=0",
                params![lane.as_str(), resource],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub(crate) fn lane_has_non_terminal_operations(
        &self,
        lane: LaneId,
        epoch_prefix: Option<u64>,
    ) -> Result<bool> {
        let in_list = crate::store::state::OperationState::NON_TERMINAL_SQL_IN_LIST;
        let (lo, hi) = epoch_prefix
            .map(|epoch| (Some(format!("{epoch}:")), Some(format!("{epoch};"))))
            .unwrap_or((None, None));
        let exists: bool = self.db.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM operations
                 WHERE kind=?1 AND (?2 IS NULL OR (work_key>=?2 AND work_key<?3)) AND state IN ({in_list}))"
            ),
            params![lane.as_str(), lo, hi],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// Check whether `lane` has open admission and zero blocking non-terminal operations
    /// for the C6 runtime-only elective scheduled-idle overlay (Section 8.2).
    /// Unlike legacy idle extension (`lane_has_non_terminal_operations`), this new overlay
    /// exempts:
    ///  - proven unrelated historical nonblocking rows (older epoch `< current_epoch`), and
    ///  - accepted current `confirmed` participation with exact matching `work_key` (`epoch:fingerprint`),
    ///    non-empty `txid`, no conflicting live operation, and open admission.
    ///
    /// Arbitrary or mismatched `confirmed` rows and all active local/dispatching/retry/unknown
    /// operations are rejected (fail closed).
    pub(crate) fn lane_scheduled_idle_operations_clear(
        &self,
        config: &Config,
        kind: LaneId,
        current_work: Option<(u64, &str)>,
        at: i64,
    ) -> Result<bool> {
        let current_epoch = current_work.map(|(epoch, _)| epoch);
        let mut totals = Self::uncertainty_accounting(&self.db, config, kind, None, None, false)?;
        if !self.fresh_lane_admission_open(config, kind, current_epoch, at, &mut totals)? {
            return Ok(false);
        }
        // Fast SQL short-circuit for local active/blocking states (A12: zero row allocation).
        let has_blocking_local: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations
             WHERE kind=?1 AND state IN (
                 'generating','loop_active','retry_model','model_unknown',
                 'generated','prepared','retry','dispatching'
             ))",
            [kind.as_str()],
            |row| row.get(0),
        )?;
        if has_blocking_local {
            return Ok(false);
        }
        // Stream only the 4 potentially-exempt non-terminal states without Vec/String allocation.
        let mut stmt = self.db.prepare(
            "SELECT state, work_key, txid FROM operations
             WHERE kind=?1 AND state IN ('queued','included_pending','unknown','confirmed')",
        )?;
        let mut rows = stmt.query([kind.as_str()])?;
        let parse_work_key_epoch = |wk: &str| -> Option<u64> {
            wk.split_once(':')
                .and_then(|(ep, _)| ep.parse::<u64>().ok())
        };
        let exact_key = current_work.map(|(ep, fp)| format!("{ep}:{fp}"));
        let mut current_confirmed = 0u32;
        while let Some(row) = rows.next()? {
            let state = row.get_ref(0)?.as_str()?;
            let work_key = row.get_ref(1)?.as_str()?;
            let txid = row.get_ref(2)?.as_str_or_null()?;
            match state {
                "queued" | "included_pending" | "unknown" => {
                    // Only strictly historical non-current rows (already proven nonblocking by
                    // `fresh_lane_admission_open`) are exempt.
                    let strictly_historical = matches!(kind, LaneId::Answer | LaneId::Mine)
                        && current_epoch.is_some_and(|cur| {
                            parse_work_key_epoch(work_key).is_some_and(|ep| ep < cur)
                        });
                    if !strictly_historical {
                        return Ok(false);
                    }
                }
                "confirmed" => {
                    if txid.is_none_or(|t| t.is_empty()) {
                        return Ok(false);
                    }
                    match kind {
                        LaneId::Answer | LaneId::Mine => {
                            let Some(cur_epoch) = current_epoch else {
                                return Ok(false);
                            };
                            if exact_key.as_deref() == Some(work_key) {
                                current_confirmed = current_confirmed.saturating_add(1);
                                if current_confirmed > 1 {
                                    return Ok(false);
                                }
                            } else if parse_work_key_epoch(work_key)
                                .is_some_and(|ep| ep < cur_epoch)
                            {
                                // Unrelated historical confirmed participation awaiting checkpoint finality.
                            } else {
                                // Reject arbitrary or mismatched confirmed rows.
                                return Ok(false);
                            }
                        }
                        LaneId::Judge => {
                            // Accepted confirmed judgment with txid and open admission; Judge
                            // also independently requires `observed_opportunities == 0`.
                        }
                    }
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Recovery head offer derived from the exact bounded reconciliation selection
    /// predicates (R1-01 / R1-06 / P2-02): respects in-flight, server/retained floors,
    /// request restrictions, settlement closure, historical deferral, and authoritative
    /// blocking-current status. Never consumes an eligible candidate; advances bounded
    /// traversal cursors only past an entirely ineligible 64-row page so newer ineligible
    /// work cannot starve older eligible recovery rows.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn recovery_head_offer(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        pass: &mut ReconciliationPass,
        blocked_mask: u8,
        ephemeral: Option<&mut crate::runtime::read_planner::EphemeralPartialTraversal>,
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        meta: Option<&mut ReconciliationSelectionMeta>,
    ) -> Result<Option<RecoveryHeadOffer>> {
        let candidates = self.reconciliation_select_candidates_in(
            config,
            lane,
            at,
            pass,
            blocked_mask,
            ephemeral,
            witnesses,
            meta,
            ReconciliationCursorMode::PeekAdvanceEmpty,
        )?;
        let Some(first) = candidates.first() else {
            return Ok(None);
        };
        let blocking = candidates.iter().find(|c| c.blocking).map(|c| c.due_at);
        Ok(Some(RecoveryHeadOffer {
            normal: (first.due_at, first.blocking),
            blocking,
        }))
    }

    /// Return the latest Mine operation ID for `epoch` iff its state is completed/confirmed/final.
    /// Newer failed or uncertain attempts mask earlier completed operations.
    pub(crate) fn latest_completed_mine_id_for_epoch(&self, epoch: u64) -> Result<Option<i64>> {
        Ok(self
            .db
            .query_row(
                "SELECT CASE WHEN state IN ('completed','confirmed','final') THEN id END FROM operations
                 WHERE kind='mine' AND work_key>=?1 AND work_key<?2 ORDER BY id DESC LIMIT 1",
                params![format!("{epoch}:"), format!("{epoch};")],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Verify that `runtime_state.lane_participation` for `lane` matches the exact current
    /// admission stamp (`observation_stamp_matches`) before granting idle relaxation.
    pub(crate) fn lane_participation_stamp_current(
        &self,
        lane: LaneId,
        stamp: &crate::store::AdmissionStampSnapshot,
    ) -> Result<bool> {
        if !Self::observation_stamp_matches(&self.db, lane, stamp)? {
            return Ok(false);
        }
        let stored: Option<String> = self
            .db
            .query_row(
                "SELECT lane_participation FROM runtime_state WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(raw) = stored else {
            return Ok(false);
        };
        let parsed: Value = serde_json::from_str(&raw)?;
        let expected = serde_json::to_value(stamp)?;
        Ok(parsed[lane.as_str()]["stamp"] == expected)
    }

    pub(crate) fn reset_read(&self, key: &ReadKey) -> Result<()> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.reset_read_in(&tx, key)?;
        tx.commit()?;
        Ok(())
    }
    pub(super) fn reset_read_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &ReadKey,
    ) -> Result<()> {
        if !self.ensure_read_row(key)? {
            return Ok(());
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        tx.execute("UPDATE read_state SET failures=0,local_next_at=0,last_success_at=?4,failure_category=NULL
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",params![owner,purpose,resource,now()])?;
        Ok(())
    }

    pub(crate) fn reschedule_all_reads(&self, config: &Config) -> Result<()> {
        self.continuity()?;
        let at = now();
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let rows: Vec<(String, String, String, u32, i64)> = {
            let mut statement = tx.prepare(
                "SELECT owner,purpose,resource,failures,last_failure_at
                 FROM read_state
                 WHERE retired=0 AND failures>0 AND last_failure_at IS NOT NULL",
            )?;
            let mapped = statement.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (owner, purpose, resource, failures, failed_at) in rows {
            let (base, cap, jitter) = if owner == "account" {
                (
                    config.identity.retry_seconds,
                    config.identity.backoff_max_seconds,
                    config.identity.jitter_seconds,
                )
            } else {
                let lane = match owner.as_str() {
                    "answer" => LaneId::Answer,
                    "judge" => LaneId::Judge,
                    "mine" => LaneId::Mine,
                    _ => bail!("invalid read owner"),
                };
                let schedule = config.schedule(lane);
                let discovery = purpose == "discovery";
                (
                    if discovery {
                        schedule
                            .discovery_retry_seconds
                            .unwrap_or(schedule.retry_seconds)
                    } else {
                        schedule.retry_seconds
                    },
                    if discovery {
                        schedule
                            .discovery_backoff_max_seconds
                            .unwrap_or(schedule.backoff_max_seconds)
                    } else {
                        schedule.backoff_max_seconds
                    },
                    schedule.jitter_seconds,
                )
            };
            let effective_cap = effective_read_backoff_cap(&purpose, failures, cap);
            let deadline = failed_at
                .saturating_add(
                    read_delay(failures, base, effective_cap, jitter).min(i64::MAX as u64) as i64,
                )
                .saturating_add(1);
            tx.execute(
                "UPDATE read_state SET local_next_at=?4
                 WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                params![owner, purpose, resource, deadline],
            )?;
        }
        Self::prune_retained_tables_in(&tx, at)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn prune_retained_observation_tables(&mut self, at: i64) -> Result<()> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::prune_retained_tables_in(&tx, at)?;
        tx.commit()?;
        Ok(())
    }

    fn prune_retained_tables_in(tx: &rusqlite::Transaction<'_>, at: i64) -> Result<()> {
        const RETAIN_LANE_OBSERVATION_EVIDENCE_PER_LANE: i64 = 1_000;
        const EXPIRED_RESTRICTION_GRACE_SECONDS: i64 = 86_400;
        const IDLE_ASSIGNMENT_READ_RETENTION_SECONDS: i64 = 86_400;
        const RETIRED_READ_RETENTION_SECONDS: i64 = 7 * 86_400;
        // Bound live control/scheduling tables without ever pruning active floors,
        // live reconciliation bindings, or recent audit evidence.
        tx.execute(
            "DELETE FROM request_restrictions WHERE not_before < ?1",
            [at.saturating_sub(EXPIRED_RESTRICTION_GRACE_SECONDS)],
        )?;
        tx.execute(
            "DELETE FROM read_state
             WHERE retired=1 AND MAX(COALESCE(finished_at, 0), COALESCE(started_at, 0)) < ?1",
            [at.saturating_sub(RETIRED_READ_RETENTION_SECONDS)],
        )?;
        tx.execute(
            "DELETE FROM read_state
             WHERE purpose='assignment' AND retired=0 AND in_flight=0
               AND operation_id IS NULL
               AND local_next_at <= ?1 AND server_not_before <= ?1
               AND retained_conservative_floor <= ?1
               AND MAX(COALESCE(finished_at, 0), COALESCE(started_at, 0)) < ?2",
            params![
                at,
                at.saturating_sub(IDLE_ASSIGNMENT_READ_RETENTION_SECONDS)
            ],
        )?;
        for lane in [LaneId::Answer, LaneId::Mine] {
            tx.execute(
                "DELETE FROM lane_observation_evidence
                 WHERE lane=?1 AND rowid NOT IN (
                     SELECT rowid FROM lane_observation_evidence
                     WHERE lane=?1
                     ORDER BY observed_at DESC, authority_epoch DESC, generation DESC, request_sequence DESC
                     LIMIT ?2
                 )",
                params![lane.as_str(), RETAIN_LANE_OBSERVATION_EVIDENCE_PER_LANE],
            )?;
        }
        Ok(())
    }

    /// Ingest restrictions independently of local state for non-reconciliation requests.
    pub(crate) fn ingest_restrictions(&self, evidence: &[RestrictionEvidence]) -> Result<()> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.ingest_restrictions_in(&tx, evidence)?;
        tx.commit()?;
        Ok(())
    }

    fn ingest_restrictions_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        evidence: &[RestrictionEvidence],
    ) -> Result<()> {
        if evidence.is_empty() {
            return Ok(());
        }
        let (database_id, _) = self.database_identity()?;
        let identity: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity)?;
        let current_authority = format!(
            "{}\n{}",
            identity["chain"]
                .as_str()
                .context("journal chain missing")?,
            identity["address"]
                .as_str()
                .context("journal address missing")?
        );
        let current_origin = canonical_origin(
            identity["base_url"]
                .as_str()
                .context("journal origin missing")?,
        )?;
        for item in evidence {
            let context = item.context();
            if context.meta.database_id != database_id
                || context.meta.request_id.is_empty()
                || context.method != context.endpoint.method().as_str()
                || item.observed_at() < context.started_at
                || item.not_before() < item.observed_at()
            {
                bail!("invalid request-bound restriction evidence");
            }
            let origin = canonical_origin(&context.origin)?;
            if origin != context.origin {
                bail!("noncanonical restriction origin");
            }
            let authority = format!("{}\n{}", context.chain, context.address);
            let (scope, target, reads, effects) = match item.scope() {
                RestrictionScope::AccountAuthenticated if context.authenticated => {
                    ("account_authenticated", "*".into(), true, true)
                }
                RestrictionScope::Resource { endpoint, resource }
                    if item.resource_matches_context() =>
                {
                    (
                        "resource",
                        resource_target(*endpoint, resource)?,
                        !endpoint.is_effect(),
                        endpoint.is_effect(),
                    )
                }
                RestrictionScope::AnswerJudgeEffects
                    if matches!(context.endpoint, Endpoint::Answer | Endpoint::Grade) =>
                {
                    ("answer_judge_effects", "*".into(), false, true)
                }
                _ => bail!("restriction scope does not match actual request"),
            };
            let basis = match item.basis() {
                RestrictionBasis::ServerRetryAfter => "server_retry_after",
                RestrictionBasis::LocalUnscoped429Cooldown => "local_unscoped_429_cooldown",
            };
            let server_minimum = item
                .server_minimum_seconds()
                .map(|seconds| i64::try_from(seconds).unwrap_or(i64::MAX));
            // Saturated deadlines can tie even when their underlying evidence
            // differs. Keep the latest observation and its provenance together.
            tx.execute("INSERT INTO request_restrictions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                ON CONFLICT(authority,origin,scope,target,basis) DO UPDATE SET
                not_before=excluded.not_before,observed_at=excluded.observed_at,
                request_id=excluded.request_id,source=excluded.source,
                server_minimum_seconds=excluded.server_minimum_seconds,policy=excluded.policy
                WHERE excluded.not_before>not_before
                    OR (excluded.not_before=?14 AND not_before=?14 AND excluded.observed_at>=observed_at)",
                params![authority,origin,scope,target,basis,item.not_before(),item.observed_at(),context.meta.request_id,
                    endpoint_name(context.endpoint)?,reads,effects,server_minimum,item.policy(),i64::MAX])?;
            if scope == "resource"
                && authority == current_authority
                && origin == current_origin
                && let (Some(id), Some(revision)) =
                    (&context.meta.operation_id, context.meta.binding_revision)
                && let Ok(id) = id.parse::<i64>()
            {
                tx.execute("UPDATE read_state SET server_not_before=MAX(server_not_before,?1)
                    WHERE operation_id=?2 AND binding_revision=?3 AND remote_resource=?4 AND retired=0
                    AND EXISTS(SELECT 1 FROM operations WHERE id=?2 AND binding_revision=?3)",
                    params![item.not_before(),id,revision,context.resource])?;
            }
        }
        Ok(())
    }
}

fn parse_restriction_basis(raw: &str) -> Option<&'static str> {
    match raw {
        "server_retry_after" => Some("server_retry_after"),
        "local_unscoped_429_cooldown" => Some("local_unscoped_429_cooldown"),
        "retained_legacy_floor" => Some("retained_legacy_floor"),
        _ => None,
    }
}

/// Preloaded read-class restriction floors for one authority/origin scoped strictly to
/// the account-wide floor plus the requested page's distinct job/receipt resource targets.
pub(super) struct ReadRestrictionCache {
    account_authenticated: Option<(i64, Option<&'static str>)>,
    resources: std::collections::HashMap<String, (i64, Option<&'static str>)>,
}

impl ReadRestrictionCache {
    pub(super) fn load_for_targets(
        db: &Connection,
        config: &Config,
        targets: &[String],
    ) -> Result<Self> {
        let origin = canonical_origin_for_config(config)?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let authority = format!("{}\n{}", config.network.chain, config.network.address);
        let account_authenticated: Option<(i64, Option<&'static str>)> = db
            .query_row(
                "SELECT not_before,basis FROM request_restrictions
                 WHERE authority=?1 AND origin IN (?2,?3) AND read_class!=0
                   AND scope='account_authenticated'
                 ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC LIMIT 1",
                params![authority, origin_bare, origin_slash],
                |r| {
                    let not_before: i64 = r.get(0)?;
                    let basis = parse_restriction_basis(r.get_ref(1)?.as_str()?);
                    Ok((not_before, basis))
                },
            )
            .optional()?;
        let mut resources: std::collections::HashMap<String, (i64, Option<&'static str>)> =
            std::collections::HashMap::with_capacity(targets.len());
        for chunk in targets.chunks(256) {
            let placeholders = (4..4 + chunk.len())
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT target,not_before,basis FROM request_restrictions
                 WHERE authority=?1 AND origin IN (?2,?3) AND read_class!=0
                   AND scope='resource' AND target IN ({placeholders})
                 ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC"
            );

            let mut stmt = db.prepare(&sql)?;
            let mut bind_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 3);
            bind_params.push(&authority);
            bind_params.push(&origin_bare);
            bind_params.push(&origin_slash);
            for target in chunk {
                bind_params.push(target);
            }
            let mut rows = stmt.query(bind_params.as_slice())?;
            while let Some(r) = rows.next()? {
                let target: String = r.get(0)?;
                let not_before: i64 = r.get(1)?;
                let basis = parse_restriction_basis(r.get_ref(2)?.as_str()?);
                resources.entry(target).or_insert((not_before, basis));
            }
        }
        Ok(Self {
            account_authenticated,
            resources,
        })
    }

    pub(super) fn target_key(endpoint: Endpoint, raw: &str) -> Result<String> {
        resource_target(endpoint, raw)
    }

    pub(super) fn floor(
        &self,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<(i64, Option<&'static str>)> {
        debug_assert!(
            matches!(endpoint, Endpoint::Job | Endpoint::Receipt),
            "ReadRestrictionCache only covers authenticated job/receipt reads"
        );
        let mut best = self.account_authenticated;
        if let Some(raw) = resource {
            let target = resource_target(endpoint, raw)?;
            if let Some(&(not_before, basis)) = self.resources.get(&target)
                && best.is_none_or(|(cur, _)| not_before > cur)
            {
                best = Some((not_before, basis));
            }
        }
        Ok(best.unwrap_or((0, None)))
    }
}

impl Store {
    pub(super) fn request_floor_in(
        db: &Connection,
        config: &Config,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<(i64, Option<&'static str>, Option<String>)> {
        let origin = canonical_origin_for_config(config)?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let authority = format!("{}\n{}", config.network.chain, config.network.address);
        let target = resource
            .map(|r| resource_target(endpoint, r))
            .transpose()?
            .unwrap_or_default();
        let authenticated =
            endpoint.authenticated() || matches!(endpoint, Endpoint::Job | Endpoint::Receipt);
        Ok(db
            .query_row(
                "SELECT not_before,basis,scope FROM (
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='account_authenticated'
                        AND ?5 AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource' AND target=?6
                        AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='answer_judge_effects'
                        AND ?7 AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='legacy_account_effect'
                        AND ?4 AND effect_class)
                ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC LIMIT 1",
                params![
                    authority,
                    origin_bare,
                    origin_slash,
                    endpoint.is_effect(),
                    authenticated,
                    target,
                    matches!(endpoint, Endpoint::Answer | Endpoint::Grade)
                ],
                |r| {
                    let basis = parse_restriction_basis(r.get_ref(1)?.as_str()?);
                    Ok((r.get(0)?, basis, r.get(2)?))
                },
            )
            .optional()?
            .unwrap_or_default())
    }
    pub(crate) fn request_not_before(
        &self,
        config: &Config,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<i64> {
        Ok(Self::request_floor_in(&self.db, config, endpoint, resource)?.0)
    }

    /// Read committed post-transition receipt read evidence for a verified `Receipt::Included` row
    /// strictly after `complete_reconciliation` commits (Section 7.1).
    pub(crate) fn committed_receipt_read_evidence(
        &self,
        operation_id: i64,
        binding_revision: i64,
        expected_txid: &str,
        expected_authority_epoch: u64,
    ) -> Result<Option<CommittedReceiptReadEvidence>> {
        let Some(row) = self
            .db
            .query_row(
                "SELECT a.authority_epoch, c.generation, o.state, o.binding_revision, o.txid,
                        r.started_at, r.finished_at, r.last_http_success_at, r.last_success_at,
                        r.status, r.failures, r.in_flight
                 FROM runtime_authority a, control c, operations o, read_state r
                 WHERE a.singleton=1 AND c.singleton=1
                   AND o.id=?1 AND r.operation_id=o.id
                   AND r.binding_revision=o.binding_revision AND r.purpose='receipt' AND r.retired=0",
                [operation_id],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, Option<u16>>(9)?,
                        r.get::<_, u32>(10)?,
                        r.get::<_, bool>(11)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        let (
            authority_epoch,
            control_generation,
            state,
            live_revision,
            live_txid,
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
            status,
            failures,
            in_flight,
        ) = row;
        if authority_epoch != expected_authority_epoch
            || state != "confirmed"
            || live_revision != binding_revision
            || live_txid.as_deref() != Some(expected_txid)
            || status != Some(200)
            || failures != 0
            || in_flight
        {
            return Ok(None);
        }
        let Some(p) = self.reconciliation_provenance(operation_id, binding_revision)? else {
            return Ok(None);
        };
        if p.active_request_sequence.is_some()
            || p.observer_authority_epoch != Some(expected_authority_epoch)
        {
            return Ok(None);
        }
        let (
            Some(started_at),
            Some(finished_at),
            Some(last_http_success_at),
            Some(last_success_at),
        ) = (
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
        )
        else {
            return Ok(None);
        };
        if started_at < 0
            || started_at > finished_at
            || finished_at != last_http_success_at
            || last_http_success_at > last_success_at
        {
            return Ok(None);
        }
        Ok(Some(CommittedReceiptReadEvidence {
            authority_epoch,
            control_generation,
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
        }))
    }

    pub(crate) fn reconciliation_batch(
        &self,
        config: &Config,
        lane: LaneId,
        pass: &mut ReconciliationPass,
    ) -> Result<Vec<Operation>> {
        self.reconciliation_selection_filtered_in(config, lane, now(), pass, 0, None, None, None)?
            .into_iter()
            .map(|(id, _)| {
                self.operation(id)?
                    .context("recovery operation disappeared")
            })
            .collect()
    }

    /// Reconciliation selection with pre-selection pressure gate (H1), partial-class
    /// ephemeral traversal (H3), reversible historical open-receipt witness tier (C5),
    /// and proven blocking-current classification for outside-cap admission (R1-01).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconciliation_plan_filtered_with_history(
        &self,
        config: &Config,
        lane: LaneId,
        pass: &mut ReconciliationPass,
        blocked_classes_mask: u8,
        ephemeral: Option<&mut crate::runtime::read_planner::EphemeralPartialTraversal>,
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        meta: Option<&mut ReconciliationSelectionMeta>,
    ) -> Result<Vec<(Operation, ReconciliationService, bool)>> {
        self.reconciliation_select_candidates_in(
            config,
            lane,
            now(),
            pass,
            blocked_classes_mask,
            ephemeral,
            witnesses,
            meta,
            ReconciliationCursorMode::Persist,
        )?
        .into_iter()
        .map(|cand| {
            Ok((
                self.operation(cand.id)?
                    .context("recovery operation disappeared")?,
                cand.service,
                cand.blocking,
            ))
        })
        .collect()
    }

    #[cfg(test)]
    pub(crate) fn reconciliation_plan_filtered(
        &self,
        config: &Config,
        lane: LaneId,
        pass: &mut ReconciliationPass,
        blocked_classes_mask: u8,
        ephemeral: Option<&mut crate::runtime::read_planner::EphemeralPartialTraversal>,
    ) -> Result<Vec<(Operation, ReconciliationService)>> {
        Ok(self
            .reconciliation_plan_filtered_with_history(
                config,
                lane,
                pass,
                blocked_classes_mask,
                ephemeral,
                None,
                None,
            )?
            .into_iter()
            .map(|(op, service, _)| (op, service))
            .collect())
    }

    #[cfg(test)]
    fn reconciliation_candidates(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
    ) -> Result<Vec<i64>> {
        Ok(self
            .reconciliation_selection(config, lane, at)?
            .into_iter()
            .map(|(id, _)| id)
            .collect())
    }

    pub(super) fn reconciliation_schedule(&self, name: &str) -> Result<(i64, i64, bool)> {
        Ok(self
            .db
            .query_row(
                "SELECT next_at,COALESCE(CAST(cursor AS INTEGER),0),served_in_round
                FROM schedule WHERE kind=?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .unwrap_or_default())
    }

    fn set_reconciliation_cursor(&self, name: &str, cursor: i64) -> Result<()> {
        self.db.execute(
            "INSERT INTO schedule(kind,next_at,cursor) VALUES (?1,0,?2)
            ON CONFLICT(kind) DO UPDATE SET cursor=excluded.cursor
            WHERE schedule.cursor IS NOT excluded.cursor",
            params![name, cursor.to_string()],
        )?;
        Ok(())
    }

    fn reconciliation_database_stamp(&self) -> Result<(u64, i64)> {
        Ok((
            self.db.total_changes(),
            self.db.query_row("PRAGMA data_version", [], |r| r.get(0))?,
        ))
    }

    fn recheck_reconciliation_database(&self, pass: &mut ReconciliationPass) -> Result<()> {
        if pass.invalidated {
            return Ok(());
        }
        let current = self.reconciliation_database_stamp()?;
        if pass.database_stamp.is_some_and(|stamp| stamp != current) {
            pass.invalidated = true;
        } else {
            pass.database_stamp = Some(current);
        }
        Ok(())
    }
    // Called only around our bounded cursor or read/service writes, while the
    // caller still holds its IMMEDIATE transaction. Never renew data_version.
    fn reconciliation_own_writes(&self, pass: &mut ReconciliationPass, before: u64) {
        if let Some(stamp) = &mut pass.database_stamp {
            if stamp.0 != before {
                pass.invalidated = true;
            } else {
                stamp.0 = self.db.total_changes();
            }
        }
    }

    fn reconciliation_source_stamp(&self, lane: LaneId) -> Result<String> {
        // Only source identity and original deadlines cross this boundary.
        // Same-stamp/same-second assessment replacement is additionally fenced
        // by SQLite's existing change counters, not a full witness comparison.
        Ok(self.db.query_row(
            "SELECT json_array(
                (SELECT json_array(authority_epoch,generation,request_sequence,started_at,
                    observed_at,epoch,answered,fingerprint) FROM lane_observations WHERE lane=?1),
                (SELECT json_extract(policy,'$.lane_revisions.'||?1) FROM runtime_policy WHERE singleton=1),
                (SELECT CASE WHEN ?1='judge' THEN json_array(
                    json_extract(lane_participation,'$.judge.stamp'),
                    json_extract(lane_participation,'$.judge.assessment.observed_at'),
                    json_extract(lane_participation,'$.judge.assessment.valid_until'))
                ELSE json_array(
                    json_extract(lane_participation,'$.challenge_provenance.'||?1||'.stamp'),
                    json_extract(lane_participation,'$.challenge_provenance.'||?1||'.request_sequence'))
                END FROM runtime_state WHERE singleton=1))",
            [lane.as_str()], |r| r.get(0),
        )?)
    }

    #[cfg(test)]
    fn reconciliation_delayed(
        &self,
        config: &Config,
        lane: LaneId,
        id: i64,
        at: i64,
        pass: &mut ReconciliationPass,
    ) -> Result<bool> {
        Ok(matches!(
            self.reconciliation_delayed_eval(config, lane, id, at, true, None, pass)?,
            DelayedEval::Delayed(_)
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn reconciliation_delayed_eval(
        &self,
        config: &Config,
        lane: LaneId,
        id: i64,
        at: i64,
        automatic: bool,
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        pass: &mut ReconciliationPass,
    ) -> Result<DelayedEval> {
        let Some(fact) = self.load_page_fact_by_id(id)? else {
            return Ok(DelayedEval::Ordinary);
        };
        let snapshot = inspection::SnapshotFacts::load(&self.db, at)?;
        self.reconciliation_delayed_fact_in(
            DelayedFactContext {
                config,
                lane,
                fact: &fact,
                snapshot: &snapshot,
                at,
                automatic,
                witnesses,
            },
            pass,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_historical_receipt_deadline(
        config: &Config,
        fact: &inspection::PageFact,
        snapshot: &inspection::SnapshotFacts,
        stamp: &AdmissionStampSnapshot,
        context: &projection::RemoteWorkContext,
        witnesses: &HistoricalReceiptWitnessRing,
        automatic: bool,
        at: i64,
    ) -> Option<i64> {
        let witness = witnesses.validate_for_fact(fact, snapshot, stamp, at)?;
        let strict_epoch = fact.settlement_epoch?;
        let settlement_open = !snapshot.eval_settlement_closed(fact);
        let nonblocking =
            context.nonblocking(&fact.state, Some(strict_epoch), &fact.key) == Some(true);
        let capacity = context.decay_admission_open();
        let trusted = context.has_decay_provenance() && at >= context.context_at();
        let historical =
            context.historical_receipt_proven(config, strict_epoch, &fact.key, fact.updated_at, at);
        crate::decision::read_demand::history_elective_deadline(
            crate::decision::read_demand::HistoryInput {
                observed_open: true,
                settlement_open,
                historical,
                nonblocking,
                capacity,
                trusted,
                binding_current: true,
                automatic,
                last_success_s: witness.last_success_at,
                now_s: at,
                repeats: witness.repeats,
            },
        )
    }

    fn reconciliation_delayed_fact_in(
        &self,
        ctx: DelayedFactContext<'_>,
        pass: &mut ReconciliationPass,
        mut tx_state: Option<&mut SelectionDecayTxState>,
    ) -> Result<DelayedEval> {
        let DelayedFactContext {
            config,
            lane,
            fact,
            snapshot,
            at,
            automatic,
            witnesses,
        } = ctx;
        // Check if this row is a candidate for reversible historical open-receipt service (C5).
        // Both `Decay::Ordinary` fast returns (Exit #1 and Exit #2 below) MUST be bypassed for
        // candidate witnessed receipts so real authority, freshness, admission, and capacity
        // facts are acquired before calling `history_elective_deadline` (H3, M7).
        let has_receipt_witness =
            automatic && witnesses.is_some_and(|ring| ring.candidate_for_fact(fact).is_some());
        let fallback = if has_receipt_witness {
            DelayedEval::Promoted(fact.id)
        } else {
            DelayedEval::Ordinary
        };
        if pass.invalidated {
            return Ok(fallback);
        }
        let job_prefilter_delayed = match snapshot.eval_decay_prefilter(fact)? {
            Decay::Ordinary => false,
            Decay::Paced(_, due_at) if due_at <= at => false,
            Decay::Paced(..) | Decay::Retired => true,
        };
        if !job_prefilter_delayed && !has_receipt_witness {
            return Ok(DelayedEval::Ordinary);
        }
        let index = inspection::lane_index(lane);
        let already_verified = tx_state.as_ref().is_some_and(|tx| tx.stamps_verified);
        if !already_verified {
            self.recheck_reconciliation_database(pass)?;
            if pass.invalidated {
                return Ok(fallback);
            }
            let Some(config_revision) = config.lane_revision(lane).ok() else {
                pass.invalidated = true;
                return Ok(fallback);
            };
            let stamp: Option<AdmissionStampSnapshot> = self
                .db
                .query_row(
                    "SELECT c.generation,l.control_revision,a.authority_epoch FROM control c,lane_control l,runtime_authority a
                     WHERE c.singleton=1 AND a.singleton=1 AND l.lane=?1",
                    [lane.as_str()],
                    |r| {
                        Ok(AdmissionStampSnapshot {
                            account_generation: r.get(0)?,
                            lane_control_revision: r.get(1)?,
                            authority_epoch: r.get(2)?,
                            lane_config_revision: config_revision.clone(),
                        })
                    },
                )
                .optional()?;
            let Some(stamp) = stamp else {
                pass.invalidated = true;
                return Ok(fallback);
            };
            let work_revision = self.work_revision()?;
            let policy = (
                LaneId::ALL.map(|lane| config.mode(lane)),
                LaneId::ALL.map(|lane| config.participation(lane)),
                config.capabilities.answer.participation,
            );
            if pass
                .work_revision
                .is_some_and(|revision| revision != work_revision)
                || pass.policy.is_some_and(|captured| captured != policy)
            {
                pass.invalidated = true;
                return Ok(fallback);
            }
            pass.work_revision = Some(work_revision);
            pass.policy = Some(policy);
            let source = self.reconciliation_source_stamp(lane)?;
            if let Some(cached) = &pass.lanes[index] {
                if cached.stamp != stamp || cached.source != source {
                    pass.invalidated = true;
                    return Ok(fallback);
                }
            } else {
                let context = self.remote_observation_context(config, lane, at, true)?;
                if !context.has_decay_provenance() || at < context.context_at() {
                    pass.invalidated = true;
                    return Ok(fallback);
                }
                pass.lanes[index] = Some(ReconciliationLane {
                    stamp,
                    source,
                    context,
                    totals: None,
                });
            }
            if let Some(tx) = tx_state.as_deref_mut() {
                tx.stamps_verified = true;
            }
        }
        let cached = pass.lanes[index].as_mut().expect("initialized lane");
        if !cached.context.has_decay_provenance() || at < cached.context.context_at() {
            pass.invalidated = true;
            return Ok(fallback);
        }
        let admission_evaluated = tx_state.as_ref().is_some_and(|tx| tx.admission_evaluated);
        if !admission_evaluated {
            cached.context.set_admission_open(true);
            cached.context.set_strict_release_blocked(false);
            // Exit #2: bypassed when `has_receipt_witness` is true so real totals, admission,
            // and strict-release flags are computed before evaluating `history_elective_deadline`.
            if !has_receipt_witness
                && snapshot.eval_decay(fact, Some((config, &cached.context)))? == Decay::Ordinary
            {
                return Ok(DelayedEval::Ordinary);
            }
            if cached.totals.is_none() {
                let policy = config.participation(lane);
                cached.totals = Some(
                    if policy.mode == ParticipationMode::ParticipationFirst
                        && policy.max_unresolved_operations == CountLimit::Unbounded
                    {
                        Self::uncertainty_accounting(&self.db, config, lane, None, None, false)?
                    } else {
                        if pass.finite_totals.is_none() {
                            pass.finite_totals =
                                Some(accounting::reconciliation_totals(&self.db, config)?);
                        }
                        pass.finite_totals.as_ref().expect("initialized totals")[index].clone()
                    },
                );
            }
            let open = self.fresh_lane_admission_open(
                config,
                lane,
                cached.context.epoch(),
                at,
                cached.totals.as_mut().expect("initialized lane totals"),
            )?;
            let strict_blocked = self.account_strict_release_blocked(config)?;
            cached.context.set_admission_open(open);
            cached.context.set_strict_release_blocked(strict_blocked);
            if let Some(tx) = tx_state {
                tx.admission_evaluated = true;
            }
        }
        if snapshot.eval_decay(fact, Some((config, &cached.context)))? != Decay::Ordinary {
            return Ok(DelayedEval::Delayed(None));
        }
        if has_receipt_witness && let Some(ring) = witnesses {
            return match Self::eval_historical_receipt_deadline(
                config,
                fact,
                snapshot,
                &cached.stamp,
                &cached.context,
                ring,
                automatic,
                at,
            ) {
                Some(due_at) if due_at > at => Ok(DelayedEval::Delayed(Some(due_at))),
                // Valid witness whose elective tier has elapsed -> due for automatic recheck.
                Some(_) => Ok(DelayedEval::Ordinary),
                // Witness lost proof or failed validation -> promote back to ordinary service.
                None => Ok(DelayedEval::Promoted(fact.id)),
            };
        }
        Ok(DelayedEval::Ordinary)
    }

    #[cfg(test)]
    fn reconciliation_selection(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
    ) -> Result<Vec<(i64, ReconciliationService)>> {
        self.reconciliation_selection_in(config, lane, at, &mut ReconciliationPass::default())
    }

    #[cfg(test)]
    fn reconciliation_selection_in(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        pass: &mut ReconciliationPass,
    ) -> Result<Vec<(i64, ReconciliationService)>> {
        self.reconciliation_selection_filtered_in(config, lane, at, pass, 0, None, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconciliation_selection_filtered_in(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        pass: &mut ReconciliationPass,
        blocked_classes_mask: u8,
        ephemeral: Option<&mut crate::runtime::read_planner::EphemeralPartialTraversal>,
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        meta: Option<&mut ReconciliationSelectionMeta>,
    ) -> Result<Vec<(i64, ReconciliationService)>> {
        Ok(self
            .reconciliation_select_candidates_in(
                config,
                lane,
                at,
                pass,
                blocked_classes_mask,
                ephemeral,
                witnesses,
                meta,
                ReconciliationCursorMode::Persist,
            )?
            .into_iter()
            .map(|c| (c.id, c.service))
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    fn reconciliation_select_candidates_in(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        pass: &mut ReconciliationPass,
        blocked_classes_mask: u8,
        ephemeral: Option<&mut crate::runtime::read_planner::EphemeralPartialTraversal>,
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        mut meta: Option<&mut ReconciliationSelectionMeta>,
        cursor_mode: ReconciliationCursorMode,
    ) -> Result<Vec<ReconciliationCandidate>> {
        const AGGREGATE_BLOCKED_BIT: u8 = 1 << 7;
        let blocked_job =
            (blocked_classes_mask & (1 << crate::runtime::read_adapter::CLASS_JOB)) != 0;
        let blocked_receipt =
            (blocked_classes_mask & (1 << crate::runtime::read_adapter::CLASS_RECEIPT)) != 0;
        let aggregate_blocked = (blocked_classes_mask & AGGREGATE_BLOCKED_BIT) != 0;
        // Pre-selection pressure gate (H1): when aggregate or both recovery classes are
        // blocked, skip selection completely with ZERO SQLite cursor writes.
        if aggregate_blocked || (blocked_job && blocked_receipt) {
            return Ok(Vec::new());
        }

        let partial_class = blocked_job ^ blocked_receipt;
        let persist_all = cursor_mode == ReconciliationCursorMode::Persist;
        let mut eph_work = ephemeral.as_deref().copied();
        if persist_all
            && !partial_class
            && let Some(eph) = eph_work.as_mut()
        {
            eph.reset();
        }

        // Selection may advance past ineligible rows, but only a successful
        // claim may consume an eligible fair or missing candidate. Arbitration
        // peeks run on a deferred snapshot and commit empty-page cursor progress
        // only in a separate immediate transaction when zero candidates matched.
        let behavior = if persist_all {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        };
        let tx = rusqlite::Transaction::new_unchecked(&self.db, behavior)?;
        if pass.database_stamp.is_some() {
            self.recheck_reconciliation_database(pass)?;
        }
        let recent_name = format!("reconciliation:{}", lane.as_str());
        let fair_name = format!("reconciliation:fair:{}", lane.as_str());
        let missing_name = format!("reconciliation:missing:{}", lane.as_str());
        let head_name = format!("reconciliation:head:{}", lane.as_str());
        let mut recent_cursor = None;
        let mut head_cursor = None;
        let mut fair_cursor = None;
        let mut missing_cursor = None;
        let recent = self.reconciliation_schedule(&recent_name)?;
        let fair = self.reconciliation_schedule(&fair_name)?;
        if recent.0 > at && fair.0 > at {
            return Ok(Vec::new());
        }
        let missing = self.reconciliation_schedule(&missing_name)?;
        let identity: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity)?;
        let authority = format!(
            "{}\n{}",
            identity["chain"].as_str().unwrap_or_default(),
            identity["address"].as_str().unwrap_or_default()
        );
        let origin = canonical_origin(
            identity["base_url"]
                .as_str()
                .context("journal origin missing")?,
        )?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let snapshot = inspection::SnapshotFacts::load(&self.db, at)?;
        let reconciliation_sql = reconciliation_select_sql();
        let mut stmt = self.db.prepare(&reconciliation_sql)?;
        let mut tx_state = SelectionDecayTxState::default();
        let lane_idx = inspection::lane_index(lane);
        let mut uncached_blocking_ctx: Option<projection::RemoteWorkContext> = None;
        type PagePick = (Option<(i64, i64, bool)>, i64);
        let mut select = |cursor: i64, exclude: i64, missing_only: bool| -> Result<PagePick> {
            let mut page = |ceiling| -> Result<PagePick> {
                let mut rows = stmt.query(params![
                    lane.as_str(),
                    at,
                    ceiling,
                    authority,
                    origin_bare,
                    origin_slash,
                    RECONCILIATION_PAGE_SIZE as i64
                ])?;
                let mut candidate = None;
                let mut last = 0;
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let missing: bool = row.get(1)?;
                    let eligible: bool = row.get(2)?;
                    last = id;
                    if id == exclude || missing != missing_only || !eligible {
                        continue;
                    }
                    // Column 7 is `o.txid`: `Some` => receipt read, `None` => job read.
                    if partial_class {
                        let is_receipt = row.get::<_, Option<String>>(7)?.is_some();
                        if (is_receipt && blocked_receipt) || (!is_receipt && blocked_job) {
                            continue;
                        }
                    }
                    let fact = inspection::PageFact::from_row_with_id(id, row, 3)?;
                    if !snapshot.eval_settlement_closed(&fact) {
                        match self.reconciliation_delayed_fact_in(
                            DelayedFactContext {
                                config,
                                lane,
                                fact: &fact,
                                snapshot: &snapshot,
                                at,
                                automatic: true,
                                witnesses,
                            },
                            pass,
                            Some(&mut tx_state),
                        )? {
                            DelayedEval::Delayed(due_opt) => {
                                if let (Some(due_at), Some(m)) = (due_opt, meta.as_deref_mut())
                                    && !m
                                        .delayed_historical
                                        .iter()
                                        .any(|(existing, _)| *existing == id)
                                {
                                    m.delayed_historical.push((id, due_at));
                                }
                            }
                            DelayedEval::Promoted(op_id) => {
                                if let Some(m) = meta.as_deref_mut()
                                    && !m.promoted_ops.contains(&op_id)
                                {
                                    m.promoted_ops.push(op_id);
                                }
                                let row_due_at = fact.read.map_or(fact.next_at, |r| {
                                    fact.next_at.max(r.local).max(r.server).max(r.retained)
                                });
                                let cached_ctx = (!pass.invalidated)
                                    .then(|| pass.lanes[lane_idx].as_ref().map(|l| &l.context))
                                    .flatten();
                                let blocking = self.classify_candidate_blocking(
                                    config,
                                    lane,
                                    at,
                                    &fact,
                                    cached_ctx,
                                    &mut uncached_blocking_ctx,
                                )?;
                                candidate = Some((id, row_due_at, blocking));
                                break;
                            }
                            DelayedEval::Ordinary => {
                                let row_due_at = fact.read.map_or(fact.next_at, |r| {
                                    fact.next_at.max(r.local).max(r.server).max(r.retained)
                                });
                                let cached_ctx = (!pass.invalidated)
                                    .then(|| pass.lanes[lane_idx].as_ref().map(|l| &l.context))
                                    .flatten();
                                let blocking = self.classify_candidate_blocking(
                                    config,
                                    lane,
                                    at,
                                    &fact,
                                    cached_ctx,
                                    &mut uncached_blocking_ctx,
                                )?;
                                candidate = Some((id, row_due_at, blocking));
                                break;
                            }
                        }
                    }
                }
                Ok((candidate, last))
            };
            let result = page(if cursor > 0 { cursor - 1 } else { i64::MAX })?;
            // An exhausted walk wraps at most once, never until a match.
            if result.1 == 0 && cursor > 0 {
                page(i64::MAX)
            } else {
                Ok(result)
            }
        };
        let mut candidates: Vec<ReconciliationCandidate> = Vec::with_capacity(2);
        if recent.0 <= at {
            let head = self.reconciliation_schedule(&head_name)?.1;
            let newest = self
                .db
                .query_row(
                    "SELECT id FROM operations INDEXED BY operations_reconciliation
                    WHERE kind=?1 AND state IN ('queued','unknown','included_pending','confirmed')
                    AND (job_id IS NOT NULL OR txid IS NOT NULL)
                    ORDER BY id DESC LIMIT 1",
                    [lane.as_str()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .unwrap_or(0);
            if partial_class {
                // Partial-class ephemeral traversal (H3): keep descending pagination progress
                // in memory so blocked heads do not starve older eligible opposite-class rows,
                // and NEVER advance persisted `head_cursor` or `recent_cursor` past blocked work.
                let cursor = if let Some(eph) = eph_work.as_mut() {
                    if newest > eph.seen_newest_id {
                        eph.seen_newest_id = newest;
                        eph.recent_continuation_cursor = 0;
                    }
                    if eph.recent_continuation_cursor > 0 {
                        eph.recent_continuation_cursor
                    } else if newest > head {
                        0
                    } else {
                        recent.1
                    }
                } else if newest > head {
                    0
                } else {
                    recent.1
                };
                let (candidate, last) = select(cursor, 0, false)?;
                if let Some(eph) = eph_work.as_mut() {
                    eph.recent_continuation_cursor =
                        candidate.map_or(last, |(id, _, _)| id.saturating_add(1));
                }
                if let Some((id, row_due_at, blocking)) = candidate {
                    candidates.push(ReconciliationCandidate {
                        id,
                        service: ReconciliationService::Recent,
                        due_at: row_due_at.max(recent.0),
                        blocking,
                    });
                }
            } else {
                // New work jumps ahead immediately; otherwise continue the recent
                // walk rather than repeatedly classifying the newest missing page.
                let cursor = if newest > head { 0 } else { recent.1 };
                let (candidate, last) = select(cursor, 0, false)?;
                // Keep ready recent work on its reserved cadence. Only an empty
                // eligible page advances this walk; ordinary history has its own.
                recent_cursor = Some(candidate.map_or(last, |(id, _, _)| id.saturating_add(1)));
                if newest > head {
                    head_cursor = Some(newest);
                }
                if let Some((id, row_due_at, blocking)) = candidate {
                    candidates.push(ReconciliationCandidate {
                        id,
                        service: ReconciliationService::Recent,
                        due_at: row_due_at.max(recent.0),
                        blocking,
                    });
                }
            }
        }
        if fair.0 <= at {
            let exclude = candidates.first().map_or(0, |c| c.id);
            if partial_class {
                let fair_start = eph_work
                    .as_ref()
                    .filter(|e| e.fair_continuation_cursor > 0)
                    .map_or(fair.1, |e| e.fair_continuation_cursor);
                let (ordinary, ordinary_last) = select(fair_start, exclude, false)?;
                let historical = if missing.0 <= at && (!fair.2 || ordinary.is_none()) {
                    let missing_start = eph_work
                        .as_ref()
                        .filter(|e| e.missing_continuation_cursor > 0)
                        .map_or(missing.1, |e| e.missing_continuation_cursor);
                    let (candidate, last) = select(missing_start, exclude, true)?;
                    if let Some(eph) = eph_work.as_mut() {
                        eph.missing_continuation_cursor =
                            candidate.map_or(last, |(id, _, _)| id.saturating_add(1));
                    }
                    candidate
                } else {
                    None
                };
                if let Some(eph) = eph_work.as_mut() {
                    eph.fair_continuation_cursor =
                        ordinary.map_or(ordinary_last, |(id, _, _)| id.saturating_add(1));
                }
                if let Some((id, row_due_at, selected_blocking)) = historical.or(ordinary) {
                    let (service, sched_due, blocking) = if historical.is_some() {
                        (ReconciliationService::Missing, fair.0.max(missing.0), false)
                    } else {
                        (ReconciliationService::Fair, fair.0, selected_blocking)
                    };
                    candidates.push(ReconciliationCandidate {
                        id,
                        service,
                        due_at: row_due_at.max(sched_due),
                        blocking,
                    });
                }
            } else {
                let (ordinary, ordinary_last) = select(fair.1, exclude, false)?;
                let historical = if missing.0 <= at && (!fair.2 || ordinary.is_none()) {
                    let (candidate, last) = select(missing.1, exclude, true)?;
                    missing_cursor =
                        Some(candidate.map_or(last, |(id, _, _)| id.saturating_add(1)));
                    candidate
                } else {
                    None
                };
                fair_cursor =
                    Some(ordinary.map_or(ordinary_last, |(id, _, _)| id.saturating_add(1)));
                if let Some((id, row_due_at, selected_blocking)) = historical.or(ordinary) {
                    let (service, sched_due, blocking) = if historical.is_some() {
                        (ReconciliationService::Missing, fair.0.max(missing.0), false)
                    } else {
                        (ReconciliationService::Fair, fair.0, selected_blocking)
                    };
                    candidates.push(ReconciliationCandidate {
                        id,
                        service,
                        due_at: row_due_at.max(sched_due),
                        blocking,
                    });
                }
            }
        }
        // With one free flight, the older unserved cadence wins. Claiming it
        // moves its durable deadline behind the other cadence, including after
        // restart; fresh arrivals cannot permanently monopolize the free slot.
        if candidates.len() == 2 && fair.0 < recent.0 {
            candidates.swap(0, 1);
        }
        drop(stmt);
        let commit_cursors = persist_all || candidates.is_empty();
        if commit_cursors && let (Some(dst), Some(updated)) = (ephemeral, eph_work) {
            *dst = updated;
        }
        if persist_all {
            // Delay our cursor writes until all source reuse checks have finished.
            let before_writes = self.db.total_changes();
            if !partial_class {
                for (name, cursor) in [
                    (&recent_name, recent_cursor),
                    (&head_name, head_cursor),
                    (&fair_name, fair_cursor),
                    (&missing_name, missing_cursor),
                ] {
                    if let Some(cursor) = cursor {
                        self.set_reconciliation_cursor(name, cursor)?;
                    }
                }
            }
            self.reconciliation_own_writes(pass, before_writes);
            tx.commit()?;
        } else if candidates.is_empty()
            && !partial_class
            && (recent_cursor.is_some()
                || head_cursor.is_some()
                || fair_cursor.is_some()
                || missing_cursor.is_some())
        {
            // Release the deferred read snapshot before opening an immediate write
            // transaction to advance past an entirely ineligible 64-row page.
            drop(tx);
            let write_tx =
                rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
            let before_writes = self.db.total_changes();
            for (name, cursor) in [
                (&recent_name, recent_cursor),
                (&head_name, head_cursor),
                (&fair_name, fair_cursor),
                (&missing_name, missing_cursor),
            ] {
                if let Some(cursor) = cursor {
                    self.set_reconciliation_cursor(name, cursor)?;
                }
            }
            self.reconciliation_own_writes(pass, before_writes);
            write_tx.commit()?;
        }
        Ok(candidates)
    }

    fn classify_candidate_blocking(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        fact: &inspection::PageFact,
        cached_context: Option<&projection::RemoteWorkContext>,
        uncached: &mut Option<projection::RemoteWorkContext>,
    ) -> Result<bool> {
        if fact.state == "confirmed" {
            return Ok(false);
        }
        if let Some(ctx) = cached_context {
            return Ok(ctx.blocking_current(config, &fact.state, fact.epoch, &fact.key));
        }
        if uncached.is_none() {
            *uncached = Some(self.remote_observation_context(config, lane, at, true)?);
        }
        Ok(uncached
            .as_ref()
            .expect("initialized blocking context")
            .blocking_current(config, &fact.state, fact.epoch, &fact.key))
    }

    pub(crate) fn manual_recovery_read_started(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        flight: (u64, u64),
    ) -> Result<bool> {
        self.manual_recovery_read_started_at(config, lane, key, now(), flight)
    }

    fn manual_recovery_read_started_at(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        at: i64,
        flight: (u64, u64),
    ) -> Result<bool> {
        self.reconciliation_claim_with_pass(
            config,
            lane,
            key,
            ReconciliationClaim {
                at,
                service: None,
                flight: Some(flight),
                allow_closed_settlement: true,
                automatic: false,
                witnesses: None,
            },
            &mut ReconciliationPass::default(),
            None,
        )
    }

    fn record_reconciliation_flight_provenance(
        &self,
        operation_id: i64,
        binding_revision: i64,
        phase: ReadPhase,
        at: i64,
        flight: Option<(u64, u64)>,
    ) -> Result<()> {
        let mut p = self.binding_provenance_at(operation_id, binding_revision, at)?;
        if phase == ReadPhase::Receipt {
            p.bound_since = None;
            p.last_result_at = None;
            p.last_status = None;
        }
        if phase != ReadPhase::Job
            || flight.is_none()
            || p.observer_authority_epoch != flight.map(|f| f.0)
            || p.active_request_sequence.is_some()
        {
            p.consecutive_404 = 0;
        }
        p.observer_authority_epoch = flight.map(|f| f.0);
        p.active_request_sequence = flight.map(|f| f.1);
        self.save_reconciliation_provenance(operation_id, &p)
    }

    pub(crate) fn reconciliation_read_started(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        authority_epoch: u64,
        request_sequence: u64,
        pass: &mut ReconciliationPass,
    ) -> Result<bool> {
        self.reconciliation_claim_with_pass(
            config,
            lane,
            key,
            ReconciliationClaim {
                at: now(),
                service: None,
                flight: Some((authority_epoch, request_sequence)),
                allow_closed_settlement: false,
                automatic: false,
                witnesses: None,
            },
            pass,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconciliation_read_claimed_with_history(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        service: ReconciliationService,
        (authority_epoch, request_sequence): (u64, u64),
        witnesses: Option<&HistoricalReceiptWitnessRing>,
        pass: &mut ReconciliationPass,
        promoted: Option<&mut bool>,
    ) -> Result<bool> {
        self.reconciliation_claim_with_pass(
            config,
            lane,
            key,
            ReconciliationClaim {
                at: now(),
                service: Some(service),
                flight: Some((authority_epoch, request_sequence)),
                allow_closed_settlement: false,
                automatic: true,
                witnesses,
            },
            pass,
            promoted,
        )
    }

    #[cfg(test)]
    fn reconciliation_read_started_at(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        at: i64,
    ) -> Result<bool> {
        self.reconciliation_claim_at(config, lane, key, at, None)
    }

    #[cfg(test)]
    fn reconciliation_claim_at(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        at: i64,
        service: Option<ReconciliationService>,
    ) -> Result<bool> {
        self.reconciliation_claim_at_stamped(config, lane, key, at, service, None)
    }

    #[cfg(test)]
    fn reconciliation_claim_at_stamped(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        at: i64,
        service: Option<ReconciliationService>,
        flight: Option<(u64, u64)>,
    ) -> Result<bool> {
        self.reconciliation_claim_with_pass(
            config,
            lane,
            key,
            ReconciliationClaim {
                at,
                service,
                flight,
                allow_closed_settlement: false,
                automatic: service.is_some(),
                witnesses: None,
            },
            &mut ReconciliationPass::default(),
            None,
        )
    }

    fn reconciliation_claim_with_pass(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        claim: ReconciliationClaim<'_>,
        pass: &mut ReconciliationPass,
        promoted: Option<&mut bool>,
    ) -> Result<bool> {
        let ReconciliationClaim {
            at,
            service,
            flight,
            allow_closed_settlement,
            automatic,
            witnesses,
        } = claim;
        self.continuity()?;
        let ReadKey::Operation { operation_id, .. } = key else {
            bail!("reconciliation requires an operation binding");
        };
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if pass.database_stamp.is_some() {
            self.recheck_reconciliation_database(pass)?;
        }
        if !self.read_current(key)? {
            return Ok(false);
        }
        if let Some((epoch, _)) = flight {
            let current: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_authority WHERE singleton=1 AND authority_epoch=?1)",[epoch],|r|r.get(0))?;
            if !current {
                return Ok(false);
            }
        }
        let settlement_epoch_sql = sql_strict_solver_epoch_expr("o.request");
        let (next_at, missing, state, has_tx, updated_at, settlement_epoch): (
            i64,
            bool,
            String,
            bool,
            i64,
            Option<u64>,
        ) = self.db.query_row(
            &format!(
                "SELECT o.next_at,COALESCE(o.txid IS NULL AND r.status=404 AND r.failures>=2,0),
                        o.state,o.txid IS NOT NULL,o.updated_at,{settlement_epoch_sql}
                 FROM operations o LEFT JOIN read_state r
                     ON r.operation_id=o.id AND r.binding_revision=o.binding_revision AND r.retired=0
                     AND r.purpose=CASE WHEN o.txid IS NOT NULL THEN 'receipt' ELSE 'job' END
                 WHERE o.id=?1 AND o.kind=?2"
            ),
            params![operation_id, lane.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )?;
        let recent_name = format!("reconciliation:{}", lane.as_str());
        let fair_name = format!("reconciliation:fair:{}", lane.as_str());
        let missing_name = format!("reconciliation:missing:{}", lane.as_str());
        let recent = self.reconciliation_schedule(&recent_name)?;
        let service = service.unwrap_or(if missing {
            ReconciliationService::Missing
        } else if recent.0 > at {
            ReconciliationService::Fair
        } else {
            ReconciliationService::Recent
        });
        let fair = service != ReconciliationService::Recent;
        if missing != (service == ReconciliationService::Missing)
            || next_at > at
            || (!fair && recent.0 > at)
            || (fair && self.reconciliation_schedule(&fair_name)?.0 > at)
            || (missing && self.reconciliation_schedule(&missing_name)?.0 > at)
        {
            return Ok(false);
        }
        let (_, purpose, _, remote) = self.read_parts(key)?;
        let endpoint = if purpose == "receipt" {
            Endpoint::Receipt
        } else {
            Endpoint::Job
        };
        if self.request_not_before(config, endpoint, remote.as_deref())? > at {
            return Ok(false);
        }
        if self.read_backoff(key)?.next_at > at {
            return Ok(false);
        }
        if !allow_closed_settlement && purpose == "receipt" && state == "confirmed" && has_tx {
            let latest_epoch = Self::latest_observed_epoch_in(&self.db)?;
            if crate::decision::reconciliation::closed(
                crate::decision::reconciliation::Settlement {
                    confirmed: true,
                    tx: true,
                    epoch: settlement_epoch,
                    latest: latest_epoch,
                    updated: updated_at,
                    now: at,
                },
            ) {
                return Ok(false);
            }
        }
        match self.reconciliation_delayed_eval(
            config,
            lane,
            *operation_id,
            at,
            automatic,
            witnesses,
            pass,
        )? {
            DelayedEval::Delayed(_) => return Ok(false),
            DelayedEval::Promoted(_) => {
                if let Some(flag) = promoted {
                    *flag = true;
                }
            }
            DelayedEval::Ordinary => {}
        }
        let before_writes = self.db.total_changes();
        if !self.start_read_in(key, at)? {
            return Ok(false);
        }
        if let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        {
            self.record_reconciliation_flight_provenance(
                *operation_id,
                *binding_revision,
                *phase,
                at,
                flight,
            )?;
        }
        let schedule = config.schedule(lane);
        let interval = schedule
            .queued_job_polling
            .map_or(schedule.retry_seconds, |policy| policy.initial_seconds)
            .max(1);
        let deadline = |seconds: u64| {
            at.saturating_add(seconds.min(i64::MAX as u64) as i64)
                .saturating_add(1)
        };
        let name = if fair { &fair_name } else { &recent_name };
        tx.execute(
            "INSERT INTO schedule(kind,next_at,served_in_round) VALUES (?1,?2,?3)
            ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at,
                served_in_round=excluded.served_in_round",
            params![name, deadline(interval), missing],
        )?;
        let cursor_name = match service {
            ReconciliationService::Recent => None,
            ReconciliationService::Fair => Some(&fair_name),
            ReconciliationService::Missing => Some(&missing_name),
        };
        if let Some(cursor_name) = cursor_name {
            // A captured run-once batch may outlive a later selection. Do not
            // rewind a different walk when claiming that older snapshot.
            tx.execute(
                "UPDATE schedule SET cursor=?2 WHERE kind=?1 AND CAST(cursor AS INTEGER)=?3",
                params![
                    cursor_name,
                    operation_id.to_string(),
                    operation_id.saturating_add(1)
                ],
            )?;
        }
        if missing {
            tx.execute(
                "INSERT INTO schedule(kind,next_at) VALUES (?1,?2)
                ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
                params![
                    missing_name,
                    deadline(schedule.backoff_max_seconds.max(interval))
                ],
            )?;
        }
        self.reconciliation_own_writes(pass, before_writes);
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn wake_delay(&self, config: &Config, fallback: u64) -> Result<u64> {
        self.wake_delay_at(config, fallback, now())
    }

    fn wake_delay_at(&self, config: &Config, fallback: u64, current: i64) -> Result<u64> {
        let mut deadline = current.saturating_add(fallback.min(i64::MAX as u64) as i64);
        for lane in [LaneId::Answer, LaneId::Judge, LaneId::Mine] {
            if config.mode(lane) != Mode::Off {
                let key = ReadKey::Discovery {
                    lane,
                    source: if lane == LaneId::Judge {
                        DiscoverySource::Assignments
                    } else {
                        DiscoverySource::Challenge
                    },
                };
                let backoff = self.read_backoff(&key)?;
                let has_targeted_wait: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM operations WHERE kind=?1 AND state='prepared')",
                    [lane.as_str()],
                    |row| row.get(0),
                )?;
                let next = if has_targeted_wait {
                    self.discovery_next_at(config, lane, &backoff)?
                } else {
                    self.ordinary_discovery_next_at(config, lane, &backoff, current)?
                };
                if next > current {
                    deadline = deadline.min(next);
                }
            }
            // Probe lane presence, not every retained resource floor. Selection
            // and claim still enforce those floors; the configured cadence is
            // a conservative wake bound while an unfinished walk has work.
            let pending: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations INDEXED BY operations_reconciliation
                WHERE kind=?1 AND state IN ('queued','unknown','included_pending','confirmed')
                AND (job_id IS NOT NULL OR txid IS NOT NULL))",
                [lane.as_str()],
                |row| row.get(0),
            )?;
            if pending {
                let schedule = config.schedule(lane);
                let interval = schedule
                    .queued_job_polling
                    .map_or(schedule.retry_seconds, |policy| policy.initial_seconds)
                    .max(1);
                deadline =
                    deadline.min(current.saturating_add(interval.min(i64::MAX as u64) as i64));
                for name in [
                    format!("reconciliation:{}", lane.as_str()),
                    format!("reconciliation:fair:{}", lane.as_str()),
                    format!("reconciliation:missing:{}", lane.as_str()),
                ] {
                    let next = self.reconciliation_schedule(&name)?.0;
                    if next > current {
                        deadline = deadline.min(next);
                    }
                }
            }
        }
        let restriction: Option<i64> = self
            .db
            .query_row(
                "SELECT not_before FROM request_restrictions WHERE not_before>?1
                ORDER BY not_before LIMIT 1",
                [current],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(next) = restriction {
            deadline = deadline.min(next);
        }
        Ok(deadline.saturating_sub(current).max(1) as u64)
    }

    pub(crate) fn set_authority_epoch(&self, authority_epoch: u64) -> Result<()> {
        self.continuity()?;
        self.db.execute(
            "INSERT INTO runtime_authority VALUES(1,?1)
            ON CONFLICT(singleton) DO UPDATE SET authority_epoch=excluded.authority_epoch",
            [authority_epoch],
        )?;
        Ok(())
    }

    pub(crate) fn observe_lane(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
        admission: &AdmissionStampSnapshot,
    ) -> Result<bool> {
        self.observe_lane_in(lane, stamp, observation, Some(admission))
    }

    #[cfg(test)]
    pub(crate) fn seed_lane_observation_for_test(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
    ) -> Result<bool> {
        self.observe_lane_in(lane, stamp, observation, None)
    }

    fn observe_lane_in(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
        admission: Option<&AdmissionStampSnapshot>,
    ) -> Result<bool> {
        let LaneObservation {
            epoch,
            answered,
            fingerprint,
            challenge,
        } = observation;
        let LaneObservationStamp {
            authority_epoch,
            generation,
            request_sequence,
            started_at,
            completed_at,
        } = stamp;
        self.continuity()?;
        if lane == LaneId::Judge {
            bail!("judge has no challenge snapshot");
        }
        if completed_at < started_at {
            bail!("snapshot completion precedes request start");
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if let Some(admission) = admission
            && (generation != admission.account_generation
                || authority_epoch != admission.authority_epoch
                || !Self::observation_stamp_matches(&tx, lane, admission)?)
        {
            return Ok(false);
        }
        let previous: Option<(u64, bool, bool)> = tx
            .query_row(
                "SELECT epoch,answered,authority_epoch=?2 AND generation=?3 AND fingerprint=?4
                 FROM lane_observations WHERE lane=?1",
                params![lane.as_str(), authority_epoch, generation, fingerprint],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let changed=tx.execute("INSERT INTO lane_observations SELECT ?1,?2,?3,?4,?5,?6,?7,?6,?8,?9,?10
            WHERE EXISTS(SELECT 1 FROM control WHERE generation=?3)
              AND EXISTS(SELECT 1 FROM runtime_authority WHERE authority_epoch=?2)
            ON CONFLICT(lane) DO UPDATE SET authority_epoch=excluded.authority_epoch,generation=excluded.generation,
            request_sequence=excluded.request_sequence,started_at=excluded.started_at,observed_at=excluded.observed_at,
            epoch=excluded.epoch,first_observed_at=CASE WHEN epoch=excluded.epoch THEN first_observed_at ELSE excluded.first_observed_at END,
            answered=excluded.answered,fingerprint=excluded.fingerprint,challenge=excluded.challenge
            WHERE excluded.epoch>=epoch AND (excluded.authority_epoch!=authority_epoch OR
                (excluded.authority_epoch=authority_epoch AND excluded.generation>=generation AND excluded.request_sequence>request_sequence))",
            params![lane.as_str(),authority_epoch,generation,request_sequence,started_at,completed_at,epoch,answered,fingerprint,serde_json::to_string(challenge)?])?;
        // Latest freshness and the epoch's original start stay in the
        // lane-keyed snapshot. History keeps applied transitions, not every
        // refresh of identical evidence, and one copy of each rejected shape.
        // Existing historical rows and operation/accounting proof are untouched.
        if changed == 1 && previous != Some((epoch, answered, true)) {
            tx.execute(
                "INSERT OR IGNORE INTO lane_observation_evidence VALUES (?1,?2,?3,?4,?5,?6,?7,1)",
                params![
                    lane.as_str(),
                    authority_epoch,
                    generation,
                    request_sequence,
                    completed_at,
                    epoch,
                    fingerprint
                ],
            )?;
        } else if changed == 0 {
            tx.execute(
                "INSERT OR IGNORE INTO lane_observation_evidence
                 SELECT ?1,?2,?3,?4,?5,?6,?7,0
                 WHERE NOT EXISTS(SELECT 1 FROM lane_observation_evidence INDEXED BY lane_observation_rejected
                    WHERE lane=?1 AND authority_epoch=?2 AND generation=?3
                    AND epoch=?6 AND fingerprint=?7 AND applied=0)",
                params![lane.as_str(), authority_epoch, generation, request_sequence, completed_at, epoch, fingerprint],
            )?;
        }
        if changed == 1 {
            let path = format!("$.challenge_provenance.{}", lane.as_str());
            if let Some(stamp) = admission {
                tx.execute(
                    "UPDATE runtime_state SET lane_participation=json_set(
                    COALESCE(lane_participation,'{}'),?1,json(?2)) WHERE singleton=1",
                    params![
                        path,
                        serde_json::to_string(
                            &json!({"stamp":stamp,"request_sequence":request_sequence})
                        )?
                    ],
                )?;
            } else {
                // An unstamped/manual observation cannot inherit an earlier
                // observation's lane-configuration continuity.
                tx.execute(
                    "UPDATE runtime_state SET lane_participation=json_remove(
                    COALESCE(lane_participation,'{}'),?1) WHERE singleton=1",
                    [path],
                )?;
            }
            if previous.map(|p| p.0) != Some(epoch) {
                tx.execute(
                    "INSERT INTO events(at,code,kind) VALUES(?1,'epoch_observed',?2)",
                    params![completed_at, lane.as_str()],
                )?;
            }
            if previous.map(|p| (p.0, p.1)) != Some((epoch, answered)) {
                tx.execute(
                    "INSERT INTO events(at,code,kind) VALUES(?1,?2,?3)",
                    params![
                        completed_at,
                        if answered {
                            "challenge_answered"
                        } else {
                            "challenge_unanswered"
                        },
                        lane.as_str()
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    pub(crate) fn lane_observation(&self, lane: LaneId) -> Result<Option<Value>> {
        self.db.query_row("SELECT authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge
            FROM lane_observations WHERE lane=?1",[lane.as_str()],|r|Ok((json!({"lane":lane,"authority_epoch":r.get::<_,u64>(0)?,"generation":r.get::<_,i64>(1)?,
                "request_sequence":r.get::<_,u64>(2)?,"started_at":r.get::<_,i64>(3)?,"observed_at":r.get::<_,i64>(4)?,"epoch":r.get::<_,u64>(5)?,
                "first_observed_at":r.get::<_,i64>(6)?,"answered":r.get::<_,bool>(7)?,"fingerprint":r.get::<_,String>(8)?,"basis":"lane_authenticated_observation"}),r.get::<_,String>(9)?)))
            .optional()?.map(|(mut value,challenge)| -> Result<Value>{value["challenge"]=serde_json::from_str(&challenge)?;Ok(value)}).transpose()
    }
}

#[cfg(test)]
#[path = "reconciliation_tests.rs"]
mod tests;
