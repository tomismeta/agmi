use super::*;
use crate::endpoints::Endpoint;
use crate::solver::contract::{NativeAttemptCompletion, NativeOutcome};

pub(super) struct LaneDecayCache<'a> {
    pub(super) per_lane_totals: &'a mut [Option<UncertaintyAccounting>; LaneId::COUNT],
    pub(super) finite_totals: &'a mut Option<[UncertaintyAccounting; LaneId::COUNT]>,
    pub(super) strict_blocked: &'a mut Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct LanePendingWorkTotals {
    pub background: u64,
    pub bound: u64,
    pub automatic: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PendingWorkTotals {
    pub total: u64,
    pub current: u64,
    pub blocker: u64,
    pub historical: u64,
    pub historical_retired_404: u64,
    pub historical_unbound_unknown: u64,
    pub historical_acknowledged_unknown: u64,
    pub historical_uncertainty_aged: u64,
    pub historical_unacknowledged_aged_unknown: u64,
    pub live_unknown: u64,
    pub settlement_window_closed: u64,
    pub nonblocking_background: u64,
    pub background_retained: u64,
    pub required_for_current_work: u64,
    pub by_lane: std::collections::BTreeMap<String, LanePendingWorkTotals>,
    pub by_status: std::collections::BTreeMap<String, u64>,
    pub oldest_operation_id: Option<i64>,
    pub oldest_created_at: Option<i64>,
    pub oldest_blocked_since: Option<i64>,
    pub earliest_model_deadline: Option<i64>,
    pub earliest_http_deadline: Option<i64>,
    pub earliest_pending_execution_deadline: Option<i64>,
    pub earliest_next_at: Option<i64>,
    pub earliest_retry_not_before: Option<i64>,
}

impl Default for PendingWorkTotals {
    fn default() -> Self {
        let mut by_lane = std::collections::BTreeMap::new();
        for lane in LaneId::NAMES {
            by_lane.insert(lane.to_owned(), LanePendingWorkTotals::default());
        }
        Self {
            total: 0,
            current: 0,
            blocker: 0,
            historical: 0,
            historical_retired_404: 0,
            historical_unbound_unknown: 0,
            historical_acknowledged_unknown: 0,
            historical_uncertainty_aged: 0,
            historical_unacknowledged_aged_unknown: 0,
            live_unknown: 0,
            settlement_window_closed: 0,
            nonblocking_background: 0,
            background_retained: 0,
            required_for_current_work: 0,
            by_lane,
            by_status: std::collections::BTreeMap::new(),
            oldest_operation_id: None,
            oldest_created_at: None,
            oldest_blocked_since: None,
            earliest_model_deadline: None,
            earliest_http_deadline: None,
            earliest_pending_execution_deadline: None,
            earliest_next_at: None,
            earliest_retry_not_before: None,
        }
    }
}

fn min_opt(slot: &mut Option<i64>, candidate: Option<i64>) {
    if let Some(v) = candidate {
        *slot = Some(slot.map_or(v, |p| p.min(v)));
    }
}

fn observation_rank(obs: &Value, at: i64) -> i64 {
    match obs["status"].as_str() {
        Some("in_flight") => i64::MIN,
        Some("retired" | "settlement_window_closed") => i64::MAX,
        _ => obs["not_before"].as_i64().filter(|&t| t > at).unwrap_or(at),
    }
}

fn witness_tier(
    base: u8,
    op_id: i64,
    best_selected: &[Option<(i64, i64)>; LaneId::COUNT],
    best_missing: &[Option<(i64, i64)>; LaneId::COUNT],
) -> u8 {
    if best_selected
        .iter()
        .any(|slot| slot.is_some_and(|(_, best_id)| best_id == op_id))
        || best_missing
            .iter()
            .any(|slot| slot.is_some_and(|(_, best_id)| best_id == op_id))
    {
        base.max(2)
    } else {
        base
    }
}

fn row_nonblocking_and_historical(
    fact: &inspection::PageFact,
    settlement_closed: bool,
    historical_unbound_unknown: bool,
    retired_404: bool,
    latest_observed_epoch: Option<u64>,
    context: Option<&RemoteWorkContext>,
    at: i64,
) -> (Option<bool>, bool, bool) {
    let nonblocking_flat = context.and_then(|ctx| {
        if settlement_closed
            || (historical_unbound_unknown && fact.kind != LaneId::Mine && ctx.scope.admission_open)
        {
            Some(true)
        } else {
            ctx.nonblocking(&fact.state, fact.settlement_epoch, &fact.key)
        }
    });
    let historical_aged = fact.state == "unknown"
        && nonblocking_flat == Some(true)
        && fact
            .settlement_epoch
            .zip(latest_observed_epoch)
            .is_some_and(|(ep, latest)| latest >= ep.saturating_add(2))
        && at.saturating_sub(fact.updated_at) >= crate::store::HISTORICAL_UNCERTAINTY_AGE_SECONDS;
    let row_historical = if fact.kind == LaneId::Judge {
        settlement_closed
            || historical_unbound_unknown
            || context.is_some_and(|ctx| {
                ctx.historical(fact.settlement_epoch, &fact.key, fact.updated_at)
                    || judging_work_proven_background_at(&ctx.assessment, &fact.key, at)
            })
    } else {
        settlement_closed
            || historical_unbound_unknown
            || historical_aged
            || retired_404
            || context.is_some_and(|ctx| {
                ctx.historical(fact.settlement_epoch, &fact.key, fact.updated_at)
                    || (!ctx.positively_current_at(&fact.state, fact.epoch, &fact.key, at)
                        && nonblocking_flat != Some(false)
                        && ctx.monotone_historical_epoch(fact.epoch))
            })
    };
    (nonblocking_flat, historical_aged, row_historical)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JudgeInventory {
    Unresolved,
    Available,
    Idle,
    Exhausted,
    Blocked(&'static str),
}

pub(crate) fn judge_inventory(assessment: &Value) -> JudgeInventory {
    use JudgeInventory::*;
    if assessment["locally_judgeable"] == true {
        return Available;
    }
    if assessment["assessment_reason"] == "required_words_absent"
        || assessment["completeness"] != "complete"
        || assessment["negative_proof"] != "single_page_request_start"
        || assessment["locally_judgeable"] != false
    {
        return Unresolved;
    }
    let Some(observed) = assessment["observed_opportunities"].as_u64() else {
        return Unresolved;
    };
    if (assessment["eligible_candidates"] != 0
        && !(assessment["eligible_candidates"].is_null() && observed == 0))
        || (observed == 0
            && (assessment["excluded_work_truncated"] == true
                || assessment["excluded_work"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())))
    {
        return Unresolved;
    }
    let mut total = 0_u64;
    let mut exhausted = false;
    let mut blocker = None;
    if let Some(counts) = assessment["exclusions"].as_object() {
        for (reason, count) in counts {
            let Some(count) = count.as_u64() else {
                return Unresolved;
            };
            let Some(next_total) = total.checked_add(count) else {
                return Unresolved;
            };
            total = next_total;
            if count == 0 {
                continue;
            }
            let finding = match reason.as_str() {
                "already_attempted" | "already_settled" | "configured_exclusion" => continue,
                "model_budget_exhausted"
                    if assessment["excluded_work_truncated"] == true
                        || assessment.get("capped_work_proven") == Some(&Value::Null) =>
                {
                    return Unresolved;
                }
                "model_budget_exhausted" if assessment["capped_work_proven"] != true => {
                    (1, "model_attempt_budget_exhausted")
                }
                "model_budget_exhausted" => {
                    exhausted = true;
                    continue;
                }
                "assignment_read_backoff" | "assignment_resource_restricted" => {
                    (0, "api_dependency_unavailable")
                }
                "model_uncertain_retry_disabled" => (1, "model_uncertain_retry_disabled"),
                "model_uncertain_replacement_exhausted" => {
                    (2, "model_uncertain_replacement_exhausted")
                }
                "model_preparation_reserved" => (3, "model_preparation_reserved"),
                "model_retry_cooldown" => (4, "model_retry_backoff"),
                _ => return Unresolved,
            };
            blocker = Some(blocker.map_or(finding, |previous| finding.min(previous)));
        }
    } else if !assessment["exclusions"].is_null() {
        return Unresolved;
    }
    if total != observed {
        return Unresolved;
    }
    match (blocker, exhausted) {
        (Some((_, reason)), _) => Blocked(reason),
        (None, true) => Exhausted,
        (None, false) => Idle,
    }
}

impl Store {
    fn settled_judgment(&self, key: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(
               SELECT 1 FROM operations o
               JOIN operation_evidence e ON e.operation_id=o.id
               JOIN read_state r ON r.operation_id=o.id AND r.binding_revision=o.binding_revision
               WHERE o.kind='judge' AND o.work_key=?1 COLLATE NOCASE
               AND o.state IN ('confirmed','final') AND o.txid IS NOT NULL
               AND e.dispatch_sequence IS NOT NULL AND e.safety_observed_at IS NOT NULL
               AND r.owner='judge' AND r.purpose='receipt' AND r.remote_resource=o.txid
               AND r.last_success_at IS NOT NULL
               AND ((e.evidence ->> '$.stage'='receipt'
                     AND e.evidence ->> '$.reason' IN ('included','checkpoint_reported'))
                    OR EXISTS(SELECT 1 FROM events WHERE operation_id=o.id AND kind='judge'
                              AND code IN ('receipt_included','checkpoint_coverage_reported'))))",
            [key],
            |row| row.get(0),
        )?)
    }

    fn judge_work_evidence(
        &self,
        config: &Config,
        assessment: &mut Value,
        at: i64,
    ) -> Result<Option<String>> {
        let mut settled = Vec::new();
        let mut capped = 0;
        let mut cap_settlement_unavailable = false;
        type CandidateWaitStep = (i64, Option<i64>, &'static str, &'static str, Option<String>);
        let mut step: Option<CandidateWaitStep> = None;
        if let Some(rows) = assessment["excluded_work"].as_array() {
            for (index, row) in rows.iter().enumerate() {
                let Some(key) = row["work_key"].as_str() else {
                    continue;
                };
                if rows[..index].iter().any(|prior| {
                    prior["work_key"]
                        .as_str()
                        .is_some_and(|prior| prior.eq_ignore_ascii_case(key))
                }) {
                    continue;
                }
                if let Some(reason) = row["reason"].as_str()
                    && (reason == "already_attempted" || reason.starts_with("model_"))
                    && self.settled_judgment(key)?
                {
                    settled.push(index);
                    continue;
                }
                let witness = match row["reason"].as_str() {
                    Some("model_budget_exhausted") => {
                        let prior: Option<(bool, bool)> = self.db.query_row(
                            "SELECT o.state IN ('confirmed','final'),
                                    o.state='rejected' AND o.payload IS NULL
                                 AND o.job_id IS NULL AND o.txid IS NULL
                                 AND COALESCE(json_extract(e.model_attempt,'$.completion.execution')='completed',0)
                               FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
                               WHERE o.kind='judge' AND o.work_key=?1 COLLATE NOCASE
                               ORDER BY o.id DESC LIMIT 1",
                            [key],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        ).optional()?;
                        let (settled_unverified, rejected) = prior.unwrap_or_default();
                        cap_settlement_unavailable |= settled_unverified;
                        let retry = self.model_retry_assessment(LaneId::Judge, key, config, at)?;
                        if rejected
                            && retry.blocker == Some("model_budget_exhausted")
                            && retry.unresolved_attempts == 0
                            && retry.reserved_attempts == 0
                        {
                            capped += 1;
                        }
                        None
                    }
                    Some("model_retry_cooldown") => {
                        let assessment =
                            self.model_retry_assessment(LaneId::Judge, key, config, at)?;
                        if let Some(next) = assessment.next_at.filter(|&next| {
                            next > at && assessment.blocker == Some("model_retry_cooldown")
                        }) {
                            let id: Option<i64> = self.db.query_row(
                                "SELECT MAX(id) FROM operations WHERE kind='judge' AND work_key=?1 COLLATE NOCASE",
                                [key],
                                |row| row.get(0),
                            )?;
                            id.map(|id| {
                                (next, Some(id), "preparation", "model_retry_backoff", None)
                            })
                        } else {
                            None
                        }
                    }
                    Some("assignment_read_backoff" | "assignment_resource_restricted") => {
                        let read = self.read_backoff(&ReadKey::Assignment {
                            assignment_id: key.to_owned(),
                        })?;
                        let next = read.next_at.max(self.request_not_before(
                            config,
                            Endpoint::ExplorerTx,
                            Some(key),
                        )?);
                        (next > at).then_some((
                            next,
                            None,
                            "discovery",
                            "read_backoff",
                            Some(key.to_owned()),
                        ))
                    }
                    _ => None,
                };
                if let Some(row) = witness {
                    step = Some(match step {
                        None => row,
                        Some(existing) => existing.min(row),
                    });
                }
            }
        }
        for index in settled {
            let row = &mut assessment["excluded_work"][index];
            let reason = row["reason"].take();
            if let Some(reason) = reason.as_str()
                && let Some(count) = assessment["exclusions"][reason]
                    .as_u64()
                    .filter(|count| *count > 0)
                && let Some(next_settled) = assessment["exclusions"]["already_settled"]
                    .as_u64()
                    .unwrap_or(0)
                    .checked_add(1)
            {
                assessment["exclusions"][reason] = json!(count - 1);
                assessment["exclusions"]["already_settled"] = json!(next_settled);
                assessment["excluded_work"][index]["reason"] = json!("already_settled");
            } else {
                assessment["excluded_work"][index]["reason"] = reason;
            }
        }
        let caps = assessment["exclusions"]["model_budget_exhausted"]
            .as_u64()
            .unwrap_or(0);
        if caps > 0 {
            assessment["capped_work_proven"] = if cap_settlement_unavailable {
                Value::Null
            } else {
                json!(assessment["excluded_work_truncated"] == false && capped == caps)
            };
        }
        let mut selected_assignment = None;
        if let Some((floor, operation, target, reason, assignment_id)) = step {
            selected_assignment = assignment_id;
            assessment["candidate_wait"] = json!({"not_before":floor,"operation_id":operation,
                "target":target,"reason":reason,
                "dependency":if operation.is_some() {"model_attempt"} else {"public_assignment_read"}});
        }
        Ok(selected_assignment)
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static REMOTE_CONTEXT_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Default)]
struct RemoteWorkScope {
    admission_open: bool,
    epoch: Option<u64>,
    independent: bool,
    completed: bool,
    retry_epoch: Option<u64>,
}

impl RemoteWorkScope {
    fn background(
        self,
        state: &str,
        epoch: Option<u64>,
        judge: Option<&Value>,
        key: &str,
        at: i64,
    ) -> Option<bool> {
        if !self.admission_open
            || !matches!(
                state,
                "queued" | "unknown" | "included_pending" | "confirmed" | "model_unknown"
            )
        {
            return Some(false);
        }
        if state == "confirmed" {
            return Some(true);
        }
        if let Some(assessment) = judge {
            return judging_work_current_at(assessment, key, at).map(|current| !current);
        }
        Some(
            self.independent
                || self.completed
                || (matches!(state, "unknown" | "queued")
                    && epoch.is_some()
                    && epoch == self.retry_epoch)
                || epoch
                    .zip(self.epoch)
                    .is_some_and(|(work, current)| work != current),
        )
    }
}

fn judging_work_positively_listed_at(assessment: &Value, key: &str, at: i64) -> bool {
    if assessment["observed_at"]
        .as_i64()
        .is_none_or(|observed| observed < 0 || observed > at)
        || assessment["valid_until"]
            .as_i64()
            .is_none_or(|until| until <= at)
    {
        return false;
    }
    let relevant = |reason: &str| reason == "already_attempted" || reason.starts_with("model_");
    assessment["excluded_work"]
        .as_array()
        .is_some_and(|witnesses| {
            witnesses.iter().any(|row| {
                row["reason"].as_str().is_some_and(relevant)
                    && row["work_key"]
                        .as_str()
                        .is_some_and(|current| current.eq_ignore_ascii_case(key))
            })
        })
}

fn judging_work_proven_background_at(assessment: &Value, key: &str, at: i64) -> bool {
    if assessment["observed_at"]
        .as_i64()
        .is_none_or(|observed| observed < 0 || observed > at)
        || assessment["valid_until"]
            .as_i64()
            .is_none_or(|until| until <= at)
        || !assessment["source"].is_string()
    {
        return false;
    }
    if judging_work_positively_listed_at(assessment, key, at) {
        return false;
    }
    if assessment["completeness"] != "complete" {
        return false;
    }
    if assessment["locally_judgeable"] == true {
        return true;
    }
    let relevant = |reason: &str| reason == "already_attempted" || reason.starts_with("model_");
    let Some(count) = assessment["exclusions"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(reason, _)| relevant(reason))
        .try_fold(0_u64, |acc, (_, count)| acc.checked_add(count.as_u64()?))
    else {
        return false;
    };
    if count == 0 {
        return true;
    }
    let Some(witnesses) = assessment["excluded_work"].as_array() else {
        return false;
    };
    let covered = witnesses
        .iter()
        .filter(|row| {
            row["reason"].as_str().is_some_and(relevant) && row["work_key"].as_str().is_some()
        })
        .count() as u64;
    assessment["excluded_work_truncated"] == false && covered >= count
}

fn judging_work_current_at(assessment: &Value, key: &str, at: i64) -> Option<bool> {
    if judging_work_positively_listed_at(assessment, key, at) {
        return Some(true);
    }
    if assessment["locally_judgeable"] == true {
        return Some(false);
    }
    let relevant = |reason: &str| reason == "already_attempted" || reason.starts_with("model_");
    let count = assessment["exclusions"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(reason, _)| relevant(reason))
        .try_fold(0_u64, |acc, (_, count)| acc.checked_add(count.as_u64()?))?;
    if count == 0 {
        return Some(false);
    }
    if assessment["completeness"] != "complete"
        || assessment["valid_until"]
            .as_i64()
            .is_none_or(|until| until <= at)
        || assessment["observed_at"]
            .as_i64()
            .is_none_or(|observed| observed < 0 || observed > at)
    {
        return None;
    }
    let witnesses = assessment["excluded_work"].as_array()?;
    let covered = witnesses
        .iter()
        .filter(|row| {
            row["reason"].as_str().is_some_and(relevant) && row["work_key"].as_str().is_some()
        })
        .count() as u64;
    (assessment["excluded_work_truncated"] == false && covered >= count).then_some(false)
}

// Only for unbound unknowns in operator views and acknowledgment selection.
// A positive exclusion is neither absence for routing/polling nor remote settlement.
pub(super) struct UnboundHistory<'a> {
    latest: Option<u64>,
    judge: Option<(i64, &'a [Value])>,
}

impl<'a> UnboundHistory<'a> {
    pub(super) fn new(latest: Option<u64>, assessment: &'a Value, at: i64) -> Self {
        Self {
            latest,
            judge: Self::judge_exclusions(assessment, at),
        }
    }

    fn judge_exclusions(assessment: &'a Value, at: i64) -> Option<(i64, &'a [Value])> {
        let observed = assessment["observed_at"].as_i64()?;
        let rows = assessment["excluded_work"].as_array()?;
        let counts = assessment["exclusions"].as_object()?;
        if observed < 0
            || observed > at
            || assessment["valid_until"].as_i64()? <= at
            || !matches!(
                assessment["source"].as_str(),
                Some("validated_assignment_inventory" | "assignments")
            )
            || (!assessment["assessment_reason"].is_null()
                && assessment["assessment_reason"] != "excluded_or_unavailable")
            || assessment["excluded_work_truncated"] != false
            || assessment["observed_opportunities"].as_u64()? != rows.len() as u64
            || assessment["eligible_candidates"] != 0
            || matches!(
                judge_inventory(assessment),
                JudgeInventory::Unresolved | JudgeInventory::Available
            )
        {
            return None;
        }
        // Validate the bounded witness list once per snapshot, including per-reason
        // coverage. A matching total alone can conceal a missing or conflicting key.
        for (reason, count) in counts {
            let covered = rows
                .iter()
                .filter(|row| row["reason"] == reason.as_str())
                .count();
            if count.as_u64()? != covered as u64 {
                return None;
            }
        }
        for (i, row) in rows.iter().enumerate() {
            let key = row["work_key"].as_str()?;
            if key.is_empty()
                || rows[..i].iter().any(|prev| {
                    prev["work_key"]
                        .as_str()
                        .is_some_and(|other| other.eq_ignore_ascii_case(key))
                })
            {
                return None;
            }
        }
        Some((observed, rows))
    }

    pub(super) fn includes(
        &self,
        kind: LaneId,
        key: &str,
        epoch: Option<u64>,
        updated_at: i64,
    ) -> bool {
        let Some((epoch, latest)) = epoch.zip(self.latest) else {
            return false;
        };
        if kind != LaneId::Judge {
            return latest > epoch;
        }
        let Some((observed, rows)) = self.judge else {
            return false;
        };
        if latest.saturating_sub(epoch) < 2 || observed <= updated_at || key.is_empty() {
            return false;
        }
        let witness = rows.iter().find(|row| {
            row["work_key"]
                .as_str()
                .is_some_and(|other| other.eq_ignore_ascii_case(key))
        });
        witness.is_none_or(|row| row["reason"] == "already_attempted")
    }
}

pub(super) fn judging_assignment_proven_absent(assessment: &Value, key: &str, at: i64) -> bool {
    let fresh = assessment["observed_at"]
        .as_i64()
        .is_some_and(|observed| observed >= 0 && observed <= at)
        && assessment["valid_until"]
            .as_i64()
            .is_some_and(|until| until > at);
    if !fresh
        || !assessment["source"].is_string()
        || assessment["completeness"] != "complete"
        || assessment["negative_proof"] != "single_page_request_start"
    {
        return false;
    }
    if judging_work_current_at(assessment, key, at) == Some(true) {
        return false;
    }
    match assessment["observed_opportunities"].as_u64() {
        Some(0) => judge_inventory(assessment) == JudgeInventory::Idle,
        Some(observed)
            if assessment["eligible_candidates"] == 0
                && !matches!(
                    judge_inventory(assessment),
                    JudgeInventory::Unresolved | JudgeInventory::Available
                )
                && assessment["excluded_work_truncated"] == false =>
        {
            assessment["excluded_work"].as_array().is_some_and(|rows| {
                observed == rows.len() as u64
                    && rows.iter().enumerate().all(|(index, row)| {
                        row["work_key"].as_str().is_some_and(|current| {
                            !current.eq_ignore_ascii_case(key)
                                && !rows[..index].iter().any(|previous| {
                                    previous["work_key"]
                                        .as_str()
                                        .is_some_and(|other| other.eq_ignore_ascii_case(current))
                                })
                        })
                    })
            })
        }
        _ => false,
    }
}

fn judging_model_scope(context: &RemoteWorkContext, key: &str, op_updated_at: i64) -> &'static str {
    let assessment = &context.assessment;
    if !context.fresh
        || !assessment["source"].is_string()
        || assessment["completeness"] != "complete"
    {
        return "unassessed_assignment";
    }
    if judging_work_current_at(assessment, key, context.at) == Some(true) {
        return "current_work";
    }
    let postdates_op = assessment["observed_at"]
        .as_i64()
        .is_some_and(|obs| obs > op_updated_at);
    if postdates_op && judging_assignment_proven_absent(assessment, key, context.at) {
        "historical_assignment"
    } else {
        "unassessed_assignment"
    }
}

pub(super) struct RemoteWorkContext {
    kind: LaneId,
    scope: RemoteWorkScope,
    strict_release_blocked: bool,
    observation: Option<Value>,
    assessment: Value,
    original: Option<Operation>,
    retry_blocker: Option<(&'static str, Option<i64>)>,
    completion_valid_until: Option<i64>,
    completed_mine: Option<i64>,
    fresh: bool,
    decay_provenance: bool,
    monotone_epoch: Option<u64>,
    at: i64,
}

impl RemoteWorkContext {
    pub(super) fn epoch(&self) -> Option<u64> {
        self.scope.epoch
    }
    pub(super) fn has_decay_provenance(&self) -> bool {
        self.decay_provenance
    }
    pub(super) fn decay_admission_open(&self) -> bool {
        self.scope.admission_open && !self.strict_release_blocked
    }
    pub(super) fn context_at(&self) -> i64 {
        self.at
    }
    pub(super) fn monotone_historical_epoch(&self, epoch: Option<u64>) -> bool {
        let Some(work) = epoch else {
            return false;
        };
        if !self.decay_provenance {
            return false;
        }
        match self.kind {
            LaneId::Answer | LaneId::Mine => {
                self.monotone_epoch.is_some_and(|current| work < current)
            }
            LaneId::Judge => self
                .monotone_epoch
                .is_some_and(|current| work.checked_add(2).is_some_and(|min| min <= current)),
        }
    }

    pub(super) fn historical_receipt_proven(
        &self,
        config: &Config,
        strict_epoch: u64,
        key: &str,
        op_updated_at: i64,
        at: i64,
    ) -> bool {
        if !self.decay_provenance || at < self.at {
            return false;
        }
        if self.positively_current_at("confirmed", Some(strict_epoch), key, at) {
            return false;
        }
        if self.monotone_historical_epoch(Some(strict_epoch)) {
            return true;
        }
        if !self.decay_current_at(config, at) {
            return false;
        }
        match self.kind {
            LaneId::Answer | LaneId::Mine => {
                self.historical(Some(strict_epoch), key, op_updated_at)
            }
            LaneId::Judge => {
                judging_assignment_proven_absent(&self.assessment, key, at)
                    && self.assessment["observed_at"]
                        .as_i64()
                        .is_some_and(|obs| obs > op_updated_at)
            }
        }
    }
    pub(super) fn set_admission_open(&mut self, open: bool) {
        self.scope.admission_open = open;
    }
    pub(super) fn set_strict_release_blocked(&mut self, blocked: bool) {
        self.strict_release_blocked = blocked;
    }
    pub(super) fn decay_current_at(&self, config: &Config, at: i64) -> bool {
        if !self.fresh || !self.decay_provenance || at < self.at {
            return false;
        }
        let until = if self.kind == LaneId::Judge {
            self.assessment["valid_until"].as_i64()
        } else {
            self.observation
                .as_ref()
                .and_then(|observation| observation["observed_at"].as_i64())
                .map(|observed| {
                    observed.saturating_add(
                        config
                            .schedule(self.kind)
                            .observation_max_age_seconds
                            .min(i64::MAX as u64) as i64,
                    )
                })
        };
        until.is_some_and(|until| at < until)
    }
    pub(super) fn lane_nonblocking(
        &self,
        state: &str,
        epoch: Option<u64>,
        key: &str,
    ) -> Option<bool> {
        self.scope.background(
            state,
            epoch,
            (self.kind == LaneId::Judge).then_some(&self.assessment),
            key,
            self.at,
        )
    }
    pub(super) fn nonblocking(&self, state: &str, epoch: Option<u64>, key: &str) -> Option<bool> {
        self.lane_nonblocking(state, epoch, key)
    }

    pub(super) fn blocking_current(
        &self,
        config: &Config,
        state: &str,
        epoch: Option<u64>,
        key: &str,
    ) -> bool {
        if state == "confirmed" {
            return false;
        }
        if config.participation(self.kind).mode == crate::config::ParticipationMode::Strict {
            return matches!(
                state,
                "dispatching" | "queued" | "unknown" | "included_pending" | "model_unknown"
            );
        }
        let mut scope = self.scope;
        scope.admission_open = true;
        !scope
            .background(
                state,
                epoch,
                (self.kind == LaneId::Judge).then_some(&self.assessment),
                key,
                self.at,
            )
            .unwrap_or(false)
    }
    pub(super) fn positively_current_at(
        &self,
        state: &str,
        epoch: Option<u64>,
        key: &str,
        at: i64,
    ) -> bool {
        if self.kind == LaneId::Judge {
            return judging_work_positively_listed_at(&self.assessment, key, at)
                || judging_work_current_at(&self.assessment, key, at) == Some(true);
        }
        self.nonblocking(state, epoch, key) == Some(false)
    }

    fn requires_binding(&self, state: &str, epoch: Option<u64>, key: &str) -> bool {
        self.fresh
            && (self.kind == LaneId::Judge || epoch.zip(self.scope.epoch).is_some())
            && RemoteWorkScope {
                admission_open: true,
                ..self.scope
            }
            .background(
                state,
                epoch,
                (self.kind == LaneId::Judge).then_some(&self.assessment),
                key,
                self.at,
            ) == Some(false)
    }

    pub(super) fn historical(&self, epoch: Option<u64>, key: &str, op_updated_at: i64) -> bool {
        let inventory_absent = self.kind == LaneId::Judge
            && judging_assignment_proven_absent(&self.assessment, key, self.at)
            && self.assessment["observed_at"]
                .as_i64()
                .is_some_and(|obs| obs > op_updated_at);
        self.fresh
            && (epoch
                .zip(self.scope.epoch)
                .is_some_and(|(work, current)| work < current)
                || inventory_absent)
    }
}

struct AdmissionIntent {
    pre_intent_blocker: Option<(&'static str, Option<i64>)>,
    blocker: Option<(&'static str, Option<i64>)>,
}

impl Store {
    fn admission_intent(
        &self,
        config: &Config,
        kind: LaneId,
        mut blocker: Option<(&'static str, Option<i64>)>,
    ) -> Result<AdmissionIntent> {
        let control = self.control()?;
        let reload: bool = self.db.query_row(
            "SELECT COALESCE((SELECT reload_blocked FROM runtime_state WHERE singleton=1),0)",
            [],
            |r| r.get(0),
        )?;
        let identity_rejected: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosted_identity_evidence WHERE rejection IS NOT NULL)",
            [],
            |r| r.get(0),
        )?;
        if identity_rejected {
            blocker = Some(("identity_rejected", None));
        }
        let pre_intent_blocker = blocker;
        if reload {
            blocker = Some(("config_reload_rejected", None));
        }
        if config.mode(kind) != Mode::Active {
            blocker = Some(("capability_not_active", None));
        }
        let lane_paused: bool = self.db.query_row(
            "SELECT paused FROM lane_control WHERE lane=?1",
            [kind.as_str()],
            |r| r.get(0),
        )?;
        if lane_paused {
            blocker = Some(("lane_paused", None));
        }
        if control.paused {
            blocker = Some(("admission_paused", None));
        }
        Ok(AdmissionIntent {
            pre_intent_blocker,
            blocker,
        })
    }

    pub(super) fn fresh_lane_admission_open(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        at: i64,
        totals: &mut UncertaintyAccounting,
    ) -> Result<bool> {
        accounting::apply_floor(&self.db, config, kind, totals)?;
        let mut cutoff = AdmissionCutoff::current();
        cutoff.at = at;
        let blocker = self
            .uncertainty_blocker_ignoring_occupancy_with_at(config, kind, epoch, totals, cutoff)?;
        Ok(self
            .admission_intent(config, kind, blocker)?
            .blocker
            .is_none())
    }

    pub(super) fn account_strict_release_blocked(&self, config: &Config) -> Result<bool> {
        self.account_strict_release_blocked_with(config, None)
    }

    pub(super) fn account_strict_release_blocked_with(
        &self,
        config: &Config,
        accounting: Option<&accounting::AccountingReadSnapshot>,
    ) -> Result<bool> {
        let any_strict = LaneId::ALL.into_iter().any(|lane| {
            config.mode(lane) == Mode::Active
                && config.participation(lane).mode == ParticipationMode::Strict
        });
        if !any_strict {
            return Ok(false);
        }
        let has_unresolved = match accounting {
            Some(snapshot) => snapshot.has_unresolved(),
            None => self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE state IN ('dispatching','queued','unknown','included_pending'))",
                [],
                |r| r.get(0),
            )?,
        };
        if !has_unresolved {
            return Ok(false);
        }
        for lane in LaneId::ALL {
            if config.mode(lane) == Mode::Active
                && config.participation(lane).mode == ParticipationMode::Strict
            {
                let paused: bool = self.db.query_row(
                    "SELECT paused FROM lane_control WHERE lane=?1",
                    [lane.as_str()],
                    |r| r.get(0),
                )?;
                if !paused {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn lane_decay_context(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        lane_revision: Option<&str>,
        finite_totals: &mut Option<[UncertaintyAccounting; LaneId::COUNT]>,
        strict_blocked: &mut Option<bool>,
    ) -> Result<RemoteWorkContext> {
        let mut per_lane: [Option<UncertaintyAccounting>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        if let Some(arr) = finite_totals.as_ref() {
            for (slot, val) in per_lane.iter_mut().zip(arr.iter()) {
                *slot = Some(val.clone());
            }
        }
        let ctx = self.lane_decay_context_cached(
            config,
            lane,
            at,
            lane_revision,
            LaneDecayCache {
                per_lane_totals: &mut per_lane,
                finite_totals,
                strict_blocked,
            },
        )?;
        Ok(ctx)
    }

    pub(super) fn lane_decay_context_cached(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        lane_revision: Option<&str>,
        cache: LaneDecayCache<'_>,
    ) -> Result<RemoteWorkContext> {
        let LaneDecayCache {
            per_lane_totals,
            finite_totals,
            strict_blocked,
        } = cache;
        let mut context =
            self.remote_observation_context_with_revision(config, lane, at, true, lane_revision)?;
        let policy = config.participation(lane);
        let index = inspection::lane_index(lane);
        let mut totals = if let Some(cached) = per_lane_totals[index].as_ref() {
            cached.clone()
        } else {
            let computed = if policy.mode == ParticipationMode::ParticipationFirst
                && policy.max_unresolved_operations == CountLimit::Unbounded
            {
                Self::uncertainty_accounting(&self.db, config, lane, None, None, false)?
            } else {
                if finite_totals.is_none() {
                    *finite_totals = Some(accounting::reconciliation_totals(&self.db, config)?);
                }
                finite_totals.as_ref().expect("initialized totals")[index].clone()
            };
            per_lane_totals[index] = Some(computed.clone());
            computed
        };
        let open =
            self.fresh_lane_admission_open(config, lane, context.epoch(), at, &mut totals)?;
        context.set_admission_open(open);
        let strict = match *strict_blocked {
            Some(value) => value,
            None => {
                let value = self.account_strict_release_blocked(config)?;
                *strict_blocked = Some(value);
                value
            }
        };
        context.set_strict_release_blocked(strict);
        Ok(context)
    }

    pub(super) fn structural_admission_blockers(
        &self,
        policy: &Config,
    ) -> Result<(
        bool,
        [bool; LaneId::COUNT],
        accounting::AccountingReadSnapshot,
    )> {
        let accounting = accounting::AccountingReadSnapshot::load(&self.db, policy)?;
        let mut account_wide = false;
        let mut lane_capacity = [false; LaneId::COUNT];
        for lane_id in LaneId::ALL {
            let lane_idx = inspection::lane_index(lane_id);
            let epoch = match lane_id {
                LaneId::Answer | LaneId::Mine => self
                    .lane_observation(lane_id)?
                    .and_then(|o| o["epoch"].as_u64()),
                LaneId::Judge => None,
            };
            let projection =
                self.admission_projection_with(policy, lane_id, epoch, None, &accounting)?;
            let detail = &projection.value;
            if detail["required_release"].as_u64().is_some_and(|n| n > 0) {
                for reason_str in [
                    detail["reason"].as_str(),
                    detail["structural_blocker"].as_str(),
                ] {
                    match reason_str {
                        Some("account_uncertainty" | "manual_authorization_required") => {
                            account_wide = true;
                        }
                        Some("lane_unresolved_capacity") => {
                            lane_capacity[lane_idx] = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok((account_wide, lane_capacity, accounting))
    }

    pub(super) fn remote_observation_context(
        &self,
        config: &Config,
        kind: LaneId,
        at: i64,
        admission_open: bool,
    ) -> Result<RemoteWorkContext> {
        self.remote_observation_context_with_revision(
            config,
            kind,
            at,
            admission_open,
            config.lane_revision(kind).ok().as_deref(),
        )
    }

    pub(super) fn judge_assessment_snapshot(&self) -> Result<Value> {
        if !self.has_table("runtime_state")? {
            return Ok(Value::Null);
        }
        let raw: Option<String> = self
            .db
            .query_row(
                "SELECT json_extract(lane_participation,'$.judge') FROM runtime_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let record = raw
            .map(|raw| serde_json::from_str::<Value>(&raw))
            .transpose()?;
        if let Some(record) = record {
            let stamp: AdmissionStampSnapshot = serde_json::from_value(record["stamp"].clone())?;
            if Self::observation_stamp_matches(&self.db, LaneId::Judge, &stamp)? {
                return Ok(record["assessment"].clone());
            }
        }
        Ok(Value::Null)
    }

    pub(super) fn remote_observation_context_with_revision(
        &self,
        config: &Config,
        kind: LaneId,
        at: i64,
        admission_open: bool,
        lane_revision: Option<&str>,
    ) -> Result<RemoteWorkContext> {
        self.remote_observation_context_inner(config, kind, at, admission_open, lane_revision, None)
    }

    fn remote_observation_context_inner(
        &self,
        config: &Config,
        kind: LaneId,
        at: i64,
        admission_open: bool,
        lane_revision: Option<&str>,
        accounting: Option<&accounting::AccountingReadSnapshot>,
    ) -> Result<RemoteWorkContext> {
        #[cfg(test)]
        REMOTE_CONTEXT_CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let observation = self.lane_observation(kind)?;
        let epoch = observation.as_ref().and_then(|o| o["epoch"].as_u64());
        let assessment = if kind == LaneId::Judge {
            self.judge_assessment_snapshot()?
        } else {
            Value::Null
        };
        let config_current: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_policy WHERE singleton=1
             AND json_extract(policy,'$.lane_revisions.'||?1)=?2)",
            params![kind.as_str(), lane_revision],
            |r| r.get(0),
        )?;
        let mut decay_provenance = kind == LaneId::Judge && config_current;
        let fresh = if kind == LaneId::Judge {
            assessment["observed_at"]
                .as_i64()
                .is_some_and(|observed| observed >= 0 && observed <= at)
                && assessment["valid_until"]
                    .as_i64()
                    .is_some_and(|until| until > at)
        } else if let Some(observed) = &observation {
            let matches: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM control c,runtime_authority a
                 WHERE c.singleton=1 AND a.singleton=1 AND c.generation=?1 AND a.authority_epoch=?2)",
                params![observed["generation"].as_i64(), observed["authority_epoch"].as_u64()], |r| r.get(0))?;
            let provenance: Option<String> = self
                .db
                .query_row(
                    "SELECT json_extract(lane_participation,'$.challenge_provenance.'||?1)
                 FROM runtime_state WHERE singleton=1",
                    [kind.as_str()],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let provenance = provenance.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let stamped = if let Some(provenance) = provenance {
                if let Ok(stamp) =
                    serde_json::from_value::<AdmissionStampSnapshot>(provenance["stamp"].clone())
                {
                    provenance["request_sequence"] == observed["request_sequence"]
                        && stamp.authority_epoch
                            == observed["authority_epoch"].as_u64().unwrap_or(u64::MAX)
                        && stamp.account_generation
                            == observed["generation"].as_i64().unwrap_or(i64::MIN)
                        && Self::observation_stamp_matches(&self.db, kind, &stamp)?
                } else {
                    false
                }
            } else {
                false
            };
            decay_provenance = stamped && config_current;
            matches
                && observed["observed_at"].as_i64().is_some_and(|observed| {
                    observed >= 0
                        && observed <= at
                        && at
                            < observed.saturating_add(
                                config
                                    .schedule(kind)
                                    .observation_max_age_seconds
                                    .min(i64::MAX as u64) as i64,
                            )
                })
        } else {
            false
        };
        let monotone_epoch = if kind == LaneId::Judge {
            self.db
                .query_row(
                    "SELECT MAX(o.epoch) FROM lane_observations o, control c, runtime_authority a
                     WHERE c.singleton=1 AND a.singleton=1
                       AND o.generation=c.generation AND o.authority_epoch=a.authority_epoch",
                    [],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
                .and_then(|ep| u64::try_from(ep).ok())
        } else {
            epoch
        };
        let original = if kind == LaneId::Answer {
            epoch
                .map(|epoch| self.uncertain_answer(epoch))
                .transpose()?
                .flatten()
        } else {
            None
        };
        let retry_blocker = if let Some(original) = &original {
            if let Some(retry_epoch) = original
                .strict_epoch
                .filter(|ep| original.key.starts_with(&format!("{ep}:")))
            {
                if let Some(reason) =
                    Self::answer_retry_policy_blocker(&self.db, config, retry_epoch, None)?
                {
                    Some((reason, None))
                } else {
                    let totals = match accounting {
                        Some(accounting) => accounting.accounting(
                            &self.db,
                            config,
                            kind,
                            None,
                            Some(original.id),
                        )?,
                        None => Self::uncertainty_accounting(
                            &self.db,
                            config,
                            kind,
                            None,
                            Some(original.id),
                            false,
                        )?,
                    };
                    self.uncertainty_blocker_with(config, kind, Some(retry_epoch), &totals)?
                }
            } else {
                Some(("account_uncertainty", None))
            }
        } else {
            None
        };
        let completion_valid_until = (kind == LaneId::Mine
            && config.mode(kind) == Mode::Active
            && !config.capabilities.mine.schedule.each_epoch)
            .then(|| self.participation_next_at(kind))
            .transpose()?;
        let completed_mine = if kind == LaneId::Mine
            && config.mode(kind) == Mode::Active
            && (config.capabilities.mine.schedule.each_epoch
                || completion_valid_until.is_some_and(|deadline| deadline > at))
            && let Some(epoch) = epoch
        {
            self.latest_completed_mine_id_for_epoch(epoch)?
        } else {
            None
        };
        let scope = RemoteWorkScope {
            admission_open,
            epoch,
            independent: match kind {
                LaneId::Judge => false,
                LaneId::Mine => {
                    !config.capabilities.mine.schedule.each_epoch
                        && completion_valid_until.is_some_and(|deadline| deadline <= at)
                }
                LaneId::Answer => false,
            },
            completed: completed_mine.is_some()
                || (kind == LaneId::Answer
                    && observation
                        .as_ref()
                        .is_some_and(|row| row["answered"] == true)),
            retry_epoch: original
                .as_ref()
                .filter(|_| retry_blocker.is_none())
                .and_then(|original| original.strict_epoch),
        };
        Ok(RemoteWorkContext {
            kind,
            scope,
            strict_release_blocked: false,
            observation,
            assessment,
            fresh,
            decay_provenance,
            monotone_epoch,
            at,
            original,
            retry_blocker,
            completion_valid_until,
            completed_mine,
        })
    }

    pub(super) fn remote_work_context(
        &self,
        config: &Config,
        kind: LaneId,
        at: i64,
        accounting: &accounting::AccountingReadSnapshot,
    ) -> Result<RemoteWorkContext> {
        self.remote_work_context_with_revision(
            config,
            kind,
            at,
            accounting,
            config.lane_revision(kind).ok().as_deref(),
        )
    }

    fn remote_work_context_with_revision(
        &self,
        config: &Config,
        kind: LaneId,
        at: i64,
        accounting: &accounting::AccountingReadSnapshot,
        lane_revision: Option<&str>,
    ) -> Result<RemoteWorkContext> {
        let mut context = self.remote_observation_context_inner(
            config,
            kind,
            at,
            false,
            lane_revision,
            Some(accounting),
        )?;
        let epoch = context.scope.epoch;
        let lane_admission = self
            .admission_projection_with(config, kind, epoch, None, accounting)?
            .value;
        let structural_admission_open = if lane_admission["allowed"] == true {
            true
        } else if lane_admission["reason"] == "effect_in_flight" {
            let mut structural_totals =
                accounting.accounting(&self.db, config, kind, None, None)?;
            self.fresh_lane_admission_open(config, kind, epoch, at, &mut structural_totals)?
        } else {
            false
        };
        context.scope.admission_open = structural_admission_open;
        context.strict_release_blocked =
            self.account_strict_release_blocked_with(config, Some(accounting))?;
        Ok(context)
    }

    fn lane_participation_projection(
        &self,
        stopped: bool,
        operation_counts: &[Value],
        policy: Option<&Value>,
    ) -> Result<Value> {
        let stored: Option<String> = self
            .db
            .query_row(
                "SELECT lane_participation FROM runtime_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let assessments: Value = stored
            .map(|value| serde_json::from_str(&value))
            .transpose()?
            .unwrap_or(Value::Null);
        let mut result = json!({});
        for lane in LaneId::ALL {
            let entry = &assessments[lane.as_str()];
            let assessment = &entry["assessment"];
            let stamp = &entry["stamp"];
            let (generation, revision, authority): (i64, i64, Option<u64>) = self.db.query_row(
                "SELECT c.generation,l.control_revision,(SELECT authority_epoch FROM runtime_authority WHERE singleton=1)
                 FROM control c JOIN lane_control l ON l.lane=?1 WHERE c.singleton=1",
                [lane.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            let current_stamp = stamp["account_generation"].as_i64() == Some(generation)
                && stamp["lane_control_revision"].as_i64() == Some(revision)
                && authority.is_some()
                && stamp["authority_epoch"].as_u64() == authority
                && stamp["lane_config_revision"]
                    .as_str()
                    .is_some_and(|revision| {
                        policy.and_then(|p| p["lane_revisions"][lane.as_str()].as_str())
                            == Some(revision)
                    });
            let current = now();
            let freshness = if stopped {
                "stopped"
            } else if assessment.is_null() {
                "unobserved"
            } else if current_stamp
                && assessment["source"].is_string()
                && assessment["observed_at"]
                    .as_i64()
                    .is_some_and(|at| at >= 0 && at <= current)
                && assessment["valid_until"]
                    .as_i64()
                    .is_some_and(|until| until > current)
            {
                "current_observation"
            } else {
                "stale"
            };
            let outcomes: Vec<_> = operation_counts
                .iter()
                .filter(|row| row["kind"] == lane.as_str())
                .map(|row| json!({"state":row["state"],"count":row["count"]}))
                .collect();
            result[lane.as_str()] = json!({"assessment":assessment,"stamp":stamp,"freshness":freshness,
                "source":"journal_and_runtime_snapshot","model_attempts":0,"model_outcomes":[],
                "operation_outcomes":outcomes,"correctness":"not_verified","payment":"not_verified","finality":"not_verified"});
        }
        let mut statement = self.db.prepare(
            "SELECT lane,outcome,SUM(count) FROM (
                SELECT o.kind AS lane,json_extract(e.model_attempt,'$.completion.outcome') AS outcome,COUNT(*) AS count
                FROM operation_evidence e JOIN operations o ON o.id=e.operation_id
                WHERE e.model_attempt IS NOT NULL
                GROUP BY o.kind,json_extract(e.model_attempt,'$.completion.outcome')
                UNION ALL
                SELECT 'answer' AS lane,s.outcome AS outcome,COUNT(*) AS count
                FROM answerloop_slot s
                GROUP BY s.outcome
             ) GROUP BY lane,outcome",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let lane: String = row.get(0)?;
            let count: u64 = row.get(2)?;
            let entry = result
                .get_mut(&lane)
                .context("invalid model-attempt lane")?;
            entry["model_attempts"] = json!(entry["model_attempts"].as_u64().unwrap_or(0) + count);
            entry["model_outcomes"]
                .as_array_mut()
                .context("model outcomes missing")?
                .push(json!({"outcome":row.get::<_,Option<String>>(1)?,"count":count}));
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn admission_projection(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        op: Option<&Operation>,
    ) -> Result<Value> {
        let snapshot = accounting::AccountingReadSnapshot::load(&self.db, config)?;
        self.admission_projection_with(config, kind, epoch, op, &snapshot)
            .map(|projection| projection.value)
    }

    fn admission_projection_with(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        op: Option<&Operation>,
        snapshot: &accounting::AccountingReadSnapshot,
    ) -> Result<accounting::AdmissionProjection> {
        let cache_epoch = (config.participation(kind).mode == ParticipationMode::Manual)
            .then_some(epoch)
            .flatten();
        if op.is_none()
            && let Some(value) = snapshot.admissions.borrow().get(&(kind, cache_epoch))
        {
            return Ok(value.clone());
        }
        let cutoff = snapshot.cutoff;
        let retry_of = op
            .map(|op| {
                self.db
                    .query_row(
                        "SELECT retry_of FROM operation_links WHERE operation_id=?1",
                        [op.id],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()
            })
            .transpose()?
            .flatten();
        let accounting = snapshot.accounting(&self.db, config, kind, op.map(|o| o.id), retry_of)?;
        let policy = config.participation(kind);
        let control = self.control()?;
        let mut blocker =
            self.uncertainty_blocker_with_at(config, kind, epoch, &accounting, cutoff)?;
        if let Some(op) = op {
            let own_floor:i64=self.db.query_row("SELECT COALESCE((SELECT retry_not_before FROM operation_timing WHERE operation_id=?1),0)",[op.id],|r|r.get(0))?;
            if own_floor > cutoff.at {
                blocker = Some(("operation_retry_minimum", Some(own_floor)));
            } else if op.next_at > cutoff.at {
                blocker = Some(("operation_backoff", Some(op.next_at)));
            } else if blocker.is_none()
                && accounting::risk_decision_with(&self.db, config, op, cutoff, Some(snapshot))?
                    .is_none()
            {
                blocker = Some(("request_eligibility", None));
            }
            if op.generation != control.generation {
                blocker = Some(("generation_changed", None));
            }
        }
        let AdmissionIntent {
            pre_intent_blocker,
            blocker,
        } = self.admission_intent(config, kind, blocker)?;
        let reason = blocker.map(|b| b.0);
        let lane = reason == Some("lane_unresolved_capacity");
        let required_release =
            match reason {
                Some("lane_unresolved_capacity") => policy
                    .max_unresolved_operations
                    .finite()
                    .map_or(0, |limit| {
                        accounting
                            .active()
                            .saturating_add(1)
                            .saturating_sub(u64::from(limit))
                    }),
                Some("account_uncertainty" | "manual_authorization_required") => accounting.total,
                Some("effect_in_flight") => 1,
                _ => 0,
            };
        let blockers = if lane {
            &accounting.own_blockers
        } else {
            &accounting.blockers
        };
        let structural_blocker = if reason == Some("effect_in_flight") {
            let mut independent = accounting.clone();
            if independent.writing {
                independent.total = independent.total.saturating_sub(1);
                if independent.own_writing {
                    independent.own_total = independent.own_total.saturating_sub(1);
                }
                independent.grace_until = independent.non_writing_grace_until;
            }
            let structural = self.uncertainty_blocker_ignoring_occupancy_with_at(
                config,
                kind,
                epoch,
                &independent,
                cutoff,
            )?;
            self.admission_intent(config, kind, structural)?
                .blocker
                .map(|(code, _)| code)
        } else {
            None
        };
        let value = json!({"allowed":blocker.is_none(),"reason":reason,
            "structural_blocker":structural_blocker,
            "scope":match reason {
                Some("lane_unresolved_capacity"|"capability_not_active"|"lane_paused")=>"lane",
                Some("operation_retry_minimum"|"operation_backoff"|"generation_changed"|"request_eligibility")=>"operation",
                Some("shared_server_restriction"|"retained_legacy_floor")=>accounting.restriction_scope.as_deref().unwrap_or("account"),
                _=>"account"},
            "restriction_basis":if accounting.retry_not_before > cutoff.at { accounting.restriction_basis } else { None },
            "request_restriction_at":(accounting.retry_not_before > cutoff.at).then_some(accounting.retry_not_before),
            "blocker_ids":blockers,"required_release":required_release,"not_before":blocker.and_then(|b|b.1),
            "blocker_ids_truncated":(if lane{accounting.active()}else{accounting.total})>blockers.len() as u64,
            "next_at":blocker.and_then(|b|b.1),"own_count":accounting.active(),"own_limit":policy.max_unresolved_operations,
            "own_remaining":policy.max_unresolved_operations.finite().map(|limit| u64::from(limit).saturating_sub(accounting.active())),
            "historical_count_limiting":policy.max_unresolved_operations.finite().is_some(),
            "retained_uncertainty_nonblocking":policy.mode==ParticipationMode::ParticipationFirst && policy.max_unresolved_operations.finite().is_none(),
            "linked_answer_retry_enabled":kind==LaneId::Answer && inspection::linked_answer_retry_enabled(config),
            "linked_answer_retry_mode":if kind==LaneId::Answer { inspection::linked_answer_retry_policy_mode(config) } else { "disabled" },
            "account_unresolved":accounting.total,"historical_eligible_count":accounting.eligible,
            "capacity_exempt_count":accounting.exempt,"historical_unknown_answers":accounting.historical,
            "historical_unknown_answers_truncated":accounting.exempt>accounting.historical.len() as u64});
        let projection = accounting::AdmissionProjection {
            value,
            pre_intent_blocker,
        };
        if op.is_none() {
            let mut admissions = snapshot.admissions.borrow_mut();
            if admissions.len() < 64 {
                admissions.insert((kind, cache_epoch), projection.clone());
            }
        }
        Ok(projection)
    }

    fn current_read_projection_with(
        &self,
        facts_snapshot: &inspection::SnapshotFacts,
        effective_config: Option<&Config>,
        work_scopes: Option<&[RemoteWorkContext]>,
        lane_revisions: Option<&Value>,
    ) -> Result<(Value, bool)> {
        let (_, identity) = self.diagnostic_journal_identity()?;
        let authority = format!(
            "{}\n{}",
            identity["chain"]
                .as_str()
                .context("journal chain missing")?,
            identity["address"]
                .as_str()
                .context("journal address missing")?
        );
        let origin = canonical_origin(
            identity["base_url"]
                .as_str()
                .context("journal origin missing")?,
        )?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let (shared, shared_server, shared_local, shared_retained): (i64, i64, i64, i64) =
            self.db.query_row(
                "SELECT COALESCE(MAX(not_before),0),
                COALESCE(MAX(CASE WHEN basis='server_retry_after' THEN not_before END),0),
                COALESCE(MAX(CASE WHEN basis='local_unscoped_429_cooldown' THEN not_before END),0),
                COALESCE(MAX(CASE WHEN basis='retained_legacy_floor' THEN not_before END),0)
                FROM request_restrictions WHERE authority=?1 AND origin IN (?2,?3) AND scope='account_authenticated' AND read_class!=0",
                params![authority, origin_bare, origin_slash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let public_prefix = serde_json::to_value(Endpoint::ExplorerTx)?;
        let public_prefix = public_prefix.as_str().context("unexpected endpoint name")?;
        let job_prefix = serde_json::to_value(Endpoint::Job)?;
        let job_prefix = job_prefix.as_str().context("unexpected endpoint name")?;
        let receipt_prefix = serde_json::to_value(Endpoint::Receipt)?;
        let receipt_prefix = receipt_prefix
            .as_str()
            .context("unexpected endpoint name")?;
        let at = facts_snapshot.at;
        let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
        let settlement_epoch = sql_strict_solver_epoch_expr("o.request");
        let prov = inspection::SQL_RECONCILIATION_PROVENANCE_EXPR;
        let read_cols = inspection::SQL_PAGE_FACT_READ_COLUMNS;
        let mut stmt = self.db.prepare(&format!(
            "SELECT r.owner,r.purpose,r.resource,r.operation_id,r.binding_revision,r.remote_resource,r.retired,
            r.last_failure_at,r.failure_category,
            CASE
                WHEN r.purpose='assignment' THEN COALESCE((SELECT MAX(not_before)
                    FROM request_restrictions WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource'
                    AND target=(?4 || ':' || r.resource) AND read_class!=0),0)
                WHEN r.purpose='job' AND o.job_id IS NOT NULL THEN COALESCE((SELECT MAX(not_before)
                    FROM request_restrictions WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource'
                    AND target=(?5 || ':' || o.job_id) AND read_class!=0),0)
                WHEN r.purpose='receipt' AND o.txid IS NOT NULL THEN COALESCE((SELECT MAX(not_before)
                    FROM request_restrictions WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource'
                    AND target=(?6 || ':' || o.txid) AND read_class!=0),0)
                ELSE 0 END,
            o.kind,o.work_key,o.state,o.job_id,o.txid,o.next_at,o.binding_revision,
            {decay_epoch},{settlement_epoch},o.created_at,o.updated_at,{prov},{read_cols}
            FROM read_state r
            LEFT JOIN operations o ON o.id=r.operation_id AND o.binding_revision=r.binding_revision
            LEFT JOIN operation_evidence e ON e.operation_id=o.id
            WHERE r.retired=0
            AND (r.operation_id IS NULL OR (o.id IS NOT NULL AND o.state IN ('queued','unknown','included_pending','confirmed')))
            AND (r.purpose!='assignment' OR r.in_flight=1 OR EXISTS(SELECT 1 FROM operations jo
                WHERE jo.kind='judge' AND jo.work_key=r.resource AND jo.state IN ('generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed'))
                OR r.resource IN (SELECT json_extract(ex.value,'$.work_key') FROM runtime_state s,
                    json_each(s.lane_participation,'$.judge.assessment.excluded_work') ex))
            ORDER BY CASE WHEN r.purpose='identity' THEN 0 WHEN r.purpose='discovery' THEN 1 ELSE 2 END,
                r.in_flight DESC,CASE WHEN r.operation_id IS NOT NULL THEN 0 ELSE 1 END,r.owner,r.purpose,r.resource LIMIT 257"
        ))?;
        let mut lazy_contexts: [Option<RemoteWorkContext>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        let mut finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]> = None;
        let mut strict_blocked: Option<bool> = None;
        let mut rows = Vec::new();
        let mut truncated = false;
        let mut cursor = stmt.query(params![
            authority,
            origin_bare,
            origin_slash,
            public_prefix,
            job_prefix,
            receipt_prefix
        ])?;
        while let Some(r) = cursor.next()? {
            if rows.len() == 256 {
                truncated = true;
                break;
            }
            let purpose: String = r.get(1)?;
            let (shared, shared_server, shared_local, shared_retained) = if purpose == "assignment"
            {
                (0, 0, 0, 0)
            } else {
                (shared, shared_server, shared_local, shared_retained)
            };
            let read = inspection::PageReadState {
                started_at: r.get(23)?,
                finished_at: r.get(24)?,
                status: r.get(25)?,
                usable_at: r.get(26)?,
                last_http_success_at: r.get(27)?,
                in_flight: r.get(28)?,
                local: r.get(29)?,
                server: r.get(30)?,
                retained: r.get(31)?,
                failures: r.get(32)?,
            };
            let resource_floor: i64 = r.get(9)?;
            let next = read
                .local
                .max(read.server)
                .max(read.retained)
                .max(shared)
                .max(resource_floor);
            let category: Option<String> = r.get(8)?;
            let op_id: Option<i64> = r.get(3)?;
            let mut row = json!({"owner":r.get::<_,String>(0)?,"purpose":purpose,"resource":r.get::<_,String>(2)?,
                "operation_id":op_id,"binding_revision":r.get::<_,Option<i64>>(4)?,
                "remote_resource_digest":r.get::<_,Option<String>>(5)?.map(digest),"retired":r.get::<_,bool>(6)?,
                "failures":read.failures,"state":if read.in_flight{"in_flight"}else{"idle"},
                "started_at":read.started_at,"finished_at":read.finished_at,
                "last_http_success_at":read.last_http_success_at,"last_success_at":read.usable_at,
                "last_failure_at":r.get::<_,Option<i64>>(7)?,"failure_category":category.as_deref().map(safe_read_category),
                "status":read.status,"local_next_at":read.local,"server_not_before":read.server,
                "retained_conservative_floor":read.retained,"shared_not_before":shared,
                "shared_server_not_before":shared_server,"shared_local_not_before":shared_local,
                "shared_retained_not_before":shared_retained,"resource_not_before":resource_floor,
                "next_at":next,"due_in_seconds":next.saturating_sub(at).max(0),
                "timing_authority":"next_at"});
            if read.in_flight {
                row["status_scope"] = json!("last_completed_attempt");
            }
            if let Some(op_id) = op_id
                && r.get::<_, Option<String>>(10)?.is_some()
            {
                let fact = inspection::PageFact::from_row_with_id(op_id, r, 10)?;
                let idx = inspection::lane_index(fact.kind);
                let context = if let Some(scopes) = work_scopes {
                    scopes.get(idx)
                } else {
                    if lazy_contexts[idx].is_none()
                        && let (Some(cfg), Some(revs)) = (effective_config, lane_revisions)
                    {
                        lazy_contexts[idx] = Some(self.lane_decay_context(
                            cfg,
                            fact.kind,
                            at,
                            revs[fact.kind.as_str()].as_str(),
                            &mut finite_totals,
                            &mut strict_blocked,
                        )?);
                    }
                    lazy_contexts[idx].as_ref()
                };
                let disp = facts_snapshot
                    .eval_polling_disposition(&fact, effective_config.zip(context))?;
                let (nonblocking_flat, _, row_historical) = row_nonblocking_and_historical(
                    &fact,
                    disp.settlement_closed,
                    false,
                    disp.retired,
                    facts_snapshot.latest_epoch,
                    context,
                    at,
                );
                let service_floor = (fact.txid.is_some() || fact.job_id.is_some()).then(|| {
                    inspection::reconciliation_service_floor(
                        fact.txid.is_some(),
                        read.status,
                        read.failures,
                        facts_snapshot.schedules[idx],
                    )
                });
                let decay_due = match disp.decay {
                    crate::decision::reconciliation::Decay::Paced(_, due_at) => Some(due_at),
                    crate::decision::reconciliation::Decay::Ordinary
                    | crate::decision::reconciliation::Decay::Retired => None,
                };
                let (best_floor_source, effective_gate) = [
                    ("operation_cadence", fact.next_at),
                    ("read_backoff", read.local.max(shared_local)),
                    ("retained_floor", read.retained.max(shared_retained)),
                    ("shared_restriction", shared),
                    ("reconciliation_service", service_floor.unwrap_or(0)),
                    ("historical_missing_binding", decay_due.unwrap_or(0)),
                    (
                        "server_restriction",
                        read.server.max(shared_server).max(resource_floor),
                    ),
                ]
                .into_iter()
                .max_by_key(|(_, ts)| *ts)
                .expect("read floors");
                row["operation_next_at"] = json!(fact.next_at);
                row["timing_authority"] = json!("effective_next_at");
                row["reconciliation_service_not_before"] = json!(service_floor);
                row["historical"] = json!(row_historical);
                row["confirmed_finality"] = json!(fact.state == "confirmed");
                row["receipt_confirmed"] =
                    json!(matches!(fact.state.as_str(), "confirmed" | "final"));
                row["checkpoint_finality_recorded"] = json!(fact.state == "final");
                row["nonblocking_for_fresh_work"] = json!(nonblocking_flat == Some(true));
                row["settlement_window_closed"] = json!(disp.settlement_closed);
                row["polling_retired"] = json!(disp.retired);
                row["automatic_eligible"] = json!(disp.automatic_eligible);
                if disp.settlement_closed && !read.in_flight {
                    row["effective_next_at"] = Value::Null;
                    row["next_eligible_at"] = Value::Null;
                    row["effective_due_in_seconds"] = Value::Null;
                    row["cadence_reason"] = json!("settlement_window_closed");
                    row["floor_source"] = json!("settlement_window_closed");
                } else if purpose == "job" && !read.in_flight {
                    match disp.decay {
                        crate::decision::reconciliation::Decay::Retired => {
                            row["effective_next_at"] = Value::Null;
                            row["next_eligible_at"] = Value::Null;
                            row["effective_due_in_seconds"] = Value::Null;
                            row["cadence_reason"] = json!("missing_job_retired");
                            row["floor_source"] = json!("missing_job_retired");
                            row["retirement_basis"] = json!("14d_404_streak");
                            if let Some(p) = fact.valid_provenance(at) {
                                row["consecutive_404"] = json!(p.consecutive_404);
                                row["binding_age_seconds"] = json!(
                                    at.saturating_sub(p.bound_since.unwrap_or(p.first_observed_at))
                                        .max(0)
                                );
                            }
                        }
                        crate::decision::reconciliation::Decay::Paced(cadence, _due_at) => {
                            row["effective_next_at"] = json!(effective_gate);
                            row["next_eligible_at"] = json!(effective_gate);
                            row["effective_due_in_seconds"] =
                                json!(effective_gate.saturating_sub(at).max(0));
                            row["cadence_reason"] = json!("historical_missing_binding");
                            row["decay_cadence_seconds"] = json!(cadence);
                            row["floor_source"] =
                                json!((effective_gate > at).then_some(best_floor_source));
                        }
                        crate::decision::reconciliation::Decay::Ordinary => {
                            if disp.automatic_eligible {
                                row["effective_next_at"] = json!(effective_gate);
                                row["next_eligible_at"] = json!(effective_gate);
                                row["effective_due_in_seconds"] =
                                    json!(effective_gate.saturating_sub(at).max(0));
                                row["floor_source"] =
                                    json!((effective_gate > at).then_some(best_floor_source));
                            } else {
                                row["effective_next_at"] = Value::Null;
                                row["next_eligible_at"] = Value::Null;
                                row["effective_due_in_seconds"] = Value::Null;
                                row["floor_source"] = Value::Null;
                            }
                        }
                    }
                } else if disp.automatic_eligible && !read.in_flight {
                    row["effective_next_at"] = json!(effective_gate);
                    row["next_eligible_at"] = json!(effective_gate);
                    row["effective_due_in_seconds"] =
                        json!(effective_gate.saturating_sub(at).max(0));
                    row["floor_source"] = json!((effective_gate > at).then_some(best_floor_source));
                } else {
                    row["effective_next_at"] = Value::Null;
                    row["next_eligible_at"] = Value::Null;
                    row["effective_due_in_seconds"] = Value::Null;
                    row["floor_source"] = Value::Null;
                }
                if !disp.retired
                    && !disp.settlement_closed
                    && purpose == "job"
                    && read.status == Some(404)
                    && row_historical
                    && facts_snapshot.authority_epoch.is_some()
                    && let Some(p) = fact.provenance.as_ref()
                {
                    let reconfirm_streak = if p.observer_authority_epoch
                        != facts_snapshot.authority_epoch
                        && p.consecutive_404 >= 2
                    {
                        Some(0_u8)
                    } else if p.observer_authority_epoch == facts_snapshot.authority_epoch
                        && p.consecutive_404 == 1
                    {
                        Some(1_u8)
                    } else {
                        None
                    };
                    if let Some(streak) = reconfirm_streak {
                        row["reconfirming_404_streak"] = json!(streak);
                        row["reconfirming_404_required"] = json!(2_u8);
                    }
                }
            } else if !read.in_flight {
                let (read_floor_source, _) = [
                    ("read_backoff", read.local.max(shared_local)),
                    ("retained_floor", read.retained.max(shared_retained)),
                    ("shared_restriction", shared),
                    (
                        "server_restriction",
                        read.server.max(shared_server).max(resource_floor),
                    ),
                ]
                .into_iter()
                .max_by_key(|(_, ts)| *ts)
                .expect("read floors");
                row["effective_next_at"] = json!(next);
                row["effective_due_in_seconds"] = json!(next.saturating_sub(at).max(0));
                row["floor_source"] = json!((next > at).then_some(read_floor_source));
            } else {
                row["effective_next_at"] = Value::Null;
                row["effective_due_in_seconds"] = Value::Null;
                row["floor_source"] = Value::Null;
            }
            rows.push(row);
        }
        Ok((json!(rows), truncated))
    }

    pub(crate) fn reads_projection(&self) -> Result<Value> {
        let snapshot = self.db.unchecked_transaction()?;
        let facts_snapshot = inspection::SnapshotFacts::load(&self.db, now())?;
        let policy = if self.has_table("runtime_policy")? && self.has_table("runtime_state")? {
            self.diagnostic_runtime_policy()?
        } else {
            None
        };
        let effective_config = if let Some(ref policy) = policy {
            let (_, stored) = self.diagnostic_journal_identity()?;
            Self::diagnostic_applied_config(&Config::default(), &stored, Some(policy))?
        } else {
            None
        };
        let lane_revisions = policy
            .as_ref()
            .filter(|_| effective_config.is_some())
            .map(|p| &p["lane_revisions"]);
        let (reads, reads_truncated) = self.current_read_projection_with(
            &facts_snapshot,
            effective_config.as_ref(),
            None,
            lane_revisions,
        )?;
        let mut corrupt = Vec::new();
        let (origin_delivery, origin_delivery_windows, request_activity) = self
            .diagnostic_runtime_telemetry(
                policy.as_ref(),
                facts_snapshot.authority_epoch,
                facts_snapshot.at,
                &mut corrupt,
            )?;
        let read_schedule = self.diagnostic_read_schedule(
            policy.as_ref(),
            effective_config.as_ref(),
            facts_snapshot.authority_epoch,
            facts_snapshot.at,
            &mut corrupt,
        )?;
        let default_cfg = Config::default();
        let operational_disposition = self.operational_disposition_in_tx(
            effective_config.as_ref().unwrap_or(&default_cfg),
            facts_snapshot.at,
        )?;
        snapshot.commit()?;
        let mut out = json!({
            "sampled_at": facts_snapshot.at,
            "reads": reads,
            "reads_truncated": reads_truncated,
            "operational_disposition": operational_disposition,
        });
        if !corrupt.is_empty() {
            out["corrupt_snapshots"] = json!(corrupt);
        }
        if let Some(delivery) = origin_delivery {
            out["origin_delivery"] = delivery;
        }
        if let Some(windows) = origin_delivery_windows {
            out["origin_delivery_windows"] = windows;
        }
        if let Some(activity) = request_activity {
            out["request_activity"] = activity;
        }
        if !read_schedule.is_empty() {
            out["read_schedule"] = Value::Array(
                read_schedule
                    .iter()
                    .map(crate::store::reads::QualifiedReadScheduleLane::reads_view)
                    .collect(),
            );
        }
        Ok(out)
    }

    fn work_projection(
        &self,
        config: &Config,
        lane_revisions: &Value,
        stopped: bool,
        reload: bool,
        accounting: &accounting::AccountingReadSnapshot,
        latest_epoch: Option<u64>,
    ) -> Result<(Value, Vec<RemoteWorkContext>)> {
        let control = self.control()?;
        let waits = self.wait_evidence()?;
        let at = accounting.cutoff.at;
        let mut work = json!({});
        let mut scopes = Vec::with_capacity(LaneId::COUNT);
        for kind in LaneId::ALL {
            let context = self.remote_work_context_with_revision(
                config,
                kind,
                at,
                accounting,
                lane_revisions[kind.as_str()].as_str(),
            )?;
            let RemoteWorkContext {
                scope,
                ref observation,
                ref assessment,
                ref original,
                retry_blocker,
                completion_valid_until,
                completed_mine,
                ..
            } = context;
            let epoch = scope.epoch;
            let history = UnboundHistory::new(latest_epoch, assessment, at);
            let strict_epoch = sql_strict_solver_epoch_expr("request");
            let mut candidates = self.db.prepare(&format!(
                "SELECT id,state,{strict_epoch},work_key,updated_at,job_id IS NULL AND txid IS NULL
                FROM operations WHERE kind=?1
                AND state IN ('loop_active','generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed','model_unknown')
                ORDER BY CASE WHEN state IN ('loop_active','generating','generated','prepared','retry','dispatching') THEN 0 ELSE 1 END,id DESC"
            ))?;
            let mut candidates = candidates.query([kind.as_str()])?;
            let mut id = None;
            let mut selected_op_epoch: Option<u64> = None;
            while let Some(candidate) = candidates.next()? {
                let state = candidate.get_ref(1)?.as_str()?;
                let key = candidate.get_ref(3)?.as_str()?;
                let op_updated_at: i64 = candidate.get(4)?;
                if kind == LaneId::Judge && state == "model_unknown" {
                    let relevance = judging_model_scope(&context, key, op_updated_at);
                    if relevance == "historical_assignment"
                        || (scope.admission_open && relevance != "current_work")
                    {
                        continue;
                    }
                }
                let cand_epoch: Option<u64> = candidate.get(2)?;
                if scope.admission_open
                    && kind != LaneId::Mine
                    && state == "unknown"
                    && candidate.get::<_, bool>(5)?
                    && history.includes(kind, key, cand_epoch, op_updated_at)
                {
                    continue;
                }
                if context.lane_nonblocking(state, cand_epoch, key) == Some(false) {
                    id = Some(candidate.get::<_, i64>(0)?);
                    selected_op_epoch = cand_epoch;
                    break;
                }
            }
            if id.is_none() {
                id = completed_mine;
                if let Some(mine_id) = completed_mine {
                    selected_op_epoch = self
                        .db
                        .query_row(
                            &format!("SELECT {strict_epoch} FROM operations WHERE id=?1"),
                            [mine_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                }
            }
            let op = id.map(|id| self.operation(id)).transpose()?.flatten();
            let admission = self
                .admission_projection_with(
                    config,
                    kind,
                    epoch,
                    op.as_ref()
                        .filter(|o| matches!(o.state.as_str(), "prepared" | "generated" | "retry")),
                    accounting,
                )?
                .value;
            let mut qualified_judge_assessment = if kind == LaneId::Judge {
                Some(assessment.clone())
            } else {
                None
            };
            let judge_wait_assignment = if let Some(ref mut judge_assessment) =
                qualified_judge_assessment
                && context.fresh
            {
                self.judge_work_evidence(config, judge_assessment, at)?
            } else {
                None
            };
            let key = op
                .as_ref()
                .filter(|op| Some(op.id) != completed_mine)
                .and_then(Self::operation_read_key)
                .or_else(|| {
                    (kind == LaneId::Judge
                        && op.is_none()
                        && context.fresh
                        && judge_inventory(
                            qualified_judge_assessment.as_ref().unwrap_or(assessment),
                        ) == JudgeInventory::Blocked("api_dependency_unavailable"))
                    .then_some(judge_wait_assignment)
                    .flatten()
                    .map(|assignment_id| ReadKey::Assignment { assignment_id })
                })
                .unwrap_or(ReadKey::Discovery {
                    lane: kind,
                    source: if kind == LaneId::Judge {
                        DiscoverySource::Assignments
                    } else {
                        DiscoverySource::Challenge
                    },
                });
            let backoff = self.read_backoff(&key)?;
            let targeted_discovery = op
                .as_ref()
                .is_some_and(|op| op.state == "prepared" || op.state == "dispatching");
            let discovery_at = match &key {
                ReadKey::Discovery { .. } if targeted_discovery => {
                    self.discovery_next_at(config, kind, &backoff)?
                }
                ReadKey::Discovery { .. } => {
                    self.ordinary_discovery_next_at(config, kind, &backoff, at)?
                }
                ReadKey::Assignment { assignment_id } => backoff.next_at.max(
                    self.request_not_before(config, Endpoint::ExplorerTx, Some(assignment_id))?,
                ),
                _ => backoff.next_at,
            };
            let mut next = Some(discovery_at.max(now()));
            let (mut phase, mut reason, mut action) =
                ("observing", "observation_due", "observe_challenge");
            if kind == LaneId::Judge {
                action = "observe_assignments";
            }
            let read_key = self.read_key_projection(&key)?;
            let in_flight: bool = self.db.query_row(
                "SELECT COALESCE((SELECT in_flight FROM read_state
                WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0),0)",
                params![
                    read_key["owner"].as_str(),
                    read_key["purpose"].as_str(),
                    read_key["resource"].as_str()
                ],
                |r| r.get(0),
            )?;
            if in_flight {
                reason = "read_in_flight";
                next = None;
            } else if backoff.next_at > now() || (backoff.failures > 0 && discovery_at > now()) {
                reason = "read_backoff";
            } else if discovery_at > now() {
                reason = "cadence";
            }
            if let Some(op) = &op {
                next = Some(op.next_at.max(backoff.next_at).max(now()));
                match op.state.as_str() {
                    "generating" | "loop_active" => {
                        let pending:bool=self.db.query_row("SELECT COALESCE(json_extract(evidence,'$.state')='awaiting_admission',0)
                            FROM operation_evidence WHERE operation_id=?1",[op.id],|r|r.get(0)).optional()?.unwrap_or(false);
                        phase = if pending {
                            "awaiting_admission"
                        } else {
                            "preparing"
                        };
                        reason = if pending {
                            "awaiting_admission"
                        } else {
                            "model_running"
                        };
                        action = if pending {
                            "revalidate_launch_gate"
                        } else {
                            "await_model"
                        };
                        next = None;
                    }
                    "confirmed" | "final" if Some(op.id) == completed_mine => {
                        phase = "completed";
                        reason = "current_epoch_completed";
                        action = "observe_challenge";
                        next = (!in_flight).then_some(discovery_at.max(now()));
                    }
                    "generated" | "prepared" | "retry" => {
                        phase = "prepared";
                        reason = "fresh_evidence_required";
                        action = "revalidate_request";
                        let endpoint = if kind == LaneId::Judge {
                            Endpoint::Assignments
                        } else {
                            Endpoint::Challenge
                        };
                        next = (!in_flight).then_some(
                            op.next_at
                                .max(backoff.next_at)
                                .max(self.request_not_before(config, endpoint, None)?)
                                .max(now()),
                        );
                        if admission["allowed"] == false {
                            phase = "blocked";
                            reason = admission["reason"]
                                .as_str()
                                .unwrap_or("request_eligibility");
                            action = if reason == "manual_authorization_required" {
                                "authorize"
                            } else {
                                "await_reconciliation"
                            };
                            next = next.and_then(|read_at| {
                                admission["not_before"].as_i64().map(|at| at.max(read_at))
                            });
                        }
                    }
                    "completed" => {
                        phase = "completed";
                        reason = "current_epoch_completed";
                        action = "observe_challenge";
                        next = (!in_flight).then_some(discovery_at.max(now()));
                    }
                    "dispatching" => {
                        phase = "dispatching";
                        reason = "effect_in_flight";
                        action = "await_effect";
                        next = None;
                    }
                    "queued" | "unknown" | "included_pending" | "confirmed" => {
                        let closed_window = op.state == "confirmed"
                            && self.operation_settlement_window_closed(op.id, now())?;
                        phase = if op.state == "confirmed" {
                            "included"
                        } else {
                            op.state.as_str()
                        };
                        if closed_window {
                            reason = "settlement_window_closed";
                            action = "settlement_window_closed";
                            next = None;
                        } else {
                            reason = "authoritative_evidence_required";
                            action = if op.txid.is_some() {
                                "read_receipt"
                            } else if op.job_id.is_some() {
                                "read_job"
                            } else {
                                "authoritative_recovery"
                            };
                            if op.txid.is_none() && op.job_id.is_none() {
                                next = None;
                            }
                        }
                    }
                    "model_unknown" => {
                        phase = "blocked";
                        reason = "model_uncertain";
                        action = "recover_model";
                        next = None;
                    }
                    _ => {}
                }
            } else if admission["allowed"] == false
                && config.preparation(kind).is_none_or(|p| !p.while_blocked)
            {
                phase = "blocked";
                reason = admission["reason"]
                    .as_str()
                    .unwrap_or("request_eligibility");
                action = "await_reconciliation";
                next = admission["not_before"].as_i64();
            }
            if observation.as_ref().is_some_and(|o| o["answered"] == true)
                && kind == LaneId::Answer
                && op.is_none()
            {
                phase = "answered";
                reason = "hosted_answer_observed";
            }
            if config.mode(kind) == Mode::ReadOnly {
                phase = "read_only";
                reason = "capability_read_only";
            }
            if stopped {
                phase = "stopped";
                reason = "controller_stopped";
                action = "start_controller";
                next = None;
            }
            if reload {
                phase = "blocked";
                reason = "config_reload_rejected";
                action = "repair_config";
                next = None;
            }
            let lane_paused: bool = self.db.query_row(
                "SELECT paused FROM lane_control WHERE lane=?1",
                [kind.as_str()],
                |r| r.get(0),
            )?;
            if lane_paused {
                phase = "paused";
                reason = "lane_paused";
                action = "resume_lane";
                next = None;
            }
            if control.paused {
                phase = "paused";
                reason = "admission_paused";
                action = "resume";
                next = None;
            }
            if config.mode(kind) == Mode::Off {
                phase = "off";
                reason = "capability_off";
                action = "enable_capability";
                next = None;
            }
            let mut lane = json!({"phase":phase,"reason":reason,"next_action":action,"next_at":next,"epoch":epoch,
                "operation_id":id,"operation_epoch":selected_op_epoch,
                "completion_valid_until":if phase=="completed" { completion_valid_until } else { None },
                "binding_revision":op.as_ref().map(|o|o.binding_revision),"read_key":read_key,
                "admission":admission,"manual_authorized":self.manual_authorized(kind,epoch)?});
            if kind == LaneId::Answer
                && let Some(al) = self.answerloop_progress_summary(id, epoch)?
            {
                lane["answerloop"] = al;
            }
            let effect_since = id
                .map(|id| {
                    self.db
                        .query_row(
                            "SELECT blocked_since FROM operation_evidence WHERE operation_id=?1",
                            [id],
                            |r| r.get::<_, Option<i64>>(0),
                        )
                        .optional()
                })
                .transpose()?
                .flatten()
                .flatten();
            lane["wait"] = waits
                .get(&id.unwrap_or(-1))
                .unwrap_or(&WaitEvidence::default())
                .projection(
                    op.as_ref().map_or("", |o| o.state.as_str()),
                    effect_since,
                    now(),
                );
            if config.preparation(kind).is_some() {
                let answer_key = if kind == LaneId::Answer && context.fresh {
                    epoch
                        .zip(
                            observation
                                .as_ref()
                                .and_then(|row| row["fingerprint"].as_str())
                                .filter(|fingerprint| !fingerprint.is_empty()),
                        )
                        .map(|(epoch, fingerprint)| format!("{epoch}:{fingerprint}"))
                } else {
                    None
                };
                type ModelAttemptRow = (
                    i64,
                    String,
                    String,
                    Option<String>,
                    String,
                    Option<bool>,
                    i64,
                    Option<String>,
                );
                let answer_epoch = if kind == LaneId::Answer { epoch } else { None };
                let strict_o_epoch = sql_strict_solver_epoch_expr("o.request");
                let query_latest =
                    |work_key: Option<&str>| -> rusqlite::Result<Option<ModelAttemptRow>> {
                        self.db.query_row(
                    &format!(
                        "SELECT o.id,o.work_key,o.state,
                     CASE WHEN e.model_attempt IS NOT NULL AND NOT json_valid(e.model_attempt) THEN 'invalid'
                          WHEN json_type(e.model_attempt,'$.completion') IS NOT NULL
                          AND json_type(e.model_attempt,'$.completion')!='null'
                          THEN json_quote(json_extract(e.model_attempt,'$.completion')) END,o.revision,
                     CASE WHEN json_valid(e.model_attempt) THEN json_extract(e.model_attempt,'$.producer.preflight_admission.authority_epoch')=(SELECT authority_epoch FROM runtime_authority WHERE singleton=1) END,
                     o.updated_at,
                     CASE WHEN o.kind='answer' AND json_valid(o.payload) AND json_valid(o.request) THEN json_object(
                         'answer',json_extract(o.payload,'$.answer'),
                         'words',json_extract(o.request,'$.solver.words'),
                         'history',json_extract(o.request,'$.solver.history')) END
                     FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
                     WHERE o.kind=?1 AND (?2 IS NULL OR {strict_o_epoch}=?2)
                     AND (?3 IS NULL OR o.work_key=?3)
                     AND (e.model_attempt IS NOT NULL OR EXISTS(SELECT 1 FROM answerloop_run r WHERE r.operation_id=o.id) OR o.state IN ('loop_active','model_unknown','superseded_model_unknown','abandoned_model','retry_model','prelaunch_failed','rejected'))
                     ORDER BY o.id DESC LIMIT 1"
                    ),
                    params![kind.as_str(),answer_epoch,work_key],
                    |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()
                    };
                let latest = match kind {
                    LaneId::Judge => query_latest(op.as_ref().map(|op| op.key.as_str()))?,
                    _ => match answer_key
                        .as_deref()
                        .map(|key| query_latest(Some(key)))
                        .transpose()?
                        .flatten()
                    {
                        Some(matching) => Some(matching),
                        None => query_latest(None)?,
                    },
                };
                if let Some((
                    id,
                    key,
                    state,
                    completion,
                    revision,
                    current_runtime,
                    op_updated_at,
                    lint_context,
                )) = latest
                {
                    if let Some(report) =
                        super::epoch::analyze_answer_row_naturalness(lint_context.as_deref())
                    {
                        let mut tags = Vec::new();
                        if report.one_word_sentence_triplet {
                            tags.push("one_word_sentence_triplet");
                        }
                        if report.crammed_all_words_single_sentence {
                            tags.push("crammed_all_words_single_sentence");
                        }
                        if report.high_history_overlap {
                            tags.push("high_history_overlap");
                        }
                        lane["lint"] = json!(tags);
                        lane["lint_operation_id"] = json!(id);
                    }
                    let model_assessment =
                        self.model_retry_assessment(kind, &key, config, now())?;
                    lane["model"] = serde_json::to_value(&model_assessment)?;
                    let model = &mut lane["model"];
                    let completion = completion.and_then(|value| {
                        serde_json::from_str::<NativeAttemptCompletion>(&value)
                            .inspect_err(|_| model["corrupt_completion"] = json!(true))
                            .ok()
                    });
                    model["operation_id"] = json!(id);
                    model["state"] = json!(state);
                    model["current_runtime"] = json!(current_runtime == Some(true));
                    model["budget_used"] = json!(model_assessment.total_attempts);
                    model["budget_limit"] = json!(model_assessment.attempt_limit);
                    model["failure_category"] = json!(
                        completion
                            .as_ref()
                            .filter(|completion| completion.outcome != NativeOutcome::Captured)
                            .map(|completion| completion.reason_code.as_str())
                    );
                    if let Some(detail) = completion.as_ref().and_then(|entry| entry.grade_failure)
                    {
                        model["grade_failure"] = json!(detail);
                    }
                    if let Some(detail) = completion.and_then(|entry| entry.select_failure) {
                        model["select_failure"] = json!(detail);
                    }
                    model["current_route"] = json!(
                        lane_revisions[kind.as_str()]
                            .as_str()
                            .map(|current| revision == current)
                    );
                    model["scope"] = json!(if kind == LaneId::Answer {
                        match answer_key.as_deref() {
                            Some(current) if key == current => "current_work",
                            Some(_) => "historical_epoch",
                            None => "unassessed_epoch",
                        }
                    } else if op
                        .as_ref()
                        .is_some_and(|op| op.key == key && op.state != "model_unknown")
                    {
                        "current_work"
                    } else {
                        judging_model_scope(&context, &key, op_updated_at)
                    });
                }
            }
            if kind == LaneId::Answer
                && let Some(original) = original
            {
                let blocker = retry_blocker;
                let discovery = ReadKey::Discovery {
                    lane: kind,
                    source: DiscoverySource::Challenge,
                };
                let discovery_backoff = if matches!(key, ReadKey::Discovery { .. }) {
                    backoff
                } else {
                    self.read_backoff(&discovery)?
                };
                let discovery_at = self.discovery_next_at(config, kind, &discovery_backoff)?;
                let discovery_flight: bool = self.db.query_row(
                    "SELECT COALESCE((SELECT in_flight FROM read_state
                        WHERE owner='answer' AND purpose='discovery' AND resource='challenge'),0)",
                    [],
                    |r| r.get(0),
                )?;
                let (mut retry_reason, mut retry_at) =
                    blocker.unwrap_or(("fresh_evidence_required", Some(now().max(discovery_at))));
                if blocker.is_none() {
                    if observation.as_ref().is_some_and(|o| o["answered"] == true) {
                        retry_reason = "hosted_answer_observed";
                    } else if discovery_flight {
                        retry_reason = "freshness_in_flight";
                        retry_at = None;
                    } else if discovery_backoff.next_at > now()
                        || (discovery_backoff.failures > 0 && discovery_at > now())
                    {
                        retry_reason = "read_backoff";
                        retry_at = Some(discovery_at);
                    }
                }
                if stopped
                    || reload
                    || control.paused
                    || lane_paused
                    || config.mode(kind) != Mode::Active
                {
                    retry_reason = reason;
                    retry_at = next;
                }
                let veto = blocker.map(|(code, _)| code);
                let mut lineage = json!({
                    "prior_operation_id":original.id,"prior_state":original.state,"reason":veto
                });
                let run = &lane["answerloop"];
                if run["operation_id"] == original.id && run["linked_retry_operation_id"].is_i64() {
                    lineage["operation_id"] = run["linked_retry_operation_id"].clone();
                    lineage["state"] = run["linked_retry_state"].clone();
                } else if veto == Some("answer_already_accepted")
                    && let Some((id, state)) = self.db.query_row(
                        "SELECT o.id,o.state FROM operation_links l JOIN operations o ON o.id=l.operation_id
                         WHERE l.retry_of=?1 AND o.kind='answer' AND o.work_key=?2 AND o.id>?1
                         AND o.state IN ('included_pending','confirmed','final') ORDER BY o.id DESC LIMIT 1",
                        params![original.id, original.key],
                        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
                    ).optional()?
                {
                    lineage["operation_id"] = json!(id);
                    lineage["state"] = json!(state);
                }
                lane["retry_lineage"] = lineage;
                lane["retry"] = json!({"original_operation_id":original.id,"policy_eligible":blocker.is_none(),
                        "reason":retry_reason,"next_at":retry_at,
                        "restriction_basis":lane["admission"]["restriction_basis"],
                        "request_restriction_at":lane["admission"]["request_restriction_at"],
                        "next_action":if blocker.is_none(){"revalidate_challenge"}else{"await_retry_eligibility"},
                        "requires_fresh_eligibility":true,"manual_authorized":self.manual_authorized(kind,epoch)?});
            }
            if kind == LaneId::Judge {
                lane["assessment"] =
                    qualified_judge_assessment.unwrap_or_else(|| assessment.clone());
                if op.is_none()
                    && context.fresh
                    && assessment["source"].is_string()
                    && matches!(
                        judge_inventory(&lane["assessment"]),
                        JudgeInventory::Idle | JudgeInventory::Exhausted
                    )
                    && lane["model"]["scope"] != "unassessed_assignment"
                    && !in_flight
                    && backoff.next_at <= now()
                    && lane["phase"] == "observing"
                {
                    lane["reason"] = json!("no_eligible_in_observed_inventory");
                }
            }
            work[kind.as_str()] = lane;
            scopes.push(context);
        }
        Ok((work, scopes))
    }

    pub(super) fn diagnostic_journal_identity(&self) -> Result<(String, Value)> {
        let stored: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity = serde_json::from_str(&stored)?;
        Ok((stored, identity))
    }

    pub(super) fn diagnostic_runtime_policy(&self) -> Result<Option<Value>> {
        let policy: Option<String> = self
            .db
            .query_row(
                "SELECT p.policy FROM runtime_policy p
             JOIN runtime_state r USING(singleton) WHERE p.singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(policy.as_deref().map(serde_json::from_str).transpose()?)
    }

    pub(super) fn sanitize_public_runtime_policy(policy: Option<&Value>) -> Option<Value> {
        policy.map(|raw| {
            let mut sanitized = raw.clone();
            if let Some(obj) = sanitized.as_object_mut() {
                obj.remove("request_activity");
                obj.remove("restriction_counts");
                obj.remove("read_schedule");
            }
            sanitized
        })
    }

    fn diagnostic_runtime_telemetry(
        &self,
        policy: Option<&Value>,
        authority_epoch: Option<u64>,
        at: i64,
        corrupt: &mut Vec<&'static str>,
    ) -> Result<(Option<Value>, Option<Value>, Option<Value>)> {
        const MAX_WINDOW_SNAPSHOT_STALE_SECONDS: i64 = 300;
        let Some(policy) = policy else {
            return Ok((None, None, None));
        };
        let raw_delivery = policy.get("origin_delivery").filter(|v| !v.is_null());
        let raw_windows = policy
            .get("origin_delivery_windows")
            .filter(|v| !v.is_null());
        let raw_activity = policy.get("request_activity").filter(|v| !v.is_null());
        if raw_delivery.is_none() && raw_windows.is_none() && raw_activity.is_none() {
            return Ok((None, None, None));
        }
        if !self.has_table("runtime_state")? {
            return Ok((None, None, None));
        }
        let Some((stopped, runtime_instance, observed_at)): Option<(bool, Option<String>, i64)> =
            self.db
                .query_row(
                    "SELECT COALESCE(controller_stopped,0), runtime_instance, observed_at FROM runtime_state WHERE singleton=1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
        else {
            return Ok((None, None, None));
        };
        if stopped {
            return Ok((None, None, None));
        }
        let Some(instance) = runtime_instance.filter(|value| !value.is_empty()) else {
            return Ok((None, None, None));
        };
        let Some(epoch) = authority_epoch else {
            return Ok((None, None, None));
        };
        let generation = self.control()?.generation;
        let recorded = &policy["process"];
        if recorded["runtime_instance"].as_str() != Some(instance.as_str())
            || recorded["authority_epoch"].as_u64() != Some(epoch)
            || recorded["account_generation"].as_i64() != Some(generation)
        {
            return Ok((None, None, None));
        }
        let delivery = raw_delivery.and_then(|raw| {
            let snapshot =
                serde_json::from_value::<crate::net::origins::OriginDeliverySnapshot>(raw.clone())
                    .ok()?;
            let valid_failure_reason = |reason: &str| {
                matches!(
                    reason,
                    "connect" | "header_timeout" | "stale_connection" | "edge_unavailable"
                )
            };
            if snapshot.configured_origins == 0
                || snapshot.configured_origins > crate::net::origins::MAX_CANDIDATE_ORIGINS
                || snapshot.preferred_index >= snapshot.configured_origins
                || !crate::fs_util::is_lower_hex(&snapshot.policy_revision, 64)
                || snapshot.last_switch_at.is_some_and(|ts| ts < 0)
                || snapshot.preference_until.is_some_and(|ts| ts < 0)
                || snapshot.last_failover_at.is_some_and(|ts| ts < 0)
                || snapshot
                    .last_switch_reason
                    .as_deref()
                    .is_some_and(|reason| !valid_failure_reason(reason))
                || snapshot.usable_fallback_completions
                    > snapshot.logical_requests_attempting_fallback
                || snapshot.origins.len() > crate::net::origins::MAX_CANDIDATE_ORIGINS
            {
                return None;
            }
            let mut seen_origin_indices =
                std::collections::HashSet::with_capacity(snapshot.origins.len());
            for ep in &snapshot.origins {
                let expected_role = if ep.index == 0 {
                    crate::net::origins::OriginRole::Primary
                } else {
                    crate::net::origins::OriginRole::Fallback
                };
                if ep.index >= snapshot.configured_origins
                    || !seen_origin_indices.insert(ep.index)
                    || ep.role != expected_role
                    || ep.last_success_at.is_some_and(|ts| ts < 0)
                    || ep.last_failure_at.is_some_and(|ts| ts < 0)
                    || ep
                        .last_failure_reason
                        .as_deref()
                        .is_some_and(|reason| !valid_failure_reason(reason))
                {
                    return None;
                }
            }
            let validated = serde_json::to_value(&snapshot).ok()?;
            (&validated == raw).then_some(validated)
        });
        let windows_fresh =
            observed_at >= 0 && at.saturating_sub(observed_at) <= MAX_WINDOW_SNAPSHOT_STALE_SECONDS;
        if raw_delivery.is_some() && delivery.is_none() {
            corrupt.push("origin_delivery");
        }
        let windows = if windows_fresh {
            raw_windows.and_then(|raw| {
                let snapshot = serde_json::from_value::<
                    crate::net::origins::OriginDeliveryWindowsSnapshot,
                >(raw.clone())
                .ok()?;
                if !snapshot.is_valid() {
                    return None;
                }
                let validated = serde_json::to_value(&snapshot).ok()?;
                (&validated == raw).then_some(validated)
            })
        } else {
            None
        };
        let activity = if windows_fresh {
            raw_activity.and_then(|raw| {
                let snapshot =
                    serde_json::from_value::<crate::net::traffic::RequestActivitySnapshot>(
                        raw.clone(),
                    )
                    .ok()?;
                if !snapshot.validate(
                    crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
                    &crate::protocol::ACTIVITY_KIND_NAMES,
                    &crate::protocol::ACTIVITY_CLASS_NAMES,
                ) {
                    return None;
                }
                let mut validated = serde_json::to_value(&snapshot).ok()?;
                if &validated != raw {
                    return None;
                }
                crate::net::traffic::RestrictionSnapshot::attach(
                    &mut validated,
                    policy.get("restriction_counts"),
                );
                Some(validated)
            })
        } else {
            None
        };
        if windows_fresh {
            if raw_windows.is_some() && windows.is_none() {
                corrupt.push("origin_delivery_windows");
            }
            if raw_activity.is_some() && activity.is_none() {
                corrupt.push("request_activity");
            }
        }
        let recent = |value: &Value| {
            value["sampled_at"].as_i64().is_some_and(|ts| {
                at.saturating_sub(ts) <= MAX_WINDOW_SNAPSHOT_STALE_SECONDS
                    && ts <= at.saturating_add(60)
            })
        };
        Ok((delivery, windows.filter(recent), activity.filter(recent)))
    }

    fn diagnostic_read_schedule(
        &self,
        policy: Option<&Value>,
        effective_config: Option<&Config>,
        authority_epoch: Option<u64>,
        at: i64,
        corrupt: &mut Vec<&'static str>,
    ) -> Result<Vec<crate::store::reads::QualifiedReadScheduleLane>> {
        const MAX_SCHEDULE_AGE_SECONDS: i64 = 30;
        let (Some(policy), Some(config), Some(epoch)) = (policy, effective_config, authority_epoch)
        else {
            return Ok(Vec::new());
        };
        let Some(raw) = policy.get("read_schedule").filter(|v| !v.is_null()) else {
            return Ok(Vec::new());
        };
        let Some(snapshot) =
            serde_json::from_value::<crate::store::ReadScheduleSnapshot>(raw.clone())
                .ok()
                .filter(|snapshot| snapshot.validate())
        else {
            corrupt.push("read_schedule");
            return Ok(Vec::new());
        };
        if snapshot.sampled_at > at
            || at.saturating_sub(snapshot.sampled_at) > MAX_SCHEDULE_AGE_SECONDS
            || !self.has_table("runtime_state")?
        {
            return Ok(Vec::new());
        }
        let Some((stopped, reload_blocked, runtime_instance, observed_at)): Option<(
            bool,
            bool,
            Option<String>,
            i64,
        )> = self
            .db
            .query_row(
                "SELECT COALESCE(controller_stopped,0), reload_blocked, runtime_instance, observed_at
                 FROM runtime_state WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        else {
            return Ok(Vec::new());
        };
        if stopped
            || reload_blocked
            || observed_at > at.saturating_add(60)
            || at.saturating_sub(observed_at) > MAX_SCHEDULE_AGE_SECONDS
        {
            return Ok(Vec::new());
        }
        let Some(instance) = runtime_instance.filter(|value| !value.is_empty()) else {
            return Ok(Vec::new());
        };
        let control = self.control()?;
        if control.paused {
            return Ok(Vec::new());
        }
        let recorded = &policy["process"];
        if recorded["run_mode"].as_str() != Some("continuous")
            || recorded["runtime_instance"].as_str() != Some(instance.as_str())
            || recorded["authority_epoch"].as_u64() != Some(epoch)
            || recorded["account_generation"].as_i64() != Some(control.generation)
        {
            return Ok(Vec::new());
        }

        let mut qualified = Vec::with_capacity(snapshot.lanes.len());
        let mut paired_failed = false;
        for entry in &snapshot.lanes {
            let Some(kind) = LaneId::parse(&entry.lane) else {
                continue;
            };
            if let Some(q) = self.qualify_read_schedule_lane(
                policy,
                config,
                epoch,
                control.generation,
                at,
                kind,
                entry,
            )? {
                qualified.push(q);
            } else if entry.paired {
                paired_failed = true;
            }
        }
        if paired_failed {
            qualified.retain(|entry| !entry.paired);
        }
        Ok(qualified)
    }

    #[allow(clippy::too_many_arguments)]
    fn qualify_read_schedule_lane(
        &self,
        policy: &Value,
        config: &Config,
        authority_epoch: u64,
        control_generation: i64,
        at: i64,
        kind: LaneId,
        entry: &crate::store::ReadScheduleLane,
    ) -> Result<Option<crate::store::reads::QualifiedReadScheduleLane>> {
        let Some(applied_lane_rev) = policy["lane_revisions"][kind.as_str()].as_str() else {
            return Ok(None);
        };
        if !crate::store::reads::valid_lowerhex_64(applied_lane_rev)
            || entry.config_revision != applied_lane_rev
        {
            return Ok(None);
        }
        let Some((lane_paused, lane_control_rev)): Option<(bool, i64)> = self
            .db
            .query_row(
                "SELECT paused, control_revision FROM lane_control WHERE lane=?1",
                [kind.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        if lane_paused || lane_control_rev != entry.control_revision {
            return Ok(None);
        }
        if entry.reason == "ordinary"
            && entry.wake_at.is_none()
            && !entry.paired
            && entry.historical_count > 0
        {
            return Ok(Some(crate::store::reads::QualifiedReadScheduleLane {
                lane: entry.lane.clone(),
                reason: entry.reason.clone(),
                wake_at: None,
                evidence_until: None,
                evidence_expired: false,
                ordinary_at: entry.ordinary_at,
                next_ordinary_at: None,
                paired: false,
                historical_count: entry.historical_count,
                earliest_historical_recheck_at: entry.earliest_historical_recheck_at,
            }));
        }
        if config.mode(kind) != Mode::Active || !config.lane_allows_elective_scheduled_idle(kind) {
            return Ok(None);
        }
        if !matches!(entry.reason.as_str(), "settled" | "empty") {
            return Ok(None);
        }
        let Some(wake_at) = entry.wake_at else {
            return Ok(None);
        };
        if entry.source_at > at || at >= wake_at || wake_at <= entry.ordinary_at {
            return Ok(None);
        }
        let sched_cfg = config.schedule(kind);
        let obj = crate::store::ReadScheduleSnapshot::objective_seconds_for(kind);
        let max_gap = sched_cfg.poll_seconds.min(obj).saturating_add(1);
        let max_wake = entry
            .source_at
            .saturating_add(i64::try_from(max_gap).unwrap_or(i64::MAX));
        let max_evidence = entry.source_at.saturating_add(
            i64::try_from(sched_cfg.observation_max_age_seconds).unwrap_or(i64::MAX),
        );
        if wake_at > max_wake || entry.evidence_until > max_evidence {
            return Ok(None);
        }
        let discovery_row: Option<(bool, u32, i64)> = self
            .db
            .query_row(
                "SELECT in_flight, failures, MAX(local_next_at, server_not_before, retained_conservative_floor)
                 FROM read_state
                 WHERE owner=?1 AND purpose='discovery' AND resource='' AND retired=0",
                [kind.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((in_flight, failures, next_at)) = discovery_row
            && (in_flight || failures > 0 || next_at > wake_at)
        {
            return Ok(None);
        }
        let proof_ok = match kind {
            LaneId::Answer | LaneId::Mine => {
                let Some(expected_seq) = entry.source_seq else {
                    return Ok(None);
                };
                let Some((obs_auth, obs_gen, obs_seq, obs_at, obs_epoch, obs_answered, obs_fp)):
                    Option<(u64, i64, u64, i64, u64, bool, String)> = self
                    .db
                    .query_row(
                        "SELECT authority_epoch, generation, request_sequence, observed_at, epoch, answered, fingerprint
                         FROM lane_observations WHERE lane=?1",
                        [kind.as_str()],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                            ))
                        },
                    )
                    .optional()?
                else {
                    return Ok(None);
                };
                if obs_auth != authority_epoch
                    || obs_gen != control_generation
                    || obs_seq != expected_seq
                    || obs_at != entry.source_at
                {
                    return Ok(None);
                }
                if !self.lane_scheduled_idle_operations_clear(
                    config,
                    kind,
                    Some((obs_epoch, &obs_fp)),
                    at,
                )? {
                    return Ok(None);
                }
                if kind == LaneId::Answer && !obs_answered {
                    return Ok(None);
                }
                if kind == LaneId::Mine {
                    let key_prefix = format!("{obs_epoch}:");
                    let completed_current: bool = self.db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM operations
                         WHERE kind='mine' AND state IN ('confirmed','final','completed')
                         AND work_key LIKE ?1)",
                        [format!("{key_prefix}%")],
                        |r| r.get(0),
                    )?;
                    if !completed_current {
                        if config.capabilities.mine.schedule.each_epoch {
                            return Ok(None);
                        }
                        let last_completed: Option<i64> = self.db.query_row(
                            "SELECT MAX(created_at) FROM operations
                             WHERE kind='mine' AND state IN ('confirmed','final','completed')",
                            [],
                            |r| r.get(0),
                        )?;
                        let interval =
                            i64::try_from(config.capabilities.mine.schedule.interval_seconds)
                                .unwrap_or(i64::MAX);
                        if last_completed.is_none_or(|ts| ts.saturating_add(interval) <= at) {
                            return Ok(None);
                        }
                    }
                }
                true
            }
            LaneId::Judge => {
                if entry.source_seq.is_some() {
                    return Ok(None);
                }
                if !self.lane_scheduled_idle_operations_clear(config, LaneId::Judge, None, at)? {
                    return Ok(None);
                }
                let raw: Option<String> = self
                    .db
                    .query_row(
                        "SELECT json_extract(lane_participation, '$.judge')
                         FROM runtime_state WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let Some(raw) = raw else {
                    return Ok(None);
                };
                let Ok(record) = serde_json::from_str::<Value>(&raw) else {
                    return Ok(None);
                };
                let Ok(stamp) = serde_json::from_value::<crate::store::AdmissionStampSnapshot>(
                    record["stamp"].clone(),
                ) else {
                    return Ok(None);
                };
                if !Self::observation_stamp_matches(&self.db, LaneId::Judge, &stamp)? {
                    return Ok(None);
                }
                let assessment = &record["assessment"];
                assessment["observed_at"].as_i64() == Some(entry.source_at)
                    && assessment["completeness"].as_str() == Some("complete")
                    && assessment["observed_opportunities"].as_u64() == Some(0)
                    && assessment["valid_until"]
                        .as_i64()
                        .is_some_and(|vu| entry.evidence_until <= vu)
            }
        };
        if !proof_ok {
            return Ok(None);
        }
        Ok(Some(crate::store::reads::QualifiedReadScheduleLane {
            lane: entry.lane.clone(),
            reason: entry.reason.clone(),
            wake_at: Some(wake_at),
            evidence_until: Some(entry.evidence_until),
            evidence_expired: at >= entry.evidence_until,
            ordinary_at: entry.ordinary_at,
            next_ordinary_at: Some(wake_at),
            paired: entry.paired,
            historical_count: entry.historical_count,
            earliest_historical_recheck_at: entry.earliest_historical_recheck_at,
        }))
    }

    pub(super) fn diagnostic_applied_config(
        config: &Config,
        stored: &Value,
        policy: Option<&Value>,
    ) -> Result<Option<Config>> {
        if let Some(policy) = policy
            && let (Ok(capabilities), Ok(identity), Ok(runtime)) = (
                <crate::config::Capabilities as serde::Deserialize>::deserialize(
                    &policy["capabilities"],
                ),
                <crate::config::IdentityPolicy as serde::Deserialize>::deserialize(
                    &policy["identity"],
                ),
                <crate::config::RuntimePolicy as serde::Deserialize>::deserialize(
                    &policy["runtime"],
                ),
            )
            && serde_json::to_value(&capabilities)? == policy["capabilities"]
            && serde_json::to_value(identity)? == policy["identity"]
            && serde_json::to_value(runtime)? == policy["runtime"]
            && LaneId::ALL.into_iter().all(|lane| {
                policy["lane_revisions"][lane.as_str()]
                    .as_str()
                    .is_some_and(|revision| !revision.is_empty())
            })
        {
            let mut captured = config.clone();
            captured.network.chain = stored["chain"]
                .as_str()
                .context("journal chain missing")?
                .to_owned();
            captured.network.address = stored["address"]
                .as_str()
                .context("journal address missing")?
                .to_owned();
            captured.network.base_url = stored["base_url"]
                .as_str()
                .context("journal origin missing")?
                .to_owned();
            captured.capabilities = capabilities;
            captured.identity = identity;
            captured.runtime = runtime;
            Ok(Some(captured))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn drain_snapshot(&self, config: &Config) -> Result<DrainJournalSnapshot> {
        let snapshot = self.db.unchecked_transaction()?;
        let (database_id, _) = self.database_identity()?;
        let control = self.control()?;
        let active_answerloops: u64 = self.db.query_row(
            "SELECT COUNT(*) FROM operations WHERE state = 'loop_active'",
            [],
            |r| r.get(0),
        )?;
        let generating_ops: u64 = self.db.query_row(
            "SELECT COUNT(*) FROM operations WHERE state = 'generating'",
            [],
            |r| r.get(0),
        )?;
        let dispatching_ops: u64 = self.db.query_row(
            "SELECT COUNT(*) FROM operations WHERE state = 'dispatching'",
            [],
            |r| r.get(0),
        )?;
        let mut dirs: std::collections::BTreeSet<PathBuf> =
            config.configured_spool_dirs().into_iter().collect();
        if let Some(applied) = self.applied_policy_config(config)? {
            dirs.extend(applied.configured_spool_dirs());
        }
        drop(snapshot);
        Ok(DrainJournalSnapshot {
            database_id,
            paused: control.paused,
            generation: control.generation,
            active_answerloops,
            generating_ops,
            dispatching_ops,
            spool_dirs: dirs.into_iter().collect(),
        })
    }

    pub(super) fn applied_policy_config(&self, config: &Config) -> Result<Option<Config>> {
        let (_, stored) = self.diagnostic_journal_identity()?;
        let policy = self.diagnostic_runtime_policy()?;
        Self::diagnostic_applied_config(config, &stored, policy.as_ref())
    }

    pub(crate) fn status(&self, config: &Config) -> Result<Value> {
        self.status_with_mode(config, None)
    }

    pub(crate) fn status_compact(&self, config: &Config) -> Result<Value> {
        self.status_with_mode(config, Some(64))
    }

    pub(crate) fn status_with_mode(
        &self,
        config: &Config,
        max_witnesses: Option<usize>,
    ) -> Result<Value> {
        let snapshot = self.db.unchecked_transaction()?;
        let control = self.control()?;
        let (stored_identity, stored) = self.diagnostic_journal_identity()?;
        let mut stmt = self.db.prepare(
            "SELECT kind,state,COUNT(*) FROM operations GROUP BY kind,state ORDER BY kind,state",
        )?;
        let counts=stmt.query_map([],|r|Ok(json!({"kind":r.get::<_,String>(0)?,"state":r.get::<_,String>(1)?,"count":r.get::<_,u64>(2)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
        let runtime:Option<(String,bool,String,i64)>=self.db.query_row("SELECT effective_revision,reload_blocked,capabilities,observed_at FROM runtime_state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let policy = self.diagnostic_runtime_policy()?;
        let effective_config = Self::diagnostic_applied_config(config, &stored, policy.as_ref())?;
        let runtime_instance: Option<String> = self
            .db
            .query_row(
                "SELECT runtime_instance FROM runtime_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let accounting = effective_config
            .as_ref()
            .map(|config| accounting::AccountingReadSnapshot::load(&self.db, config))
            .transpose()?;
        let status_at = accounting.as_ref().map_or_else(now, |a| a.cutoff.at);
        let facts_snapshot = inspection::SnapshotFacts::load(&self.db, status_at)?;
        let authority_epoch = facts_snapshot.authority_epoch;
        let public_policy = Self::sanitize_public_runtime_policy(policy.as_ref());
        let effective=runtime.as_ref().map(|(revision,reload,capabilities,at)| -> Result<Value>{
            Ok(json!({"revision":revision,"runtime_instance":runtime_instance,"authority_epoch":authority_epoch,
                "reload_blocked":reload,"capabilities":serde_json::from_str::<Value>(capabilities)?,"observed_at":at,"policy":public_policy}))
        }).transpose()?;
        let stopped: bool = self.db.query_row(
            "SELECT COALESCE((SELECT controller_stopped FROM runtime_state WHERE singleton=1),0)",
            [],
            |r| r.get(0),
        )?;
        let reload = runtime.as_ref().is_some_and(|r| r.1);
        let mut observations = json!({});
        for kind in [LaneId::Answer, LaneId::Mine] {
            let mut observation = self.lane_observation(kind)?.unwrap_or(Value::Null);
            if let Some(object) = observation.as_object_mut() {
                object.remove("challenge");
            }
            observations[kind.as_str()] = observation;
        }
        let observed = [&observations["answer"], &observations["mine"]]
            .into_iter()
            .filter(|v| v["epoch"].is_u64())
            .max_by_key(|v| v["epoch"].as_u64())
            .cloned();
        let answer = &observations["answer"];
        let hosted_identity = Self::hosted_identity(&self.db)?;
        let identity_verified = if !hosted_identity["rejection"].is_null() {
            Some(false)
        } else if hosted_identity["status"] == "verified" {
            Some(true)
        } else {
            None
        };
        let (mut work, work_scopes) = if let Some(captured) = &effective_config {
            self.work_projection(
                captured,
                policy
                    .as_ref()
                    .and_then(|value| value.get("lane_revisions"))
                    .unwrap_or(&Value::Null),
                stopped,
                reload,
                accounting
                    .as_ref()
                    .context("effective accounting missing")?,
                facts_snapshot.latest_epoch,
            )?
        } else {
            (json!({}), Vec::new())
        };
        let mut lanes = json!({});
        let mut affected = Vec::new();
        for kind in LaneId::ALL {
            if let Some(policy) = &effective_config {
                let epoch = observations[kind.as_str()]["epoch"].as_u64();
                let projection = self.admission_projection_with(
                    policy,
                    kind,
                    epoch,
                    None,
                    accounting
                        .as_ref()
                        .context("effective accounting missing")?,
                )?;
                let mut value = projection.value;
                value["pre_intent_blocker"] = projection
                    .pre_intent_blocker
                    .map(|(reason, not_before)| json!({"reason":reason,"not_before":not_before}))
                    .unwrap_or(Value::Null);
                if policy.mode(kind) == Mode::Active && value["allowed"] == false {
                    affected.push(kind.as_str());
                }
                lanes[kind.as_str()] = value;
            } else {
                work[kind.as_str()] = json!({"phase":"unknown","reason":"effective_policy_unavailable","admission":null});
                lanes[kind.as_str()] = Value::Null;
            }
        }
        let (reads, reads_truncated) = self.current_read_projection_with(
            &facts_snapshot,
            effective_config.as_ref(),
            (!work_scopes.is_empty()).then_some(work_scopes.as_slice()),
            None,
        )?;
        let mut read_page_keys: std::collections::HashMap<i64, Value> =
            std::collections::HashMap::new();
        let mut poll_ids = std::collections::HashSet::new();
        for row in reads.as_array().into_iter().flatten() {
            if let Some(op_id) = row["operation_id"].as_i64() {
                poll_ids.insert(op_id);
                read_page_keys.entry(op_id).or_insert_with(|| {
                    json!({
                        "owner": row["owner"],
                        "purpose": row["purpose"],
                        "resource": row["resource"],
                    })
                });
            }
        }
        let mut blocker_sample_ids = std::collections::HashSet::new();
        let mut selected_lane_ids = std::collections::HashSet::new();
        let mut account_wide_blocker = false;
        let mut effect_in_flight_blocker = false;
        let mut lane_capacity_blocker = [false; LaneId::COUNT];
        for lane_id in LaneId::ALL {
            let lane = lane_id.as_str();
            let lane_idx = inspection::lane_index(lane_id);
            if let Some(id) = work[lane]["operation_id"].as_i64() {
                poll_ids.insert(id);
                selected_lane_ids.insert(id);
            }
            for detail in [&work[lane]["admission"], &lanes[lane]] {
                if detail["required_release"].as_u64().is_some_and(|n| n > 0) {
                    for reason_str in [
                        detail["reason"].as_str(),
                        detail["structural_blocker"].as_str(),
                    ] {
                        match reason_str {
                            Some("account_uncertainty" | "manual_authorization_required") => {
                                account_wide_blocker = true;
                            }
                            Some("effect_in_flight") => {
                                effect_in_flight_blocker = true;
                            }
                            Some("lane_unresolved_capacity") => {
                                lane_capacity_blocker[lane_idx] = true;
                            }
                            _ => {}
                        }
                    }
                    for id in detail["blocker_ids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_i64)
                    {
                        poll_ids.insert(id);
                        blocker_sample_ids.insert(id);
                    }
                }
            }
        }
        let latest_observed_epoch = facts_snapshot.latest_epoch;
        let fallback_judge_assessment = if work_scopes.is_empty() {
            self.judge_assessment_snapshot()?
        } else {
            Value::Null
        };
        let judge_assessment = work_scopes
            .get(inspection::lane_index(LaneId::Judge))
            .map(|scope| &scope.assessment)
            .unwrap_or(&fallback_judge_assessment);
        let history = UnboundHistory::new(latest_observed_epoch, judge_assessment, status_at);
        let mut pending_work: Vec<(u8, i64, Value)> = Vec::new();
        let mut best_bg_selected: [Option<(i64, i64)>; LaneId::COUNT] = [None; LaneId::COUNT];
        let mut best_bg_missing: [Option<(i64, i64)>; LaneId::COUNT] = [None; LaneId::COUNT];
        let mut captured_work = Vec::new();
        let mut totals = PendingWorkTotals::default();
        let mut operational_disposition = crate::store::state::OperationalDisposition::default();
        let controller_live_for_dispatch = !stopped
            && runtime.as_ref().is_some_and(|(_, _, _, obs)| {
                *obs <= status_at && status_at.saturating_sub(*obs) <= 180
            });
        let mut omitted_count = 0_u64;
        let mut required_read_keys: Vec<Value> = Vec::new();
        let mut extra_missing = [false; LaneId::COUNT];
        let mut judge_queue_oldest_pending_at: Option<i64> = None;
        let has_links = self.has_table("operation_links")?;
        let decay_o_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
        let strict_o_epoch = sql_strict_solver_epoch_expr("o.request");
        let accepted_strict_epoch = sql_strict_solver_epoch_expr("accepted.request");
        let direct_witness_expr = if has_links {
            format!(
                "CASE WHEN o.kind='answer' AND o.state='unknown' AND o.job_id IS NULL AND o.txid IS NULL AND e.dispatch_sequence IS NOT NULL
                 THEN EXISTS(
                     SELECT 1 FROM operation_links link
                     JOIN operations accepted ON accepted.id=link.operation_id
                     WHERE link.retry_of=o.id
                       AND accepted.id>o.id AND accepted.kind='answer' AND accepted.txid IS NOT NULL
                       AND accepted.state IN ('included_pending','confirmed','final')
                       AND {strict_o_epoch}={accepted_strict_epoch}
                 ) ELSE 0 END"
            )
        } else {
            "0".to_owned()
        };
        let prov = inspection::SQL_RECONCILIATION_PROVENANCE_EXPR;
        let read_cols = inspection::SQL_PAGE_FACT_READ_COLUMNS;
        let read_join = inspection::SQL_READ_STATE_JOIN;
        let mut statement = self.db.prepare(&format!(
            "SELECT o.id,o.kind,o.work_key,o.state,o.job_id,o.txid,o.next_at,o.binding_revision,
            {decay_o_epoch},{strict_o_epoch},o.created_at,o.updated_at,{prov},{read_cols},
            o.revision,o.generation,e.model_deadline,e.http_deadline,e.blocked_since,
            e.evidence,e.policy,COALESCE(t.retry_not_before,0),e.model_attempt,{direct_witness_expr}
            FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
            LEFT JOIN operation_timing t ON t.operation_id=o.id {read_join}
            WHERE o.id>?1 AND o.state IN ('loop_active','generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed')
            ORDER BY o.id LIMIT 256"
        ))?;
        struct PendingRowData {
            fact: inspection::PageFact,
            revision: String,
            generation: i64,
            model_deadline: Option<i64>,
            http_deadline: Option<i64>,
            blocked_since: Option<i64>,
            evidence: Option<String>,
            policy_raw: Option<String>,
            retry_not_before: i64,
            model_attempt: Option<String>,
            has_direct_witness: bool,
        }
        let mut after_id = i64::MIN;
        loop {
            let mut page: Vec<PendingRowData> = Vec::new();
            {
                let mut rows = statement.query([after_id])?;
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    after_id = id;
                    page.push(PendingRowData {
                        fact: inspection::PageFact::from_row_with_id(id, row, 1)?,
                        revision: row.get(24)?,
                        generation: row.get(25)?,
                        model_deadline: row.get(26)?,
                        http_deadline: row.get(27)?,
                        blocked_since: row.get(28)?,
                        evidence: row.get(29)?,
                        policy_raw: row.get(30)?,
                        retry_not_before: row.get(31)?,
                        model_attempt: row.get(32)?,
                        has_direct_witness: row.get(33)?,
                    });
                }
            }
            let page_len = page.len();
            if page_len == 0 {
                break;
            }
            let page_restrictions = match &effective_config {
                Some(policy) => inspection::load_page_restrictions(
                    &self.db,
                    policy,
                    page.iter()
                        .filter(|item| {
                            poll_ids.contains(&item.fact.id)
                                || (reads_truncated
                                    && item.fact.read.is_some_and(|r| r.status == Some(404)))
                        })
                        .map(|item| &item.fact),
                )?,
                None => None,
            };
            for item in page {
                let fact = &item.fact;
                let id = fact.id;
                let kind = fact.kind;
                let state = fact.state.as_str();
                let has_job = fact.job_id.is_some();
                let has_tx = fact.txid.is_some();
                let phase = if has_tx {
                    Some("receipt")
                } else if has_job {
                    Some("job")
                } else {
                    None
                };
                let lane_index = inspection::lane_index(kind);
                let captured_policy: Option<Value> = item
                    .policy_raw
                    .as_deref()
                    .and_then(|policy| serde_json::from_str(policy).ok());
                let pending_execution_deadline = captured_policy
                    .as_ref()
                    .and_then(|policy| policy["pending_execution_deadline"].as_i64());
                let operator_acknowledged_at = item
                    .policy_raw
                    .as_deref()
                    .and_then(|raw| crate::store::parse_policy_ack_timestamp(Some(raw), id).ok())
                    .and_then(|(_, ack)| ack);
                let op_epoch = fact.settlement_epoch;
                let context = work_scopes.get(lane_index);
                let disp = facts_snapshot
                    .eval_polling_disposition(fact, effective_config.as_ref().zip(context))?;
                let settlement_closed = disp.settlement_closed;
                let retired_404 = has_job && !has_tx && disp.retired;
                let historical_unbound_unknown = state == "unknown"
                    && !has_job
                    && !has_tx
                    && history.includes(kind, &fact.key, op_epoch, fact.updated_at);
                let (nonblocking_flat, historical_aged, row_historical) =
                    row_nonblocking_and_historical(
                        fact,
                        settlement_closed,
                        historical_unbound_unknown,
                        retired_404,
                        latest_observed_epoch,
                        context,
                        status_at,
                    );
                if kind == LaneId::Judge
                    && state == "unknown"
                    && !has_job
                    && !has_tx
                    && !settlement_closed
                    && !row_historical
                    && work["judge"]["same_assignment_unknown"] != true
                    && context.is_some_and(|ctx| {
                        ctx.fresh
                            && if ctx.scope.admission_open {
                                nonblocking_flat == Some(false)
                            } else {
                                judging_work_positively_listed_at(
                                    judge_assessment,
                                    &fact.key,
                                    status_at,
                                )
                            }
                    })
                {
                    work["judge"]["same_assignment_unknown"] = json!(true);
                }
                let nonblocking_bool = nonblocking_flat == Some(true);
                let acknowledged_historical =
                    historical_unbound_unknown && operator_acknowledged_at.is_some();
                let required_flag =
                    effective_config
                        .as_ref()
                        .zip(context)
                        .is_some_and(|(policy, ctx)| {
                            policy.mode(kind) == Mode::Active
                                && ctx.requires_binding(state, op_epoch, &fact.key)
                        });
                let on_page = poll_ids.contains(&id);
                let extra = reads_truncated
                    && !on_page
                    && !extra_missing[lane_index]
                    && fact.read.is_some_and(|r| r.status == Some(404))
                    && required_flag;
                let mut bound_observation = Value::Null;
                let mut required_for_current_work = false;
                if let (Some(policy), Some(ctx)) = (effective_config.as_ref(), context)
                    && phase.is_some()
                    && (on_page || extra)
                {
                    let observation = self.bound_next_observation_from_fact(
                        &facts_snapshot,
                        policy,
                        fact,
                        ctx,
                        page_restrictions.as_ref(),
                    )?;
                    if !observation.is_null() {
                        extra_missing[lane_index] |= extra;
                        if observation["http_status"] == 404 && (extra || required_flag) {
                            required_for_current_work = true;
                        }
                        if work[kind.as_str()]["operation_id"] == id {
                            let lane = &mut work[kind.as_str()];
                            if matches!(
                                lane["next_action"].as_str(),
                                Some("read_job" | "read_receipt")
                            ) {
                                lane["next_at"] = if observation["status"] == "eligible" {
                                    json!(status_at)
                                } else {
                                    observation["not_before"].clone()
                                };
                            }
                            lane["bound_observation"] = observation.clone();
                        }
                        bound_observation = observation;
                    }
                }
                let is_uncertain = matches!(
                    state,
                    "dispatching" | "queued" | "unknown" | "included_pending"
                );
                let is_structural_admission_blocker = is_uncertain
                    && (account_wide_blocker
                        || (lane_capacity_blocker[lane_index]
                            && effective_config
                                .as_ref()
                                .zip(accounting.as_ref())
                                .is_some_and(|(policy, acc)| {
                                    acc.capacity_counted_row(
                                        policy,
                                        kind,
                                        id,
                                        state,
                                        item.has_direct_witness,
                                    )
                                })));
                let is_blocker = is_structural_admission_blocker
                    || (is_uncertain && effect_in_flight_blocker && state == "dispatching");
                let write_timeout = effective_config
                    .as_ref()
                    .unwrap_or(config)
                    .timeouts(kind)
                    .http_seconds as i64;
                let live_dispatching = state == "dispatching"
                    && crate::store::state::is_live_dispatching_row(
                        controller_live_for_dispatch,
                        item.http_deadline,
                        fact.updated_at,
                        write_timeout,
                        status_at,
                    );
                operational_disposition.record_tracked(
                    crate::store::state::TrackedRowDispositionInput {
                        state,
                        bound: has_job || has_tx,
                        live_dispatching,
                        admission_blocker: is_structural_admission_blocker,
                        polling_retired: retired_404,
                        settlement_closed,
                        historical_unbound_unknown,
                        acknowledged: operator_acknowledged_at.is_some(),
                        historical_model_unknown: false,
                    },
                );
                let is_blocker_sample = blocker_sample_ids.contains(&id);
                let is_selected_lane = selected_lane_ids.contains(&id);
                let is_active_local = matches!(
                    state,
                    "loop_active"
                        | "generating"
                        | "generated"
                        | "prepared"
                        | "retry"
                        | "dispatching"
                );
                let is_current = !(historical_unbound_unknown
                    || historical_aged
                    || settlement_closed
                    || retired_404
                    || nonblocking_bool);
                if kind == LaneId::Judge
                    && (is_active_local
                        || (is_current && matches!(state, "queued" | "included_pending")))
                {
                    min_opt(&mut judge_queue_oldest_pending_at, Some(fact.created_at));
                }
                if (is_current || is_blocker || is_selected_lane || required_for_current_work)
                    && let Some(key_json) = read_page_keys.get(&id)
                {
                    required_read_keys.push(key_json.clone());
                }
                totals.total = totals.total.saturating_add(1);
                totals.current += u64::from(is_current);
                totals.historical += u64::from(!is_current);
                totals.blocker += u64::from(is_blocker);
                totals.historical_retired_404 += u64::from(retired_404);
                totals.historical_unbound_unknown += u64::from(historical_unbound_unknown);
                totals.historical_acknowledged_unknown += u64::from(acknowledged_historical);
                totals.historical_uncertainty_aged += u64::from(historical_aged);
                if state == "unknown" && !acknowledged_historical {
                    if historical_aged {
                        totals.historical_unacknowledged_aged_unknown += 1;
                    } else {
                        totals.live_unknown += 1;
                    }
                }
                totals.settlement_window_closed += u64::from(settlement_closed);
                totals.nonblocking_background += u64::from(nonblocking_bool);
                totals.background_retained +=
                    u64::from(nonblocking_bool && !settlement_closed && !acknowledged_historical);
                totals.required_for_current_work += u64::from(required_for_current_work);
                if nonblocking_bool {
                    let lane_totals = totals.by_lane.entry(kind.as_str().to_owned()).or_default();
                    lane_totals.background += 1;
                    if phase.is_some() {
                        lane_totals.bound += 1;
                        if disp.automatic_eligible {
                            lane_totals.automatic += 1;
                        }
                    }
                }
                *totals.by_status.entry(state.to_owned()).or_insert(0) += 1;
                if totals
                    .oldest_created_at
                    .is_none_or(|prev| fact.created_at < prev)
                {
                    totals.oldest_created_at = Some(fact.created_at);
                    totals.oldest_operation_id = Some(id);
                }
                min_opt(
                    &mut totals.oldest_blocked_since,
                    Some(item.blocked_since.unwrap_or(fact.created_at)),
                );
                min_opt(&mut totals.earliest_model_deadline, item.model_deadline);
                min_opt(&mut totals.earliest_http_deadline, item.http_deadline);
                min_opt(
                    &mut totals.earliest_pending_execution_deadline,
                    pending_execution_deadline,
                );
                min_opt(
                    &mut totals.earliest_next_at,
                    (fact.next_at > 0).then_some(fact.next_at),
                );
                min_opt(
                    &mut totals.earliest_retry_not_before,
                    (item.retry_not_before > 0).then_some(item.retry_not_before),
                );
                if nonblocking_bool && !bound_observation.is_null() {
                    let rank = observation_rank(&bound_observation, status_at);
                    if disp.automatic_eligible
                        && best_bg_selected[lane_index].is_none_or(|(best, _)| rank < best)
                    {
                        best_bg_selected[lane_index] = Some((rank, id));
                    }
                    if bound_observation["http_status"] == 404
                        && !settlement_closed
                        && best_bg_missing[lane_index].is_none_or(|(best, _)| rank < best)
                    {
                        best_bg_missing[lane_index] = Some((rank, id));
                    }
                }
                let base_tier: u8 = if is_selected_lane
                    || required_for_current_work
                    || required_flag
                    || is_active_local
                {
                    2
                } else if is_blocker_sample {
                    1
                } else {
                    0
                };
                if let Some(limit) = max_witnesses {
                    let tier = witness_tier(base_tier, id, &best_bg_selected, &best_bg_missing);
                    if pending_work.len() >= limit {
                        if tier == 0 {
                            omitted_count += 1;
                            continue;
                        }
                        let evict_idx = pending_work
                            .iter()
                            .rposition(|(b, pid, _)| {
                                witness_tier(*b, *pid, &best_bg_selected, &best_bg_missing) == 0
                            })
                            .or_else(|| {
                                if tier == 2 {
                                    pending_work.iter().rposition(|(b, pid, _)| {
                                        witness_tier(*b, *pid, &best_bg_selected, &best_bg_missing)
                                            == 1
                                    })
                                } else {
                                    None
                                }
                            });
                        if let Some(evict_idx) = evict_idx {
                            pending_work.remove(evict_idx);
                            omitted_count += 1;
                        } else {
                            omitted_count += 1;
                            continue;
                        }
                    }
                }
                let candidate = if matches!(state, "generated" | "prepared" | "retry") {
                    Some(self.operation(id)?.context("pending operation missing")?)
                } else {
                    None
                };
                let read_key = phase.map(|phase| json!({"owner":kind.as_str(),"purpose":phase,"resource":format!("{id}:{}", fact.binding_revision)}));
                let mut entry = json!({"operation_id":id,"kind":kind,"state":state,"created_at":fact.created_at,"updated_at":fact.updated_at,
                    "next_at":fact.next_at,"captured_revision":item.revision,"captured_generation":item.generation,
                    "binding_revision":fact.binding_revision,"model_deadline":item.model_deadline,"http_deadline":item.http_deadline,
                    "blocked_since":item.blocked_since,"retry_not_before":item.retry_not_before,
                    "read_key":read_key,"reconciliation_scope":phase,
                    "model_attempt":item.model_attempt.as_deref().map(serde_json::from_str::<Value>).transpose()?});
                entry["pending_execution_deadline"] =
                    pending_execution_deadline.map_or(Value::Null, Value::from);
                entry["operator_acknowledged_at"] =
                    operator_acknowledged_at.map_or(Value::Null, Value::from);
                if state == "confirmed" {
                    entry["settlement_status"] = json!(if settlement_closed {
                        "settlement_window_closed"
                    } else {
                        "awaiting_checkpoint"
                    });
                }
                entry["settlement_window_closed"] = json!(settlement_closed);
                entry["automatic_eligible"] = json!(disp.automatic_eligible);
                entry["next_eligible_at"] =
                    if disp.automatic_eligible && !bound_observation.is_null() {
                        bound_observation["next_eligible_at"].clone()
                    } else {
                        Value::Null
                    };
                entry["historical"] = json!(row_historical);
                entry["historical_unbound_unknown"] = json!(historical_unbound_unknown);
                if let Some(evidence) = item.evidence.as_deref() {
                    entry["diagnostic"] = serde_json::from_str(evidence)?;
                }
                if let Some(policy) = &effective_config {
                    let accounting = accounting
                        .as_ref()
                        .context("effective accounting missing")?;
                    entry["capacity_counted"] = json!(accounting.capacity_counted_row(
                        policy,
                        kind,
                        id,
                        state,
                        item.has_direct_witness,
                    ));
                    entry["epoch"] = json!(op_epoch);
                    entry["work_class"] = json!(match state {
                        "unknown" => "retained_uncertainty",
                        "queued" | "included_pending" | "confirmed" => "pending_remote",
                        _ => "active_local",
                    });
                    entry["nonblocking_for_fresh_work"] = json!(nonblocking_flat);
                    entry["historical_uncertainty_aged"] = json!(historical_aged);
                    if required_for_current_work {
                        entry["required_for_current_work"] = json!(true);
                    }
                    if !bound_observation.is_null() {
                        entry["bound_observation"] = bound_observation;
                    }
                    entry["admission"] = self
                        .admission_projection_with(
                            policy,
                            kind,
                            op_epoch,
                            candidate.as_ref(),
                            accounting,
                        )?
                        .value;
                } else {
                    entry["capacity_counted"] = Value::Null;
                    entry["admission"] = Value::Null;
                }
                if matches!(
                    state,
                    "loop_active" | "generating" | "generated" | "prepared" | "retry"
                ) {
                    let mut captured = entry.clone();
                    if let Some(policy) = &captured_policy {
                        captured["captured_policy"] = json!({"model":policy["model"]["model"],"harness":policy["model"]["harness"],
                            "reasoning":policy["model"]["reasoning"],"model_seconds":policy["model_seconds"],"attempt":policy["attempt"]});
                    }
                    captured_work.push(captured);
                }
                pending_work.push((base_tier, id, entry));
            }
            if page_len < 256 {
                break;
            }
        }
        let pending_work: Vec<Value> = pending_work
            .into_iter()
            .map(|(_, _, entry)| entry)
            .collect();
        let pending = pending_work
            .iter()
            .find(|p| {
                matches!(
                    p["state"].as_str(),
                    Some("dispatching" | "queued" | "unknown" | "included_pending")
                )
            })
            .or(pending_work.first());
        let uncertainty_summary =
            crate::store::state::UncertaintySummary::from_operation_counts(&counts);
        let unresolved = uncertainty_summary.unresolved_effects;
        let risk_admissions: u64 =
            self.db
                .query_row("SELECT COUNT(*) FROM risk_admissions", [], |r| r.get(0))?;
        let oldest = self.effect()?;
        let oldest_since=oldest.as_ref().map(|op|self.db.query_row("SELECT COALESCE(e.blocked_since,o.created_at) FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",[op.id],|r|r.get::<_,i64>(0))).transpose()?;
        let last_progress:Option<i64>=self.db.query_row("SELECT MAX(updated_at) FROM operations WHERE state IN ('confirmed','final','completed')",[],|r|r.get(0))?;
        let safety: Option<i64> = self.db.query_row(
            "SELECT MAX(safety_observed_at) FROM operation_evidence",
            [],
            |r| r.get(0),
        )?;
        let last_event: Option<String> = self
            .db
            .query_row(
                "SELECT code FROM events ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let migration = if self.has_table("capability_migration")? {
            self.db
                .query_row(
                    "SELECT phase FROM capability_migration WHERE singleton=1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(|phase| json!({"pending":phase!="complete","phase":phase}))
                .unwrap_or(json!({"pending":false}))
        } else {
            json!({"pending":false})
        };
        let legacy = if self.has_table("legacy_observation")? {
            self.db.query_row("SELECT epoch,observed_at FROM legacy_observation WHERE singleton=1",[],|r|Ok(json!({"epoch":r.get::<_,u64>(0)?,"observed_at":r.get::<_,i64>(1)?,"basis":"unattributed_legacy"}))).optional()?
        } else {
            None
        };
        let mut restrictions=self.db.prepare("SELECT scope,basis,not_before,observed_at,source,server_minimum_seconds,policy FROM request_restrictions WHERE not_before>?1 ORDER BY not_before DESC LIMIT 256")?;
        let restrictions=restrictions.query_map([status_at],|r|Ok(json!({"scope":r.get::<_,String>(0)?,"basis":r.get::<_,String>(1)?,"not_before":r.get::<_,i64>(2)?,
            "observed_at":r.get::<_,i64>(3)?,"source":r.get::<_,String>(4)?,"server_minimum_seconds":r.get::<_,Option<u64>>(5)?,"policy":r.get::<_,Option<String>>(6)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
        let mut lane_controls = json!({});
        for lane in LaneId::ALL {
            lane_controls[lane.as_str()] = Self::lane_control_projection(&self.db, lane)?;
        }
        let judge_last_progress_at: Option<i64> = self.db.query_row(
            "SELECT MAX(ts) FROM (
                 SELECT MAX(updated_at) AS ts FROM operations
                 WHERE kind='judge' AND state IN ('confirmed','final','completed')
                 UNION ALL
                 SELECT MAX(at) AS ts FROM events
                 WHERE kind='judge' AND code IN (
                     'submission_queued',
                     'transaction_included_unconfirmed',
                     'receipt_included',
                     'checkpoint_coverage_reported'
                 )
             )",
            [],
            |r| r.get(0),
        )?;
        if let Some(judge_work) = work.get_mut("judge").and_then(Value::as_object_mut) {
            judge_work.insert(
                "queue_oldest_pending_at".to_owned(),
                json!(judge_queue_oldest_pending_at),
            );
            judge_work.insert("last_progress_at".to_owned(), json!(judge_last_progress_at));
        }
        let lane_participation =
            self.lane_participation_projection(stopped, &counts, policy.as_ref())?;
        let linked_answer_retry_enabled = effective_config
            .as_ref()
            .is_some_and(inspection::linked_answer_retry_enabled);
        let linked_answer_retry_mode = effective_config
            .as_ref()
            .map_or("disabled", inspection::linked_answer_retry_policy_mode);
        let participation = json!({"policy_source":if effective_config.is_some(){"effective"}else{"unavailable"},
            "unresolved_count":unresolved,"risk_admissions":risk_admissions,"lanes":lanes,
            "linked_answer_retry_enabled":linked_answer_retry_enabled,
            "linked_answer_retry_mode":linked_answer_retry_mode});
        let epoch_evidence =
            json!({"first_observed_at":answer["first_observed_at"],"answered":answer["answered"]});
        let mut status = json!({"initialized":true,"sampled_at":status_at,"paused":control.paused,"generation":control.generation,"journal_schema":self.schema_version()?,
            "identity_fingerprint":digest(format!("{}\n{}",stored["chain"].as_str().unwrap_or_default(),stored["address"].as_str().unwrap_or_default())),
            "chain":stored["chain"],"identity_matches_config":stored_identity==identity(config)?,"capabilities":config.capabilities,
            "configured_revision":config.optional_revision()?,"effective_runtime":effective,"network_routing":self.routing_status(config)?,
            "controller_stopped":stopped,"hosted_identity":hosted_identity,"hosted_identity_verified":identity_verified,
            "lane_controls":lane_controls,"lane_participation":lane_participation,
            "observation":observed,"observations":observations,"legacy_observation":legacy,
            "epoch_evidence":epoch_evidence,
            "reads":reads,"reads_truncated":reads_truncated,"request_restrictions":restrictions,
            "work":work,"pending":pending,"pending_work":pending_work});
        status["operations"] = json!(counts);
        status["journal_identity"] = self.journal_identity()?;
        status["writer_authority"] = self.writer_authority_status()?;
        status["captured_work"] = json!(captured_work);
        status["pending_work_omitted"] = json!(omitted_count);
        status["pending_work_totals"] = json!(totals);
        status["pending_work_required_read_keys"] = json!(required_read_keys);
        status["last_event"] = json!(last_event);
        status["migration"] = json!(migration);
        status["participation"] = participation;
        if uncertainty_summary.unresolved_model_attempts > 0 {
            let mut model_stmt = self.db.prepare(&format!(
                "SELECT o.kind,o.work_key,o.state,{strict_o_epoch},o.updated_at
                 FROM operations o
                 WHERE o.state IN ('model_unknown','superseded_model_unknown')"
            ))?;
            let mut model_rows = model_stmt.query([])?;
            while let Some(r) = model_rows.next()? {
                let kind_raw: String = r.get(0)?;
                let work_key: String = r.get(1)?;
                let state_raw: String = r.get(2)?;
                let ep: Option<u64> = r.get(3)?;
                let updated_at: i64 = r.get(4)?;
                let historical_model_unknown = state_raw == "model_unknown"
                    && crate::store::is_strictly_historical_unbound_unknown(
                        &kind_raw,
                        &work_key,
                        ep,
                        updated_at,
                        latest_observed_epoch,
                        judge_assessment,
                        status_at,
                    );
                operational_disposition.record_tracked(
                    crate::store::state::TrackedRowDispositionInput {
                        state: &state_raw,
                        bound: false,
                        live_dispatching: false,
                        admission_blocker: false,
                        polling_retired: false,
                        settlement_closed: false,
                        historical_unbound_unknown: false,
                        acknowledged: false,
                        historical_model_unknown,
                    },
                );
            }
        }
        operational_disposition.recompute_total();
        status["uncertainty_summary"] =
            uncertainty_summary.with_checkpoint_breakdown(totals.settlement_window_closed);
        status["operational_disposition"] = json!(operational_disposition);
        status["admission_blocked"] =
            json!(effective_config.as_ref().map(|_| !affected.is_empty()));
        status["affected_capabilities"] = json!(affected);
        status["oldest_unresolved_operation"] = json!(oldest.map(|op| op.id));
        status["oldest_unresolved_since"] = json!(oldest_since);
        status["last_progress_at"] = json!(last_progress);
        status["last_safety_observation_at"] = json!(safety);
        status["last_reported_build"] = json!(policy.as_ref().map(|p| &p["build"]));
        let mut corrupt = Vec::new();
        let (origin_delivery, origin_delivery_windows, request_activity) = self
            .diagnostic_runtime_telemetry(
                policy.as_ref(),
                authority_epoch,
                status_at,
                &mut corrupt,
            )?;
        if let Some(delivery) = origin_delivery {
            status["origin_delivery"] = delivery;
        }
        if let Some(windows) = origin_delivery_windows {
            status["origin_delivery_windows"] = windows;
        }
        if let Some(activity) = request_activity {
            status["request_activity"] = activity;
        }
        let read_schedule = self.diagnostic_read_schedule(
            policy.as_ref(),
            effective_config.as_ref(),
            authority_epoch,
            status_at,
            &mut corrupt,
        )?;
        if !corrupt.is_empty() {
            status["corrupt_snapshots"] = json!(corrupt);
        }
        let mut reads_schedule_views = Vec::with_capacity(read_schedule.len());
        for entry in &read_schedule {
            if let Some(status_view) = entry.status_view() {
                if let Some(lane_obj) = status["work"]
                    .get_mut(&entry.lane)
                    .and_then(Value::as_object_mut)
                {
                    let allowed = lane_obj
                        .get("admission")
                        .and_then(|a| a.get("allowed"))
                        .and_then(Value::as_bool);
                    if allowed == Some(true) {
                        lane_obj.insert("observation_schedule".into(), status_view);
                        reads_schedule_views.push(entry.reads_view());
                    }
                }
            } else {
                reads_schedule_views.push(entry.reads_view());
            }
        }
        if !reads_schedule_views.is_empty() {
            status["read_schedule"] = Value::Array(reads_schedule_views);
        }
        status["process_identity"] = json!("not_assessed");
        status["evidence"] = json!("local_only");
        status["finality"] = json!("node_reported_only");
        status["paid"] = json!("not_verified");
        snapshot.commit()?;
        Ok(status)
    }

    fn answerloop_progress_summary(
        &self,
        active_op_id: Option<i64>,
        observed_epoch: Option<u64>,
    ) -> Result<Option<Value>> {
        struct RunSummaryRow {
            op_id: i64,
            epoch: i64,
            status: String,
            stop_reason: Option<String>,
            incumbent_slot_id: Option<i64>,
            winner_slot_id: Option<i64>,
            run_deadline_at: i64,
            plan_json: String,
        }
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<RunSummaryRow> {
            Ok(RunSummaryRow {
                op_id: r.get(0)?,
                epoch: r.get(1)?,
                status: r.get(2)?,
                stop_reason: r.get(3)?,
                incumbent_slot_id: r.get(4)?,
                winner_slot_id: r.get(5)?,
                run_deadline_at: r.get(6)?,
                plan_json: r.get(7)?,
            })
        };
        let query_run = |target_id: i64| -> rusqlite::Result<Option<RunSummaryRow>> {
            self.db
                .query_row(
                    "SELECT operation_id, epoch, status, stop_reason, incumbent_slot_id, winner_slot_id, run_deadline_at, plan_json
                     FROM answerloop_run WHERE operation_id=?1",
                    [target_id],
                    map_row,
                )
                .optional()
        };
        let row = if let Some(op_id) = active_op_id {
            if let Some(direct) = query_run(op_id)? {
                Some(direct)
            } else if let Some(origin_id) = Self::answerloop_origin_root_in(&self.db, op_id)
                .ok()
                .flatten()
                .filter(|&root| root != op_id)
            {
                query_run(origin_id)?
            } else {
                None
            }
        } else {
            None
        };
        let row = match row {
            Some(found) => Some(found),
            None => {
                if let Some(ep) = observed_epoch.and_then(|e| i64::try_from(e).ok()) {
                    self.db
                        .query_row(
                            "SELECT operation_id, epoch, status, stop_reason, incumbent_slot_id, winner_slot_id, run_deadline_at, plan_json
                             FROM answerloop_run WHERE epoch=?1 ORDER BY operation_id DESC LIMIT 1",
                            [ep],
                            map_row,
                        )
                        .optional()?
                } else {
                    None
                }
            }
        };
        let Some(RunSummaryRow {
            op_id,
            epoch: ep,
            status,
            stop_reason,
            incumbent_slot_id,
            winner_slot_id,
            run_deadline_at,
            plan_json,
        }) = row
        else {
            return Ok(None);
        };
        let op_state_raw: Option<String> = self
            .db
            .query_row("SELECT state FROM operations WHERE id=?1", [op_id], |r| {
                r.get(0)
            })
            .optional()?;
        let op_state = op_state_raw
            .as_deref()
            .and_then(OperationState::parse)
            .map(OperationState::as_str);
        let plan = serde_json::from_str::<Value>(&plan_json).unwrap_or(Value::Null);
        let planned_slots = plan["max_calls_per_run"].as_u64();
        let (slots_executed, slots_recorded, current_stage, current_slot_index): (
            u64,
            u64,
            Option<String>,
            Option<u64>,
        ) = self.db.query_row(
            "SELECT
                COUNT(*) FILTER (WHERE execution IN ('completed','unknown') OR (execution = 'reserved' AND launch_at IS NOT NULL)),
                COUNT(*),
                (SELECT stage FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index DESC LIMIT 1),
                (SELECT slot_index FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index DESC LIMIT 1)
             FROM answerloop_slot WHERE operation_id=?1",
            [op_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        type TerminalSlotRow = (i64, String, String, String, Option<String>, Option<String>);
        let terminal_slot: Option<TerminalSlotRow> = self
            .db
            .query_row(
                "SELECT id, stage, execution, outcome, decision, reason_code
                 FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index DESC LIMIT 1",
                [op_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let (terminal_slot_id, terminal_slot_stage, terminal_slot_outcome) = if let Some((
            slot_id,
            stage,
            execution,
            outcome,
            decision,
            reason_code,
        )) = terminal_slot
        {
            let safe_stage = super::epoch::sanitize_public_stage(&stage);
            let safe_outcome = if matches!(
                reason_code.as_deref(),
                Some("sharpen_identical_to_incumbent" | "pitch_identical_to_incumbent")
            ) {
                "identical_to_incumbent"
            } else if outcome == "invalid" || decision.as_deref() == Some("candidate_invalid") {
                "invalid"
            } else if outcome == "unknown" || execution == "unknown" {
                "unknown"
            } else if outcome == "not_started" || execution == "not_started" {
                "not_started"
            } else if safe_stage == "select" && reason_code.as_deref() == Some("incumbent_kept_tie")
            {
                "tie"
            } else if outcome == "captured" {
                "valid"
            } else if outcome == "pending" {
                "pending"
            } else if outcome == "skipped" {
                "skipped"
            } else {
                "unknown"
            };
            (Some(slot_id), Some(safe_stage), Some(safe_outcome))
        } else {
            (None, None, None)
        };
        let winner_retained = winner_slot_id.is_some()
            && terminal_slot_id != winner_slot_id
            && matches!(
                terminal_slot_outcome,
                Some("invalid" | "unknown" | "tie" | "identical_to_incumbent" | "not_started")
            );
        let last_prelaunch_fault: Option<&'static str> = self
            .db
            .query_row(
                "SELECT reason_code FROM answerloop_slot
                 WHERE operation_id=?1 AND execution='not_started'
                   AND reason_code IS NOT NULL
                   AND reason_code NOT IN ('pending_retired','answerloop_challenge_superseded','answerloop_origin_invalidated')
                 ORDER BY slot_index DESC LIMIT 1",
                [op_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .as_deref()
            .filter(|raw| !raw.is_empty())
            .map(|raw| {
                serde_json::from_value::<crate::solver::contract::NativeReasonCode>(Value::String(
                    raw.to_owned(),
                ))
                .map(|code| code.as_str())
                .unwrap_or("unknown_reason")
            });
        let linked_retry: Option<(i64, String, bool, bool)> = if self
            .has_table("operation_links")?
        {
            self.db
                    .query_row(
                        "WITH RECURSIVE chain(id, depth, path, payload_reused) AS (
                             SELECT ?1, 0, ',' || CAST(?1 AS TEXT) || ',', 1
                             UNION ALL
                             SELECT
                                 l.operation_id,
                                 c.depth + 1,
                                 c.path || CAST(l.operation_id AS TEXT) || ',',
                                 CASE WHEN c.depth = 0 THEN l.payload_reused
                                      ELSE CASE WHEN c.payload_reused = 1 AND l.payload_reused = 1 THEN 1 ELSE 0 END
                                 END
                             FROM chain c
                             JOIN operation_links l ON l.retry_of = c.id
                             WHERE c.depth < 64
                               AND (c.depth = 0 OR (c.payload_reused = 1 AND l.payload_reused = 1))
                               AND instr(c.path, ',' || CAST(l.operation_id AS TEXT) || ',') = 0
                         )
                         SELECT o.id, o.state, o.txid IS NOT NULL, c.payload_reused
                         FROM chain c
                         JOIN operations o ON o.id = c.id
                         JOIN operations root ON root.id = ?1
                         WHERE c.depth > 0
                           AND o.work_key = root.work_key
                         ORDER BY
                             CASE o.state
                                 WHEN 'final' THEN 4
                                 WHEN 'confirmed' THEN 3
                                 WHEN 'included_pending' THEN 2
                                 WHEN 'dispatching' THEN 2
                                 WHEN 'queued' THEN 2
                                 WHEN 'prepared' THEN 2
                                 WHEN 'generated' THEN 2
                                 WHEN 'generating' THEN 2
                                 WHEN 'loop_active' THEN 2
                                 WHEN 'retry' THEN 2
                                 WHEN 'unknown' THEN 1
                                 ELSE 0
                             END DESC,
                             o.id DESC
                         LIMIT 1",
                        [op_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?
        } else {
            None
        };
        let safe_stop_reason = super::epoch::sanitize_public_stop_reason(stop_reason.as_deref());
        let observability = if slots_executed > 0 {
            let active_run = matches!(status.as_str(), "active" | "running" | "pending");
            let mut stmt = self.db.prepare(
                "SELECT stage, execution, outcome, decision, reason_code, launch_at, completed_at, observed_route_json
                 FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index ASC",
            )?;
            let mut first_launch: Option<i64> = None;
            let mut last_finish: Option<i64> = None;
            let mut max_slot_dur: Option<u64> = None;
            let mut invalid_slots = 0u64;
            let mut unknown_artifact_count = 0u64;
            let mut tie_slots = 0u64;
            let mut finished_slots = 0u64;
            let mut rep_calls = 0u64;
            let mut out_rep_calls = 0u64;
            let mut out_tokens: Option<u64> = None;
            let mut slot_rows = stmt.query([op_id])?;
            while let Some(r) = slot_rows.next()? {
                let st: String = r.get(0)?;
                let ex: String = r.get(1)?;
                let oc: String = r.get(2)?;
                let dec: Option<String> = r.get(3)?;
                let rc: Option<String> = r.get(4)?;
                let la: Option<i64> = r.get(5)?;
                let ca: Option<i64> = r.get(6)?;
                let obs: Option<String> = r.get(7)?;
                let recovery_interrupted = ex == "unknown" && rc.as_deref() == Some("interrupted");
                if !recovery_interrupted {
                    if let Some(t) = la {
                        first_launch = Some(first_launch.map_or(t, |p| p.min(t)));
                    }
                    if let Some(t) = ca {
                        last_finish = Some(last_finish.map_or(t, |p| p.max(t)));
                    }
                    if let (Some(s), Some(e)) = (la, ca)
                        && e >= s
                    {
                        let d = (e - s) as u64;
                        max_slot_dur = Some(max_slot_dur.map_or(d, |p| p.max(d)));
                    }
                }
                if super::epoch::sanitize_public_stage(&st) == "select"
                    && rc.as_deref() == Some("incumbent_kept_tie")
                {
                    tie_slots = tie_slots.saturating_add(1);
                }
                if oc == "invalid" || dec.as_deref() == Some("candidate_invalid") {
                    invalid_slots = invalid_slots.saturating_add(1);
                }
                if super::epoch::unknown_artifact_reason(&oc, rc.as_deref()).is_some() {
                    unknown_artifact_count += 1;
                }
                let counted = matches!(ex.as_str(), "completed" | "unknown")
                    || (!active_run && ex == "reserved" && la.is_some());
                if counted {
                    finished_slots = finished_slots.saturating_add(1);
                    if let Some(u) = super::epoch::sanitize_observed_usage(obs.as_deref()) {
                        rep_calls = rep_calls.saturating_add(1);
                        if let Some(ot) = u.output_tokens {
                            out_rep_calls = out_rep_calls.saturating_add(1);
                            out_tokens = Some(out_tokens.unwrap_or(0).saturating_add(ot));
                        }
                    }
                }
            }
            let total_dur = match (first_launch, last_finish) {
                (Some(s), Some(e)) if e >= s => Some((e - s) as u64),
                _ => None,
            };
            (finished_slots > 0).then(|| {
                super::epoch::build_answerloop_observability(
                    &super::epoch::AnswerLoopObservabilityInput {
                        executed_calls: finished_slots,
                        reported_calls: rep_calls,
                        output_reported_calls: out_rep_calls,
                        output_tokens: out_tokens,
                        duration_seconds: total_dur,
                        max_slot_duration_seconds: max_slot_dur,
                        invalid_slot_count: invalid_slots,
                        unknown_artifact_count,
                        select_tie_count: tie_slots,
                    },
                )
            })
        } else {
            None
        };
        let mut summary = json!({
            "operation_id": op_id,
            "operation_state": op_state,
            "epoch": u64::try_from(ep).ok(),
            "status": status,
            "stop_reason": safe_stop_reason,
            "slots_executed": slots_executed,
            "slots_recorded": slots_recorded,
            "executed_slots": slots_executed,
            "planned_slots": planned_slots,
            "max_calls_per_run": planned_slots,
            "pitch_count": plan["pitch_count"].as_u64(),
            "max_sharpen_rounds": plan["max_sharpen_rounds"].as_u64(),
            "current_stage": current_stage,
            "current_slot_index": current_slot_index,
            "terminal_slot_stage": terminal_slot_stage,
            "terminal_slot_outcome": terminal_slot_outcome,
            "winner_committed": winner_slot_id.is_some(),
            "winner_retained": winner_retained,
            "has_incumbent": incumbent_slot_id.is_some(),
            "run_deadline_at": run_deadline_at,
            "last_prelaunch_fault": last_prelaunch_fault,
        });
        if planned_slots.is_none() {
            summary["corrupt_plan"] = json!(true);
        }
        if let Some(obs) = observability {
            summary["observability"] = obs;
        }
        if let Some((retry_id, retry_state_raw, txid_present, payload_reused)) = linked_retry {
            let safe_retry_state =
                OperationState::parse(&retry_state_raw).map_or("unknown", OperationState::as_str);
            summary["linked_retry_operation_id"] = json!(retry_id);
            summary["linked_retry_state"] = json!(safe_retry_state);
            summary["linked_retry_txid_present"] = json!(txid_present);
            summary["linked_retry_payload_reused"] = json!(payload_reused);
        }
        Ok(Some(summary))
    }
}
