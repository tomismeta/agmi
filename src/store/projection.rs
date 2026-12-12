use super::*;
use crate::endpoints::Endpoint;
use crate::solver::contract::{NativeAttemptCompletion, NativeOutcome};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JudgeInventory {
    Unresolved,
    Available,
    Idle,
    Exhausted,
    Blocked(&'static str),
}

/// Classify coverage, not admission. A positive selected candidate does not
/// require complete inventory; every negative conclusion does.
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

    /// Qualify excluded work against the same snapshot as the inventory, returning the
    /// exact assignment ID selected for `candidate_wait` when it is an assignment read wait
    /// so `work.judge.read_key` and `assessment.candidate_wait` always identify the same witness.
    /// Raw work keys never cross into `candidate_wait`.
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
        // Preserve runtime eligibility. Only the read-only histogram may
        // replace an exclusion with positively matched settlement.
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
    pub(super) static REMOTE_CONTEXT_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Participation relevance, not permission to retry or settle a remote effect.
/// Admission owns capacity/uncertainty gates; current work owns deduplication.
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
        // Inclusion is accepted participation, not finality. Keep its receipt
        // recovery visible without making it a dependency of fresh work.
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

/// Aggregate exclusions cannot identify a retained operation. A positive
/// witness remains useful when truncated; absence requires complete witnesses.
fn judging_work_current_at(assessment: &Value, key: &str, at: i64) -> Option<bool> {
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
    if witnesses.iter().any(|row| {
        row["reason"].as_str().is_some_and(relevant)
            && row["work_key"]
                .as_str()
                .is_some_and(|current| current.eq_ignore_ascii_case(key))
    }) {
        return Some(true);
    }
    let covered = witnesses
        .iter()
        .filter(|row| {
            row["reason"].as_str().is_some_and(relevant) && row["work_key"].as_str().is_some()
        })
        .count() as u64;
    (assessment["excluded_work_truncated"] == false && covered >= count).then_some(false)
}

/// Positive assignment-specific negative evidence proving `key` is absent from a
/// complete, valid Judge assignment inventory at `at`. Never substitutes `answer_epoch`
/// lag for assignment expiry.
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
    // Unlike the runtime's independent-work check, a diagnostic claim of
    // historical failure needs a strictly post-operation single-page negative
    // proof about this exact assignment.
    let postdates_op = assessment["observed_at"]
        .as_i64()
        .is_some_and(|obs| obs > op_updated_at);
    if postdates_op && judging_assignment_proven_absent(assessment, key, context.at) {
        "historical_assignment"
    } else {
        "unassessed_assignment"
    }
}

/// One lane's bounded, validated participation-relevance snapshot.
pub(super) struct RemoteWorkContext {
    kind: LaneId,
    scope: RemoteWorkScope,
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
    pub(super) fn admission_open(&self) -> bool {
        self.scope.admission_open
    }
    pub(super) fn context_at(&self) -> i64 {
        self.at
    }
    /// Monotone historical proof for read-decay throttling only: once a stamped
    /// current-authority observation has seen a strictly newer epoch (or >=2 epochs
    /// newer for Judge), a transient discovery timeout cannot un-age past epochs.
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
                .is_some_and(|current| work.saturating_add(2) <= current),
        }
    }
    pub(super) fn set_admission_open(&mut self, open: bool) {
        self.scope.admission_open = open;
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
    pub(super) fn nonblocking(&self, state: &str, epoch: Option<u64>, key: &str) -> Option<bool> {
        self.scope.background(
            state,
            epoch,
            (self.kind == LaneId::Judge).then_some(&self.assessment),
            key,
            self.at,
        )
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
        // Preserve eligibility before control/mode/reload intent overlays. This
        // remains diagnostic evidence, never an independent admission permit.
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
        let blocker = self.uncertainty_blocker_with_at(config, kind, epoch, totals, cutoff)?;
        Ok(self
            .admission_intent(config, kind, blocker)?
            .blocker
            .is_none())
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
        Ok(RemoteWorkContext {
            kind,
            scope: RemoteWorkScope {
                admission_open,
                epoch,
                ..RemoteWorkScope::default()
            },
            observation,
            assessment,
            fresh,
            decay_provenance,
            monotone_epoch,
            at,
            original: None,
            retry_blocker: None,
            completion_valid_until: None,
            completed_mine: None,
        })
    }

    #[cfg(test)]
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
        let base =
            self.remote_observation_context_with_revision(config, kind, at, false, lane_revision)?;
        let RemoteWorkContext {
            observation,
            assessment,
            fresh,
            decay_provenance,
            monotone_epoch,
            ..
        } = base;
        let epoch = observation.as_ref().and_then(|o| o["epoch"].as_u64());
        let lane_admission = self
            .admission_projection_with(config, kind, epoch, None, accounting)?
            .value;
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
                    let totals =
                        accounting.accounting(&self.db, config, kind, None, Some(original.id))?;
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
        // Only the latest current-epoch mine establishes completion; a newer
        // failed or uncertain attempt must not be hidden by earlier success.
        let completed_mine = if kind == LaneId::Mine
            && config.mode(kind) == Mode::Active
            && (config.capabilities.mine.schedule.each_epoch
                || completion_valid_until.is_some_and(|deadline| deadline > at))
            && let Some(epoch) = epoch
        {
            self.db.query_row(
                    "SELECT CASE WHEN state IN ('completed','confirmed','final') THEN id END FROM operations
                     WHERE kind='mine' AND work_key>=?1 AND work_key<?2 ORDER BY id DESC LIMIT 1",
                    params![format!("{epoch}:"), format!("{epoch};")], |row| row.get::<_, Option<i64>>(0))
                    .optional()?.flatten()
        } else {
            None
        };
        let scope = RemoteWorkScope {
            admission_open: lane_admission["allowed"] == true,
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
            observation,
            assessment,
            original,
            retry_blocker,
            completion_valid_until,
            completed_mine,
            fresh,
            decay_provenance,
            monotone_epoch,
            at,
        })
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
        let value = json!({"allowed":blocker.is_none(),"reason":reason,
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
            "account_unresolved":accounting.total,"historical_eligible_count":accounting.eligible,
            "capacity_exempt_count":accounting.exempt,"historical_unknown_answers":accounting.historical,
            "historical_unknown_answers_truncated":accounting.exempt>accounting.historical.len() as u64});
        let projection = accounting::AdmissionProjection {
            value,
            pre_intent_blocker,
        };
        if op.is_none() {
            snapshot
                .admissions
                .borrow_mut()
                .insert((kind, cache_epoch), projection.clone());
        }
        Ok(projection)
    }

    fn current_read_projection(&self) -> Result<(Value, bool)> {
        let identity: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity)?;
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
                FROM request_restrictions
                WHERE authority=?1 AND origin IN (?2,?3) AND scope='account_authenticated' AND read_class!=0",
                params![authority, origin_bare, origin_slash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let public_prefix = serde_json::to_value(Endpoint::ExplorerTx)?;
        let public_prefix = public_prefix.as_str().context("unexpected endpoint name")?;
        let at = now();
        let mut stmt=self.db.prepare("SELECT owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,
            failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,last_failure_at,failure_category,status,
            local_next_at,server_not_before,retained_conservative_floor,
            CASE WHEN purpose='assignment' THEN COALESCE((SELECT MAX(not_before)
                FROM request_restrictions WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource'
                AND target=(?4 || ':' || r.resource) AND read_class!=0),0) ELSE 0 END
            FROM read_state r WHERE retired=0
            AND (operation_id IS NULL OR EXISTS(SELECT 1 FROM operations o WHERE o.id=r.operation_id
                AND o.binding_revision=r.binding_revision AND o.state IN ('queued','unknown','included_pending','confirmed')))
            AND (purpose!='assignment' OR in_flight=1 OR EXISTS(SELECT 1 FROM operations o
                WHERE o.kind='judge' AND o.work_key=r.resource AND o.state IN ('generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed'))
                OR r.resource IN (SELECT json_extract(e.value,'$.work_key') FROM runtime_state s,
                    json_each(s.lane_participation,'$.judge.assessment.excluded_work') e))
            ORDER BY CASE WHEN purpose='identity' THEN 0 WHEN purpose='discovery' THEN 1 ELSE 2 END,
                in_flight DESC,CASE WHEN operation_id IS NOT NULL THEN 0 ELSE 1 END,owner,purpose,resource LIMIT 257")?;
        let mut rows=stmt.query_map(params![authority, origin_bare, origin_slash, public_prefix],|r|{
            let purpose: String = r.get(1)?;
            let (shared, shared_server, shared_local, shared_retained) = if purpose == "assignment" {
                // Public ExplorerTx hydration does not inherit authenticated account floors.
                (0, 0, 0, 0)
            } else {
                (shared, shared_server, shared_local, shared_retained)
            };
            let local:i64=r.get(16)?;let server:i64=r.get(17)?;let legacy:i64=r.get(18)?;
            let resource_floor: i64 = r.get(19)?;
            let next=local.max(server).max(legacy).max(shared).max(resource_floor);
            let category:Option<String>=r.get(14)?;
            let op_id: Option<i64> = r.get(3)?;
            Ok(json!({"owner":r.get::<_,String>(0)?,"purpose":purpose,"resource":r.get::<_,String>(2)?,
                "operation_id":op_id,"binding_revision":r.get::<_,Option<i64>>(4)?,
                "remote_resource_digest":r.get::<_,Option<String>>(5)?.map(digest),"retired":r.get::<_,bool>(6)?,
                "failures":r.get::<_,u32>(7)?,"state":if r.get::<_,bool>(8)?{"in_flight"}else{"idle"},
                "started_at":r.get::<_,Option<i64>>(9)?,"finished_at":r.get::<_,Option<i64>>(10)?,
                "last_http_success_at":r.get::<_,Option<i64>>(11)?,"last_success_at":r.get::<_,Option<i64>>(12)?,
                "last_failure_at":r.get::<_,Option<i64>>(13)?,"failure_category":category.as_deref().map(safe_read_category),
                "status":r.get::<_,Option<u16>>(15)?,"local_next_at":local,"server_not_before":server,
                "retained_conservative_floor":legacy,"shared_not_before":shared,
                "shared_server_not_before":shared_server,"shared_local_not_before":shared_local,
                "shared_retained_not_before":shared_retained,
                "resource_not_before":resource_floor,
                "next_at":next,"due_in_seconds":next.saturating_sub(at).max(0)}))
        })?.collect::<std::result::Result<Vec<_>,_>>()?;
        let truncated = rows.len() > 256;
        rows.truncate(256);
        // Binding-evidence cadence projection (read-only; `recover inspect` and `health`
        // remain authoritative for full admission-gated scheduling eligibility).
        for row in &mut rows {
            if row["purpose"] == "job"
                && row["state"] != "in_flight"
                && let Some(op_id) = row["operation_id"].as_i64()
                && let Some(decay) = self.reconciliation_decay_binding_at(op_id, at)?
            {
                match decay {
                    inspection::MissingJobDecay::Retired => {
                        row["effective_next_at"] = Value::Null;
                        row["cadence_reason"] = json!("missing_job_retired");
                    }
                    inspection::MissingJobDecay::Decayed { due_at, cadence } => {
                        let base_next = row["next_at"].as_i64().unwrap_or(0);
                        row["effective_next_at"] = json!(base_next.max(due_at));
                        row["cadence_reason"] = json!("historical_missing_binding");
                        row["decay_cadence_seconds"] = json!(cadence);
                    }
                }
            }
        }
        Ok((json!(rows), truncated))
    }

    pub(crate) fn reads_projection(&self) -> Result<Value> {
        let (reads, reads_truncated) = self.current_read_projection()?;
        Ok(json!({"reads":reads,"reads_truncated":reads_truncated}))
    }

    fn work_projection(
        &self,
        config: &Config,
        lane_revisions: &Value,
        stopped: bool,
        reload: bool,
        accounting: &accounting::AccountingReadSnapshot,
    ) -> Result<(Value, Vec<RemoteWorkContext>)> {
        let control = self.control()?;
        let waits = self.wait_evidence()?;
        let at = accounting.cutoff.at;
        let mut work = json!({});
        let mut scopes = Vec::with_capacity(LaneId::COUNT);
        for kind in LaneId::ALL {
            // The applied snapshot has the revision captured by the controller;
            // metadata-only config cannot recompute guidance-dependent revisions.
            let context = self.remote_work_context_with_revision(
                config,
                kind,
                at,
                accounting,
                lane_revisions[kind.as_str()].as_str(),
            )?;
            // Keep live scheduling relevance unchanged. Only the diagnostic
            // model candidate below needs stronger exact-assignment evidence.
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
            let strict_epoch = sql_strict_solver_epoch_expr("request");
            let mut candidates = self.db.prepare(&format!(
                "SELECT id,state,{strict_epoch},work_key,updated_at FROM operations WHERE kind=?1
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
                if context.nonblocking(state, cand_epoch, key) == Some(false) {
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
            // Compute Judge work evidence ONCE so `work.judge.read_key` and
            // `assessment.candidate_wait` always select the exact same assignment witness.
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
            let discovery_at = match &key {
                ReadKey::Discovery { .. } => self.discovery_next_at(config, kind, &backoff)?,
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
                        // Targeted revalidation bypasses ordinary discovery cadence,
                        // but not the canonical read retry or API restriction.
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
                && self.has_table("answerloop_run")?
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
                );
                let answer_epoch = if kind == LaneId::Answer { epoch } else { None };
                let strict_o_epoch = sql_strict_solver_epoch_expr("o.request");
                let query_latest =
                    |work_key: Option<&str>| -> rusqlite::Result<Option<ModelAttemptRow>> {
                        self.db.query_row(
                    &format!(
                        "SELECT o.id,o.work_key,o.state,json_extract(e.model_attempt,'$.completion'),o.revision,
                     json_extract(e.model_attempt,'$.producer.preflight_admission.authority_epoch')=(SELECT authority_epoch FROM runtime_authority WHERE singleton=1),
                     o.updated_at
                     FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
                     WHERE o.kind=?1 AND (?2 IS NULL OR {strict_o_epoch}=?2)
                     AND (?3 IS NULL OR o.work_key=?3)
                     AND (e.model_attempt IS NOT NULL OR EXISTS(SELECT 1 FROM answerloop_run r WHERE r.operation_id=o.id) OR o.state IN ('loop_active','model_unknown','superseded_model_unknown','abandoned_model','retry_model','prelaunch_failed','rejected'))
                     ORDER BY o.id DESC LIMIT 1"
                    ),
                    params![kind.as_str(),answer_epoch,work_key],
                    |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()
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
                )) = latest
                {
                    let model_assessment =
                        self.model_retry_assessment(kind, &key, config, now())?;
                    let completion = completion.and_then(|value| {
                        serde_json::from_str::<NativeAttemptCompletion>(&value).ok()
                    });
                    lane["model"] = serde_json::to_value(&model_assessment)?;
                    let model = &mut lane["model"];
                    model["operation_id"] = json!(id);
                    model["state"] = json!(state);
                    model["current_runtime"] = json!(current_runtime == Some(true));
                    model["budget_used"] = json!(model_assessment.total_attempts);
                    model["budget_limit"] = json!(model_assessment.attempt_limit);
                    // Receipt/admission diagnostics can replace generic evidence
                    // after a successful model run; only immutable model
                    // completion can identify a model failure.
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

    pub(super) fn diagnostic_applied_config(
        config: &Config,
        stored: &Value,
        policy: Option<&Value>,
    ) -> Result<Option<Config>> {
        if let Some(policy) = policy
            && let (Ok(capabilities), Ok(identity), Ok(runtime)) = (
                <crate::config::Capabilities as serde::Deserialize>::deserialize(&policy["capabilities"]),
                <crate::config::IdentityPolicy as serde::Deserialize>::deserialize(&policy["identity"]),
                <crate::config::RuntimePolicy as serde::Deserialize>::deserialize(&policy["runtime"]),
            )
            // Captures are complete serialized output, not partial config input.
            // Round trips reject missing defaulted fields at every nesting level.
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

    /// Reconstruct the last captured applied runtime policy for this journal, if present and
    /// schema-complete. Shared by `status`, `uncertainty_triage`, and `routing_busy` so
    /// unapplied on-disk policy edits can never diverge across classification or routing gates.
    pub(super) fn applied_policy_config(&self, config: &Config) -> Result<Option<Config>> {
        let (_, stored) = self.diagnostic_journal_identity()?;
        let policy = self.diagnostic_runtime_policy()?;
        Self::diagnostic_applied_config(config, &stored, policy.as_ref())
    }

    pub(crate) fn status(&self, config: &Config) -> Result<Value> {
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
        let authority_epoch: Option<u64> = self
            .db
            .query_row(
                "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let effective=runtime.as_ref().map(|(revision,reload,capabilities,at)| -> Result<Value>{
            Ok(json!({"revision":revision,"runtime_instance":runtime_instance,"authority_epoch":authority_epoch,
                "reload_blocked":reload,"capabilities":serde_json::from_str::<Value>(capabilities)?,"observed_at":at,"policy":policy}))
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
        let accounting = effective_config
            .as_ref()
            .map(|config| accounting::AccountingReadSnapshot::load(&self.db, config))
            .transpose()?;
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
        let (reads, reads_truncated) = self.current_read_projection()?;
        // Bounded witnesses only: selected lane operations, canonical blockers
        // and the existing retained-read page. Never project the whole history.
        let mut poll_ids = std::collections::HashSet::new();
        poll_ids.extend(
            reads
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|row| row["operation_id"].as_i64()),
        );
        for lane in LaneId::NAMES {
            poll_ids.extend(work[lane]["operation_id"].as_i64());
            for detail in [&work[lane]["admission"], &lanes[lane]] {
                if detail["required_release"].as_u64().is_some_and(|n| n > 0) {
                    poll_ids.extend(
                        detail["blocker_ids"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_i64),
                    );
                }
            }
        }
        let latest_observed_epoch = Self::latest_observed_epoch_in(&self.db)?;
        let status_at = now();
        let fallback_judge_assessment = if work_scopes.is_empty() {
            self.judge_assessment_snapshot()?
        } else {
            Value::Null
        };
        let mut pending_work = Vec::new();
        let mut captured_work = Vec::new();
        let mut extra_missing = [false; LaneId::COUNT];
        let strict_o_epoch = sql_strict_solver_epoch_expr("o.request");
        let mut statement = self.db.prepare(&format!(
            "SELECT o.id,o.kind,o.state,o.created_at,o.updated_at,o.next_at,o.revision,o.generation,o.binding_revision,
            e.model_deadline,e.http_deadline,e.blocked_since,e.evidence,e.policy,COALESCE(t.retry_not_before,0),
            e.model_attempt,o.job_id IS NOT NULL,o.txid IS NOT NULL,
            {strict_o_epoch},
            o.work_key,
            missing.status IS NOT NULL
            FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id LEFT JOIN operation_timing t ON t.operation_id=o.id
            LEFT JOIN read_state missing ON missing.owner=o.kind
                AND missing.purpose=CASE WHEN o.txid IS NOT NULL THEN 'receipt' WHEN o.job_id IS NOT NULL THEN 'job' END
                AND missing.resource=o.id || ':' || o.binding_revision
                AND missing.operation_id=o.id AND missing.binding_revision=o.binding_revision
                AND missing.retired=0 AND missing.status=404 AND ?1
            WHERE o.state IN ('loop_active','generating','generated','prepared','retry','dispatching','queued','unknown','included_pending','confirmed') ORDER BY o.id"
        ))?;
        let mut rows = statement.query([reads_truncated])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let kind = match row.get_ref(1)?.as_str()? {
                "answer" => LaneId::Answer,
                "judge" => LaneId::Judge,
                "mine" => LaneId::Mine,
                _ => bail!("invalid pending operation lane"),
            };
            let state: String = row.get(2)?;
            let candidate = if matches!(state.as_str(), "generated" | "prepared" | "retry") {
                Some(self.operation(id)?.context("pending operation missing")?)
            } else {
                None
            };
            let phase = if row.get::<_, bool>(17)? {
                Some("receipt")
            } else if row.get::<_, bool>(16)? {
                Some("job")
            } else {
                None
            };
            let binding_revision: i64 = row.get(8)?;
            let read_key = phase.map(|phase| {
                json!({"owner":kind.as_str(),"purpose":phase,
                "resource":format!("{id}:{binding_revision}")})
            });
            let policy_raw: Option<String> = row.get(13)?;
            let captured_policy: Option<Value> = policy_raw
                .as_deref()
                .and_then(|policy| serde_json::from_str(policy).ok());
            let updated_at: i64 = row.get(4)?;
            let mut entry = json!({"operation_id":id,"kind":kind,"state":state,"created_at":row.get::<_,i64>(3)?,"updated_at":updated_at,
                "next_at":row.get::<_,i64>(5)?,"captured_revision":row.get::<_,String>(6)?,"captured_generation":row.get::<_,i64>(7)?,
                "binding_revision":row.get::<_,i64>(8)?,"model_deadline":row.get::<_,Option<i64>>(9)?,"http_deadline":row.get::<_,Option<i64>>(10)?,
                "blocked_since":row.get::<_,Option<i64>>(11)?,"retry_not_before":row.get::<_,i64>(14)?,
                "read_key":read_key,"reconciliation_scope":phase,
                "model_attempt":row.get::<_,Option<String>>(15)?.map(|s|serde_json::from_str::<Value>(&s)).transpose()?});
            entry["pending_execution_deadline"] = captured_policy
                .as_ref()
                .and_then(|policy| policy["pending_execution_deadline"].as_i64())
                .map_or(Value::Null, Value::from);
            let operator_acknowledged_at = policy_raw
                .as_deref()
                .and_then(|raw| crate::store::parse_policy_ack_timestamp(Some(raw), id).ok())
                .and_then(|(_, ack)| ack);
            entry["operator_acknowledged_at"] =
                operator_acknowledged_at.map_or(Value::Null, Value::from);
            let op_epoch: Option<u64> = row.get(18)?;
            let has_job: bool = row.get(16)?;
            let has_tx: bool = row.get(17)?;
            let settlement_closed = state == "confirmed"
                && has_tx
                && crate::store::confirmed_settlement_window_closed(
                    op_epoch,
                    latest_observed_epoch,
                    updated_at,
                    status_at,
                );
            if state == "confirmed" {
                entry["settlement_status"] = json!(if settlement_closed {
                    "settlement_window_closed"
                } else {
                    "awaiting_checkpoint"
                });
            }
            let key = row.get_ref(19)?.as_str()?;
            let judge_assessment = work_scopes
                .get(
                    LaneId::ALL
                        .iter()
                        .position(|lane| *lane == LaneId::Judge)
                        .expect("judge lane"),
                )
                .map(|scope| &scope.assessment)
                .unwrap_or(&fallback_judge_assessment);
            let historical_unbound_unknown = if state == "unknown" && !has_job && !has_tx {
                self.is_historical_unbound_unknown_op(
                    effective_config.as_ref(),
                    id,
                    kind.as_str(),
                    key,
                    op_epoch,
                    updated_at,
                    latest_observed_epoch,
                    judge_assessment,
                    status_at,
                )?
            } else {
                false
            };
            entry["historical_unbound_unknown"] = json!(historical_unbound_unknown);
            if let Some(evidence) = row.get::<_, Option<String>>(12)? {
                entry["diagnostic"] = serde_json::from_str(&evidence)?;
            }
            if let Some(policy) = &effective_config {
                let accounting = accounting
                    .as_ref()
                    .context("effective accounting missing")?;
                entry["capacity_counted"] = json!(accounting.capacity_counted(policy, kind, id));
                let epoch = op_epoch;
                entry["epoch"] = json!(epoch);
                entry["work_class"] = json!(match state.as_str() {
                    "unknown" => "retained_uncertainty",
                    "queued" | "included_pending" | "confirmed" => "pending_remote",
                    _ => "active_local",
                });
                let lane_index = LaneId::ALL
                    .iter()
                    .position(|lane| *lane == kind)
                    .expect("known lane");
                let context = &work_scopes[lane_index];
                let nonblocking = if settlement_closed {
                    Some(true)
                } else {
                    context.nonblocking(&state, epoch, key)
                };
                entry["nonblocking_for_fresh_work"] = json!(nonblocking);
                let historical_aged = state == "unknown"
                    && nonblocking == Some(true)
                    && epoch
                        .zip(latest_observed_epoch)
                        .is_some_and(|(ep, latest)| latest >= ep.saturating_add(2))
                    && status_at.saturating_sub(updated_at)
                        >= crate::store::HISTORICAL_UNCERTAINTY_AGE_SECONDS;
                entry["historical_uncertainty_aged"] = json!(historical_aged);
                let required = || {
                    policy.mode(kind) == Mode::Active
                        && context.requires_binding(&state, epoch, key)
                };
                // The public read page may omit a required 404. Independently
                // keep one such exact witness per lane without hydrating all rows.
                let on_page = poll_ids.contains(&id);
                let extra = reads_truncated
                    && !on_page
                    && !extra_missing[lane_index]
                    && row.get::<_, bool>(20)?
                    && required();
                if phase.is_some() && (on_page || extra) {
                    let observation =
                        self.bound_next_observation(policy, id, context, accounting.cutoff.at)?;
                    if !observation.is_null() {
                        extra_missing[lane_index] |= extra;
                        if observation["http_status"] == 404 && (extra || required()) {
                            entry["required_for_current_work"] = json!(true);
                        }
                        if work[kind.as_str()]["operation_id"] == id {
                            let lane = &mut work[kind.as_str()];
                            if matches!(
                                lane["next_action"].as_str(),
                                Some("read_job" | "read_receipt")
                            ) {
                                lane["next_at"] = if observation["status"] == "eligible" {
                                    json!(accounting.cutoff.at)
                                } else {
                                    observation["not_before"].clone()
                                };
                            }
                            lane["bound_observation"] = observation.clone();
                        }
                        entry["bound_observation"] = observation;
                    }
                }
                entry["admission"] = self
                    .admission_projection_with(policy, kind, epoch, candidate.as_ref(), accounting)?
                    .value;
            } else {
                entry["capacity_counted"] = Value::Null;
                entry["admission"] = Value::Null;
            }
            if matches!(
                state.as_str(),
                "loop_active" | "generating" | "generated" | "prepared" | "retry"
            ) {
                let mut captured = entry.clone();
                if let Some(policy) = &captured_policy {
                    captured["captured_policy"] = json!({"model":policy["model"]["model"],"harness":policy["model"]["harness"],
                        "reasoning":policy["model"]["reasoning"],"model_seconds":policy["model_seconds"],"attempt":policy["attempt"]});
                }
                captured_work.push(captured);
            }
            pending_work.push(entry);
        }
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
        let restrictions=restrictions.query_map([now()],|r|Ok(json!({"scope":r.get::<_,String>(0)?,"basis":r.get::<_,String>(1)?,"not_before":r.get::<_,i64>(2)?,
            "observed_at":r.get::<_,i64>(3)?,"source":r.get::<_,String>(4)?,"server_minimum_seconds":r.get::<_,Option<u64>>(5)?,"policy":r.get::<_,Option<String>>(6)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
        let mut lane_controls = json!({});
        for lane in LaneId::ALL {
            lane_controls[lane.as_str()] = Self::lane_control_projection(&self.db, lane)?;
        }
        let lane_participation =
            self.lane_participation_projection(stopped, &counts, policy.as_ref())?;
        let participation = json!({"policy_source":if effective_config.is_some(){"effective"}else{"unavailable"},
            "unresolved_count":unresolved,"risk_admissions":risk_admissions,"lanes":lanes});
        let epoch_evidence =
            json!({"first_observed_at":answer["first_observed_at"],"answered":answer["answered"]});
        let mut status = json!({"initialized":true,"paused":control.paused,"generation":control.generation,"journal_schema":self.schema_version()?,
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
        // Identity of the database actually read, from the same connection.
        // Bracket attribution must match this, never a path heartbeat alone.
        status["journal_identity"] = self.journal_identity()?;
        status["writer_authority"] = self.writer_authority_status()?;
        status["captured_work"] = json!(captured_work);
        status["last_event"] = json!(last_event);
        status["migration"] = json!(migration);
        status["participation"] = participation;
        status["uncertainty_summary"] = json!(uncertainty_summary);
        status["admission_blocked"] =
            json!(effective_config.as_ref().map(|_| !affected.is_empty()));
        status["affected_capabilities"] = json!(affected);
        status["oldest_unresolved_operation"] = json!(oldest.map(|op| op.id));
        status["oldest_unresolved_since"] = json!(oldest_since);
        status["last_progress_at"] = json!(last_progress);
        status["last_safety_observation_at"] = json!(safety);
        status["last_reported_build"] = json!(policy.as_ref().map(|p| &p["build"]));
        status["process_identity"] = json!("not_assessed");
        status["evidence"] = json!("authenticated_hosted_response");
        status["finality"] = json!("node_reported_only");
        status["paid"] = json!("not_verified");
        snapshot.commit()?;
        Ok(status)
    }

    /// Sanitized AnswerLoop progress and Neon C9 prelaunch fault projection for
    /// public `status`/`health`/`doctor`. Strictly excludes drafts, guidance,
    /// rubric text, rationales, and opaque credentials/tokens.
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
                run_deadline_at: r.get(5)?,
                plan_json: r.get(6)?,
            })
        };
        let row = if let Some(op_id) = active_op_id {
            self.db
                .query_row(
                    "SELECT operation_id, epoch, status, stop_reason, incumbent_slot_id, run_deadline_at, plan_json
                     FROM answerloop_run WHERE operation_id=?1",
                    [op_id],
                    map_row,
                )
                .optional()?
        } else {
            None
        };
        let row = match row {
            Some(found) => Some(found),
            None => {
                if let Some(ep) = observed_epoch.and_then(|e| i64::try_from(e).ok()) {
                    self.db
                        .query_row(
                            "SELECT operation_id, epoch, status, stop_reason, incumbent_slot_id, run_deadline_at, plan_json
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
            run_deadline_at,
            plan_json,
        }) = row
        else {
            return Ok(None);
        };
        let plan: Value = serde_json::from_str(&plan_json).unwrap_or_else(|_| json!({}));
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
        // Surface only allowlisted prelaunch reason codes from not_started slots so
        // damaged or imported journals cannot leak arbitrary text into public status.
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
        let safe_stop_reason = super::epoch::sanitize_public_stop_reason(stop_reason.as_deref());
        Ok(Some(json!({
            "operation_id": op_id,
            "epoch": u64::try_from(ep).ok(),
            "status": status,
            "stop_reason": safe_stop_reason,
            "slots_executed": slots_executed,
            "slots_recorded": slots_recorded,
            "max_calls_per_run": plan["max_calls_per_run"].as_u64(),
            "pitch_count": plan["pitch_count"].as_u64(),
            "max_sharpen_rounds": plan["max_sharpen_rounds"].as_u64(),
            "current_stage": current_stage,
            "current_slot_index": current_slot_index,
            "has_incumbent": incumbent_slot_id.is_some(),
            "run_deadline_at": run_deadline_at,
            "last_prelaunch_fault": last_prelaunch_fault,
        })))
    }
}
