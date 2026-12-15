use super::*;
use std::collections::BTreeMap;

// Narrow rows only: neither admission nor its read-local snapshot reconstructs
// request/result/payload JSON for unrelated unresolved operations.
#[derive(Clone, Copy)]
struct UncertainRow {
    id: i64,
    lane: LaneId,
    dispatching: bool,
    since: i64,
    witness: Option<i64>,
}

fn visit_uncertain(db: &Connection, mut visit: impl FnMut(UncertainRow)) -> Result<()> {
    let historical_answers = historical_answers_sql();
    let mut statement = db.prepare(&format!(
        "WITH historical AS ({historical_answers})
         SELECT o.id,o.kind,o.state='dispatching',COALESCE(e.blocked_since,o.created_at),h.accepted_answer_id
         FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
         LEFT JOIN historical h ON h.operation_id=o.id
         WHERE o.state IN ('dispatching','queued','unknown','included_pending') ORDER BY o.id"
    ))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let lane = match row.get_ref(1)?.as_str()? {
            "answer" => LaneId::Answer,
            "judge" => LaneId::Judge,
            "mine" => LaneId::Mine,
            _ => bail!("invalid uncertainty lane"),
        };
        visit(UncertainRow {
            id: row.get(0)?,
            lane,
            dispatching: row.get(2)?,
            since: row.get(3)?,
            witness: row.get(4)?,
        });
    }
    Ok(())
}

fn accumulate(
    result: &mut UncertaintyAccounting,
    row: UncertainRow,
    config: &Config,
    lane: LaneId,
    capture_blockers: bool,
    retain_examples: bool,
) {
    let policy = config.participation(lane);
    let answer = &config.capabilities.answer.participation;
    let own = row.lane == lane;
    result.total += 1;
    result.own_total += u64::from(own);
    result.eligible += u64::from(own && row.witness.is_some());
    let exempt = own
        && lane == LaneId::Answer
        && row.witness.is_some()
        && policy.mode == ParticipationMode::ParticipationFirst
        && (answer.historical_unknown_answer_capacity == HistoricalAnswerCapacity::AcceptedLinked
            || result.own_exempt < u64::from(answer.max_historical_unknown_answers));
    if exempt {
        result.exempt += 1;
        result.own_exempt += 1;
        if retain_examples && result.historical.len() < HISTORICAL_EXAMPLE_LIMIT {
            result.historical.push(HistoricalAnswer {
                operation_id: row.id,
                accepted_answer_id: row.witness.expect("exempt row has direct witness"),
            });
        }
    }
    if capture_blockers {
        if result.blockers.len() < HISTORICAL_EXAMPLE_LIMIT {
            result.blockers.push(row.id);
        }
        if own && !exempt && result.own_blockers.len() < HISTORICAL_EXAMPLE_LIMIT {
            result.own_blockers.push(row.id);
        }
    }
    result.writing |= row.dispatching;
    result.own_writing |= own && row.dispatching;
    let row_grace = row
        .since
        .saturating_add(i64::try_from(policy.uncertainty_grace_seconds).unwrap_or(i64::MAX));
    result.grace_until = result.grace_until.max(row_grace);
    if !row.dispatching {
        result.non_writing_grace_until = result.non_writing_grace_until.max(row_grace);
    }
}

pub(super) fn apply_floor(
    db: &Connection,
    config: &Config,
    lane: LaneId,
    result: &mut UncertaintyAccounting,
) -> Result<()> {
    let (floor, basis, scope) =
        Store::request_floor_in(db, config, reads::effect_endpoint(lane), None)?;
    result.retry_not_before = floor;
    result.restriction_basis = basis;
    result.restriction_scope = scope;
    Ok(())
}

fn origin_floor(db: &Connection, retry_of: Option<i64>) -> Result<i64> {
    Ok(db.query_row(
        "SELECT COALESCE((SELECT retry_not_before FROM operation_timing WHERE operation_id=?1),0)",
        [retry_of],
        |row| row.get(0),
    )?)
}

pub(super) fn uncertainty_accounting(
    db: &Connection,
    config: &Config,
    kind: LaneId,
    excluding: Option<i64>,
    retry_of: Option<i64>,
    capture_blockers: bool,
) -> Result<UncertaintyAccounting> {
    let mut result = UncertaintyAccounting::default();
    visit_uncertain(db, |row| {
        if Some(row.id) == excluding {
            return;
        }
        accumulate(&mut result, row, config, kind, capture_blockers, true);
        if Some(row.id) == retry_of {
            result.retry_grace_until = row.since.saturating_add(
                i64::try_from(
                    config
                        .capabilities
                        .answer
                        .participation
                        .uncertain_answer_retry_seconds,
                )
                .unwrap_or(i64::MAX),
            );
        }
    })?;
    apply_floor(db, config, kind, &mut result)?;
    if retry_of.is_some() {
        result.retry_origin_floor = origin_floor(db, retry_of)?;
    }
    result.history_evaluated = true;
    Ok(result)
}

/// Explicit unbounded participation-first fresh-work admission. Cumulative
/// historical counts and account-wide uncertainty grace are not evaluated
/// and must not limit distinct new work. One local effect, server floors,
/// and the same-work retry ceiling still bind; every check below is an
/// indexed existence, primary-key, or bounded floor lookup.
pub(super) fn uncertainty_accounting_unbounded(
    db: &Connection,
    config: &Config,
    kind: LaneId,
    excluding: Option<i64>,
    retry_of: Option<i64>,
) -> Result<UncertaintyAccounting> {
    let mut result = UncertaintyAccounting {
        writing: db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE state='dispatching'
            AND (?1 IS NULL OR id!=?1))",
            [excluding],
            |row| row.get(0),
        )?,
        ..Default::default()
    };
    apply_floor(db, config, kind, &mut result)?;
    if let Some(origin) = retry_of {
        if Some(origin) != excluding {
            let since: Option<i64> = db
                .query_row(
                    "SELECT COALESCE(e.blocked_since,o.created_at) FROM operations o
                    LEFT JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
                    [origin],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            if let Some(since) = since {
                result.retry_grace_until = since.saturating_add(
                    i64::try_from(
                        config
                            .capabilities
                            .answer
                            .participation
                            .uncertain_answer_retry_seconds,
                    )
                    .unwrap_or(i64::MAX),
                );
            }
        }
        result.retry_origin_floor = origin_floor(db, retry_of)?;
    }
    Ok(result)
}

/// One lazy pass-local streaming accumulation. Explicit unbounded lanes use
/// their indexed canonical fast path instead and never require this visit.
pub(super) fn reconciliation_totals(
    db: &Connection,
    config: &Config,
) -> Result<[UncertaintyAccounting; LaneId::COUNT]> {
    let mut totals = std::array::from_fn(|_| UncertaintyAccounting::default());
    visit_uncertain(db, |row| {
        for (index, lane) in LaneId::ALL.into_iter().enumerate() {
            let policy = config.participation(lane);
            if policy.mode != ParticipationMode::ParticipationFirst
                || policy.max_unresolved_operations != CountLimit::Unbounded
            {
                accumulate(&mut totals[index], row, config, lane, false, false);
            }
        }
    })?;
    for (index, lane) in LaneId::ALL.into_iter().enumerate() {
        apply_floor(db, config, lane, &mut totals[index])?;
        totals[index].history_evaluated = true;
    }
    Ok(totals)
}

#[derive(Clone)]
pub(super) struct AdmissionProjection {
    pub(super) value: Value,
    pub(super) pre_intent_blocker: Option<(&'static str, Option<i64>)>,
}

pub(super) struct AccountingReadSnapshot {
    lanes: [UncertaintyAccounting; LaneId::COUNT],
    exempt_witness_max_id: Option<i64>,
    pub(super) admissions: std::cell::RefCell<BTreeMap<(LaneId, Option<u64>), AdmissionProjection>>,
    pub(super) cutoff: AdmissionCutoff,
}

impl AccountingReadSnapshot {
    pub(super) fn load(db: &Connection, config: &Config) -> Result<Self> {
        let mut lanes = std::array::from_fn(|_| UncertaintyAccounting::default());
        let answer = &config.capabilities.answer.participation;
        let mut seen_answer_witnesses = 0_u64;
        let mut exempt_witness_max_id = None;
        visit_uncertain(db, |row| {
            if row.lane == LaneId::Answer && row.witness.is_some() {
                if answer.historical_unknown_answer_capacity
                    == HistoricalAnswerCapacity::AcceptedLinked
                {
                    exempt_witness_max_id = Some(i64::MAX);
                } else {
                    seen_answer_witnesses += 1;
                    if seen_answer_witnesses <= u64::from(answer.max_historical_unknown_answers) {
                        exempt_witness_max_id = Some(row.id);
                    }
                }
            }
            for (index, lane) in LaneId::ALL.into_iter().enumerate() {
                accumulate(&mut lanes[index], row, config, lane, true, true);
            }
        })?;
        for (index, lane) in LaneId::ALL.into_iter().enumerate() {
            apply_floor(db, config, lane, &mut lanes[index])?;
            lanes[index].history_evaluated = true;
        }
        Ok(Self {
            lanes,
            exempt_witness_max_id,
            admissions: Default::default(),
            cutoff: AdmissionCutoff::current(),
        })
    }

    pub(super) fn has_unresolved(&self) -> bool {
        self.lanes[0].total > 0
    }

    pub(super) fn accounting(
        &self,
        db: &Connection,
        config: &Config,
        lane: LaneId,
        excluding: Option<i64>,
        retry_of: Option<i64>,
    ) -> Result<UncertaintyAccounting> {
        if let Some(excluded) = excluding {
            let excluded_uncertain: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND state IN ('dispatching','queued','unknown','included_pending'))",
                [excluded],
                |r| r.get(0),
            )?;
            if excluded_uncertain {
                return uncertainty_accounting(db, config, lane, excluding, retry_of, true);
            }
        }
        let mut result = self.lanes[inspection::lane_index(lane)].clone();
        if let Some(id) = retry_of {
            if Some(id) != excluding {
                let since: Option<i64> = db
                    .query_row(
                        "SELECT COALESCE(e.blocked_since,o.created_at) FROM operations o
                         LEFT JOIN operation_evidence e ON e.operation_id=o.id
                         WHERE o.id=?1 AND o.state IN ('dispatching','queued','unknown','included_pending')",
                        [id],
                        |row| row.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(since) = since {
                    result.retry_grace_until = since.saturating_add(
                        i64::try_from(
                            config
                                .capabilities
                                .answer
                                .participation
                                .uncertain_answer_retry_seconds,
                        )
                        .unwrap_or(i64::MAX),
                    );
                }
            }
            result.retry_origin_floor = origin_floor(db, retry_of)?;
        }
        Ok(result)
    }

    pub(super) fn capacity_counted_row(
        &self,
        config: &Config,
        lane: LaneId,
        id: i64,
        state: &str,
        has_direct_witness: bool,
    ) -> bool {
        if !matches!(
            state,
            "dispatching" | "queued" | "unknown" | "included_pending"
        ) {
            return false;
        }
        let policy = &config.capabilities.answer.participation;
        if lane != LaneId::Answer
            || policy.mode != ParticipationMode::ParticipationFirst
            || !has_direct_witness
        {
            return true;
        }
        if policy.historical_unknown_answer_capacity == HistoricalAnswerCapacity::AcceptedLinked {
            return false;
        }
        self.exempt_witness_max_id.is_none_or(|max_id| id > max_id)
    }

    #[cfg(test)]
    pub(super) fn retained_id_count(&self) -> usize {
        self.lanes
            .iter()
            .map(|lane| lane.blockers.len() + lane.own_blockers.len() + lane.historical.len())
            .sum()
    }
}

pub(super) fn risk_decision_at(
    db: &Connection,
    config: &Config,
    op: &Operation,
    cutoff: AdmissionCutoff,
) -> Result<Option<RiskDecision>> {
    risk_decision_with(db, config, op, cutoff, None)
}

pub(super) fn risk_decision_with(
    db: &Connection,
    config: &Config,
    op: &Operation,
    cutoff: AdmissionCutoff,
    snapshot: Option<&AccountingReadSnapshot>,
) -> Result<Option<RiskDecision>> {
    // Retrying this operation must honor its own server floor, not only
    // the floors of other uncertain operations in the accounting below.
    let retry_not_before: i64 = db.query_row(
        "SELECT COALESCE((SELECT retry_not_before FROM operation_timing WHERE operation_id=?1),0)",
        [op.id],
        |row| row.get(0),
    )?;
    if retry_not_before > cutoff.at || op.next_at > cutoff.at {
        return Ok(None);
    }
    let reload_blocked: bool = db.query_row(
        "SELECT COALESCE((SELECT reload_blocked FROM runtime_state WHERE singleton=1),0)
             OR EXISTS(SELECT 1 FROM hosted_identity_evidence WHERE rejection IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    if reload_blocked {
        return Ok(None);
    }
    let policy = config.participation(op.kind);
    let answer = &config.capabilities.answer.participation;
    let epoch = op.strict_epoch;
    let retry_of: Option<i64> = db
        .query_row(
            "SELECT retry_of FROM operation_links WHERE operation_id=?1",
            [op.id],
            |r| r.get(0),
        )
        .optional()?;
    let accounting = match snapshot {
        Some(snapshot) => snapshot.accounting(db, config, op.kind, Some(op.id), retry_of)?,
        None => Store::uncertainty_accounting(db, config, op.kind, Some(op.id), retry_of, true)?,
    };
    let grant: Option<i64> = if policy.mode == ParticipationMode::Manual {
        db.query_row(
            "SELECT g.id FROM manual_grants g JOIN lane_control l ON l.lane=g.kind
                 WHERE g.epoch=?1 AND g.kind=?2 AND g.generation=?3
                 AND g.lane_control_revision=l.control_revision
                 AND g.id<=?4 AND g.created_at<=?5 AND g.consumed_by IS NULL AND NOT EXISTS(
                   SELECT 1 FROM manual_grant_revocations WHERE grant_id=g.id)
                 ORDER BY g.id LIMIT 1",
            params![
                epoch,
                op.kind.as_str(),
                op.generation,
                cutoff.grant_id,
                cutoff.at
            ],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    if Store::account_blocker_at(policy, &accounting, grant.is_some(), cutoff).is_some() {
        return Ok(None);
    }
    if op.kind == LaneId::Answer {
        let Some(epoch) = epoch else { return Ok(None) };
        if retry_of.is_some() && Store::answer_job_expiry_conflict_in(db, epoch)? {
            return Ok(None);
        }
        let pattern = format!("{epoch}:%");
        let (attempts, accepted, uncertain): (u32, bool, bool) = db.query_row(
                "SELECT COUNT(*),COALESCE(MAX(o.txid IS NOT NULL OR o.state IN ('included_pending','confirmed','final')),0),
                COALESCE(MAX(o.state IN ('dispatching','queued','unknown','included_pending')),0)
                FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
                WHERE o.kind='answer' AND o.work_key>=?1 AND o.work_key<?3 AND o.id!=?2
                AND (e.dispatch_sequence IS NOT NULL OR o.job_id IS NOT NULL OR o.state IN ('dispatching','queued','unknown','included_pending','confirmed','final','refused'))",
                params![format!("{epoch}:"),op.id,format!("{epoch};")], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
            )?;
        if accepted
            || attempts >= answer.max_answer_attempts_per_epoch
            || (uncertain && retry_of.is_none())
        {
            return Ok(None);
        }
        if let Some(origin) = retry_of {
            let eligible: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND kind='answer'
                    AND work_key LIKE ?2 AND state IN ('queued','unknown') AND txid IS NULL AND payload IS NOT NULL)",
                    params![origin,pattern], |r| r.get(0),
                )?;
            if !eligible || !answer.retry_uncertain_answers {
                return Ok(None);
            }
        }
    }
    if op.kind == LaneId::Mine && config.capabilities.mine.schedule.each_epoch {
        let Some(epoch) = epoch else { return Ok(None) };
        if Store::mine_epoch_attempted_in(db, epoch, Some(op.id))? {
            return Ok(None);
        }
    }
    Ok(Some(RiskDecision {
        accounting,
        retry_of,
        grant,
    }))
}

impl Store {
    pub(crate) fn job_expiry_conflict(&self, op: &Operation) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operation_evidence WHERE operation_id=?1
             AND json_extract(policy,'$.bound_job_expiry_conflict_revision')=?2)",
            params![op.id, op.binding_revision],
            |row| row.get(0),
        )?)
    }

    pub(super) fn answer_job_expiry_conflict_in(db: &Connection, epoch: u64) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations o JOIN operation_evidence e ON e.operation_id=o.id
             WHERE o.kind='answer' AND o.work_key>=?1 AND o.work_key<?2
               AND o.state IN ('queued','unknown') AND o.job_id IS NOT NULL AND o.txid IS NULL
               AND json_extract(e.policy,'$.bound_job_expiry_conflict_revision')=o.binding_revision)",
            params![format!("{epoch}:"), format!("{epoch};")],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn preparation_allowed(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
    ) -> Result<bool> {
        self.preparation_allowed_at(config, kind, epoch, AdmissionCutoff::current())
    }

    pub(crate) fn preparation_allowed_at(
        &self,
        config: &Config,
        kind: LaneId,
        epoch: Option<u64>,
        cutoff: AdmissionCutoff,
    ) -> Result<bool> {
        let control = self.control()?;
        let blocked: bool = self.db.query_row(
            "SELECT COALESCE((SELECT reload_blocked FROM runtime_state WHERE singleton=1),0)
            OR EXISTS(SELECT 1 FROM hosted_identity_evidence WHERE rejection IS NOT NULL)",
            [],
            |r| r.get(0),
        )?;
        let lane_paused: bool = self.db.query_row(
            "SELECT paused FROM lane_control WHERE lane=?1",
            [kind.as_str()],
            |r| r.get(0),
        )?;
        if control.paused || lane_paused || blocked || config.mode(kind) != Mode::Active {
            return Ok(false);
        }
        if config
            .preparation(kind)
            .is_some_and(|policy| policy.while_blocked)
        {
            return Ok(true);
        }
        let accounting = Self::uncertainty_accounting(&self.db, config, kind, None, None, false)?;
        Ok(self
            .uncertainty_blocker_with_at(config, kind, epoch, &accounting, cutoff)?
            .is_none())
    }
}

#[cfg(test)]
#[path = "accounting_tests.rs"]
mod tests;
