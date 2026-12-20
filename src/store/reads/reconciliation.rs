use super::*;
use crate::decision::reconciliation::{Decay, Observation, Response, Streak};
use crate::protocol::BOUND_JOB_EXPIRY_CONFLICT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReconciliationService {
    Recent,
    Fair,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryHeadOffer {
    pub(crate) normal: (i64, bool),
    pub(crate) blocking: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReconciliationCursorMode {
    Persist { classify_blocking: bool },
    PeekAdvanceEmpty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReconciliationCandidate {
    id: i64,
    service: ReconciliationService,
    due_at: i64,
    blocking: bool,
}

#[derive(Default, Debug)]
pub(crate) struct ReconciliationSelectionMeta {
    pub(crate) promoted_ops: Vec<i64>,
    pub(crate) delayed_historical: Vec<(i64, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DelayedEval {
    Ordinary,
    Delayed(Option<i64>),
    Promoted(i64),
}

struct ReconciliationClaim<'a> {
    at: i64,
    service: Option<ReconciliationService>,
    flight: Option<(u64, u64)>,
    allow_closed_settlement: bool,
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
    context: projection::RemoteWorkContext,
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

pub(in crate::store) fn streak_from_i64(value: i64) -> Result<Streak> {
    match value {
        0 => Ok(Streak::Zero),
        1 => Ok(Streak::One),
        2 => Ok(Streak::Two),
        _ => bail!("invalid stored consecutive_404 count: {value}"),
    }
}

pub(in crate::store) fn next_consecutive_404(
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

pub(in crate::store) fn effective_read_backoff_cap(
    purpose: &str,
    failures: u32,
    configured_cap: u64,
) -> u64 {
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

fn next_walk_cursor(candidate: Option<(i64, i64, bool)>, last: i64) -> i64 {
    candidate.map_or(last, |(id, _, _)| id.saturating_add(1))
}

impl Store {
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
            [epoch],
            |r| r.get(0),
        )?;
        if !current {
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

    pub(crate) fn reconciliation_ids(
        &self,
        config: &Config,
        lane: LaneId,
        pass: &mut ReconciliationPass,
    ) -> Result<Vec<i64>> {
        Ok(self
            .reconciliation_select_candidates_in(
                config,
                lane,
                now(),
                pass,
                0,
                None,
                None,
                None,
                ReconciliationCursorMode::Persist {
                    classify_blocking: false,
                },
            )?
            .into_iter()
            .map(|c| c.id)
            .collect())
    }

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
            ReconciliationCursorMode::Persist {
                classify_blocking: true,
            },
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

    pub(in crate::store) fn reconciliation_schedule(&self, name: &str) -> Result<(i64, i64, bool)> {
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

    fn write_reconciliation_cursors(
        &self,
        pass: &mut ReconciliationPass,
        cursors: [(&str, Option<i64>); 4],
    ) -> Result<()> {
        let before_writes = self.db.total_changes();
        for (name, cursor) in cursors {
            if let Some(cursor) = cursor {
                self.set_reconciliation_cursor(name, cursor)?;
            }
        }
        self.reconciliation_own_writes(pass, before_writes);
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

    fn reconciliation_own_writes(&self, pass: &mut ReconciliationPass, before: u64) {
        if let Some(stamp) = &mut pass.database_stamp {
            if stamp.0 != before {
                pass.invalidated = true;
            } else {
                stamp.0 = self.db.total_changes();
            }
        }
    }

    pub(crate) fn heartbeat_within_pass(&self, pass: &mut ReconciliationPass) -> Result<()> {
        if pass.database_stamp.is_some() {
            self.recheck_reconciliation_database(pass)?;
        }
        let before = self.db.total_changes();
        self.heartbeat()?;
        self.reconciliation_own_writes(pass, before);
        Ok(())
    }

    fn reconciliation_source_stamp(&self, lane: LaneId) -> Result<String> {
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
            [lane.as_str()],
            |r| r.get(0),
        )?)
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
                Some(_) => Ok(DelayedEval::Ordinary),
                None => Ok(DelayedEval::Promoted(fact.id)),
            };
        }
        Ok(DelayedEval::Ordinary)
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
        if aggregate_blocked || (blocked_job && blocked_receipt) {
            return Ok(Vec::new());
        }

        let partial_class = blocked_job ^ blocked_receipt;
        let (persist_all, classify_blocking) = match cursor_mode {
            ReconciliationCursorMode::Persist { classify_blocking } => (true, classify_blocking),
            ReconciliationCursorMode::PeekAdvanceEmpty => (false, true),
        };
        let mut eph_work = ephemeral.as_deref().copied();
        if persist_all
            && !partial_class
            && let Some(eph) = eph_work.as_mut()
        {
            eph.reset();
        }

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
                    if partial_class {
                        let is_receipt = row.get::<_, Option<String>>(7)?.is_some();
                        if (is_receipt && blocked_receipt) || (!is_receipt && blocked_job) {
                            continue;
                        }
                    }
                    let fact = inspection::PageFact::from_row_with_id(id, row, 3)?;
                    if snapshot.eval_settlement_closed(&fact) {
                        continue;
                    }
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
                            continue;
                        }
                        DelayedEval::Promoted(op_id) => {
                            if let Some(m) = meta.as_deref_mut()
                                && !m.promoted_ops.contains(&op_id)
                            {
                                m.promoted_ops.push(op_id);
                            }
                        }
                        DelayedEval::Ordinary => {}
                    }
                    let row_due_at = fact.read.map_or(fact.next_at, |r| {
                        fact.next_at.max(r.local).max(r.server).max(r.retained)
                    });
                    let blocking = if classify_blocking {
                        let cached_ctx = (!pass.invalidated)
                            .then(|| pass.lanes[lane_idx].as_ref().map(|l| &l.context))
                            .flatten();
                        self.classify_candidate_blocking(
                            config,
                            lane,
                            at,
                            &fact,
                            cached_ctx,
                            &mut uncached_blocking_ctx,
                        )?
                    } else {
                        false
                    };
                    candidate = Some((id, row_due_at, blocking));
                    break;
                }
                Ok((candidate, last))
            };
            let result = page(if cursor > 0 { cursor - 1 } else { i64::MAX })?;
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
            let default_start = if newest > head { 0 } else { recent.1 };
            let cursor = if partial_class && let Some(eph) = eph_work.as_mut() {
                if newest > eph.seen_newest_id {
                    eph.seen_newest_id = newest;
                    eph.recent_continuation_cursor = 0;
                }
                if eph.recent_continuation_cursor > 0 {
                    eph.recent_continuation_cursor
                } else {
                    default_start
                }
            } else {
                default_start
            };
            let (candidate, last) = select(cursor, 0, false)?;
            let next = next_walk_cursor(candidate, last);
            if partial_class {
                if let Some(eph) = eph_work.as_mut() {
                    eph.recent_continuation_cursor = next;
                }
            } else {
                recent_cursor = Some(next);
                if newest > head {
                    head_cursor = Some(newest);
                }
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
        if fair.0 <= at {
            let exclude = candidates.first().map_or(0, |c| c.id);
            let fair_start = if partial_class {
                eph_work
                    .as_ref()
                    .filter(|e| e.fair_continuation_cursor > 0)
                    .map_or(fair.1, |e| e.fair_continuation_cursor)
            } else {
                fair.1
            };
            let (ordinary, ordinary_last) = select(fair_start, exclude, false)?;
            let historical = if missing.0 <= at && (!fair.2 || ordinary.is_none()) {
                let missing_start = if partial_class {
                    eph_work
                        .as_ref()
                        .filter(|e| e.missing_continuation_cursor > 0)
                        .map_or(missing.1, |e| e.missing_continuation_cursor)
                } else {
                    missing.1
                };
                let (candidate, last) = select(missing_start, exclude, true)?;
                let next = next_walk_cursor(candidate, last);
                if partial_class {
                    if let Some(eph) = eph_work.as_mut() {
                        eph.missing_continuation_cursor = next;
                    }
                } else {
                    missing_cursor = Some(next);
                }
                candidate
            } else {
                None
            };
            let fair_next = next_walk_cursor(ordinary, ordinary_last);
            if partial_class {
                if let Some(eph) = eph_work.as_mut() {
                    eph.fair_continuation_cursor = fair_next;
                }
            } else {
                fair_cursor = Some(fair_next);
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
        }
        if candidates.len() == 2 && fair.0 < recent.0 {
            candidates.swap(0, 1);
        }
        drop(stmt);

        let cursors = [
            (recent_name.as_str(), recent_cursor),
            (head_name.as_str(), head_cursor),
            (fair_name.as_str(), fair_cursor),
            (missing_name.as_str(), missing_cursor),
        ];
        if persist_all {
            if !partial_class {
                self.write_reconciliation_cursors(pass, cursors)?;
            }
            tx.commit()?;
            if let (Some(dst), Some(updated)) = (ephemeral, eph_work) {
                *dst = updated;
            }
        } else if candidates.is_empty() {
            let needs_ephemeral = partial_class && ephemeral.is_some() && eph_work.is_some();
            let needs_sql = !partial_class && cursors.iter().any(|(_, c)| c.is_some());
            if needs_ephemeral || needs_sql {
                if pass.invalidated {
                    return Ok(candidates);
                }
                let snapshot_stamp = self.reconciliation_database_stamp()?;
                drop(tx);
                #[cfg(test)]
                invoke_peek_advance_gap_hook();
                if needs_ephemeral {
                    if pass.database_stamp.is_some() {
                        self.recheck_reconciliation_database(pass)?;
                        if pass.invalidated {
                            return Ok(candidates);
                        }
                    }
                    if self.reconciliation_database_stamp()? != snapshot_stamp {
                        pass.invalidated = true;
                        return Ok(candidates);
                    }
                    if let (Some(dst), Some(updated)) = (ephemeral, eph_work) {
                        *dst = updated;
                    }
                } else {
                    let write_tx = rusqlite::Transaction::new_unchecked(
                        &self.db,
                        TransactionBehavior::Immediate,
                    )?;
                    if self.reconciliation_database_stamp()? != snapshot_stamp {
                        pass.invalidated = true;
                        return Ok(candidates);
                    }
                    if pass.database_stamp.is_some() {
                        self.recheck_reconciliation_database(pass)?;
                        if pass.invalidated {
                            return Ok(candidates);
                        }
                    }
                    self.write_reconciliation_cursors(pass, cursors)?;
                    write_tx.commit()?;
                }
            }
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

    pub(super) fn manual_recovery_read_started_at(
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
            let current: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM runtime_authority WHERE singleton=1 AND authority_epoch=?1)",
                [epoch],
                |r| r.get(0),
            )?;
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

    #[cfg(test)]
    pub(crate) fn reconciliation_batch(
        &self,
        config: &Config,
        lane: LaneId,
        pass: &mut ReconciliationPass,
    ) -> Result<Vec<Operation>> {
        self.reconciliation_ids(config, lane, pass)?
            .into_iter()
            .map(|id| {
                self.operation(id)?
                    .context("recovery operation disappeared")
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
                ReconciliationCursorMode::Persist {
                    classify_blocking: false,
                },
            )?
            .into_iter()
            .map(|c| (c.id, c.service))
            .collect())
    }

    #[cfg(test)]
    pub(super) fn reconciliation_candidates(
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

    #[cfg(test)]
    pub(super) fn reconciliation_selection(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
    ) -> Result<Vec<(i64, ReconciliationService)>> {
        self.reconciliation_selection_in(config, lane, at, &mut ReconciliationPass::default())
    }

    #[cfg(test)]
    pub(super) fn reconciliation_selection_in(
        &self,
        config: &Config,
        lane: LaneId,
        at: i64,
        pass: &mut ReconciliationPass,
    ) -> Result<Vec<(i64, ReconciliationService)>> {
        self.reconciliation_selection_filtered_in(config, lane, at, pass, 0, None, None, None)
    }

    #[cfg(test)]
    pub(super) fn reconciliation_delayed(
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

    #[cfg(test)]
    pub(super) fn reconciliation_read_started_at(
        &self,
        config: &Config,
        lane: LaneId,
        key: &ReadKey,
        at: i64,
    ) -> Result<bool> {
        self.reconciliation_claim_at(config, lane, key, at, None)
    }

    #[cfg(test)]
    pub(super) fn reconciliation_claim_at(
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
    pub(super) fn reconciliation_claim_at_stamped(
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
}

#[cfg(test)]
thread_local! {
    static PEEK_ADVANCE_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn invoke_peek_advance_gap_hook() {
    PEEK_ADVANCE_GAP_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(test)]
pub(super) struct PeekAdvanceGapGuard;

#[cfg(test)]
impl PeekAdvanceGapGuard {
    pub(super) fn install(hook: impl FnMut() + 'static) -> Self {
        PEEK_ADVANCE_GAP_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for PeekAdvanceGapGuard {
    fn drop(&mut self) {
        PEEK_ADVANCE_GAP_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

#[cfg(test)]
#[path = "../reconciliation_tests.rs"]
mod tests;
