//! Durable journal state for AnswerLoop multi-step preparation inside `state.sqlite3`.
//!
//! All state transitions execute inside `BEGIN IMMEDIATE` transactions with
//! continuity verification. Intermediate drafts remain strictly non-dispatchable
//! (`operations.state = 'loop_active'`, `payload IS NULL`) until a single atomic
//! `commit_answerloop_winner` writes exact payload bytes and `winner_proof_digest`
//! together.

use super::*;
use crate::answerloop::{
    FrozenPlan, ObservedSlot, PresentationOrder, SlotDecision, SlotExecution, SlotOutcome, Stage,
    StopReason, derive_incumbent,
};
use crate::protocol::has_required_words;
use crate::store::model_retry::ExcludedReservation;
use anyhow::ensure;

pub(crate) struct AnswerLoopRunDraft<'a> {
    pub work_key: &'a str,
    pub epoch: u64,
    pub request: &'a Value,
    pub frozen_request_json: &'a str,
    pub core_guidance: &'a str,
    pub user_guidance: &'a str,
    pub sharpen_guidance: &'a str,
    pub select_guidance: &'a str,
    pub rubric: &'a str,
    pub policy: &'a Value,
    pub retry: Option<(&'a Operation, bool)>,
}

pub(crate) struct AnswerLoopSlotReservation<'a> {
    pub slot_index: u32,
    pub stage: Stage,
    pub round: u32,
    pub parent_slot_id: Option<i64>,
    pub incumbent_slot_id: Option<i64>,
    pub challenger_slot_id: Option<i64>,
    pub presentation_order: Option<PresentationOrder>,
    pub requested_route_json: &'a str,
    pub invocation_id: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PayloadReuseLineage {
    pub root_id: i64,
    pub depth: u8,
    pub complete: bool,
    pub cycle: bool,
}

pub(crate) struct AnswerLoopSlotOutcome<'a> {
    pub slot_id: i64,
    pub observed_route_json: Option<&'a str>,
    pub execution: SlotExecution,
    pub outcome: SlotOutcome,
    pub decision: Option<SlotDecision>,
    pub reason_code: &'a str,
    pub draft_answer: Option<&'a str>,
    pub select_rationale: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub(crate) struct AnswerLoopRunRecord {
    pub operation_id: i64,
    pub database_id: String,
    pub work_key: String,
    pub epoch: u64,
    pub producer_revision: String,
    pub plan: FrozenPlan,
    pub plan_digest: String,
    pub rubric_digest: String,
    pub run_deadline_at: i64,
    pub status: String,
    pub incumbent_slot_id: Option<i64>,
    pub winner_slot_id: Option<i64>,
    pub winner_proof_digest: Option<String>,
    pub stop_reason: Option<String>,
    pub retired_at: Option<i64>,
    pub retired_reason: Option<String>,
}

fn lp(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    crate::fs_util::sha256_hex(bytes)
}

/// Length-prefixed canonical proof binding root `answerloop_run`, winner slot,
/// exact stored SQLite `operations.payload` TEXT bytes, and frozen plan digest.
pub(crate) fn compute_winner_proof(
    database_id: &str,
    root_operation_id: i64,
    work_key: &str,
    winner_slot_id: i64,
    raw_payload_text: &str,
    plan_digest: &str,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"agmi.answerloop.winner");
    lp(&mut digest, database_id.as_bytes());
    digest.update(root_operation_id.to_le_bytes());
    lp(&mut digest, work_key.as_bytes());
    digest.update(winner_slot_id.to_le_bytes());
    lp(&mut digest, raw_payload_text.as_bytes());
    lp(&mut digest, plan_digest.as_bytes());
    format!("{:x}", digest.finalize())
}

fn insert_material_in(
    tx: &Connection,
    operation_id: i64,
    role: &str,
    content: &str,
    at: i64,
    expires_at: i64,
) -> Result<i64> {
    let digest = sha256_hex(content.as_bytes());
    tx.execute(
        "INSERT INTO answerloop_material(
            operation_id,role,content_digest,content_text,redacted_reason,byte_len,created_at,expires_at
         ) VALUES (?1,?2,?3,?4,NULL,?5,?6,?7)",
        params![
            operation_id,
            role,
            digest,
            content,
            content.len() as i64,
            at,
            expires_at
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

fn sanitized_loop_request(request: &Value) -> Value {
    let mut cleaned = request.clone();
    if let Some(solver) = cleaned.get_mut("solver").and_then(Value::as_object_mut) {
        // Keep guidance exclusively in TTL-managed `answerloop_material` so
        // retention redaction does not leave permanent copies in `operations.request`.
        solver.remove("guidance");
        solver.remove("core_guidance");
    }
    cleaned
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WinnerCommitRefusal(pub(crate) &'static str);

impl std::fmt::Display for WinnerCommitRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for WinnerCommitRefusal {}

fn validate_winner_answer(draft: &str, request: &Value) -> Result<()> {
    let solver = &request["solver"];
    let min_chars = solver["min_chars"]
        .as_u64()
        .context("missing min_chars in operation request")? as usize;
    let max_chars = solver["max_chars"]
        .as_u64()
        .context("missing max_chars in operation request")? as usize;
    ensure!(
        min_chars > 0 && min_chars <= max_chars && max_chars <= 10_000,
        "invalid answer length bounds in operation request"
    );
    let words: Vec<String> = solver["words"]
        .as_array()
        .context("missing required words in operation request")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .context("non-string challenge word")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !words.is_empty(),
        "empty required words in operation request"
    );
    if draft.trim().is_empty() {
        return Err(WinnerCommitRefusal("winner draft is empty").into());
    }
    let length = draft.encode_utf16().count();
    if !(min_chars..=max_chars).contains(&length) {
        return Err(WinnerCommitRefusal("winner draft violates UTF-16 length bounds").into());
    }
    if !has_required_words(draft, &words) {
        return Err(WinnerCommitRefusal("winner draft missing required challenge words").into());
    }
    if let Some(history) = solver["history"].as_array()
        && history
            .iter()
            .filter_map(Value::as_str)
            .any(|prior| prior == draft)
    {
        return Err(WinnerCommitRefusal("winner draft duplicates prior answer history").into());
    }
    if crate::protocol::AnswerIntent::new(&json!({"answer": draft})).is_err() {
        return Err(
            WinnerCommitRefusal("winner draft rejected by answer intent validation").into(),
        );
    }
    Ok(())
}

fn retry_cooldown_deadline(
    db: &Connection,
    config: &Config,
    work_key: &str,
    at: i64,
) -> Result<i64> {
    let schedule = config.schedule(LaneId::Answer);
    let attempts: u32 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE kind='answer' AND work_key=?1 COLLATE NOCASE",
        [work_key],
        |r| r.get(0),
    )?;
    let multiplier = 1_u64
        .checked_shl(attempts.saturating_sub(1))
        .unwrap_or(u64::MAX);
    let base = schedule
        .retry_seconds
        .saturating_mul(multiplier)
        .min(schedule.backoff_max_seconds.max(schedule.retry_seconds));
    let jitter = if schedule.jitter_seconds == 0 {
        0
    } else {
        let mut hash = Sha256::new();
        hash.update(config.network.address.as_bytes());
        hash.update(b":answer:answerloop-retry:");
        hash.update(work_key.as_bytes());
        hash.update(attempts.to_le_bytes());
        let bytes = hash.finalize();
        u64::from_le_bytes(bytes[..8].try_into().expect("sha256 prefix"))
            % (schedule.jitter_seconds + 1)
    };
    let delay = base.saturating_add(jitter).max(1).min(i64::MAX as u64) as i64;
    Ok(at.saturating_add(delay))
}

fn decode_verified_frozen_plan(plan_json: &str, plan_digest: &str) -> Result<FrozenPlan> {
    ensure!(
        sha256_hex(plan_json.as_bytes()) == plan_digest,
        "answerloop frozen plan digest mismatch"
    );
    serde_json::from_str::<FrozenPlan>(plan_json).context("answerloop run has invalid plan_json")
}

struct ActiveSelectCheck<'a> {
    invocation_id: &'a str,
    raw_rationale: Option<&'a str>,
    material_digest: Option<&'a str>,
    presentation_order: Option<&'a str>,
    incumbent_slot_id: Option<i64>,
    challenger_slot_id: Option<i64>,
    require_strict_upgrade: bool,
    recorded_decision: Option<SlotDecision>,
    recorded_reason: Option<&'a str>,
}

struct ExpectedSlotDirective {
    slot_index: u32,
    stage: Stage,
    round: u32,
    parent_slot_id: Option<i64>,
    incumbent_slot_id: Option<i64>,
    challenger_slot_id: Option<i64>,
    presentation_order: Option<PresentationOrder>,
}

fn verify_expected_slot_directive(
    plan: &FrozenPlan,
    preceding: &[ObservedSlot],
    slot: ExpectedSlotDirective,
) -> Result<()> {
    let ExpectedSlotDirective {
        slot_index,
        stage,
        round,
        parent_slot_id,
        incumbent_slot_id,
        challenger_slot_id,
        presentation_order,
    } = slot;
    match crate::answerloop::next_directive(plan, preceding, u64::MAX, i64::MIN) {
        crate::answerloop::LoopDirective::RunPitch {
            slot_index: expected_slot_index,
            ..
        } => {
            ensure!(
                stage == Stage::Pitch
                    && slot_index == expected_slot_index
                    && round == 0
                    && parent_slot_id.is_none()
                    && incumbent_slot_id.is_none()
                    && challenger_slot_id.is_none()
                    && presentation_order.is_none(),
                "pitch slot disagrees with deterministic policy"
            );
            Ok(())
        }
        crate::answerloop::LoopDirective::RunSharpen {
            slot_index: expected_slot_index,
            round: expected_round,
            parent_slot_id: expected_parent,
        } => {
            ensure!(
                stage == Stage::Sharpen
                    && slot_index == expected_slot_index
                    && round == expected_round
                    && parent_slot_id == Some(expected_parent)
                    && incumbent_slot_id == Some(expected_parent)
                    && challenger_slot_id.is_none()
                    && presentation_order.is_none(),
                "sharpen slot disagrees with deterministic policy"
            );
            Ok(())
        }
        crate::answerloop::LoopDirective::RunSelect {
            slot_index: expected_slot_index,
            round: expected_round,
            incumbent_slot_id: expected_incumbent,
            challenger_slot_id: expected_challenger,
            presentation_order: expected_order,
        } => {
            ensure!(
                stage == Stage::Select
                    && slot_index == expected_slot_index
                    && round == expected_round
                    && parent_slot_id.is_none()
                    && incumbent_slot_id == Some(expected_incumbent)
                    && challenger_slot_id == Some(expected_challenger)
                    && presentation_order == Some(expected_order),
                "select slot disagrees with deterministic comparison policy"
            );
            Ok(())
        }
        _ => bail!("answerloop slot is not authorized by preceding slots"),
    }
}

fn validate_active_select_slot(check: ActiveSelectCheck<'_>) -> Result<(bool, bool)> {
    ensure!(
        check.incumbent_slot_id.is_some()
            && check.challenger_slot_id.is_some()
            && check.incumbent_slot_id != check.challenger_slot_id,
        "completed captured select requires distinct incumbent and challenger slots"
    );
    let raw = check
        .raw_rationale
        .context("completed captured select requires structured select_rationale")?;
    if let Some(expected_digest) = check.material_digest {
        ensure!(
            sha256_hex(raw.as_bytes()) == expected_digest,
            "active select_rationale content digest mismatch"
        );
    }
    let order = check
        .presentation_order
        .and_then(PresentationOrder::parse)
        .context("completed captured select missing presentation_order")?;
    let decoded = crate::answerloop::decode_select_evidence_typed(raw)
        .context("completed captured select requires canonical select verdict JSON")?;
    ensure!(
        decoded.invocation_id.as_deref() == Some(check.invocation_id),
        "active select_rationale invocation_id disagrees with select slot"
    );
    let verdict = decoded.verdict;
    let (expected_decision, expected_reason) =
        order.resolve_verdict(verdict, check.require_strict_upgrade);
    let (incumbent_grade, challenger_grade) = match order {
        PresentationOrder::IncumbentFirst => (verdict.grade_a, verdict.grade_b),
        PresentationOrder::ChallengerFirst => (verdict.grade_b, verdict.grade_a),
    };
    let legacy_strict_equal_two_keep = check.require_strict_upgrade
        && incumbent_grade == 2
        && challenger_grade == 2
        && expected_decision == SlotDecision::PromoteChallenger
        && check.recorded_decision == Some(SlotDecision::KeepIncumbent)
        && check.recorded_reason == Some("incumbent_kept_no_grade_improvement");
    ensure!(
        (check.recorded_decision == Some(expected_decision)
            && check.recorded_reason == Some(expected_reason))
            || legacy_strict_equal_two_keep,
        "completed captured select decision/reason disagrees with select_rationale verdict"
    );
    let (incumbent_ok, challenger_ok) = match order {
        PresentationOrder::IncumbentFirst => (verdict.preserves_rules_a, verdict.preserves_rules_b),
        PresentationOrder::ChallengerFirst => {
            (verdict.preserves_rules_b, verdict.preserves_rules_a)
        }
    };
    Ok((!incumbent_ok, !challenger_ok))
}

struct CandidateSlotRow {
    stage_raw: String,
    exec_raw: String,
    outcome_raw: String,
    decision_raw: Option<String>,
    answer_digest: Option<String>,
    draft_text: Option<String>,
    draft_digest: Option<String>,
}

fn verify_active_candidate_slot_in(
    tx: &rusqlite::Transaction<'_>,
    operation_id: i64,
    slot_id: i64,
) -> Result<Stage> {
    let row = tx.query_row(
        "SELECT s.stage,s.execution,s.outcome,s.decision,s.answer_digest,
                m.content_text,m.content_digest
         FROM answerloop_slot s
         LEFT JOIN answerloop_material m
           ON m.id = s.output_material_id
          AND m.operation_id = s.operation_id
          AND m.role = 'draft_answer'
         WHERE s.id=?1 AND s.operation_id=?2",
        params![slot_id, operation_id],
        |r| {
            Ok(CandidateSlotRow {
                stage_raw: r.get(0)?,
                exec_raw: r.get(1)?,
                outcome_raw: r.get(2)?,
                decision_raw: r.get(3)?,
                answer_digest: r.get(4)?,
                draft_text: r.get(5)?,
                draft_digest: r.get(6)?,
            })
        },
    )?;
    let stage = Stage::parse(&row.stage_raw).context("invalid candidate stage")?;
    let digest = row
        .answer_digest
        .context("candidate slot missing answer_digest")?;
    let text = row
        .draft_text
        .context("candidate slot missing draft_answer text")?;
    let mat_digest = row
        .draft_digest
        .context("candidate slot missing draft_answer digest")?;
    ensure!(
        matches!(stage, Stage::Pitch | Stage::Sharpen)
            && row.exec_raw == "completed"
            && row.outcome_raw == "captured"
            && row.decision_raw.as_deref() == Some("candidate_valid")
            && digest == mat_digest
            && sha256_hex(text.as_bytes()) == digest,
        "select participant is not a verified captured candidate"
    );
    Ok(stage)
}

fn clear_pending_evidence_in(
    tx: &Connection,
    operation_id: i64,
    model_deadline: Option<i64>,
    evidence_json: Option<&str>,
    at: i64,
) -> Result<()> {
    let policy_raw: Option<String> = tx
        .query_row(
            "SELECT policy FROM operation_evidence WHERE operation_id=?1",
            [operation_id],
            |r| r.get(0),
        )
        .optional()?;
    let updated_policy = match policy_raw {
        Some(raw) => {
            let mut policy: Value = serde_json::from_str(&raw)?;
            if let Some(obj) = policy.as_object_mut() {
                obj.remove("pending_execution_deadline");
            }
            Some(serde_json::to_string(&policy)?)
        }
        None => None,
    };
    match (model_deadline, updated_policy) {
        (Some(deadline), Some(policy)) => {
            tx.execute(
                "UPDATE operation_evidence SET model_deadline=?2,evidence=?3,observed_at=?4,policy=?5
                 WHERE operation_id=?1",
                params![operation_id, deadline, evidence_json, at, policy],
            )?;
        }
        (None, Some(policy)) => {
            tx.execute(
                "UPDATE operation_evidence SET evidence=?2,observed_at=?3,policy=?4
                 WHERE operation_id=?1",
                params![operation_id, evidence_json, at, policy],
            )?;
        }
        _ => {}
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveAnswerLoopSummary {
    pub operation_id: i64,
    pub epoch: Option<u64>,
    pub run_deadline_at: Option<i64>,
}

impl Store {
    pub(crate) fn active_answerloop_operation_summary(
        &self,
    ) -> Result<Option<ActiveAnswerLoopSummary>> {
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        Ok(self
            .db
            .query_row(
                &format!(
                    "SELECT o.id,
                            COALESCE(r.epoch, {strict_epoch}),
                            r.run_deadline_at
                     FROM operations o
                     LEFT JOIN answerloop_run r ON r.operation_id = o.id
                     WHERE o.state = 'loop_active'
                     ORDER BY o.id DESC
                     LIMIT 1"
                ),
                [],
                |row| {
                    let id: i64 = row.get(0)?;
                    let epoch: Option<i64> = row.get(1)?;
                    let deadline: Option<i64> = row.get(2)?;
                    Ok(ActiveAnswerLoopSummary {
                        operation_id: id,
                        epoch: epoch.and_then(|e| u64::try_from(e).ok()),
                        run_deadline_at: deadline,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn is_answerloop_operation_in(db: &Connection, operation_id: i64) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM answerloop_run WHERE operation_id=?1)",
            [operation_id],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn answerloop_run_active_in(
        db: &Connection,
        config: &Config,
        operation_id: i64,
    ) -> Result<bool> {
        if config.effective_answer_loop().is_none() {
            return Ok(false);
        }
        let expected_producer = config.producer_revision(LaneId::Answer)?;
        let row: Option<(String, Option<i64>, String)> = db
            .query_row(
                "SELECT status,retired_at,producer_revision FROM answerloop_run WHERE operation_id=?1",
                [operation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.is_some_and(|(status, retired_at, producer_revision)| {
            status == "active" && retired_at.is_none() && producer_revision == expected_producer
        }))
    }

    pub(crate) fn payload_reuse_lineage_in(
        db: &Connection,
        operation_id: i64,
    ) -> Result<PayloadReuseLineage> {
        if !Self::has_table_in(db, "operation_links")? {
            let exists: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1)",
                [operation_id],
                |row| row.get(0),
            )?;
            return Ok(PayloadReuseLineage {
                root_id: operation_id,
                depth: 0,
                complete: exists,
                cycle: false,
            });
        }
        let (root_id, depth, cycle, missing_parent, has_parent): (i64, u8, bool, bool, bool) = db
            .query_row(
                "WITH RECURSIVE chain(id, depth, path, cycle, missing_parent) AS (
                    SELECT ?1, 0, ',' || CAST(?1 AS TEXT) || ',', 0,
                           CASE WHEN EXISTS(SELECT 1 FROM operations WHERE id=?1) THEN 0 ELSE 1 END
                    UNION ALL
                    SELECT
                        l.retry_of,
                        c.depth + 1,
                        c.path || CAST(l.retry_of AS TEXT) || ',',
                        CASE WHEN instr(c.path, ',' || CAST(l.retry_of AS TEXT) || ',') > 0 THEN 1 ELSE 0 END,
                        CASE WHEN EXISTS(SELECT 1 FROM operations WHERE id=l.retry_of) THEN 0 ELSE 1 END
                    FROM chain c
                    JOIN operation_links l ON l.operation_id = c.id AND l.payload_reused = 1
                    WHERE c.depth < 64 AND c.cycle = 0 AND c.missing_parent = 0
                 )
                 SELECT
                     id,
                     depth,
                     cycle,
                     missing_parent,
                     EXISTS(SELECT 1 FROM operation_links WHERE operation_id=chain.id AND payload_reused=1)
                 FROM chain
                 ORDER BY depth DESC
                 LIMIT 1",
                [operation_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
        Ok(PayloadReuseLineage {
            root_id,
            depth,
            complete: !cycle && !missing_parent && !has_parent,
            cycle,
        })
    }

    pub(crate) fn reuse_child_depth_in(db: &Connection, parent_id: i64) -> Result<Option<u8>> {
        let lineage = Self::payload_reuse_lineage_in(db, parent_id)?;
        Ok(crate::decision::reconciliation::child_depth(
            lineage.depth,
            lineage.complete,
            lineage.cycle,
        ))
    }

    pub(crate) fn payload_origin_operation_id_in(
        db: &Connection,
        operation_id: i64,
    ) -> Result<i64> {
        let lineage = Self::payload_reuse_lineage_in(db, operation_id)?;
        ensure!(
            lineage.complete && !lineage.cycle,
            "payload_reused retry chain is incomplete, cyclic, or exceeded depth limit"
        );
        Ok(lineage.root_id)
    }

    pub(crate) fn payload_origin_operation_id(&self, operation_id: i64) -> Result<i64> {
        Self::payload_origin_operation_id_in(&self.db, operation_id)
    }

    pub(crate) fn answerloop_origin_root_in(
        db: &Connection,
        operation_id: i64,
    ) -> Result<Option<i64>> {
        let root_id = Self::payload_origin_operation_id_in(db, operation_id)?;
        let is_loop = Self::is_answerloop_operation_in(db, root_id)?;
        Ok(is_loop.then_some(root_id))
    }

    /// Follow `operation_links` (`payload_reused = 1` ONLY) back to the root
    /// origin operation and verify AnswerLoop origin eligibility & proof.
    /// Pure native origins (no `answerloop_run` row at root) always return `Ok(true)`.
    /// Truncated/cyclic chains fail closed with `Ok(false)`.
    pub(crate) fn verify_answerloop_origin_in(
        db: &Connection,
        config: &Config,
        operation_id: i64,
        expected_payload: Option<&Value>,
    ) -> Result<bool> {
        let Ok(root_opt) = Self::answerloop_origin_root_in(db, operation_id) else {
            return Ok(false);
        };
        let Some(root_id) = root_opt else {
            // Pure native origin.
            return Ok(true);
        };
        struct RunOriginRow {
            database_id: String,
            work_key: String,
            producer_revision: String,
            plan_digest: String,
            status: String,
            winner_slot_id: Option<i64>,
            winner_proof_digest: Option<String>,
            retired_at: Option<i64>,
        }
        let run: Option<RunOriginRow> = db
            .query_row(
                "SELECT database_id,work_key,producer_revision,plan_digest,status,
                        winner_slot_id,winner_proof_digest,retired_at
                 FROM answerloop_run WHERE operation_id=?1",
                [root_id],
                |r| {
                    Ok(RunOriginRow {
                        database_id: r.get(0)?,
                        work_key: r.get(1)?,
                        producer_revision: r.get(2)?,
                        plan_digest: r.get(3)?,
                        status: r.get(4)?,
                        winner_slot_id: r.get(5)?,
                        winner_proof_digest: r.get(6)?,
                        retired_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        let Some(RunOriginRow {
            database_id,
            work_key,
            producer_revision,
            plan_digest,
            status,
            winner_slot_id,
            winner_proof_digest,
            retired_at,
        }) = run
        else {
            return Ok(false);
        };
        if config.effective_answer_loop().is_none() {
            return Ok(false);
        }
        if retired_at.is_some() || status != "completed_winner" {
            return Ok(false);
        }
        let (Some(winner_slot_id), Some(stored_proof)) = (winner_slot_id, winner_proof_digest)
        else {
            return Ok(false);
        };
        if producer_revision != config.producer_revision(LaneId::Answer)? {
            return Ok(false);
        }
        let op_row: Option<(String, Option<String>)> = db
            .query_row(
                "SELECT work_key, payload FROM operations WHERE id=?1",
                [operation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((op_work_key, Some(raw_payload_text))) = op_row else {
            return Ok(false);
        };
        if op_work_key != work_key {
            return Ok(false);
        }
        if let Some(expected) = expected_payload {
            let Ok(parsed) = serde_json::from_str::<Value>(&raw_payload_text) else {
                return Ok(false);
            };
            if &parsed != expected {
                return Ok(false);
            }
        }
        let expected_proof = compute_winner_proof(
            &database_id,
            root_id,
            &work_key,
            winner_slot_id,
            &raw_payload_text,
            &plan_digest,
        );
        Ok(stored_proof == expected_proof)
    }

    pub(crate) fn can_reuse_answer_payload(
        &self,
        config: &Config,
        original_id: i64,
    ) -> Result<bool> {
        self.continuity()?;
        if Self::reuse_child_depth_in(&self.db, original_id)?.is_none() {
            return Ok(false);
        }
        Self::verify_answerloop_origin_in(&self.db, config, original_id, None)
    }

    #[cfg(test)]
    pub(crate) fn begin_answerloop_preparation(
        &mut self,
        config: &Config,
        account: &AccountAdmissionGuard,
        lane_guard: &LaneAdmissionGuard,
        stamp: &AdmissionStampSnapshot,
        draft: AnswerLoopRunDraft<'_>,
    ) -> Result<Option<(Operation, OperationBinding)>> {
        let horizon = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        self.begin_answerloop_preparation_with_deadlines(
            LaneAdmissionContext {
                config,
                account,
                lane_guard,
                stamp,
            },
            draft,
            horizon,
            horizon,
        )
    }

    pub(crate) fn begin_answerloop_preparation_with_deadlines(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        draft: AnswerLoopRunDraft<'_>,
        permit_admit_before: std::time::Instant,
        observation_admit_before: std::time::Instant,
    ) -> Result<Option<(Operation, OperationBinding)>> {
        let LaneAdmissionContext {
            config,
            account,
            lane_guard,
            stamp,
        } = admission;
        self.continuity()?;
        ensure!(
            lane_guard.lane_id() == LaneId::Answer,
            "answerloop preparation requires answer lane guard"
        );
        let Some(eff) = config.effective_answer_loop() else {
            return Ok(None);
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let enter_now = std::time::Instant::now();
        if enter_now >= permit_admit_before || enter_now >= observation_admit_before {
            return Ok(None);
        }
        if !Self::validate_admission_in(&tx, config, account, lane_guard, stamp, None)? {
            return Ok(None);
        }
        let at = now();
        if !Self::model_retry_admission_in(
            &tx,
            LaneId::Answer,
            draft.work_key,
            config,
            at,
            ExcludedReservation::None,
            draft.policy,
        )?
        .retry_eligible
        {
            return Ok(None);
        }
        let occupied: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE kind='answer' AND state IN
             ('loop_active','generating','generated','prepared','retry'))",
            [],
            |r| r.get(0),
        )?;
        if occupied {
            return Ok(None);
        }
        let control = Self::control_in(&tx)?;
        if control.paused || control.generation != stamp.account_generation {
            return Ok(None);
        }
        let revision = config.lane_revision(LaneId::Answer)?;
        let producer_revision = config.producer_revision(LaneId::Answer)?;
        let database_id: String = tx.query_row(
            "SELECT database_id FROM authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let cleaned_request = sanitized_loop_request(draft.request);
        let id = Self::begin_linked_in(
            &tx,
            LaneId::Answer,
            draft.work_key,
            ("loop_active", &cleaned_request),
            control,
            &revision,
            draft.retry,
        )?;
        let run_deadline_at =
            at.saturating_add(eff.run_timeout_seconds.min(i64::MAX as u64) as i64);
        let plan = FrozenPlan {
            database_id: database_id.clone(),
            operation_id: id,
            work_key: draft.work_key.to_owned(),
            pitch_count: eff.pitch_count,
            max_sharpen_rounds: eff.max_sharpen_rounds,
            max_calls_per_run: eff.max_calls_per_run,
            slot_timeout_seconds: eff.slot_timeout_seconds,
            run_deadline_at,
            material_retention_days: eff.material_retention_days,
        };
        let plan_json = serde_json::to_string(&plan)?;
        let plan_digest = sha256_hex(plan_json.as_bytes());
        let rubric_digest = sha256_hex(draft.rubric.as_bytes());
        let mut policy = draft.policy.clone();
        policy["producer_revision"] = json!(producer_revision);
        policy["producer_kind"] = json!("answerloop");
        policy["answerloop_plan_digest"] = json!(plan_digest);
        tx.execute(
            "INSERT INTO operation_evidence(operation_id,policy,model_deadline,observed_at)
             VALUES (?1,?2,?3,?4)",
            params![id, serde_json::to_string(&policy)?, run_deadline_at, at],
        )?;
        tx.execute(
            "INSERT INTO answerloop_run(
                operation_id,database_id,work_key,epoch,producer_revision,plan_json,plan_digest,
                rubric_digest,run_deadline_at,status,created_at,updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'active',?10,?10)",
            params![
                id,
                database_id,
                draft.work_key,
                i64::try_from(draft.epoch).context("answerloop epoch overflows i64")?,
                producer_revision,
                plan_json,
                plan_digest,
                rubric_digest,
                run_deadline_at,
                at
            ],
        )?;
        let expires_at = at.saturating_add(i64::from(eff.material_retention_days) * 86_400);
        for (role, content) in [
            ("frozen_request", draft.frozen_request_json),
            ("guidance_core", draft.core_guidance),
            ("guidance_user", draft.user_guidance),
            ("guidance_sharpen", draft.sharpen_guidance),
            ("guidance_select", draft.select_guidance),
            ("rubric", draft.rubric),
        ] {
            insert_material_in(&tx, id, role, content, at, expires_at)?;
        }
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        let commit_now = std::time::Instant::now();
        if commit_now >= permit_admit_before
            || commit_now >= observation_admit_before
            || crate::lifecycle::update_drain_active(&config.state_dir)
        {
            return Ok(None);
        }
        tx.commit()?;
        let op = self
            .operation(id)?
            .context("created answerloop operation disappeared")?;
        let binding = OperationBinding {
            database_id,
            operation_id: op.id,
            lane_id: LaneId::Answer,
            binding_revision: op.binding_revision,
        };
        Ok(Some((op, binding)))
    }

    #[cfg(test)]
    pub(crate) fn reserve_answerloop_slot(
        &mut self,
        config: &Config,
        account: &AccountAdmissionGuard,
        lane_guard: &LaneAdmissionGuard,
        stamp: &AdmissionStampSnapshot,
        binding: &OperationBinding,
        reservation: AnswerLoopSlotReservation<'_>,
    ) -> Result<Option<i64>> {
        self.reserve_answerloop_slot_before(
            LaneAdmissionContext {
                config,
                account,
                lane_guard,
                stamp,
            },
            binding,
            std::time::Instant::now() + std::time::Duration::from_secs(3600),
            reservation,
        )
    }

    pub(crate) fn reserve_answerloop_slot_before(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        binding: &OperationBinding,
        observation_admit_before: std::time::Instant,
        reservation: AnswerLoopSlotReservation<'_>,
    ) -> Result<Option<i64>> {
        let LaneAdmissionContext {
            config,
            account,
            lane_guard,
            stamp,
        } = admission;
        self.continuity()?;
        ensure!(
            lane_guard.lane_id() == LaneId::Answer && binding.lane_id == LaneId::Answer,
            "answerloop slot reservation requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::validate_admission_in(&tx, config, account, lane_guard, stamp, Some(binding))? {
            return Ok(None);
        }
        let at = now();
        let (state, key, policy_raw): (String, String, String) = tx.query_row(
            "SELECT o.state,o.work_key,e.policy FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if state != "loop_active" {
            return Ok(None);
        }
        let (status, retired_at, run_deadline_at, plan_json, plan_digest): (
            String,
            Option<i64>,
            i64,
            String,
            String,
        ) = tx.query_row(
            "SELECT status,retired_at,run_deadline_at,plan_json,plan_digest FROM answerloop_run WHERE operation_id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        if status != "active" || retired_at.is_some() || at >= run_deadline_at {
            return Ok(None);
        }
        let plan = decode_verified_frozen_plan(&plan_json, &plan_digest)?;
        let (in_flight, unknown_slots, used_calls): (i64, i64, i64) = tx.query_row(
            "SELECT
                COALESCE(SUM(execution='reserved'),0),
                COALESCE(SUM(execution='unknown'),0),
                COALESCE(SUM(execution IN ('completed','unknown')
                    OR (execution='reserved' AND launch_at IS NOT NULL)),0)
             FROM answerloop_slot WHERE operation_id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if in_flight > 0 || unknown_slots > 0 || used_calls >= i64::from(plan.max_calls_per_run) {
            return Ok(None);
        }
        let policy: Value = serde_json::from_str(&policy_raw)?;
        if !Self::model_retry_admission_in(
            &tx,
            LaneId::Answer,
            &key,
            config,
            at,
            ExcludedReservation::AnswerLoopRun(binding.operation_id),
            &policy,
        )?
        .retry_eligible
        {
            return Ok(None);
        }
        let prior_slots = Self::answerloop_slots_in(&tx, binding.operation_id)?;
        verify_expected_slot_directive(
            &plan,
            &prior_slots,
            ExpectedSlotDirective {
                slot_index: reservation.slot_index,
                stage: reservation.stage,
                round: reservation.round,
                parent_slot_id: reservation.parent_slot_id,
                incumbent_slot_id: reservation.incumbent_slot_id,
                challenger_slot_id: reservation.challenger_slot_id,
                presentation_order: reservation.presentation_order,
            },
        )?;
        tx.execute(
            "INSERT INTO answerloop_slot(
                operation_id,slot_index,stage,round,parent_slot_id,incumbent_slot_id,
                challenger_slot_id,presentation_order,requested_route_json,invocation_id,
                execution,outcome,input_material_id,created_at,updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'reserved','pending',NULL,?11,?11)",
            params![
                binding.operation_id,
                i64::from(reservation.slot_index),
                reservation.stage.as_str(),
                i64::from(reservation.round),
                reservation.parent_slot_id,
                reservation.incumbent_slot_id,
                reservation.challenger_slot_id,
                reservation
                    .presentation_order
                    .map(PresentationOrder::as_str),
                reservation.requested_route_json,
                reservation.invocation_id,
                at
            ],
        )?;

        let slot_id = tx.last_insert_rowid();
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        if std::time::Instant::now() >= observation_admit_before {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(slot_id))
    }

    /// Record preflight completion (`awaiting_admission`) for a reserved AnswerLoop
    /// slot so `status` and `health` distinguish pending launch admission from active
    /// inference without a schema change.
    pub(crate) fn capture_answerloop_slot_pending(
        &mut self,
        binding: &OperationBinding,
        slot_id: i64,
        pending_deadline_unix: i64,
    ) -> Result<bool> {
        self.continuity()?;
        ensure!(
            binding.lane_id == LaneId::Answer,
            "answerloop pending capture requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::validate_operation_binding_in(&tx, binding)? {
            return Ok(false);
        }
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT o.state,e.policy FROM operations o
                 JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
                [binding.operation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((state, policy_raw)) = row else {
            return Ok(false);
        };
        if state != "loop_active" {
            return Ok(false);
        }
        let slot_row: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT execution,launch_at FROM answerloop_slot WHERE id=?1 AND operation_id=?2",
                params![slot_id, binding.operation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if !matches!(slot_row, Some((ref exec, None)) if exec == "reserved") {
            return Ok(false);
        }
        let mut policy: Value = serde_json::from_str(&policy_raw)?;
        policy["pending_execution_deadline"] = json!(pending_deadline_unix);
        let evidence = json!({
            "stage": "model_preflight",
            "execution": "not_started",
            "state": "awaiting_admission",
            "slot_id": slot_id,
        });
        tx.execute(
            "UPDATE operation_evidence SET evidence=?2,observed_at=?3,policy=?4 WHERE operation_id=?1",
            params![
                binding.operation_id,
                serde_json::to_string(&evidence)?,
                now(),
                serde_json::to_string(&policy)?,
            ],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(true)
    }

    #[cfg(test)]
    pub(crate) fn admit_answerloop_slot_launch(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        binding: &OperationBinding,
        slot_id: i64,
        slot_deadline_at: i64,
    ) -> Result<bool> {
        self.admit_answerloop_slot_launch_before(
            admission,
            binding,
            slot_id,
            slot_deadline_at,
            std::time::Instant::now() + std::time::Duration::from_secs(3600),
        )
    }

    /// Guard-held launch admission mirroring `Store::admit_model_launch`.
    /// Callers MUST keep `account` and `lane_guard` held across this commit AND
    /// synchronous child process spawn.
    pub(crate) fn admit_answerloop_slot_launch_before(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        binding: &OperationBinding,
        slot_id: i64,
        slot_deadline_at: i64,
        observation_admit_before: std::time::Instant,
    ) -> Result<bool> {
        let LaneAdmissionContext {
            config,
            account,
            lane_guard,
            stamp,
        } = admission;
        self.continuity()?;
        ensure!(
            lane_guard.lane_id() == LaneId::Answer && binding.lane_id == LaneId::Answer,
            "answerloop launch admission requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::validate_admission_in(&tx, config, account, lane_guard, stamp, Some(binding))? {
            return Ok(false);
        }
        let at = now();
        let (state, key, policy_raw): (String, String, String) = tx.query_row(
            "SELECT o.state,o.work_key,e.policy FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if state != "loop_active" {
            return Ok(false);
        }
        let (status, retired_at, run_deadline_at, plan_json, plan_digest): (
            String,
            Option<i64>,
            i64,
            String,
            String,
        ) = tx.query_row(
            "SELECT status,retired_at,run_deadline_at,plan_json,plan_digest FROM answerloop_run WHERE operation_id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        if status != "active"
            || retired_at.is_some()
            || at >= run_deadline_at
            || slot_deadline_at <= at
        {
            return Ok(false);
        }
        let plan = decode_verified_frozen_plan(&plan_json, &plan_digest)?;
        let (unknown_slots, used_calls): (i64, i64) = tx.query_row(
            "SELECT
                COALESCE(SUM(execution='unknown'),0),
                COALESCE(SUM(execution IN ('completed','unknown')
                    OR (execution='reserved' AND launch_at IS NOT NULL)),0)
             FROM answerloop_slot WHERE operation_id=?1 AND id!=?2",
            params![binding.operation_id, slot_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if unknown_slots > 0 || used_calls >= i64::from(plan.max_calls_per_run) {
            return Ok(false);
        }
        let (execution, launch_at): (String, Option<i64>) = tx.query_row(
            "SELECT execution,launch_at FROM answerloop_slot WHERE id=?1 AND operation_id=?2",
            params![slot_id, binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if execution != "reserved" || launch_at.is_some() {
            return Ok(false);
        }
        let policy: Value = serde_json::from_str(&policy_raw)?;
        if !Self::model_retry_admission_in(
            &tx,
            LaneId::Answer,
            &key,
            config,
            at,
            ExcludedReservation::AnswerLoopSlot(slot_id),
            &policy,
        )?
        .retry_eligible
        {
            return Ok(false);
        }
        let effective_deadline = run_deadline_at.min(slot_deadline_at);
        let updated = tx.execute(
            "UPDATE answerloop_slot SET launch_at=?2,updated_at=?2
             WHERE id=?1 AND operation_id=?3 AND execution='reserved' AND launch_at IS NULL",
            params![slot_id, at, binding.operation_id],
        )?;
        if updated != 1 {
            return Ok(false);
        }
        clear_pending_evidence_in(
            &tx,
            binding.operation_id,
            Some(effective_deadline),
            Some("{\"stage\":\"model\",\"execution\":\"launch_admitted\"}"),
            at,
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        if std::time::Instant::now() >= observation_admit_before {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn finish_answerloop_slot(
        &mut self,
        config: &Config,
        binding: &OperationBinding,
        outcome: AnswerLoopSlotOutcome<'_>,
    ) -> Result<()> {
        self.continuity()?;
        ensure!(
            binding.lane_id == LaneId::Answer,
            "answerloop slot finish requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            Self::validate_operation_binding_in(&tx, binding)?,
            "answerloop operation binding changed"
        );
        struct ReservedSlotRow {
            stage_raw: String,
            execution_raw: String,
            launch_at: Option<i64>,
            incumbent_slot_id: Option<i64>,
            challenger_slot_id: Option<i64>,
            presentation_order: Option<String>,
            invocation_id: String,
        }
        let ReservedSlotRow {
            stage_raw,
            execution_raw,
            launch_at,
            incumbent_slot_id: select_incumbent_slot_id,
            challenger_slot_id,
            presentation_order,
            invocation_id: slot_invocation_id,
        } = tx.query_row(
            "SELECT stage,execution,launch_at,incumbent_slot_id,challenger_slot_id,presentation_order,invocation_id
             FROM answerloop_slot
             WHERE id=?1 AND operation_id=?2",
            params![outcome.slot_id, binding.operation_id],
            |r| {
                Ok(ReservedSlotRow {
                    stage_raw: r.get(0)?,
                    execution_raw: r.get(1)?,
                    launch_at: r.get(2)?,
                    incumbent_slot_id: r.get(3)?,
                    challenger_slot_id: r.get(4)?,
                    presentation_order: r.get(5)?,
                    invocation_id: r.get(6)?,
                })
            },
        )?;
        ensure!(
            execution_raw == "reserved",
            "answerloop slot already finalized"
        );
        ensure!(
            outcome.execution != SlotExecution::Reserved && outcome.outcome != SlotOutcome::Pending,
            "answerloop slot finish requires terminal execution and outcome"
        );
        ensure!(
            match outcome.execution {
                SlotExecution::NotStarted => outcome.outcome == SlotOutcome::NotStarted,
                SlotExecution::Unknown => outcome.outcome == SlotOutcome::Unknown,
                SlotExecution::Completed => {
                    matches!(
                        outcome.outcome,
                        SlotOutcome::Captured | SlotOutcome::Invalid
                    )
                }
                SlotExecution::Reserved => false,
            },
            "answerloop slot execution and outcome mismatch"
        );
        ensure!(
            launch_at.is_some() || outcome.execution == SlotExecution::NotStarted,
            "unlaunched answerloop slot can only finalize as not_started"
        );
        ensure!(
            launch_at.is_none() || outcome.execution != SlotExecution::NotStarted,
            "launched answerloop slot cannot finalize as not_started"
        );
        let stage = Stage::parse(&stage_raw).context("invalid answerloop stage")?;
        match stage {
            Stage::Select => {
                ensure!(
                    outcome.draft_answer.is_none(),
                    "select slot cannot carry draft_answer"
                );
                if outcome.execution == SlotExecution::Completed
                    && outcome.outcome == SlotOutcome::Captured
                {
                    ensure!(
                        matches!(
                            outcome.decision,
                            Some(SlotDecision::KeepIncumbent | SlotDecision::PromoteChallenger)
                        ) || (outcome.decision == Some(SlotDecision::NoDecision)
                            && outcome.reason_code
                                == crate::answerloop::INCUMBENT_DISQUALIFIED_REASON),
                        "completed captured select requires keep_incumbent, promote_challenger, or incumbent_disqualified no_decision"
                    );
                    let inc_id = select_incumbent_slot_id
                        .context("completed captured select missing incumbent_slot_id")?;
                    let chal_id = challenger_slot_id
                        .context("completed captured select missing challenger_slot_id")?;
                    // Re-verify the entire active slot chain including this reserved Select's
                    // deterministic comparison participants, round, and presentation order.
                    let _ = Self::answerloop_slots_in(&tx, binding.operation_id)?;
                    verify_active_candidate_slot_in(&tx, binding.operation_id, inc_id)?;
                    let chal_stage =
                        verify_active_candidate_slot_in(&tx, binding.operation_id, chal_id)?;
                    validate_active_select_slot(ActiveSelectCheck {
                        invocation_id: &slot_invocation_id,
                        raw_rationale: outcome.select_rationale,
                        material_digest: None,
                        presentation_order: presentation_order.as_deref(),
                        incumbent_slot_id: select_incumbent_slot_id,
                        challenger_slot_id,
                        require_strict_upgrade: chal_stage == Stage::Sharpen,
                        recorded_decision: outcome.decision,
                        recorded_reason: Some(outcome.reason_code),
                    })?;
                }
                if outcome.decision == Some(SlotDecision::PromoteChallenger) {
                    ensure!(
                        challenger_slot_id.is_some()
                            && outcome.execution == SlotExecution::Completed
                            && outcome.outcome == SlotOutcome::Captured,
                        "promote_challenger requires completed captured select with challenger"
                    );
                }
                if outcome.execution == SlotExecution::NotStarted
                    || (outcome.execution == SlotExecution::Completed
                        && outcome.outcome == SlotOutcome::Invalid)
                {
                    ensure!(
                        outcome.decision == Some(SlotDecision::KeepIncumbent),
                        "non-promoting select failure must record keep_incumbent"
                    );
                }
            }
            Stage::Pitch | Stage::Sharpen => {
                ensure!(
                    outcome.select_rationale.is_none(),
                    "pitch/sharpen slot cannot carry select_rationale"
                );
                if outcome.decision == Some(SlotDecision::CandidateValid) {
                    ensure!(
                        outcome.draft_answer.is_some()
                            && outcome.execution == SlotExecution::Completed
                            && outcome.outcome == SlotOutcome::Captured,
                        "candidate_valid requires completed captured draft_answer"
                    );
                }
            }
        }
        let (retired_at, run_deadline_at, incumbent_slot_id, plan_json, plan_digest): (
            Option<i64>,
            i64,
            Option<i64>,
            String,
            String,
        ) = tx.query_row(
            "SELECT retired_at,run_deadline_at,incumbent_slot_id,plan_json,plan_digest
             FROM answerloop_run WHERE operation_id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let plan = decode_verified_frozen_plan(&plan_json, &plan_digest)?;
        let retention_days = plan.material_retention_days.max(1);
        let at = now();
        let expires_at = at.saturating_add(i64::from(retention_days) * 86_400);

        let mut decision = outcome.decision;
        let mut reason_code = outcome.reason_code;
        let mut answer_digest = outcome.draft_answer.map(|s| sha256_hex(s.as_bytes()));

        // Skip wasted Select when a subsequent Pitch or Sharpen duplicates the current
        // incumbent verbatim OR reproduces any answer digest previously vetoed for
        // rule violations in this run.
        if matches!(stage, Stage::Pitch | Stage::Sharpen)
            && outcome.execution == SlotExecution::Completed
            && outcome.outcome == SlotOutcome::Captured
            && decision == Some(SlotDecision::CandidateValid)
            && let Some(draft_digest) = answer_digest.as_deref()
        {
            let prior_slots = Self::answerloop_slots_in(&tx, binding.operation_id)?;
            let inc_digest: Option<String> = if let Some(inc_id) = incumbent_slot_id {
                tx.query_row(
                    "SELECT answer_digest FROM answerloop_slot WHERE id=?1 AND operation_id=?2",
                    params![inc_id, binding.operation_id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten()
            } else {
                None
            };
            if let Some(rejection) = crate::answerloop::candidate_rejection_reason(
                stage,
                draft_digest,
                inc_digest.as_deref(),
                &prior_slots,
            ) {
                decision = Some(SlotDecision::CandidateInvalid);
                reason_code = rejection;
            }
        }

        let output_material_id = if let Some(draft) = outcome.draft_answer {
            Some(insert_material_in(
                &tx,
                binding.operation_id,
                "draft_answer",
                draft,
                at,
                expires_at,
            )?)
        } else if let Some(rationale) = outcome.select_rationale {
            answer_digest = None;
            Some(insert_material_in(
                &tx,
                binding.operation_id,
                "select_rationale",
                rationale,
                at,
                expires_at,
            )?)
        } else {
            None
        };

        tx.execute(
            "UPDATE answerloop_slot SET
                observed_route_json=?3,completed_at=?4,execution=?5,outcome=?6,
                decision=?7,reason_code=?8,answer_digest=?9,output_material_id=?10,updated_at=?4
             WHERE id=?1 AND operation_id=?2 AND execution='reserved'",
            params![
                outcome.slot_id,
                binding.operation_id,
                outcome.observed_route_json,
                at,
                outcome.execution.as_str(),
                outcome.outcome.as_str(),
                decision.map(SlotDecision::as_str),
                reason_code,
                answer_digest,
                output_material_id
            ],
        )?;

        // Restore inter-slot deadline to run_deadline_at and clear any pending
        // preflight evidence so an expired slot deadline never triggers spurious
        // model_work_overdue or stale awaiting_admission between slots.
        clear_pending_evidence_in(&tx, binding.operation_id, Some(run_deadline_at), None, at)?;

        if retired_at.is_some() {
            // Late completion after hot-reload retirement: close the operation cleanly.
            let has_unknown: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM answerloop_slot WHERE operation_id=?1 AND execution='unknown')",
                [binding.operation_id],
                |r| r.get(0),
            )?;
            let next_state = if has_unknown {
                "model_unknown"
            } else {
                "discarded"
            };
            let next_at = retry_cooldown_deadline(&tx, config, &plan.work_key, at)?;
            tx.execute(
                "UPDATE answerloop_run SET status='retired',stop_reason=COALESCE(stop_reason,'retired'),updated_at=?2
                 WHERE operation_id=?1",
                params![binding.operation_id, at],
            )?;
            tx.execute(
                "UPDATE operations SET state=?2,payload=NULL,next_at=?3,updated_at=?4
                 WHERE id=?1 AND state='loop_active'",
                params![binding.operation_id, next_state, next_at, at],
            )?;
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'answerloop_retired_closed','answer',?2)",
                params![at, binding.operation_id],
            )?;
            Self::capture_and_trim_transition_events(&tx)?;
        } else if outcome.execution == SlotExecution::Completed
            && outcome.outcome == SlotOutcome::Captured
        {
            let slots_after = Self::answerloop_slots_in(&tx, binding.operation_id)?;
            let derived_incumbent = derive_incumbent(&slots_after);
            if derived_incumbent != incumbent_slot_id {
                tx.execute(
                    "UPDATE answerloop_run SET incumbent_slot_id=?2,updated_at=?3
                     WHERE operation_id=?1 AND status='active' AND retired_at IS NULL",
                    params![binding.operation_id, derived_incumbent, at],
                )?;
            }
        }

        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(())
    }

    /// Single atomic transition making the verified winning draft dispatchable
    /// (`loop_active -> generated`) with exact payload bytes and `winner_proof_digest`.
    pub(crate) fn commit_answerloop_winner(
        &mut self,
        config: &Config,
        binding: &OperationBinding,
        winner_slot_id: i64,
        stop_reason: StopReason,
        sanitized_result: &Value,
    ) -> Result<Operation> {
        self.continuity()?;
        ensure!(
            binding.lane_id == LaneId::Answer,
            "answerloop winner commit requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            Self::validate_operation_binding_in(&tx, binding)?,
            "answerloop winner binding changed"
        );
        ensure!(
            Self::answerloop_run_active_in(&tx, config, binding.operation_id)?,
            "answerloop configuration is no longer active for winner commit"
        );
        let (state, work_key, request_raw, generation, payload, job_id, txid): (
            String,
            String,
            String,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = tx.query_row(
            "SELECT state,work_key,request,generation,payload,job_id,txid
             FROM operations WHERE id=?1",
            [binding.operation_id],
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
        )?;
        let control = Self::control_in(&tx)?;
        ensure!(
            state == "loop_active"
                && payload.is_none()
                && job_id.is_none()
                && txid.is_none()
                && generation == control.generation,
            "answerloop operation is not eligible for winner commit"
        );
        let (database_id, run_work_key, plan_digest, run_status, incumbent_slot_id, retired_at): (
            String,
            String,
            String,
            String,
            Option<i64>,
            Option<i64>,
        ) = tx.query_row(
            "SELECT database_id,work_key,plan_digest,status,incumbent_slot_id,retired_at
             FROM answerloop_run WHERE operation_id=?1",
            [binding.operation_id],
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
        )?;
        ensure!(
            run_status == "active"
                && retired_at.is_none()
                && run_work_key == work_key
                && incumbent_slot_id == Some(winner_slot_id),
            "answerloop run state rejects winner commit"
        );
        let reserved_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM answerloop_slot WHERE operation_id=?1 AND execution='reserved'",
            [binding.operation_id],
            |r| r.get(0),
        )?;
        ensure!(
            reserved_count == 0,
            "cannot commit winner while slot is reserved"
        );

        let slots = Self::answerloop_slots_in(&tx, binding.operation_id)?;
        ensure!(
            derive_incumbent(&slots) == Some(winner_slot_id),
            "derived incumbent disagrees with winner_slot_id"
        );

        let (slot_exec, slot_outcome, slot_decision, answer_digest, output_material_id): (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<i64>,
        ) = tx.query_row(
            "SELECT execution,outcome,decision,answer_digest,output_material_id
             FROM answerloop_slot WHERE id=?1 AND operation_id=?2",
            params![winner_slot_id, binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        ensure!(
            slot_exec == "completed"
                && slot_outcome == "captured"
                && slot_decision.as_deref() == Some("candidate_valid"),
            "winner slot is not a valid captured candidate"
        );
        let material_id = output_material_id.context("winner slot missing output material")?;
        let draft_answer: String = tx
            .query_row(
                "SELECT content_text FROM answerloop_material
                 WHERE id=?1 AND operation_id=?2 AND role='draft_answer'",
                params![material_id, binding.operation_id],
                |r| r.get::<_, Option<String>>(0),
            )?
            .context("winner draft text is missing or redacted")?;
        ensure!(
            answer_digest.as_deref() == Some(sha256_hex(draft_answer.as_bytes()).as_str()),
            "winner draft digest mismatch"
        );
        if answer_digest
            .as_deref()
            .is_some_and(|d| crate::answerloop::disqualified_answer_digests(&slots).contains(d))
        {
            return Err(WinnerCommitRefusal(
                "winner draft matches a rule-disqualified answer digest",
            )
            .into());
        }
        let request_val: Value = serde_json::from_str(&request_raw)?;
        validate_winner_answer(&draft_answer, &request_val)?;

        let raw_payload_text = serde_json::to_string(&json!({"answer": draft_answer}))?;
        let winner_proof_digest = compute_winner_proof(
            &database_id,
            binding.operation_id,
            &work_key,
            winner_slot_id,
            &raw_payload_text,
            &plan_digest,
        );
        let at = now();
        let run_updated = tx.execute(
            "UPDATE answerloop_run SET
                status='completed_winner',winner_slot_id=?2,winner_proof_digest=?3,
                stop_reason=?4,updated_at=?5
             WHERE operation_id=?1 AND status='active' AND retired_at IS NULL",
            params![
                binding.operation_id,
                winner_slot_id,
                winner_proof_digest,
                stop_reason.as_str(),
                at
            ],
        )?;
        ensure!(
            run_updated == 1,
            "answerloop run update affected unexpected row count"
        );
        let op_updated = tx.execute(
            "UPDATE operations SET state='generated',payload=?2,result=?3,updated_at=?4
             WHERE id=?1 AND state='loop_active' AND payload IS NULL",
            params![
                binding.operation_id,
                raw_payload_text,
                serde_json::to_string(sanitized_result)?,
                at
            ],
        )?;
        ensure!(
            op_updated == 1,
            "answerloop operation update affected unexpected row count"
        );
        clear_pending_evidence_in(&tx, binding.operation_id, None, None, at)?;
        tx.execute(
            "INSERT INTO operation_timing(operation_id,retry_not_before,model_captured_at)
             VALUES (?1,0,?2)
             ON CONFLICT(operation_id) DO UPDATE SET model_captured_at=excluded.model_captured_at",
            params![binding.operation_id, at],
        )?;
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id)
             VALUES (?1,'answerloop_winner_committed','answer',?2)",
            params![at, binding.operation_id],
        )?;
        Self::capture_and_trim_transition_events(&tx)?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.operation(binding.operation_id)?
            .context("committed answerloop winner disappeared")
    }

    pub(crate) fn close_answerloop_without_winner(
        &mut self,
        config: &Config,
        binding: &OperationBinding,
        stop_reason: StopReason,
        invalidated: bool,
    ) -> Result<Operation> {
        self.continuity()?;
        ensure!(
            binding.lane_id == LaneId::Answer,
            "answerloop close requires answer lane"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            Self::validate_operation_binding_in(&tx, binding)?,
            "answerloop close binding changed"
        );
        let (state, work_key): (String, String) = tx.query_row(
            "SELECT state,work_key FROM operations WHERE id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(state == "loop_active", "operation is not loop_active");
        let (reserved, unknown, completed): (i64, i64, i64) = tx.query_row(
            "SELECT
                COALESCE(SUM(execution='reserved'),0),
                COALESCE(SUM(execution='unknown'),0),
                COALESCE(SUM(execution='completed'),0)
             FROM answerloop_slot WHERE operation_id=?1",
            [binding.operation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        ensure!(reserved == 0, "cannot close loop while slot is reserved");
        let target_state = if unknown > 0 {
            "model_unknown"
        } else if invalidated
            || matches!(stop_reason, StopReason::Retired | StopReason::Invalidated)
        {
            "discarded"
        } else if completed == 0 {
            "prelaunch_failed"
        } else {
            "rejected"
        };
        let run_status = if unknown > 0 {
            "aborted_unknown"
        } else {
            stop_reason.run_status_without_winner()
        };
        let at = now();
        let next_at = retry_cooldown_deadline(&tx, config, &work_key, at)?;
        tx.execute(
            "UPDATE answerloop_run SET status=?2,stop_reason=?3,updated_at=?4
             WHERE operation_id=?1",
            params![binding.operation_id, run_status, stop_reason.as_str(), at],
        )?;
        tx.execute(
            "UPDATE operations SET state=?2,payload=NULL,next_at=?3,updated_at=?4
             WHERE id=?1 AND state='loop_active'",
            params![binding.operation_id, target_state, next_at, at],
        )?;
        clear_pending_evidence_in(&tx, binding.operation_id, None, None, at)?;
        tx.execute(
            "INSERT INTO events(at,code,kind,operation_id)
             VALUES (?1,'answerloop_closed_no_winner','answer',?2)",
            params![at, binding.operation_id],
        )?;
        Self::capture_and_trim_transition_events(&tx)?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        self.operation(binding.operation_id)?
            .context("closed answerloop operation disappeared")
    }

    /// Durable origin revocation fence: stamps `retired_at` on all unretired runs,
    /// closes idle `loop_active` runs, and discards unsent direct or `payload_reused=1`
    /// linked winners. Already-sent effects retain normal reconciliation untouched.
    pub(crate) fn retire_answerloop_runs(&mut self, config: &Config, reason: &str) -> Result<u64> {
        self.continuity()?;
        let has_work: bool = self.db.query_row(
            "WITH RECURSIVE retired_ops(id) AS (
                SELECT operation_id FROM answerloop_run WHERE retired_at IS NOT NULL
                UNION
                SELECT l.operation_id FROM operation_links l
                JOIN retired_ops r ON r.id = l.retry_of
                WHERE l.payload_reused = 1
             )
             SELECT
                EXISTS(SELECT 1 FROM answerloop_run WHERE retired_at IS NULL)
                OR EXISTS(SELECT 1 FROM answerloop_run r JOIN operations o ON o.id=r.operation_id
                          WHERE r.status='active' AND o.state='loop_active'
                          AND NOT EXISTS(SELECT 1 FROM answerloop_slot s
                                         WHERE s.operation_id=r.operation_id AND s.execution='reserved'))
                OR EXISTS(SELECT 1 FROM operations o JOIN retired_ops r ON r.id=o.id
                          WHERE o.kind='answer' AND o.state IN ('generated','prepared','retry')
                          AND o.job_id IS NULL AND o.txid IS NULL)",
            [],
            |r| r.get(0),
        )?;
        if !has_work {
            return Ok(0);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let at = now();
        let retired = tx.execute(
            "UPDATE answerloop_run SET retired_at=?1,retired_reason=?2,updated_at=?1
             WHERE retired_at IS NULL",
            params![at, reason],
        )? as u64;
        let mut affected = retired;
        let mut emitted = false;

        // Close active runs that have NO in-flight reserved slot immediately;
        // runs with an in-flight slot close in `finish_answerloop_slot`.
        let mut stmt = tx.prepare(
            "SELECT r.operation_id,
                    o.work_key,
                    EXISTS(SELECT 1 FROM answerloop_slot s
                           WHERE s.operation_id=r.operation_id AND s.execution='unknown')
             FROM answerloop_run r
             JOIN operations o ON o.id=r.operation_id
             WHERE r.status='active' AND o.state='loop_active'
             AND NOT EXISTS(SELECT 1 FROM answerloop_slot s
                            WHERE s.operation_id=r.operation_id AND s.execution='reserved')",
        )?;
        let idle_active: Vec<(i64, String, bool)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for (op_id, work_key, has_unknown) in idle_active {
            let next_state = if has_unknown {
                "model_unknown"
            } else {
                "discarded"
            };
            let next_at = retry_cooldown_deadline(&tx, config, &work_key, at)?;
            tx.execute(
                "UPDATE answerloop_run SET status='retired',stop_reason=COALESCE(stop_reason,'retired'),updated_at=?2
                 WHERE operation_id=?1",
                params![op_id, at],
            )?;
            tx.execute(
                "UPDATE operations SET state=?2,payload=NULL,next_at=?3,updated_at=?4
                 WHERE id=?1 AND state='loop_active'",
                params![op_id, next_state, next_at, at],
            )?;
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (?1,'answerloop_origin_retired','answer',?2)",
                params![at, op_id],
            )?;
            emitted = true;
            affected = affected.saturating_add(1);
        }

        // Discard unsent `generated`/`prepared`/`retry` operations whose direct
        // or recursive `payload_reused=1` chain traces to a retired `answerloop_run`.
        let mut stmt = tx.prepare(
            "WITH RECURSIVE retired_ops(id) AS (
                SELECT operation_id FROM answerloop_run WHERE retired_at IS NOT NULL
                UNION
                SELECT l.operation_id FROM operation_links l
                JOIN retired_ops r ON r.id = l.retry_of
                WHERE l.payload_reused = 1
             )
             SELECT o.id FROM operations o
             JOIN retired_ops r ON r.id = o.id
             WHERE o.kind='answer' AND o.state IN ('generated','prepared','retry')
             AND o.job_id IS NULL AND o.txid IS NULL",
        )?;
        let unsent_ids: Vec<i64> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for op_id in unsent_ids {
            tx.execute(
                "UPDATE operations SET state='discarded',payload=NULL,updated_at=?2
                 WHERE id=?1 AND state IN ('generated','prepared','retry')
                 AND job_id IS NULL AND txid IS NULL",
                params![op_id, at],
            )?;
            tx.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (?1,'answerloop_origin_retired','answer',?2)",
                params![at, op_id],
            )?;
            emitted = true;
            affected = affected.saturating_add(1);
        }
        if emitted {
            Self::capture_and_trim_transition_events(&tx)?;
        }

        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(affected)
    }

    /// Startup crash recovery for unfinished AnswerLoop slots and `loop_active` runs.
    /// Called inside `Store::recover_interrupted_model`'s recovery transaction.
    pub(super) fn recover_interrupted_answerloop_in(db: &Connection) -> Result<()> {
        ensure!(
            !db.is_autocommit(),
            "answerloop recovery requires the recovery transaction"
        );
        let at = now();
        db.execute(
            "UPDATE answerloop_slot SET
                execution=CASE WHEN launch_at IS NOT NULL THEN 'unknown' ELSE 'not_started' END,
                outcome=CASE WHEN launch_at IS NOT NULL THEN 'unknown' ELSE 'not_started' END,
                reason_code='interrupted',
                completed_at=?1,
                updated_at=?1
             WHERE execution='reserved'",
            [at],
        )?;
        let mut stmt = db.prepare(
            "SELECT o.id,
                    EXISTS(SELECT 1 FROM answerloop_slot s WHERE s.operation_id=o.id AND s.execution='unknown'),
                    EXISTS(SELECT 1 FROM answerloop_slot s WHERE s.operation_id=o.id AND s.execution='completed')
             FROM operations o
             WHERE o.state='loop_active' ORDER BY o.id",
        )?;
        let interrupted: Vec<(i64, bool, bool)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let cooldown = at.saturating_add(60);
        let mut emitted = false;
        for (op_id, has_unknown, has_completed) in interrupted {
            let (op_state, run_status) = if has_unknown {
                ("model_unknown", "aborted_unknown")
            } else if has_completed {
                ("rejected", "aborted_error")
            } else {
                ("prelaunch_failed", "aborted_error")
            };
            db.execute(
                "UPDATE answerloop_run SET status=?2,stop_reason='interrupted_recovery',updated_at=?3
                 WHERE operation_id=?1",
                params![op_id, run_status, at],
            )?;
            db.execute(
                "UPDATE operations SET state=?2,payload=NULL,next_at=MAX(next_at,?3),updated_at=?4
                 WHERE id=?1 AND state='loop_active'",
                params![op_id, op_state, cooldown, at],
            )?;
            db.execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (?1,'answerloop_recovered','answer',?2)",
                params![at, op_id],
            )?;
            emitted = true;
        }
        // Heal any orphaned active answerloop_run whose operation already left loop_active.
        db.execute(
            "UPDATE answerloop_run SET status='aborted_error',
                stop_reason=COALESCE(stop_reason,'interrupted_recovery'),updated_at=?1
             WHERE status='active' AND operation_id IN (
                SELECT id FROM operations WHERE state!='loop_active'
             )",
            [at],
        )?;
        if emitted {
            Self::capture_and_trim_transition_events(db)?;
        }
        Ok(())
    }

    pub(crate) fn answerloop_slots_in(
        db: &Connection,
        operation_id: i64,
    ) -> Result<Vec<ObservedSlot>> {
        let active_plan: Option<FrozenPlan> = db
            .query_row(
                "SELECT status='active', plan_json, plan_digest FROM answerloop_run WHERE operation_id=?1",
                [operation_id],
                |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
            .and_then(|(active, plan_json, plan_digest)| active.then_some((plan_json, plan_digest)))
            .map(|(plan_json, plan_digest)| decode_verified_frozen_plan(&plan_json, &plan_digest))
            .transpose()?;
        let run_active = active_plan.is_some();
        let mut stmt = db.prepare(
            "SELECT s.id,s.slot_index,s.stage,s.round,s.parent_slot_id,s.incumbent_slot_id,
                    s.challenger_slot_id,s.launch_at,s.execution,s.outcome,s.decision,s.reason_code,
                    s.answer_digest,s.presentation_order,s.invocation_id,
                    ms.content_text,ms.content_digest,
                    md.content_text,md.content_digest
             FROM answerloop_slot s
             LEFT JOIN answerloop_material ms
               ON ms.id = s.output_material_id
              AND ms.operation_id = s.operation_id
              AND ms.role = 'select_rationale'
             LEFT JOIN answerloop_material md
               ON md.id = s.output_material_id
              AND md.operation_id = s.operation_id
              AND md.role = 'draft_answer'
             WHERE s.operation_id=?1
             ORDER BY s.slot_index ASC",
        )?;
        let mut out: Vec<ObservedSlot> = Vec::new();
        let mut rows = stmt.query([operation_id])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let slot_index = u32::try_from(r.get::<_, i64>(1)?)?;
            let stage = Stage::parse(r.get_ref(2)?.as_str()?)
                .context("invalid answerloop stage in store")?;
            let round = u32::try_from(r.get::<_, i64>(3)?)?;
            let parent_slot_id: Option<i64> = r.get(4)?;
            let incumbent_slot_id: Option<i64> = r.get(5)?;
            let challenger_slot_id: Option<i64> = r.get(6)?;
            let launch_at: Option<i64> = r.get(7)?;
            let execution = SlotExecution::parse(r.get_ref(8)?.as_str()?)
                .context("invalid answerloop execution in store")?;
            let outcome = SlotOutcome::parse(r.get_ref(9)?.as_str()?)
                .context("invalid answerloop outcome in store")?;
            let decision = r
                .get::<_, Option<String>>(10)?
                .map(|raw| SlotDecision::parse(&raw).context("invalid answerloop decision"))
                .transpose()?;
            let reason_code: Option<String> = r.get(11)?;
            let answer_digest: Option<String> = r.get(12)?;
            let presentation_order: Option<String> = r.get(13)?;
            let invocation_id: String = r.get(14)?;
            let select_material: Option<String> = r.get(15)?;
            let select_material_digest: Option<String> = r.get(16)?;
            let draft_material: Option<String> = r.get(17)?;
            let draft_material_digest: Option<String> = r.get(18)?;
            if run_active
                && matches!(stage, Stage::Pitch | Stage::Sharpen)
                && execution == SlotExecution::Completed
                && outcome == SlotOutcome::Captured
                && decision == Some(SlotDecision::CandidateValid)
            {
                let digest = answer_digest
                    .as_deref()
                    .context("active candidate slot missing answer_digest")?;
                let text = draft_material
                    .as_deref()
                    .context("active candidate slot missing draft_answer text")?;
                let mat_digest = draft_material_digest
                    .as_deref()
                    .context("active candidate slot missing draft_answer digest")?;
                ensure!(
                    digest == mat_digest && sha256_hex(text.as_bytes()) == digest,
                    "active candidate draft digest mismatch"
                );
            }
            if let Some(plan) = active_plan.as_ref() {
                let parsed_order = presentation_order
                    .as_deref()
                    .and_then(PresentationOrder::parse);
                verify_expected_slot_directive(
                    plan,
                    &out,
                    ExpectedSlotDirective {
                        slot_index,
                        stage,
                        round,
                        parent_slot_id,
                        incumbent_slot_id,
                        challenger_slot_id,
                        presentation_order: parsed_order,
                    },
                )?;
            }
            let (mut incumbent_disqualified, mut challenger_disqualified) =
                if stage == Stage::Select
                    && execution == SlotExecution::Completed
                    && outcome == SlotOutcome::Captured
                {
                    if run_active {
                        let find_candidate = |target_id: Option<i64>| -> Result<&ObservedSlot> {
                            let target = target_id
                                .context("active select slot missing participant slot id")?;
                            let slot = out.iter().find(|s| s.id == target).context(
                                "active select references unknown or non-prior participant",
                            )?;
                            ensure!(
                                matches!(slot.stage, Stage::Pitch | Stage::Sharpen)
                                    && slot.execution == SlotExecution::Completed
                                    && slot.outcome == SlotOutcome::Captured
                                    && slot.decision == Some(SlotDecision::CandidateValid)
                                    && slot.answer_digest.is_some(),
                                "active select participant is not a verified valid candidate"
                            );
                            Ok(slot)
                        };
                        let _inc = find_candidate(incumbent_slot_id)?;
                        let chal = find_candidate(challenger_slot_id)?;
                        let mat_digest = select_material_digest
                            .as_deref()
                            .context("active select slot missing select_rationale digest")?;
                        validate_active_select_slot(ActiveSelectCheck {
                            invocation_id: &invocation_id,
                            raw_rationale: select_material.as_deref(),
                            material_digest: Some(mat_digest),
                            presentation_order: presentation_order.as_deref(),
                            incumbent_slot_id,
                            challenger_slot_id,
                            require_strict_upgrade: chal.stage == Stage::Sharpen,
                            recorded_decision: decision,
                            recorded_reason: reason_code.as_deref(),
                        })?
                    } else {
                        match (
                            presentation_order
                                .as_deref()
                                .and_then(PresentationOrder::parse),
                            select_material.as_deref(),
                        ) {
                            (Some(order), Some(raw)) => {
                                crate::answerloop::decode_select_rule_disqualifications(raw, order)
                                    .unwrap_or((false, false))
                            }
                            _ => (false, false),
                        }
                    }
                } else {
                    (false, false)
                };
            if reason_code.as_deref() == Some(crate::answerloop::INCUMBENT_DISQUALIFIED_REASON) {
                incumbent_disqualified = true;
            }
            if reason_code.as_deref() == Some("incumbent_kept_rules_not_preserved") {
                challenger_disqualified = true;
            }
            out.push(ObservedSlot {
                id,
                slot_index,
                stage,
                round,
                parent_slot_id,
                incumbent_slot_id,
                challenger_slot_id,
                launch_at,
                execution,
                outcome,
                decision,
                answer_digest,
                incumbent_disqualified,
                challenger_disqualified,
            });
        }
        Ok(out)
    }

    pub(crate) fn answerloop_run(&self, operation_id: i64) -> Result<Option<AnswerLoopRunRecord>> {
        self.db
            .query_row(
                "SELECT operation_id,database_id,work_key,epoch,producer_revision,plan_json,
                        plan_digest,rubric_digest,run_deadline_at,status,incumbent_slot_id,
                        winner_slot_id,winner_proof_digest,stop_reason,retired_at,retired_reason
                 FROM answerloop_run WHERE operation_id=?1",
                [operation_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, Option<i64>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<i64>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                    ))
                },
            )
            .optional()?
            .map(
                |(
                    operation_id,
                    database_id,
                    work_key,
                    epoch,
                    producer_revision,
                    plan_json,
                    plan_digest,
                    rubric_digest,
                    run_deadline_at,
                    status,
                    incumbent_slot_id,
                    winner_slot_id,
                    winner_proof_digest,
                    stop_reason,
                    retired_at,
                    retired_reason,
                )| {
                    Ok(AnswerLoopRunRecord {
                        operation_id,
                        database_id,
                        work_key,
                        epoch: u64::try_from(epoch).context("negative answerloop epoch")?,
                        producer_revision,
                        plan: decode_verified_frozen_plan(&plan_json, &plan_digest)?,
                        plan_digest,
                        rubric_digest,
                        run_deadline_at,
                        status,
                        incumbent_slot_id,
                        winner_slot_id,
                        winner_proof_digest,
                        stop_reason,
                        retired_at,
                        retired_reason,
                    })
                },
            )
            .transpose()
    }

    pub(crate) fn answerloop_slots(&self, operation_id: i64) -> Result<Vec<ObservedSlot>> {
        Self::answerloop_slots_in(&self.db, operation_id)
    }

    pub(crate) fn answerloop_slot_draft(
        &self,
        operation_id: i64,
        slot_id: i64,
    ) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT m.content_text
                 FROM answerloop_slot s
                 JOIN answerloop_material m
                   ON m.operation_id = s.operation_id AND m.id = s.output_material_id
                 WHERE s.operation_id=?1 AND s.id=?2 AND m.role='draft_answer'",
                params![operation_id, slot_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Return the latest captured pairwise `Select` critique involving `target_slot_id`
    /// with `A`/`B` resolved onto `target_slot_id`. Returns `Ok(None)` if no prior Select
    /// compared this draft or if the private `select_rationale` material was redacted.
    pub(crate) fn answerloop_latest_select_critique(
        &self,
        operation_id: i64,
        target_slot_id: i64,
    ) -> Result<Option<crate::answerloop::SelectCritiqueSnapshot>> {
        let row: Option<(Option<i64>, Option<String>, Option<String>)> = self
            .db
            .query_row(
                "SELECT s.incumbent_slot_id, s.presentation_order, m.content_text
                 FROM answerloop_slot s
                 JOIN answerloop_material m
                   ON m.operation_id = s.operation_id AND m.id = s.output_material_id
                 WHERE s.operation_id=?1
                   AND s.stage='select'
                   AND s.execution='completed'
                   AND s.outcome='captured'
                   AND (s.incumbent_slot_id=?2 OR s.challenger_slot_id=?2)
                   AND m.role='select_rationale'
                 ORDER BY s.slot_index DESC
                 LIMIT 1",
                params![operation_id, target_slot_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((inc_id, Some(order_raw), Some(raw_text))) = row else {
            return Ok(None);
        };
        let Some(order) = PresentationOrder::parse(&order_raw) else {
            return Ok(None);
        };
        Ok(crate::answerloop::decode_select_critique_for_slot(
            &raw_text,
            order,
            inc_id == Some(target_slot_id),
        ))
    }

    /// Read-only lookup of per-role frozen material texts for an AnswerLoop run.
    /// `Some(Some(text))` = intact text; `Some(None)` = redacted/expired; absent = never recorded.
    pub(crate) fn answerloop_materials_by_role(
        &self,
        operation_id: i64,
    ) -> Result<std::collections::HashMap<String, Option<String>>> {
        let mut stmt = self.db.prepare(
            "SELECT role, content_text FROM answerloop_material
             WHERE operation_id=?1 AND role IN (
                 'frozen_request','guidance_core','guidance_user',
                 'guidance_sharpen','guidance_select','rubric'
             )
             ORDER BY id ASC",
        )?;
        let mut out = std::collections::HashMap::new();
        let mut rows = stmt.query([operation_id])?;
        while let Some(row) = rows.next()? {
            out.insert(row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?);
        }
        Ok(out)
    }

    /// Remaining work-key call budget for an active AnswerLoop run, intersecting
    /// current config with the run's frozen `operation_evidence.policy` (for `--once` stability).
    pub(crate) fn answerloop_remaining_work_budget(
        &self,
        config: &Config,
        operation_id: i64,
        work_key: &str,
    ) -> Result<u64> {
        self.continuity()?;
        let policy_raw: String = self.db.query_row(
            "SELECT policy FROM operation_evidence WHERE operation_id=?1",
            [operation_id],
            |r| r.get(0),
        )?;
        let policy: Value = serde_json::from_str(&policy_raw)?;
        let assessment = Self::model_retry_admission_in(
            &self.db,
            LaneId::Answer,
            work_key,
            config,
            now(),
            ExcludedReservation::AnswerLoopRun(operation_id),
            &policy,
        )?;
        if !assessment.retry_eligible {
            return Ok(0);
        }
        Ok(match assessment.attempt_limit {
            crate::config::CountLimit::Bounded(limit) => u64::from(limit).saturating_sub(
                assessment
                    .total_attempts
                    .saturating_add(assessment.reserved_attempts),
            ),
            crate::config::CountLimit::Unbounded => u64::from(u32::MAX),
        })
    }

    /// Private forensic inspection projection for `recover inspect --operation N`.
    /// Never exposed on public status/health/doctor/logs/operations surfaces.
    pub(crate) fn answerloop_inspection(&self, operation_id: i64) -> Result<Option<Value>> {
        let Some(run) = self.answerloop_run(operation_id)? else {
            return Ok(None);
        };
        let mut slot_stmt = self.db.prepare(
            "SELECT id,slot_index,stage,round,parent_slot_id,incumbent_slot_id,
                    challenger_slot_id,presentation_order,requested_route_json,
                    observed_route_json,invocation_id,launch_at,completed_at,
                    execution,outcome,decision,reason_code,answer_digest,
                    input_material_id,output_material_id,created_at,updated_at
             FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index ASC",
        )?;
        let slots = slot_stmt
            .query_map([operation_id], |r| {
                let req_raw: String = r.get(8)?;
                let obs_raw: Option<String> = r.get(9)?;
                Ok(json!({
                    "slot_id": r.get::<_, i64>(0)?,
                    "slot_index": r.get::<_, i64>(1)?,
                    "stage": r.get::<_, String>(2)?,
                    "round": r.get::<_, i64>(3)?,
                    "parent_slot_id": r.get::<_, Option<i64>>(4)?,
                    "incumbent_slot_id": r.get::<_, Option<i64>>(5)?,
                    "challenger_slot_id": r.get::<_, Option<i64>>(6)?,
                    "presentation_order": r.get::<_, Option<String>>(7)?,
                    "requested_route": serde_json::from_str::<Value>(&req_raw)
                        .unwrap_or_else(|_| json!({"corrupt": true, "encoded_raw": req_raw})),
                    "observed_route": obs_raw.map(|raw| {
                        serde_json::from_str::<Value>(&raw)
                            .unwrap_or_else(|_| json!({"corrupt": true, "encoded_raw": raw}))
                    }),
                    "invocation_id": r.get::<_, String>(10)?,
                    "launch_at": r.get::<_, Option<i64>>(11)?,
                    "completed_at": r.get::<_, Option<i64>>(12)?,
                    "execution": r.get::<_, String>(13)?,
                    "outcome": r.get::<_, String>(14)?,
                    "decision": r.get::<_, Option<String>>(15)?,
                    "reason_code": r.get::<_, Option<String>>(16)?,
                    "answer_digest": r.get::<_, Option<String>>(17)?,
                    "input_material_id": r.get::<_, Option<i64>>(18)?,
                    "output_material_id": r.get::<_, Option<i64>>(19)?,
                    "created_at": r.get::<_, i64>(20)?,
                    "updated_at": r.get::<_, i64>(21)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut mat_stmt = self.db.prepare(
            "SELECT id,role,content_digest,content_text,redacted_reason,byte_len,created_at,expires_at
             FROM answerloop_material WHERE operation_id=?1 ORDER BY id ASC",
        )?;
        let mut select_verdicts = std::collections::HashMap::<i64, Value>::new();
        let materials = mat_stmt
            .query_map([operation_id], |r| {
                let mat_id: i64 = r.get(0)?;
                let role: String = r.get(1)?;
                let content_text: Option<String> = r.get(3)?;
                Ok((
                    mat_id,
                    role.clone(),
                    content_text.clone(),
                    json!({
                        "material_id": mat_id,
                        "role": role,
                        "content_digest": r.get::<_, String>(2)?,
                        "content_text": content_text,
                        "redacted_reason": r.get::<_, Option<String>>(4)?,
                        "byte_len": r.get::<_, i64>(5)?,
                        "created_at": r.get::<_, i64>(6)?,
                        "expires_at": r.get::<_, i64>(7)?,
                    }),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let materials: Vec<Value> = materials
            .into_iter()
            .map(|(mat_id, role, content_text, value)| {
                if role == "select_rationale"
                    && let Some(raw) = content_text.as_deref()
                    && let Some(verdict) = crate::answerloop::decode_select_verdict(raw)
                {
                    select_verdicts.insert(mat_id, verdict);
                }
                value
            })
            .collect();
        let slots: Vec<Value> = slots
            .into_iter()
            .map(|mut slot_val| {
                if slot_val["stage"] == "select"
                    && let Some(mat_id) = slot_val["output_material_id"].as_i64()
                    && let Some(verdict) = select_verdicts.get(&mat_id)
                {
                    slot_val["rubric_verdict"] = verdict.clone();
                }
                slot_val
            })
            .collect();
        Ok(Some(json!({
            "operation_id": run.operation_id,
            "database_id": run.database_id,
            "work_key": run.work_key,
            "epoch": run.epoch,
            "producer_revision": run.producer_revision,
            "plan": run.plan,
            "plan_digest": run.plan_digest,
            "rubric_digest": run.rubric_digest,
            "run_deadline_at": run.run_deadline_at,
            "status": run.status,
            "incumbent_slot_id": run.incumbent_slot_id,
            "winner_slot_id": run.winner_slot_id,
            "winner_proof_digest": run.winner_proof_digest,
            "stop_reason": run.stop_reason,
            "retired_at": run.retired_at,
            "retired_reason": run.retired_reason,
            "slots": slots,
            "materials": materials,
        })))
    }

    pub(crate) fn has_unredacted_answerloop_material(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM answerloop_material WHERE content_text IS NOT NULL)",
            [],
            |r| r.get(0),
        )?)
    }

    /// Periodic writable-only TTL + max-runs redaction of `answerloop_material.content_text`,
    /// preserving `content_digest`, `answerloop_run`, and `answerloop_slot` accounting rows.
    /// Always checks for unredacted material before opening a write transaction so
    /// disabled/native DBs never perform unnecessary daily `schedule` writes.
    pub(crate) fn prune_answerloop_material(&mut self, max_runs: u32, at: i64) -> Result<u64> {
        self.continuity()?;
        let next_due: Option<i64> = self
            .db
            .query_row(
                "SELECT next_at FROM schedule WHERE kind='answerloop_prune'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if next_due.is_some_and(|due| due > at) {
            return Ok(0);
        }
        if !self.has_unredacted_answerloop_material()? {
            return Ok(0);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let redacted = tx.execute(
            "UPDATE answerloop_material
             SET content_text=NULL, redacted_reason='retention_expired'
             WHERE content_text IS NOT NULL
               AND operation_id NOT IN (SELECT operation_id FROM answerloop_run WHERE status='active')
               AND (
                    expires_at <= ?1
                    OR operation_id NOT IN (
                        SELECT operation_id FROM answerloop_run
                        ORDER BY operation_id DESC LIMIT ?2
                    )
               )",
            params![at, i64::from(max_runs.max(10))],
        )? as u64;
        tx.execute(
            "INSERT INTO schedule(kind,next_at,cursor) VALUES('answerloop_prune',?1,NULL)
             ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
            [at.saturating_add(86_400)],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(redacted)
    }
}
