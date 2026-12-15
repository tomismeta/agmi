//! The three write-once model facts, committed with their corresponding journal state.
use super::*;
use crate::solver::SolverRequest;
use crate::solver::contract::{
    AnswerTask, CancellationEvidence, GradeTask, LocalProcessStop, ModelSelection,
    NativeAttemptCompletion, NativeExecution, NativeOutcome, NativePhase, NativeReasonCode,
    NativeRequest, RemoteRunStop,
};
use anyhow::ensure;
use serde::{Deserialize, Serialize};

const MAX_MODEL_ATTEMPT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelProducerDraft {
    pub task_kind: String,
    pub request_id: String,
    pub request_digest: String,
    pub lane_config_revision: String,
    pub requested: ModelSelection,
    pub preflight_admission: AdmissionStampSnapshot,
}

pub(crate) struct ModelAttemptRequest<'a> {
    pub(crate) lane: LaneId,
    pub(crate) key: &'a str,
    pub(crate) request: &'a Value,
    pub(crate) retry: Option<(&'a Operation, bool)>,
    pub(crate) policy: &'a Value,
    pub(crate) draft: ModelProducerDraft,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelProducerProvenance {
    pub operation: OperationBinding,
    pub task_kind: String,
    pub request_id: String,
    pub request_digest: String,
    pub lane_config_revision: String,
    pub requested: ModelSelection,
    pub preflight_admission: AdmissionStampSnapshot,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelLaunchRecord {
    pub admission: AdmissionStampSnapshot,
    pub admitted_at: i64,
    pub execution_deadline: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelAttemptRecord {
    pub producer: ModelProducerProvenance,
    pub launch: Option<ModelLaunchRecord>,
    pub completion: Option<NativeAttemptCompletion>,
}

fn task_kind(lane: LaneId) -> Result<&'static str> {
    match lane {
        LaneId::Answer => Ok("answer"),
        LaneId::Judge => Ok("grade"),
        LaneId::Mine => bail!("mining has no model attempt"),
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
}

fn validate_completion(completion: &NativeAttemptCompletion) -> Result<()> {
    let reported = &completion.reported;
    for value in [
        &reported.provider,
        &reported.model,
        &reported.reasoning_effort,
        &reported.run_id,
        &reported.winner_provider,
        &reported.winner_model,
        &reported.prompt_channel,
    ]
    .into_iter()
    .flatten()
    {
        ensure!(
            valid_identifier(&value.value),
            "invalid bounded native evidence identifier"
        );
    }
    for count in [&reported.tool_count, &reported.bootstrap_file_count]
        .into_iter()
        .flatten()
    {
        ensure!(
            count.value <= 1_000_000,
            "native evidence count exceeds bound"
        );
    }
    for at in [
        completion.collected_at,
        completion.preflight_started_at,
        completion.inference_spawned_at,
        completion.cancellation.requested_at,
    ]
    .into_iter()
    .flatten()
    {
        ensure!(at >= 0, "invalid native evidence timestamp");
    }
    Ok(())
}

fn encode_attempt(record: &ModelAttemptRecord) -> Result<String> {
    let encoded = serde_json::to_string(record)?;
    ensure!(
        encoded.len() <= MAX_MODEL_ATTEMPT_BYTES,
        "model attempt exceeds evidence bound"
    );
    Ok(encoded)
}

fn read_attempt_in(db: &Connection, id: i64) -> Result<Option<(String, ModelAttemptRecord)>> {
    let encoded: Option<String> = db
        .query_row(
            "SELECT model_attempt FROM operation_evidence WHERE operation_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    encoded
        .map(|encoded| {
            ensure!(
                encoded.len() <= MAX_MODEL_ATTEMPT_BYTES,
                "model attempt exceeds evidence bound"
            );
            let record =
                serde_json::from_str(&encoded).context("invalid retained model attempt")?;
            Ok((encoded, record))
        })
        .transpose()
}

fn validate_bound_attempt_in(
    db: &Connection,
    binding: &OperationBinding,
    record: &ModelAttemptRecord,
) -> Result<()> {
    ensure!(
        Store::validate_operation_binding_in(db, binding)?,
        "model operation binding changed"
    );
    ensure!(
        record.producer.operation == *binding,
        "model producer binding mismatch"
    );
    ensure!(
        record.producer.task_kind == task_kind(binding.lane_id)?,
        "model producer role mismatch"
    );
    let (generation, revision, created_at): (i64, String, i64) = db.query_row(
        "SELECT generation,revision,created_at FROM operations WHERE id=?1",
        [binding.operation_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    ensure!(
        generation == record.producer.preflight_admission.account_generation
            && revision == record.producer.lane_config_revision
            && revision == record.producer.preflight_admission.lane_config_revision
            && created_at == record.producer.created_at,
        "model producer journal provenance mismatch"
    );
    Ok(())
}

fn bound_attempt_in(
    db: &Connection,
    binding: &OperationBinding,
) -> Result<(String, ModelAttemptRecord)> {
    let (encoded, record) =
        read_attempt_in(db, binding.operation_id)?.context("operation has no model producer")?;
    validate_bound_attempt_in(db, binding, &record)?;
    Ok((encoded, record))
}

fn replace_attempt_in(
    db: &Connection,
    id: i64,
    previous: &str,
    record: &ModelAttemptRecord,
) -> Result<()> {
    let changed = db.execute(
        "UPDATE operation_evidence SET model_attempt=?3
         WHERE operation_id=?1 AND model_attempt=?2",
        params![id, previous, encode_attempt(record)?],
    )?;
    ensure!(changed == 1, "model attempt changed during transition");
    Ok(())
}

impl Store {
    pub(crate) fn begin_model_attempt(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        attempt: ModelAttemptRequest<'_>,
    ) -> Result<Option<(Operation, ModelProducerProvenance)>> {
        let LaneAdmissionContext {
            config,
            account,
            lane_guard,
            stamp,
        } = admission;
        let ModelAttemptRequest {
            lane,
            key,
            request,
            retry,
            policy,
            draft,
        } = attempt;
        self.continuity()?;
        ensure!(
            lane_guard.lane_id() == lane,
            "model admission lane guard mismatch"
        );
        ensure!(
            draft.task_kind == task_kind(lane)?,
            "model draft role mismatch"
        );
        ensure!(
            draft.preflight_admission == *stamp
                && draft.lane_config_revision == stamp.lane_config_revision
                && draft.lane_config_revision == config.lane_revision(lane)?,
            "model draft admission mismatch"
        );
        let model = config.model(lane).context("model route missing")?;
        ensure!(
            draft.requested == ModelSelection::new(model)?,
            "model draft route mismatch"
        );
        let wire =
            SolverRequest::deserialize(request.get("solver").context("model request missing")?)?;
        ensure!(
            wire.kind == lane && wire.id == draft.request_id,
            "model draft request binding mismatch"
        );
        ensure!(
            wire.guidance == model.guidance.as_ref()
                && wire.core_guidance == model.core_guidance.as_ref(),
            "model request guidance mismatch"
        );
        let native = match lane {
            LaneId::Answer => NativeRequest::Answer(AnswerTask::new(wire)?),
            LaneId::Judge => NativeRequest::Grade(GradeTask::new(wire)?),
            LaneId::Mine => unreachable!("model lane checked above"),
        };
        ensure!(
            draft.request_digest == native.digest()?,
            "model draft request digest mismatch"
        );
        ensure!(
            retry.is_none_or(|(_, reused)| !reused),
            "model attempt cannot reuse a payload"
        );
        ensure!(
            policy["lane_revision"].as_str() == Some(draft.lane_config_revision.as_str())
                && policy["model_seconds"].as_u64() == config.model_seconds(lane),
            "model captured policy mismatch"
        );
        if let Some(revision) = policy.get("producer_revision") {
            ensure!(
                revision.as_str() == Some(config.producer_revision(lane)?.as_str()),
                "model captured producer revision mismatch"
            );
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::validate_admission_in(&tx, config, account, lane_guard, stamp, None)? {
            return Ok(None);
        }
        if !Self::model_retry_admission_in(
            &tx,
            lane,
            key,
            config,
            now(),
            crate::store::model_retry::ExcludedReservation::None,
            policy,
        )?
        .retry_eligible
        {
            return Ok(None);
        }
        let id = Self::begin_linked_in(
            &tx,
            lane,
            key,
            ("generating", request),
            Control {
                paused: false,
                generation: stamp.account_generation,
            },
            &draft.lane_config_revision,
            retry,
        )?;
        let (database_id, binding_revision, created_at): (String, i64, i64) = tx.query_row(
            "SELECT a.database_id,o.binding_revision,o.created_at
             FROM operations o JOIN authority a ON a.singleton=1 WHERE o.id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let record = ModelAttemptRecord {
            producer: ModelProducerProvenance {
                operation: OperationBinding {
                    database_id,
                    operation_id: id,
                    lane_id: lane,
                    binding_revision,
                },
                task_kind: draft.task_kind,
                request_id: draft.request_id,
                request_digest: draft.request_digest,
                lane_config_revision: draft.lane_config_revision,
                requested: draft.requested,
                preflight_admission: draft.preflight_admission,
                created_at,
            },
            launch: None,
            completion: None,
        };
        tx.execute(
            "INSERT INTO operation_evidence(operation_id,policy,model_attempt) VALUES(?1,?2,?3)",
            params![id, serde_json::to_string(policy)?, encode_attempt(&record)?],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(Some((
            self.operation(id)?
                .context("durable model operation missing")?,
            record.producer,
        )))
    }

    pub(crate) fn admit_model_launch(
        &mut self,
        admission: LaneAdmissionContext<'_>,
        binding: &OperationBinding,
        deadline: i64,
        observation_admit_before: std::time::Instant,
    ) -> Result<bool> {
        let LaneAdmissionContext {
            config,
            account,
            lane_guard,
            stamp,
        } = admission;
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if std::time::Instant::now() >= observation_admit_before {
            return Ok(false);
        }
        let (previous, mut record) = bound_attempt_in(&tx, binding)?;
        ensure!(
            record.completion.is_none(),
            "completed model attempt cannot launch"
        );
        let (state, captured_deadline): (String, Option<i64>) = tx.query_row(
            "SELECT o.state,e.model_deadline FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [binding.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            state == "generating",
            "model launch requires generating operation"
        );
        if let Some(launch) = &record.launch {
            ensure!(
                launch.admission == *stamp
                    && launch.execution_deadline == deadline
                    && captured_deadline == Some(deadline),
                "conflicting model launch replacement"
            );
            // An idempotent journal retry is not permission for another native spawn.
            return Ok(false);
        }
        ensure!(
            captured_deadline.is_none(),
            "model deadline has no launch provenance"
        );
        if !Self::validate_admission_in(&tx, config, account, lane_guard, stamp, Some(binding))? {
            return Ok(false);
        }
        let admitted_at = now();
        if deadline <= admitted_at {
            return Ok(false);
        }
        let (key, policy): (String, String) = tx.query_row(
            "SELECT o.work_key,e.policy FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [binding.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let policy: Value = serde_json::from_str(&policy)?;
        if !Self::model_retry_admission_in(
            &tx,
            binding.lane_id,
            &key,
            config,
            admitted_at,
            crate::store::model_retry::ExcludedReservation::NativeOperation(binding.operation_id),
            &policy,
        )?
        .retry_eligible
        {
            return Ok(false);
        }
        let pending_deadline = policy["pending_execution_deadline"].as_i64();
        ensure!(
            pending_deadline == Some(deadline),
            "model launch differs from captured execution deadline"
        );
        record.launch = Some(ModelLaunchRecord {
            admission: stamp.clone(),
            admitted_at,
            execution_deadline: deadline,
        });
        replace_attempt_in(&tx, binding.operation_id, &previous, &record)?;
        let changed = tx.execute(
            "UPDATE operation_evidence SET model_deadline=?2,
             evidence='{\"stage\":\"model\",\"execution\":\"launch_admitted\"}',observed_at=?3
             WHERE operation_id=?1 AND model_deadline IS NULL",
            params![binding.operation_id, deadline, admitted_at],
        )?;
        ensure!(changed == 1, "model launch deadline changed");
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        if std::time::Instant::now() >= observation_admit_before || now() >= deadline {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn capture_model_pending(
        &mut self,
        id: i64,
        remaining_millis: u64,
        execution_deadline_unix: i64,
    ) -> Result<()> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (_, record) = read_attempt_in(&tx, id)?.context("operation has no model producer")?;
        ensure!(
            record.producer.operation.operation_id == id,
            "model pending operation mismatch"
        );
        validate_bound_attempt_in(&tx, &record.producer.operation, &record)?;
        ensure!(
            record.launch.is_none() && record.completion.is_none(),
            "model attempt is no longer pending"
        );
        let (state, deadline, policy): (String, Option<i64>, String) = tx.query_row(
            "SELECT o.state,e.model_deadline,e.policy FROM operations o
             JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        ensure!(
            state == "generating" && deadline.is_none(),
            "model attempt is not awaiting launch"
        );
        let mut policy: Value = serde_json::from_str(&policy)?;
        if let Some(captured) = policy.get("pending_execution_deadline") {
            ensure!(
                captured.as_i64() == Some(execution_deadline_unix),
                "conflicting pending model deadline"
            );
        }
        policy["pending_execution_deadline"] = json!(execution_deadline_unix);
        let configured = policy["model_seconds"]
            .as_u64()
            .context("captured model budget missing")?;
        ensure!(
            remaining_millis <= configured.saturating_mul(1000)
                && remaining_millis <= i64::MAX as u64,
            "pending model budget exceeds captured policy"
        );
        let evidence = json!({"stage":"model_preflight","execution":"not_started",
            "state":"awaiting_admission","remaining_budget_millis":remaining_millis});
        // Completion of an already-started preflight is evidence, not new admission:
        // a pause or account-generation change must not discard this fact.
        tx.execute(
            "UPDATE operation_evidence SET evidence=?2,observed_at=?3,policy=?4 WHERE operation_id=?1",
            params![id, serde_json::to_string(&evidence)?, now(), serde_json::to_string(&policy)?],
        )?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn finish_model_attempt(
        &mut self,
        binding: &OperationBinding,
        op: &Operation,
        completion: &NativeAttemptCompletion,
        event: &str,
    ) -> Result<()> {
        self.finish_model_attempt_with_diagnostics(binding, op, completion, event, None, None)
    }

    pub(crate) fn finish_model_attempt_with_detail(
        &mut self,
        binding: &OperationBinding,
        op: &Operation,
        completion: &NativeAttemptCompletion,
        event: &str,
        supersession_reason: Option<&str>,
    ) -> Result<()> {
        self.finish_model_attempt_with_diagnostics(
            binding,
            op,
            completion,
            event,
            supersession_reason,
            None,
        )
    }

    pub(crate) fn finish_model_attempt_with_diagnostics(
        &mut self,
        binding: &OperationBinding,
        op: &Operation,
        completion: &NativeAttemptCompletion,
        event: &str,
        supersession_reason: Option<&str>,
        timeout_attribution: Option<crate::solver::contract::TimeoutAttribution>,
    ) -> Result<()> {
        self.continuity()?;
        validate_completion(completion)?;
        ensure!(
            op.id == binding.operation_id
                && op.kind == binding.lane_id
                && op.binding_revision == binding.binding_revision
                && op.persisted_binding_revision.get() == binding.binding_revision,
            "native completion operation binding mismatch"
        );
        ensure!(
            !event.is_empty()
                && event
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
            "invalid local event code"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (previous, mut record) = bound_attempt_in(&tx, binding)?;
        let (state, key, request, generation, result, payload, job, txid, next_at) = tx.query_row(
            "SELECT state,work_key,request,generation,result,payload,job_id,txid,next_at
             FROM operations WHERE id=?1",
            [op.id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )?;
        ensure!(
            key == op.key
                && serde_json::from_str::<Value>(&request)? == op.request
                && generation == op.generation,
            "native completion immutable operation mismatch"
        );
        if let Some(retained) = &record.completion {
            ensure!(
                retained == completion,
                "conflicting model completion replacement"
            );
            ensure!(
                state == op.state
                    && result
                        .map(|value| serde_json::from_str::<Value>(&value))
                        .transpose()?
                        == op.result
                    && payload
                        .map(|value| serde_json::from_str::<Value>(&value))
                        .transpose()?
                        == op.payload
                    && job == op.job_id
                    && txid == op.txid
                    && next_at == op.next_at,
                "conflicting finalized model transition"
            );
            Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
            tx.commit()?;
            Self::transition_committed(op, &op.state, binding.binding_revision);
            return Ok(());
        }
        ensure!(
            state == "generating" && op.persisted_state.borrow().as_str() == "generating",
            "native completion requires generating operation"
        );
        ensure!(
            job.is_none() && txid.is_none() && op.job_id.is_none() && op.txid.is_none(),
            "native completion cannot create protocol effects"
        );
        ensure!(
            record.launch.is_some()
                || (completion.execution == NativeExecution::NotStarted
                    && completion.inference_spawned_at.is_none()),
            "native completion has no launch admission"
        );
        let target = match (completion.execution, completion.outcome) {
            (NativeExecution::Completed, NativeOutcome::Captured) => {
                ensure!(op.result.is_some(), "captured model result missing");
                "generated"
            }
            (NativeExecution::Completed, NativeOutcome::Invalid) => "rejected",
            (NativeExecution::NotStarted, NativeOutcome::NotStarted) => "prelaunch_failed",
            (NativeExecution::Unknown, NativeOutcome::Unknown) => "model_unknown",
            _ => bail!("contradictory native completion certainty"),
        };
        ensure!(
            op.state == target || op.state == "discarded",
            "native completion state mismatch"
        );
        ensure!(
            if op.state == "generated" {
                op.payload.is_some()
            } else {
                op.payload.is_none()
            },
            "native completion payload state mismatch"
        );
        record.completion = Some(completion.clone());
        replace_attempt_in(&tx, op.id, &previous, &record)?;
        // No current-control admission check: safely sourced results survive fences.
        let revision = Self::save_transition_in(&tx, op, event, &op.state, None)?;
        persist_supersession_reason_in(&tx, op.id, supersession_reason)?;
        persist_timeout_attribution_in(&tx, op.id, timeout_attribution)?;
        Self::continuity_in(&tx, &self.binding, &self.writer_path, &self.database_file)?;
        tx.commit()?;
        Self::transition_committed(op, &op.state, revision);
        Ok(())
    }

    pub(crate) fn model_attempt(&self, id: i64) -> Result<Option<ModelAttemptRecord>> {
        Ok(read_attempt_in(&self.db, id)?.map(|(_, record)| record))
    }

    pub(crate) fn operation_config_current(
        &self,
        config: &Config,
        binding: &OperationBinding,
    ) -> Result<bool> {
        Self::operation_config_current_in(&self.db, config, binding)
    }

    /// Fresh admission may use an old unsent capture, never retag its producer.
    /// Discarded work and previously dispatched work cannot gain this exception.
    pub(super) fn operation_config_current_in(
        db: &Connection,
        config: &Config,
        binding: &OperationBinding,
    ) -> Result<bool> {
        if !Self::validate_operation_binding_in(db, binding)? {
            return Ok(false);
        }
        let (state, generation_current, revision, producer_revision, dispatched): (
            String,
            bool,
            String,
            Option<String>,
            bool,
        ) = db.query_row(
            "SELECT o.state,o.generation=c.generation,o.revision,
                    json_extract(e.policy,'$.producer_revision'),e.dispatch_sequence IS NOT NULL
                 FROM operations o JOIN control c ON c.singleton=1
                 LEFT JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=?1",
            [binding.operation_id],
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
        if !generation_current
            || !matches!(
                state.as_str(),
                "loop_active" | "generating" | "generated" | "prepared" | "retry"
            )
        {
            return Ok(false);
        }
        if state == "loop_active" {
            return Self::answerloop_run_active_in(db, config, binding.operation_id);
        }
        if binding.lane_id == LaneId::Answer
            && !Self::verify_answerloop_origin_in(db, config, binding.operation_id, None)?
        {
            return Ok(false);
        }
        if revision == config.lane_revision(binding.lane_id)? {
            return Ok(true);
        }
        if dispatched || binding.lane_id == LaneId::Mine {
            return Ok(false);
        }
        if binding.lane_id == LaneId::Answer {
            match Self::answerloop_origin_root_in(db, binding.operation_id) {
                Ok(Some(_)) => {
                    // verify_answerloop_origin_in above already verified active AnswerLoop config,
                    // root producer_revision, unretired status, and winner_proof_digest.
                    return Ok(true);
                }
                Ok(None) => {}
                Err(_) => return Ok(false),
            }
        }
        if producer_revision.as_deref() != Some(config.producer_revision(binding.lane_id)?.as_str())
        {
            return Ok(false);
        }
        let Some((_, record)) = read_attempt_in(db, binding.operation_id)? else {
            // Legacy producers have no immutable input/route proof.
            return Ok(false);
        };
        validate_bound_attempt_in(db, binding, &record)?;
        Ok(if state == "generating" {
            record.launch.is_none() && record.completion.is_none()
        } else {
            record.completion.as_ref().is_some_and(|completion| {
                completion.execution == NativeExecution::Completed
                    && completion.outcome == NativeOutcome::Captured
            })
        })
    }

    /// Called inside the existing startup recovery transaction, before its
    /// generating -> model_unknown transition. Never changes retry eligibility.
    pub(super) fn recover_interrupted_model(db: &Connection) -> Result<()> {
        ensure!(
            !db.is_autocommit(),
            "model recovery requires the recovery transaction"
        );
        let mut statement = db.prepare(
            "SELECT o.id FROM operations o JOIN operation_evidence e ON e.operation_id=o.id
             WHERE o.state='generating' AND e.model_attempt IS NOT NULL ORDER BY o.id",
        )?;
        let ids = statement
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        for id in ids {
            let (previous, mut record) =
                read_attempt_in(db, id)?.context("model producer disappeared during recovery")?;
            if record.completion.is_some() {
                continue;
            }
            ensure!(
                record.producer.operation.operation_id == id,
                "model recovery operation mismatch"
            );
            validate_bound_attempt_in(db, &record.producer.operation, &record)?;
            let launched = record.launch.is_some();
            record.completion = Some(NativeAttemptCompletion {
                phase: NativePhase::Recovery,
                execution: if launched {
                    NativeExecution::Unknown
                } else {
                    NativeExecution::NotStarted
                },
                outcome: if launched {
                    NativeOutcome::Unknown
                } else {
                    NativeOutcome::NotStarted
                },
                reason_code: NativeReasonCode::Interrupted,
                grade_failure: None,
                select_failure: None,
                process_failure: None,
                collected_at: Some(now()),
                preflight_started_at: None,
                inference_spawned_at: None,
                reported: Default::default(),
                cancellation: CancellationEvidence {
                    requested_at: None,
                    local_process_stop: LocalProcessStop::Unknown,
                    remote_run_stop: if launched {
                        RemoteRunStop::Unknown
                    } else {
                        RemoteRunStop::NotRequested
                    },
                },
            });
            replace_attempt_in(db, id, &previous, &record)?;
        }
        Self::recover_interrupted_answerloop_in(db)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "model_attempt_tests.rs"]
mod tests;
