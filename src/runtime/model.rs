use super::*;
use crate::runtime::answer::AnswerInputMatch;
use crate::runtime::judge::GradeInputMatch;
use crate::solver::contract::*;
use crate::solver::{
    InferenceStart, PendingLaunch, PreflightCompletion, PreflightStart, ReceivedInference,
    start_preflight,
};
use crate::store::{LaneAdmissionContext, ModelAttemptRequest, ModelProducerDraft};

struct PreparedModelCapture {
    is_spool_busy: bool,
    result_json: Option<Value>,
    payload: Option<Value>,
    err_code: Option<NativeReasonCode>,
    evidence: NativeAttemptCompletion,
    timeout_attribution: Option<TimeoutAttribution>,
}

impl PreparedModelCapture {
    fn from_completion(work: &ModelWork, mut completion: NativeCompletion) -> Result<Self> {
        let is_spool_busy = matches!(completion.result, Err(NativeReasonCode::SpoolBusy));
        let mut result_json = None;
        let mut payload = None;
        let mut err_code = None;
        match completion.result {
            Ok(artifact) => {
                let result = artifact.into_result();
                result_json = Some(serde_json::to_value(&result)?);
                let role = match &work.request {
                    NativeRequest::Answer(_) => ModelRole::Answer,
                    NativeRequest::Grade(_) => ModelRole::Judge,
                    NativeRequest::Sharpen(_) | NativeRequest::Select(_) => {
                        unreachable!("AnswerLoop slots use AnswerLoop executor")
                    }
                };
                match model_payload(role, work.request.request(), &result) {
                    Ok(valid) => payload = Some(valid),
                    Err(_) => {
                        completion.evidence.phase = NativePhase::ArtifactValidation;
                        completion.evidence.outcome = NativeOutcome::Invalid;
                        completion.evidence.reason_code = NativeReasonCode::NativeArtifactInvalid;
                    }
                }
            }
            Err(code) => err_code = Some(code),
        }
        Ok(Self {
            is_spool_busy,
            result_json,
            payload,
            err_code,
            evidence: completion.evidence,
            timeout_attribution: completion.diagnostics.timeout_attribution,
        })
    }
}

enum Stage {
    Preflight {
        task: tokio::task::JoinHandle<()>,
        result: oneshot::Receiver<PreflightCompletion>,
    },
    Pending,
    Admitting,
    Running {
        task: tokio::task::JoinHandle<()>,
        result: oneshot::Receiver<ReceivedInference>,
    },
    PendingCapture(Box<PreparedModelCapture>),
}
struct ModelWork {
    op: Operation,
    request: NativeRequest,
    challenge_fingerprint: Option<String>,
    producer: ModelProducerProvenance,
    stage: Stage,
    pending: Option<PendingLaunch>,
    preflight_started_at: Option<i64>,
    inference_spawned_at: Option<i64>,
}
impl Drop for ModelWork {
    fn drop(&mut self) {
        match &self.stage {
            Stage::Preflight { task, .. } | Stage::Running { task, .. } => task.abort(),
            Stage::Pending | Stage::Admitting | Stage::PendingCapture(_) => {}
        }
    }
}
#[derive(Default)]
struct ModelSlot {
    work: Option<ModelWork>,
    setup_rejected: bool,
}
#[derive(Default)]
pub(in crate::runtime) struct AnswerModelSlot(ModelSlot);
#[derive(Default)]
pub(in crate::runtime) struct GradeModelSlot(ModelSlot);
macro_rules! role_slot {
    ($slot:ident, $task:ident, $variant:ident) => {
        impl $slot {
            pub(in crate::runtime) fn occupied(&self) -> bool {
                self.0.work.is_some()
            }
            pub(in crate::runtime) fn busy(&self) -> bool {
                self.0
                    .work
                    .as_ref()
                    .is_some_and(|work| !matches!(work.stage, Stage::Pending))
            }
            pub(in crate::runtime) fn has_pending_capture(&self) -> bool {
                self.0.has_pending_capture()
            }
            pub(in crate::runtime) fn pending_work(&self) -> Option<PendingWorkRef<'_, $task>> {
                let work = self.0.work.as_ref()?;
                if !matches!(work.stage, Stage::Pending) {
                    return None;
                }
                let NativeRequest::$variant(task) = &work.request else {
                    unreachable!("role-bound model slot")
                };
                work.pending.as_ref()?;
                Some(PendingWorkRef {
                    key: ModelSlot::key(work),
                    task,
                    producer: &work.producer,
                })
            }
        }
    };
}
role_slot!(AnswerModelSlot, AnswerTask, Answer);
role_slot!(GradeModelSlot, GradeTask, Grade);
impl AnswerModelSlot {
    pub(in crate::runtime) fn pending_challenge_fingerprint(&self) -> Option<&str> {
        self.0
            .work
            .as_ref()
            .and_then(|work| work.challenge_fingerprint.as_deref())
    }
}
impl ModelSlot {
    fn has_pending_capture(&self) -> bool {
        self.work
            .as_ref()
            .is_some_and(|work| matches!(work.stage, Stage::PendingCapture(_)))
    }
    fn key(work: &ModelWork) -> PendingWorkKey {
        PendingWorkKey {
            operation: work.producer.operation.clone(),
            request_digest: work.producer.request_digest.clone(),
        }
    }
    fn begin(
        &mut self,
        host: &mut HostContext,
        request: NativeRequest,
        fingerprint: Option<String>,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        let kind = request.request().kind;
        if self.work.is_some()
            || !host.model_allowed(kind)
            || !host.active(kind)?
            || host.store.preparation(kind)?.is_some()
            || (retry.is_none() && host.store.attempted(kind, key)?)
            || host.model_retry_blocker(kind, key)?.is_some()
            || !host.preparation_allowed(kind, request.request().epoch)?
        {
            return Ok(false);
        }
        if !host.permit_current()? {
            host.start_identity(kind)?;
            return Ok(false);
        }
        let Some((account, lane)) = host.lane_gates(kind)? else {
            return Ok(false);
        };
        host.reload()?;
        if !host.active(kind)?
            || !host.permit_current()?
            || !host.scoped_observation_current(kind, observation)?
            || (kind == LaneId::Judge && host.config.judging_assignment_excluded(key))
        {
            return Ok(false);
        }
        if let Some(original) = retry
            && !host.answer_retry_allowed(original)?
        {
            return Ok(false);
        }
        let max_attempts = host.model_attempt_limit(kind)?;
        if host.model_retry_blocker(kind, key)?.is_some()
            || !host.preparation_allowed(kind, request.request().epoch)?
        {
            return Ok(false);
        }
        let setup = host
            .config
            .model(kind)
            .zip(host.config.model_seconds(kind))
            .and_then(|(model, timeout)| {
                let selection = ModelSelection::new(model).ok()?;
                Some((model, timeout, selection))
            });
        let Some((model, timeout, selection)) = setup else {
            // There is no valid producer to journal, and no discovery or inference started.
            // Keep a bounded, lane-local diagnostic without committing or charging an attempt.
            if !self.setup_rejected {
                host.store
                    .event(NativeReasonCode::InvalidSolverSetup.as_str(), Some(kind))?;
                self.setup_rejected = true;
            }
            return Ok(false);
        };
        self.setup_rejected = false;
        let count = host.store.attempt_count(kind, key)?;
        let mut wire = request.request().clone();
        wire.id = digest(format!("{}:attempt:{}", wire.id, count + 1));
        // Validate again after binding the final immutable request identifier.
        let request = match request {
            NativeRequest::Answer(_) => NativeRequest::Answer(AnswerTask::new(wire)?),
            NativeRequest::Grade(_) => NativeRequest::Grade(GradeTask::new(wire)?),
            NativeRequest::Sharpen(_) | NativeRequest::Select(_) => {
                unreachable!("AnswerLoop slots use AnswerLoop executor, not single-shot ModelSlot")
            }
        };
        let input = json!({"solver":request.request(),"challenge_fingerprint":fingerprint});
        let stamp = host.admission_stamp(kind)?;
        let policy = host
            .config
            .preparation(kind)
            .context("model preparation missing")?;
        let entry_policy = host
            .once
            .as_ref()
            .and_then(|plan| plan.entry_config.preparation(kind));
        let retry_uncertain =
            policy.retry_uncertain && entry_policy.is_none_or(|entry| entry.retry_uncertain);
        let uncertain_replacements =
            entry_policy.map_or(policy.max_uncertain_replacements_per_work, |entry| {
                policy
                    .max_uncertain_replacements_per_work
                    .min(entry.max_uncertain_replacements_per_work)
            });
        let captured = json!({"model":model,"lane_revision":stamp.lane_config_revision,
            "producer_revision":host.config.producer_revision(kind)?,
            "model_seconds":timeout,"attempt":count+1,"retry_uncertain":retry_uncertain,
            "max_uncertain_replacements_per_work":uncertain_replacements,
            "max_attempts_per_work":max_attempts,"configured_max_attempts_per_work":policy.max_attempts_per_work});
        let draft = ModelProducerDraft {
            task_kind: if kind == LaneId::Answer {
                "answer"
            } else {
                "grade"
            }
            .into(),
            request_id: request.request().id.clone(),
            request_digest: request.digest()?,
            lane_config_revision: stamp.lane_config_revision.clone(),
            requested: selection.clone(),
            preflight_admission: stamp.clone(),
        };
        let Some((op, producer)) = host.store.begin_model_attempt(
            LaneAdmissionContext {
                config: &host.config,
                account: &account,
                lane_guard: &lane,
                stamp: &stamp,
            },
            ModelAttemptRequest {
                lane: kind,
                key,
                request: &input,
                retry: retry.map(|op| (op, false)),
                policy: &captured,
                draft,
            },
        )?
        else {
            return Ok(false);
        };
        let mut work = ModelWork {
            op,
            request,
            challenge_fingerprint: fingerprint,
            producer,
            stage: Stage::Admitting,
            pending: None,
            preflight_started_at: None,
            inference_spawned_at: None,
        };
        if let Some(plan) = host.once.as_mut() {
            plan.lane_mut(kind).model = false;
        }
        // A committed producer is not proof that the input is still fresh after SQLite waits.
        let current = Self::final_start_current(host, &work, observation);
        if !matches!(current, Ok(true)) {
            Self::finish_not_started(host, &work, "model_preflight_no_longer_current", None)?;
            current?;
            return Ok(true);
        }
        // Both gates remain owned until the synchronous boundary owns the discovery child.
        let started = start_preflight(
            work.request.clone(),
            selection,
            Duration::from_secs(timeout),
        );
        match started {
            PreflightStart::Started(flight) => {
                work.preflight_started_at = Some(flight.preflight_started_at());
                drop(lane);
                drop(account);
                let (sender, result) = oneshot::channel();
                let wake = Arc::clone(&host.wake);
                let preflight = flight.collect_for_host(&host.config_path, &host.config);
                let task = tokio::spawn(async move {
                    let _ = sender.send(preflight.await);
                    wake.notify_one();
                });
                work.stage = Stage::Preflight { task, result };
                self.work = Some(work);
            }
            PreflightStart::Finished(completion) => {
                drop(lane);
                drop(account);
                self.capture_or_retain(host, work, completion)?;
            }
        }
        Ok(true)
    }
    fn collect(&mut self, host: &mut HostContext) -> Result<()> {
        if self.has_pending_capture() {
            let _ = self.try_flush_pending_capture(host)?;
            return Ok(());
        }
        if let Some(work) = self.work.as_ref()
            && matches!(work.stage, Stage::Pending)
            && Self::pending_expired(work)
        {
            let key = Self::key(work);
            return self.retire(host, &key, "model_execution_deadline_expired", None);
        }
        if let Some(work) = self.work.as_ref()
            && matches!(work.stage, Stage::Pending)
            && (work.op.generation != host.store.control()?.generation
                || work.producer.preflight_admission.authority_epoch != host.authority_epoch
                || work.producer.lane_config_revision != host.config.lane_revision(work.op.kind)?
                || host.config.mode(work.op.kind) == Mode::Off)
        {
            let key = Self::key(work);
            return self.retire(host, &key, "model_origin_no_longer_current", None);
        }
        let Some(work) = self.work.as_mut() else {
            return Ok(());
        };
        let completion = match &mut work.stage {
            Stage::Preflight { result, .. } => match result.try_recv() {
                Ok(PreflightCompletion::Pending(pending)) => {
                    host.store.capture_model_pending(
                        work.op.id,
                        u64::try_from(pending.remaining_execution_budget().as_millis())
                            .context("model budget exceeds journal range")?,
                        pending.execution_deadline().unix_seconds,
                    )?;
                    work.pending = Some(pending);
                    work.stage = Stage::Pending;
                    if Self::pending_expired(work) {
                        let key = Self::key(work);
                        return self.retire(host, &key, "model_execution_deadline_expired", None);
                    }
                    return Ok(());
                }
                Ok(PreflightCompletion::Finished(completion)) => Some(completion),
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => {
                    Some(Self::interrupted(work, false, None))
                }
            },
            Stage::Running { result, .. } => match result.try_recv() {
                Ok(received) => {
                    // Disarm Drop's task.abort() so bounded omp::cleanup (<= 250 ms EOF grace)
                    // finishes naturally instead of SIGKILLing omp on every normal completion.
                    work.stage = Stage::Admitting;
                    Some(received.finish())
                }
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => {
                    Some(Self::interrupted(work, true, None))
                }
            },
            Stage::Pending | Stage::Admitting | Stage::PendingCapture(_) => None,
        };
        if let Some(completion) = completion {
            let work = self.work.take().expect("completed model work");
            self.capture_or_retain(host, work, completion)?;
        }
        Ok(())
    }
    // Only role-specific lane match tokens reach this private common implementation.
    fn launch_matched(
        &mut self,
        host: &mut HostContext,
        key: PendingWorkKey,
        observation: Observation,
        revision: String,
    ) -> Result<()> {
        let Some(work) = self.work.as_ref() else {
            return Ok(());
        };
        if !matches!(work.stage, Stage::Pending) || Self::key(work) != key {
            return Ok(());
        }
        if Self::pending_expired(work) {
            return self.retire(host, &key, "model_execution_deadline_expired", None);
        }
        let kind = work.op.kind;
        if revision != work.producer.lane_config_revision
            || !host.scoped_observation_current(kind, &observation)?
        {
            return Ok(());
        }
        if !host.active(kind)? || !host.preparation_allowed(kind, work.request.request().epoch)? {
            return Ok(());
        }
        if !host.permit_current()? {
            host.start_identity(kind)?;
            return Ok(());
        }
        let Some((account, lane)) = host.lane_gates(kind)? else {
            return Ok(());
        };
        host.reload()?;
        let Some(permit_admit_before) = host.permit_admit_before()? else {
            return Ok(());
        };
        if !host.active(kind)?
            || std::time::Instant::now() >= permit_admit_before
            || !host.scoped_observation_current(kind, &observation)?
            || host.config.lane_revision(kind)? != work.producer.lane_config_revision
            || work.op.generation != host.store.control()?.generation
            || work.producer.preflight_admission.authority_epoch != host.authority_epoch
            || !host.preparation_allowed(kind, work.request.request().epoch)?
        {
            return Ok(());
        }
        if kind == LaneId::Answer
            && host
                .store
                .challenge_contradicts_ready(&work.op, &observation.stamp)?
        {
            drop(lane);
            drop(account);
            return self.retire(host, &key, "challenge_input_changed", Some("epoch_changed"));
        }
        let stamp = host.admission_stamp(kind)?;
        let pending = work.pending.as_ref().expect("pending model launch");
        if !pending.session_healthy() {
            drop(lane);
            drop(account);
            return self.retire(host, &key, "native_process_failed", None);
        }
        let deadline = pending.execution_deadline();
        if !host.store.admit_model_launch(
            LaneAdmissionContext {
                config: &host.config,
                account: &account,
                lane_guard: &lane,
                stamp: &stamp,
            },
            &key.operation,
            deadline.unix_seconds,
            observation.admit_before,
        )? {
            if Self::pending_expired(self.work.as_ref().expect("pending model work")) {
                return self.retire(host, &key, "model_execution_deadline_expired", None);
            }
            return Ok(());
        }
        self.start_admitted(
            host,
            observation,
            deadline,
            permit_admit_before,
            account,
            lane,
        )
    }
    fn start_admitted(
        &mut self,
        host: &mut HostContext,
        observation: Observation,
        deadline: crate::solver::ExecutionDeadline,
        permit_admit_before: std::time::Instant,
        account: AccountAdmissionGuard,
        lane: crate::store::LaneAdmissionGuard,
    ) -> Result<()> {
        // Consume pending ownership once permission commits, even when the final bound fails.
        // An immutable launch record must never be offered for a second native start.
        let mut work = self.work.take().expect("admitted model work");
        work.stage = Stage::Admitting;
        let current = Self::final_start_current(host, &work, &observation);
        if !matches!(current, Ok(true)) || Self::pending_expired(&work) {
            if work
                .pending
                .as_ref()
                .is_some_and(PendingLaunch::has_live_preflight_child)
            {
                let _ = work.pending.take();
                let interrupted = Self::interrupted(&work, true, None);
                self.capture_or_retain(host, work, interrupted)?;
            } else {
                Self::finish_not_started(host, &work, "model_launch_no_longer_current", None)?;
            }
            current?;
            return Ok(());
        }
        let started = work
            .pending
            .take()
            .expect("pending model launch")
            .start_before(deadline, permit_admit_before.min(observation.admit_before));
        match started {
            InferenceStart::Started(flight) => {
                work.inference_spawned_at = Some(flight.inference_spawned_at());
                let (sender, result) = oneshot::channel();
                let task = flight.spawn_receiver(sender, Arc::clone(&host.wake), (lane, account));
                work.stage = Stage::Running { task, result };
                self.work = Some(work);
            }
            InferenceStart::Finished(completion) => {
                drop(lane);
                drop(account);
                self.capture_or_retain(host, work, *completion)?;
            }
        }
        Ok(())
    }
    fn pending_expired(work: &ModelWork) -> bool {
        work.pending.as_ref().is_some_and(|pending| {
            let deadline = pending.execution_deadline();
            tokio::time::Instant::now() >= deadline.at || now() >= deadline.unix_seconds
        })
    }
    fn final_start_current(
        host: &HostContext,
        work: &ModelWork,
        observation: &Observation,
    ) -> Result<bool> {
        let kind = work.op.kind;
        if !host.active(kind)?
            || host.config.lane_revision(kind)? != work.producer.lane_config_revision
            || work.op.generation != host.store.control()?.generation
            || work.producer.preflight_admission.authority_epoch != host.authority_epoch
        {
            return Ok(false);
        }
        host.store.continuity()?;
        if kind == LaneId::Answer
            && host
                .store
                .challenge_contradicts_ready(&work.op, &observation.stamp)?
        {
            return Ok(false);
        }
        Ok(host.permit_current()? && host.scoped_observation_current(kind, observation)?)
    }
    fn retire(
        &mut self,
        host: &mut HostContext,
        key: &PendingWorkKey,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        let Some(work) = self.work.as_ref() else {
            return Ok(());
        };
        if Self::key(work) != *key || !matches!(work.stage, Stage::Pending) {
            return Ok(());
        }
        let work = self.work.take().expect("retired pending model work");
        Self::finish_not_started(host, &work, reason, detail)
    }
    fn finish_not_started(
        host: &mut HostContext,
        work: &ModelWork,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        let mut completion = Self::interrupted(work, false, None);
        if work.pending.is_some() {
            completion.evidence.phase = NativePhase::Inference;
        }
        completion.evidence.reason_code = NativeReasonCode::PendingRetired;
        completion.result = Err(NativeReasonCode::PendingRetired);
        let mut op = host
            .store
            .operation(work.op.id)?
            .context("pending operation missing")?;
        op.state = "discarded".into();
        op.next_at = model_retry_deadline(host, &op)?;
        host.store.finish_model_attempt_with_diagnostics(
            &work.producer.operation,
            &op,
            &completion.evidence,
            reason,
            detail,
            None,
        )
    }
    fn interrupted(work: &ModelWork, running: bool, cancelled_at: Option<i64>) -> NativeCompletion {
        NativeCompletion {
            result: Err(NativeReasonCode::Interrupted),
            evidence: NativeAttemptCompletion {
                phase: if running {
                    NativePhase::Inference
                } else {
                    NativePhase::Preflight
                },
                execution: if running {
                    NativeExecution::Unknown
                } else {
                    NativeExecution::NotStarted
                },
                outcome: if running {
                    NativeOutcome::Unknown
                } else {
                    NativeOutcome::NotStarted
                },
                reason_code: NativeReasonCode::Interrupted,
                grade_failure: None,
                select_failure: None,
                process_failure: None,
                collected_at: Some(now()),
                preflight_started_at: work.preflight_started_at,
                inference_spawned_at: work.inference_spawned_at,
                reported: Default::default(),
                cancellation: CancellationEvidence {
                    requested_at: cancelled_at,
                    local_process_stop: if cancelled_at.is_some() {
                        LocalProcessStop::Unknown
                    } else {
                        LocalProcessStop::NotRequested
                    },
                    remote_run_stop: if running {
                        RemoteRunStop::Unknown
                    } else {
                        RemoteRunStop::NotRequested
                    },
                },
            },
            diagnostics: Default::default(),
        }
    }
    fn capture_or_retain(
        &mut self,
        host: &mut HostContext,
        mut work: ModelWork,
        completion: NativeCompletion,
    ) -> Result<()> {
        let prepared = PreparedModelCapture::from_completion(&work, completion)?;
        work.stage = Stage::PendingCapture(Box::new(prepared));
        self.work = Some(work);
        let _ = self.try_flush_pending_capture(host)?;
        Ok(())
    }

    fn try_flush_pending_capture(&mut self, host: &mut HostContext) -> Result<bool> {
        let Some(work) = self.work.take() else {
            return Ok(true);
        };
        let Stage::PendingCapture(prepared) = &work.stage else {
            self.work = Some(work);
            return Ok(true);
        };
        match Self::persist_prepared_capture(host, &work, prepared) {
            Ok(committed_kind) => {
                if let Some(kind) = committed_kind {
                    if prepared.is_spool_busy {
                        let idx = kind as usize;
                        host.spool_busy_streak[idx] = host.spool_busy_streak[idx].saturating_add(1);
                    } else {
                        // Reset busy streaks once any model attempt commits and wake any sibling
                        // lane waiting on a shared single-slot spool.
                        host.spool_busy_streak = [0; LaneId::COUNT];
                        if host
                            .config
                            .model(kind)
                            .is_some_and(|m| m.harness == crate::config::Harness::Spool)
                        {
                            host.wake.notify_one();
                        }
                    }
                }
                Ok(true)
            }
            Err(error) if is_transient_sqlite_error(&error) => {
                self.work = Some(work);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn persist_prepared_capture(
        host: &mut HostContext,
        work: &ModelWork,
        prepared: &PreparedModelCapture,
    ) -> Result<Option<LaneId>> {
        let Some(mut op) = host.store.operation(work.op.id)? else {
            return Ok(None);
        };
        if op.state != "generating" || op.binding_revision != work.op.binding_revision {
            return Ok(None);
        }
        let event = match prepared.err_code {
            None => {
                op.result = prepared.result_json.clone();
                if op.generation != host.store.control()?.generation
                    || host.config.mode(op.kind) == Mode::Off
                    || (op.kind == LaneId::Judge
                        && host.config.judging_assignment_excluded(&op.key))
                {
                    op.state = "discarded".into();
                    "late_model_result_discarded"
                } else if let Some(payload) = &prepared.payload {
                    op.payload = Some(payload.clone());
                    op.state = "generated".into();
                    "model_result_captured"
                } else {
                    op.state = "rejected".into();
                    op.next_at = model_retry_deadline(host, &op)?;
                    "model_result_invalid"
                }
            }
            Some(code) => {
                op.state = match (prepared.evidence.execution, prepared.evidence.outcome) {
                    (NativeExecution::NotStarted, _) => "prelaunch_failed",
                    (NativeExecution::Completed, NativeOutcome::Invalid) => "rejected",
                    _ => "model_unknown",
                }
                .into();
                op.next_at = if code == NativeReasonCode::SpoolBusy {
                    spool_busy_retry_deadline_peek(host, op.kind)
                } else {
                    model_retry_deadline(host, &op)?
                };
                code.as_str()
            }
        };
        host.store.finish_model_attempt_with_diagnostics(
            &work.producer.operation,
            &op,
            &prepared.evidence,
            event,
            None,
            prepared.timeout_attribution,
        )?;
        Ok(Some(op.kind))
    }

    async fn cancel(
        &mut self,
        host: &mut HostContext,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        // Drain non-Running completions without advancing pending work; for Running,
        // abort and await the task before draining any published terminal so cancel()
        // never detaches an active omp cleanup process.
        if !matches!(
            self.work.as_ref().map(|w| &w.stage),
            Some(Stage::Running { .. } | Stage::PendingCapture(_))
        ) {
            self.collect(host)?;
        }
        if !self.has_pending_capture()
            && let Some(mut work) = self.work.take()
        {
            let running = matches!(work.stage, Stage::Running { .. } | Stage::Admitting);
            let cancelled = now();
            match &mut work.stage {
                Stage::Preflight { task, .. } | Stage::Running { task, .. } => {
                    task.abort();
                    let _ = tokio::time::timeout_at(deadline, task).await;
                }
                Stage::Pending | Stage::Admitting | Stage::PendingCapture(_) => {}
            }
            // Published omp evidence is checked here, on the same owner that
            // classifies interruption. Process cleanup cannot erase that evidence.
            let completion = match &mut work.stage {
                Stage::Preflight { result, .. } => match result.try_recv() {
                    Ok(PreflightCompletion::Finished(completion)) => completion,
                    Ok(PreflightCompletion::Pending(pending)) => {
                        work.preflight_started_at = Some(pending.preflight_started_at());
                        Self::interrupted(&work, false, Some(cancelled))
                    }
                    Err(_) => Self::interrupted(&work, false, Some(cancelled)),
                },
                Stage::Running { result, .. } => result
                    .try_recv()
                    .map(ReceivedInference::finish)
                    .unwrap_or_else(|_| Self::interrupted(&work, true, Some(cancelled))),
                _ => Self::interrupted(&work, running, None),
            };
            let prepared = PreparedModelCapture::from_completion(&work, completion)?;
            work.stage = Stage::PendingCapture(Box::new(prepared));
            self.work = Some(work);
        }
        let mut attempted = false;
        while self.has_pending_capture() {
            let now_inst = tokio::time::Instant::now();
            if attempted && now_inst >= deadline {
                anyhow::bail!("model capture deferred until shutdown deadline");
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            host.store
                .set_busy_timeout(remaining.min(Duration::from_millis(250)));
            let flushed = self.try_flush_pending_capture(host);
            host.store.set_busy_timeout(Duration::from_secs(5));
            attempted = true;
            if flushed? {
                return Ok(());
            }
            let now_after = tokio::time::Instant::now();
            if now_after >= deadline {
                anyhow::bail!("model capture deferred until shutdown deadline");
            }
            let retry_at = (now_after + Duration::from_millis(25)).min(deadline);
            tokio::time::sleep_until(retry_at).await;
        }
        Ok(())
    }
}
fn spool_busy_retry_deadline_peek(host: &mut HostContext, kind: LaneId) -> i64 {
    const SCHEDULE: [u64; 4] = [5, 10, 20, 30];
    let idx = kind as usize;
    let streak = host.spool_busy_streak[idx];
    let base = SCHEDULE[usize::try_from(streak).unwrap_or(3).min(SCHEDULE.len() - 1)];
    let jitter = host.jitter(kind, "spool-busy").min(2);
    not_before(base.saturating_add(jitter))
}

fn model_retry_deadline(host: &HostContext, op: &Operation) -> Result<i64> {
    let schedule = host.config.schedule(op.kind);
    let attempts = host.store.attempt_count(op.kind, &op.key)?;
    let multiplier = 1_u64
        .checked_shl(attempts.saturating_sub(1))
        .unwrap_or(u64::MAX);
    Ok(not_before(
        schedule
            .retry_seconds
            .saturating_mul(multiplier)
            .min(schedule.backoff_max_seconds.max(schedule.retry_seconds))
            .saturating_add(host.jitter(op.kind, "model-retry")),
    ))
}
impl HostContext {
    pub(in crate::runtime) fn begin_answer_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        task: AnswerTask,
        fingerprint: String,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        if let Some(op) = retry {
            self.scoped_binding(LaneId::Answer, op)?;
        }
        slot.0.begin(
            self,
            NativeRequest::Answer(task),
            Some(fingerprint),
            key,
            retry,
            observation,
        )
    }
    pub(in crate::runtime) fn begin_grade_model(
        &mut self,
        slot: &mut GradeModelSlot,
        task: GradeTask,
        key: &str,
        observation: &Observation,
    ) -> Result<bool> {
        slot.0.begin(
            self,
            NativeRequest::Grade(task),
            None,
            key,
            None,
            observation,
        )
    }
    pub(in crate::runtime) fn collect_answer_model(
        &mut self,
        slot: &mut AnswerModelSlot,
    ) -> Result<()> {
        slot.0.collect(self)
    }
    pub(in crate::runtime) fn collect_grade_model(
        &mut self,
        slot: &mut GradeModelSlot,
    ) -> Result<()> {
        slot.0.collect(self)
    }
    pub(in crate::runtime) fn launch_answer_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        matched: AnswerInputMatch,
    ) -> Result<()> {
        let (key, observation, revision) = matched.into_parts();
        slot.0.launch_matched(self, key, observation, revision)
    }
    pub(in crate::runtime) fn launch_grade_model(
        &mut self,
        slot: &mut GradeModelSlot,
        matched: GradeInputMatch,
    ) -> Result<()> {
        let (key, observation, revision) = matched.into_parts();
        slot.0.launch_matched(self, key, observation, revision)
    }
    pub(in crate::runtime) fn retire_answer_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        key: &PendingWorkKey,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        slot.0.retire(self, key, reason, detail)
    }
    pub(in crate::runtime) fn retire_grade_model(
        &mut self,
        slot: &mut GradeModelSlot,
        key: &PendingWorkKey,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        slot.0.retire(self, key, reason, detail)
    }
    pub(in crate::runtime) async fn cancel_answer_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        slot.0.cancel(self, deadline).await
    }
    pub(in crate::runtime) async fn cancel_grade_model(
        &mut self,
        slot: &mut GradeModelSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        slot.0.cancel(self, deadline).await
    }
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;

#[cfg(test)]
mod route_tests {
    use super::*;
    use crate::config::Harness;
    use crate::runtime::host::tests::{fixture_with, identity_fixture, observation, task_request};

    #[test]
    fn malformed_omp_reload_retains_the_last_route_and_recovers_when_corrected() {
        let (_temp, mut host, _stop) = fixture_with(Config::default());
        let previous = host.config.revision().unwrap();
        let mut candidate = host.config.clone();
        candidate.capabilities.answer.model.harness = Harness::Omp;
        candidate.capabilities.answer.model.executable = "omp".into();
        std::fs::write(&host.config_path, toml::to_string(&candidate).unwrap()).unwrap();
        host.reload().unwrap();
        assert!(host.reload_blocked);
        assert_eq!(host.config.revision().unwrap(), previous);

        candidate.capabilities.answer.model.model = "fixture/namespace/model".into();
        candidate.capabilities.answer.model.reasoning = "max".into();
        std::fs::write(&host.config_path, toml::to_string(&candidate).unwrap()).unwrap();
        host.reload().unwrap();
        assert!(!host.reload_blocked);
        assert_eq!(
            host.config.revision().unwrap(),
            candidate.revision().unwrap()
        );
    }

    #[tokio::test]
    async fn invalid_model_setup_records_a_lane_event_without_an_attempt() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.judge.mode = Mode::Active;
        let route = &mut config.capabilities.answer.model;
        route.harness = Harness::Omp;
        route.model = "fixture/namespace/model".into();
        // A native setup bound remains defensive even after config parsing succeeded.
        route.executable = "x".repeat(4097).into();
        let (_temp, mut host, _stop) = fixture_with(config);
        identity_fixture(&mut host, &listener).await;
        let observed = observation(&host, LaneId::Answer);
        let mut slot = AnswerModelSlot::default();
        for _ in 0..2 {
            let task = AnswerTask::new(task_request(&host, LaneId::Answer)).unwrap();
            assert!(
                !host
                    .begin_answer_model(
                        &mut slot,
                        task,
                        "fingerprint".into(),
                        "8:invalid",
                        None,
                        &observed,
                    )
                    .unwrap()
            );
        }
        assert!(!slot.occupied());
        assert!(host.active(LaneId::Judge).unwrap());
        let db = rusqlite::Connection::open(host.config.state_dir.join("state.sqlite3")).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM operations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let diagnostics: i64 = db
            .query_row(
                "SELECT count(*) FROM events WHERE code=?1 AND kind='answer' AND operation_id IS NULL",
                [NativeReasonCode::InvalidSolverSetup.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(diagnostics, 1);
    }
}
