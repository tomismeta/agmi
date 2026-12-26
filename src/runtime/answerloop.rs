use super::*;
use crate::answerloop::{
    LoopDirective, PresentationOrder, SelectVerdict, SlotDecision, SlotExecution, SlotOutcome,
    Stage, StopReason, derive_incumbent, next_directive,
};
use crate::config::EffectiveAnswerLoop;
use crate::runtime::answer::{LoopInput, PendingTarget, challenge_matches};
use crate::solver::contract::*;
use crate::solver::{
    InferenceStart, PendingLaunch, PreflightCompletion, PreflightStart, ReceivedInference,
    SelectRequest, SharpenRequest, new_invocation_id, start_preflight_with_deadline,
};
use crate::store::LaneAdmissionContext;
use crate::store::answerloop::{
    AnswerLoopRunDraft, AnswerLoopSlotOutcome, AnswerLoopSlotReservation, WinnerCommitRefusal,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct PendingLoopKey {
    pub operation: OperationBinding,
    pub slot_id: i64,
    pub request_digest: String,
}

struct PreparedSlotCapture {
    observed_route_json: Option<String>,
    execution: SlotExecution,
    outcome: SlotOutcome,
    decision: Option<SlotDecision>,
    reason_code: &'static str,
    draft_answer: Option<String>,
    select_rationale: Option<String>,
    select_failure: Option<SelectFailure>,
}

impl PreparedSlotCapture {
    fn from_completion(slot: &ActiveSlot, comp: NativeCompletion) -> Result<Self> {
        let exec = match comp.evidence.execution {
            NativeExecution::NotStarted if slot.launch_admitted => SlotExecution::Unknown,
            NativeExecution::NotStarted => SlotExecution::NotStarted,
            NativeExecution::Completed => SlotExecution::Completed,
            NativeExecution::Unknown => SlotExecution::Unknown,
        };
        match slot.stage {
            Stage::Pitch | Stage::Sharpen => {
                let mut draft_answer: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let (outcome, decision, reason_code) = match comp.result {
                    Ok(NativeArtifact::Answer(ans)) => {
                        let res = ans.into_result();
                        fallback_run_id = Some(res.run_id);
                        if let Some(answer) = res.answer {
                            draft_answer = Some(answer);
                            (
                                SlotOutcome::Captured,
                                Some(SlotDecision::CandidateValid),
                                NativeReasonCode::Captured.as_str(),
                            )
                        } else {
                            (
                                SlotOutcome::Invalid,
                                Some(SlotDecision::CandidateInvalid),
                                NativeReasonCode::NativeArtifactInvalid.as_str(),
                            )
                        }
                    }
                    _ => match exec {
                        SlotExecution::NotStarted => (
                            SlotOutcome::NotStarted,
                            None,
                            comp.evidence.reason_code.as_str(),
                        ),
                        SlotExecution::Completed => (
                            SlotOutcome::Invalid,
                            Some(SlotDecision::CandidateInvalid),
                            comp.evidence.reason_code.as_str(),
                        ),
                        SlotExecution::Unknown | SlotExecution::Reserved => (
                            SlotOutcome::Unknown,
                            None,
                            comp.evidence.reason_code.as_str(),
                        ),
                    },
                };
                let mut observed_route_val = crate::solver::contract::observed_route_value(
                    &comp.evidence.reported,
                    fallback_run_id.as_deref(),
                );
                if let Some(attr) = comp.diagnostics.timeout_attribution {
                    let obj = observed_route_val.get_or_insert_with(|| json!({}));
                    obj["timeout_attribution"] =
                        AnswerLoopSlot::timeout_attribution_json(attr, slot.stage);
                }
                let observed_route_json = observed_route_val
                    .map(|v| serde_json::to_string(&v))
                    .transpose()?;
                let final_exec = if draft_answer.is_some() {
                    SlotExecution::Completed
                } else {
                    exec
                };
                Ok(Self {
                    observed_route_json,
                    execution: final_exec,
                    outcome,
                    decision,
                    reason_code,
                    draft_answer,
                    select_rationale: None,
                    select_failure: None,
                })
            }
            Stage::Select => {
                let order = slot
                    .presentation_order
                    .context("select slot missing presentation order")?;
                let mut select_rationale: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let (final_exec, outcome, decision, reason_code) = match comp.result {
                    Ok(NativeArtifact::Select(sel)) => {
                        fallback_run_id = Some(sel.run_id);
                        let verdict = SelectVerdict {
                            choice: sel.choice,
                            reason_code: sel.reason_code,
                            grade_a: sel.grade_a,
                            grade_b: sel.grade_b,
                            preserves_rules_a: sel.preserves_rules_a,
                            preserves_rules_b: sel.preserves_rules_b,
                        };
                        let (dec, rsn) =
                            order.resolve_verdict(verdict, slot.require_strict_upgrade);
                        select_rationale = Some(crate::answerloop::encode_select_evidence(
                            &slot.invocation_id,
                            verdict,
                            &sel.rationale,
                        ));
                        (
                            SlotExecution::Completed,
                            SlotOutcome::Captured,
                            Some(dec),
                            rsn,
                        )
                    }
                    _ => {
                        let err_code = if comp.result.is_ok() {
                            NativeReasonCode::NativeArtifactInvalid.as_str()
                        } else {
                            comp.evidence.reason_code.as_str()
                        };
                        match exec {
                            SlotExecution::NotStarted => (
                                SlotExecution::NotStarted,
                                SlotOutcome::NotStarted,
                                Some(SlotDecision::KeepIncumbent),
                                err_code,
                            ),
                            SlotExecution::Completed => (
                                SlotExecution::Completed,
                                SlotOutcome::Invalid,
                                Some(SlotDecision::KeepIncumbent),
                                err_code,
                            ),
                            SlotExecution::Unknown | SlotExecution::Reserved => (
                                SlotExecution::Unknown,
                                SlotOutcome::Unknown,
                                Some(SlotDecision::NoDecision),
                                err_code,
                            ),
                        }
                    }
                };
                let select_failure = comp.evidence.select_failure;
                let mut observed_route_val = crate::solver::contract::observed_route_value(
                    &comp.evidence.reported,
                    fallback_run_id.as_deref(),
                );
                if let Some(attr) = comp.diagnostics.timeout_attribution {
                    let obj = observed_route_val.get_or_insert_with(|| json!({}));
                    obj["timeout_attribution"] =
                        AnswerLoopSlot::timeout_attribution_json(attr, slot.stage);
                }
                if let Some(chars) = comp.diagnostics.select_rationale_chars {
                    let obj = observed_route_val.get_or_insert_with(|| json!({}));
                    obj["select_rationale_chars"] = json!(chars);
                    if let Some(limit) = comp.diagnostics.select_rationale_limit {
                        obj["select_rationale_limit"] = json!(limit);
                    }
                }
                let observed_route_json = observed_route_val
                    .map(|v| serde_json::to_string(&v))
                    .transpose()?;
                Ok(Self {
                    observed_route_json,
                    execution: final_exec,
                    outcome,
                    decision,
                    reason_code,
                    draft_answer: None,
                    select_rationale,
                    select_failure,
                })
            }
        }
    }
}

enum SlotFlight {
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
    PendingCapture(Box<PreparedSlotCapture>),
}

struct ActiveSlot {
    slot_id: i64,
    invocation_id: String,
    stage: Stage,
    presentation_order: Option<PresentationOrder>,
    require_strict_upgrade: bool,
    request_digest: String,
    flight: SlotFlight,
    pending: Option<PendingLaunch>,
    launch_admitted: bool,
    preflight_started_at: Option<i64>,
    inference_spawned_at: Option<i64>,
}

impl Drop for ActiveSlot {
    fn drop(&mut self) {
        match &self.flight {
            SlotFlight::Preflight { task, .. } | SlotFlight::Running { task, .. } => task.abort(),
            SlotFlight::Pending | SlotFlight::Admitting | SlotFlight::PendingCapture(_) => {}
        }
    }
}

struct ActiveRun {
    op: Operation,
    binding: OperationBinding,
    challenge_fingerprint: String,
    request: SolverRequest,
    core_guidance: String,
    user_guidance: String,
    sharpen_guidance: String,
    select_guidance: String,
    rubric: String,
    lane_config_revision: String,
    producer_revision: String,
    authority_epoch: u64,
    run_deadline_at: i64,
    run_deadline_instant: tokio::time::Instant,
    challenge_superseded: bool,
    commit_retries: u8,
    pending_winner: Option<(i64, StopReason)>,
    eff: EffectiveAnswerLoop,
    slot: Option<ActiveSlot>,
}

#[derive(Default)]
pub(in crate::runtime) struct AnswerLoopSlot {
    run: Option<ActiveRun>,
    setup_rejected: bool,
}

impl AnswerLoopSlot {
    pub(in crate::runtime) fn occupied(&self) -> bool {
        self.run.is_some()
    }

    pub(in crate::runtime) fn has_pending_capture(&self) -> bool {
        self.run.as_ref().is_some_and(|run| {
            run.slot
                .as_ref()
                .is_some_and(|slot| matches!(slot.flight, SlotFlight::PendingCapture(_)))
        })
    }

    pub(in crate::runtime) fn busy(&self) -> bool {
        self.run.as_ref().is_some_and(|run| {
            run.slot
                .as_ref()
                .is_some_and(|slot| !matches!(slot.flight, SlotFlight::Pending))
        })
    }

    pub(in crate::runtime) fn pending_slot(&self) -> Option<PendingLoopKey> {
        let run = self.run.as_ref()?;
        let slot = run.slot.as_ref()?;
        if !matches!(slot.flight, SlotFlight::Pending) || slot.pending.is_none() {
            return None;
        }
        Some(Self::slot_key(run, slot))
    }

    fn slot_key(run: &ActiveRun, slot: &ActiveSlot) -> PendingLoopKey {
        PendingLoopKey {
            operation: run.binding.clone(),
            slot_id: slot.slot_id,
            request_digest: slot.request_digest.clone(),
        }
    }

    fn pending_expired_at(
        run_deadline_at: i64,
        run_deadline_instant: tokio::time::Instant,
    ) -> bool {
        now() >= run_deadline_at || tokio::time::Instant::now() >= run_deadline_instant
    }

    fn pending_expired(run: &ActiveRun) -> bool {
        Self::pending_expired_at(run.run_deadline_at, run.run_deadline_instant)
    }

    fn slot_launch_deadline(run: &ActiveRun) -> Option<crate::solver::ExecutionDeadline> {
        crate::solver::ExecutionDeadline::from_run_deadlines(
            Duration::from_secs(run.eff.slot_timeout_seconds),
            run.run_deadline_at,
            run.run_deadline_instant,
        )
    }

    fn begin(
        &mut self,
        host: &mut HostContext,
        challenge: &Challenge,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        let kind = LaneId::Answer;
        // Never start a fresh multi-call AnswerLoop under `--once`: the single-shot
        // command spend allowance is at most one model call per lane. A genuine 1-call
        // AnswerLoop plan stays within that allowance; already-authorized reconciliation
        // and dispatch continue unaffected.
        let once_multicall_blocked = host.once.is_some()
            && host
                .config
                .effective_answer_loop()
                .is_none_or(|eff| eff.max_calls_per_run > 1);
        if once_multicall_blocked
            || self.run.is_some()
            || !host.model_allowed(kind)
            || !host.active(kind)?
            || host.store.preparation(kind)?.is_some()
            || (retry.is_none() && host.store.attempted(kind, key)?)
            || host.model_retry_blocker(kind, key)?.is_some()
            || !host.preparation_allowed(kind, challenge.epoch)?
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
            || crate::lifecycle::update_drain_active(&host.config.state_dir)
        {
            return Ok(false);
        }
        if let Some(original) = retry
            && !host.answer_retry_allowed(original)?
        {
            return Ok(false);
        }
        let Some(eff) = host.config.effective_answer_loop() else {
            return Ok(false);
        };
        if host.once.is_some() && eff.max_calls_per_run > 1 {
            return Ok(false);
        }
        let max_attempts = host.model_attempt_limit(kind)?;
        if host.model_retry_blocker(kind, key)?.is_some()
            || !host.preparation_allowed(kind, challenge.epoch)?
        {
            return Ok(false);
        }
        let selections_ok = ModelSelection::new(&eff.pitch_model).is_ok()
            && ModelSelection::new(&eff.sharpen_model).is_ok()
            && ModelSelection::new(&eff.select_model).is_ok();
        if !selections_ok {
            if !self.setup_rejected {
                host.store
                    .event(NativeReasonCode::InvalidSolverSetup.as_str(), Some(kind))?;
                self.setup_rejected = true;
            }
            return Ok(false);
        }
        self.setup_rejected = false;

        let input = host.challenge_input(kind, challenge)?;
        let request_value = serde_json::to_value(&input)?;
        let frozen_request_json = serde_json::to_string(&request_value)?;
        let stamp = host.admission_stamp(kind)?;
        let policy = host
            .config
            .preparation(kind)
            .context("answer preparation missing")?;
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
        let producer_revision = host.config.producer_revision(kind)?;
        let captured = json!({
            "model": &host.config.capabilities.answer.model,
            "lane_revision": stamp.lane_config_revision,
            "producer_revision": producer_revision,
            "retry_uncertain": retry_uncertain,
            "max_uncertain_replacements_per_work": uncertain_replacements,
            "max_attempts_per_work": max_attempts,
            "configured_max_attempts_per_work": policy.max_attempts_per_work,
        });
        let core_guidance = host
            .config
            .capabilities
            .answer
            .model
            .core_guidance
            .to_string();
        let user_guidance = host.config.capabilities.answer.model.guidance.to_string();
        let sharpen_guidance = eff.sharpen_guidance.to_string();
        let select_guidance = eff.select_guidance.to_string();
        let rubric = eff.rubric.to_string();

        let Some(permit_admit_before) = host.permit_admit_before()? else {
            return Ok(false);
        };
        let Some((op, binding)) = host.store.begin_answerloop_preparation_with_deadlines(
            LaneAdmissionContext {
                config: &host.config,
                account: &account,
                lane_guard: &lane,
                stamp: &stamp,
            },
            AnswerLoopRunDraft {
                work_key: key,
                epoch: challenge.epoch,
                request: &request_value,
                frozen_request_json: &frozen_request_json,
                core_guidance: &core_guidance,
                user_guidance: &user_guidance,
                sharpen_guidance: &sharpen_guidance,
                select_guidance: &select_guidance,
                rubric: &rubric,
                policy: &captured,
                retry: retry.map(|op| (op, false)),
            },
            permit_admit_before,
            observation.admit_before,
        )?
        else {
            return Ok(false);
        };
        drop(lane);
        drop(account);
        let run_rec = host
            .store
            .answerloop_run(op.id)?
            .context("created answerloop run missing")?;
        let now_instant = tokio::time::Instant::now();
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let remaining_wall = u64::try_from(run_rec.run_deadline_at)
            .ok()
            .map(Duration::from_secs)
            .and_then(|cap| cap.checked_sub(wall_now))
            .unwrap_or(Duration::ZERO);
        let run_deadline_instant = now_instant
            .checked_add(remaining_wall)
            .unwrap_or(now_instant);
        self.run = Some(ActiveRun {
            op,
            binding,
            challenge_fingerprint: challenge.fingerprint.clone(),
            request: input.solver,
            core_guidance,
            user_guidance,
            sharpen_guidance,
            select_guidance,
            rubric,
            lane_config_revision: stamp.lane_config_revision,
            producer_revision,
            authority_epoch: host.authority_epoch,
            run_deadline_at: run_rec.run_deadline_at,
            run_deadline_instant,
            challenge_superseded: false,
            commit_retries: 0,
            pending_winner: None,
            eff,
            slot: None,
        });
        // Immediately kick off Slot 0 preflight in the same turn.
        self.advance(host, LoopInput::Cached(challenge, observation))?;
        Ok(true)
    }

    /// Opportunistically inspect a validated background `/challenge` snapshot while
    /// an AnswerLoop run is active. Only monotonically newer or same-epoch contradicted
    /// challenges supersede the run (stale older-epoch responses are ignored).
    fn observe_challenge(&mut self, host: &mut HostContext, challenge: &Challenge) -> Result<()> {
        let Some(run) = self.run.as_ref() else {
            return Ok(());
        };
        if challenge.epoch < run.request.epoch {
            return Ok(());
        }
        if challenge_matches(
            challenge,
            &run.request,
            Some(&run.challenge_fingerprint),
            true,
        ) {
            return Ok(());
        }
        self.supersede(host)
    }

    fn supersede(&mut self, host: &mut HostContext) -> Result<()> {
        let run = self.run.as_mut().expect("active loop");
        run.challenge_superseded = true;
        match run.slot.as_ref().map(|slot| &slot.flight) {
            None => {
                self.close_invalidated(host)?;
            }
            Some(SlotFlight::Pending) => {
                let slot = run.slot.take().expect("superseded pending loop slot");
                Self::finish_not_started_slot(host, run, &slot, "answerloop_challenge_superseded")?;
                self.close_invalidated(host)?;
            }
            // Let Preflight finish quickly (collected and retired as NotStarted without
            // launching inference) and let a single Running slot finish cleanly without
            // producing spurious `model_unknown`; `run_invalidated()` skips all remaining slots.
            Some(
                SlotFlight::Preflight { .. }
                | SlotFlight::Admitting
                | SlotFlight::Running { .. }
                | SlotFlight::PendingCapture(_),
            ) => {}
        }
        Ok(())
    }

    fn collect(&mut self, host: &mut HostContext) -> Result<()> {
        if self.has_pending_capture() {
            let _ = self.try_flush_pending_slot_capture(host)?;
            return Ok(());
        }
        let Some(run) = self.run.as_mut() else {
            return Ok(());
        };
        if let Some(slot) = run.slot.as_ref()
            && matches!(slot.flight, SlotFlight::Pending)
        {
            if Self::pending_expired(run) {
                let slot = run.slot.take().expect("expired pending loop slot");
                Self::finish_not_started_slot(
                    host,
                    run,
                    &slot,
                    NativeReasonCode::PendingRetired.as_str(),
                )?;
                self.clear_if_closed(host)?;
                return Ok(());
            }
            if Self::run_invalidated(host, run)? {
                let reason = if run.challenge_superseded {
                    "answerloop_challenge_superseded"
                } else {
                    NativeReasonCode::PendingRetired.as_str()
                };
                let slot = run.slot.take().expect("invalidated pending loop slot");
                Self::finish_not_started_slot(host, run, &slot, reason)?;
                self.close_invalidated(host)?;
                return Ok(());
            }
        }
        let run_deadline_at = run.run_deadline_at;
        let run_deadline_instant = run.run_deadline_instant;
        let mut entered_pending = false;
        let mut expired_pending = false;
        let completion = if let Some(slot) = run.slot.as_mut() {
            match &mut slot.flight {
                SlotFlight::Preflight { result, .. } => match result.try_recv() {
                    Ok(PreflightCompletion::Pending(pending)) => {
                        slot.pending = Some(pending);
                        slot.flight = SlotFlight::Pending;
                        if Self::pending_expired_at(run_deadline_at, run_deadline_instant) {
                            expired_pending = true;
                        } else {
                            entered_pending = true;
                        }
                        None
                    }
                    Ok(PreflightCompletion::Finished(comp)) => Some(comp),
                    Err(oneshot::error::TryRecvError::Empty) => None,
                    Err(oneshot::error::TryRecvError::Closed) => {
                        Some(Self::interrupted(slot, false, None))
                    }
                },
                SlotFlight::Running { result, .. } => match result.try_recv() {
                    Ok(received) => {
                        // Disarm Drop's task.abort() so bounded omp::cleanup finishes
                        // naturally rather than SIGKILLing omp on every normal slot.
                        slot.flight = SlotFlight::Admitting;
                        Some(received.finish())
                    }
                    Err(oneshot::error::TryRecvError::Empty) => None,
                    Err(oneshot::error::TryRecvError::Closed) => {
                        Some(Self::interrupted(slot, true, None))
                    }
                },
                SlotFlight::Pending | SlotFlight::Admitting | SlotFlight::PendingCapture(_) => None,
            }
        } else {
            None
        };
        if expired_pending {
            let slot = run.slot.take().expect("expired pending loop slot");
            Self::finish_not_started_slot(
                host,
                run,
                &slot,
                NativeReasonCode::PendingRetired.as_str(),
            )?;
            self.clear_if_closed(host)?;
            return Ok(());
        }
        if entered_pending {
            if Self::run_invalidated(host, run)? {
                let reason = if run.challenge_superseded {
                    "answerloop_challenge_superseded"
                } else {
                    "answerloop_origin_invalidated"
                };
                let slot = run.slot.take().expect("invalidated pending loop slot");
                Self::finish_not_started_slot(host, run, &slot, reason)?;
                self.close_invalidated(host)?;
                return Ok(());
            }
            if let Some(slot) = run.slot.as_ref() {
                host.store.capture_answerloop_slot_pending(
                    &run.binding,
                    slot.slot_id,
                    run.run_deadline_at,
                )?;
            }
        }
        if let Some(comp) = completion {
            let slot = run.slot.take().expect("completed loop slot");
            self.capture_slot_or_retain(host, slot, comp)?;
        }
        Ok(())
    }

    fn advance(&mut self, host: &mut HostContext, input: LoopInput<'_>) -> Result<()> {
        // Bound synchronous transitions per tick (e.g. immediate prelaunch failure ->
        // CommitWinner or CloseNoWinner) so we resolve cleanly without spinning.
        for _ in 0..8 {
            let Some(run) = self.run.as_mut() else {
                return Ok(());
            };
            if run.slot.is_some() {
                return Ok(());
            }
            if !self.check_run_alive(host)? {
                return Ok(());
            }
            let Some(run) = self.run.as_ref() else {
                return Ok(());
            };
            if Self::run_invalidated(host, run)? {
                self.close_invalidated(host)?;
                return Ok(());
            }
            if !host.active(LaneId::Answer)? {
                if Self::pending_expired(run) {
                    host.store.close_answerloop_without_winner(
                        &host.config,
                        &run.binding,
                        StopReason::AbortedDeadline,
                        false,
                    )?;
                    self.run = None;
                }
                return Ok(());
            }
            let run_rec = host
                .store
                .answerloop_run(run.op.id)?
                .context("active answerloop run missing")?;
            let slots = host.store.answerloop_slots(run.op.id)?;
            anyhow::ensure!(
                derive_incumbent(&slots) == run_rec.incumbent_slot_id,
                "derived answerloop incumbent disagreed with durable run state"
            );
            // If a prior commit attempt deferred on transient SQLite contention, retry that
            // exact (slot_id, stop_reason) rather than re-deciding and picking a different ending.
            if run.pending_winner.is_some() {
                self.try_commit_pending_winner(host, &slots)?;
                return Ok(());
            }
            let remaining_budget = host.store.answerloop_remaining_work_budget(
                &host.config,
                run.op.id,
                &run.op.key,
            )?;
            // If the monotonic run deadline expired (even when wall time stepped backwards),
            // feed deadline expiry directly into `next_directive` so any valid incumbent commits
            // cleanly instead of declining slot launch repeatedly.
            let effective_now = if tokio::time::Instant::now() >= run.run_deadline_instant {
                now().max(run.run_deadline_at)
            } else {
                now()
            };
            let directive = next_directive(&run_rec.plan, &slots, remaining_budget, effective_now);
            match directive {
                LoopDirective::Wait => return Ok(()),
                LoopDirective::CommitWinner {
                    slot_id,
                    stop_reason,
                } => {
                    if let Some(active) = self.run.as_mut() {
                        active.pending_winner = Some((slot_id, stop_reason));
                    }
                    self.try_commit_pending_winner(host, &slots)?;
                    return Ok(());
                }
                LoopDirective::CloseNoWinner { stop_reason } => {
                    host.store.close_answerloop_without_winner(
                        &host.config,
                        &run.binding,
                        stop_reason,
                        false,
                    )?;
                    self.run = None;
                    return Ok(());
                }
                LoopDirective::RunPitch { slot_index, .. } => {
                    let started_async = self.start_slot(
                        host,
                        input,
                        SlotPlan {
                            slot_index,
                            stage: Stage::Pitch,
                            round: 0,
                            parent_slot_id: None,
                            incumbent_slot_id: None,
                            challenger_slot_id: None,
                            presentation_order: None,
                            require_strict_upgrade: false,
                        },
                    )?;
                    if started_async {
                        return Ok(());
                    }
                }
                LoopDirective::RunSharpen {
                    slot_index,
                    round,
                    parent_slot_id,
                } => {
                    let started_async = self.start_slot(
                        host,
                        input,
                        SlotPlan {
                            slot_index,
                            stage: Stage::Sharpen,
                            round,
                            parent_slot_id: Some(parent_slot_id),
                            incumbent_slot_id: Some(parent_slot_id),
                            challenger_slot_id: None,
                            presentation_order: None,
                            require_strict_upgrade: false,
                        },
                    )?;
                    if started_async {
                        return Ok(());
                    }
                }
                LoopDirective::RunSelect {
                    slot_index,
                    round,
                    incumbent_slot_id,
                    challenger_slot_id,
                    presentation_order,
                } => {
                    let require_strict_upgrade =
                        crate::answerloop::challenger_requires_strict_upgrade(
                            &slots,
                            challenger_slot_id,
                        );
                    let started_async = self.start_slot(
                        host,
                        input,
                        SlotPlan {
                            slot_index,
                            stage: Stage::Select,
                            round,
                            parent_slot_id: None,
                            incumbent_slot_id: Some(incumbent_slot_id),
                            challenger_slot_id: Some(challenger_slot_id),
                            presentation_order: Some(presentation_order),
                            require_strict_upgrade,
                        },
                    )?;
                    if started_async {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Single unified winner-commit policy shared by normal completion, blocked-stage
    /// finalization, and `--once`. Returns `Ok(true)` when committed (or the run already
    /// closed externally), `Ok(false)` when retained for bounded transient SQLite retry,
    /// and `Err` on non-transient failure or exhausted retries.
    fn try_commit_pending_winner(
        &mut self,
        host: &mut HostContext,
        slots: &[crate::answerloop::ObservedSlot],
    ) -> Result<bool> {
        let Some((slot_id, stop_reason)) = self.run.as_ref().and_then(|r| r.pending_winner) else {
            return Ok(true);
        };
        if !crate::answerloop::winner_eligible(slots, slot_id) {
            return Err(
                WinnerCommitRefusal("winner slot failed final eligibility revalidation").into(),
            );
        }
        let executed_count = slots.iter().filter(|s| s.charges_budget()).count();
        loop {
            let (binding, winner_model) = {
                let Some(run) = self.run.as_ref() else {
                    return Ok(true);
                };
                let model = match slots.iter().find(|s| s.id == slot_id).map(|s| s.stage) {
                    Some(Stage::Sharpen) => run.eff.sharpen_model.model.clone(),
                    _ => run.eff.pitch_model.model.clone(),
                };
                (run.binding.clone(), model)
            };
            let sanitized = json!({
                "provider": "answerloop",
                "model": winner_model,
                "winner_slot_id": slot_id,
                "stop_reason": stop_reason.as_str(),
                "slots_executed": executed_count,
            });
            match host.store.commit_answerloop_winner(
                &host.config,
                &binding,
                slot_id,
                stop_reason,
                &sanitized,
            ) {
                Ok(_) => {
                    self.run = None;
                    return Ok(true);
                }
                Err(error) => {
                    let retryable = is_transient_sqlite_error(&error)
                        && self.run.as_ref().is_some_and(|r| r.commit_retries < 5);
                    if retryable {
                        if let Some(active) = self.run.as_mut() {
                            active.commit_retries = active.commit_retries.saturating_add(1);
                        }
                        if host.once.is_some() {
                            std::thread::sleep(Duration::from_millis(25));
                            continue;
                        }
                        return Ok(false);
                    }
                    if !self.check_run_alive(host)? {
                        return Ok(true);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Finalize an active run cleanly when a slot request fails prelaunch setup or
    /// `--once` cannot make further handle progress: commit any valid incumbent when
    /// active rather than crashing `run_loop` or discarding verified work via
    /// `InterruptedRecovery`. Never leaves `operations.state = 'loop_active'` orphaned.
    fn finalize_stage_blocked(&mut self, host: &mut HostContext, stage: Stage) -> Result<()> {
        let Some(op_id) = self.run.as_ref().map(|r| r.op.id) else {
            return Ok(());
        };
        if host
            .store
            .operation(op_id)?
            .is_none_or(|op| op.state != "loop_active")
        {
            self.run = None;
            return Ok(());
        }
        if Self::run_invalidated(host, self.run.as_ref().expect("active run"))? {
            self.close_invalidated(host)?;
            return Ok(());
        }
        if !host.can_persist_completed(LaneId::Answer)? {
            let (binding, stop_reason) = {
                let run = self.run.as_ref().expect("active run");
                let reason = if now() >= run.run_deadline_at
                    || tokio::time::Instant::now() >= run.run_deadline_instant
                {
                    StopReason::AbortedDeadline
                } else {
                    StopReason::InterruptedRecovery
                };
                (run.binding.clone(), reason)
            };
            host.store.close_answerloop_without_winner(
                &host.config,
                &binding,
                stop_reason,
                false,
            )?;
            self.run = None;
            return Ok(());
        }
        let slots = host.store.answerloop_slots(op_id)?;
        if let Some(inc_id) = derive_incumbent(&slots) {
            let stop_reason = match stage {
                Stage::Pitch => StopReason::PrelaunchStoppedAdditionalPitches,
                Stage::Sharpen => StopReason::PrelaunchStoppedSharpen,
                Stage::Select => StopReason::PrelaunchStoppedSelect,
            };
            if let Some(active) = self.run.as_mut() {
                active.pending_winner.get_or_insert((inc_id, stop_reason));
            }
            match self.try_commit_pending_winner(host, &slots) {
                Ok(_) => return Ok(()),
                Err(error) if is_transient_sqlite_error(&error) => {
                    // Never convert exhausted SQLite write contention into `AbortedPrelaunch`
                    // or drop the in-memory run before a durable outcome.
                    return Err(error);
                }
                Err(error) if error.downcast_ref::<WinnerCommitRefusal>().is_some() => {}
                Err(error) => return Err(error),
            }
        }
        let (binding, run_op_id) = {
            let Some(run) = self.run.as_ref() else {
                return Ok(());
            };
            (run.binding.clone(), run.op.id)
        };
        // Fallback when no incumbent exists or winner commit failed permanently (e.g.
        // missing/redacted draft): close cleanly and remove `self.run` only AFTER durable commit.
        if host
            .store
            .operation(run_op_id)?
            .is_some_and(|op| op.state == "loop_active")
        {
            let invalidated = Self::run_invalidated(host, self.run.as_ref().expect("active run"))?;
            let retired = invalidated
                && host
                    .store
                    .answerloop_run(run_op_id)?
                    .is_some_and(|r| r.retired_at.is_some());
            let reason = if retired {
                StopReason::Retired
            } else if invalidated {
                StopReason::Invalidated
            } else {
                StopReason::AbortedPrelaunch
            };
            host.store.close_answerloop_without_winner(
                &host.config,
                &binding,
                reason,
                invalidated,
            )?;
        }
        self.run = None;
        Ok(())
    }

    /// Called by `HostContext::run_loop` in `--once` mode ONLY when all lanes are idle
    /// (`!self.any_handles()`) and an AnswerLoop run is still occupied. Retires any
    /// unlaunched `Pending` slot as `NotStarted` and finalizes cleanly (committing any
    /// verified incumbent when active so `--once` can still submit it).
    fn finalize_stalled_once(&mut self, host: &mut HostContext) -> Result<()> {
        let mut blocked_stage = Stage::Pitch;
        if let Some(run) = self.run.as_mut()
            && let Some(slot) = run.slot.as_ref()
            && matches!(slot.flight, SlotFlight::Pending)
        {
            let slot = run.slot.take().expect("stalled pending loop slot");
            blocked_stage = slot.stage;
            Self::finish_not_started_slot(
                host,
                run,
                &slot,
                NativeReasonCode::PendingRetired.as_str(),
            )?;
            self.clear_if_closed(host)?;
        }
        if let Some(run) = self.run.as_ref()
            && run.slot.is_none()
        {
            let run_rec = host
                .store
                .answerloop_run(run.op.id)?
                .context("active answerloop run missing")?;
            let slots = host.store.answerloop_slots(run.op.id)?;
            let rem = host.store.answerloop_remaining_work_budget(
                &host.config,
                run.op.id,
                &run.op.key,
            )?;
            match next_directive(&run_rec.plan, &slots, rem, now()) {
                LoopDirective::RunPitch { .. } => blocked_stage = Stage::Pitch,
                LoopDirective::RunSharpen { .. } => blocked_stage = Stage::Sharpen,
                LoopDirective::RunSelect { .. } => blocked_stage = Stage::Select,
                _ => {}
            }
            self.finalize_stage_blocked(host, blocked_stage)?;
        }
        Ok(())
    }

    // Gate only new spend. An in-flight response may contradict the cache; an expired
    // observation needs a paced pending-work read, not a new read for every slot.
    fn spend_observation<'a>(
        &mut self,
        host: &mut HostContext,
        input: LoopInput<'a>,
    ) -> Result<Option<&'a Observation>> {
        let kind = LaneId::Answer;
        let run = self.run.as_ref().expect("active loop");
        match input {
            LoopInput::Reading => return Ok(None),
            LoopInput::Cached(challenge, observation)
                if challenge_matches(
                    challenge,
                    &run.request,
                    Some(&run.challenge_fingerprint),
                    true,
                ) && host.scoped_observation_current(kind, observation)? =>
            {
                // The Answer cache can still be fresh when Mine has already seen
                // the next epoch. Use the same contradiction proof as dispatch.
                if host
                    .store
                    .challenge_contradicts_ready(&run.op, &observation.stamp)?
                {
                    self.supersede(host)?;
                    return Ok(None);
                }
                return Ok(Some(observation));
            }
            _ => {}
        }
        if !host.has_staged_challenge(kind)
            && host.can_fresh(kind, run.op.id, FreshTarget::Pending)
            && !host.discovery_backed_off(kind)?
            && !host.discovery_allowed(kind)?
        {
            host.stage_challenge(
                kind,
                StagedChallengeKind::AnswerPending(PendingTarget::Loop(run.op.id)),
            );
        }
        Ok(None)
    }

    /// Reserve a slot and launch preflight. Returns `Ok(true)` if an async handle
    /// was started (or we should stop advancing this tick), `Ok(false)` if preflight
    /// finished synchronously and was immediately recorded so the caller can re-evaluate.
    fn start_slot(
        &mut self,
        host: &mut HostContext,
        input: LoopInput<'_>,
        plan: SlotPlan,
    ) -> Result<bool> {
        let kind = LaneId::Answer;
        // Defense in depth: under `--once`, enforce the one-call lane allowance and
        // never launch multi-call AnswerLoop slots.
        if let Some(once) = host.once.as_ref()
            && (!once.lane(kind).model
                || self
                    .run
                    .as_ref()
                    .is_none_or(|r| r.eff.max_calls_per_run > 1))
        {
            return Ok(true);
        }
        let Some((account, lane)) = host.lane_gates(kind)? else {
            return Ok(true);
        };
        host.reload()?;
        let Some(run) = self.run.as_ref() else {
            return Ok(true);
        };
        if Self::run_invalidated(host, run)? {
            drop(lane);
            drop(account);
            self.close_invalidated(host)?;
            return Ok(true);
        }
        if !host.active(kind)? {
            return Ok(true);
        }
        // M6: Suspend new mid-run spend when `/challenge` returned HTTP 401 credential
        // denial until `/identity` re-verifies (never triggered by 503/network outages).
        if host.challenge_auth_denied {
            drop(lane);
            drop(account);
            host.start_identity(kind)?;
            return Ok(true);
        }
        if Self::pending_expired(run) {
            return Ok(false);
        }
        let Some(observation) = self.spend_observation(host, input)? else {
            return Ok(true);
        };
        let run = self.run.as_ref().expect("current loop");
        let prepared = Self::build_slot_request(host, run, &plan).and_then(|(req, model_cfg)| {
            let selection = ModelSelection::new(model_cfg)?;
            let requested_route_json = serde_json::to_string(&selection)?;
            let request_digest = req.digest()?;
            Ok((req, selection, requested_route_json, request_digest))
        });
        let (native_req, selection, requested_route_json, request_digest) = match prepared {
            Ok(parts) => parts,
            Err(error)
                if error
                    .chain()
                    .any(|cause| cause.downcast_ref::<rusqlite::Error>().is_some()) =>
            {
                drop(lane);
                drop(account);
                if is_transient_sqlite_error(&error) {
                    return Ok(false);
                }
                return Err(error);
            }
            Err(_) => {
                drop(lane);
                drop(account);
                self.finalize_stage_blocked(host, plan.stage)?;
                return Ok(true);
            }
        };
        let invocation_id = new_invocation_id()?;
        let Some(slot_id) = host.store.reserve_answerloop_slot_before(
            LaneAdmissionContext {
                config: &host.config,
                account: &account,
                lane_guard: &lane,
                stamp: &observation.stamp,
            },
            &run.binding,
            observation.admit_before,
            AnswerLoopSlotReservation {
                slot_index: plan.slot_index,
                stage: plan.stage,
                round: plan.round,
                parent_slot_id: plan.parent_slot_id,
                incumbent_slot_id: plan.incumbent_slot_id,
                challenger_slot_id: plan.challenger_slot_id,
                presentation_order: plan.presentation_order,
                requested_route_json: &requested_route_json,
                invocation_id: &invocation_id,
            },
        )?
        else {
            let op_id = run.op.id;
            let work_key = run.op.key.clone();
            let deadline_at = run.run_deadline_at;
            let deadline_instant = run.run_deadline_instant;
            drop(lane);
            drop(account);
            if Self::pending_expired_at(deadline_at, deadline_instant)
                || host
                    .store
                    .answerloop_remaining_work_budget(&host.config, op_id, &work_key)?
                    == 0
            {
                return Ok(false);
            }
            return Ok(true);
        };
        if let Some(once) = host.once.as_mut() {
            once.lane_mut(kind).model = false;
        }
        let mut active_slot = ActiveSlot {
            slot_id,
            invocation_id: invocation_id.clone(),
            stage: plan.stage,
            presentation_order: plan.presentation_order,
            require_strict_upgrade: plan.require_strict_upgrade,
            request_digest,
            flight: SlotFlight::Admitting,
            pending: None,
            launch_admitted: false,
            preflight_started_at: None,
            inference_spawned_at: None,
        };
        let adapter_label = selection.adapter_label();
        let Some(preflight_deadline) = Self::slot_launch_deadline(run) else {
            let expired_attr = Some(crate::solver::contract::TimeoutAttribution {
                controlling_limit: if crate::store::now() >= run.run_deadline_at {
                    crate::solver::contract::ControllingTimeoutLimit::WallHeadroom
                } else {
                    crate::solver::contract::ControllingTimeoutLimit::MonotonicHeadroom
                },
                adapter: adapter_label,
                stage: active_slot.stage.as_str(),
            });
            drop(lane);
            drop(account);
            let run = self.run.as_ref().expect("active loop run");
            Self::finish_not_started_slot_with_timeout(
                host,
                run,
                &active_slot,
                NativeReasonCode::ModelDeadlineExceeded.as_str(),
                expired_attr,
            )?;
            self.clear_if_closed(host)?;
            return Ok(false);
        };
        if preflight_deadline
            .at
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .is_none()
        {
            let expired_attr = Some(crate::solver::contract::TimeoutAttribution {
                controlling_limit: preflight_deadline.expired_limit(),
                adapter: adapter_label,
                stage: active_slot.stage.as_str(),
            });
            drop(lane);
            drop(account);
            let run = self.run.as_ref().expect("active loop run");
            Self::finish_not_started_slot_with_timeout(
                host,
                run,
                &active_slot,
                NativeReasonCode::ModelDeadlineExceeded.as_str(),
                expired_attr,
            )?;
            self.clear_if_closed(host)?;
            return Ok(false);
        }
        let started = start_preflight_with_deadline(
            native_req,
            selection,
            preflight_deadline,
            Some(invocation_id),
        );
        match started {
            PreflightStart::Started(flight) => {
                active_slot.preflight_started_at = Some(flight.preflight_started_at());
                drop(lane);
                drop(account);
                let (sender, result) = oneshot::channel();
                let wake = Arc::clone(&host.wake);
                let preflight = flight.collect_for_host(&host.config_path, &host.config);
                let task = tokio::spawn(async move {
                    let _ = sender.send(preflight.await);
                    wake.notify_one();
                });
                active_slot.flight = SlotFlight::Preflight { task, result };
                self.run.as_mut().expect("active loop run").slot = Some(active_slot);
                Ok(true)
            }
            PreflightStart::Finished(comp) => {
                drop(lane);
                drop(account);
                self.capture_slot_or_retain(host, active_slot, comp)?;
                Ok(false)
            }
        }
    }

    fn build_slot_request<'a>(
        host: &HostContext,
        run: &'a ActiveRun,
        plan: &SlotPlan,
    ) -> Result<(NativeRequest, &'a crate::config::ModelConfig)> {
        let req_id = digest(format!(
            "{}:loop:{}:s{}",
            run.request.id, run.op.id, plan.slot_index
        ));
        match plan.stage {
            Stage::Pitch => {
                let mut wire = run.request.clone();
                wire.id = req_id;
                wire.core_guidance = run.core_guidance.clone();
                wire.guidance = run.user_guidance.clone();
                Ok((
                    NativeRequest::Answer(AnswerTask::new_answerloop_pitch(wire)?),
                    &run.eff.pitch_model,
                ))
            }
            Stage::Sharpen => {
                let parent_id = plan
                    .parent_slot_id
                    .context("sharpen slot missing parent_slot_id")?;
                let incumbent_draft = host
                    .store
                    .answerloop_slot_draft(run.op.id, parent_id)?
                    .context("sharpen parent draft missing")?;
                let prior_select = host
                    .store
                    .answerloop_latest_select_critique(run.op.id, parent_id)?;
                let lint = crate::answerloop::analyze_answer_naturalness(
                    &incumbent_draft,
                    &run.request.words,
                    &run.request.history,
                );
                let critique_context =
                    crate::answerloop::format_sharpen_critique(prior_select.as_ref(), &lint);
                let task = SharpenTask::new(SharpenRequest {
                    id: req_id,
                    epoch: run.request.epoch,
                    words: run.request.words.clone(),
                    min_chars: run.request.min_chars,
                    max_chars: run.request.max_chars,
                    history: run.request.history.clone(),
                    incumbent_draft,
                    round: plan.round,
                    rubric: run.rubric.clone(),
                    core_guidance: run.core_guidance.clone(),
                    guidance: run.user_guidance.clone(),
                    sharpen_guidance: run.sharpen_guidance.clone(),
                    critique_context,
                })?;
                Ok((NativeRequest::Sharpen(task), &run.eff.sharpen_model))
            }
            Stage::Select => {
                let inc_id = plan
                    .incumbent_slot_id
                    .context("select slot missing incumbent_slot_id")?;
                let chal_id = plan
                    .challenger_slot_id
                    .context("select slot missing challenger_slot_id")?;
                let order = plan
                    .presentation_order
                    .context("select slot missing presentation_order")?;
                let inc_draft = host
                    .store
                    .answerloop_slot_draft(run.op.id, inc_id)?
                    .context("select incumbent draft missing")?;
                let chal_draft = host
                    .store
                    .answerloop_slot_draft(run.op.id, chal_id)?
                    .context("select challenger draft missing")?;
                let (candidate_a, candidate_b) = match order {
                    PresentationOrder::IncumbentFirst => (inc_draft, chal_draft),
                    PresentationOrder::ChallengerFirst => (chal_draft, inc_draft),
                };
                let task = SelectTask::new(SelectRequest {
                    id: req_id,
                    epoch: run.request.epoch,
                    words: run.request.words.clone(),
                    min_chars: run.request.min_chars,
                    max_chars: run.request.max_chars,
                    history: run.request.history.clone(),
                    candidate_a,
                    candidate_b,
                    rubric: run.rubric.clone(),
                    guidance: run.user_guidance.clone(),
                    core_guidance: run.core_guidance.clone(),
                    select_guidance: run.select_guidance.clone(),
                })?;
                Ok((NativeRequest::Select(task), &run.eff.select_model))
            }
        }
    }

    fn launch_pending(&mut self, host: &mut HostContext, input: LoopInput<'_>) -> Result<()> {
        let Some(run) = self.run.as_ref() else {
            return Ok(());
        };
        let Some(slot) = run.slot.as_ref() else {
            return Ok(());
        };
        if !matches!(slot.flight, SlotFlight::Pending) || slot.pending.is_none() {
            return Ok(());
        }
        let key = Self::slot_key(run, slot);
        if Self::pending_expired(run) {
            return self.retire_pending(
                host,
                &key,
                NativeReasonCode::PendingRetired.as_str(),
                false,
            );
        }
        let kind = LaneId::Answer;
        if !host.active(kind)? || !host.preparation_allowed(kind, run.request.epoch)? {
            return Ok(());
        }
        if host.challenge_auth_denied {
            host.start_identity(kind)?;
            return Ok(());
        }
        let Some((account, lane)) = host.lane_gates(kind)? else {
            return Ok(());
        };
        host.reload()?;
        let Some(run) = self.run.as_ref() else {
            return Ok(());
        };
        if Self::run_invalidated(host, run)? {
            let reason = if run.challenge_superseded {
                "answerloop_challenge_superseded"
            } else {
                "answerloop_origin_invalidated"
            };
            drop(lane);
            drop(account);
            return self.retire_pending(host, &key, reason, true);
        }
        if !host.active(kind)? || !host.preparation_allowed(kind, run.request.epoch)? {
            return Ok(());
        }
        if host.challenge_auth_denied {
            drop(lane);
            drop(account);
            host.start_identity(kind)?;
            return Ok(());
        }
        let slot = run.slot.as_ref().expect("pending loop slot");
        let pending = slot.pending.as_ref().expect("pending loop launch");
        if !pending.session_healthy() {
            drop(lane);
            drop(account);
            return self.retire_pending(
                host,
                &key,
                NativeReasonCode::NativeProcessFailed.as_str(),
                false,
            );
        }
        let Some(deadline) = Self::slot_launch_deadline(run) else {
            drop(lane);
            drop(account);
            return self.retire_pending(
                host,
                &key,
                NativeReasonCode::PendingRetired.as_str(),
                false,
            );
        };
        let slot_id = slot.slot_id;
        let Some(observation) = self.spend_observation(host, input)? else {
            return Ok(());
        };
        let run = self.run.as_ref().expect("current loop");
        if !host.store.admit_answerloop_slot_launch_before(
            LaneAdmissionContext {
                config: &host.config,
                account: &account,
                lane_guard: &lane,
                stamp: &observation.stamp,
            },
            &run.binding,
            slot_id,
            deadline.unix_seconds,
            observation.admit_before,
        )? {
            if Self::pending_expired(run) {
                drop(lane);
                drop(account);
                return self.retire_pending(
                    host,
                    &key,
                    NativeReasonCode::PendingRetired.as_str(),
                    false,
                );
            }
            return Ok(());
        }
        self.start_admitted(host, deadline, observation.admit_before, account, lane)
    }

    fn start_admitted(
        &mut self,
        host: &mut HostContext,
        deadline: crate::solver::ExecutionDeadline,
        admit_before: Instant,
        account: AccountAdmissionGuard,
        lane: crate::store::LaneAdmissionGuard,
    ) -> Result<()> {
        let run = self.run.as_mut().expect("admitted loop run");
        let mut slot = run.slot.take().expect("admitted loop slot");
        slot.launch_admitted = true;
        slot.flight = SlotFlight::Admitting;
        let current = Self::final_start_current(host, run);
        if !matches!(current, Ok(true))
            || Self::pending_expired(run)
            || deadline.at <= tokio::time::Instant::now()
        {
            drop(lane);
            drop(account);
            // Launch admission already committed `launch_at`; conservatively close as Unknown
            // rather than refunding a committed launch.
            let comp = Self::interrupted(&slot, true, None);
            self.capture_slot_or_retain(host, slot, comp)?;
            current?;
            return Ok(());
        }
        let started = slot
            .pending
            .take()
            .expect("pending loop launch")
            .start_with_launch_deadline_before(deadline, admit_before);
        match started {
            InferenceStart::Started(flight) => {
                slot.inference_spawned_at = Some(flight.inference_spawned_at());
                let (sender, result) = oneshot::channel();
                let task = flight.spawn_receiver(sender, Arc::clone(&host.wake), (lane, account));
                slot.flight = SlotFlight::Running { task, result };
                run.slot = Some(slot);
            }
            InferenceStart::Finished(comp) => {
                drop(lane);
                drop(account);
                self.capture_slot_or_retain(host, slot, *comp)?;
            }
        }
        Ok(())
    }

    fn retire_pending(
        &mut self,
        host: &mut HostContext,
        key: &PendingLoopKey,
        reason: &'static str,
        invalidate_run: bool,
    ) -> Result<()> {
        let Some(run) = self.run.as_mut() else {
            return Ok(());
        };
        let Some(slot) = run.slot.as_ref() else {
            return Ok(());
        };
        if Self::slot_key(run, slot) != *key || !matches!(slot.flight, SlotFlight::Pending) {
            return Ok(());
        }
        let slot = run.slot.take().expect("retired pending loop slot");
        Self::finish_not_started_slot(host, run, &slot, reason)?;
        self.clear_if_closed(host)?;
        if invalidate_run && self.run.is_some() {
            self.close_invalidated(host)?;
        }
        Ok(())
    }

    async fn cancel(
        &mut self,
        host: &mut HostContext,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        if !matches!(
            self.run
                .as_ref()
                .and_then(|r| r.slot.as_ref())
                .map(|s| &s.flight),
            Some(SlotFlight::Running { .. } | SlotFlight::PendingCapture(_))
        ) {
            self.collect(host)?;
        }
        if self.run.is_none() {
            return Ok(());
        }
        if !self.has_pending_capture()
            && let Some(mut slot) = self.run.as_mut().and_then(|run| run.slot.take())
        {
            let running = matches!(
                slot.flight,
                SlotFlight::Running { .. } | SlotFlight::Admitting
            );
            let cancelled = now();
            match &mut slot.flight {
                SlotFlight::Preflight { task, .. } | SlotFlight::Running { task, .. } => {
                    task.abort();
                    let _ = tokio::time::timeout_at(deadline, task).await;
                }
                SlotFlight::Pending | SlotFlight::Admitting | SlotFlight::PendingCapture(_) => {}
            }
            let comp = match &mut slot.flight {
                SlotFlight::Preflight { result, .. } => match result.try_recv() {
                    Ok(PreflightCompletion::Finished(comp)) => comp,
                    Ok(PreflightCompletion::Pending(pending)) => {
                        slot.preflight_started_at = Some(pending.preflight_started_at());
                        Self::interrupted(&slot, false, Some(cancelled))
                    }
                    Err(_) => Self::interrupted(&slot, false, Some(cancelled)),
                },
                SlotFlight::Running { result, .. } => result
                    .try_recv()
                    .map(ReceivedInference::finish)
                    .unwrap_or_else(|_| Self::interrupted(&slot, true, Some(cancelled))),
                _ => Self::interrupted(&slot, running, None),
            };
            let prepared = PreparedSlotCapture::from_completion(&slot, comp)?;
            slot.flight = SlotFlight::PendingCapture(Box::new(prepared));
            if let Some(run) = self.run.as_mut() {
                run.slot = Some(slot);
            }
        }
        let mut attempted = false;
        while self.has_pending_capture() {
            let now_inst = tokio::time::Instant::now();
            if attempted && now_inst >= deadline {
                anyhow::bail!("answerloop slot capture deferred until shutdown deadline");
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            host.store
                .set_busy_timeout(remaining.min(Duration::from_millis(250)));
            let flushed = self.try_flush_pending_slot_capture(host);
            host.store.set_busy_timeout(Duration::from_secs(5));
            attempted = true;
            if flushed? {
                break;
            }
            let now_after = tokio::time::Instant::now();
            if now_after >= deadline {
                anyhow::bail!("answerloop slot capture deferred until shutdown deadline");
            }
            let retry_at = (now_after + Duration::from_millis(25)).min(deadline);
            tokio::time::sleep_until(retry_at).await;
        }
        let Some((op_id, binding, has_pending_winner)) = self
            .run
            .as_ref()
            .map(|r| (r.op.id, r.binding.clone(), r.pending_winner.is_some()))
        else {
            return Ok(());
        };
        if host
            .store
            .operation(op_id)?
            .is_none_or(|op| op.state != "loop_active")
        {
            self.run = None;
            return Ok(());
        }
        // If a verified pending winner was previously deferred on SQLite contention, attempt
        // to commit it durably during shutdown (including signal-triggered graceful stop, as
        // long as participation policy remains active and the run was not invalidated) rather
        // than discarding it into `InterruptedRecovery`. Keep `self.run` intact until commit.
        if has_pending_winner
            && host.can_persist_completed(LaneId::Answer)?
            && !Self::run_invalidated(host, self.run.as_ref().expect("active run"))?
        {
            let slots = host.store.answerloop_slots(op_id)?;
            loop {
                match self.try_commit_pending_winner(host, &slots) {
                    Ok(true) => return Ok(()),
                    Ok(false) => {
                        if tokio::time::Instant::now() >= deadline {
                            anyhow::bail!(
                                "answerloop pending winner commit deferred until shutdown deadline"
                            );
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(error) if is_transient_sqlite_error(&error) => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(error);
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(error) if error.downcast_ref::<WinnerCommitRefusal>().is_some() => break,
                    Err(error) => return Err(error),
                }
            }
        }
        host.store.close_answerloop_without_winner(
            &host.config,
            &binding,
            StopReason::InterruptedRecovery,
            false,
        )?;
        self.run = None;
        Ok(())
    }

    fn final_start_current(host: &HostContext, run: &ActiveRun) -> Result<bool> {
        if !host.active(LaneId::Answer)? || Self::run_invalidated(host, run)? {
            return Ok(false);
        }
        host.store.continuity()?;
        Ok(true)
    }

    fn check_run_alive(&mut self, host: &HostContext) -> Result<bool> {
        let Some(run) = self.run.as_ref() else {
            return Ok(false);
        };
        let alive = host
            .store
            .operation(run.op.id)?
            .is_some_and(|op| op.state == "loop_active");
        if !alive {
            self.run = None;
        }
        Ok(alive)
    }

    fn clear_if_closed(&mut self, host: &HostContext) -> Result<()> {
        let _ = self.check_run_alive(host)?;
        Ok(())
    }

    fn run_invalidated(host: &HostContext, run: &ActiveRun) -> Result<bool> {
        if run.challenge_superseded {
            return Ok(true);
        }
        let Some(run_rec) = host.store.answerloop_run(run.op.id)? else {
            return Ok(true);
        };
        Ok(run.op.generation != host.store.control()?.generation
            || run.authority_epoch != host.authority_epoch
            || host.config.mode(LaneId::Answer) == Mode::Off
            || host.config.effective_answer_loop().is_none()
            || run_rec.retired_at.is_some()
            || run_rec.status != "active"
            || host.config.lane_revision(LaneId::Answer)? != run.lane_config_revision
            || host.config.producer_revision(LaneId::Answer)? != run.producer_revision)
    }

    fn close_invalidated(&mut self, host: &mut HostContext) -> Result<()> {
        let Some((op_id, binding)) = self.run.as_ref().map(|r| (r.op.id, r.binding.clone())) else {
            return Ok(());
        };
        if host
            .store
            .operation(op_id)?
            .is_none_or(|op| op.state != "loop_active")
        {
            self.run = None;
            return Ok(());
        }
        let retired = host
            .store
            .answerloop_run(op_id)?
            .is_some_and(|r| r.retired_at.is_some());
        host.store.close_answerloop_without_winner(
            &host.config,
            &binding,
            if retired {
                StopReason::Retired
            } else {
                StopReason::Invalidated
            },
            true,
        )?;
        self.run = None;
        Ok(())
    }

    fn finish_not_started_slot(
        host: &mut HostContext,
        run: &ActiveRun,
        slot: &ActiveSlot,
        reason: &'static str,
    ) -> Result<()> {
        Self::finish_not_started_slot_with_timeout(host, run, slot, reason, None)
    }

    fn timeout_attribution_json(
        attr: crate::solver::contract::TimeoutAttribution,
        stage: Stage,
    ) -> Value {
        json!({
            "controlling_limit": attr.controlling_limit.as_str(),
            "adapter": attr.adapter,
            "stage": stage.as_str(),
        })
    }

    fn finish_not_started_slot_with_timeout(
        host: &mut HostContext,
        run: &ActiveRun,
        slot: &ActiveSlot,
        reason: &'static str,
        timeout_attribution: Option<crate::solver::contract::TimeoutAttribution>,
    ) -> Result<()> {
        let decision = (slot.stage == Stage::Select).then_some(SlotDecision::KeepIncumbent);
        let reason_code = reason;
        let observed_route_json = timeout_attribution
            .map(|attr| {
                serde_json::to_string(&json!({
                    "timeout_attribution": Self::timeout_attribution_json(attr, slot.stage)
                }))
            })
            .transpose()?;
        host.store.finish_answerloop_slot(
            &host.config,
            &run.binding,
            AnswerLoopSlotOutcome {
                slot_id: slot.slot_id,
                observed_route_json: observed_route_json.as_deref(),
                execution: SlotExecution::NotStarted,
                outcome: SlotOutcome::NotStarted,
                decision,
                reason_code,
                draft_answer: None,
                select_rationale: None,
            },
        )
    }

    fn capture_slot_or_retain(
        &mut self,
        host: &mut HostContext,
        mut slot: ActiveSlot,
        comp: NativeCompletion,
    ) -> Result<()> {
        let prepared = PreparedSlotCapture::from_completion(&slot, comp)?;
        slot.flight = SlotFlight::PendingCapture(Box::new(prepared));
        if let Some(run) = self.run.as_mut() {
            run.slot = Some(slot);
        }
        let _ = self.try_flush_pending_slot_capture(host)?;
        Ok(())
    }

    fn try_flush_pending_slot_capture(&mut self, host: &mut HostContext) -> Result<bool> {
        let Some(mut slot) = self.run.as_mut().and_then(|run| run.slot.take()) else {
            return Ok(true);
        };
        let SlotFlight::PendingCapture(prepared) = &slot.flight else {
            if let Some(run) = self.run.as_mut() {
                run.slot = Some(slot);
            }
            return Ok(true);
        };
        let binding = match self.run.as_ref() {
            Some(run) => run.binding.clone(),
            None => return Ok(true),
        };
        let res = host.store.finish_answerloop_slot(
            &host.config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: slot.slot_id,
                observed_route_json: prepared.observed_route_json.as_deref(),
                execution: prepared.execution,
                outcome: prepared.outcome,
                decision: prepared.decision,
                reason_code: prepared.reason_code,
                draft_answer: prepared.draft_answer.as_deref(),
                select_rationale: prepared.select_rationale.as_deref(),
            },
        );
        match res {
            Ok(()) => {
                // Best-effort sanitized diagnostic after recording execution so diagnostic
                // persistence is never a precondition for capturing the slot outcome.
                if let Some(detail) = prepared.select_failure {
                    let event_code = format!("select_invalid_{}", detail.as_str());
                    let _ = host.store.event(&event_code, Some(LaneId::Answer));
                }
                self.clear_if_closed(host)?;
                Ok(true)
            }
            Err(error) if is_transient_sqlite_error(&error) => {
                if let Some(run) = self.run.as_mut() {
                    run.slot = Some(slot);
                }
                Ok(false)
            }
            Err(error) => {
                slot.flight = SlotFlight::Admitting;
                Err(error)
            }
        }
    }

    fn interrupted(
        slot: &ActiveSlot,
        running: bool,
        cancelled_at: Option<i64>,
    ) -> NativeCompletion {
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
                preflight_started_at: slot.preflight_started_at,
                inference_spawned_at: slot.inference_spawned_at,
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
}

struct SlotPlan {
    slot_index: u32,
    stage: Stage,
    round: u32,
    parent_slot_id: Option<i64>,
    incumbent_slot_id: Option<i64>,
    challenger_slot_id: Option<i64>,
    presentation_order: Option<PresentationOrder>,
    require_strict_upgrade: bool,
}

impl HostContext {
    pub(in crate::runtime) fn answerloop_enabled(&self) -> bool {
        self.config.effective_answer_loop().is_some()
    }

    pub(in crate::runtime) fn begin_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        challenge: &Challenge,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        if let Some(op) = retry {
            self.scoped_binding(LaneId::Answer, op)?;
        }
        slot.begin(self, challenge, key, retry, observation)
    }

    pub(in crate::runtime) fn collect_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
    ) -> Result<()> {
        slot.collect(self)
    }

    pub(in crate::runtime) fn advance_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        input: LoopInput<'_>,
    ) -> Result<()> {
        slot.advance(self, input)
    }

    pub(in crate::runtime) fn launch_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        input: LoopInput<'_>,
    ) -> Result<()> {
        slot.launch_pending(self, input)
    }

    pub(in crate::runtime) fn observe_answerloop_challenge(
        &mut self,
        slot: &mut AnswerLoopSlot,
        challenge: &Challenge,
    ) -> Result<()> {
        slot.observe_challenge(self, challenge)
    }

    pub(in crate::runtime) fn retire_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        key: &PendingLoopKey,
        reason: &'static str,
        invalidate_run: bool,
    ) -> Result<()> {
        slot.retire_pending(self, key, reason, invalidate_run)
    }

    pub(in crate::runtime) fn finalize_stalled_once_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
    ) -> Result<()> {
        slot.finalize_stalled_once(self)
    }

    pub(in crate::runtime) async fn cancel_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        slot.cancel(self, deadline).await
    }
}

#[cfg(test)]
#[path = "answerloop_tests.rs"]
mod tests;
