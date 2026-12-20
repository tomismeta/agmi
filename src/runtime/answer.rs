use super::*;
use crate::solver::contract::AnswerTask;

pub(super) struct AnswerInputMatch {
    pending_key: PendingWorkKey,
    observation: Observation,
    matched_lane_config_revision: String,
}
impl AnswerInputMatch {
    pub(super) fn into_parts(self) -> (PendingWorkKey, Observation, String) {
        (
            self.pending_key,
            self.observation,
            self.matched_lane_config_revision,
        )
    }
}

pub(in crate::runtime) enum Target {
    Prepared(Box<Operation>),
    Pending(PendingWorkKey),
}
/// Retained challenge hint for discovery and single-shot preflight revalidation.
/// Deliberately type-distinct from `FreshSubmissionProof` so cached observations
/// can never satisfy final submission (`Target::Prepared`).
struct CachedChallengeHint {
    challenge: Challenge,
    observation: Observation,
}
/// Fresh `/challenge` proof obtained exclusively from a dedicated `Target::Prepared`
/// fetch immediately before emitting a dispatchable `ReadyEffect`.
struct FreshSubmissionProof {
    challenge: Challenge,
    observation: Observation,
}
#[derive(Default)]
pub(super) struct AnswerLane {
    read: Option<ChallengeReadSlot<Target>>,
    observed: Option<CachedChallengeHint>,
    model: AnswerModelSlot,
    answerloop: AnswerLoopSlot,
    pub(super) ready: Option<ReadyEffect>,
}
impl AnswerLane {
    #[cfg(test)]
    pub(in crate::runtime) fn with_model_for_test(model: AnswerModelSlot) -> Self {
        Self {
            model,
            ..Self::default()
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.read.is_some() || self.model.busy() || self.answerloop.busy()
    }

    pub(super) fn answerloop_occupied(&self) -> bool {
        self.answerloop.occupied()
    }

    pub(super) fn has_read(&self) -> bool {
        self.read.is_some()
    }
    pub(super) fn read_source(&self) -> Option<u8> {
        match self.read.as_ref() {
            Some(ChallengeReadSlot::Targeted { .. }) => {
                Some(crate::runtime::read_adapter::SOURCE_TARGET)
            }
            Some(ChallengeReadSlot::Ordinary(_)) => {
                Some(crate::runtime::read_adapter::SOURCE_ORDINARY)
            }
            None => None,
        }
    }
    pub(super) fn has_launchable_target(&self, host: &super::host::HostContext) -> Result<bool> {
        if self.read.is_some()
            || host.discovery_backed_off(LaneId::Answer)?
            || !host.active(LaneId::Answer)?
        {
            return Ok(false);
        }
        if self.observed.is_none()
            && let Some(pending) = self.model.pending_work()
            && host.can_fresh(
                LaneId::Answer,
                pending.key.operation.operation_id,
                super::host::FreshTarget::Pending,
            )
        {
            return Ok(true);
        }
        Ok(self.ready.is_none() && host.prepared_target_ready(LaneId::Answer)?)
    }
    pub(super) fn ordinary_challenge_flight_id(&self) -> Option<u64> {
        match self.read.as_ref() {
            Some(ChallengeReadSlot::Ordinary(claim)) => Some(claim.flight_id),
            _ => None,
        }
    }

    pub(super) fn install_ordinary_challenge(&mut self, claim: ChallengeClaim) {
        debug_assert!(self.read.is_none());
        self.read = Some(ChallengeReadSlot::Ordinary(claim));
    }

    pub(super) fn install_targeted_challenge(&mut self, claim: ChallengeClaim, target: Target) {
        debug_assert!(self.read.is_none());
        self.read = Some(ChallengeReadSlot::Targeted { claim, target });
    }

    #[cfg(test)]
    pub(in crate::runtime) fn read_sequence(&self) -> Option<u64> {
        self.read.as_ref().map(ChallengeReadSlot::sequence)
    }

    #[cfg(test)]
    pub(in crate::runtime) fn model(&self) -> &AnswerModelSlot {
        &self.model
    }

    #[cfg(test)]
    pub(in crate::runtime) fn model_mut(&mut self) -> &mut AnswerModelSlot {
        &mut self.model
    }

    pub(super) fn finalize_stalled_once(
        &mut self,
        services: &mut AnswerServices<'_>,
    ) -> Result<()> {
        services.finalize_stalled_once_answerloop(&mut self.answerloop)
    }

    pub(super) fn collect(&mut self, services: &mut AnswerServices<'_>) -> Result<()> {
        let _ = self.collect_with_idle_hint(services)?;
        Ok(())
    }

    pub(super) fn collect_with_idle_hint(
        &mut self,
        services: &mut AnswerServices<'_>,
    ) -> Result<Option<OrdinaryIdleHint>> {
        services.collect_reconciliation()?;
        services.collect_model(&mut self.model)?;
        services.collect_answerloop(&mut self.answerloop)?;
        if let Some(ChallengeReadSlot::Ordinary(claim)) = self.read.as_ref() {
            let Some(outcome) = services.take_settled_challenge(claim) else {
                return Ok(None);
            };
            let Some(ChallengeReadSlot::Ordinary(claim)) = self.read.take() else {
                unreachable!("ordinary challenge slot");
            };
            let (
                extension_seconds,
                source_epoch,
                source_fingerprint,
                evidence_until,
                elective_eligible,
            ) = if let Some((challenge, observation)) =
                services.finish_ordinary_challenge(&claim, &outcome)?
            {
                if self.answerloop.occupied() {
                    services.observe_answerloop_challenge(&mut self.answerloop, &challenge)?;
                }
                let occupied = self.model.occupied() || self.answerloop.occupied();
                let ext = services.evaluate_answer_idle_extension(
                    &challenge,
                    &observation,
                    claim.shared_phase_locked,
                    occupied,
                )?;
                let elective =
                    services.evaluate_answer_elective_idle(&challenge, &observation, occupied)?;
                let epoch = challenge.epoch;
                let fp = challenge.fingerprint.clone();
                let valid_until = observation.admit_before_unix;
                self.observed = Some(CachedChallengeHint {
                    challenge,
                    observation,
                });
                (ext, Some(epoch), Some(fp), valid_until, elective)
            } else {
                services.withdraw_ordinary_idle_extension()?;
                (0, None, None, 0, false)
            };
            return Ok(Some(OrdinaryIdleHint {
                flight_id: claim.flight_id,
                shared_phase_locked: claim.shared_phase_locked,
                extension_seconds,
                started_at: outcome.started_at,
                completed_at: outcome.completed_at,
                evidence_until,
                source_epoch,
                source_fingerprint,
                source_sequence: claim.sequence,
                observation_stamp: claim.lane_stamp,
                elective_eligible,
                participation_limit_at: None,
            }));
        }
        let Some(ChallengeReadSlot::Targeted { claim, .. }) = self.read.as_ref() else {
            return Ok(None);
        };
        let Some(outcome) = services.take_settled_challenge(claim) else {
            return Ok(None);
        };
        let Some(ChallengeReadSlot::Targeted { claim, target }) = self.read.take() else {
            unreachable!("targeted challenge slot");
        };
        let Some((challenge, observation)) =
            services.finish_targeted_challenge(&claim, &outcome)?
        else {
            return Ok(None);
        };
        // Targeted read evidence never grants or rebases ordinary cadence, but an
        // unanswered challenge may withdraw any active ordinary idle extension immediately.
        if !challenge.answered {
            services.withdraw_ordinary_idle_extension()?;
        }
        match target {
            Target::Prepared(op) => {
                // M1: Always refresh or invalidate the cached preparation hint on every
                // accepted targeted response so an epoch rollover or `answered=true`
                // cannot leave a stale `self.observed` that restarts obsolete work.
                if challenge.answered {
                    self.observed = None;
                } else if services.observation_current(&observation)? {
                    self.observed = Some(CachedChallengeHint {
                        challenge: challenge.clone(),
                        observation: observation.clone(),
                    });
                } else {
                    self.observed = None;
                }
                if self.answerloop.occupied() {
                    services.observe_answerloop_challenge(&mut self.answerloop, &challenge)?;
                }
                let proof = FreshSubmissionProof {
                    challenge,
                    observation,
                };
                self.emit_ready_from_proof(services, &op, proof)?;
            }
            Target::Pending(key) => {
                self.revalidate_pending(services, &challenge, observation.clone(), Some(&key))?;
                if services.observation_current(&observation)? {
                    self.observed = Some(CachedChallengeHint {
                        challenge,
                        observation,
                    });
                }
            }
        }
        Ok(None)
    }

    fn emit_ready_from_proof(
        &mut self,
        services: &mut AnswerServices<'_>,
        op: &Operation,
        proof: FreshSubmissionProof,
    ) -> Result<()> {
        let binding = services.binding(op)?;
        if !services.draft_current(&binding)? {
            return Ok(());
        }
        let expected_prefix = format!("{}:", proof.challenge.epoch);
        let supersession_detail: Option<&'static str> = if op.strict_epoch
            != Some(proof.challenge.epoch)
            || !op.key.starts_with(&expected_prefix)
        {
            Some("epoch_changed")
        } else if proof.challenge.answered {
            Some("already_answered")
        } else {
            match serde::Deserialize::deserialize(&op.request) {
                Ok(input) => {
                    let input: Input = input;
                    if challenge_matches(
                        &proof.challenge,
                        &input.solver,
                        input.challenge_fingerprint.as_deref(),
                        true,
                    ) {
                        None
                    } else {
                        Some("challenge_changed")
                    }
                }
                Err(_) => Some("request_invalid"),
            }
        };
        let matching_intent = if supersession_detail.is_none() {
            op.payload.as_ref().and_then(|payload| {
                crate::protocol::AnswerIntent::new_for_challenge(payload, &proof.challenge)
                    .ok()
                    .flatten()
            })
        } else {
            None
        };
        if let Some(intent) = matching_intent {
            self.ready = Some(services.emit_ready(intent, binding, proof.observation)?);
        } else {
            let detail = supersession_detail.unwrap_or("payload_invalid");
            services.retire_unsent_with_detail(
                &binding,
                "request_no_longer_current",
                Some(detail),
            )?;
        }
        Ok(())
    }

    fn revalidate_pending(
        &mut self,
        services: &mut AnswerServices<'_>,
        challenge: &Challenge,
        observation: Observation,
        expected: Option<&PendingWorkKey>,
    ) -> Result<()> {
        let Some(pending) = self.model.pending_work() else {
            return Ok(());
        };
        if expected.is_some_and(|key| key != &pending.key) {
            return Ok(());
        }
        let key = pending.key.clone();
        let pending_epoch = pending.task.request().epoch;
        let current = services.observation_current(&observation)?;
        let decision = match_pending(
            challenge,
            pending,
            self.model.pending_challenge_fingerprint(),
            observation,
            &services.lane_revision()?,
            current,
        );
        match decision {
            PendingInputDecision::Unchanged(matched) => {
                services.launch_pending(&mut self.model, matched)
            }
            PendingInputDecision::Retire(reason) => {
                let detail = if reason == PendingRetirementReason::InputChanged {
                    if pending_epoch != challenge.epoch {
                        Some("epoch_changed")
                    } else if challenge.answered {
                        Some("already_answered")
                    } else {
                        Some("challenge_changed")
                    }
                } else {
                    None
                };
                services.retire_pending(&mut self.model, &key, reason.code(), detail)
            }
            PendingInputDecision::Wait(_reason) => Ok(()),
        }
    }

    pub(super) fn plan(&mut self, services: &mut AnswerServices<'_>) -> Result<()> {
        if let Some(ready) = self.ready.as_ref()
            && !services.ready_current(ready)?
        {
            self.ready = None;
        }
        if self.answerloop.occupied() {
            if let Some(key) = self.answerloop.pending_slot() {
                if services.config().mode == Mode::Off || !services.answerloop_enabled() {
                    services.retire_pending_loop(
                        &mut self.answerloop,
                        &key,
                        "model_lane_off",
                        true,
                    )?;
                } else if services.active()? {
                    services.launch_pending_loop(&mut self.answerloop)?;
                }
            }
            if self.answerloop.occupied()
                && self.answerloop.pending_slot().is_none()
                && !self.answerloop.busy()
            {
                services.advance_answerloop(&mut self.answerloop)?;
            }
        }
        if self.model.pending_work().is_some() {
            if services.config().mode == Mode::Off {
                let key = self.model.pending_work().expect("pending answer").key;
                services.retire_pending(&mut self.model, &key, "model_lane_off", None)?;
            } else if services.active()? {
                if let Some(observed) = self.observed.as_ref() {
                    if services.observation_current(&observed.observation)? {
                        let challenge = observed.challenge.clone();
                        let observation = observed.observation.clone();
                        self.revalidate_pending(services, &challenge, observation, None)?;
                    } else {
                        self.observed = None;
                    }
                }
                if self.read.is_none()
                    && !services.has_staged_challenge()
                    && self.observed.is_none()
                    && let Some(pending) = self.model.pending_work()
                {
                    let key = pending.key;
                    if services.can_fresh(
                        key.operation.operation_id,
                        crate::runtime::host::FreshTarget::Pending,
                    ) && !services.discovery_backed_off()?
                    {
                        services.stage_targeted_pending(key);
                    }
                }
            }
        }
        // Revalidation may retire a superseded draft even when effect admission
        // is closed. Capacity and dispatch floors do not invalidate reusable work.
        let preparation = services.preparation()?;
        if let Some(op) = preparation
            && self.ready.is_none()
            && services.active()?
        {
            if op.next_at > services.deadline_now() {
                services.record_wait_transition(op.id, "prepared_awaiting_operation_backoff");
            } else if self.read.is_none()
                && !services.has_staged_challenge()
                && services.can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
                && !services.discovery_backed_off()?
            {
                services.stage_targeted_prepared(op);
            } else if self.read.is_none()
                && !services.has_staged_challenge()
                && services.discovery_backed_off()?
            {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_backoff");
            } else {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_read");
            }
        }
        if self.read.is_none()
            && !services.has_staged_challenge()
            && services.discovery_allowed()?
        {
            services.stage_ordinary_discovery();
        }
        if self.model.occupied()
            || self.answerloop.occupied()
            || services.effect_busy()
            || services.has_preparation()?
            || !services.active()?
        {
            return Ok(());
        }
        let Some(observed) = self.observed.as_ref() else {
            return Ok(());
        };
        if !services.observation_current(&observed.observation)? || observed.challenge.answered {
            self.observed = None;
            return Ok(());
        }
        let challenge = &observed.challenge;
        let key = format!("{}:{}", challenge.epoch, challenge.fingerprint);
        let retry = if services.answer_epoch_attempted(challenge.epoch)? {
            let Some(original) = services.uncertain_answer(challenge.epoch)? else {
                return Ok(());
            };
            if !services.answer_retry_allowed(&original)? {
                return Ok(());
            }
            Some(original)
        } else {
            None
        };
        let reusable_for_live = |op: &Operation| -> bool {
            op.key == key
                && op.strict_epoch == Some(challenge.epoch)
                && <Input as serde::Deserialize>::deserialize(&op.request)
                    .ok()
                    .is_some_and(|input| {
                        challenge_matches(
                            challenge,
                            &input.solver,
                            input.challenge_fingerprint.as_deref(),
                            true,
                        )
                    })
                && op.payload.as_ref().is_some_and(|payload| {
                    crate::protocol::AnswerIntent::new_for_challenge(payload, challenge)
                        .ok()
                        .flatten()
                        .is_some()
                })
        };
        let begun = if let Some(original) = retry.as_ref().filter(|op| reusable_for_live(op))
            && services.can_reuse_answer_payload(original.id)?
        {
            let binding = services.binding(original)?;
            services.begin_retry(&binding, &key, &observed.observation)?
        } else if services.answerloop_enabled() {
            services.begin_answerloop(
                &mut self.answerloop,
                challenge,
                &key,
                retry.as_ref(),
                &observed.observation,
            )?
        } else {
            match services.task(challenge) {
                Ok(task) => services.begin_model(
                    &mut self.model,
                    task,
                    challenge.fingerprint.clone(),
                    &key,
                    retry.as_ref(),
                    &observed.observation,
                )?,
                Err(error) if !crate::solver::execution_may_have_started(&error) => {
                    self.observed = None;
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        };
        // M1: Preserve exact single-shot launch parity by consuming the cached hint once
        // single-shot preparation starts; AnswerLoop retains `self.observed` across outages.
        if begun && !services.answerloop_enabled() {
            self.observed = None;
        }
        Ok(())
    }

    pub(super) async fn cancel(
        &mut self,
        services: &mut AnswerServices<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut first_error: Option<anyhow::Error> = None;
        let mut record = |res: Result<()>| {
            if let Err(error) = res
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        };
        match self.read.take() {
            Some(ChallengeReadSlot::Ordinary(claim)) => {
                match services.cancel_challenge(claim, deadline, true).await {
                    Ok(Some((challenge, observation))) => {
                        if self.answerloop.occupied() {
                            record(
                                services
                                    .observe_answerloop_challenge(&mut self.answerloop, &challenge),
                            );
                        }
                        self.observed = Some(CachedChallengeHint {
                            challenge,
                            observation,
                        });
                    }
                    Ok(None) => {}
                    Err(err) => record(Err(err)),
                }
            }
            Some(ChallengeReadSlot::Targeted { claim, target }) => {
                match services.cancel_challenge(claim, deadline, false).await {
                    Ok(Some((challenge, observation))) => {
                        if !challenge.answered {
                            record(services.withdraw_ordinary_idle_extension());
                        }
                        match target {
                            Target::Prepared(op) => {
                                if challenge.answered {
                                    self.observed = None;
                                } else if services
                                    .observation_current(&observation)
                                    .unwrap_or(false)
                                {
                                    self.observed = Some(CachedChallengeHint {
                                        challenge: challenge.clone(),
                                        observation: observation.clone(),
                                    });
                                } else {
                                    self.observed = None;
                                }
                                if self.answerloop.occupied() {
                                    record(services.observe_answerloop_challenge(
                                        &mut self.answerloop,
                                        &challenge,
                                    ));
                                }
                                let proof = FreshSubmissionProof {
                                    challenge,
                                    observation,
                                };
                                record(self.emit_ready_from_proof(services, &op, proof));
                            }
                            Target::Pending(key) => {
                                record(self.revalidate_pending(
                                    services,
                                    &challenge,
                                    observation.clone(),
                                    Some(&key),
                                ));
                                if services.observation_current(&observation).unwrap_or(false) {
                                    self.observed = Some(CachedChallengeHint {
                                        challenge,
                                        observation,
                                    });
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => record(Err(err)),
                }
            }
            None => {}
        }
        record(self.collect(services));
        record(services.cancel_reconciliation(deadline).await);
        record(services.cancel_model(&mut self.model, deadline).await);
        record(
            services
                .cancel_answerloop(&mut self.answerloop, deadline)
                .await,
        );
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn match_pending(
    challenge: &Challenge,
    pending: PendingWorkRef<'_, AnswerTask>,
    fingerprint: Option<&str>,
    observation: Observation,
    revision: &str,
    current: bool,
) -> PendingInputDecision<AnswerInputMatch> {
    if revision != pending.producer.lane_config_revision {
        return PendingInputDecision::Retire(PendingRetirementReason::ConfigChanged);
    }
    if !current {
        return PendingInputDecision::Wait(PendingWaitReason::ObservationStale);
    }
    if !challenge_matches(challenge, pending.task.request(), fingerprint, true) {
        return PendingInputDecision::Retire(PendingRetirementReason::InputChanged);
    }
    PendingInputDecision::Unchanged(AnswerInputMatch {
        pending_key: pending.key,
        observation,
        matched_lane_config_revision: revision.to_owned(),
    })
}
pub(super) fn challenge_matches(
    challenge: &Challenge,
    request: &SolverRequest,
    fingerprint: Option<&str>,
    answer: bool,
) -> bool {
    challenge.epoch == request.epoch
        && fingerprint == Some(challenge.fingerprint.as_str())
        && challenge.words == request.words
        && challenge.min_chars == request.min_chars
        && challenge.max_chars == request.max_chars
        && (!answer || !challenge.answered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solver::contract::ModelSelection;
    fn inputs() -> (Challenge, AnswerTask, ModelProducerProvenance, Observation) {
        let challenge = Challenge {
            epoch: 8,
            words: vec!["burn".into()],
            answered: false,
            min_chars: 4,
            max_chars: 100,
            fingerprint: "original".into(),
        };
        let task = AnswerTask::new(SolverRequest {
            id: "request".into(),
            kind: LaneId::Answer,
            epoch: 8,
            words: challenge.words.clone(),
            min_chars: 4,
            max_chars: 100,
            assignment: None,
            candidate: None,
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Evaluate protocol input.".into(),
            author_history: None,
            candidate_author: None,
        })
        .unwrap();
        let stamp = AdmissionStampSnapshot {
            account_generation: 1,
            lane_control_revision: 7,
            authority_epoch: 3,
            lane_config_revision: "config".into(),
        };
        let producer = ModelProducerProvenance {
            operation: OperationBinding {
                database_id: "db".into(),
                operation_id: 9,
                lane_id: LaneId::Answer,
                binding_revision: 0,
            },
            task_kind: "answer".into(),
            request_id: "request".into(),
            request_digest: "digest".into(),
            lane_config_revision: "config".into(),
            requested: ModelSelection::new(&crate::config::ModelConfig::default()).unwrap(),
            preflight_admission: stamp.clone(),
            created_at: 1,
        };
        let completed = Instant::now();
        let observation = Observation {
            stamp,
            admit_before: completed + Duration::from_secs(10),
            admit_before_unix: 11,
        };
        (challenge, task, producer, observation)
    }
    #[test]
    fn pending_answer_uses_canonical_match_and_distinguishes_stale_observation() {
        let (mut challenge, task, producer, observation) = inputs();
        let descriptor = || PendingWorkRef {
            key: PendingWorkKey {
                operation: producer.operation.clone(),
                request_digest: producer.request_digest.clone(),
            },
            task: &task,
            producer: &producer,
        };
        assert!(matches!(
            match_pending(
                &challenge,
                descriptor(),
                Some("original"),
                observation.clone(),
                "config",
                true
            ),
            PendingInputDecision::Unchanged(_)
        ));
        assert!(matches!(
            match_pending(
                &challenge,
                descriptor(),
                Some("original"),
                observation.clone(),
                "config",
                false
            ),
            PendingInputDecision::Wait(PendingWaitReason::ObservationStale)
        ));
        assert!(matches!(
            match_pending(
                &challenge,
                descriptor(),
                Some("original"),
                observation.clone(),
                "changed",
                true
            ),
            PendingInputDecision::Retire(PendingRetirementReason::ConfigChanged)
        ));
        challenge.answered = true;
        assert!(matches!(
            match_pending(
                &challenge,
                descriptor(),
                Some("original"),
                observation.clone(),
                "config",
                true
            ),
            PendingInputDecision::Retire(PendingRetirementReason::InputChanged)
        ));
        challenge.answered = false;
        challenge.words.push("changed".into());
        assert!(matches!(
            match_pending(
                &challenge,
                descriptor(),
                Some("original"),
                observation,
                "config",
                true
            ),
            PendingInputDecision::Retire(PendingRetirementReason::InputChanged)
        ));
        assert_eq!(producer.preflight_admission.lane_control_revision, 7);
    }

    #[tokio::test]
    async fn newer_challenge_releases_ready_slot_for_targeted_refresh() {
        use crate::runtime::host::tests::{fixture_with, observation, store};
        use crate::store::{LaneObservation, LaneObservationStamp};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = crate::config::Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let lane = LaneId::Answer;
        let (challenge, _, _, _) = inputs();
        let input =
            serde_json::to_value(runtime.challenge_input(lane, &challenge).unwrap()).unwrap();
        let observed = observation(&runtime, lane);
        let journal = store(&mut runtime);
        // Only the targeted refresh should run, not the ordinary read.
        journal.defer(lane, 3600).unwrap();
        let mut op = journal
            .seed_operation_for_test(
                lane,
                "8:original",
                "prepared",
                &input,
                journal.control().unwrap(),
                &observed.stamp.lane_config_revision,
            )
            .unwrap();
        let payload = json!({"answer":"captured"});
        op.payload = Some(payload.clone());
        journal.seed_transition_for_test(&op, "prepared").unwrap();
        let binding = journal.operation_binding(&op).unwrap();
        let apply = |journal: &crate::store::Store, sequence, answered| {
            assert!(
                journal
                    .observe_lane(
                        lane,
                        LaneObservationStamp {
                            authority_epoch: observed.stamp.authority_epoch,
                            generation: observed.stamp.account_generation,
                            request_sequence: sequence,
                            started_at: 1,
                            completed_at: 1,
                        },
                        LaneObservation {
                            epoch: challenge.epoch,
                            answered,
                            fingerprint: &challenge.fingerprint,
                            challenge: &json!({"answered":answered}),
                        },
                        &observed.stamp,
                    )
                    .unwrap()
            );
        };
        apply(journal, 1, false);
        let mut answer = AnswerLane {
            ready: Some(
                runtime
                    .answer_ready(
                        crate::protocol::AnswerIntent::new(&payload).unwrap(),
                        binding,
                        observed.clone(),
                    )
                    .unwrap(),
            ),
            ..AnswerLane::default()
        };
        apply(store(&mut runtime), 2, false);
        answer.plan(&mut AnswerServices::new(&mut runtime)).unwrap();
        assert!(answer.ready.is_some());
        assert!(answer.read.is_none());

        apply(store(&mut runtime), 3, true);
        answer.plan(&mut AnswerServices::new(&mut runtime)).unwrap();
        assert!(answer.ready.is_none());
        assert!(runtime.staged_challenges.iter().any(|staged| {
            staged.lane == LaneId::Answer
                && matches!(
                    &staged.kind,
                    crate::runtime::host::StagedChallengeKind::AnswerPrepared(current)
                        if current.id == op.id
                )
        }));
    }

    #[test]
    fn pending_and_prepared_answer_share_every_challenge_field_and_mine_answer_policy() {
        for changed in [
            "unchanged",
            "epoch",
            "fingerprint",
            "missing_fingerprint",
            "words",
            "min",
            "max",
            "answered",
        ] {
            let (mut challenge, task, producer, observation) = inputs();
            let mut fingerprint = Some("original");
            match changed {
                "epoch" => challenge.epoch += 1,
                "fingerprint" => challenge.fingerprint.push_str("-changed"),
                "missing_fingerprint" => fingerprint = None,
                "words" => challenge.words.push("changed".into()),
                "min" => challenge.min_chars += 1,
                "max" => challenge.max_chars += 1,
                "answered" => challenge.answered = true,
                _ => {}
            }
            let pending = PendingWorkRef {
                key: PendingWorkKey {
                    operation: producer.operation.clone(),
                    request_digest: producer.request_digest.clone(),
                },
                task: &task,
                producer: &producer,
            };
            let prepared = challenge_matches(&challenge, task.request(), fingerprint, true);
            assert_eq!(prepared, changed == "unchanged", "{changed}");
            assert_eq!(
                matches!(
                    match_pending(
                        &challenge,
                        pending,
                        fingerprint,
                        observation,
                        "config",
                        true
                    ),
                    PendingInputDecision::Unchanged(_)
                ),
                prepared,
                "{changed}: pending and prepared must agree",
            );
            assert_eq!(
                challenge_matches(&challenge, task.request(), fingerprint, false),
                matches!(changed, "unchanged" | "answered"),
                "{changed}: mining does not require an unanswered challenge",
            );
        }
    }
}
