use super::*;
use crate::config::{AnswerConfig, JudgeConfig};
use crate::protocol::{AnswerIntent, EffectIntent, GradeIntent, MineIntent};
use crate::runtime::registry::lane_index;
use crate::solver::contract::{AnswerTask, GradeTask};
use crate::store::{AdmissionObservation, LaneAdmissionGuard, PreparationInputs};

impl HostContext {
    pub(in crate::runtime) fn answer_config(&self) -> &AnswerConfig {
        &self.config.capabilities.answer
    }
    pub(in crate::runtime) fn grade_config(&self) -> &JudgeConfig {
        &self.config.capabilities.judge
    }
    pub(in crate::runtime) fn lane_revision(&self, lane: LaneId) -> Result<String> {
        self.config.lane_revision(lane)
    }
    pub(in crate::runtime) fn admission_stamp(
        &self,
        lane: LaneId,
    ) -> Result<AdmissionStampSnapshot> {
        Ok(AdmissionStampSnapshot {
            account_generation: self.store.control()?.generation,
            lane_control_revision: self.store.lane_control(lane)?.control_revision,
            authority_epoch: self.authority_epoch,
            lane_config_revision: self.config.lane_revision(lane)?,
        })
    }
    pub(in crate::runtime) fn lane_gates(
        &self,
        lane: LaneId,
    ) -> Result<Option<(AccountAdmissionGuard, LaneAdmissionGuard)>> {
        let Some(account) = self.gate()? else {
            return Ok(None);
        };
        match LaneAdmissionGuard::try_acquire(&self.config, lane) {
            Ok(gate) => Ok(Some((account, gate))),
            Err(error) if gate_busy(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn validate_binding(&self, lane: LaneId, binding: &OperationBinding) -> Result<Operation> {
        anyhow::ensure!(binding.lane_id == lane, "operation lane binding mismatch");
        let op = self
            .store
            .operation(binding.operation_id)?
            .context("operation missing")?;
        anyhow::ensure!(
            self.store.operation_binding(&op)? == *binding,
            "operation account or revision binding mismatch"
        );
        Ok(op)
    }
    pub(in crate::runtime) fn scoped_binding(
        &self,
        lane: LaneId,
        op: &Operation,
    ) -> Result<OperationBinding> {
        anyhow::ensure!(op.kind == lane, "operation lane mismatch");
        let binding = self.store.operation_binding(op)?;
        self.validate_binding(lane, &binding)?;
        Ok(binding)
    }
    pub(in crate::runtime) fn scoped_draft_current(
        &self,
        lane: LaneId,
        binding: &OperationBinding,
    ) -> Result<bool> {
        let op = self.validate_binding(lane, binding)?;
        Ok(matches!(
            op.state.as_str(),
            "generating" | "generated" | "prepared" | "retry"
        ) && op.generation == self.store.control()?.generation)
    }
    pub(in crate::runtime) fn retire_unsent_with_detail(
        &mut self,
        lane: LaneId,
        binding: &OperationBinding,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        self.validate_binding(lane, binding)?;
        self.clear_wait_transition(lane);
        self.store
            .retire_unsent_with_detail(binding, reason, detail)
    }
    pub(in crate::runtime) fn read_preflight_open(
        &self,
        key: &ReadKey,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<bool> {
        let cutoff = self.deadline_now();
        Ok(!self.stopping()
            && self
                .store
                .request_not_before(&self.config, endpoint, resource)?
                <= cutoff
            && self.store.read_backoff(key)?.next_at <= cutoff)
    }
    pub(in crate::runtime) fn endpoint_class_open(
        &self,
        endpoint: Endpoint,
        blocked_mask: u8,
    ) -> bool {
        if !self.controller || self.once.is_some() {
            return true;
        }
        let Some(class_id) = crate::runtime::read_adapter::endpoint_class(endpoint) else {
            return true;
        };
        (blocked_mask & ((1u8 << 7) | (1u8 << class_id))) == 0
    }
    pub(in crate::runtime) fn discovery_backed_off(&self, lane: LaneId) -> Result<bool> {
        let key = Self::discovery_key(lane);
        let endpoint = match lane {
            LaneId::Answer | LaneId::Mine => Endpoint::Challenge,
            LaneId::Judge => Endpoint::Assignments,
        };
        Ok(!self.read_preflight_open(&key, endpoint, None)?)
    }
    pub(in crate::runtime) fn has_preparation(&self, lane: LaneId) -> Result<bool> {
        Ok(self.store.preparation(lane)?.is_some())
    }
    pub(in crate::runtime) fn defer_reads(&self) -> Option<u8> {
        self.defer_reads
    }
    fn inventory_activity_kind(
        offset: Option<u64>,
        targeted: bool,
    ) -> crate::protocol::ActivityKind {
        if targeted {
            crate::protocol::ActivityKind::InventoryTarget
        } else if offset.unwrap_or(0) == 0 {
            crate::protocol::ActivityKind::InventoryHead
        } else {
            crate::protocol::ActivityKind::InventoryPage
        }
    }
    pub(in crate::runtime) fn can_stage_inventory(
        &mut self,
        offset: Option<u64>,
        targeted: bool,
        blocked_mask: u8,
    ) -> Result<bool> {
        if self.config.capabilities.judge.mode == Mode::Off {
            return Ok(false);
        }
        if !targeted && offset.unwrap_or(0) == 0 {
            let backoff = self
                .store
                .read_backoff(&Self::discovery_key(LaneId::Judge))?;
            if self.ordinary_discovery_next_at(LaneId::Judge, &backoff)? > self.deadline_now() {
                return Ok(false);
            }
        }
        if !self.read_preflight_open(
            &Self::discovery_key(LaneId::Judge),
            Endpoint::Assignments,
            None,
        )? {
            return Ok(false);
        }
        if !self.endpoint_class_open(Endpoint::Assignments, blocked_mask) {
            self.record_deferred_transition(Self::inventory_activity_kind(offset, targeted));
            return Ok(false);
        }
        Ok(true)
    }
    pub(in crate::runtime) fn can_stage_hydration(
        &mut self,
        id: &str,
        ordinary: bool,
        blocked_mask: u8,
    ) -> Result<bool> {
        if self.config.capabilities.judge.mode == Mode::Off {
            return Ok(false);
        }
        if ordinary
            && self
                .once
                .as_ref()
                .is_some_and(|plan| plan.lane(LaneId::Judge).hydrations >= 2)
        {
            return Ok(false);
        }
        if !self.read_preflight_open(
            &ReadKey::Assignment {
                assignment_id: id.into(),
            },
            Endpoint::ExplorerTx,
            Some(id),
        )? {
            return Ok(false);
        }
        if !self.endpoint_class_open(Endpoint::ExplorerTx, blocked_mask) {
            self.record_deferred_transition(crate::protocol::ActivityKind::Hydration);
            return Ok(false);
        }
        Ok(true)
    }
    pub(in crate::runtime) fn effect_busy(&self) -> bool {
        self.effect.is_some()
    }
    pub(in crate::runtime) fn scoped_ready_current(
        &self,
        lane: LaneId,
        ready: &ReadyEffect,
    ) -> Result<bool> {
        self.scoped_binding(lane, &ready.op)?;
        Ok(self.ready_current(ready)?
            && !self
                .store
                .challenge_contradicts_ready(&ready.op, &ready.observation.stamp)?)
    }
    fn validate_read(&self, lane: LaneId, flight: &ReadFlight) -> Result<()> {
        let owned = match &flight.key {
            ReadKey::Discovery { lane: owner, .. } => *owner == lane,
            ReadKey::Assignment { .. } => lane == LaneId::Judge,
            _ => false,
        };
        anyhow::ensure!(owned, "read flight is not owned by lane");
        Ok(())
    }
    pub(in crate::runtime) fn build_observation(
        &self,
        lane: LaneId,
        stamp: AdmissionStampSnapshot,
        completed: Instant,
        completed_at: i64,
    ) -> Observation {
        let budget = Duration::from_secs(self.config.schedule(lane).observation_max_age_seconds);
        Observation {
            stamp,
            admit_before: completed + budget,
            admit_before_unix: completed_at
                .saturating_add(i64::try_from(budget.as_secs()).unwrap_or(i64::MAX)),
        }
    }
    pub(in crate::runtime) fn read_observation(
        &self,
        lane: LaneId,
        flight: &ReadFlight,
    ) -> Result<Observation> {
        self.validate_read(lane, flight)?;
        let stamp = flight
            .lane_stamp
            .clone()
            .context("lane observation stamp missing")?;
        Ok(self.build_observation(lane, stamp, flight.completed()?, flight.completed_at))
    }
    pub(in crate::runtime) fn scoped_observation_current(
        &self,
        lane: LaneId,
        observation: &Observation,
    ) -> Result<bool> {
        Ok(observation.stamp == self.admission_stamp(lane)?
            && Instant::now() < observation.admit_before
            && !self.reload_blocked)
    }
    pub(in crate::runtime) fn finish_scoped_read(
        &mut self,
        lane: LaneId,
        flight: &ReadFlight,
        result: Result<HostedResponse>,
    ) -> Result<Option<Response>> {
        self.validate_read(lane, flight)?;
        self.finish_read(flight, result)
    }
    pub(in crate::runtime) fn cancel_scoped_read(
        &mut self,
        lane: LaneId,
        flight: &ReadFlight,
    ) -> Result<()> {
        self.validate_read(lane, flight)?;
        self.cancel_read_flight(flight)
    }
    #[cfg(test)]
    pub(in crate::runtime) fn begin_challenge(
        &mut self,
        lane: LaneId,
    ) -> Result<Option<ReadFlight>> {
        anyhow::ensure!(
            lane != LaneId::Judge,
            "judge cannot read challenge through this port"
        );
        self.launch_read(
            lane,
            Self::discovery_key(lane),
            Endpoint::Challenge,
            None,
            None,
        )
    }
    pub(in crate::runtime) fn begin_inventory(
        &mut self,
        offset: Option<u64>,
        targeted: bool,
    ) -> Result<Option<ReadFlight>> {
        if self.config.capabilities.judge.mode == Mode::Off {
            return Ok(None);
        }
        let ordinary_first_page = !targeted && offset.unwrap_or(0) == 0;
        if ordinary_first_page {
            let backoff = self
                .store
                .read_backoff(&Self::discovery_key(LaneId::Judge))?;
            if self.ordinary_discovery_next_at(LaneId::Judge, &backoff)? > self.deadline_now() {
                return Ok(None);
            }
        }
        let activity_kind = Self::inventory_activity_kind(offset, targeted);
        self.launch_read_with_activity(
            LaneId::Judge,
            Self::discovery_key(LaneId::Judge),
            Endpoint::Assignments,
            None,
            offset,
            activity_kind,
        )
    }
    pub(in crate::runtime) fn judge_inventory_offset(&self) -> Result<u64> {
        self.store.judge_inventory_offset()
    }
    pub(in crate::runtime) fn set_judge_inventory_offset(&self, offset: u64) -> Result<()> {
        self.store.set_judge_inventory_offset(offset)
    }
    pub(in crate::runtime) fn begin_hydration(
        &mut self,
        id: &str,
        ordinary: bool,
    ) -> Result<Option<ReadFlight>> {
        if self.config.capabilities.judge.mode == Mode::Off {
            return Ok(None);
        }
        if ordinary
            && self
                .once
                .as_ref()
                .is_some_and(|plan| plan.lane(LaneId::Judge).hydrations >= 2)
        {
            return Ok(None);
        }
        let flight = self.launch_read(
            LaneId::Judge,
            ReadKey::Assignment {
                assignment_id: id.into(),
            },
            Endpoint::ExplorerTx,
            Some(id),
            None,
        )?;
        if flight.is_some()
            && ordinary
            && let Some(plan) = &mut self.once
        {
            plan.lane_mut(LaneId::Judge).hydrations += 1;
        }
        Ok(flight)
    }
    pub(in crate::runtime) fn collect_reconciliation(&mut self, lane: LaneId) -> Result<()> {
        let index = lane_index(lane);
        let mut recovery = std::mem::take(&mut self.recovery[index]);
        let result = recovery.collect(self);
        self.recovery[index] = recovery;
        result
    }
    pub(in crate::runtime) fn poll_reconciliation(
        &mut self,
        lane: LaneId,
        global_recovery_budget: usize,
        blocking_only: bool,
    ) -> Result<usize> {
        let index = lane_index(lane);
        let mut recovery = std::mem::take(&mut self.recovery[index]);
        let result = recovery.plan(self, lane, global_recovery_budget, blocking_only);
        self.recovery[index] = recovery;
        result
    }
    pub(in crate::runtime) async fn cancel_reconciliation(
        &mut self,
        lane: LaneId,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let index = lane_index(lane);
        let mut recovery = std::mem::take(&mut self.recovery[index]);
        let result = recovery.cancel(self, deadline).await;
        self.recovery[index] = recovery;
        result
    }
    fn make_ready(
        &self,
        lane: LaneId,
        binding: OperationBinding,
        observation: Observation,
        intent: EffectIntent,
    ) -> Result<ReadyEffect> {
        let op = self.validate_binding(lane, &binding)?;
        anyhow::ensure!(intent.lane() == lane, "typed intent lane mismatch");
        anyhow::ensure!(
            op.strict_epoch.is_some(),
            "ready effect requires unambiguous strict solver.epoch"
        );
        anyhow::ensure!(
            self.config.lane_revision(lane)? == observation.stamp.lane_config_revision
                && self
                    .store
                    .operation_config_current(&self.config, &binding)?,
            "prepared configuration changed"
        );
        let due_at = self.store.operation_ready_at(op.id)?;
        Ok(ReadyEffect {
            op,
            binding,
            observation,
            due_at,
            intent,
        })
    }
    pub(in crate::runtime) fn answer_ready(
        &self,
        intent: AnswerIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.make_ready(
            LaneId::Answer,
            binding,
            observation,
            EffectIntent::Answer(intent),
        )
    }
    pub(in crate::runtime) fn grade_ready(
        &self,
        intent: GradeIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.make_ready(
            LaneId::Judge,
            binding,
            observation,
            EffectIntent::Grade(intent),
        )
    }
    pub(in crate::runtime) fn mine_ready(
        &self,
        intent: MineIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.make_ready(
            LaneId::Mine,
            binding,
            observation,
            EffectIntent::Mine(intent),
        )
    }
    pub(in crate::runtime) fn answer_epoch_attempted(&self, epoch: u64) -> Result<bool> {
        self.store.answer_epoch_attempted(epoch)
    }
    pub(in crate::runtime) fn uncertain_answer(&self, epoch: u64) -> Result<Option<Operation>> {
        self.store.uncertain_answer(epoch)
    }
    pub(in crate::runtime) fn scoped_answer_retry_allowed(&self, op: &Operation) -> Result<bool> {
        self.scoped_binding(LaneId::Answer, op)?;
        self.answer_retry_allowed(op)
    }
    pub(in crate::runtime) fn can_reuse_answer_payload(&self, original_id: i64) -> Result<bool> {
        self.store
            .can_reuse_answer_payload(&self.config, original_id)
    }
    pub(in crate::runtime) fn begin_answer_retry(
        &mut self,
        binding: &OperationBinding,
        key: &str,
        observation: &Observation,
    ) -> Result<bool> {
        let original = self.validate_binding(LaneId::Answer, binding)?;
        anyhow::ensure!(
            original.strict_epoch.is_some() && original.payload.is_some(),
            "captured retry origin lacks valid epoch or payload"
        );
        anyhow::ensure!(
            key == original.key,
            "captured retry key does not match canonical origin"
        );
        if !self.effect_allowed(LaneId::Answer) {
            return Ok(false);
        }
        if !self.permit_current()? {
            self.start_identity(LaneId::Answer)?;
            return Ok(false);
        }
        let Some((account, lane)) = self.lane_gates(LaneId::Answer)? else {
            return Ok(false);
        };
        self.reload()?;
        if !self.active(LaneId::Answer)?
            || !self.permit_current()?
            || !self.scoped_observation_current(LaneId::Answer, observation)?
            || !self.answer_retry_allowed(&original)?
        {
            return Ok(false);
        }
        let stamp = self.admission_stamp(LaneId::Answer)?;
        Ok(self
            .store
            .begin_preparation(
                &self.config,
                &account,
                &lane,
                &stamp,
                PreparationInputs {
                    lane: LaneId::Answer,
                    key,
                    request: &original.request,
                    retry: Some((&original, true)),
                    policy: &json!({"lane_revision":stamp.lane_config_revision}),
                },
            )?
            .is_some())
    }
    pub(in crate::runtime) fn answer_task(&self, challenge: &Challenge) -> Result<AnswerTask> {
        let mut input = self.challenge_input(LaneId::Answer, challenge)?;
        input.solver.guidance = self.config.capabilities.answer.model.guidance.to_string();
        input.solver.core_guidance = self
            .config
            .capabilities
            .answer
            .model
            .core_guidance
            .to_string();
        AnswerTask::new(input.solver)
    }
    pub(in crate::runtime) fn grade_task(
        &self,
        assignment: &Assignment,
    ) -> Result<Option<GradeTask>> {
        let id = self.request_id(LaneId::Judge, &assignment.id)?;
        Ok(GradeTask::new(SolverRequest {
            id,
            kind: LaneId::Judge,
            epoch: assignment.epoch,
            words: assignment.words.clone(),
            min_chars: 0,
            max_chars: 0,
            assignment: Some(assignment.id.clone()),
            candidate: Some(assignment.answer.clone()),
            history: Vec::new(),
            guidance: self.config.capabilities.judge.model.guidance.to_string(),
            core_guidance: self
                .config
                .capabilities
                .judge
                .model
                .core_guidance
                .to_string(),
            author_history: Some(assignment.author_prior.clone()),
            candidate_author: assignment.author.clone(),
        })
        .ok())
    }
    pub(in crate::runtime) fn assignment_excluded(&self, id: &str) -> bool {
        self.config.judging_assignment_excluded(id)
    }
    pub(in crate::runtime) fn record_grade_abstention(
        &mut self,
        assignment: &Assignment,
        observation: &Observation,
    ) -> Result<bool> {
        anyhow::ensure!(
            assignment.words.is_empty(),
            "grade abstention requires missing words"
        );
        if !self.active(LaneId::Judge)? || self.assignment_excluded(&assignment.id) {
            return Ok(false);
        }
        let Some((account, lane)) = self.lane_gates(LaneId::Judge)? else {
            return Ok(false);
        };
        self.reload()?;
        if !self.active(LaneId::Judge)?
            || !self.scoped_observation_current(LaneId::Judge, observation)?
        {
            return Ok(false);
        }
        self.store.record_grade_abstention(
            &self.config,
            &account,
            &lane,
            &observation.stamp,
            &assignment.id,
            observation.admit_before,
        )
    }
    pub(in crate::runtime) fn assignment_blocker(&self, id: &str) -> Result<Option<&'static str>> {
        if self.assignment_excluded(id) {
            return Ok(Some("configured_exclusion"));
        }
        if let Some(blocker) = self.model_retry_blocker(LaneId::Judge, id)? {
            return Ok(Some(blocker));
        }
        if self.store.attempted(LaneId::Judge, id)? {
            return Ok(Some("already_attempted"));
        }
        if self
            .store
            .read_backoff(&ReadKey::Assignment {
                assignment_id: id.into(),
            })?
            .next_at
            > now()
        {
            return Ok(Some("assignment_read_backoff"));
        }
        if self
            .store
            .request_not_before(&self.config, Endpoint::ExplorerTx, Some(id))?
            > now()
        {
            return Ok(Some("assignment_resource_restricted"));
        }
        Ok(None)
    }
    pub(in crate::runtime) fn evaluate_assignment(&mut self, id: &str, usable: bool) -> Result<()> {
        self.evaluate_read(
            &ReadKey::Assignment {
                assignment_id: id.into(),
            },
            usable,
        )
    }
    pub(in crate::runtime) fn evaluate_inventory(&mut self, usable: bool) -> Result<()> {
        self.evaluate_read(&Self::discovery_key(LaneId::Judge), usable)
    }
    pub(in crate::runtime) fn record_participation(
        &self,
        lane: LaneId,
        observation: &Observation,
        value: &Value,
    ) -> Result<()> {
        self.store
            .record_lane_participation(lane, &observation.stamp, value)
    }
    pub(in crate::runtime) fn begin_mine_preparation(
        &mut self,
        challenge: &Challenge,
        observation: &Observation,
    ) -> Result<bool> {
        let schedule = &self.config.capabilities.mine.schedule;
        if (schedule.each_epoch && self.store.mine_epoch_attempted(challenge.epoch)?)
            || (!schedule.each_epoch
                && self.store.participation_next_at(LaneId::Mine)? > self.deadline_now())
            || !self.preparation_allowed(LaneId::Mine, challenge.epoch)?
        {
            return Ok(false);
        }
        if !self.permit_current()? {
            self.start_identity(LaneId::Mine)?;
            return Ok(false);
        }
        let Some((account, lane)) = self.lane_gates(LaneId::Mine)? else {
            return Ok(false);
        };
        self.reload()?;
        if !self.active(LaneId::Mine)?
            || !self.permit_current()?
            || !self.scoped_observation_current(LaneId::Mine, observation)?
        {
            return Ok(false);
        }
        let key = format!("{}:{}", challenge.epoch, now());
        let input = self.challenge_input(LaneId::Mine, challenge)?;
        let stamp = self.admission_stamp(LaneId::Mine)?;
        let begun = self
            .store
            .begin_preparation(
                &self.config,
                &account,
                &lane,
                &stamp,
                PreparationInputs {
                    lane: LaneId::Mine,
                    key: &key,
                    request: &serde_json::to_value(input)?,
                    retry: None,
                    policy: &json!({"lane_revision":stamp.lane_config_revision}),
                },
            )?
            .is_some();
        Ok(begun)
    }
    pub(in crate::runtime) fn record_admission_observations(
        &mut self,
        lanes: &NativeLanes,
    ) -> Result<()> {
        const OBSERVATION_REFRESH: Duration = Duration::from_secs(15);
        let current_instant = Instant::now();
        let observed_at = now();
        let mut updates = Vec::new();
        let mut next_cache = Vec::new();
        for (index, id) in LaneId::ALL.into_iter().enumerate() {
            let stamp = self.admission_stamp(id)?;
            let mut reasons = Vec::new();
            if !self.active(id)? {
                reasons.push("runtime_admission_closed");
            }
            if self.effect.is_some() {
                reasons.push("effect_in_flight");
            }
            if !self.permit_current()? {
                reasons.push("identity_unverified");
            }
            let mut valid_until = None;
            if let Some(ready) = lanes.ready(id) {
                if !self.ready_current(ready)? {
                    reasons.push("ready_stale");
                }
                if !self.admission_allowed(&ready.op)? {
                    reasons.push("participation_blocked");
                }
                if ready.op.next_at > self.deadline_now() {
                    reasons.push("operation_not_due");
                }
                if self
                    .store
                    .request_not_before(&self.config, ready.intent.endpoint(), None)?
                    > observed_at
                {
                    reasons.push("endpoint_restricted");
                }
                if let Some(permit) = &self.permit {
                    valid_until = Some(ready.observation.admit_before_unix.min(
                        permit.observed_at.saturating_add(
                            self.config.identity.effective_permit_ttl_seconds() as i64,
                        ),
                    ));
                }
            } else {
                reasons.push("no_current_ready_work");
            }
            let state = if reasons.is_empty() { "open" } else { "closed" };
            let key = AdmissionObservationKey {
                stamp,
                state,
                reasons,
                valid_until,
            };
            let unchanged = self.last_admission_observations[index]
                .as_ref()
                .is_some_and(|(last, at)| {
                    *last == key && current_instant.duration_since(*at) < OBSERVATION_REFRESH
                });
            if !unchanged {
                updates.push((index, id, key.clone()));
                next_cache.push((index, key));
            }
        }
        if updates.is_empty() {
            return Ok(());
        }
        let batch: Vec<_> = updates
            .iter()
            .map(|(_, id, key)| {
                (
                    *id,
                    &key.stamp,
                    AdmissionObservation {
                        runtime_instance: &self.authority_instance,
                        state: key.state,
                        reasons: &key.reasons,
                        observed_at,
                        valid_until: key.valid_until,
                    },
                )
            })
            .collect();
        let accepted = self
            .store
            .record_admission_observations_batch(&batch, &self.authority_instance)?;
        for (index, key) in next_cache {
            if accepted[index] {
                self.last_admission_observations[index] = Some((key, current_instant));
            } else {
                self.last_admission_observations[index] = None;
            }
        }
        Ok(())
    }
}
pub(super) fn gate_busy(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<crate::store::LaneControlError>(),
        Some(crate::store::LaneControlError::Busy)
    ) || error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::WouldBlock)
    })
}
