use super::host::HostContext;
use super::*;
use crate::config::{AnswerConfig, JudgeConfig};
use crate::solver::contract::{AnswerTask, GradeTask};

pub(super) struct AnswerServices<'a> {
    host: &'a mut HostContext,
}
pub(super) struct GradeServices<'a> {
    host: &'a mut HostContext,
}
pub(super) struct MineServices<'a> {
    host: &'a mut HostContext,
}

macro_rules! common_services {
    ($service:ident, $lane:ident) => {
        impl<'a> $service<'a> {
            pub(super) fn new(host: &'a mut HostContext) -> Self {
                Self { host }
            }
            pub(super) fn observation_current(&self, observation: &Observation) -> Result<bool> {
                self.host
                    .scoped_observation_current(LaneId::$lane, observation)
            }
            pub(super) fn active(&self) -> Result<bool> {
                self.host.active(LaneId::$lane)
            }
            pub(super) fn discovery_allowed(&self) -> Result<bool> {
                self.host.discovery_allowed(LaneId::$lane)
            }
            pub(super) fn withdraw_ordinary_idle_extension(&mut self) -> Result<()> {
                self.host.withdraw_ordinary_idle_extension(LaneId::$lane)
            }
            pub(super) fn collect_reconciliation(&mut self) -> Result<()> {
                self.host.collect_reconciliation(LaneId::$lane)
            }
            pub(super) async fn cancel_reconciliation(
                &mut self,
                deadline: tokio::time::Instant,
            ) -> Result<()> {
                self.host
                    .cancel_reconciliation(LaneId::$lane, deadline)
                    .await
            }
            pub(super) fn preparation(&mut self) -> Result<Option<Operation>> {
                self.host.current_preparation(LaneId::$lane)
            }
            pub(super) fn has_preparation(&self) -> Result<bool> {
                self.host.has_preparation(LaneId::$lane)
            }
            pub(super) fn binding(&self, op: &Operation) -> Result<OperationBinding> {
                self.host.scoped_binding(LaneId::$lane, op)
            }
            pub(super) fn draft_current(&self, binding: &OperationBinding) -> Result<bool> {
                self.host.scoped_draft_current(LaneId::$lane, binding)
            }
            pub(super) fn retire_unsent_with_detail(
                &mut self,
                binding: &OperationBinding,
                reason: &'static str,
                detail: Option<&'static str>,
            ) -> Result<()> {
                self.host
                    .retire_unsent_with_detail(LaneId::$lane, binding, reason, detail)
            }
            pub(super) fn record_wait_transition(&mut self, op_id: i64, code: &'static str) {
                self.host.record_wait_transition(LaneId::$lane, op_id, code);
            }
            pub(super) fn discovery_backed_off(&self) -> Result<bool> {
                self.host.discovery_backed_off(LaneId::$lane)
            }
            pub(super) fn ready_current(&self, ready: &ReadyEffect) -> Result<bool> {
                self.host.scoped_ready_current(LaneId::$lane, ready)
            }
            pub(super) fn can_fresh(
                &self,
                id: i64,
                target: crate::runtime::host::FreshTarget,
            ) -> bool {
                self.host.can_fresh(LaneId::$lane, id, target)
            }
            pub(super) fn deadline_now(&self) -> i64 {
                self.host.deadline_now()
            }
        }
    };
}
macro_rules! challenge_services {
    ($service:ident, $lane:ident) => {
        impl $service<'_> {
            pub(super) fn has_staged_challenge(&self) -> bool {
                self.host.has_staged_challenge(LaneId::$lane)
            }
            pub(super) fn stage_ordinary_discovery(&mut self) {
                self.host.stage_ordinary_challenge(LaneId::$lane);
            }
            pub(super) fn take_settled_challenge(
                &mut self,
                claim: &ChallengeClaim,
            ) -> Option<PhysicalChallengeOutcome> {
                self.host.take_settled_challenge_claim(LaneId::$lane, claim)
            }
            pub(super) fn finish_ordinary_challenge(
                &mut self,
                claim: &ChallengeClaim,
                outcome: &PhysicalChallengeOutcome,
            ) -> Result<Option<(Challenge, Observation)>> {
                self.host
                    .finish_ordinary_challenge_claim(LaneId::$lane, claim, outcome)
            }
            pub(super) fn finish_targeted_challenge(
                &mut self,
                claim: &ChallengeClaim,
                outcome: &PhysicalChallengeOutcome,
            ) -> Result<Option<(Challenge, Observation)>> {
                self.host
                    .finish_targeted_challenge_claim(LaneId::$lane, claim, outcome)
            }
            pub(super) async fn cancel_challenge(
                &mut self,
                claim: ChallengeClaim,
                deadline: tokio::time::Instant,
                ordinary: bool,
            ) -> Result<Option<(Challenge, Observation)>> {
                self.host
                    .cancel_challenge_claim(LaneId::$lane, claim, deadline, ordinary)
                    .await
            }
        }
    };
}
common_services!(AnswerServices, Answer);
common_services!(GradeServices, Judge);
common_services!(MineServices, Mine);
challenge_services!(AnswerServices, Answer);
challenge_services!(MineServices, Mine);

impl AnswerServices<'_> {
    pub(super) fn config(&self) -> &AnswerConfig {
        self.host.answer_config()
    }
    pub(super) fn lane_revision(&self) -> Result<String> {
        self.host.lane_revision(LaneId::Answer)
    }
    pub(super) fn stage_targeted_pending(&mut self, key: super::answer::PendingTarget) {
        self.host.stage_challenge(
            LaneId::Answer,
            crate::runtime::host::StagedChallengeKind::AnswerPending(key),
        );
    }
    pub(super) fn stage_targeted_prepared(&mut self, op: Operation) {
        self.host.stage_challenge(
            LaneId::Answer,
            crate::runtime::host::StagedChallengeKind::AnswerPrepared(Box::new(op)),
        );
    }
    pub(super) fn effect_busy(&self) -> bool {
        self.host.effect_busy()
    }
    pub(super) fn evaluate_answer_idle_extension(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        shared_phase_locked: bool,
        model_or_loop_occupied: bool,
    ) -> Result<u64> {
        let phase = if shared_phase_locked {
            "challenge:poll"
        } else {
            "answer:poll"
        };
        self.host.evaluate_answer_idle_extension(
            challenge,
            observation,
            phase,
            model_or_loop_occupied,
        )
    }
    pub(super) fn evaluate_answer_elective_idle(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        model_or_loop_occupied: bool,
    ) -> Result<bool> {
        self.host
            .evaluate_answer_elective_idle(challenge, observation, model_or_loop_occupied)
    }
    pub(super) fn emit_ready(
        &self,
        intent: crate::protocol::AnswerIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.host.answer_ready(intent, binding, observation)
    }
    pub(super) fn answer_epoch_attempted(&self, epoch: u64) -> Result<bool> {
        self.host.answer_epoch_attempted(epoch)
    }
    pub(super) fn uncertain_answer(&self, epoch: u64) -> Result<Option<Operation>> {
        self.host.uncertain_answer(epoch)
    }
    pub(super) fn answer_retry_allowed(&self, op: &Operation) -> Result<bool> {
        self.host.scoped_answer_retry_allowed(op)
    }
    pub(super) fn can_reuse_answer_payload(&self, original_id: i64) -> Result<bool> {
        self.host.can_reuse_answer_payload(original_id)
    }
    pub(super) fn answerloop_enabled(&self) -> bool {
        self.host.answerloop_enabled()
    }
    pub(super) fn begin_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        challenge: &Challenge,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        self.host
            .begin_answerloop(slot, challenge, key, retry, observation)
    }
    pub(super) fn collect_answerloop(&mut self, slot: &mut AnswerLoopSlot) -> Result<()> {
        self.host.collect_answerloop(slot)
    }
    pub(super) fn advance_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        input: super::answer::LoopInput<'_>,
    ) -> Result<()> {
        self.host.advance_answerloop(slot, input)
    }
    pub(super) fn launch_pending_loop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        input: super::answer::LoopInput<'_>,
    ) -> Result<()> {
        self.host.launch_answerloop(slot, input)
    }
    pub(super) fn observe_answerloop_challenge(
        &mut self,
        slot: &mut AnswerLoopSlot,
        challenge: &Challenge,
    ) -> Result<()> {
        self.host.observe_answerloop_challenge(slot, challenge)
    }
    pub(super) fn retire_pending_loop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        key: &PendingLoopKey,
        reason: &'static str,
        invalidate_run: bool,
    ) -> Result<()> {
        self.host
            .retire_answerloop(slot, key, reason, invalidate_run)
    }
    pub(super) fn finalize_stalled_once_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
    ) -> Result<()> {
        self.host.finalize_stalled_once_answerloop(slot)
    }
    pub(super) async fn cancel_answerloop(
        &mut self,
        slot: &mut AnswerLoopSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.host.cancel_answerloop(slot, deadline).await
    }
    pub(super) fn begin_retry(
        &mut self,
        original: &OperationBinding,
        key: &str,
        observation: &Observation,
    ) -> Result<bool> {
        self.host.begin_answer_retry(original, key, observation)
    }
    pub(super) fn task(&self, challenge: &Challenge) -> Result<AnswerTask> {
        self.host.answer_task(challenge)
    }
    pub(super) fn begin_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        task: AnswerTask,
        fingerprint: String,
        key: &str,
        retry: Option<&Operation>,
        observation: &Observation,
    ) -> Result<bool> {
        self.host
            .begin_answer_model(slot, task, fingerprint, key, retry, observation)
    }
    pub(super) fn collect_model(&mut self, slot: &mut AnswerModelSlot) -> Result<()> {
        self.host.collect_answer_model(slot)
    }
    pub(super) fn launch_pending(
        &mut self,
        slot: &mut AnswerModelSlot,
        matched: super::answer::AnswerInputMatch,
    ) -> Result<()> {
        self.host.launch_answer_model(slot, matched)
    }
    pub(super) fn retire_pending(
        &mut self,
        slot: &mut AnswerModelSlot,
        key: &PendingWorkKey,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        self.host.retire_answer_model(slot, key, reason, detail)
    }
    pub(super) async fn cancel_model(
        &mut self,
        slot: &mut AnswerModelSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.host.cancel_answer_model(slot, deadline).await
    }
}
impl GradeServices<'_> {
    pub(super) fn host(&self) -> &HostContext {
        self.host
    }
    pub(super) fn discovered(&mut self) -> Result<()> {
        self.host.discovered(LaneId::Judge)
    }
    pub(super) fn record_ordinary_discovery_applied(&mut self) -> Result<()> {
        self.host.record_ordinary_discovery_applied_with_phase(
            LaneId::Judge,
            crate::store::now(),
            "judge:poll",
        )
    }
    pub(super) fn evaluate_and_apply_judge_idle_extension(
        &mut self,
        eligible: bool,
        source: Option<(i64, i64, i64, &AdmissionStampSnapshot)>,
    ) -> Result<()> {
        self.host
            .evaluate_and_apply_judge_idle_extension(eligible, source)
    }
    pub(super) fn on_validated_assignment_observed(
        &mut self,
        assignment: &Assignment,
        completed_at: i64,
        sequence: u64,
        stamp: &AdmissionStampSnapshot,
    ) {
        self.host
            .on_validated_assignment_observed(assignment, completed_at, sequence, stamp);
    }
    pub(super) fn pace_fresh(&mut self, id: i64, target: crate::runtime::host::FreshTarget) {
        self.host.pace_fresh(LaneId::Judge, id, target)
    }
    pub(super) fn clear_fresh_pace(&mut self, id: i64, target: crate::runtime::host::FreshTarget) {
        self.host.clear_fresh_pace(LaneId::Judge, id, target)
    }
    pub(super) fn observation(&self, flight: &ReadFlight) -> Result<Observation> {
        self.host.read_observation(LaneId::Judge, flight)
    }
    pub(super) fn participation(&self, observation: &Observation, value: &Value) -> Result<()> {
        self.host
            .record_participation(LaneId::Judge, observation, value)
    }
    pub(super) fn finish_read(
        &mut self,
        flight: &ReadFlight,
        result: Result<crate::protocol::HostedResponse>,
    ) -> Result<Option<Response>> {
        self.host.finish_scoped_read(LaneId::Judge, flight, result)
    }
    pub(super) fn cancel_read(&mut self, flight: &ReadFlight) -> Result<()> {
        self.host.cancel_scoped_read(LaneId::Judge, flight)
    }
    pub(super) fn consume_fresh(&mut self, id: i64, target: crate::runtime::host::FreshTarget) {
        self.host.consume_fresh(LaneId::Judge, id, target)
    }
    pub(super) fn start_identity(&mut self) -> Result<()> {
        self.host.start_identity(LaneId::Judge)
    }
    pub(super) fn config(&self) -> &JudgeConfig {
        self.host.grade_config()
    }
    pub(super) fn lane_revision(&self) -> Result<String> {
        self.host.lane_revision(LaneId::Judge)
    }
    pub(super) fn effect_busy(&self) -> bool {
        self.host.effect_busy()
    }
    pub(super) fn effect_allowed(&self) -> bool {
        self.host.effect_allowed(LaneId::Judge)
    }
    pub(super) fn defer_reads(&self) -> Option<u8> {
        self.host.defer_reads()
    }
    pub(super) fn can_stage_inventory(
        &mut self,
        offset: Option<u64>,
        targeted: bool,
        blocked_mask: u8,
    ) -> Result<bool> {
        self.host
            .can_stage_inventory(offset, targeted, blocked_mask)
    }
    pub(super) fn can_stage_hydration(
        &mut self,
        id: &str,
        ordinary: bool,
        blocked_mask: u8,
    ) -> Result<bool> {
        self.host.can_stage_hydration(id, ordinary, blocked_mask)
    }
    pub(super) fn begin_discovery(
        &mut self,
        offset: Option<u64>,
        targeted: bool,
    ) -> Result<Option<ReadFlight>> {
        self.host.begin_inventory(offset, targeted)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_inventory_activity(
        &mut self,
        flight: &ReadFlight,
        targeted: bool,
        offset: u64,
        has_more: Option<bool>,
        page_complete: bool,
        ids: &[String],
        rows_json: &Value,
    ) {
        self.host.record_inventory_activity(
            flight.activity_generation,
            flight.activity_kind,
            targeted,
            offset,
            has_more,
            page_complete,
            ids,
            rows_json,
        );
    }
    pub(super) fn record_hydration_activity(
        &mut self,
        flight: &ReadFlight,
        assignment_id: &str,
        body: &Value,
    ) {
        self.host
            .record_hydration_activity(flight.activity_generation, assignment_id, body);
    }
    pub(super) fn inventory_offset(&self) -> Result<u64> {
        self.host.judge_inventory_offset()
    }
    pub(super) fn set_inventory_offset(&self, offset: u64) -> Result<()> {
        self.host.set_judge_inventory_offset(offset)
    }
    pub(super) fn begin_hydration(
        &mut self,
        id: &str,
        ordinary: bool,
    ) -> Result<Option<ReadFlight>> {
        self.host.begin_hydration(id, ordinary)
    }
    pub(super) fn evaluate_assignment(&mut self, id: &str, usable: bool) -> Result<()> {
        self.host.evaluate_assignment(id, usable)
    }
    pub(super) fn evaluate_inventory(&mut self, usable: bool) -> Result<()> {
        self.host.evaluate_inventory(usable)
    }
    pub(super) fn assignment_blocker(&self, id: &str) -> Result<Option<&'static str>> {
        self.host.assignment_blocker(id)
    }
    pub(super) fn assignment_excluded(&self, id: &str) -> bool {
        self.host.assignment_excluded(id)
    }
    pub(super) fn record_abstention(
        &mut self,
        assignment: &Assignment,
        observation: &Observation,
    ) -> Result<bool> {
        self.host.record_grade_abstention(assignment, observation)
    }
    pub(super) fn emit_ready(
        &self,
        intent: crate::protocol::GradeIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.host.grade_ready(intent, binding, observation)
    }
    pub(super) fn task(&self, assignment: &Assignment) -> Result<Option<GradeTask>> {
        self.host.grade_task(assignment)
    }
    pub(super) fn begin_model(
        &mut self,
        slot: &mut GradeModelSlot,
        task: GradeTask,
        key: &str,
        observation: &Observation,
    ) -> Result<bool> {
        self.host.begin_grade_model(slot, task, key, observation)
    }
    pub(super) fn collect_model(&mut self, slot: &mut GradeModelSlot) -> Result<()> {
        self.host.collect_grade_model(slot)
    }
    pub(super) fn launch_pending(
        &mut self,
        slot: &mut GradeModelSlot,
        matched: super::judge::GradeInputMatch,
    ) -> Result<()> {
        self.host.launch_grade_model(slot, matched)
    }
    pub(super) fn retire_pending(
        &mut self,
        slot: &mut GradeModelSlot,
        key: &PendingWorkKey,
        reason: &'static str,
        detail: Option<&'static str>,
    ) -> Result<()> {
        self.host.retire_grade_model(slot, key, reason, detail)
    }
    pub(super) async fn cancel_model(
        &mut self,
        slot: &mut GradeModelSlot,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.host.cancel_grade_model(slot, deadline).await
    }
}
impl MineServices<'_> {
    pub(super) fn stage_targeted_prepared(&mut self, op: Operation) {
        self.host.stage_challenge(
            LaneId::Mine,
            crate::runtime::host::StagedChallengeKind::MinePrepared(Box::new(op)),
        );
    }
    pub(super) fn effect_allowed(&self) -> bool {
        self.host.effect_allowed(LaneId::Mine)
    }
    pub(super) fn evaluate_mine_idle_extension(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        shared_phase_locked: bool,
        completed_at: i64,
    ) -> Result<u64> {
        let phase = if shared_phase_locked {
            "challenge:poll"
        } else {
            "mine:poll"
        };
        self.host
            .evaluate_mine_idle_extension(challenge, observation, phase, completed_at)
    }
    pub(super) fn evaluate_mine_elective_idle(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        completed_at: i64,
    ) -> Result<(bool, Option<i64>)> {
        self.host
            .evaluate_mine_elective_idle(challenge, observation, completed_at)
    }
    pub(super) fn emit_ready(
        &self,
        intent: crate::protocol::MineIntent,
        binding: OperationBinding,
        observation: Observation,
    ) -> Result<ReadyEffect> {
        self.host.mine_ready(intent, binding, observation)
    }
    pub(super) fn begin_preparation(
        &mut self,
        challenge: &Challenge,
        observation: &Observation,
    ) -> Result<bool> {
        self.host.begin_mine_preparation(challenge, observation)
    }
}
