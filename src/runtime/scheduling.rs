use super::*;

impl HostContext {
    pub(in crate::runtime) fn min_lane_budget(&self) -> u64 {
        LaneId::ALL
            .into_iter()
            .map(|kind| {
                self.config
                    .schedule(kind)
                    .poll_seconds
                    .min(self.config.timeouts(kind).http_seconds)
                    .min(self.config.timeouts(kind).read_http_seconds)
            })
            .min()
            .unwrap_or(30)
    }

    pub(in crate::runtime) fn retry_delay(&self, kind: LaneId, minimum: Option<u64>) -> u64 {
        self.config
            .schedule(kind)
            .retry_seconds
            .max(minimum.unwrap_or(0))
            .saturating_add(self.jitter(kind, "retry"))
    }

    pub(in crate::runtime) fn jitter(&self, kind: LaneId, phase: &str) -> u64 {
        stagger(
            &self.config,
            self.config.schedule(kind).jitter_seconds,
            &format!("{}:{phase}", kind.as_str()),
        )
    }

    pub(in crate::runtime) fn discovery_key(kind: LaneId) -> ReadKey {
        ReadKey::Discovery {
            lane: kind,
            source: if kind == LaneId::Judge {
                DiscoverySource::Assignments
            } else {
                DiscoverySource::Challenge
            },
        }
    }

    pub(in crate::runtime) fn ordinary_discovery_failure_jitter(
        &self,
        kind: LaneId,
        backoff: &crate::store::ReadBackoff,
    ) -> u64 {
        if backoff.failures == 0 {
            return 0;
        }
        let idx = crate::runtime::registry::lane_index(kind);
        if let Some(last) = self.last_discovery_failure[idx]
            && backoff.last_failure_at == Some(last.failed_at)
            && backoff.failures == last.failures
        {
            if last.shared_retry_phase {
                stagger(
                    &self.config,
                    self.config.schedule(kind).jitter_seconds,
                    "challenge:retry",
                )
            } else {
                self.jitter(kind, "retry")
            }
        } else {
            self.config.schedule(kind).jitter_seconds
        }
    }

    pub(in crate::runtime) fn ordinary_discovery_next_at(
        &self,
        kind: LaneId,
        backoff: &crate::store::ReadBackoff,
    ) -> Result<i64> {
        if self.once.is_some() {
            return self.store.discovery_next_at(&self.config, kind, backoff);
        }
        let now_s = now();
        let jitter = self.ordinary_discovery_failure_jitter(kind, backoff);
        let base = self.store.ordinary_discovery_next_at_with_jitter(
            &self.config,
            kind,
            backoff,
            jitter,
            now_s,
        )?;
        if backoff.failures == 0
            && let Some(wake_at) = self.active_scheduled_idle_wake_at(kind, base, now_s)?
        {
            return Ok(base.max(wake_at));
        }
        Ok(base)
    }

    pub(in crate::runtime) fn answer_mine_shared_retry_policy(&self) -> bool {
        if !self.answer_mine_phase_locked() {
            return false;
        }
        let a = self.config.schedule(LaneId::Answer);
        let m = self.config.schedule(LaneId::Mine);
        a.discovery_retry_seconds.unwrap_or(a.retry_seconds)
            == m.discovery_retry_seconds.unwrap_or(m.retry_seconds)
            && a.discovery_backoff_max_seconds
                .unwrap_or(a.backoff_max_seconds)
                == m.discovery_backoff_max_seconds
                    .unwrap_or(m.backoff_max_seconds)
    }

    pub(in crate::runtime) fn discovery_allowed(&self, kind: LaneId) -> Result<bool> {
        let backoff = self.store.read_backoff(&Self::discovery_key(kind))?;
        Ok(!self.stopping()
            && self.config.mode(kind) != Mode::Off
            && self.ordinary_discovery_next_at(kind, &backoff)? <= self.deadline_now()
            && self
                .once
                .as_ref()
                .is_none_or(|plan| plan.lane(kind).discovery))
    }

    pub(in crate::runtime) fn consume_once_discovery(&mut self, kind: LaneId) {
        if let Some(plan) = self.once.as_mut() {
            plan.lane_mut(kind).discovery = false;
        }
    }

    pub(in crate::runtime) fn ordinary_discovery_delay(&self, kind: LaneId, phase: &str) -> u64 {
        let spread_window = self.config.ordinary_discovery_spread_window(kind);
        let raw_stagger = stagger(&self.config, spread_window, phase);
        self.config
            .ordinary_discovery_cadence(kind, raw_stagger)
            .delay
    }

    pub(in crate::runtime) fn persist_ordinary_discovery_base(
        &mut self,
        kind: LaneId,
        anchor_at: i64,
        phase: &str,
    ) -> Result<()> {
        let delay = self.ordinary_discovery_delay(kind, phase);
        let deadline = anchor_at
            .saturating_add(crate::decision::pacing::sat_i64(delay))
            .saturating_add(1);
        self.store.defer_until(kind, deadline)?;
        self.ordinary_base_deadline[crate::runtime::registry::lane_index(kind)] = Some(deadline);
        Ok(())
    }

    pub(in crate::runtime) fn discovered(&mut self, kind: LaneId) -> Result<()> {
        self.consume_once_discovery(kind);
        let phase = format!("{}:poll", kind.as_str());
        self.persist_ordinary_discovery_base(kind, now(), &phase)
    }

    pub(in crate::runtime) fn record_ordinary_discovery_applied_with_phase(
        &mut self,
        kind: LaneId,
        applied_at: i64,
        phase: &str,
    ) -> Result<()> {
        let idx = crate::runtime::registry::lane_index(kind);
        if let Some(base_deadline) = self.ordinary_base_deadline[idx]
            && applied_at >= base_deadline
        {
            self.persist_ordinary_discovery_base(kind, applied_at, phase)?;
        }
        Ok(())
    }

    pub(in crate::runtime) fn withdraw_ordinary_idle_extension(
        &mut self,
        kind: LaneId,
    ) -> Result<()> {
        self.revoke_scheduled_idle(kind);
        let idx = crate::runtime::registry::lane_index(kind);
        if let Some(base_deadline) = self.ordinary_base_deadline[idx]
            && self.store.next_at(kind)? > base_deadline
        {
            self.store.defer_until(kind, base_deadline)?;
        }
        Ok(())
    }

    pub(in crate::runtime) fn clear_runtime_schedule_overlays(&mut self) {
        self.scheduled_idle = [None, None, None];
        self.pending_wakes.clear();
        self.causal_recheck = [None, None];
        self.last_causal_accel_at = [None, None];
        self.suppressed_challenge_wake_epoch = None;
        self.accepted_challenge_epoch = None;
        self.last_read_schedule_json = None;
    }

    pub(in crate::runtime) fn revoke_scheduled_idle(&mut self, kind: LaneId) {
        let idx = crate::runtime::registry::lane_index(kind);
        let was_paired = self.scheduled_idle[idx].take().is_some_and(|g| g.paired);
        if was_paired {
            let peer = match kind {
                LaneId::Answer => Some(LaneId::Mine),
                LaneId::Mine => Some(LaneId::Answer),
                LaneId::Judge => None,
            };
            if let Some(peer) = peer {
                let p_idx = crate::runtime::registry::lane_index(peer);
                if self.scheduled_idle[p_idx]
                    .as_ref()
                    .is_some_and(|g| g.paired)
                {
                    self.scheduled_idle[p_idx] = None;
                }
            }
        }
    }

    fn scheduled_idle_gap(&self, kind: LaneId, phase: &str) -> u64 {
        let sched = self.config.schedule(kind);
        let objective = crate::store::ReadScheduleSnapshot::objective_seconds_for(kind);
        let target_gap = sched.poll_seconds.min(objective);
        let spread = sched.jitter_seconds.min(5).min(target_gap / 8);
        let sub = stagger(&self.config, spread, phase);
        target_gap.saturating_sub(sub)
    }

    fn active_scheduled_idle_wake_at(
        &self,
        kind: LaneId,
        base: i64,
        now_s: i64,
    ) -> Result<Option<i64>> {
        let idx = crate::runtime::registry::lane_index(kind);
        let Some(grant) = self.scheduled_idle[idx].as_ref() else {
            return Ok(None);
        };
        let mut current =
            self.controller
                && !self.stopping()
                && !self.reload_blocked
                && self.once.is_none()
                && self.config.mode(kind) == Mode::Active
                && self.config.lane_allows_elective_scheduled_idle(kind)
                && grant.authority_epoch == self.authority_epoch
                && grant.origin_digest_generation == self.origin_digest_generation
                && self
                    .store
                    .control()
                    .ok()
                    .is_some_and(|c| !c.paused && c.generation == grant.control_generation)
                && self.store.lane_control(kind).ok().is_some_and(|lc| {
                    !lc.paused && lc.control_revision == grant.lane_control_revision
                })
                && self
                    .config
                    .lane_revision(kind)
                    .ok()
                    .is_some_and(|rev| rev == grant.lane_revision);
        if matches!(kind, LaneId::Answer | LaneId::Mine) && self.challenge_auth_denied {
            current = false;
        }
        if grant.paired && !self.answer_mine_phase_locked() {
            current = false;
        }
        let current_work = grant.source_epoch.zip(grant.source_fingerprint.as_deref());
        let eligible = current
            && !self.has_preparation(kind)?
            && self.store.lane_scheduled_idle_operations_clear(
                &self.config,
                kind,
                current_work,
                now_s,
            )?
            && match kind {
                LaneId::Mine => grant
                    .participation_limit_at
                    .is_none_or(|limit| grant.wake_at <= limit),
                LaneId::Answer | LaneId::Judge => true,
            };
        let to_u64 = |v: i64| u64::try_from(v).unwrap_or(0);
        let view = crate::decision::read_demand::eval_idle_poll(
            crate::decision::read_demand::IdlePollInput {
                now: to_u64(now_s),
                base: to_u64(base),
                grant_until: to_u64(grant.wake_at),
                evidence_until: to_u64(grant.evidence_until),
                current,
                eligible,
                invalidated: !current || !eligible,
            },
        );
        Ok(view
            .scheduled
            .then_some(crate::decision::pacing::sat_i64(view.due)))
    }

    fn lane_elective_idle_ready(&self, kind: LaneId) -> Result<bool> {
        if !self.controller
            || self.once.is_some()
            || self.reload_blocked
            || self.config.mode(kind) != Mode::Active
            || !self.config.lane_allows_elective_scheduled_idle(kind)
            || (matches!(kind, LaneId::Answer | LaneId::Mine) && self.challenge_auth_denied)
            || self.store.control()?.paused
            || self.store.lane_control(kind)?.paused
            || self.has_preparation(kind)?
        {
            return Ok(false);
        }
        let backoff = self.store.read_backoff(&Self::discovery_key(kind))?;
        Ok(backoff.failures == 0 && self.store.discovery_last_success_at(kind)?.is_some())
    }

    pub(in crate::runtime) fn evaluate_answer_elective_idle(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        model_or_loop_occupied: bool,
    ) -> Result<bool> {
        if model_or_loop_occupied
            || !challenge.answered
            || !self.lane_elective_idle_ready(LaneId::Answer)?
        {
            return Ok(false);
        }
        Ok(
            self.scoped_observation_current(LaneId::Answer, observation)?
                && self
                    .store
                    .lane_participation_stamp_current(LaneId::Answer, &observation.stamp)?
                && self.store.lane_scheduled_idle_operations_clear(
                    &self.config,
                    LaneId::Answer,
                    Some((challenge.epoch, &challenge.fingerprint)),
                    now(),
                )?,
        )
    }

    pub(in crate::runtime) fn evaluate_mine_elective_idle(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        completed_at: i64,
    ) -> Result<(bool, Option<i64>)> {
        if !self.lane_elective_idle_ready(LaneId::Mine)? {
            return Ok((false, None));
        }
        let limit_at = if self.config.capabilities.mine.schedule.each_epoch {
            None
        } else {
            let next_participation = self.store.participation_next_at(LaneId::Mine)?;
            if next_participation <= completed_at.max(now()) {
                return Ok((false, None));
            }
            Some(next_participation)
        };
        let epoch_or_interval_settled = self
            .store
            .latest_completed_mine_id_for_epoch(challenge.epoch)?
            .is_some()
            || (!self.config.capabilities.mine.schedule.each_epoch && limit_at.is_some());
        let eligible = self.scoped_observation_current(LaneId::Mine, observation)?
            && self
                .store
                .lane_participation_stamp_current(LaneId::Mine, &observation.stamp)?
            && epoch_or_interval_settled
            && self.store.lane_scheduled_idle_operations_clear(
                &self.config,
                LaneId::Mine,
                Some((challenge.epoch, &challenge.fingerprint)),
                now(),
            )?;
        Ok((eligible, limit_at))
    }

    pub(in crate::runtime) fn compute_lane_scheduled_idle_candidate(
        &self,
        kind: LaneId,
        started_at: i64,
        completed_at: i64,
        phase: &str,
        participation_limit_at: Option<i64>,
    ) -> Result<Option<(i64, i64)>> {
        let now_s = now();
        let gap = self.scheduled_idle_gap(kind, phase);
        if gap == 0 {
            return Ok(None);
        }
        let sched = self.config.schedule(kind);
        let obj = crate::store::ReadScheduleSnapshot::objective_seconds_for(kind);
        let max_from_source = completed_at.saturating_add(crate::decision::pacing::sat_i64(
            sched.poll_seconds.min(obj).saturating_add(1),
        ));
        let mut wake_at = started_at
            .saturating_add(crate::decision::pacing::sat_i64(gap))
            .min(max_from_source);
        if let Some(limit) = participation_limit_at {
            wake_at = wake_at.min(limit);
        }
        let backoff = self.store.read_backoff(&Self::discovery_key(kind))?;
        let ordinary_at = self.store.ordinary_discovery_next_at_with_jitter(
            &self.config,
            kind,
            &backoff,
            0,
            now_s,
        )?;
        if wake_at <= ordinary_at || wake_at <= now_s || wake_at <= completed_at {
            return Ok(None);
        }
        Ok(Some((wake_at, ordinary_at)))
    }

    pub(in crate::runtime) fn install_scheduled_idle_single(
        &mut self,
        kind: LaneId,
        hint: &OrdinaryIdleHint,
    ) -> Result<()> {
        if !hint.elective_eligible {
            self.revoke_scheduled_idle(kind);
            return Ok(());
        }
        if matches!(kind, LaneId::Answer | LaneId::Mine) && self.answer_mine_phase_locked() {
            let peer = if kind == LaneId::Answer {
                LaneId::Mine
            } else {
                LaneId::Answer
            };
            if self.config.mode(peer) != Mode::Off {
                self.revoke_scheduled_idle(kind);
                return Ok(());
            }
        }
        let phase = format!("{}:idle", kind.as_str());
        let Some((wake_at, ordinary_at)) = self.compute_lane_scheduled_idle_candidate(
            kind,
            hint.started_at,
            hint.completed_at,
            &phase,
            hint.participation_limit_at,
        )?
        else {
            self.revoke_scheduled_idle(kind);
            return Ok(());
        };
        let idx = crate::runtime::registry::lane_index(kind);
        self.scheduled_idle[idx] = Some(self.grant_from_hint(
            wake_at,
            ordinary_at,
            hint,
            false,
            hint.participation_limit_at,
        ));
        Ok(())
    }

    fn revoke_scheduled_idle_pair(&mut self) {
        self.revoke_scheduled_idle(LaneId::Answer);
        self.revoke_scheduled_idle(LaneId::Mine);
    }

    fn grant_from_hint(
        &self,
        wake_at: i64,
        ordinary_at: i64,
        hint: &OrdinaryIdleHint,
        paired: bool,
        participation_limit_at: Option<i64>,
    ) -> ScheduledIdleGrant {
        ScheduledIdleGrant {
            wake_at,
            ordinary_at,
            evidence_until: hint.evidence_until,
            source_observed_at: hint.completed_at,
            source_sequence: Some(hint.source_sequence),
            source_epoch: hint.source_epoch,
            source_fingerprint: hint.source_fingerprint.clone(),
            authority_epoch: hint.observation_stamp.authority_epoch,
            control_generation: hint.observation_stamp.account_generation,
            lane_control_revision: hint.observation_stamp.lane_control_revision,
            lane_revision: hint.observation_stamp.lane_config_revision.clone(),
            origin_digest_generation: self.origin_digest_generation,
            paired,
            participation_limit_at,
        }
    }

    pub(in crate::runtime) fn install_scheduled_idle_pair(
        &mut self,
        answer: &OrdinaryIdleHint,
        mine: &OrdinaryIdleHint,
    ) -> Result<()> {
        if !answer.elective_eligible || !mine.elective_eligible || !self.answer_mine_phase_locked()
        {
            self.revoke_scheduled_idle_pair();
            return Ok(());
        }
        let Some((a_wake, a_ord)) = self.compute_lane_scheduled_idle_candidate(
            LaneId::Answer,
            answer.started_at,
            answer.completed_at,
            "challenge:idle",
            None,
        )?
        else {
            self.revoke_scheduled_idle_pair();
            return Ok(());
        };
        let Some((m_wake, m_ord)) = self.compute_lane_scheduled_idle_candidate(
            LaneId::Mine,
            mine.started_at,
            mine.completed_at,
            "challenge:idle",
            mine.participation_limit_at,
        )?
        else {
            self.revoke_scheduled_idle_pair();
            return Ok(());
        };
        let shared_wake = a_wake.min(m_wake);
        let now_s = now();
        if shared_wake <= a_ord.max(m_ord)
            || shared_wake <= now_s
            || shared_wake <= answer.completed_at.max(mine.completed_at)
        {
            self.revoke_scheduled_idle_pair();
            return Ok(());
        }
        let a_idx = crate::runtime::registry::lane_index(LaneId::Answer);
        let m_idx = crate::runtime::registry::lane_index(LaneId::Mine);
        self.scheduled_idle[a_idx] =
            Some(self.grant_from_hint(shared_wake, a_ord, answer, true, None));
        self.scheduled_idle[m_idx] =
            Some(self.grant_from_hint(shared_wake, m_ord, mine, true, mine.participation_limit_at));
        Ok(())
    }

    pub(in crate::runtime) fn record_accepted_challenge_version(
        &mut self,
        _lane: LaneId,
        epoch: u64,
        completed_at: i64,
        sequence: u64,
        stamp: &AdmissionStampSnapshot,
    ) {
        let Some(prev) = self.accepted_challenge_epoch else {
            self.accepted_challenge_epoch = Some(epoch);
            return;
        };
        if epoch <= prev {
            return;
        }
        self.accepted_challenge_epoch = Some(epoch);
        if self
            .suppressed_challenge_wake_epoch
            .is_some_and(|(sup_epoch, _)| sup_epoch <= epoch)
        {
            self.suppressed_challenge_wake_epoch = None;
        }
        self.revoke_scheduled_idle(LaneId::Answer);
        self.revoke_scheduled_idle(LaneId::Mine);
        let _ = (completed_at, sequence);
        let Ok(dest_rev) = self.config.lane_revision(LaneId::Judge) else {
            return;
        };
        let causal_order = self.next_causal_seq();
        self.enqueue_pending_wake(PendingWake {
            destination: WakeDestination::Judge,
            reason: WakeReason::NewSourceVersion,
            source_version: epoch,
            causal_order,
            authority_epoch: stamp.authority_epoch,
            control_generation: stamp.account_generation,
            origin_digest_generation: self.origin_digest_generation,
            dest_lane_revision: dest_rev,
        });
    }

    pub(in crate::runtime) fn on_validated_assignment_observed(
        &mut self,
        assignment: &Assignment,
        completed_at: i64,
        sequence: u64,
        stamp: &AdmissionStampSnapshot,
    ) {
        let _ = (completed_at, sequence);
        let Some(accepted_epoch) = self.accepted_challenge_epoch else {
            return;
        };
        if assignment.epoch <= accepted_epoch {
            return;
        }
        if self
            .suppressed_challenge_wake_epoch
            .is_some_and(|(sup_epoch, _)| assignment.epoch <= sup_epoch)
        {
            return;
        }
        let dest_lane = if self.config.mode(LaneId::Answer) != Mode::Off {
            LaneId::Answer
        } else if self.config.mode(LaneId::Mine) != Mode::Off {
            LaneId::Mine
        } else {
            return;
        };
        let Ok(dest_rev) = self.config.lane_revision(dest_lane) else {
            return;
        };
        let causal_order = self.next_causal_seq();
        self.suppressed_challenge_wake_epoch = Some((assignment.epoch, now()));
        self.enqueue_pending_wake(PendingWake {
            destination: WakeDestination::Challenge,
            reason: WakeReason::NewSourceVersion,
            source_version: assignment.epoch,
            causal_order,
            authority_epoch: stamp.authority_epoch,
            control_generation: stamp.account_generation,
            origin_digest_generation: self.origin_digest_generation,
            dest_lane_revision: dest_rev,
        });
    }

    pub(in crate::runtime) fn expire_challenge_wake_suppression(&mut self, started_at: i64) {
        if self
            .suppressed_challenge_wake_epoch
            .is_some_and(|(_, suppressed_at)| suppressed_at <= started_at)
        {
            self.suppressed_challenge_wake_epoch = None;
        }
    }

    pub(super) fn enqueue_pending_wake(&mut self, wake: PendingWake) {
        if let Some(existing) = self
            .pending_wakes
            .iter_mut()
            .find(|w| w.destination == wake.destination && w.reason == wake.reason)
        {
            if wake.source_version > existing.source_version
                || (wake.source_version == existing.source_version
                    && wake.causal_order > existing.causal_order)
            {
                *existing = wake;
            }
        } else {
            self.pending_wakes.push(wake);
        }
    }

    fn wake_valid_for_current_state(&self, wake: &PendingWake) -> Result<bool> {
        if !self.controller || self.stopping() || self.reload_blocked || self.once.is_some() {
            return Ok(false);
        }
        if wake.authority_epoch != self.authority_epoch
            || wake.origin_digest_generation != self.origin_digest_generation
        {
            return Ok(false);
        }
        let control = self.store.control()?;
        if control.paused || control.generation != wake.control_generation {
            return Ok(false);
        }
        match wake.destination {
            WakeDestination::Judge => {
                if self.config.mode(LaneId::Judge) == Mode::Off
                    || self.store.lane_control(LaneId::Judge)?.paused
                {
                    return Ok(false);
                }
                if self.config.lane_revision(LaneId::Judge)? != wake.dest_lane_revision {
                    return Ok(false);
                }
            }
            WakeDestination::Challenge => {
                let dest_lane = if self.config.mode(LaneId::Answer) != Mode::Off {
                    Some(LaneId::Answer)
                } else if self.config.mode(LaneId::Mine) != Mode::Off {
                    Some(LaneId::Mine)
                } else {
                    None
                };
                let any_active = [LaneId::Answer, LaneId::Mine].into_iter().any(|l| {
                    self.config.mode(l) != Mode::Off
                        && self.store.lane_control(l).ok().is_some_and(|lc| !lc.paused)
                });
                if !any_active
                    || dest_lane.is_none_or(|l| {
                        self.config
                            .lane_revision(l)
                            .ok()
                            .is_none_or(|rev| rev != wake.dest_lane_revision)
                    })
                {
                    return Ok(false);
                }
                if self
                    .accepted_challenge_epoch
                    .is_some_and(|e| e >= wake.source_version)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn accelerate_lane_ordinary_schedule(&mut self, lane: LaneId, now_s: i64) -> Result<bool> {
        if self.config.mode(lane) == Mode::Off || self.store.lane_control(lane)?.paused {
            return Ok(false);
        }
        self.revoke_scheduled_idle(lane);
        let key = Self::discovery_key(lane);
        let backoff = self.store.read_backoff(&key)?;
        let endpoint = if lane == LaneId::Judge {
            Endpoint::Assignments
        } else {
            Endpoint::Challenge
        };
        let endpoint_floor = self
            .store
            .request_not_before(&self.config, endpoint, None)?;
        let failure_overlay = self
            .store
            .ordinary_discovery_failure_overlay(
                &self.config,
                lane,
                &backoff,
                self.ordinary_discovery_failure_jitter(lane, &backoff),
                now_s,
            )
            .unwrap_or(0);
        let hard_floor = backoff.next_at.max(endpoint_floor).max(failure_overlay);
        let current_schedule = self.store.next_at(lane)?;
        let to_u64 = |v: i64| u64::try_from(v).unwrap_or(0);
        let accelerated =
            crate::decision::pacing::sat_i64(crate::decision::read_demand::apply_causal_wake(
                to_u64(hard_floor),
                to_u64(current_schedule),
                to_u64(now_s),
            ));
        if accelerated < current_schedule {
            self.store.defer_until(lane, accelerated)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(in crate::runtime) fn build_read_schedule_snapshot(
        &self,
        now_s: i64,
    ) -> Option<crate::store::ReadScheduleSnapshot> {
        let mut lanes = Vec::new();
        for lane in LaneId::ALL {
            let idx = crate::runtime::registry::lane_index(lane);
            let backoff = self.store.read_backoff(&Self::discovery_key(lane)).ok();
            let base = backoff
                .as_ref()
                .and_then(|b| {
                    self.store
                        .ordinary_discovery_next_at_with_jitter(&self.config, lane, b, 0, now_s)
                        .ok()
                })
                .unwrap_or(0)
                .max(0);
            let (hist_count_u32, earliest_historical_recheck_at) =
                self.historical_receipts.lane_summary(lane, now_s);
            let historical_count = u16::try_from(hist_count_u32).unwrap_or(u16::MAX);
            let Ok(config_revision) = self.config.lane_revision(lane) else {
                continue;
            };
            let Ok(lc) = self.store.lane_control(lane) else {
                continue;
            };
            if let Some(grant) = self.scheduled_idle[idx].as_ref()
                && backoff.as_ref().is_some_and(|b| b.failures == 0)
                && self
                    .active_scheduled_idle_wake_at(lane, base, now_s)
                    .ok()
                    .flatten()
                    .is_some()
            {
                let reason = if lane == LaneId::Judge {
                    "empty"
                } else {
                    "settled"
                };
                lanes.push(crate::store::ReadScheduleLane {
                    lane: lane.as_str().to_owned(),
                    control_revision: grant.lane_control_revision,
                    config_revision,
                    source_seq: grant.source_sequence,
                    source_at: grant.source_observed_at,
                    evidence_until: grant.evidence_until,
                    ordinary_at: grant.ordinary_at.max(0),
                    wake_at: Some(grant.wake_at),
                    reason: reason.to_owned(),
                    paired: grant.paired,
                    historical_count,
                    earliest_historical_recheck_at,
                });
            } else if historical_count > 0 {
                lanes.push(crate::store::ReadScheduleLane {
                    lane: lane.as_str().to_owned(),
                    control_revision: lc.control_revision,
                    config_revision,
                    source_seq: None,
                    source_at: 0,
                    evidence_until: 0,
                    ordinary_at: base,
                    wake_at: None,
                    reason: "ordinary".to_owned(),
                    paired: false,
                    historical_count,
                    earliest_historical_recheck_at,
                });
            }
        }
        if lanes.is_empty() {
            return None;
        }
        let snap = crate::store::ReadScheduleSnapshot {
            schema: crate::store::READ_SCHEDULE_SCHEMA,
            sampled_at: now_s.max(0),
            lanes,
        };
        snap.validate().then_some(snap)
    }

    pub(in crate::runtime) fn read_schedule_semantic_key(
        &self,
        snap: Option<&crate::store::ReadScheduleSnapshot>,
    ) -> Result<String> {
        let control_generation = self.store.control().map(|c| c.generation).unwrap_or(0);
        match snap {
            Some(s) => Ok(serde_json::to_string(&(
                self.authority_epoch,
                control_generation,
                &s.lanes,
            ))?),
            None => Ok(String::new()),
        }
    }

    pub(in crate::runtime) fn publish_read_schedule_out_of_band(&mut self) -> Result<()> {
        if !self.controller || self.stopping() || self.reload_blocked || self.once.is_some() {
            return Ok(());
        }
        let now_s = now();
        let snap = self.build_read_schedule_snapshot(now_s);
        let control_generation = self.store.control().map(|c| c.generation).unwrap_or(0);
        let semantic_key = self.read_schedule_semantic_key(snap.as_ref())?;
        if self.last_read_schedule_json.as_deref() == Some(semantic_key.as_str()) {
            return Ok(());
        }
        if self.store.update_read_schedule_only(
            &self.authority_instance,
            self.authority_epoch,
            control_generation,
            snap.as_ref(),
        )? {
            self.last_read_schedule_json = Some(semantic_key);
        }
        Ok(())
    }

    pub(in crate::runtime) fn earliest_runtime_wake_at(&self, now_s: i64) -> Option<i64> {
        let mut earliest: Option<i64> = None;
        for lane in LaneId::ALL {
            let idx = crate::runtime::registry::lane_index(lane);
            if let Some(grant) = self.scheduled_idle[idx].as_ref()
                && grant.wake_at > now_s
            {
                earliest = Some(earliest.map_or(grant.wake_at, |p| p.min(grant.wake_at)));
            }
            let (_, hist_at) = self.historical_receipts.lane_summary(lane, now_s);
            if let Some(ts) = hist_at
                && ts > now_s
            {
                earliest = Some(earliest.map_or(ts, |p| p.min(ts)));
            }
        }
        for wake in &self.pending_wakes {
            let dest_idx = wake.destination as usize;
            if let Some(last) = self.last_causal_accel_at[dest_idx] {
                let ready_at = last.saturating_add(30);
                if ready_at > now_s {
                    earliest = Some(earliest.map_or(ready_at, |p| p.min(ready_at)));
                }
            }
        }
        earliest
    }

    pub(in crate::runtime) fn compute_ordinary_idle_extension(
        &self,
        kind: LaneId,
        base_delay: u64,
        participation_remaining: Option<u64>,
        eligible: bool,
    ) -> Result<u64> {
        if !eligible || self.config.mode(kind) != Mode::Active {
            return Ok(0);
        }
        if matches!(kind, LaneId::Answer | LaneId::Mine) && self.challenge_auth_denied {
            return Ok(0);
        }
        let key = Self::discovery_key(kind);
        let backoff = self.store.read_backoff(&key)?;
        if backoff.failures > 0 || self.store.discovery_last_success_at(kind)?.is_none() {
            return Ok(0);
        }
        if self.has_preparation(kind)? {
            return Ok(0);
        }
        Ok(self
            .config
            .ordinary_idle_extension_cap(kind, base_delay, participation_remaining))
    }

    pub(in crate::runtime) fn apply_ordinary_idle_extension(
        &mut self,
        kind: LaneId,
        extension_seconds: u64,
    ) -> Result<()> {
        let idx = crate::runtime::registry::lane_index(kind);
        let Some(base_deadline) = self.ordinary_base_deadline[idx] else {
            return Ok(());
        };
        if extension_seconds == 0 {
            return self.withdraw_ordinary_idle_extension(kind);
        }
        let extended =
            base_deadline.saturating_add(crate::decision::pacing::sat_i64(extension_seconds));
        self.store.defer_until(kind, extended)?;
        Ok(())
    }

    pub(in crate::runtime) fn align_shared_challenge_bases(&mut self) -> Result<()> {
        let base = |lane| self.ordinary_base_deadline[crate::runtime::registry::lane_index(lane)];
        // Collection may cross the launch deadline (or a second after overrun).
        // Anchor both to the first application, within both success ceilings.
        if let (Some(a), Some(m)) = (base(LaneId::Answer), base(LaneId::Mine))
            && a != m
            && let Some(anchor) = self.store.discovery_last_success_at(LaneId::Answer)?
        {
            for lane in [LaneId::Answer, LaneId::Mine] {
                self.persist_ordinary_discovery_base(lane, anchor, "challenge:poll")?;
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn converge_phase_locked_challenge_deadline(
        &mut self,
        kind: LaneId,
    ) -> Result<()> {
        if !self.answer_mine_phase_locked() {
            return Ok(());
        }
        let peer = match kind {
            LaneId::Answer => LaneId::Mine,
            LaneId::Mine => LaneId::Answer,
            LaneId::Judge => return Ok(()),
        };
        if self.config.mode(kind) == Mode::Off || self.config.mode(peer) == Mode::Off {
            return Ok(());
        }
        let own_backoff = self.store.read_backoff(&Self::discovery_key(kind))?;
        let peer_backoff = self.store.read_backoff(&Self::discovery_key(peer))?;
        if own_backoff.failures > 0 || peer_backoff.failures > 0 {
            return Ok(());
        }
        if self.store.discovery_last_success_at(kind)?.is_none()
            || self.store.discovery_last_success_at(peer)?.is_none()
        {
            return Ok(());
        }
        let own_effective = self
            .store
            .discovery_next_at(&self.config, kind, &own_backoff)?;
        let peer_effective = self
            .store
            .discovery_next_at(&self.config, peer, &peer_backoff)?;
        let floor_now = now();
        if peer_effective > floor_now && peer_effective < own_effective {
            self.store.defer_until(kind, peer_effective)?;
            let idx = crate::runtime::registry::lane_index(kind);
            if let Some(base) = self.ordinary_base_deadline[idx].as_mut()
                && peer_effective < *base
            {
                *base = peer_effective;
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn evaluate_answer_idle_extension(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        phase: &str,
        model_or_loop_occupied: bool,
    ) -> Result<u64> {
        let eligible = !model_or_loop_occupied
            && challenge.answered
            && self.scoped_observation_current(LaneId::Answer, observation)?
            && self
                .store
                .lane_participation_stamp_current(LaneId::Answer, &observation.stamp)?
            && !self
                .store
                .lane_has_ordinary_idle_blockers(LaneId::Answer, Some(challenge.epoch))?;
        let base_delay = self.ordinary_discovery_delay(LaneId::Answer, phase);
        self.compute_ordinary_idle_extension(LaneId::Answer, base_delay, None, eligible)
    }

    pub(in crate::runtime) fn evaluate_mine_idle_extension(
        &self,
        challenge: &Challenge,
        observation: &Observation,
        phase: &str,
        completed_at: i64,
    ) -> Result<u64> {
        let each_epoch = self.config.capabilities.mine.schedule.each_epoch;
        let (participation_remaining, participation_headroom_from_base) = if each_epoch {
            (None, u64::MAX)
        } else {
            let next_participation = self.store.participation_next_at(LaneId::Mine)?;
            let anchor = completed_at.max(now());
            if next_participation <= anchor {
                return Ok(0);
            }
            let remaining = (next_participation - anchor) as u64;
            let from_base = match self.ordinary_base_deadline
                [crate::runtime::registry::lane_index(LaneId::Mine)]
            {
                Some(base_deadline) if next_participation <= base_deadline => return Ok(0),
                Some(base_deadline) => (next_participation - base_deadline) as u64,
                None => remaining,
            };
            (Some(remaining), from_base)
        };
        let eligible = self.scoped_observation_current(LaneId::Mine, observation)?
            && self
                .store
                .lane_participation_stamp_current(LaneId::Mine, &observation.stamp)?
            && self
                .store
                .latest_completed_mine_id_for_epoch(challenge.epoch)?
                .is_some();
        let base_delay = self.ordinary_discovery_delay(LaneId::Mine, phase);
        let ext = self.compute_ordinary_idle_extension(
            LaneId::Mine,
            base_delay,
            participation_remaining,
            eligible,
        )?;
        Ok(ext.min(participation_headroom_from_base))
    }

    pub(in crate::runtime) fn evaluate_and_apply_judge_idle_extension(
        &mut self,
        raw_eligible: bool,
        source: Option<(i64, i64, i64, &AdmissionStampSnapshot)>,
    ) -> Result<()> {
        let legacy_eligible = raw_eligible
            && !self
                .store
                .lane_has_ordinary_idle_blockers(LaneId::Judge, None)?;
        let base_delay = self.ordinary_discovery_delay(LaneId::Judge, "judge:poll");
        let ext =
            self.compute_ordinary_idle_extension(LaneId::Judge, base_delay, None, legacy_eligible)?;
        self.apply_ordinary_idle_extension(LaneId::Judge, ext)?;
        let elective_ok = raw_eligible
            && self.lane_elective_idle_ready(LaneId::Judge)?
            && self.store.lane_scheduled_idle_operations_clear(
                &self.config,
                LaneId::Judge,
                None,
                now(),
            )?;
        if elective_ok
            && let Some((started_at, completed_at, evidence_until, stamp)) = source
            && self
                .store
                .lane_participation_stamp_current(LaneId::Judge, stamp)?
            && let Some((wake_at, ordinary_at)) = self.compute_lane_scheduled_idle_candidate(
                LaneId::Judge,
                started_at,
                completed_at,
                "judge:idle",
                None,
            )?
        {
            let source_at = started_at.min(completed_at);
            let max_age = i64::try_from(
                self.config
                    .schedule(LaneId::Judge)
                    .observation_max_age_seconds,
            )
            .unwrap_or(i64::MAX);
            let bounded_evidence_until = evidence_until.min(source_at.saturating_add(max_age));
            let obj = crate::store::ReadScheduleSnapshot::objective_seconds_for(LaneId::Judge);
            let max_gap = self
                .config
                .schedule(LaneId::Judge)
                .poll_seconds
                .min(obj)
                .saturating_add(1);
            let bounded_wake_at =
                wake_at.min(source_at.saturating_add(crate::decision::pacing::sat_i64(max_gap)));
            let idx = crate::runtime::registry::lane_index(LaneId::Judge);
            if bounded_wake_at > ordinary_at && bounded_wake_at > source_at {
                self.scheduled_idle[idx] = Some(ScheduledIdleGrant {
                    wake_at: bounded_wake_at,
                    ordinary_at,
                    evidence_until: bounded_evidence_until,
                    source_observed_at: source_at,
                    source_sequence: None,
                    source_epoch: None,
                    source_fingerprint: None,
                    authority_epoch: stamp.authority_epoch,
                    control_generation: stamp.account_generation,
                    lane_control_revision: stamp.lane_control_revision,
                    lane_revision: stamp.lane_config_revision.clone(),
                    origin_digest_generation: self.origin_digest_generation,
                    paired: false,
                    participation_limit_at: None,
                });
            } else {
                self.revoke_scheduled_idle(LaneId::Judge);
            }
        } else {
            self.revoke_scheduled_idle(LaneId::Judge);
        }
        Ok(())
    }

    pub(in crate::runtime) fn group_offer(
        &self,
        sample: &crate::runtime::read_planner::ClockSample,
        lane: LaneId,
        due_s: i64,
        urgent: bool,
        source: u8,
    ) -> crate::runtime::read_planner::GroupOffer {
        let due_ms = u64::try_from(due_s).unwrap_or(0).saturating_mul(1_000);
        let latest_start_ms = if urgent {
            sample.now_tick
        } else {
            sample.unix_s_to_tick(due_s).saturating_add(
                self.config
                    .schedule(lane)
                    .poll_seconds
                    .saturating_mul(1_000),
            )
        };
        crate::runtime::read_planner::GroupOffer {
            due_ms,
            latest_start_ms,
            source,
        }
    }

    pub(in crate::runtime) fn apply_reconciliation_meta(
        &mut self,
        group: u8,
        blocked_mask: u8,
        pressure_gen: u64,
        meta: crate::store::ReconciliationSelectionMeta,
    ) {
        for (op_id, due_at) in meta.delayed_historical {
            self.historical_receipts
                .set_verified_due_at(op_id, Some(due_at));
        }
        if !meta.promoted_ops.is_empty() {
            for op_id in meta.promoted_ops {
                self.historical_receipts.invalidate_operation(op_id);
            }
            self.planner
                .ephemeral_traversal_mut(group, blocked_mask, pressure_gen)
                .reset();
            self.wake.notify_one();
        }
    }

    pub(super) fn expire_scheduled_idle_overlays(&mut self) -> Result<()> {
        let now_s = now();
        for lane in LaneId::ALL {
            let idx = crate::runtime::registry::lane_index(lane);
            if self.scheduled_idle[idx].is_some() {
                let backoff = self.store.read_backoff(&Self::discovery_key(lane))?;
                let base = self.store.ordinary_discovery_next_at_with_jitter(
                    &self.config,
                    lane,
                    &backoff,
                    0,
                    now_s,
                )?;
                if backoff.failures > 0
                    || self
                        .active_scheduled_idle_wake_at(lane, base, now_s)?
                        .is_none()
                {
                    self.revoke_scheduled_idle(lane);
                }
            }
        }
        Ok(())
    }
}

impl HostAccess {
    pub(in crate::runtime) fn apply_pending_causal_wakes(&mut self) -> Result<()> {
        if self.ctx.pending_wakes.is_empty() {
            return Ok(());
        }
        let wakes = std::mem::take(&mut self.ctx.pending_wakes);
        let now_s = now();
        let judge_flight_order = self.lanes.judge.ordinary_inventory_flight_launch_order();
        let challenge_flight_order = self
            .lanes
            .answer
            .ordinary_challenge_flight_id()
            .or_else(|| self.lanes.mine.ordinary_challenge_flight_id())
            .and_then(|fid| {
                self.ctx
                    .physical_challenges
                    .iter()
                    .find(|f| f.id == fid)
                    .map(|f| f.launch_order)
            });
        for wake in wakes {
            if !self.ctx.wake_valid_for_current_state(&wake)? {
                continue;
            }
            let dest_idx = wake.destination as usize;
            let in_flight_order = match wake.destination {
                WakeDestination::Judge => judge_flight_order,
                WakeDestination::Challenge => challenge_flight_order,
            };
            if let Some(flight_order) = in_flight_order {
                if flight_order > wake.causal_order {
                    continue;
                }
                self.ctx.causal_recheck[dest_idx] = Some(wake);
                continue;
            }
            if self.ctx.last_causal_accel_at[dest_idx]
                .is_some_and(|last| now_s.saturating_sub(last) < 30)
            {
                self.ctx.enqueue_pending_wake(wake);
                continue;
            }
            let accelerated = match wake.destination {
                WakeDestination::Judge => self
                    .ctx
                    .accelerate_lane_ordinary_schedule(LaneId::Judge, now_s)?,
                WakeDestination::Challenge => {
                    let a = self
                        .ctx
                        .accelerate_lane_ordinary_schedule(LaneId::Answer, now_s)?;
                    let m = self
                        .ctx
                        .accelerate_lane_ordinary_schedule(LaneId::Mine, now_s)?;
                    a || m
                }
            };
            if accelerated {
                self.ctx.last_causal_accel_at[dest_idx] = Some(now_s);
            }
        }
        Ok(())
    }

    pub(super) fn staged_lane_read_kind(
        &self,
        lane: LaneId,
        blocked_mask: u8,
    ) -> Result<Option<super::registry::StagedReadKind>> {
        match lane {
            LaneId::Judge => Ok(self.lanes.judge.staged_read_kind(&self.ctx, blocked_mask)),
            LaneId::Answer | LaneId::Mine => {
                let Some(entry) = self.ctx.staged_challenges.iter().find(|s| s.lane == lane) else {
                    return Ok(None);
                };
                if !self
                    .ctx
                    .endpoint_class_open(Endpoint::Challenge, blocked_mask)
                    || !self.ctx.read_preflight_open(
                        &HostContext::discovery_key(lane),
                        Endpoint::Challenge,
                        None,
                    )?
                {
                    return Ok(None);
                }
                Ok(Some(match entry.kind {
                    StagedChallengeKind::Ordinary => super::registry::StagedReadKind::OrdinaryHead,
                    StagedChallengeKind::AnswerPending(_)
                    | StagedChallengeKind::AnswerPrepared(_)
                    | StagedChallengeKind::MinePrepared(_) => {
                        super::registry::StagedReadKind::Target
                    }
                }))
            }
        }
    }

    pub(super) fn flush_staged_lane_read(&mut self, lane: LaneId) -> Result<()> {
        match lane {
            LaneId::Judge => self
                .lanes
                .judge
                .flush_staged_read(&mut super::services::GradeServices::new(&mut self.ctx)),
            LaneId::Answer | LaneId::Mine => {
                let mut winner = Vec::new();
                let mut rest = Vec::new();
                for entry in std::mem::take(&mut self.ctx.staged_challenges) {
                    if entry.lane == lane {
                        winner.push(entry);
                    } else {
                        rest.push(entry);
                    }
                }
                self.ctx.staged_challenges = rest;
                self.flush_staged_challenges(winner)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn stage_and_bid_lane(
        &mut self,
        lane: LaneId,
    ) -> Result<Option<super::registry::StagedReadKind>> {
        let blocked_mask = self.ctx.protocol.blocked_classes_mask();
        self.ctx.staged_challenges.retain(|s| s.lane != lane);
        if lane == LaneId::Judge {
            self.lanes.judge.clear_staged_read();
        }
        self.ctx.defer_reads = Some(blocked_mask);
        let res = self.lanes.advance_lane(lane, &mut self.ctx);
        self.ctx.defer_reads = None;
        self.ctx.deferred_identity_lanes = 0;
        res?;
        let blocked_mask = self.ctx.protocol.blocked_classes_mask();
        self.staged_lane_read_kind(lane, blocked_mask)
    }

    pub(super) fn arbitrate_aggregate_probe(
        &mut self,
        pre_sample: &crate::runtime::read_planner::ClockSample,
    ) -> Result<()> {
        let now_s = now();
        let stage_blocked_mask = self.ctx.protocol.blocked_classes_mask();
        self.ctx.reconciliation_pass = Default::default();
        self.ctx.staged_challenges.clear();
        self.lanes.judge.clear_staged_read();
        self.ctx.deferred_identity_lanes = 0;
        self.ctx.defer_reads = Some(stage_blocked_mask);
        let stage_res = (|| -> Result<()> {
            for lane in LaneId::ALL {
                self.lanes.advance_lane(lane, &mut self.ctx)?;
            }
            Ok(())
        })();
        self.ctx.defer_reads = None;
        let deferred_identity = self.ctx.deferred_identity_lanes;
        self.ctx.deferred_identity_lanes = 0;
        if let Err(err) = stage_res {
            self.ctx.staged_challenges.clear();
            self.lanes.judge.clear_staged_read();
            return Err(err);
        }
        if self.ctx.stopping() || self.ctx.reload_blocked {
            self.ctx.staged_challenges.clear();
            self.lanes.judge.clear_staged_read();
            return Ok(());
        }

        let blocked_mask = self.ctx.protocol.blocked_classes_mask();
        let mut fg_offers = [None; LaneId::COUNT];
        let mut rec_offers = [None; LaneId::COUNT];
        let id_needed = self.ctx.identity.is_none()
            && !self.ctx.permit_current()?
            && (self.ctx.challenge_auth_denied
                || self.ctx.store.identity_refresh_needed()?
                || !self.ctx.identity_nonblocking);
        let id_due_s = if id_needed || deferred_identity != 0 {
            self.ctx
                .store
                .request_not_before(&self.ctx.config, Endpoint::Identity, None)?
                .max(self.ctx.store.read_backoff(&ReadKey::Identity)?.next_at)
        } else {
            i64::MAX
        };
        let pressure_gen = self.ctx.protocol.pressure_generation();
        self.ctx.reconciliation_pass = Default::default();
        for (idx, lane) in LaneId::ALL.into_iter().enumerate() {
            let group = crate::runtime::read_adapter::lane_group(lane);
            if self.ctx.config.mode(lane) != Mode::Off {
                let mut mask = 0u8;
                let mut src_due = [i64::MAX; 3];
                let lane_needs_id = (self.ctx.active(lane)? && id_needed)
                    || (deferred_identity & (1u8 << idx) != 0
                        && self.ctx.identity.is_none()
                        && !self.ctx.permit_current()?);
                if lane_needs_id
                    && id_due_s <= now_s
                    && self
                        .ctx
                        .endpoint_class_open(Endpoint::Identity, blocked_mask)
                {
                    mask |= 1u8 << crate::runtime::read_adapter::SOURCE_IDENTITY;
                    src_due[usize::from(crate::runtime::read_adapter::SOURCE_IDENTITY)] = id_due_s;
                }
                let disc_key = HostContext::discovery_key(lane);
                let disc_backoff = self.ctx.store.read_backoff(&disc_key)?;
                match self.staged_lane_read_kind(lane, blocked_mask)? {
                    Some(super::registry::StagedReadKind::Target) => {
                        let target_due = self
                            .ctx
                            .store
                            .discovery_next_at(&self.ctx.config, lane, &disc_backoff)?
                            .min(now_s);
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_TARGET;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_TARGET)] =
                            target_due;
                    }
                    Some(super::registry::StagedReadKind::OrdinaryImmediate) => {
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_ORDINARY;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_ORDINARY)] = now_s;
                    }
                    Some(super::registry::StagedReadKind::OrdinaryHead) => {
                        let ord_due = self.ctx.ordinary_discovery_next_at(lane, &disc_backoff)?;
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_ORDINARY;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_ORDINARY)] =
                            ord_due;
                    }
                    None => {}
                }
                if let Some(src) = self.ctx.planner.oldest_foreground_source(group, mask) {
                    let due_s = src_due[usize::from(src)];
                    let urgent = src != crate::runtime::read_adapter::SOURCE_ORDINARY;
                    fg_offers[idx] =
                        Some(self.ctx.group_offer(pre_sample, lane, due_s, urgent, src));
                }
            }
            if self.ctx.recovery[idx].reads.len() < 2 {
                let eph =
                    self.ctx
                        .planner
                        .ephemeral_traversal_mut(group, blocked_mask, pressure_gen);
                if let Some(offer) = self.ctx.store.recovery_head_offer(
                    &self.ctx.config,
                    lane,
                    now_s,
                    &mut self.ctx.reconciliation_pass,
                    blocked_mask,
                    Some(eph),
                    Some(&self.ctx.historical_receipts),
                    None,
                )? {
                    let (due_s, is_blocking) = offer.normal;
                    rec_offers[idx] =
                        Some(
                            self.ctx
                                .group_offer(pre_sample, lane, due_s, is_blocking, 0),
                        );
                }
            }
        }
        if let Some(arb) =
            self.ctx
                .planner
                .choose_probe(pre_sample.now_tick, &fg_offers, &rec_offers)
        {
            let win_lane = LaneId::ALL[usize::from(arb.choice.winner)];
            if arb.is_recovery {
                self.ctx.reconciliation_pass = Default::default();
                let claimed = self.ctx.poll_reconciliation(win_lane, 1, false)?;
                self.ctx.planner.commit_probe_choice(arb, claimed > 0);
            } else if arb.source == crate::runtime::read_adapter::SOURCE_IDENTITY {
                let had_id = self.ctx.identity.is_some();
                self.ctx.start_identity(win_lane)?;
                self.ctx
                    .planner
                    .commit_probe_choice(arb, !had_id && self.ctx.identity.is_some());
            } else {
                let had_read = self.lanes.has_read(win_lane);
                self.flush_staged_lane_read(win_lane)?;
                if !had_read && let Some(actual_src) = self.lanes.read_source(win_lane) {
                    let mut committed = arb;
                    committed.source = actual_src;
                    self.ctx.planner.commit_probe_choice(committed, true);
                } else {
                    self.ctx.planner.commit_probe_choice(arb, false);
                }
            }
        }
        self.flush_staged_ordinary_challenge()?;
        self.lanes
            .judge
            .flush_staged_read(&mut super::services::GradeServices::new(&mut self.ctx))?;
        if deferred_identity != 0 && self.ctx.identity.is_none() {
            for (idx, lane) in LaneId::ALL.into_iter().enumerate() {
                if deferred_identity & (1u8 << idx) != 0 && self.ctx.config.mode(lane) != Mode::Off
                {
                    self.ctx.start_identity(lane)?;
                    if self.ctx.identity.is_some() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn plan_recovery_pass(&mut self) -> Result<()> {
        self.ctx.reconciliation_pass = Default::default();
        let aimd_limit = usize::from(self.ctx.protocol.effective_aimd_limit());
        let foreground_needs_slot = self.ctx.identity.is_some()
            || !self.ctx.physical_challenges.is_empty()
            || self.ctx.effect.is_some()
            || self.lanes.answer.has_read()
            || self.lanes.mine.has_read()
            || self.lanes.judge.has_read();
        let background_cap = aimd_limit.saturating_sub(usize::from(foreground_needs_slot));
        let blocking_cap = background_cap.saturating_add(1);
        let mut active_recovery: usize = self.ctx.recovery.iter().map(|r| r.reads.len()).sum();
        let sample = self.ctx.planner.sample_clock();
        if self.ctx.planner.take_clock_drift() {
            self.ctx.historical_receipts.clear();
            self.ctx.clear_runtime_schedule_overlays();
        }
        let now_s = now();
        let blocked_mask = self.ctx.protocol.blocked_classes_mask();
        let pressure_gen = self.ctx.protocol.pressure_generation();
        let mut head_offers: [Option<crate::store::RecoveryHeadOffer>; LaneId::COUNT] =
            [None; LaneId::COUNT];
        for (idx, lane) in LaneId::ALL.into_iter().enumerate() {
            if self.ctx.recovery[idx].reads.len() >= 2 {
                continue;
            }
            if let Some(plan) = self.ctx.once.as_ref() {
                if !plan.lane(lane).recovery.is_empty() {
                    head_offers[idx] = Some(crate::store::RecoveryHeadOffer {
                        normal: (now_s, true),
                        blocking: Some(now_s),
                    });
                }
            } else {
                let group = crate::runtime::read_adapter::lane_group(lane);
                let mut head_meta = crate::store::ReconciliationSelectionMeta::default();
                let offer = {
                    let eph =
                        self.ctx
                            .planner
                            .ephemeral_traversal_mut(group, blocked_mask, pressure_gen);
                    self.ctx.store.recovery_head_offer(
                        &self.ctx.config,
                        lane,
                        now_s,
                        &mut self.ctx.reconciliation_pass,
                        blocked_mask,
                        Some(eph),
                        Some(&self.ctx.historical_receipts),
                        Some(&mut head_meta),
                    )?
                };
                head_offers[idx] = offer;
                self.ctx
                    .apply_reconciliation_meta(group, blocked_mask, pressure_gen, head_meta);
            }
        }
        let mut remaining = [true; LaneId::COUNT];
        let mut result: Result<()> = Ok(());
        for _ in 0..LaneId::COUNT {
            let effective_cap = if self.ctx.once.is_some() {
                usize::MAX
            } else {
                blocking_cap
            };
            if active_recovery >= effective_cap {
                break;
            }
            let blocking_only = self.ctx.once.is_none() && active_recovery >= background_cap;
            let mut offers = [None; LaneId::COUNT];
            for (idx, &active) in remaining.iter().enumerate() {
                let Some(offer) = head_offers[idx] else {
                    continue;
                };
                let selected = if blocking_only {
                    offer.blocking.map(|due_s| (due_s, true))
                } else {
                    Some(offer.normal)
                };
                if active
                    && self.ctx.recovery[idx].reads.len() < 2
                    && let Some((due_s, is_blocking)) = selected
                {
                    let lane = LaneId::ALL[idx];
                    offers[idx] = Some(self.ctx.group_offer(&sample, lane, due_s, is_blocking, 0));
                }
            }
            let Some(choice) = self
                .ctx
                .planner
                .choose_recovery_group(sample.now_tick, &offers)
            else {
                break;
            };
            let idx = choice.winner as usize;
            remaining[idx] = false;
            let lane = LaneId::ALL[idx];
            let budget = if self.ctx.once.is_some() {
                2
            } else if blocking_only {
                1
            } else {
                background_cap.saturating_sub(active_recovery)
            };
            match self.ctx.poll_reconciliation(lane, budget, blocking_only) {
                Ok(claimed) => {
                    active_recovery = active_recovery.saturating_add(claimed);
                    self.ctx.planner.commit_recovery_choice(
                        Some(choice.winner),
                        choice.reset_mask,
                        claimed > 0,
                    );
                }
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
        }
        self.ctx.reconciliation_pass = Default::default();
        result
    }
}
