use super::*;

struct PreparedCandidate {
    lane: LaneId,
    kind: StagedChallengeKind,
    resource_key: crate::runtime::read_adapter::CompatibleResourceKey,
    deadline: crate::protocol::ReadDeadline,
    control: Control,
    lane_stamp: AdmissionStampSnapshot,
    sequence: u64,
    ordinary_base_deadline: Option<i64>,
    ordinary_failure_jitter: u64,
    shared_phase_locked: bool,
}

impl PreparedCandidate {
    fn is_ordinary(&self) -> bool {
        matches!(self.kind, StagedChallengeKind::Ordinary)
    }

    fn activity_kind(&self) -> crate::protocol::ActivityKind {
        if self.is_ordinary() {
            crate::protocol::ActivityKind::ChallengeDiscovery
        } else {
            crate::protocol::ActivityKind::ChallengeTarget
        }
    }

    fn prepared_op_id(&self) -> Option<i64> {
        match &self.kind {
            StagedChallengeKind::AnswerPrepared(op) => Some(op.id),
            StagedChallengeKind::MinePrepared(op) => Some(op.id),
            StagedChallengeKind::Ordinary | StagedChallengeKind::AnswerPending(_) => None,
        }
    }

    fn batch_input(&self, allow_overlay: bool) -> crate::store::ChallengeBatchCandidate<'_> {
        crate::store::ChallengeBatchCandidate {
            lane: self.lane,
            ordinary_base_deadline: self.ordinary_base_deadline,
            ordinary_failure_jitter: self.ordinary_failure_jitter,
            allow_ordinary_failure_overlay: allow_overlay,
            expected_stamp: &self.lane_stamp,
        }
    }
}

struct CandidateGroup {
    slots: [Option<PreparedCandidate>; 2],
}

impl CandidateGroup {
    fn one(first: PreparedCandidate) -> Self {
        Self {
            slots: [Some(first), None],
        }
    }

    fn two(first: PreparedCandidate, second: PreparedCandidate) -> Self {
        Self {
            slots: [Some(first), Some(second)],
        }
    }

    fn iter(&self) -> impl Iterator<Item = &PreparedCandidate> {
        self.slots.iter().flatten()
    }

    fn first(&self) -> &PreparedCandidate {
        self.slots[0].as_ref().expect("non-empty candidate group")
    }

    fn take_lane(&mut self, lane: LaneId) -> PreparedCandidate {
        self.slots
            .iter_mut()
            .find_map(|slot| slot.take_if(|cand| cand.lane == lane))
            .expect("admitted lane came from group")
    }
}

impl HostContext {
    pub(in crate::runtime) fn has_staged_challenge(&self, kind: LaneId) -> bool {
        self.staged_challenges.iter().any(|s| s.lane == kind)
    }

    pub(in crate::runtime) fn stage_ordinary_challenge(&mut self, kind: LaneId) {
        self.stage_challenge(kind, StagedChallengeKind::Ordinary);
    }

    pub(in crate::runtime) fn stage_challenge(&mut self, kind: LaneId, entry: StagedChallengeKind) {
        if matches!(kind, LaneId::Answer | LaneId::Mine) && !self.has_staged_challenge(kind) {
            self.staged_challenges.push(StagedChallenge {
                lane: kind,
                kind: entry,
            });
        }
    }

    fn defer_challenge_group(&mut self, group: &CandidateGroup) {
        for cand in group.iter() {
            self.record_deferred_transition(cand.activity_kind());
            if let Some(op_id) = cand.prepared_op_id() {
                self.record_wait_transition(cand.lane, op_id, "prepared_awaiting_preflight_read");
            }
        }
    }

    fn record_unadmitted_challenge_waits(
        &mut self,
        group: &CandidateGroup,
        admitted: &[crate::store::AdmittedChallenge],
    ) -> Result<()> {
        for cand in group.iter() {
            if !admitted.iter().any(|a| a.lane == cand.lane)
                && let Some(op_id) = cand.prepared_op_id()
            {
                let wait = if self.discovery_backed_off(cand.lane)? {
                    "prepared_awaiting_preflight_backoff"
                } else {
                    "prepared_awaiting_preflight_read"
                };
                self.record_wait_transition(cand.lane, op_id, wait);
            }
        }
        Ok(())
    }
}

impl HostAccess {
    pub(in crate::runtime) fn flush_staged_ordinary_challenge(&mut self) -> Result<()> {
        let staged = std::mem::take(&mut self.ctx.staged_challenges);
        self.flush_staged_challenges(staged)
    }

    pub(in crate::runtime) fn flush_staged_challenges(
        &mut self,
        staged: Vec<StagedChallenge>,
    ) -> Result<()> {
        if staged.is_empty() || self.ctx.stopping() || self.ctx.reload_blocked {
            return Ok(());
        }
        let coalesce_enabled = self.ctx.config.runtime.effective_coalesce_discovery();
        let phase_locked = self.ctx.answer_mine_phase_locked();
        let shared_retry_policy = self.ctx.answer_mine_shared_retry_policy();
        let launch_at = now();
        let eligibility_cutoff = self.ctx.deadline_now();
        let both_staged_ordinary = staged.len() == 2
            && staged
                .iter()
                .all(|s| matches!(s.kind, StagedChallengeKind::Ordinary));

        let mut prepared_slots: [Option<PreparedCandidate>; 2] = [None, None];
        let mut prepared_len = 0usize;

        for entry in staged {
            let lane = entry.lane;
            let lane_has_read = match lane {
                LaneId::Answer => self.lanes.answer.has_read(),
                LaneId::Mine => self.lanes.mine.has_read(),
                LaneId::Judge => true,
            };
            if lane_has_read || self.ctx.config.mode(lane) == Mode::Off {
                continue;
            }
            let (ordinary_base_deadline, ordinary_failure_jitter, cand_phase_locked) = match &entry
                .kind
            {
                StagedChallengeKind::Ordinary => {
                    if !self.ctx.discovery_allowed(lane)? {
                        continue;
                    }
                    let backoff = self
                        .ctx
                        .store
                        .read_backoff(&HostContext::discovery_key(lane))?;
                    let failure_jitter = self.ctx.ordinary_discovery_failure_jitter(lane, &backoff);
                    let use_shared_poll = phase_locked && both_staged_ordinary;
                    let phase = if use_shared_poll {
                        "challenge:poll".to_owned()
                    } else {
                        format!("{}:poll", lane.as_str())
                    };
                    let delay = self.ctx.ordinary_discovery_delay(lane, &phase);
                    let base_deadline = launch_at
                        .saturating_add(crate::decision::pacing::sat_i64(delay))
                        .saturating_add(1);
                    (Some(base_deadline), failure_jitter, use_shared_poll)
                }
                StagedChallengeKind::AnswerPending(key) => {
                    if !self
                        .ctx
                        .can_fresh(lane, key.operation_id(), FreshTarget::Pending)
                        || self.ctx.discovery_backed_off(lane)?
                    {
                        continue;
                    }
                    (None, 0, false)
                }
                StagedChallengeKind::AnswerPrepared(op) | StagedChallengeKind::MinePrepared(op) => {
                    if !self.ctx.can_fresh(lane, op.id, FreshTarget::Prepared) {
                        self.ctx.record_wait_transition(
                            lane,
                            op.id,
                            "prepared_awaiting_preflight_read",
                        );
                        continue;
                    }
                    if self.ctx.discovery_backed_off(lane)? {
                        self.ctx.record_wait_transition(
                            lane,
                            op.id,
                            "prepared_awaiting_preflight_backoff",
                        );
                        continue;
                    }
                    (None, 0, false)
                }
            };
            let read_http_seconds = self.ctx.config.timeouts(lane).read_http_seconds;
            let deadline = crate::protocol::ReadDeadline::seconds(read_http_seconds)?;
            let control = self.ctx.store.control()?;
            let lane_stamp = AdmissionStampSnapshot {
                account_generation: control.generation,
                lane_control_revision: self.ctx.store.lane_control(lane)?.control_revision,
                authority_epoch: self.ctx.authority_epoch,
                lane_config_revision: self.ctx.config.lane_revision(lane)?,
            };
            self.ctx.sequence = self
                .ctx
                .sequence
                .checked_add(1)
                .context("request sequence exhausted")?;
            let sequence = self.ctx.sequence;
            let resource_key = crate::runtime::read_adapter::CompatibleResourceKey {
                authority_instance: self.ctx.authority_instance.clone(),
                authority_epoch: self.ctx.authority_epoch,
                account_generation: control.generation,
                credential_instance: self.ctx.protocol.credential_instance(),
                credential_reference: self.ctx.protocol.credential_reference().to_owned(),
                origin_policy_revision: self.ctx.origin_policy_revision.clone(),
                origin_delivery_generation: self.ctx.protocol.origin_router().delivery_generation(),
                endpoint: Endpoint::Challenge,
                resource: None,
                page: None,
                timeout_seconds: read_http_seconds,
                causal_barrier_epoch: None,
                restriction_scope: "challenge",
            };
            prepared_slots[prepared_len] = Some(PreparedCandidate {
                lane,
                kind: entry.kind,
                resource_key,
                deadline,
                control,
                lane_stamp,
                sequence,
                ordinary_base_deadline,
                ordinary_failure_jitter,
                shared_phase_locked: cand_phase_locked,
            });
            prepared_len += 1;
        }
        if prepared_len == 0 {
            return Ok(());
        }

        let groups = match (prepared_slots[0].take(), prepared_slots[1].take()) {
            (Some(a), Some(b)) if coalesce_enabled && a.resource_key == b.resource_key => {
                [Some(CandidateGroup::two(a, b)), None]
            }
            (Some(a), Some(b)) => [Some(CandidateGroup::one(a)), Some(CandidateGroup::one(b))],
            (Some(a), None) => [Some(CandidateGroup::one(a)), None],
            _ => [None, None],
        };

        let sample = self.ctx.planner.sample_clock();
        if sample.at_max_tick() {
            return Ok(());
        }

        for mut group in groups.into_iter().flatten() {
            let group_has_targeted = group.iter().any(|c| !c.is_ordinary());
            let use_breaker = self.ctx.controller && self.ctx.once.is_none();
            if use_breaker {
                let pressure = self
                    .ctx
                    .protocol
                    .class_pressure_state(Endpoint::Challenge, sample.now_tick);
                let leader = group.first();
                let leader_demand = crate::runtime::read_adapter::build_discovery_demand(
                    &sample,
                    leader.lane,
                    Endpoint::Challenge,
                    launch_at,
                    launch_at,
                    group_has_targeted,
                    None,
                    leader.resource_key.timeout_seconds,
                );
                let leader_admission = crate::runtime::read_adapter::build_admission(
                    &sample,
                    !self.ctx.stopping() && !self.ctx.reload_blocked,
                    false,
                    true,
                    pressure,
                    None,
                );
                match self
                    .ctx
                    .planner
                    .admit(sample.now_tick, leader_demand, leader_admission)
                {
                    crate::decision::read_demand::Plan::Dispatch
                    | crate::decision::read_demand::Plan::Probe => {}
                    crate::decision::read_demand::Plan::DeferUntil(_)
                    | crate::decision::read_demand::Plan::Join => {
                        self.ctx.defer_challenge_group(&group);
                        continue;
                    }
                }
            }

            let physical_meta = if group.slots[1].is_none() {
                let single_lane = group.first().lane;
                let single_key = HostContext::discovery_key(single_lane);
                self.ctx
                    .meta(Some(single_lane), Some(&single_key), None, None)?
            } else {
                self.ctx.meta(None, None, None, None)?
            };
            self.ctx.heartbeat()?;

            let lease = if use_breaker {
                let Some(lease) = self.ctx.protocol.reserve_read_lease(Endpoint::Challenge) else {
                    self.ctx.defer_challenge_group(&group);
                    continue;
                };
                Some(lease)
            } else {
                None
            };

            let allow_overlay = self.ctx.once.is_none();
            let admitted = match (&group.slots[0], &group.slots[1]) {
                (Some(a), Some(b)) => {
                    let inputs = [a.batch_input(allow_overlay), b.batch_input(allow_overlay)];
                    self.ctx.store.reserve_challenge_batch(
                        &self.ctx.config,
                        &inputs,
                        launch_at,
                        eligibility_cutoff,
                    )?
                }
                (Some(a), None) => {
                    let inputs = [a.batch_input(allow_overlay)];
                    self.ctx.store.reserve_challenge_batch(
                        &self.ctx.config,
                        &inputs,
                        launch_at,
                        eligibility_cutoff,
                    )?
                }
                _ => Vec::new(),
            };
            if admitted.is_empty() {
                drop(lease);
                self.ctx
                    .record_unadmitted_challenge_waits(&group, &admitted)?;
                continue;
            }
            self.ctx
                .record_unadmitted_challenge_waits(&group, &admitted)?;

            let both_admitted_ordinary =
                admitted.len() == 2 && admitted.iter().all(|a| a.ordinary_base_deadline.is_some());
            let shared_retry_phase = both_admitted_ordinary
                && shared_retry_policy
                && admitted[0].pre_failures == admitted[1].pre_failures;
            let effective_shared_phase_locked = both_admitted_ordinary && phase_locked;

            let activity_generation = self.ctx.traffic_generation();
            let leader_activity_kind = group
                .iter()
                .find(|c| c.lane == admitted[0].lane)
                .expect("admitted leader came from group")
                .activity_kind();
            for (idx, adm) in admitted.iter().enumerate() {
                let kind = if adm.ordinary_base_deadline.is_some() {
                    crate::protocol::ActivityKind::ChallengeDiscovery
                } else {
                    crate::protocol::ActivityKind::ChallengeTarget
                };
                self.ctx.record_activity_for_gen(
                    activity_generation,
                    kind,
                    crate::net::traffic::Counter::Logical,
                    1,
                );
                if idx > 0 {
                    self.ctx.record_activity_for_gen(
                        activity_generation,
                        kind,
                        crate::net::traffic::Counter::Joined,
                        1,
                    );
                }
            }
            let flight_activity = self.ctx.flight_activity(leader_activity_kind);
            let protocol = Arc::clone(&self.ctx.protocol);
            let wake = Arc::clone(&self.ctx.wake);
            let fence_token = protocol.capture_fence_token();
            let header_restrictions = match self.ctx.store.header_restriction_ingest() {
                Some(ingest) => crate::protocol::HeaderRestrictionsSlot::with_header_ingest(ingest),
                None => crate::protocol::HeaderRestrictionsSlot::new(),
            };
            let header_slot = header_restrictions.clone();
            let (sender, completion) = oneshot::channel();
            let deadline = group.first().deadline;
            let flight_id = self.ctx.next_physical_challenge_id;
            self.ctx.next_physical_challenge_id =
                self.ctx.next_physical_challenge_id.saturating_add(1);
            for cand in group.iter() {
                if admitted.iter().any(|a| a.lane == cand.lane) {
                    self.ctx.clear_deferred_transition(cand.activity_kind());
                }
            }
            let launch_order = self.ctx.next_causal_seq();
            let task = tokio::spawn(async move {
                let result = protocol
                    .get_with_slot(
                        Endpoint::Challenge,
                        None,
                        deadline,
                        physical_meta,
                        Some(header_slot),
                        Some(fence_token),
                        flight_activity,
                        lease,
                    )
                    .await;
                let _ = sender.send((Instant::now(), result));
                wake.notify_one();
            });

            let mut subscribers = Vec::with_capacity(admitted.len());
            let mut targeted_identity_lanes: [Option<LaneId>; 2] = [None, None];
            let mut targeted_len = 0usize;
            for adm in admitted {
                let cand = group.take_lane(adm.lane);
                let lane = cand.lane;
                subscribers.push(lane);
                let claim = ChallengeClaim {
                    flight_id,
                    key: HostContext::discovery_key(lane),
                    control: cand.control,
                    authority_epoch: self.ctx.authority_epoch,
                    lane_stamp: cand.lane_stamp,
                    sequence: cand.sequence,
                    shared_phase_locked: effective_shared_phase_locked && cand.shared_phase_locked,
                    shared_retry_phase,
                    activity_generation,
                };
                match cand.kind {
                    StagedChallengeKind::Ordinary => {
                        if let Some(base_deadline) = adm.ordinary_base_deadline {
                            self.ctx.ordinary_base_deadline
                                [crate::runtime::registry::lane_index(lane)] = Some(base_deadline);
                        }
                        self.ctx.consume_once_discovery(lane);
                        match lane {
                            LaneId::Answer => self.lanes.answer.install_ordinary_challenge(claim),
                            LaneId::Mine => self.lanes.mine.install_ordinary_challenge(claim),
                            LaneId::Judge => unreachable!("judge does not stage /challenge"),
                        }
                    }
                    StagedChallengeKind::AnswerPending(key) => {
                        self.ctx.consume_fresh(
                            LaneId::Answer,
                            key.operation_id(),
                            FreshTarget::Pending,
                        );
                        self.lanes
                            .answer
                            .install_targeted_challenge(claim, super::answer::Target::Pending(key));
                        targeted_identity_lanes[targeted_len] = Some(LaneId::Answer);
                        targeted_len += 1;
                    }
                    StagedChallengeKind::AnswerPrepared(op) => {
                        self.ctx
                            .consume_fresh(LaneId::Answer, op.id, FreshTarget::Prepared);
                        self.lanes
                            .answer
                            .install_targeted_challenge(claim, super::answer::Target::Prepared(op));
                        targeted_identity_lanes[targeted_len] = Some(LaneId::Answer);
                        targeted_len += 1;
                    }
                    StagedChallengeKind::MinePrepared(op) => {
                        self.ctx
                            .consume_fresh(LaneId::Mine, op.id, FreshTarget::Prepared);
                        self.lanes.mine.install_targeted_challenge(claim, *op);
                        targeted_identity_lanes[targeted_len] = Some(LaneId::Mine);
                        targeted_len += 1;
                    }
                }
            }

            self.ctx.physical_challenges.push(PhysicalChallengeFlight {
                id: flight_id,
                authority_epoch: self.ctx.authority_epoch,
                launch_order,
                subscribers,
                task,
                completion,
                header_restrictions,
                restrictions_settled: false,
                settled: None,
                cancelled: false,
            });
            for lane in targeted_identity_lanes.into_iter().flatten() {
                self.ctx.start_identity(lane)?;
            }
        }
        Ok(())
    }
}
