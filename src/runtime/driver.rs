use super::*;

impl HostAccess {
    pub(super) fn new(
        config_path: PathBuf,
        config: Config,
        protocol: Arc<Protocol>,
        store: Store,
        stop: watch::Receiver<bool>,
        controller: bool,
    ) -> Result<Self> {
        let authority = authority_fingerprint(&config, &protocol)?;
        let origin_policy_revision = protocol.origin_plan().effective_revision().to_owned();
        let origin_membership_fingerprint =
            protocol.origin_plan().membership_fingerprint().to_owned();
        let credential_digest = protocol.credential_digest().map(str::to_owned);
        let authority_epoch = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos(),
        )
        .ok()
        .filter(|epoch| *epoch <= i64::MAX as u64)
        .context("authority epoch exceeds signed 64-bit bound")?;
        let authority_instance = digest(format!(
            "{}:{authority_epoch}:{authority}",
            std::process::id()
        ));
        store.set_authority_epoch(authority_epoch)?;
        let answerloop_prune_needed = config.effective_answer_loop().is_some()
            || store.has_unredacted_answerloop_material()?;
        Ok(Self {
            ctx: HostContext {
                config_path,
                config,
                protocol,
                store,
                stop,
                controller,
                reload_blocked: false,
                authority,
                authority_instance,
                authority_epoch,
                origin_policy_revision,
                origin_membership_fingerprint,
                origin_digest_generation: 0,
                credential_digest,
                sequence: 0,
                wake: Arc::new(Notify::new()),
                recovery: LaneId::ALL
                    .into_iter()
                    .map(|_| Recovery::default())
                    .collect(),
                reconciliation_pass: Default::default(),
                identity: None,
                permit: None,
                challenge_auth_denied: false,
                effect: None,
                once: None,
                identity_nonblocking: false,
                answerloop_prune_needed,
                last_table_prune_at: None,
                last_runtime_state: None,
                last_delivery_telemetry_revision: None,
                last_window_telemetry_revision: None,
                last_activity_telemetry_revision: None,
                traffic: Arc::new(crate::net::traffic::TrafficCounter::new(now())),
                traffic_digests: TrafficDigestTracker::default(),
                planner: crate::runtime::read_planner::ReadPlanner::new(),
                historical_receipts: Default::default(),
                last_admission_observations: std::array::from_fn(|_| None),
                fresh_pace: std::array::from_fn(|_| None),
                last_wait: std::array::from_fn(|_| None),
                spool_busy_streak: [0; LaneId::COUNT],
                ordinary_base_deadline: [None; LaneId::COUNT],
                last_discovery_failure: [None; LaneId::COUNT],
                staged_challenges: Vec::new(),
                physical_challenges: Vec::new(),
                next_physical_challenge_id: 1,
                scheduled_idle: [None, None, None],
                accepted_challenge_epoch: None,
                pending_wakes: Vec::new(),
                causal_recheck: [None, None],
                last_causal_accel_at: [None, None],
                suppressed_challenge_wake_epoch: None,
                last_read_schedule_json: None,
                causal_seq: 0,
                deferred_active: 0,
                defer_reads: None,
                deferred_identity_lanes: 0,
            },
            lanes: NativeLanes::default(),
            ready_pending: false,
        })
    }
}

impl HostContext {
    pub(in crate::runtime) fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    pub(in crate::runtime) fn can_persist_completed(&self, kind: LaneId) -> Result<bool> {
        Ok(self.controller
            && !self.reload_blocked
            && self.config.mode(kind) == Mode::Active
            && !self.store.control()?.paused
            && !self.store.lane_control(kind)?.paused)
    }

    pub(in crate::runtime) fn active(&self, kind: LaneId) -> Result<bool> {
        Ok(!self.stopping() && self.can_persist_completed(kind)?)
    }

    pub(in crate::runtime) fn heartbeat(&mut self) -> Result<()> {
        if self.controller {
            self.store
                .heartbeat_within_pass(&mut self.reconciliation_pass)?;
        }
        Ok(())
    }

    fn fail_closed_origin_protocol(&mut self) -> Result<()> {
        self.protocol.origin_router().fence().revoke_authority();
        if !self.protocol.origin_plan().has_fallbacks() && !self.protocol.origin_plan().configured()
        {
            return Ok(());
        }
        let Ok(primary) = self.config.network.origin() else {
            return Ok(());
        };
        let plan = crate::net::origins::OriginPlan::primary_only(primary);
        let downgraded =
            match Protocol::reload_with_plan(&self.config, &self.protocol, plan.clone(), true) {
                Ok(protocol) => Some((protocol, false)),
                Err(_) => {
                    let mut keyless = self.config.clone();
                    keyless.capabilities.answer.mode = Mode::Off;
                    keyless.capabilities.judge.mode = Mode::Off;
                    keyless.capabilities.mine.mode = Mode::Off;
                    keyless.network.credential_file = PathBuf::new();
                    Protocol::reload_with_plan(&keyless, &self.protocol, plan, true)
                        .ok()
                        .map(|protocol| (protocol, true))
                }
            };
        if let Some((downgraded, cleared_credential)) = downgraded {
            let authority = authority_fingerprint(&self.config, &downgraded)?;
            if authority != self.authority {
                self.authority_epoch = self
                    .authority_epoch
                    .checked_add(1)
                    .filter(|epoch| *epoch <= i64::MAX as u64)
                    .context("authority epoch exhausted")?;
                self.store.set_authority_epoch(self.authority_epoch)?;
                self.authority = authority;
            }
            self.origin_policy_revision = downgraded.origin_plan().effective_revision().to_owned();
            self.origin_membership_fingerprint =
                downgraded.origin_plan().membership_fingerprint().to_owned();
            self.origin_digest_generation = self.origin_digest_generation.saturating_add(1);
            if cleared_credential {
                self.credential_digest = None;
            }
            self.protocol = Arc::new(downgraded);
            self.reset_traffic();
        }
        Ok(())
    }

    pub(in crate::runtime) fn reload(&mut self) -> Result<()> {
        if !self.controller {
            return Ok(());
        }
        let candidate = Config::load(&self.config_path).and_then(|config| {
            config.validate()?;
            if !same_identity(&self.config, &config) {
                bail!("immutable runtime identity changed");
            }
            let origin_policy = config.load_origin_policy(&self.config_path)?;
            let credential_snapshot = if config.network.credential_file.as_os_str().is_empty() {
                None
            } else {
                Some(crate::protocol::read_credential_snapshot(
                    &config.network.credential_file,
                )?)
            };
            let credential_digest = credential_snapshot.as_ref().map(|s| s.digest.clone());
            let origin_changed = origin_policy.effective_revision != self.origin_policy_revision;
            let membership_changed =
                origin_policy.plan.membership_fingerprint() != self.origin_membership_fingerprint;
            let credential_changed = credential_digest != self.credential_digest;
            let protocol = if origin_changed || credential_changed {
                Some(Protocol::reload_with_plan_and_snapshot(
                    &config,
                    &self.protocol,
                    origin_policy.plan.clone(),
                    membership_changed,
                    credential_snapshot,
                )?)
            } else {
                None
            };
            let effective_protocol = protocol.as_ref().unwrap_or(self.protocol.as_ref());
            let authority = authority_fingerprint(&config, effective_protocol)?;
            Ok((
                config,
                origin_policy,
                credential_digest,
                protocol,
                authority,
            ))
        });
        match candidate {
            Ok((config, origin_policy, credential_digest, protocol, authority)) => {
                let changed = config.revision()? != self.config.revision()?;
                let origin_changed =
                    origin_policy.effective_revision != self.origin_policy_revision;
                let membership_changed = origin_policy.plan.membership_fingerprint()
                    != self.origin_membership_fingerprint;
                let authority_changed = authority != self.authority;
                if authority_changed {
                    self.protocol.origin_router().fence().revoke_authority();
                    self.authority_epoch = self
                        .authority_epoch
                        .checked_add(1)
                        .filter(|epoch| *epoch <= i64::MAX as u64)
                        .context("authority epoch exhausted")?;
                    self.store.set_authority_epoch(self.authority_epoch)?;
                    self.authority = authority;
                    self.permit = None;
                }
                let mut replaced_credential = false;
                if let Some(protocol) = protocol {
                    let prev_instance = self.protocol.credential_instance();
                    let prev_ref = self.protocol.credential_reference().to_owned();
                    replaced_credential = protocol.credential_instance() != prev_instance
                        || protocol.credential_reference() != prev_ref;
                    self.protocol = Arc::new(protocol);
                    if replaced_credential {
                        self.challenge_auth_denied = false;
                    }
                }
                if origin_changed {
                    self.origin_policy_revision = origin_policy.effective_revision;
                    self.origin_membership_fingerprint =
                        origin_policy.plan.membership_fingerprint().to_owned();
                    self.origin_digest_generation = self.origin_digest_generation.saturating_add(1);
                }
                if authority_changed || replaced_credential || membership_changed {
                    self.reset_traffic();
                }
                self.credential_digest = credential_digest;
                if changed {
                    let was_loop = self.config.effective_answer_loop().is_some();
                    let old_config = std::mem::replace(&mut self.config, config);
                    for kind in LaneId::ALL {
                        let mine_schedule_changed = kind == LaneId::Mine
                            && old_config.capabilities.mine.schedule
                                != self.config.capabilities.mine.schedule;
                        if old_config.schedule(kind) != self.config.schedule(kind)
                            || mine_schedule_changed
                            || old_config.mode(kind) != self.config.mode(kind)
                        {
                            self.withdraw_ordinary_idle_extension(kind)?;
                            let idx = crate::runtime::registry::lane_index(kind);
                            self.ordinary_base_deadline[idx] = None;
                            self.last_discovery_failure[idx] = None;
                            self.historical_receipts.invalidate_lane(kind);
                            self.revoke_scheduled_idle(kind);
                        }
                    }
                    if self.config.effective_answer_loop().is_some() {
                        self.answerloop_prune_needed = true;
                    } else if was_loop {
                        self.store
                            .retire_answerloop_runs(&self.config, "answerloop_disabled")?;
                    }
                    self.store.reschedule_all_reads(&self.config)?;
                    self.store.event("config_reloaded", None)?;
                } else if origin_changed {
                    self.store.event("config_reloaded", None)?;
                }
                if self.reload_blocked {
                    self.store.event("config_reload_recovered", None)?;
                }
                self.reload_blocked = false;
                if changed || origin_changed {
                    let delivery = self
                        .protocol
                        .origin_plan()
                        .has_fallbacks()
                        .then(|| self.protocol.delivery_snapshot());
                    let windows = self
                        .protocol
                        .origin_plan()
                        .has_fallbacks()
                        .then(|| self.protocol.delivery_windows_snapshot());
                    let activity = self.request_activity_snapshot();
                    let read_schedule = self.build_read_schedule_snapshot(now());
                    self.store.runtime_state_for_instance_with_diagnostics(
                        &self.config,
                        self.reload_blocked,
                        self.once.is_some(),
                        Some(&self.authority_instance),
                        delivery.as_ref(),
                        windows.as_ref(),
                        activity.as_ref(),
                        read_schedule.as_ref(),
                    )?;
                    self.last_read_schedule_json =
                        Some(self.read_schedule_semantic_key(read_schedule.as_ref())?);
                    self.store.shrink_memory();
                    self.last_runtime_state = None;
                }
            }
            Err(_) => {
                self.fail_closed_origin_protocol()?;
                if !self.reload_blocked {
                    self.store.event("config_reload_rejected", None)?;
                }
                self.reload_blocked = true;
                self.permit = None;
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn gate(&self) -> Result<Option<AccountAdmissionGuard>> {
        if self.effect.is_some() || self.stopping() {
            return Ok(None);
        }
        match AccountAdmissionGuard::try_acquire(&self.config) {
            Ok(guard) => Ok(Some(guard)),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
                }) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub(in crate::runtime) fn model_allowed(&self, kind: LaneId) -> bool {
        self.once
            .as_ref()
            .is_none_or(|plan| plan.lane(kind).model && plan.lane(kind).effect)
    }

    pub(in crate::runtime) fn effect_allowed(&self, kind: LaneId) -> bool {
        self.once.as_ref().is_none_or(|plan| plan.lane(kind).effect)
    }

    pub(in crate::runtime) fn deadline_now(&self) -> i64 {
        self.once.as_ref().map_or_else(now, |plan| plan.entry_at)
    }

    pub(in crate::runtime) fn admission_allowed(&self, op: &Operation) -> Result<bool> {
        if !self.store.admission_allowed(&self.config, op)? {
            return Ok(false);
        }
        if let Some(plan) = self.once.as_ref() {
            return self
                .store
                .admission_allowed_at(&plan.entry_config, op, plan.cutoff);
        }
        Ok(true)
    }

    pub(in crate::runtime) fn preparation_allowed(&self, kind: LaneId, epoch: u64) -> Result<bool> {
        if !self
            .store
            .preparation_allowed(&self.config, kind, Some(epoch))?
        {
            return Ok(false);
        }
        if let Some(plan) = self.once.as_ref() {
            return self.store.preparation_allowed_at(
                &plan.entry_config,
                kind,
                Some(epoch),
                plan.cutoff,
            );
        }
        Ok(true)
    }

    pub(in crate::runtime) fn answer_retry_allowed(&self, original: &Operation) -> Result<bool> {
        if !self.store.answer_retry_allowed(&self.config, original)? {
            return Ok(false);
        }
        if let Some(plan) = self.once.as_ref() {
            return self
                .store
                .answer_retry_allowed_at(&plan.entry_config, original, plan.cutoff);
        }
        Ok(true)
    }

    pub(in crate::runtime) fn model_attempt_limit(
        &self,
        kind: LaneId,
    ) -> Result<crate::config::CountLimit> {
        let current = self
            .config
            .preparation(kind)
            .context("model preparation missing")?
            .max_attempts_per_work;
        Ok(self
            .once
            .as_ref()
            .and_then(|plan| plan.entry_config.preparation(kind))
            .map_or(current, |entry| {
                current.intersect(entry.max_attempts_per_work)
            }))
    }

    pub(in crate::runtime) fn model_retry_blocker(
        &self,
        kind: LaneId,
        key: &str,
    ) -> Result<Option<&'static str>> {
        let current =
            self.store
                .model_retry_assessment(kind, key, &self.config, self.deadline_now())?;
        if current.blocker.is_some() {
            return Ok(current.blocker);
        }
        if let Some(plan) = &self.once {
            return Ok(self
                .store
                .model_retry_assessment(kind, key, &plan.entry_config, plan.entry_at)?
                .blocker);
        }
        Ok(None)
    }

    pub(in crate::runtime) fn can_fresh(&self, kind: LaneId, id: i64, target: FreshTarget) -> bool {
        if !self.effect_allowed(kind) {
            return false;
        }
        if let Some(plan) = self.once.as_ref()
            && plan.lane(kind).fresh.contains(&(id, target))
        {
            return false;
        }
        if let Some((paced_id, paced_target, until)) =
            self.fresh_pace[crate::runtime::registry::lane_index(kind)]
            && paced_id == id
            && paced_target == target
            && Instant::now() < until
        {
            return false;
        }
        true
    }

    pub(in crate::runtime) fn consume_fresh(&mut self, kind: LaneId, id: i64, target: FreshTarget) {
        if let Some(plan) = self.once.as_mut() {
            plan.lane_mut(kind).fresh.insert((id, target));
        }
    }

    pub(in crate::runtime) fn pace_fresh(&mut self, kind: LaneId, id: i64, target: FreshTarget) {
        let delay = self
            .config
            .discovery_poll_seconds(kind, self.jitter(kind, "poll"))
            .max(1);
        self.fresh_pace[crate::runtime::registry::lane_index(kind)] =
            Some((id, target, Instant::now() + Duration::from_secs(delay)));
    }

    pub(in crate::runtime) fn clear_fresh_pace(
        &mut self,
        kind: LaneId,
        id: i64,
        target: FreshTarget,
    ) {
        let slot = &mut self.fresh_pace[crate::runtime::registry::lane_index(kind)];
        if matches!(*slot, Some((paced_id, paced_target, _)) if paced_id == id && paced_target == target)
        {
            *slot = None;
        }
    }

    pub(in crate::runtime) fn record_wait_transition(
        &mut self,
        kind: LaneId,
        op_id: i64,
        code: &'static str,
    ) {
        let idx = crate::runtime::registry::lane_index(kind);
        if self.last_wait[idx] == Some((op_id, code)) {
            return;
        }
        if self
            .store
            .record_operation_wait_transition(op_id, kind, code)
            .is_ok()
        {
            self.last_wait[idx] = Some((op_id, code));
        }
    }

    pub(in crate::runtime) fn clear_wait_transition(&mut self, kind: LaneId) {
        self.last_wait[crate::runtime::registry::lane_index(kind)] = None;
    }

    pub(in crate::runtime) fn draft_current(&self, op: &Operation) -> Result<bool> {
        Ok(self.store.operation(op.id)?.is_some_and(|current| {
            current.state == op.state
                && current.binding_revision == op.binding_revision
                && current.generation == op.generation
        }))
    }

    pub(in crate::runtime) fn request_id(&self, kind: LaneId, key: &str) -> Result<String> {
        Ok(digest(format!(
            "{}\n{}\n{}\n{}\n{}",
            self.config.network.chain,
            self.config.network.address,
            kind.as_str(),
            key,
            self.store.control()?.generation
        )))
    }

    pub(in crate::runtime) fn challenge_input(
        &self,
        kind: LaneId,
        challenge: &Challenge,
    ) -> Result<Input> {
        Ok(Input {
            challenge_fingerprint: Some(challenge.fingerprint.clone()),
            solver: SolverRequest {
                id: self.request_id(kind, &challenge.fingerprint)?,
                kind,
                epoch: challenge.epoch,
                words: challenge.words.clone(),
                min_chars: challenge.min_chars,
                max_chars: challenge.max_chars,
                assignment: None,
                candidate: None,
                history: if kind == LaneId::Answer {
                    self.store.history()?
                } else {
                    Vec::new()
                },
                guidance: String::new(),
                core_guidance: String::new(),
                author_history: None,
                candidate_author: None,
            },
        })
    }

    pub(in crate::runtime) fn is_current_preparation(
        &self,
        kind: LaneId,
        op: &Operation,
    ) -> Result<bool> {
        if matches!(op.state.as_str(), "generating" | "loop_active") {
            return Ok(false);
        }
        Ok(op.generation == self.store.control()?.generation
            && self.config.mode(kind) != Mode::Off
            && !(kind == LaneId::Judge && self.config.judging_assignment_excluded(&op.key))
            && self
                .store
                .operation_config_current(&self.config, &self.store.operation_binding(op)?)?)
    }

    pub(in crate::runtime) fn current_preparation(
        &mut self,
        kind: LaneId,
    ) -> Result<Option<Operation>> {
        let Some(op) = self.store.preparation(kind)? else {
            return Ok(None);
        };
        if matches!(op.state.as_str(), "generating" | "loop_active") {
            return Ok(None);
        }
        if !self.is_current_preparation(kind, &op)? {
            let binding = self.store.operation_binding(&op)?;
            self.store
                .retire_unsent(&binding, "unsent_admission_closed")?;
            return Ok(None);
        }
        Ok(Some(op))
    }

    pub(in crate::runtime) fn ready_current(&self, ready: &ReadyEffect) -> Result<bool> {
        Ok(self.active(ready.op.kind)?
            && self.effect_allowed(ready.op.kind)
            && self.scoped_observation_current(ready.op.kind, &ready.observation)?
            && self.draft_current(&ready.op)?)
    }

    pub(in crate::runtime) fn any_host_handles(&self) -> bool {
        self.identity.is_some()
            || self.effect.is_some()
            || !self.physical_challenges.is_empty()
            || self
                .recovery
                .iter()
                .any(|recovery| !recovery.reads.is_empty())
    }
}

impl HostAccess {
    pub(in crate::runtime) fn has_pending_settlement(&self) -> bool {
        self.effect
            .as_ref()
            .is_some_and(EffectInFlight::has_pending_settlement)
            || self.lanes.answer.has_pending_capture()
            || self.lanes.judge.has_pending_capture()
    }

    pub(in crate::runtime) fn any_handles(&self) -> bool {
        self.ctx.any_host_handles() || self.lanes.busy()
    }

    pub(in crate::runtime) async fn collect(&mut self) -> Result<()> {
        self.ctx.collect_physical_challenge_flights()?;
        self.ctx.collect_identity()?;
        self.ctx.collect_effect()?;
        // Collection clears the read slots. A targeted subscriber must keep its
        // own ordinary schedule even when it shared the physical GET.
        let targeted = Some(crate::runtime::read_adapter::SOURCE_TARGET);
        let ordinary_only = self.lanes.answer.read_source() != targeted
            && self.lanes.mine.read_source() != targeted;
        let pending_answer = self
            .lanes
            .answer
            .collect_with_idle_hint(&mut AnswerServices::new(&mut self.ctx))?;
        self.lanes
            .judge
            .collect(&mut GradeServices::new(&mut self.ctx))?;
        let pending_mine = self
            .lanes
            .mine
            .collect_with_idle_hint(&mut MineServices::new(&mut self.ctx))?;
        match (pending_answer, pending_mine) {
            (Some(a), Some(m))
                if a.shared_phase_locked
                    && m.shared_phase_locked
                    && a.flight_id == m.flight_id
                    && self.ctx.answer_mine_phase_locked() =>
            {
                if a.source_epoch.is_some() && m.source_epoch.is_some() {
                    self.ctx.align_shared_challenge_bases()?;
                }
                let shared_ext = a.extension_seconds.min(m.extension_seconds);
                self.ctx
                    .apply_ordinary_idle_extension(LaneId::Answer, shared_ext)?;
                self.ctx
                    .apply_ordinary_idle_extension(LaneId::Mine, shared_ext)?;
                self.ctx.install_scheduled_idle_pair(&a, &m)?;
            }
            (answer, mine) => {
                if let Some(hint) = &answer {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Answer, hint.extension_seconds)?;
                    self.ctx
                        .install_scheduled_idle_single(LaneId::Answer, hint)?;
                }
                if let Some(hint) = &mine {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Mine, hint.extension_seconds)?;
                    self.ctx.install_scheduled_idle_single(LaneId::Mine, hint)?;
                }
                // Compare both final deadlines: the recovering lane may be earlier
                // than a healthy peer that has already earned an idle extension.
                if ordinary_only
                    && (answer.is_some_and(|hint| hint.source_epoch.is_some())
                        || mine.is_some_and(|hint| hint.source_epoch.is_some()))
                    && !self.lanes.answer.has_read()
                    && !self.lanes.mine.has_read()
                {
                    self.ctx.converge_phase_locked_challenge_deadline()?;
                }
            }
        }
        if self
            .lanes
            .judge
            .ordinary_inventory_flight_launch_order()
            .is_none()
            && let Some(recheck) = self.ctx.causal_recheck[WakeDestination::Judge as usize].take()
        {
            self.ctx.enqueue_pending_wake(recheck);
        }
        if self.lanes.answer.ordinary_challenge_flight_id().is_none()
            && self.lanes.mine.ordinary_challenge_flight_id().is_none()
            && let Some(recheck) =
                self.ctx.causal_recheck[WakeDestination::Challenge as usize].take()
        {
            self.ctx.enqueue_pending_wake(recheck);
        }
        Ok(())
    }

    pub(in crate::runtime) fn plan(&mut self) -> Result<()> {
        self.ctx.store.retry_models(&self.ctx.config)?;
        if self.ctx.controller && self.ctx.answerloop_prune_needed {
            let max_runs = self
                .ctx
                .config
                .capabilities
                .answer
                .preparation
                .answer_loop
                .as_ref()
                .map_or(500, |al| al.material_max_runs);
            self.ctx.store.prune_answerloop_material(max_runs, now())?;
            if self.ctx.config.effective_answer_loop().is_none()
                && !self.ctx.store.has_unredacted_answerloop_material()?
            {
                self.ctx.answerloop_prune_needed = false;
            }
        }
        const TABLE_PRUNE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
        if self.ctx.controller
            && self
                .ctx
                .last_table_prune_at
                .is_none_or(|last| last.elapsed() >= TABLE_PRUNE_INTERVAL)
        {
            self.ctx.store.prune_retained_observation_tables(now())?;
            self.ctx.store.shrink_memory();
            self.ctx.last_table_prune_at = Some(Instant::now());
        }
        let pre_sample = self.ctx.planner.sample_clock();
        if self.ctx.planner.take_clock_drift() {
            self.ctx.historical_receipts.clear();
            self.ctx.clear_runtime_schedule_overlays();
        }
        self.apply_pending_causal_wakes()?;

        let probe_needed = self.ctx.controller
            && self.ctx.once.is_none()
            && !self.ctx.stopping()
            && !self.ctx.reload_blocked
            && !pre_sample.at_max_tick()
            && self.ctx.protocol.aggregate_probe_needed();
        if probe_needed {
            self.arbitrate_aggregate_probe(&pre_sample)?;
        } else {
            self.ctx.refresh_idle_identity()?;
            self.ctx.reconciliation_pass = Default::default();
            self.ctx.staged_challenges.clear();
            self.lanes.judge.clear_staged_read();
            for lane in LaneId::ALL {
                self.lanes.advance_lane(lane, &mut self.ctx)?;
            }
            self.flush_staged_ordinary_challenge()?;
        }
        self.plan_recovery_pass()?;
        self.ctx.record_admission_observations(&self.lanes)?;
        self.arbitrate()?;
        self.ctx.expire_scheduled_idle_overlays()?;
        self.ctx.publish_read_schedule_out_of_band()?;
        Ok(())
    }

    pub(super) fn refresh_runtime_state(&mut self, once: bool) -> Result<()> {
        let heartbeat_refresh = Duration::from_secs((self.ctx.min_lane_budget() / 2).clamp(1, 15));
        let key = RuntimeStateKey {
            revision: self.ctx.config.revision()?,
            reload_blocked: self.ctx.reload_blocked,
            once,
            account_generation: self.ctx.store.control()?.generation,
            authority_epoch: self.ctx.authority_epoch,
            origin_policy_revision: self.ctx.origin_policy_revision.clone(),
            origin_delivery_generation: self.ctx.protocol.delivery_generation(),
            traffic_generation: self.ctx.traffic_generation(),
        };
        let now_instant = Instant::now();
        let same_key = matches!(
            &self.ctx.last_runtime_state,
            Some((last_key, _)) if *last_key == key
        );
        if same_key {
            let heartbeat_due = matches!(
                &self.ctx.last_runtime_state,
                Some((_, last_written)) if now_instant.duration_since(*last_written) >= heartbeat_refresh
            );
            if heartbeat_due {
                let current_rev = self.ctx.protocol.origin_router().telemetry_revision();
                let updated_delivery = if self.ctx.protocol.origin_plan().has_fallbacks()
                    && self.ctx.last_delivery_telemetry_revision != Some(current_rev)
                {
                    Some(self.ctx.protocol.delivery_snapshot())
                } else {
                    None
                };
                let win_rev = self
                    .ctx
                    .protocol
                    .origin_router()
                    .window_telemetry_revision();
                let cur_expl = self
                    .ctx
                    .protocol
                    .origin_router()
                    .current_preference_explanation();
                let now_minute = now().max(0) / 60;
                let windows_need_refresh = match self.ctx.last_window_telemetry_revision {
                    None => true,
                    Some((prev_rev, prev_min, prev_active, prev_expl)) => {
                        prev_rev != win_rev
                            || prev_expl != cur_expl
                            || (prev_active && prev_min != now_minute)
                    }
                };
                let updated_windows =
                    windows_need_refresh.then(|| self.ctx.protocol.delivery_windows_snapshot());
                let act_rev = self.ctx.traffic.revision();
                let activity_needs_refresh = match self.ctx.last_activity_telemetry_revision {
                    None => true,
                    Some((prev_rev, prev_min, prev_active)) => {
                        prev_rev != act_rev || (prev_active && prev_min != now_minute)
                    }
                };
                let updated_activity = if activity_needs_refresh {
                    self.ctx.request_activity_snapshot()
                } else {
                    None
                };
                let hb_schedule = self.ctx.build_read_schedule_snapshot(now());
                let hb_schedule_key = self.ctx.read_schedule_semantic_key(hb_schedule.as_ref())?;
                let schedule_changed =
                    self.ctx.last_read_schedule_json.as_deref() != Some(hb_schedule_key.as_str());
                let schedule_update =
                    (schedule_changed || hb_schedule.is_some()).then_some(hb_schedule.as_ref());
                self.ctx.store.heartbeat_with_diagnostics(
                    updated_delivery.as_ref(),
                    updated_windows.as_ref(),
                    updated_activity.as_ref(),
                    schedule_update,
                )?;
                if schedule_changed {
                    self.ctx.last_read_schedule_json = Some(hb_schedule_key);
                }
                if updated_delivery.is_some() {
                    self.ctx.last_delivery_telemetry_revision = Some(current_rev);
                }
                if let Some(win) = &updated_windows {
                    self.ctx.last_window_telemetry_revision =
                        Some((win_rev, win.sampled_at / 60, win.has_activity(), cur_expl));
                }
                if let Some(act) = &updated_activity {
                    self.ctx.last_activity_telemetry_revision =
                        Some((act_rev, act.sampled_at / 60, act.has_activity()));
                }
                if let Some((_, last_written)) = &mut self.ctx.last_runtime_state {
                    *last_written = now_instant;
                }
            }
        } else {
            let delivery_rev = self.ctx.protocol.origin_router().telemetry_revision();
            let delivery = self.ctx.protocol.delivery_snapshot();
            let win_rev = self
                .ctx
                .protocol
                .origin_router()
                .window_telemetry_revision();
            let cur_expl = self
                .ctx
                .protocol
                .origin_router()
                .current_preference_explanation();
            let windows = self.ctx.protocol.delivery_windows_snapshot();
            let act_rev = self.ctx.traffic.revision();
            let activity = self.ctx.request_activity_snapshot();
            let read_schedule = self.ctx.build_read_schedule_snapshot(now());
            self.ctx.store.runtime_state_for_instance_with_diagnostics(
                &self.ctx.config,
                self.ctx.reload_blocked,
                once,
                Some(&self.ctx.authority_instance),
                Some(&delivery),
                Some(&windows),
                activity.as_ref(),
                read_schedule.as_ref(),
            )?;
            self.ctx.last_read_schedule_json = Some(
                self.ctx
                    .read_schedule_semantic_key(read_schedule.as_ref())?,
            );
            self.ctx.store.shrink_memory();
            self.ctx.last_runtime_state = Some((key, now_instant));
            self.ctx.last_delivery_telemetry_revision = Some(delivery_rev);
            self.ctx.last_window_telemetry_revision = Some((
                win_rev,
                windows.sampled_at / 60,
                windows.has_activity(),
                cur_expl,
            ));
            self.ctx.last_activity_telemetry_revision = activity
                .as_ref()
                .map(|act| (act_rev, act.sampled_at / 60, act.has_activity()));
            self.ctx.last_admission_observations = std::array::from_fn(|_| None);
        }
        Ok(())
    }

    pub(in crate::runtime) async fn run_loop(&mut self, once: bool) -> Result<()> {
        self.last_runtime_state = None;
        self.last_delivery_telemetry_revision = None;
        self.last_window_telemetry_revision = None;
        self.last_activity_telemetry_revision = None;
        self.identity_nonblocking = self.controller && !once;
        if self.ctx.controller && self.ctx.config.effective_answer_loop().is_none() {
            self.ctx
                .store
                .retire_answerloop_runs(&self.ctx.config, "answerloop_disabled")?;
        }
        self.store.reschedule_all_reads(&self.config)?;
        if once {
            let plan = OncePlan::capture(&mut self.ctx);
            self.reconciliation_pass = Default::default();
            self.once = Some(plan?);
        }
        let loop_result: Result<()> = async {
            loop {
                self.store.continuity()?;
                let before = self.store.work_revision()?;
                self.collect().await?;
                if self.has_pending_settlement() && !self.stopping() {
                    let wake = Arc::clone(&self.wake);
                    tokio::select! {
                        biased;
                        _ = self.stop.changed() => {},
                        _ = wake.notified() => {},
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {},
                    }
                    continue;
                }
                self.reload()?;
                self.refresh_runtime_state(once)?;
                if self.ready_pending {
                    self.ready_pending = false;
                    // Notify systemd only after the current runtime authority instance and
                    // local state refresh are durably published, and before network planning.
                    crate::os::process::sd_notify("READY=1");
                }
                if self.stopping() {
                    break;
                }
                self.plan()?;
                if self.store.work_revision()? != before {
                    continue;
                }
                if once && !self.any_handles() {
                    if self.lanes.answer.answerloop_occupied() {
                        self.lanes
                            .answer
                            .finalize_stalled_once(&mut AnswerServices::new(&mut self.ctx))?;
                        if self.ctx.store.work_revision()? != before {
                            continue;
                        }
                    }
                    break;
                }
                let wake = Arc::clone(&self.wake);
                let idle_fallback = (self.ctx.min_lane_budget() / 2).clamp(1, 5);
                let seconds = if once {
                    1
                } else {
                    let store_delay = self.store.wake_delay(&self.config, idle_fallback)?;
                    let now_s = now();
                    let runtime_delay = self
                        .ctx
                        .earliest_runtime_wake_at(now_s)
                        .map(|ts| ts.saturating_sub(now_s).max(1) as u64);
                    runtime_delay
                        .map_or(store_delay, |rt| store_delay.min(rt))
                        .max(1)
                };
                tokio::select! {
                    biased;
                    _ = self.stop.changed() => {},
                    _ = wake.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(seconds)) => {},
                }
            }
            Ok(())
        }
        .await;
        let shutdown_result = self.shutdown().await;
        self.ctx.clear_runtime_schedule_overlays();
        let stopped_result = self.store.event("runtime_stopped", None);
        self.last_runtime_state = None;
        self.last_delivery_telemetry_revision = None;
        self.last_window_telemetry_revision = None;
        self.last_activity_telemetry_revision = None;
        loop_result?;
        shutdown_result?;
        stopped_result?;
        Ok(())
    }

    pub(in crate::runtime) async fn shutdown(&mut self) -> Result<()> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.config.runtime.shutdown_seconds);
        let mut first_error: Option<anyhow::Error> = None;
        let mut record = |res: Result<()>| {
            if let Err(error) = res
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        };
        let initial_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        self.store
            .set_busy_timeout(initial_remaining.min(Duration::from_millis(250)));
        let initial_collect = self.collect().await;
        self.store.set_busy_timeout(Duration::from_secs(5));
        record(initial_collect);
        for mut lane in self.lanes.iter_mut() {
            record(lane.stop(&mut self.ctx, deadline).await);
        }
        if let Some(read) = self.identity.as_mut() {
            read.flight.abort(deadline).await;
        }
        record(self.collect_identity());
        if let Some(read) = self.identity.take() {
            record(self.ctx.cancel_read_flight(&read.flight));
        }
        self.permit = None;
        while self.effect.is_some() {
            let now_inst = tokio::time::Instant::now();
            if self
                .effect
                .as_ref()
                .is_some_and(EffectInFlight::has_pending_settlement)
            {
                let remaining = deadline.saturating_duration_since(now_inst);
                self.store
                    .set_busy_timeout(remaining.min(Duration::from_millis(250)));
            }
            let collect_res = self.collect_effect();
            self.store.set_busy_timeout(Duration::from_secs(5));
            record(collect_res);
            if self.effect.is_none() {
                break;
            }
            let now_after = tokio::time::Instant::now();
            if now_after >= deadline {
                break;
            }
            let wake = Arc::clone(&self.wake);
            if self
                .effect
                .as_ref()
                .is_some_and(EffectInFlight::has_pending_settlement)
            {
                let retry_at = (now_after + Duration::from_millis(25)).min(deadline);
                tokio::select! {
                    _ = wake.notified() => {},
                    _ = tokio::time::sleep_until(retry_at) => {},
                }
            } else {
                tokio::select! {
                    _ = wake.notified() => {},
                    _ = tokio::time::sleep_until(deadline) => break,
                }
            }
        }
        let aborted_effect = if let Some(effect) = self.effect.as_mut()
            && !effect.has_pending_settlement()
        {
            effect.task.abort();
            let abort_settle =
                deadline.max(tokio::time::Instant::now() + Duration::from_millis(100));
            let _ = tokio::time::timeout_at(abort_settle, &mut effect.task).await;
            true
        } else {
            false
        };
        if aborted_effect {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.store
                .set_busy_timeout(remaining.min(Duration::from_millis(250)));
            let collect_res = self.collect_effect();
            self.store.set_busy_timeout(Duration::from_secs(5));
            record(collect_res);
        }
        if let Some(effect) = self.effect.take() {
            if effect.has_pending_settlement() {
                record(Err(anyhow::anyhow!(
                    "effect settlement deferred until shutdown deadline"
                )));
            } else {
                let producer_stopped = effect.task.is_finished();
                record(self.finish_effect_with_stop(
                    effect,
                    Err(anyhow::anyhow!("shutdown outcome unknown")),
                    producer_stopped,
                ));
            }
        }
        let cleanup = crate::solver::drain_native_cleanup_until(deadline).await;
        if let Some(error) = first_error {
            return Err(error);
        }
        if !cleanup? {
            self.store.event("native_cleanup_deadline", None)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::runtime) enum FreshTarget {
    Pending,
    Prepared,
}

pub(in crate::runtime) struct OnceLane {
    pub(in crate::runtime) discovery: bool,
    pub(in crate::runtime) model: bool,
    pub(in crate::runtime) effect: bool,
    pub(in crate::runtime) recovery: Vec<i64>,
    pub(in crate::runtime) reads: Vec<ReadKey>,
    pub(in crate::runtime) hydrations: usize,
    pub(in crate::runtime) fresh: std::collections::HashSet<(i64, FreshTarget)>,
}

pub(in crate::runtime) struct OncePlan {
    lanes: Vec<OnceLane>,
    pub(in crate::runtime) entry_at: i64,
    pub(in crate::runtime) entry_config: Config,
    pub(in crate::runtime) cutoff: AdmissionCutoff,
}

impl OncePlan {
    pub(in crate::runtime) fn capture(runtime: &mut HostContext) -> Result<Self> {
        let cutoff = runtime.store.admission_cutoff()?;
        let entry_at = cutoff.at;
        let capture = |kind| -> Result<OnceLane> {
            Ok(OnceLane {
                discovery: runtime.config.mode(kind) != Mode::Off
                    && runtime.store.discovery_next_at(
                        &runtime.config,
                        kind,
                        &runtime
                            .store
                            .read_backoff(&HostContext::discovery_key(kind))?,
                    )? <= entry_at,
                model: runtime.config.mode(kind) == Mode::Active,
                effect: runtime.config.mode(kind) == Mode::Active,
                recovery: runtime.store.reconciliation_ids(
                    &runtime.config,
                    kind,
                    &mut runtime.reconciliation_pass,
                )?,
                reads: Vec::new(),
                hydrations: 0,
                fresh: std::collections::HashSet::new(),
            })
        };
        Ok(Self {
            lanes: LaneId::ALL
                .into_iter()
                .map(capture)
                .collect::<Result<_>>()?,
            entry_at,
            cutoff,
            entry_config: runtime.config.clone(),
        })
    }

    pub(in crate::runtime) fn lane(&self, kind: LaneId) -> &OnceLane {
        &self.lanes[crate::runtime::registry::lane_index(kind)]
    }

    pub(in crate::runtime) fn lane_mut(&mut self, kind: LaneId) -> &mut OnceLane {
        &mut self.lanes[crate::runtime::registry::lane_index(kind)]
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;
