use super::*;

fn read_credential_digest(config: &Config) -> Result<Option<String>> {
    if config.network.credential_file.as_os_str().is_empty() {
        return Ok(None);
    }
    let bytes =
        crate::fs_util::read_bounded_regular_scrubbed(&config.network.credential_file, 4096, true)
            .map_err(|_| anyhow::anyhow!("cannot read credential file"))?;
    Ok(Some(crate::fs_util::sha256_hex(&bytes)))
}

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
        let credential_digest = read_credential_digest(&config).ok().flatten();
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
            },
            lanes: NativeLanes::default(),
        })
    }
}

impl HostContext {
    pub(in crate::runtime) fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    /// True when the controller owns live participation authority for `kind`, even while a
    /// graceful stop signal is draining already-completed work. Use `active()` before
    /// starting any new work or model/effect dispatch.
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

    pub(in crate::runtime) fn heartbeat(&self) -> Result<()> {
        if self.controller {
            self.store.heartbeat()?;
        }
        Ok(())
    }

    fn fail_closed_origin_protocol(&mut self) -> Result<()> {
        // F1: Immediately revoke outstanding secondary-attempt tokens before downgrading.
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
            let credential_digest = read_credential_digest(&config)?;
            let origin_changed = origin_policy.effective_revision != self.origin_policy_revision;
            let membership_changed =
                origin_policy.plan.membership_fingerprint() != self.origin_membership_fingerprint;
            let credential_changed = credential_digest != self.credential_digest;
            let protocol = if origin_changed || credential_changed {
                Some(Protocol::reload_with_plan(
                    &config,
                    &self.protocol,
                    origin_policy.plan.clone(),
                    membership_changed,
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
                    // Only clear challenge_auth_denied when the parsed credential/instance
                    // was actually replaced (never on raw file whitespace/digest churn).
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
                            // Withdraw any active idle extension back to the recorded unextended
                            // base before clearing the anchor (including Mine interval/each_epoch changes).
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
            // Restart/reload or mismatched live failure anchor: conservative max jitter.
            self.config.schedule(kind).jitter_seconds
        }
    }

    pub(in crate::runtime) fn ordinary_discovery_next_at(
        &self,
        kind: LaneId,
        backoff: &crate::store::ReadBackoff,
    ) -> Result<i64> {
        // Explicit `--once` runs enforce mandatory floors only, bypassing both the C4
        // supplemental ordinary failure overlay and C6 scheduled-idle overlay (P2-04).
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

    /// Re-anchor ordinary cadence when a slow ordinary discovery response or delayed
    /// collection finishes on or after its launch-anchored base deadline, preventing an
    /// immediate tight re-poll while leaving targeted reads untouched.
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

    /// Withdraw any active W3 idle extension back to the known unextended base deadline
    /// without lengthening an earlier persisted schedule and without rebasing from `now()`.
    /// Also revokes any active C6 runtime-only scheduled-idle overlay (with paired revocation).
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

    /// Exact Section 8.2 scheduled-idle gap anchored at physical launch instant:
    /// `target_gap = min(poll_seconds, objective)` (`210s` challenge, `105s` judge),
    /// `spread = min(jitter_seconds, 5, target_gap / 8)`, `gap = target_gap - stagger(spread)`.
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

    fn compute_lane_scheduled_idle_candidate(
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
        // When Answer and Mine are phase-locked and both active, a solo lane never grants
        // scheduled idle unilaterally (paired grant requires both siblings on one flight).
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
            // Section 8.1: initial startup baseline alone is NOT an advance.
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
        // Challenge epoch advanced: invalidate any prior-epoch Answer/Mine scheduled idle.
        self.revoke_scheduled_idle(LaneId::Answer);
        self.revoke_scheduled_idle(LaneId::Mine);
        let _ = (completed_at, sequence);
        // Signal 1: accepted challenge epoch advance -> request Judge inventory check.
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
        // Section 8.1 Signal 2: validated selected assignment with bound answer epoch strictly
        // greater than last accepted challenge version requests one shared challenge observation.
        // Never set `accepted_challenge_epoch` from assignment.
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

    fn enqueue_pending_wake(&mut self, wake: PendingWake) {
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
                // Non-proof ordinary row carrying only bounded historical witness summary (M7).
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

    /// Compute the eligible W3 optional idle extension (0..=15s) for `kind` using strictly
    /// stamped positive completion evidence. Does not persist; callers apply or phase-lock.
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

    /// Pull a phase-locked Answer/Mine lane back onto its sibling's upcoming ordinary
    /// `/challenge` tick after independent backoff or restart drift. Strictly shortens
    /// (never delays beyond `own_effective`, never drops below `now + 1` or retry/server
    /// floors) so Answer and Mine re-converge onto one physical GET on the next clean cycle.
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
                .lane_has_non_terminal_operations(LaneId::Answer, Some(challenge.epoch))?;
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
            // Bound the granted extension against the actual persisted `ordinary_base_deadline`
            // (which already carries +1s rounding) so an overrun re-anchor never exceeds `participation_next_at`.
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
                .lane_has_non_terminal_operations(LaneId::Judge, None)?;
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
            // Match `JudgeLane::report`'s `observed_at = started_at.min(completed_at)` and keep
            // `evidence_until <= source_at + observation_max_age_seconds` across second boundaries.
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
        // Best-effort diagnostic transition: never fail scheduling or bump work_revision.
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

    /// Read-only canonical check matching `current_preparation` admissibility without retiring.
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
    pub(in crate::runtime) fn any_handles(&self) -> bool {
        self.ctx.any_host_handles() || self.lanes.busy()
    }
    fn prepass_challenge_completions(&mut self) -> Result<()> {
        self.ctx.collect_physical_challenge_flights()?;
        Ok(())
    }

    pub(in crate::runtime) async fn collect(&mut self) -> Result<()> {
        // Settle physical ordinary `/challenge` flights and poll lane-owned targeted
        // `/challenge` completions BEFORE `collect_identity()` so any same-turn
        // current-credential `401` marks a racing `/identity` read `superseded` first.
        self.prepass_challenge_completions()?;
        self.ctx.collect_identity()?;
        self.ctx.collect_effect()?;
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
        // Apply completion-time idle extensions, honoring the earlier-safe-deadline
        // rule for phase-locked shared Answer+Mine flights (never delaying a non-idle sibling).
        match (pending_answer, pending_mine) {
            (Some(a), Some(m))
                if a.shared_phase_locked
                    && m.shared_phase_locked
                    && a.flight_id == m.flight_id
                    && self.ctx.answer_mine_phase_locked() =>
            {
                let shared_ext = a.extension_seconds.min(m.extension_seconds);
                self.ctx
                    .apply_ordinary_idle_extension(LaneId::Answer, shared_ext)?;
                self.ctx
                    .apply_ordinary_idle_extension(LaneId::Mine, shared_ext)?;
                self.ctx.install_scheduled_idle_pair(&a, &m)?;
            }
            (answer, mine) => {
                if let Some(hint) = answer {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Answer, hint.extension_seconds)?;
                    self.ctx
                        .install_scheduled_idle_single(LaneId::Answer, &hint)?;
                    if hint.shared_phase_locked && !self.lanes.mine.has_read() {
                        self.ctx
                            .converge_phase_locked_challenge_deadline(LaneId::Answer)?;
                    }
                }
                if let Some(hint) = mine {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Mine, hint.extension_seconds)?;
                    self.ctx
                        .install_scheduled_idle_single(LaneId::Mine, &hint)?;
                    if hint.shared_phase_locked && !self.lanes.answer.has_read() {
                        self.ctx
                            .converge_phase_locked_challenge_deadline(LaneId::Mine)?;
                    }
                }
            }
        }
        // If a retained causal recheck was waiting for an in-flight ordinary read to complete,
        // promote it back to `pending_wakes` once the in-flight read has cleared.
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
                    // Existing ordinary flight launched strictly after causal observation: consume.
                    continue;
                }
                // Ordinary flight started before the causal boundary: retain one recheck (R1-09).
                self.ctx.causal_recheck[dest_idx] = Some(wake);
                continue;
            }
            // Rate-limit causal acceleration to at most 1 extra launch per destination per 30s;
            // retain the pending wake until the cooldown expires instead of dropping it (R1-12).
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

    /// Flush Answer/Mine ordinary and targeted `/challenge` intents staged during Pass 1
    /// into sealed 1-or-2 subscriber physical flights before Pass 2 reconciliation begins.
    ///
    /// Mixed (ordinary + targeted) and dual-targeted groups share one physical GET when
    /// `CompatibleResourceKey` matches, while preserving independent admission/stamps:
    /// targeted claims never advance ordinary schedule, grant idle, spend `once` tokens,
    /// or receive dual-ordinary failure jitter.
    pub(in crate::runtime) fn flush_staged_ordinary_challenge(&mut self) -> Result<()> {
        let staged = std::mem::take(&mut self.ctx.staged_challenges);
        if staged.is_empty() || self.ctx.stopping() || self.ctx.reload_blocked {
            return Ok(());
        }
        let coalesce_enabled = self.ctx.config.runtime.effective_coalesce_discovery();
        let phase_locked = self.ctx.answer_mine_phase_locked();
        let shared_retry_policy = self.ctx.answer_mine_shared_retry_policy();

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
        }

        let launch_at = now();
        let eligibility_cutoff = self.ctx.deadline_now();
        let mut prepared: Vec<PreparedCandidate> = Vec::with_capacity(staged.len());
        let both_staged_ordinary = staged.len() == 2
            && staged
                .iter()
                .all(|s| matches!(s.kind, StagedChallengeKind::Ordinary));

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
                        .can_fresh(lane, key.operation.operation_id, FreshTarget::Pending)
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
            prepared.push(PreparedCandidate {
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
        }
        if prepared.is_empty() {
            return Ok(());
        }

        // Partition prepared candidates into sealed physical groups (size 1 or 2)
        // certified by exact adapter-owned CompatibleResourceKey equality.
        let mut groups: Vec<Vec<PreparedCandidate>> = Vec::new();
        for cand in prepared {
            if coalesce_enabled
                && let Some(group) = groups
                    .iter_mut()
                    .find(|g| g[0].resource_key == cand.resource_key)
            {
                group.push(cand);
            } else {
                groups.push(vec![cand]);
            }
        }

        let sample = self.ctx.planner.sample_clock();
        if sample.at_max_tick() {
            return Ok(());
        }
        for mut group in groups {
            let group_has_targeted = group.iter().any(|c| !c.is_ordinary());
            let use_breaker = self.ctx.controller && self.ctx.once.is_none();
            if use_breaker {
                let pressure = self
                    .ctx
                    .protocol
                    .class_pressure_state(Endpoint::Challenge, sample.now_tick);
                let leader_demand = crate::runtime::read_adapter::build_discovery_demand(
                    &sample,
                    group[0].lane,
                    Endpoint::Challenge,
                    launch_at,
                    launch_at,
                    group_has_targeted,
                    None,
                    group[0].resource_key.timeout_seconds,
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
                        for cand in &group {
                            self.ctx.record_deferred_transition(cand.activity_kind());
                            if let Some(op_id) = cand.prepared_op_id() {
                                self.ctx.record_wait_transition(
                                    cand.lane,
                                    op_id,
                                    "prepared_awaiting_preflight_read",
                                );
                            }
                        }
                        continue;
                    }
                }
            }

            // Prepare all fallible metadata and heartbeat BEFORE acquiring lease & SQLite reservation.
            let physical_meta = if group.len() == 1 {
                let single_lane = group[0].lane;
                let single_key = HostContext::discovery_key(single_lane);
                self.ctx
                    .meta(Some(single_lane), Some(&single_key), None, None)?
            } else {
                self.ctx.meta(None, None, None, None)?
            };
            self.ctx.heartbeat()?;

            // H4: Synchronously obtain generation-bound RouteLease BEFORE SQLite batch claim;
            // explicit `--once` runs bypass background breaker deferral (R1-12).
            let lease = if use_breaker {
                let Some(lease) = self.ctx.protocol.reserve_read_lease(Endpoint::Challenge) else {
                    for cand in &group {
                        self.ctx.record_deferred_transition(cand.activity_kind());
                        if let Some(op_id) = cand.prepared_op_id() {
                            self.ctx.record_wait_transition(
                                cand.lane,
                                op_id,
                                "prepared_awaiting_preflight_read",
                            );
                        }
                    }
                    continue;
                };
                Some(lease)
            } else {
                None
            };

            let allow_overlay = self.ctx.once.is_none();
            let batch_inputs: Vec<crate::store::ChallengeBatchCandidate<'_>> = group
                .iter()
                .map(|c| crate::store::ChallengeBatchCandidate {
                    lane: c.lane,
                    ordinary_base_deadline: c.ordinary_base_deadline,
                    ordinary_failure_jitter: c.ordinary_failure_jitter,
                    allow_ordinary_failure_overlay: allow_overlay,
                    expected_stamp: &c.lane_stamp,
                })
                .collect();
            let admitted = self.ctx.store.reserve_challenge_batch(
                &self.ctx.config,
                &batch_inputs,
                launch_at,
                eligibility_cutoff,
            )?;
            if admitted.is_empty() {
                drop(lease);
                for cand in &group {
                    if let Some(op_id) = cand.prepared_op_id() {
                        let wait = if self.ctx.discovery_backed_off(cand.lane)? {
                            "prepared_awaiting_preflight_backoff"
                        } else {
                            "prepared_awaiting_preflight_read"
                        };
                        self.ctx.record_wait_transition(cand.lane, op_id, wait);
                    }
                }
                continue;
            }

            // Record wait transitions for any prepared candidate in the group that was not admitted.
            for cand in &group {
                if !admitted.iter().any(|a| a.lane == cand.lane)
                    && let Some(op_id) = cand.prepared_op_id()
                {
                    let wait = if self.ctx.discovery_backed_off(cand.lane)? {
                        "prepared_awaiting_preflight_backoff"
                    } else {
                        "prepared_awaiting_preflight_read"
                    };
                    self.ctx.record_wait_transition(cand.lane, op_id, wait);
                }
            }

            // Section 6 (C4): `shared_retry_phase` requires BOTH ordinary consumers admitted,
            // phase-lock conditions, resolved discovery base/cap + jitter agreement, AND equal
            // pre-failure counts. Mixed groups NEVER get dual-ordinary failure jitter.
            let both_admitted_ordinary =
                admitted.len() == 2 && admitted.iter().all(|a| a.ordinary_base_deadline.is_some());
            let shared_retry_phase = both_admitted_ordinary
                && shared_retry_policy
                && admitted[0].pre_failures == admitted[1].pre_failures;
            let effective_shared_phase_locked = both_admitted_ordinary && phase_locked;

            // ZERO fallible operations before installing claims and pushing the physical flight!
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
            // H4 step (3): Capture fence token AFTER SQLite qualification and BEFORE async handoff.
            let fence_token = protocol.capture_fence_token();
            let header_restrictions = crate::protocol::HeaderRestrictionsSlot::new();
            let header_slot = header_restrictions.clone();
            let (sender, completion) = oneshot::channel();
            let deadline = group[0].deadline;
            let flight_id = self.ctx.next_physical_challenge_id;
            self.ctx.next_physical_challenge_id =
                self.ctx.next_physical_challenge_id.saturating_add(1);
            for cand in &group {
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
            let mut targeted_identity_lanes: Vec<LaneId> = Vec::new();
            for adm in admitted {
                let pos = group
                    .iter()
                    .position(|c| c.lane == adm.lane)
                    .expect("admitted lane came from group");
                let cand = group.swap_remove(pos);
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
                            key.operation.operation_id,
                            FreshTarget::Pending,
                        );
                        self.lanes
                            .answer
                            .install_targeted_challenge(claim, super::answer::Target::Pending(key));
                        targeted_identity_lanes.push(LaneId::Answer);
                    }
                    StagedChallengeKind::AnswerPrepared(op) => {
                        self.ctx
                            .consume_fresh(LaneId::Answer, op.id, FreshTarget::Prepared);
                        self.lanes
                            .answer
                            .install_targeted_challenge(claim, super::answer::Target::Prepared(op));
                        targeted_identity_lanes.push(LaneId::Answer);
                    }
                    StagedChallengeKind::MinePrepared(op) => {
                        self.ctx
                            .consume_fresh(LaneId::Mine, op.id, FreshTarget::Prepared);
                        self.lanes.mine.install_targeted_challenge(claim, *op);
                        targeted_identity_lanes.push(LaneId::Mine);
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
            for lane in targeted_identity_lanes {
                self.ctx.start_identity(lane)?;
            }
        }
        Ok(())
    }
    pub(in crate::runtime) fn plan(&mut self) -> Result<()> {
        self.ctx.refresh_idle_identity()?;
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
        // Sample clock drift before Pass 1 (sticky across intermediate samples, R1-05) and apply
        // any pending causal wakes so valid accelerations pull ordinary schedule earlier.
        let pre_sample = self.ctx.planner.sample_clock();
        if self.ctx.planner.take_clock_drift() {
            self.ctx.historical_receipts.clear();
            self.ctx.clear_runtime_schedule_overlays();
        }
        self.apply_pending_causal_wakes()?;

        // Two-pool scarce-probe arbitration (R1-03 / R1-06): when the aggregate breaker is
        // Open and ready for a single recovery probe, arbitrate foreground vs recovery pools
        // BEFORE Pass 1 so foreground cannot unconditionally starve overdue recovery.
        let mut probe_priority_lane: Option<LaneId> = None;
        if self.ctx.controller
            && self.ctx.once.is_none()
            && !pre_sample.at_max_tick()
            && self.ctx.protocol.aggregate_probe_needed()
        {
            let now_s = now();
            let blocked_mask = self.ctx.protocol.blocked_classes_mask();
            let mut fg_offers = [None; LaneId::COUNT];
            let mut rec_offers = [None; LaneId::COUNT];
            let id_needed = self.ctx.identity.is_none()
                && !self.ctx.permit_current()?
                && (self.ctx.challenge_auth_denied
                    || self.ctx.store.identity_refresh_needed()?
                    || !self.ctx.identity_nonblocking);
            let id_due_s = if id_needed {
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
                if self.ctx.config.mode(lane) != Mode::Off
                    && !self.ctx.store.lane_control(lane)?.paused
                {
                    let mut mask = 0u8;
                    let mut src_due = [i64::MAX; 3];
                    if id_needed && id_due_s <= now_s {
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_IDENTITY;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_IDENTITY)] =
                            id_due_s;
                    }
                    let disc_key = HostContext::discovery_key(lane);
                    let disc_backoff = self.ctx.store.read_backoff(&disc_key)?;
                    if self.lanes.has_launchable_target(lane, &self.ctx)? {
                        let target_due = self
                            .ctx
                            .store
                            .discovery_next_at(&self.ctx.config, lane, &disc_backoff)?
                            .min(now_s);
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_TARGET;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_TARGET)] =
                            target_due;
                    }
                    if !self.lanes.has_read(lane) && self.ctx.discovery_allowed(lane)? {
                        let ord_due = self.ctx.ordinary_discovery_next_at(lane, &disc_backoff)?;
                        mask |= 1u8 << crate::runtime::read_adapter::SOURCE_ORDINARY;
                        src_due[usize::from(crate::runtime::read_adapter::SOURCE_ORDINARY)] =
                            ord_due;
                    }
                    if let Some(src) = self.ctx.planner.oldest_foreground_source(group, mask) {
                        let due_s = src_due[usize::from(src)];
                        let due_ms = u64::try_from(due_s).unwrap_or(0).saturating_mul(1_000);
                        let latest_start_ms =
                            if src == crate::runtime::read_adapter::SOURCE_ORDINARY {
                                pre_sample.unix_s_to_tick(due_s).saturating_add(
                                    self.ctx
                                        .config
                                        .schedule(lane)
                                        .poll_seconds
                                        .saturating_mul(1_000),
                                )
                            } else {
                                pre_sample.now_tick
                            };
                        fg_offers[idx] = Some(crate::runtime::read_planner::GroupOffer {
                            due_ms,
                            latest_start_ms,
                            source: src,
                        });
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
                        let due_ms = u64::try_from(due_s).unwrap_or(0).saturating_mul(1_000);
                        let latest_start_ms = if is_blocking {
                            pre_sample.now_tick
                        } else {
                            pre_sample.unix_s_to_tick(due_s).saturating_add(
                                self.ctx
                                    .config
                                    .schedule(lane)
                                    .poll_seconds
                                    .saturating_mul(1_000),
                            )
                        };
                        rec_offers[idx] = Some(crate::runtime::read_planner::GroupOffer {
                            due_ms,
                            latest_start_ms,
                            source: 0,
                        });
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
                } else {
                    probe_priority_lane = Some(win_lane);
                    if arb.source == crate::runtime::read_adapter::SOURCE_IDENTITY {
                        let had_id = self.ctx.identity.is_some();
                        self.ctx.start_identity(win_lane)?;
                        self.ctx
                            .planner
                            .commit_probe_choice(arb, !had_id && self.ctx.identity.is_some());
                    } else {
                        let had_read = self.lanes.has_read(win_lane);
                        self.ctx.staged_challenges.clear();
                        self.lanes.advance_lane(win_lane, &mut self.ctx)?;
                        self.flush_staged_ordinary_challenge()?;
                        if !had_read && let Some(actual_src) = self.lanes.read_source(win_lane) {
                            let mut committed = arb;
                            committed.source = actual_src;
                            self.ctx.planner.commit_probe_choice(committed, true);
                        } else {
                            self.ctx.planner.commit_probe_choice(arb, false);
                        }
                    }
                }
            }
        }

        // Pass 1: foreground discovery, preflight & model scheduling across all lanes
        // completes before background reconciliation opens a shared pass stamp, preventing
        // cross-lane foreground writes from invalidating historical decay/retirement checks.
        self.ctx.reconciliation_pass = Default::default();
        self.ctx.staged_challenges.clear();
        for lane in LaneId::ALL {
            if probe_priority_lane == Some(lane) {
                continue;
            }
            self.lanes.advance_lane(lane, &mut self.ctx)?;
        }
        self.flush_staged_ordinary_challenge()?;
        self.ctx.reconciliation_pass = Default::default();
        let aimd_limit = usize::from(self.ctx.protocol.effective_aimd_limit());
        let foreground_needs_slot = self.ctx.identity.is_some()
            || !self.ctx.physical_challenges.is_empty()
            || self.ctx.effect.is_some()
            || self.lanes.answer.has_read()
            || self.lanes.mine.has_read()
            || self.lanes.judge.has_read();
        let background_cap = aimd_limit.saturating_sub(usize::from(foreground_needs_slot));
        // Section 4.2(6) / R1-01: blocking current recovery retains 1 reserved slot outside
        // `background_cap` when otherwise saturated (including `aimd_limit == 1`), still within
        // each lane's existing 2-flight bound.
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
                for (op_id, due_at) in head_meta.delayed_historical {
                    self.ctx
                        .historical_receipts
                        .set_verified_due_at(op_id, Some(due_at));
                }
                if !head_meta.promoted_ops.is_empty() {
                    for op_id in head_meta.promoted_ops {
                        self.ctx.historical_receipts.invalidate_operation(op_id);
                    }
                    self.ctx
                        .planner
                        .ephemeral_traversal_mut(group, blocked_mask, pressure_gen)
                        .reset();
                    self.ctx.wake.notify_one();
                }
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
                    let due_ms = u64::try_from(due_s).unwrap_or(0).saturating_mul(1_000);
                    let latest_start_ms = if is_blocking {
                        sample.now_tick
                    } else {
                        sample.unix_s_to_tick(due_s).saturating_add(
                            self.ctx
                                .config
                                .schedule(lane)
                                .poll_seconds
                                .saturating_mul(1_000),
                        )
                    };
                    offers[idx] = Some(crate::runtime::read_planner::GroupOffer {
                        due_ms,
                        latest_start_ms,
                        source: 0,
                    });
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
        result?;
        self.ctx.record_admission_observations(&self.lanes)?;
        self.arbitrate()?;
        // Expire any scheduled-idle grant whose deadline or eligibility has elapsed and
        // publish `read_schedule` out-of-band without flushing `origin_delivery`.
        let now_s = now();
        for lane in LaneId::ALL {
            let idx = crate::runtime::registry::lane_index(lane);
            if self.ctx.scheduled_idle[idx].is_some() {
                let backoff = self
                    .ctx
                    .store
                    .read_backoff(&HostContext::discovery_key(lane))?;
                let base = self.ctx.store.ordinary_discovery_next_at_with_jitter(
                    &self.ctx.config,
                    lane,
                    &backoff,
                    0,
                    now_s,
                )?;
                if backoff.failures > 0
                    || self
                        .ctx
                        .active_scheduled_idle_wake_at(lane, base, now_s)?
                        .is_none()
                {
                    self.ctx.revoke_scheduled_idle(lane);
                }
            }
        }
        self.ctx.publish_read_schedule_out_of_band()?;
        Ok(())
    }

    pub(super) fn refresh_runtime_state(&mut self, once: bool) -> Result<()> {
        let min_budget = LaneId::ALL
            .into_iter()
            .map(|kind| {
                self.ctx
                    .config
                    .schedule(kind)
                    .poll_seconds
                    .min(self.ctx.config.timeouts(kind).http_seconds)
                    .min(self.ctx.config.timeouts(kind).read_http_seconds)
            })
            .min()
            .unwrap_or(30);
        let heartbeat_refresh = Duration::from_secs((min_budget / 2).clamp(1, 15));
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
                // Refresh `read_schedule.sampled_at` on each heartbeat while a non-empty schedule
                // is active so 210s/300s quiet windows never expire prematurely at the 30s staleness cap (P2-01).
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
                // Every completion turn ingests assembled safety evidence before any launch.
                self.collect().await?;
                self.reload()?;
                self.refresh_runtime_state(once)?;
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
                let min_budget = LaneId::ALL
                    .into_iter()
                    .map(|kind| {
                        self.config
                            .schedule(kind)
                            .poll_seconds
                            .min(self.config.timeouts(kind).http_seconds)
                            .min(self.config.timeouts(kind).read_http_seconds)
                    })
                    .min()
                    .unwrap_or(30);
                let idle_fallback = (min_budget / 2).clamp(1, 5);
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
        // Always drain/cancel child processes and record effect outcomes even when the loop errored.
        let shutdown_result = self.shutdown().await;
        self.ctx.clear_runtime_schedule_overlays();
        let stopped_result = self.store.event("runtime_stopped", None);
        self.last_runtime_state = None;
        self.last_delivery_telemetry_revision = None;
        self.last_window_telemetry_revision = None;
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
        record(self.collect().await);
        // Stop lanes first (so any racing challenge 401 marks `identity.superseded`
        // before shutdown collects or cancels the in-flight identity read).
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
        // Only an already-sent effect needs a drain window. Unrelated reads and
        // model work have been cancelled without releasing its admission gates.
        while self.effect.is_some() {
            record(self.collect_effect());
            if self.effect.is_none() {
                break;
            }
            let wake = Arc::clone(&self.wake);
            tokio::select! {
                _ = wake.notified() => {},
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        if let Some(effect) = self.effect.as_mut() {
            effect.task.abort();
            let abort_settle =
                deadline.max(tokio::time::Instant::now() + Duration::from_millis(100));
            let _ = tokio::time::timeout_at(abort_settle, &mut effect.task).await;
        }
        record(self.collect_effect());
        if let Some(effect) = self.effect.take() {
            record(self.finish_effect(effect, Err(anyhow::anyhow!("shutdown outcome unknown"))));
        }
        // Cleanup cannot delay an assembled effect or its conservative unknown
        // bookkeeping, and gets only the remainder of the original drain window.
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
                recovery: runtime
                    .store
                    .reconciliation_batch(&runtime.config, kind, &mut runtime.reconciliation_pass)?
                    .into_iter()
                    .map(|op| op.id)
                    .collect(),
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
