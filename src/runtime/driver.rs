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
                    self.store.runtime_state_for_instance_with_diagnostics(
                        &self.config,
                        self.reload_blocked,
                        self.once.is_some(),
                        Some(&self.authority_instance),
                        delivery.as_ref(),
                        windows.as_ref(),
                        activity.as_ref(),
                    )?;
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
        let jitter = self.ordinary_discovery_failure_jitter(kind, backoff);
        self.store.ordinary_discovery_next_at_with_jitter(
            &self.config,
            kind,
            backoff,
            jitter,
            now(),
        )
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
    pub(in crate::runtime) fn withdraw_ordinary_idle_extension(&self, kind: LaneId) -> Result<()> {
        let idx = crate::runtime::registry::lane_index(kind);
        if let Some(base_deadline) = self.ordinary_base_deadline[idx]
            && self.store.next_at(kind)? > base_deadline
        {
            self.store.defer_until(kind, base_deadline)?;
        }
        Ok(())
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
        eligible: bool,
    ) -> Result<()> {
        let eligible = eligible
            && !self
                .store
                .lane_has_non_terminal_operations(LaneId::Judge, None)?;
        let base_delay = self.ordinary_discovery_delay(LaneId::Judge, "judge:poll");
        let ext =
            self.compute_ordinary_idle_extension(LaneId::Judge, base_delay, None, eligible)?;
        self.apply_ordinary_idle_extension(LaneId::Judge, ext)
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
        if op.generation != self.store.control()?.generation
            || self.config.mode(kind) == Mode::Off
            || (kind == LaneId::Judge && self.config.judging_assignment_excluded(&op.key))
            || !self
                .store
                .operation_config_current(&self.config, &self.store.operation_binding(&op)?)?
        {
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
            }
            (answer, mine) => {
                if let Some(hint) = answer {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Answer, hint.extension_seconds)?;
                    if hint.shared_phase_locked && !self.lanes.mine.has_read() {
                        self.ctx
                            .converge_phase_locked_challenge_deadline(LaneId::Answer)?;
                    }
                }
                if let Some(hint) = mine {
                    self.ctx
                        .apply_ordinary_idle_extension(LaneId::Mine, hint.extension_seconds)?;
                    if hint.shared_phase_locked && !self.lanes.answer.has_read() {
                        self.ctx
                            .converge_phase_locked_challenge_deadline(LaneId::Mine)?;
                    }
                }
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
                StagedChallengeKind::AnswerPrepared(op) => {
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
                StagedChallengeKind::MinePrepared(op) => {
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
                read_semantics: crate::runtime::read_adapter::ReadSemantics::Challenge,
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
                        self.ctx.record_activity(
                            cand.activity_kind(),
                            crate::net::traffic::Counter::Deferred,
                            1,
                        );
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

            // H4: Synchronously obtain generation-bound RouteLease BEFORE SQLite batch claim.
            let Some(lease) = self.ctx.protocol.reserve_read_lease(Endpoint::Challenge) else {
                for cand in &group {
                    self.ctx.record_activity(
                        cand.activity_kind(),
                        crate::net::traffic::Counter::Deferred,
                        1,
                    );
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

            let batch_inputs: Vec<crate::store::ChallengeBatchCandidate<'_>> = group
                .iter()
                .map(|c| crate::store::ChallengeBatchCandidate {
                    lane: c.lane,
                    ordinary_base_deadline: c.ordinary_base_deadline,
                    ordinary_failure_jitter: c.ordinary_failure_jitter,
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
            let task = tokio::spawn(async move {
                let result = protocol
                    .get_with_lease(
                        Endpoint::Challenge,
                        None,
                        deadline,
                        physical_meta,
                        header_slot,
                        fence_token,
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
            self.ctx.last_table_prune_at = Some(Instant::now());
        }
        // Pass 1: foreground discovery, preflight & model scheduling across all lanes
        // completes before background reconciliation opens a shared pass stamp, preventing
        // cross-lane foreground writes from invalidating historical decay/retirement checks.
        self.ctx.reconciliation_pass = Default::default();
        self.ctx.staged_challenges.clear();
        self.lanes
            .iter_mut()
            .try_for_each(|mut lane| lane.advance(&mut self.ctx))?;
        self.flush_staged_ordinary_challenge()?;
        self.ctx.reconciliation_pass = Default::default();
        let aimd_limit = usize::from(self.ctx.protocol.effective_aimd_limit());
        let foreground_needs_slot = self.ctx.identity.is_some()
            || !self.ctx.physical_challenges.is_empty()
            || self.ctx.effect.is_some()
            || self.lanes.answer.has_read()
            || self.lanes.mine.has_read()
            || self.lanes.judge.has_read();
        let recovery_cap = aimd_limit.saturating_sub(usize::from(foreground_needs_slot));
        let mut active_recovery: usize = self.ctx.recovery.iter().map(|r| r.reads.len()).sum();
        let sample = self.ctx.planner.sample_clock();
        if sample.drift_detected {
            self.ctx.historical_receipts.clear();
        }
        let mut remaining = [true; LaneId::COUNT];
        let mut result: Result<()> = Ok(());
        for _ in 0..LaneId::COUNT {
            if active_recovery >= recovery_cap {
                break;
            }
            let mut offers = [None; LaneId::COUNT];
            for (idx, &active) in remaining.iter().enumerate() {
                if active && self.ctx.recovery[idx].reads.len() < 2 {
                    offers[idx] = Some(crate::runtime::read_planner::GroupOffer {
                        due_ms: sample.now_tick,
                        latest_start_ms: sample.now_tick,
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
            let budget = recovery_cap.saturating_sub(active_recovery);
            match self.ctx.poll_reconciliation(lane, budget) {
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
        self.arbitrate()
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
        match &mut self.ctx.last_runtime_state {
            Some((last_key, last_written)) if *last_key == key => {
                if now_instant.duration_since(*last_written) >= heartbeat_refresh {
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
                        self.ctx.traffic.snapshot(
                            now(),
                            crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
                            &crate::protocol::ACTIVITY_KIND_NAMES,
                            crate::net::traffic::PressureView::healthy(0),
                        )
                    } else {
                        None
                    };
                    self.ctx.store.heartbeat_with_diagnostics(
                        updated_delivery.as_ref(),
                        updated_windows.as_ref(),
                        updated_activity.as_ref(),
                    )?;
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
                    *last_written = now_instant;
                }
            }
            _ => {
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
                self.ctx.store.runtime_state_for_instance_with_diagnostics(
                    &self.ctx.config,
                    self.ctx.reload_blocked,
                    once,
                    Some(&self.ctx.authority_instance),
                    Some(&delivery),
                    Some(&windows),
                    activity.as_ref(),
                )?;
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
                    self.store.wake_delay(&self.config, idle_fallback)?.max(1)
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
