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
                last_admission_observations: std::array::from_fn(|_| None),
                fresh_pace: std::array::from_fn(|_| None),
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

    pub(in crate::runtime) fn reload(&mut self) -> Result<()> {
        if !self.controller {
            return Ok(());
        }
        let candidate = Config::load(&self.config_path).and_then(|config| {
            config.validate()?;
            if !same_identity(&self.config, &config) {
                bail!("immutable runtime identity changed");
            }
            let protocol = Protocol::reload(&config, &self.protocol)?;
            let authority = authority_fingerprint(&config, &protocol)?;
            Ok((config, protocol, authority))
        });
        match candidate {
            Ok((config, protocol, authority)) => {
                let changed = config.revision()? != self.config.revision()?;
                if authority != self.authority {
                    self.authority_epoch = self
                        .authority_epoch
                        .checked_add(1)
                        .filter(|epoch| *epoch <= i64::MAX as u64)
                        .context("authority epoch exhausted")?;
                    self.store.set_authority_epoch(self.authority_epoch)?;
                    self.authority = authority;
                    self.protocol = Arc::new(protocol);
                    self.permit = None;
                }
                if changed {
                    let was_loop = self.config.effective_answer_loop().is_some();
                    self.config = config;
                    if self.config.effective_answer_loop().is_some() {
                        self.answerloop_prune_needed = true;
                    } else if was_loop {
                        self.store
                            .retire_answerloop_runs(&self.config, "answerloop_disabled")?;
                    }
                    self.store.reschedule_all_reads(&self.config)?;
                    self.store.event("config_reloaded", None)?;
                }
                if self.reload_blocked {
                    self.store.event("config_reload_recovered", None)?;
                }
                self.reload_blocked = false;
            }
            Err(_) => {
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

    pub(in crate::runtime) fn discovery_allowed(&self, kind: LaneId) -> Result<bool> {
        Ok(!self.stopping()
            && self.config.mode(kind) != Mode::Off
            && self.store.discovery_next_at(
                &self.config,
                kind,
                &self.store.read_backoff(&Self::discovery_key(kind))?,
            )? <= self.deadline_now()
            && self
                .once
                .as_ref()
                .is_none_or(|plan| plan.lane(kind).discovery))
    }

    pub(in crate::runtime) fn discovered(&mut self, kind: LaneId) -> Result<()> {
        if let Some(plan) = self.once.as_mut() {
            plan.lane_mut(kind).discovery = false;
        }
        self.store.defer(
            kind,
            self.config
                .discovery_poll_seconds(kind, self.jitter(kind, "poll")),
        )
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
            || self
                .recovery
                .iter()
                .any(|recovery| !recovery.reads.is_empty())
    }
}

impl HostAccess {
    pub(in crate::runtime) fn discovery_key(kind: LaneId) -> ReadKey {
        HostContext::discovery_key(kind)
    }
    pub(in crate::runtime) fn any_handles(&self) -> bool {
        self.ctx.any_host_handles() || self.lanes.busy()
    }
    pub(in crate::runtime) async fn collect(&mut self) -> Result<()> {
        self.ctx.collect_identity()?;
        self.ctx.collect_effect()?;
        self.lanes
            .iter_mut()
            .try_for_each(|mut lane| lane.collect(&mut self.ctx))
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
        self.ctx.reconciliation_pass = Default::default();
        let result = self
            .lanes
            .iter_mut()
            .try_for_each(|mut lane| lane.advance(&mut self.ctx));
        self.ctx.reconciliation_pass = Default::default();
        result?;
        self.ctx.record_admission_observations(&self.lanes)?;
        self.arbitrate()
    }

    fn refresh_runtime_state(&mut self, once: bool) -> Result<()> {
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
        };
        let now_instant = Instant::now();
        match &mut self.ctx.last_runtime_state {
            Some((last_key, last_written)) if *last_key == key => {
                if now_instant.duration_since(*last_written) >= heartbeat_refresh {
                    self.ctx.store.heartbeat()?;
                    *last_written = now_instant;
                }
            }
            _ => {
                self.ctx.store.runtime_state_for_instance(
                    &self.ctx.config,
                    self.ctx.reload_blocked,
                    once,
                    Some(&self.ctx.authority_instance),
                )?;
                self.ctx.last_runtime_state = Some((key, now_instant));
                self.ctx.last_admission_observations = std::array::from_fn(|_| None);
            }
        }
        Ok(())
    }

    pub(in crate::runtime) async fn run_loop(&mut self, once: bool) -> Result<()> {
        self.last_runtime_state = None;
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
        if let Some(read) = self.identity.as_mut() {
            read.flight.abort(deadline).await;
        }
        record(self.collect_identity());
        if let Some(read) = self.identity.take() {
            let restrictions = read.flight.take_header_restrictions();
            if !restrictions.is_empty() {
                record(self.store.ingest_restrictions(&restrictions));
            }
            record(self.store.cancel_read(&read.flight.key));
        }
        self.permit = None;
        for mut lane in self.lanes.iter_mut() {
            record(lane.stop(&mut self.ctx, deadline).await);
        }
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
                            .read_backoff(&HostAccess::discovery_key(kind))?,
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
mod tests {
    use super::*;
    use crate::runtime::host::tests::{accept, fixture_with, identity_fixture, reply};

    fn challenge_response(epoch: u64, answered: bool) -> Response {
        Response {
            status: 200,
            body: json!({"epoch":epoch,"words":["burn"],"min_chars":4,"max_chars":100,
                "answered":answered}),
            retry_after_seconds: None,
            read_failure: None,
        }
    }

    #[tokio::test]
    async fn challenge_drafts_revalidate_while_blocked_without_discarding_reusable_work() {
        for lane in [LaneId::Answer, LaneId::Mine] {
            for scenario in [
                "capacity_unchanged",
                "capacity_changed",
                "accepted",
                "operation_floor",
            ] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut config = Config::default();
                config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
                config.capabilities.answer.timeouts.read_http_seconds = 7;
                config
                    .capabilities
                    .answer
                    .schedule
                    .observation_max_age_seconds = 40;
                config.capabilities.answer.mode = Mode::Off;
                config.capabilities.judge.mode = Mode::Off;
                config.capabilities.mine.mode = Mode::Off;
                match lane {
                    LaneId::Answer => {
                        config.capabilities.answer.mode = Mode::Active;
                        config
                            .capabilities
                            .answer
                            .participation
                            .max_unresolved_operations = 1.into();
                    }
                    LaneId::Mine => {
                        config.capabilities.mine.mode = Mode::Active;
                        config
                            .capabilities
                            .mine
                            .participation
                            .max_unresolved_operations = 1.into();
                        config.capabilities.mine.schedule.each_epoch = true;
                    }
                    LaneId::Judge => unreachable!(),
                }
                let (_temp, mut runtime, _stop) = fixture_with(config);
                identity_fixture(&mut runtime, &listener).await;
                runtime.ctx.store.defer(lane, 3600).unwrap();
                let original = parse_challenge(&challenge_response(8, false)).unwrap();
                let input = serde_json::to_value(runtime.challenge_input(lane, &original).unwrap())
                    .unwrap();
                let revision = runtime.ctx.config.lane_revision(lane).unwrap();
                let mut prior = runtime
                    .ctx
                    .store
                    .seed_operation_for_test(
                        lane,
                        if scenario == "accepted" {
                            "8:prior"
                        } else {
                            "7:prior"
                        },
                        "prepared",
                        &input,
                        runtime.ctx.store.control().unwrap(),
                        &revision,
                    )
                    .unwrap();
                prior.state = "dispatching".into();
                runtime
                    .ctx
                    .store
                    .seed_transition_for_test(&prior, "fixture_prior_dispatch")
                    .unwrap();
                prior.state = if scenario == "accepted" {
                    "confirmed"
                } else {
                    "unknown"
                }
                .into();
                prior.next_at = now() + 3600;
                if scenario == "accepted" {
                    prior.txid = Some("a".repeat(64));
                }
                runtime
                    .ctx
                    .store
                    .seed_transition_for_test(&prior, "fixture_prior_effect")
                    .unwrap();
                let mut draft = runtime
                    .ctx
                    .store
                    .seed_operation_for_test(
                        lane,
                        "8:draft",
                        "prepared",
                        &input,
                        runtime.ctx.store.control().unwrap(),
                        &revision,
                    )
                    .unwrap();
                draft.payload =
                    (lane == LaneId::Answer).then(|| json!({"answer":"burning answer"}));
                if scenario == "operation_floor" {
                    draft.next_at = now() + 3600;
                }
                runtime
                    .ctx
                    .store
                    .seed_transition_for_test(&draft, "fixture_unsent_draft")
                    .unwrap();
                assert!(
                    !runtime.admission_allowed(&draft).unwrap(),
                    "{lane:?}: {scenario}"
                );
                runtime.plan().unwrap();
                if scenario == "operation_floor" {
                    assert!(
                        !runtime.lanes.busy(),
                        "operation floors still prevent early refresh"
                    );
                } else {
                    assert!(
                        runtime.lanes.busy(),
                        "blocked admission cannot prevent revalidation"
                    );
                    let (stream, request) = accept(&listener).await;
                    assert!(request.contains("/challenge"), "{request}");
                    let changed = scenario != "capacity_unchanged";
                    let response = challenge_response(
                        if changed && lane == LaneId::Mine {
                            9
                        } else {
                            8
                        },
                        changed && lane == LaneId::Answer,
                    );
                    reply(stream, 200, None, response.body).await;
                    tokio::time::timeout(Duration::from_secs(5), async {
                        while runtime.lanes.busy() {
                            runtime.collect().await.unwrap();
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                }
                if scenario != "operation_floor" {
                    let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
                    let assessment = &status["lane_participation"][lane.as_str()]["assessment"];
                    assert_eq!(
                        assessment["valid_until"].as_i64().unwrap(),
                        assessment["observed_at"].as_i64().unwrap()
                            + runtime
                                .ctx
                                .config
                                .schedule(lane)
                                .observation_max_age_seconds as i64,
                    );
                }
                let retained = runtime.ctx.store.operation(draft.id).unwrap().unwrap();
                let retired = matches!(scenario, "capacity_changed" | "accepted");
                assert_eq!(
                    retained.state,
                    if retired { "discarded" } else { "prepared" }
                );
                assert_eq!(
                    runtime
                        .ctx
                        .store
                        .operation(prior.id)
                        .unwrap()
                        .unwrap()
                        .state,
                    prior.state
                );
                if !retired {
                    assert_eq!(
                        runtime.current_preparation(lane).unwrap().unwrap().id,
                        draft.id
                    );
                } else {
                    assert!(runtime.current_preparation(lane).unwrap().is_none());
                }
                assert!(
                    runtime.effect.is_none(),
                    "revalidation is not dispatch authority"
                );
                runtime.shutdown().await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn once_inventory_continuation_survives_runtime_and_journal_reopen() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Off;
        config.capabilities.judge.mode = Mode::ReadOnly;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        // Cross the former protocol offset ceiling using real page progress,
        // then require the reopened runtime to fetch the persisted tail.
        runtime.ctx.store.set_judge_inventory_offset(9_700).unwrap();
        let config = runtime.ctx.config.clone();
        let path = runtime.ctx.config_path.clone();
        let server = tokio::spawn(async move {
            for offset in [9_700, 9_800, 9_900, 10_000, 10_100] {
                let (stream, request) = accept(&listener).await;
                assert!(request.contains(&format!("offset={offset}")), "{request}");
                let rows = if offset == 10_100 {
                    vec![json!({"answer_txid":"f".repeat(64),"answer_epoch":8,
                        "answer":"tail candidate","words":["tail"]})]
                } else {
                    (1..=100)
                        .map(|id| {
                            json!({
                                "answer_txid":format!("{id:064x}"),"answer_epoch":8,
                                "answer":"burning candidate","words":["burn"]
                            })
                        })
                        .collect::<Vec<_>>()
                };
                reply(
                    stream,
                    200,
                    None,
                    json!({
                        "assignments":rows,"has_more":offset != 10_100,
                    }),
                )
                .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(10), runtime.run_loop(true))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runtime.ctx.store.judge_inventory_offset().unwrap(), 10_100);
        drop(runtime);
        let (_writer, store) = AccountLock::acquire(&config).unwrap();
        assert_eq!(store.judge_inventory_offset().unwrap(), 10_100);
        store.defer_until(LaneId::Judge, now() - 1).unwrap();
        let (_sender, stop) = watch::channel(false);
        let mut restarted = HostAccess::new(
            path,
            config.clone(),
            Arc::new(Protocol::new(&config).unwrap()),
            store,
            stop,
            true,
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(10), restarted.run_loop(true))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restarted.store.judge_inventory_offset().unwrap(), 0);
        let status = restarted.store.status(&config).unwrap();
        assert_eq!(
            status["work"]["judge"]["assessment"]["observed_opportunities"],
            1
        );
        assert_eq!(
            status["work"]["judge"]["assessment"]["completeness"],
            "bounded_partial"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn observation_age_uses_original_completion_and_not_transport_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.timeouts.read_http_seconds = 7;
        config
            .capabilities
            .answer
            .schedule
            .observation_max_age_seconds = 40;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let mut flight = runtime.begin_challenge(LaneId::Answer).unwrap().unwrap();
        let (stream, _) = accept(&listener).await;
        reply(stream, 200, None, challenge_response(8, false).body).await;
        tokio::time::timeout(Duration::from_secs(5), &mut flight.task)
            .await
            .unwrap()
            .unwrap();
        let result = flight.take().unwrap();
        runtime
            .finish_scoped_read(LaneId::Answer, &flight, result)
            .unwrap();
        let observation = runtime.read_observation(LaneId::Answer, &flight).unwrap();
        assert_eq!(
            observation.admit_before,
            flight.completed().unwrap() + Duration::from_secs(40)
        );
        assert_eq!(observation.admit_before_unix, flight.completed_at + 40);
        runtime.discovered(LaneId::Answer).unwrap();
        assert!(runtime.ctx.store.next_at(LaneId::Answer).unwrap() <= now() + 21);
        let mut expired = observation;
        expired.admit_before = Instant::now() - Duration::from_secs(1);
        assert!(
            !runtime
                .scoped_observation_current(LaneId::Answer, &expired)
                .unwrap()
        );
    }
}
