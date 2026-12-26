use super::*;

pub(in crate::runtime) struct IdentityRead {
    pub(in crate::runtime) flight: ReadFlight,
    pub(in crate::runtime) superseded: bool,
}
pub(in crate::runtime) struct IdentityPermit {
    authority_epoch: u64,
    control: Control,
    completed_at: Instant,
    pub(super) observed_at: i64,
}
#[cfg(test)]
impl IdentityPermit {
    pub(in crate::runtime) fn for_test(authority_epoch: u64, control: Control) -> Self {
        Self {
            authority_epoch,
            control,
            completed_at: Instant::now(),
            observed_at: now(),
        }
    }
}
pub(in crate::runtime) struct ReadyEffect {
    pub(super) op: Operation,
    pub(super) binding: OperationBinding,
    pub(super) observation: Observation,
    pub(super) due_at: i64,
    pub(super) intent: crate::protocol::EffectIntent,
}
struct PendingEffectResult {
    result: Result<HostedResponse>,
    producer_stopped: bool,
    restrictions_settled: bool,
    evidence_recorded: bool,
}

pub(in crate::runtime) struct EffectInFlight {
    op: Operation,
    dispatch_sequence: i64,
    pub(in crate::runtime) task: tokio::task::JoinHandle<()>,
    pub(in crate::runtime) completion: oneshot::Receiver<Result<HostedResponse>>,
    pub(in crate::runtime) header_restrictions: crate::protocol::HeaderRestrictionsSlot,
    account_gate: AccountAdmissionGuard,
    lane_gate: crate::store::LaneAdmissionGuard,
    activity_kind: crate::protocol::ActivityKind,
    activity_generation: u64,
    pending_result: Option<PendingEffectResult>,
}
impl EffectInFlight {
    pub(in crate::runtime) fn has_pending_settlement(&self) -> bool {
        self.pending_result.is_some()
    }
}
impl Drop for EffectInFlight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HostContext {
    pub(in crate::runtime) fn refresh_idle_identity(&mut self) -> Result<()> {
        if !self.identity_nonblocking
            || (!self.challenge_auth_denied && !self.store.identity_refresh_needed()?)
        {
            return Ok(());
        }
        for kind in LaneId::ALL {
            if self.active(kind)? {
                self.start_identity(kind)?;
                break;
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn permit_admit_before(&self) -> Result<Option<std::time::Instant>> {
        if self.reload_blocked {
            return Ok(None);
        }
        let Some(permit) = self.permit.as_ref() else {
            return Ok(None);
        };
        if permit.authority_epoch != self.authority_epoch {
            return Ok(None);
        }
        let control = self.store.control()?;
        if control != permit.control {
            return Ok(None);
        }
        let ttl = Duration::from_secs(self.config.identity.effective_permit_ttl_seconds());
        Ok(Some(permit.completed_at + ttl))
    }

    pub(in crate::runtime) fn permit_current(&self) -> Result<bool> {
        Ok(self
            .permit_admit_before()?
            .is_some_and(|admit_before| std::time::Instant::now() < admit_before))
    }

    pub(in crate::runtime) fn start_identity(&mut self, kind: LaneId) -> Result<()> {
        if !self.permit_current()? {
            self.permit = None;
        }
        if self.identity.is_none()
            && self.permit.is_none()
            && !self.stopping()
            && !self.reload_blocked
        {
            if self.defer_reads.is_some() {
                self.deferred_identity_lanes |= 1u8 << super::registry::lane_index(kind);
                return Ok(());
            }
            if self.controller && self.once.is_none() {
                let sample = self.planner.sample_clock();
                if sample.at_max_tick() {
                    return Ok(());
                }
                let floor = self
                    .store
                    .request_not_before(&self.config, Endpoint::Identity, None)?
                    .max(self.store.read_backoff(&ReadKey::Identity)?.next_at);
                let gates_ready_work = !self.identity_nonblocking;
                let demand = crate::runtime::read_adapter::build_identity_demand(
                    &sample,
                    kind,
                    floor,
                    gates_ready_work,
                );
                let pressure = self
                    .protocol
                    .class_pressure_state(Endpoint::Identity, sample.now_tick);
                let admission = crate::runtime::read_adapter::build_admission(
                    &sample, true, false, true, pressure, None,
                );
                if !matches!(
                    self.planner.admit(sample.now_tick, demand, admission),
                    crate::decision::read_demand::Plan::Dispatch
                        | crate::decision::read_demand::Plan::Probe
                ) {
                    self.record_deferred_transition(crate::protocol::ActivityKind::Identity);
                    return Ok(());
                }
            }
            self.identity = self
                .launch_read(kind, ReadKey::Identity, Endpoint::Identity, None, None)?
                .map(|flight| IdentityRead {
                    flight,
                    superseded: false,
                });
        }
        Ok(())
    }

    pub(in crate::runtime) fn collect_identity(&mut self) -> Result<()> {
        if !self.permit_current()? {
            self.permit = None;
        }
        let Some(read) = self.identity.as_mut() else {
            return Ok(());
        };
        let Some(result) = read.flight.take() else {
            return Ok(());
        };
        let read = self.identity.take().expect("ready identity handle");
        let class_settlement = result
            .as_ref()
            .ok()
            .and_then(|hosted| hosted.class_settlement.clone());
        let response = self.finish_read(&read.flight, result)?;
        if read.superseded || !self.observation_current(&read.flight)? || self.reload_blocked {
            return Ok(());
        }
        if let Some(response) = response {
            let outcome = classify_hosted_identity(&self.config, &response);
            if let Some(settlement) = class_settlement {
                settlement.record_validation(outcome == HostedIdentityOutcome::Verified);
            }
            self.record_identity_activity(read.flight.activity_generation, outcome);
            self.store.complete_identity_read(
                Some(response.status),
                crate::protocol::failure_category(&response),
                outcome,
                self.identity_policy(),
            )?;
            let completed_at = read.flight.completed()?;
            if outcome == HostedIdentityOutcome::Verified
                && completed_at.elapsed()
                    <= Duration::from_secs(self.config.identity.effective_permit_ttl_seconds())
            {
                self.challenge_auth_denied = false;
                self.permit = Some(IdentityPermit {
                    authority_epoch: self.authority_epoch,
                    control: read.flight.control,
                    completed_at,
                    observed_at: read.flight.completed_at,
                });
            }
        }
        Ok(())
    }
}

impl HostAccess {
    pub(in crate::runtime) fn arbitrate(&mut self) -> Result<()> {
        if self.ctx.effect.is_some() {
            for id in LaneId::ALL {
                if let Some(ready) = self.lanes.ready(id) {
                    let op_id = ready.op.id;
                    self.ctx
                        .record_wait_transition(id, op_id, "prepared_awaiting_dispatch_slot");
                }
            }
            return Ok(());
        }
        if !self.ctx.permit_current()? {
            for id in LaneId::ALL {
                if let Some(ready) = self.lanes.ready(id) {
                    let op_id = ready.op.id;
                    self.ctx
                        .record_wait_transition(id, op_id, "prepared_awaiting_identity_permit");
                }
            }
            if let Some(kind) = LaneId::ALL
                .into_iter()
                .find(|id| self.lanes.ready(*id).is_some())
            {
                self.ctx.start_identity(kind)?;
            }
            return Ok(());
        }
        let Some(account_gate) = self.ctx.gate()? else {
            return Ok(());
        };
        self.ctx.reload()?;
        if !self.ctx.permit_current()? {
            return Ok(());
        }
        self.ctx.arbitrate_lanes(&mut self.lanes, account_gate)
    }
}

impl HostContext {
    fn arbitrate_lanes(
        &mut self,
        lanes: &mut NativeLanes,
        account_gate: AccountAdmissionGuard,
    ) -> Result<()> {
        let mut gates = Vec::with_capacity(LaneId::COUNT);
        let mut candidates = Vec::with_capacity(LaneId::COUNT);
        let permit_admit_before = self.permit_admit_before()?;
        for id in LaneId::ALL {
            let Some(ready) = lanes.ready(id) else {
                continue;
            };
            let mut coordinator_exclusion = if !self.ready_current(ready)? {
                Some("ready_not_current")
            } else if permit_admit_before.is_none() {
                Some("coordinator_admission_closed")
            } else if self
                .store
                .request_not_before(&self.config, ready.intent.endpoint(), None)?
                > now()
            {
                Some("request_restricted")
            } else if !self.admission_allowed(&ready.op)? {
                Some("coordinator_admission_closed")
            } else {
                None
            };
            if coordinator_exclusion.is_none() {
                match crate::store::LaneAdmissionGuard::try_acquire(&self.config, id) {
                    Ok(gate) => gates.push(gate),
                    Err(error) if super::ports::gate_busy(&error) => {
                        coordinator_exclusion = Some("lane_gate_busy")
                    }
                    Err(error) => return Err(error),
                }
            }
            match coordinator_exclusion {
                Some("coordinator_admission_closed" | "lane_gate_busy") => {
                    self.record_wait_transition(id, ready.op.id, "prepared_awaiting_admission");
                }
                Some("request_restricted") => {
                    self.record_wait_transition(
                        id,
                        ready.op.id,
                        "prepared_awaiting_effect_restriction",
                    );
                }
                _ => {}
            }
            candidates.push(crate::store::EffectCandidate {
                coordinator_exclusion,
                operation: &ready.op,
                stamp: &ready.observation.stamp,
                observation_admit_before: ready.observation.admit_before,
                observation_admit_before_unix: ready.observation.admit_before_unix,
                identity_permit_admit_before: permit_admit_before
                    .unwrap_or_else(std::time::Instant::now),
                due_at: ready.due_at,
            });
        }
        let Some(selected) =
            self.store
                .select_ready_effect(&self.config, &account_gate, &gates, &candidates)?
        else {
            return Ok(());
        };
        let candidate = &candidates[selected];
        let selected_lane = candidate.operation.kind;
        self.clear_wait_transition(selected_lane);
        let ready = lanes
            .ready(selected_lane)
            .context("selected ready operation missing")?;
        let (_, prior_sequence) = self.store.database_identity()?;
        let next_sequence = prior_sequence
            .checked_add(1)
            .context("dispatch sequence exhausted")?;
        let meta = self.meta(
            Some(selected_lane),
            None,
            Some(&ready.op),
            Some(next_sequence as u64),
        )?;
        let deadline = EffectDeadline::seconds(self.config.timeouts(selected_lane).http_seconds)?;
        let header_restrictions = match self.store.header_restriction_ingest() {
            Some(ingest) => crate::protocol::HeaderRestrictionsSlot::with_header_ingest(ingest),
            None => crate::protocol::HeaderRestrictionsSlot::new(),
        };
        let cutoff = crate::protocol::EffectDispatchCutoff {
            observation_admit_before: Some(candidate.observation_admit_before),
            identity_permit_admit_before: Some(candidate.identity_permit_admit_before),
            stop: Some(self.stop.clone()),
        };
        let activity_kind = crate::protocol::ActivityKind::for_effect(selected_lane);
        let activity_generation = self.traffic_generation();
        let flight_activity = self.flight_activity(activity_kind);
        let prepared = match ready.intent.prepare_with_header_slot_cutoff_and_activity(
            &self.protocol,
            ready
                .op
                .payload
                .as_ref()
                .context("prepared payload missing")?,
            deadline,
            meta,
            header_restrictions.clone(),
            Some(cutoff),
            flight_activity,
        ) {
            Ok(prepared) => prepared,
            Err(_) => {
                self.store
                    .retire_unsent(&ready.binding, "submission_preflight_rejected")?;
                if let Some(plan) = self.once.as_mut() {
                    plan.lane_mut(selected_lane).effect = false;
                }
                return Ok(());
            }
        };
        if !self.permit_current()? {
            return Ok(());
        }
        let Some(committed) = self.store.admit_effect_dispatch(
            &self.config,
            &account_gate,
            &gates,
            &candidates,
            selected,
        )?
        else {
            return Ok(());
        };
        self.record_activity_for_gen(
            activity_generation,
            activity_kind,
            crate::net::traffic::Counter::Logical,
            1,
        );
        let dispatch_sequence = committed.sequence();
        anyhow::ensure!(
            dispatch_sequence == next_sequence,
            "dispatch sequence changed during guarded handoff"
        );
        drop(candidates);
        let mut ready = lanes
            .take_ready(selected_lane)
            .expect("admitted ready operation");
        ready.op.state = "dispatching".into();
        let gate_index = gates
            .iter()
            .position(|gate| gate.lane_id() == selected_lane)
            .context("selected lane gate missing")?;
        let lane_gate = gates.remove(gate_index);
        drop(gates);
        self.permit = None;
        if let Some(plan) = self.once.as_mut() {
            plan.lane_mut(selected_lane).effect = false;
        }
        self.store.continuity()?;
        let (sender, completion) = oneshot::channel();
        let wake = Arc::clone(&self.wake);
        let task = tokio::spawn(async move {
            let result = prepared.dispatch(committed).await;
            let _ = sender.send(result);
            wake.notify_one();
        });
        self.effect = Some(EffectInFlight {
            op: ready.op,
            dispatch_sequence,
            task,
            completion,
            header_restrictions,
            account_gate,
            lane_gate,
            activity_kind,
            activity_generation,
            pending_result: None,
        });
        Ok(())
    }

    pub(in crate::runtime) fn collect_effect(&mut self) -> Result<()> {
        let Some(effect) = self.effect.as_mut() else {
            return Ok(());
        };
        if effect.pending_result.is_none() {
            let result = match effect.completion.try_recv() {
                Ok(result) => result,
                Err(oneshot::error::TryRecvError::Empty) => return Ok(()),
                Err(oneshot::error::TryRecvError::Closed) => {
                    Err(anyhow::anyhow!("effect task ended"))
                }
            };
            effect.pending_result = Some(PendingEffectResult {
                result,
                producer_stopped: true,
                restrictions_settled: false,
                evidence_recorded: false,
            });
        }
        self.try_settle_pending_effect()
    }

    fn try_settle_pending_effect(&mut self) -> Result<()> {
        let Some(mut effect) = self.effect.take() else {
            return Ok(());
        };
        let Some(pending) = effect.pending_result.as_mut() else {
            self.effect = Some(effect);
            return Ok(());
        };
        let error_category = pending
            .result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<crate::protocol::ReadFailure>())
            .map(|failure| failure.as_str());
        let mut deferred_error: Option<anyhow::Error> = None;

        if !pending.restrictions_settled {
            let settle_res = match &pending.result {
                Ok(hosted) => {
                    let restrictions = hosted.restrictions();
                    self.settle_assembled_header_restrictions_recoverable(
                        &effect.header_restrictions,
                        &restrictions,
                    )
                }
                Err(_) => self.drain_and_settle_header_restrictions_recoverable(
                    &effect.header_restrictions,
                    pending.producer_stopped,
                ),
            };
            match settle_res {
                Ok(()) => pending.restrictions_settled = true,
                Err(error) if is_transient_sqlite_error(&error) => {
                    // Retain the received response, header evidence, and admission guards
                    // across transient SQLite write contention without poisoning the fence.
                    self.effect = Some(effect);
                    return Ok(());
                }
                Err(error) => {
                    if pending.result.is_ok() {
                        // Never discard a received authoritative response into `unknown` on
                        // unrecoverable bookkeeping failure; leave `dispatching` fail-closed.
                        return Err(error);
                    }
                    deferred_error = Some(error);
                    pending.restrictions_settled = true;
                }
            }
        }

        let identity_mismatch = matches!(
            &pending.result,
            Ok(hosted)
                if hosted.context.meta.dispatch_sequence != Some(effect.dispatch_sequence as u64)
        );
        if identity_mismatch {
            deferred_error.get_or_insert_with(|| {
                anyhow::anyhow!("effect response dispatch identity mismatch")
            });
        }
        let usable_response = match &pending.result {
            Ok(hosted) if !identity_mismatch => Some(&hosted.response),
            _ => None,
        };

        if !pending.evidence_recorded {
            let mut evidence =
                response_evidence(effect.op.kind, ResponseSource::Submit, usable_response);
            if let Some(category) = error_category {
                evidence.error_category = Some(category.to_owned());
            }
            let evidence_val = serde_json::to_value(evidence)?;
            let candidates_val = usable_response
                .map(crate::protocol::response_candidates)
                .map(serde_json::to_value)
                .transpose()?
                .unwrap_or(Value::Null);
            match self.store.record_submission_evidence(
                effect.op.id,
                &evidence_val,
                &candidates_val,
            ) {
                Ok(()) => pending.evidence_recorded = true,
                Err(error) if is_transient_sqlite_error(&error) => {
                    self.effect = Some(effect);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }

        let current_op = match self.store.operation(effect.op.id) {
            Ok(op) => op,
            Err(error) if is_transient_sqlite_error(&error) => {
                self.effect = Some(effect);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if let Some(mut current) = current_op
            && current.state == "dispatching"
            && current.binding_revision == effect.op.binding_revision
        {
            if let Some(response) = usable_response {
                let prev_state = current.state.clone();
                let prev_binding_revision = current.binding_revision;
                let outcome = classify_source(current.kind, response, ResponseSource::Submit);
                let semantic_usable = !matches!(outcome, Outcome::Unknown { .. });
                let outcome_res = self.outcome(
                    &mut current,
                    outcome,
                    true,
                    response.retry_after_seconds,
                    Some((&effect.account_gate, &effect.lane_gate)),
                );
                if let Err(error) = outcome_res {
                    if is_transient_sqlite_error(&error) {
                        self.effect = Some(effect);
                        return Ok(());
                    }
                    return Err(error);
                }
                if let Ok(hosted) = &mut pending.result
                    && let Some(settlement) = hosted.class_settlement.take()
                {
                    settlement.record_validation(semantic_usable);
                }
                if semantic_usable {
                    self.record_activity_for_gen(
                        effect.activity_generation,
                        effect.activity_kind,
                        crate::net::traffic::Counter::Usable,
                        1,
                    );
                    if current.state != prev_state
                        || current.binding_revision != prev_binding_revision
                    {
                        self.record_activity_for_gen(
                            effect.activity_generation,
                            effect.activity_kind,
                            crate::net::traffic::Counter::Changed,
                            1,
                        );
                    }
                }
            } else {
                current.state = "unknown".into();
                current.next_at = not_before(self.retry_delay(current.kind, None));
                let binding = match self.store.operation_binding(&current) {
                    Ok(b) => b,
                    Err(error) if is_transient_sqlite_error(&error) => {
                        self.effect = Some(effect);
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                if let Err(error) = self.store.complete_effect(
                    &effect.account_gate,
                    &effect.lane_gate,
                    &binding,
                    &current,
                    "dispatch_outcome_unknown",
                ) {
                    if is_transient_sqlite_error(&error) {
                        self.effect = Some(effect);
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
        drop(effect);
        if let Some(error) = deferred_error {
            return Err(error);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::runtime) fn finish_effect(
        &mut self,
        effect: EffectInFlight,
        result: Result<HostedResponse>,
    ) -> Result<()> {
        let producer_stopped = effect.task.is_finished();
        self.finish_effect_with_stop(effect, result, producer_stopped)
    }

    pub(in crate::runtime) fn finish_effect_with_stop(
        &mut self,
        mut effect: EffectInFlight,
        result: Result<HostedResponse>,
        producer_stopped: bool,
    ) -> Result<()> {
        effect.pending_result = Some(PendingEffectResult {
            result,
            producer_stopped,
            restrictions_settled: false,
            evidence_recorded: false,
        });
        let prior = self.effect.replace(effect);
        let res = self.try_settle_pending_effect();
        if self.effect.is_none() {
            self.effect = prior;
        }
        res
    }

    pub(in crate::runtime) fn outcome(
        &mut self,
        op: &mut Operation,
        outcome: Outcome,
        submitted: bool,
        retry_after: Option<u64>,
        gates: Option<(&AccountAdmissionGuard, &crate::store::LaneAdmissionGuard)>,
    ) -> Result<()> {
        let event = match outcome {
            Outcome::Queued { job_id } => {
                if !submitted && op.job_id.as_ref().is_some_and(|known| known != &job_id) {
                    op.next_at = not_before(self.retry_delay(op.kind, None));
                    op.state = "unknown".into();
                    "job_binding_mismatch"
                } else {
                    op.next_at = self.queued_job_next_at(op, submitted)?;
                    op.job_id = Some(job_id);
                    op.state = "queued".into();
                    "submission_queued"
                }
            }
            Outcome::Included { txid } => {
                op.txid = Some(txid);
                op.state = "included_pending".into();
                op.next_at = 0;
                "transaction_included_unconfirmed"
            }
            Outcome::Rejected { .. } => {
                op.state = "rejected".into();
                "submission_rejected"
            }

            Outcome::ProcessedRejected { code, next_nonce } => {
                op.state = if !submitted && op.job_id.is_some() && next_nonce.is_some() {
                    if code == "stale_seed" {
                        "stale"
                    } else {
                        "rejected"
                    }
                } else {
                    op.next_at = not_before(self.retry_delay(op.kind, None));
                    "unknown"
                }
                .into();
                "processed_submission_rejected"
            }
            Outcome::Retry { after_seconds } => {
                if submitted {
                    op.state = "retry".into();
                }
                let fallback = retry_after.is_none().then_some(after_seconds);
                op.next_at = not_before(self.retry_delay(op.kind, fallback))
                    .max(self.store.operation_poll_timing(op.id)?.1);
                "submission_backoff"
            }
            Outcome::Expired => {
                if !submitted && op.job_id.is_some() && op.txid.is_none() {
                    op.job_id = None;
                    op.state = "retry".into();
                    op.next_at = not_before(self.retry_delay(op.kind, None));
                    "queued_job_expired"
                } else {
                    op.state = "unknown".into();
                    op.next_at = not_before(self.retry_delay(op.kind, None));
                    "unbound_job_expiry"
                }
            }
            Outcome::Unknown { .. } => {
                op.state = "unknown".into();
                op.next_at = not_before(self.retry_delay(op.kind, None));
                if submitted {
                    "dispatch_outcome_unknown"
                } else {
                    "bound_job_poll_outcome_unknown"
                }
            }
            Outcome::Completed => {
                op.state = "completed".into();
                "mine_completed"
            }
        };
        let binding = self.store.operation_binding(op)?;
        match gates {
            Some((account, lane)) => self
                .store
                .complete_effect(account, lane, &binding, op, event),
            None => self.store.complete_reconciliation(&binding, op, event),
        }
    }
}
