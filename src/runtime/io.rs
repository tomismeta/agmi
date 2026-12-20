use super::*;
use crate::protocol::{BOUND_JOB_EXPIRY_CONFLICT, ReadFailure};
use crate::store::{LaneObservation, LaneObservationStamp, ReconciliationReadCompletion};

pub(in crate::runtime) struct ReadFlight {
    pub(in crate::runtime) key: ReadKey,
    pub(in crate::runtime) control: Control,
    pub(in crate::runtime) authority_epoch: u64,
    pub(in crate::runtime) lane_stamp: Option<AdmissionStampSnapshot>,
    pub(in crate::runtime) sequence: u64,
    pub(in crate::runtime) started_at: i64,
    pub(in crate::runtime) completed_at: i64,
    finished: Option<Instant>,
    cancelled: bool,
    pub(in crate::runtime) task: tokio::task::JoinHandle<()>,
    pub(in crate::runtime) completion: oneshot::Receiver<(Instant, Result<HostedResponse>)>,
    header_restrictions: crate::protocol::HeaderRestrictionsSlot,
    pub(in crate::runtime) activity_kind: crate::protocol::ActivityKind,
    pub(in crate::runtime) activity_generation: u64,
}
impl Drop for ReadFlight {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl ReadFlight {
    pub(in crate::runtime) fn take(&mut self) -> Option<Result<HostedResponse>> {
        match self.completion.try_recv() {
            Ok((finished, result)) => {
                self.finished = Some(finished);
                if let Ok(hosted) = &result {
                    self.started_at = hosted.context.started_at;
                    self.completed_at = hosted.completed_at;
                }
                Some(result)
            }
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) if self.cancelled => None,
            Err(oneshot::error::TryRecvError::Closed) => {
                Some(Err(anyhow::anyhow!("read task ended")))
            }
        }
    }
    pub(in crate::runtime) fn completed(&self) -> Result<Instant> {
        self.finished.context("read completion timestamp missing")
    }
    pub(in crate::runtime) async fn abort(&mut self, deadline: tokio::time::Instant) {
        self.cancelled = true;
        self.task.abort();
        let _ = tokio::time::timeout_at(deadline, &mut self.task).await;
    }
    pub(in crate::runtime) fn take_header_restrictions_evidence(
        &self,
    ) -> Vec<crate::protocol::RestrictionEvidence> {
        self.header_restrictions.take_evidence()
    }
    pub(in crate::runtime) fn acknowledge_header_fence(&self) {
        self.header_restrictions.acknowledge_fence();
    }
    #[cfg(test)]
    pub(in crate::runtime) async fn wait_header_restrictions(&self) {
        self.header_restrictions.wait_recorded().await;
    }
}

#[derive(Clone)]
pub(in crate::runtime) struct PhysicalChallengeOutcome {
    pub completed_instant: Instant,
    pub started_at: i64,
    pub completed_at: i64,
    pub response: std::result::Result<Response, String>,
    pub class_settlement: Option<std::sync::Arc<crate::net::origins::ClassSettlement>>,
}

#[derive(Clone)]
pub(in crate::runtime) struct OrdinaryIdleHint {
    pub flight_id: u64,
    pub shared_phase_locked: bool,
    pub extension_seconds: u64,
    pub started_at: i64,
    pub completed_at: i64,
    pub evidence_until: i64,
    pub source_epoch: Option<u64>,
    pub source_fingerprint: Option<String>,
    pub source_sequence: u64,
    pub observation_stamp: AdmissionStampSnapshot,
    pub elective_eligible: bool,
    pub participation_limit_at: Option<i64>,
}

pub(in crate::runtime) struct ChallengeClaim {
    pub flight_id: u64,
    pub key: ReadKey,
    pub control: Control,
    pub authority_epoch: u64,
    pub lane_stamp: AdmissionStampSnapshot,
    pub sequence: u64,
    pub shared_phase_locked: bool,
    pub shared_retry_phase: bool,
    pub activity_generation: u64,
}

pub(in crate::runtime) enum ChallengeReadSlot<T> {
    Targeted { claim: ChallengeClaim, target: T },
    Ordinary(ChallengeClaim),
}

impl<T> ChallengeReadSlot<T> {
    #[cfg(test)]
    pub(in crate::runtime) fn sequence(&self) -> u64 {
        match self {
            Self::Targeted { claim, .. } | Self::Ordinary(claim) => claim.sequence,
        }
    }
}

pub(in crate::runtime) fn challenge_participation_assessment(
    lane: LaneId,
    completed_at: i64,
    valid_until: i64,
    answered: bool,
) -> Value {
    if lane == LaneId::Answer {
        json!({
            "source":"validated_challenge","observed_at":completed_at,
            "valid_until":valid_until,"completeness":"single_challenge",
            "observed_opportunities":1,
            "locally_eligible":!answered,
            "exclusion_reason":if answered { Some("already_answered") } else { None },
            "assessment_creates_model_work":false,"outcome":"unobserved"
        })
    } else {
        json!({
            "source":"validated_challenge","observed_at":completed_at,
            "valid_until":valid_until,"completeness":"single_challenge",
            "assessment_creates_model_work":false,"outcome":"unobserved"
        })
    }
}

pub(in crate::runtime) struct PhysicalChallengeFlight {
    pub id: u64,
    pub authority_epoch: u64,
    pub started_at: i64,
    pub subscribers: Vec<LaneId>,
    pub task: tokio::task::JoinHandle<()>,
    pub completion: oneshot::Receiver<(Instant, Result<HostedResponse>)>,
    pub header_restrictions: crate::protocol::HeaderRestrictionsSlot,
    pub restrictions_settled: bool,
    pub settled: Option<PhysicalChallengeOutcome>,
    pub cancelled: bool,
}

impl Drop for PhysicalChallengeFlight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(in crate::runtime) struct RecoveryRead {
    op: Operation,
    flight: ReadFlight,
}
#[derive(Default)]
pub(in crate::runtime) struct Recovery {
    pub(in crate::runtime) reads: Vec<RecoveryRead>,
}
impl Recovery {
    #[cfg(test)]
    pub(in crate::runtime) fn first_sequence(&self) -> Option<u64> {
        self.reads.first().map(|r| r.flight.sequence)
    }
    pub(in crate::runtime) fn collect(&mut self, runtime: &mut HostContext) -> Result<()> {
        let mut index = 0;
        while index < self.reads.len() {
            let Some(result) = self.reads[index].flight.take() else {
                index += 1;
                continue;
            };
            let mut read = self.reads.swap_remove(index);
            let class_settlement = result
                .as_ref()
                .ok()
                .and_then(|hosted| hosted.class_settlement.clone());
            let response = runtime.finish_read(&read.flight, result)?;
            let flight_stamp = (read.flight.authority_epoch, read.flight.sequence);
            // Safety floors are retained even when finish_read discards an obsolete response.
            if !runtime.store.read_current(&read.flight.key)? {
                runtime.historical_receipts.finish_non_open(
                    read.op.id,
                    read.op.binding_revision,
                    read.flight.sequence,
                );
                continue;
            }
            if let Some(response) = response {
                let usable = runtime.recovery_response_with_activity(
                    &mut read.op,
                    &read.flight.key,
                    &response,
                    read.flight.activity_kind,
                    read.flight.activity_generation,
                    Some(flight_stamp),
                )?;
                if usable && let Some(settlement) = class_settlement {
                    settlement.mark_valid();
                }
            } else {
                runtime.historical_receipts.finish_non_open(
                    read.op.id,
                    read.op.binding_revision,
                    read.flight.sequence,
                );
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn plan(
        &mut self,
        runtime: &mut HostContext,
        kind: LaneId,
        global_recovery_budget: usize,
    ) -> Result<usize> {
        if runtime.stopping() || self.reads.len() >= 2 || global_recovery_budget == 0 {
            return Ok(0);
        }
        let claimed_before = self.reads.len();
        // Run-once owns its entry selection. Later fresh bindings must not
        // displace that finite plan when the live priority order changes.
        let operations = if let Some(plan) = runtime.once.as_ref() {
            plan.lane(kind)
                .recovery
                .iter()
                .filter_map(|id| {
                    runtime
                        .store
                        .operation(*id)
                        .map(|op| op.map(|op| (op, None)))
                        .transpose()
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            let blocked_mask = runtime.protocol.blocked_classes_mask();
            let pressure_gen = runtime.protocol.pressure_generation();
            let group = crate::runtime::read_adapter::lane_group(kind);
            let mut sel_meta = crate::store::ReconciliationSelectionMeta::default();
            let planned = {
                let eph =
                    runtime
                        .planner
                        .ephemeral_traversal_mut(group, blocked_mask, pressure_gen);
                runtime.store.reconciliation_plan_filtered_with_history(
                    &runtime.config,
                    kind,
                    &mut runtime.reconciliation_pass,
                    blocked_mask,
                    Some(eph),
                    Some(&runtime.historical_receipts),
                    Some(&mut sel_meta),
                )?
            };
            for (op_id, due_at) in sel_meta.delayed_historical {
                runtime
                    .historical_receipts
                    .set_verified_due_at(op_id, Some(due_at));
            }
            if !sel_meta.promoted_ops.is_empty() {
                for op_id in sel_meta.promoted_ops {
                    runtime.historical_receipts.invalidate_operation(op_id);
                }
                runtime
                    .planner
                    .ephemeral_traversal_mut(group, blocked_mask, pressure_gen)
                    .reset();
                runtime.wake.notify_one();
            }
            planned
                .into_iter()
                .map(|(op, service)| (op, Some(service)))
                .collect()
        };
        let sample = runtime.planner.sample_clock();
        if sample.at_max_tick() {
            return Ok(0);
        }
        for (op, service) in operations {
            if runtime.stopping()
                || self.reads.len() >= 2
                || self.reads.len().saturating_sub(claimed_before) >= global_recovery_budget
            {
                break;
            }
            if op.next_at > runtime.deadline_now() {
                continue;
            }
            let Some(key) = Store::operation_read_key(&op) else {
                continue;
            };
            if let Some(plan) = runtime.once.as_ref() {
                let lane = plan.lane(kind);
                if lane.reads.len() >= 2
                    || !lane.recovery.contains(&op.id)
                    || lane.reads.contains(&key)
                {
                    continue;
                }
            }
            let (endpoint, resource) = if let Some(txid) = op.txid.as_deref() {
                (Endpoint::Receipt, txid)
            } else if let Some(job) = op.job_id.as_deref() {
                (Endpoint::Job, job)
            } else {
                continue;
            };
            let flight = if let Some(service) = service {
                let activity_kind = match (endpoint, service) {
                    (
                        Endpoint::Job,
                        crate::store::ReconciliationService::Fair
                        | crate::store::ReconciliationService::Missing,
                    ) => crate::protocol::ActivityKind::JobHistorical,
                    (Endpoint::Job, _) => crate::protocol::ActivityKind::JobCurrent,
                    (
                        Endpoint::Receipt,
                        crate::store::ReconciliationService::Fair
                        | crate::store::ReconciliationService::Missing,
                    ) => crate::protocol::ActivityKind::ReceiptHistorical,
                    (Endpoint::Receipt, _) => crate::protocol::ActivityKind::ReceiptCurrent,
                    _ => HostContext::infer_activity_kind(kind, &key, endpoint, None),
                };
                // Pure read-demand admission before lease & SQLite claim.
                let demand = crate::runtime::read_adapter::build_recovery_demand(
                    &sample,
                    kind,
                    endpoint,
                    op.next_at,
                    op.next_at,
                    service == crate::store::ReconciliationService::Recent,
                );
                let pressure = runtime
                    .protocol
                    .class_pressure_state(endpoint, sample.now_tick);
                let admission = crate::runtime::read_adapter::build_admission(
                    &sample,
                    !runtime.stopping() && !runtime.reload_blocked,
                    false,
                    self.reads.len() < 2,
                    pressure,
                    None,
                );
                match runtime.planner.admit(sample.now_tick, demand, admission) {
                    crate::decision::read_demand::Plan::Dispatch
                    | crate::decision::read_demand::Plan::Probe => {}
                    crate::decision::read_demand::Plan::DeferUntil(_)
                    | crate::decision::read_demand::Plan::Join => {
                        runtime.record_activity(
                            activity_kind,
                            crate::net::traffic::Counter::Deferred,
                            1,
                        );
                        continue;
                    }
                }
                // H4: Synchronously reserve route/breaker lease BEFORE SQLite claim.
                let Some(lease) = runtime.protocol.reserve_read_lease(endpoint) else {
                    runtime.record_activity(
                        activity_kind,
                        crate::net::traffic::Counter::Deferred,
                        1,
                    );
                    continue;
                };
                let meta = runtime.meta(Some(kind), Some(&key), None, None)?;
                let sequence = runtime.sequence;
                let mut witness_promoted = false;
                if !runtime.store.reconciliation_read_claimed_with_history(
                    &runtime.config,
                    kind,
                    &key,
                    service,
                    (runtime.authority_epoch, sequence),
                    Some(&runtime.historical_receipts),
                    &mut runtime.reconciliation_pass,
                    Some(&mut witness_promoted),
                )? {
                    drop(lease);
                    continue;
                }
                if witness_promoted {
                    runtime.historical_receipts.invalidate_operation(op.id);
                    let blocked_mask = runtime.protocol.blocked_classes_mask();
                    let pressure_gen = runtime.protocol.pressure_generation();
                    let group = crate::runtime::read_adapter::lane_group(kind);
                    runtime
                        .planner
                        .ephemeral_traversal_mut(group, blocked_mask, pressure_gen)
                        .reset();
                    runtime.wake.notify_one();
                } else {
                    runtime.historical_receipts.record_in_flight_start(
                        op.id,
                        op.binding_revision,
                        sequence,
                        true,
                    );
                }
                // Advance ephemeral partial-class cursor past a claimed fair/missing op.
                let blocked_mask = runtime.protocol.blocked_classes_mask();
                let pressure_gen = runtime.protocol.pressure_generation();
                let group = crate::runtime::read_adapter::lane_group(kind);
                let eph =
                    runtime
                        .planner
                        .ephemeral_traversal_mut(group, blocked_mask, pressure_gen);
                match service {
                    crate::store::ReconciliationService::Recent
                        if eph.recent_continuation_cursor == op.id.saturating_add(1) =>
                    {
                        eph.recent_continuation_cursor = op.id;
                    }
                    crate::store::ReconciliationService::Fair
                        if eph.fair_continuation_cursor == op.id.saturating_add(1) =>
                    {
                        eph.fair_continuation_cursor = op.id;
                    }
                    crate::store::ReconciliationService::Missing
                        if eph.missing_continuation_cursor == op.id.saturating_add(1) =>
                    {
                        eph.missing_continuation_cursor = op.id;
                    }
                    _ => {}
                }
                Some(runtime.launch_reserved_read(
                    kind,
                    key.clone(),
                    endpoint,
                    Some(resource),
                    None,
                    (meta, sequence),
                    activity_kind,
                    Some(lease),
                )?)
            } else {
                runtime.launch_read(kind, key.clone(), endpoint, Some(resource), None)?
            };
            if let Some(flight) = flight {
                if let Some(plan) = runtime.once.as_mut() {
                    plan.lane_mut(kind).reads.push(key);
                }
                self.reads.push(RecoveryRead { op, flight });
            }
        }
        Ok(self.reads.len().saturating_sub(claimed_before))
    }

    pub(in crate::runtime) async fn cancel(
        &mut self,
        runtime: &mut HostContext,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut first_error: Option<anyhow::Error> = None;
        for read in &mut self.reads {
            read.flight.abort(deadline).await;
        }
        if let Err(error) = self.collect(runtime) {
            first_error = Some(error);
        }
        for read in self.reads.drain(..) {
            runtime.historical_receipts.finish_non_open(
                read.op.id,
                read.op.binding_revision,
                read.flight.sequence,
            );
            if let Err(error) = runtime.cancel_read_flight(&read.flight)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl HostContext {
    pub(in crate::runtime) fn meta(
        &mut self,
        kind: Option<LaneId>,
        key: Option<&ReadKey>,
        operation: Option<&Operation>,
        dispatch: Option<u64>,
    ) -> Result<RequestMeta> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("request sequence exhausted")?;
        let (database_id, _) = self.store.database_identity()?;
        let (operation_id, binding_revision) = match key {
            Some(ReadKey::Operation {
                operation_id,
                binding_revision,
                ..
            }) => (
                Some(operation_id.to_string()),
                Some(*binding_revision as u64),
            ),
            _ => (
                operation.map(|op| op.id.to_string()),
                operation.map(|op| op.binding_revision as u64),
            ),
        };
        let read_key = key
            .map(|key| self.store.read_key_projection(key))
            .transpose()?
            .map(|value| serde_json::to_string(&value))
            .transpose()?;
        Ok(RequestMeta {
            request_id: format!(
                "{}:{}:{}",
                self.authority_instance, self.authority_epoch, self.sequence
            ),
            database_id,
            authority_epoch: self.authority_epoch,
            owner: kind,
            operation_id,
            binding_revision,
            dispatch_sequence: dispatch,
            read_key,
        })
    }

    pub(in crate::runtime) fn launch_read(
        &mut self,
        kind: LaneId,
        key: ReadKey,
        endpoint: Endpoint,
        resource: Option<&str>,
        offset: Option<u64>,
    ) -> Result<Option<ReadFlight>> {
        let activity_kind = Self::infer_activity_kind(kind, &key, endpoint, offset);
        self.launch_read_with_activity(kind, key, endpoint, resource, offset, activity_kind)
    }

    pub(in crate::runtime) fn launch_read_with_activity(
        &mut self,
        kind: LaneId,
        key: ReadKey,
        endpoint: Endpoint,
        resource: Option<&str>,
        offset: Option<u64>,
        activity_kind: crate::protocol::ActivityKind,
    ) -> Result<Option<ReadFlight>> {
        let cutoff = self.deadline_now();
        if self.stopping()
            || self
                .store
                .request_not_before(&self.config, endpoint, resource)?
                > cutoff
            || self.store.read_backoff(&key)?.next_at > cutoff
        {
            return Ok(None);
        }
        // H4: Reserve synchronous route/breaker lease BEFORE any SQLite claim.
        let Some(lease) = self.protocol.reserve_read_lease(endpoint) else {
            self.record_activity(activity_kind, crate::net::traffic::Counter::Deferred, 1);
            return Ok(None);
        };
        let meta = self.meta(Some(kind), Some(&key), None, None)?;
        let sequence = self.sequence;
        let started = if !self.controller && matches!(key, ReadKey::Operation { .. }) {
            self.store.manual_recovery_read_started(
                &self.config,
                kind,
                &key,
                (self.authority_epoch, sequence),
            )?
        } else if matches!(key, ReadKey::Operation { .. }) {
            self.store.reconciliation_read_started(
                &self.config,
                kind,
                &key,
                self.authority_epoch,
                sequence,
                &mut self.reconciliation_pass,
            )?
        } else {
            self.store.read_started(&key)?
        };
        if !started {
            drop(lease);
            return Ok(None);
        }
        if let ReadKey::Operation { operation_id, .. } = &key {
            // Manual recovery and `once` batch touches clear any runtime elective witness.
            self.historical_receipts.invalidate_operation(*operation_id);
        }
        self.launch_reserved_read(
            kind,
            key,
            endpoint,
            resource,
            offset,
            (meta, sequence),
            activity_kind,
            Some(lease),
        )
        .map(Some)
    }

    fn infer_activity_kind(
        _kind: LaneId,
        key: &ReadKey,
        endpoint: Endpoint,
        offset: Option<u64>,
    ) -> crate::protocol::ActivityKind {
        use crate::protocol::ActivityKind;
        match (endpoint, key) {
            (Endpoint::Identity, _) | (_, ReadKey::Identity) => ActivityKind::Identity,
            (Endpoint::Challenge, ReadKey::Discovery { .. }) => ActivityKind::ChallengeDiscovery,
            (Endpoint::Challenge, _) => ActivityKind::ChallengeTarget,
            (Endpoint::Assignments, _) => {
                if offset.unwrap_or(0) == 0 {
                    ActivityKind::InventoryHead
                } else {
                    ActivityKind::InventoryPage
                }
            }
            (Endpoint::ExplorerTx, _) => ActivityKind::Hydration,
            (Endpoint::Job, _) => ActivityKind::JobCurrent,
            (Endpoint::Receipt, _) => ActivityKind::ReceiptCurrent,
            (Endpoint::Answer, _) => ActivityKind::AnswerEffect,
            (Endpoint::Grade, _) => ActivityKind::GradeEffect,
            (Endpoint::Mine, _) => ActivityKind::MineEffect,
            _ => ActivityKind::Identity,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_reserved_read(
        &mut self,
        kind: LaneId,
        key: ReadKey,
        endpoint: Endpoint,
        resource: Option<&str>,
        offset: Option<u64>,
        (meta, sequence): (RequestMeta, u64),
        activity_kind: crate::protocol::ActivityKind,
        lease: Option<crate::net::origins::RouteLease>,
    ) -> Result<ReadFlight> {
        let deadline = ReadDeadline::seconds(if key == ReadKey::Identity {
            self.config.identity.read_http_seconds
        } else {
            self.config.timeouts(kind).read_http_seconds
        })?;
        let protocol = Arc::clone(&self.protocol);
        let resource = resource.map(str::to_owned);
        let wake = Arc::clone(&self.wake);
        let (sender, completion) = oneshot::channel();
        let control = self.store.control()?;
        let lane_stamp = if key == ReadKey::Identity || matches!(key, ReadKey::Operation { .. }) {
            None
        } else {
            Some(self.admission_stamp(kind)?)
        };
        self.heartbeat()?;
        let activity_generation = self.traffic_generation();
        self.record_activity_for_gen(
            activity_generation,
            activity_kind,
            crate::net::traffic::Counter::Logical,
            1,
        );
        let flight_activity = self.flight_activity(activity_kind);
        // F3: Capture retry-admission token synchronously after the SQLite admission check
        // and BEFORE handing off to the spawned async task.
        let fence_token = protocol.capture_fence_token();
        let header_restrictions = crate::protocol::HeaderRestrictionsSlot::new();
        let header_slot = header_restrictions.clone();
        let task = tokio::spawn(async move {
            let result = match (offset, lease) {
                (Some(offset), Some(lease)) => {
                    protocol
                        .assignment_page_with_lease(
                            offset,
                            100,
                            deadline,
                            meta,
                            header_slot,
                            fence_token,
                            flight_activity,
                            lease,
                        )
                        .await
                }
                (Some(offset), None) => {
                    protocol
                        .assignment_page_with_header_slot_token_and_activity(
                            offset,
                            100,
                            deadline,
                            meta,
                            header_slot,
                            fence_token,
                            flight_activity,
                        )
                        .await
                }
                (None, Some(lease)) => {
                    protocol
                        .get_with_lease(
                            endpoint,
                            resource.as_deref(),
                            deadline,
                            meta,
                            header_slot,
                            fence_token,
                            flight_activity,
                            lease,
                        )
                        .await
                }
                (None, None) => {
                    protocol
                        .get_with_header_slot_token_and_activity(
                            endpoint,
                            resource.as_deref(),
                            deadline,
                            meta,
                            header_slot,
                            fence_token,
                            flight_activity,
                        )
                        .await
                }
            };
            let _ = sender.send((Instant::now(), result));
            wake.notify_one();
        });
        Ok(ReadFlight {
            key,
            control,
            authority_epoch: self.authority_epoch,
            lane_stamp,
            sequence,
            started_at: now(),
            completed_at: 0,
            finished: None,
            cancelled: false,
            task,
            completion,
            header_restrictions,
            activity_kind,
            activity_generation,
        })
    }

    /// Persist restriction evidence from a completed assembled response and clear any redundant
    /// slot copy before acknowledging the fence (poisoning fail-closed on SQLite ingest failure).
    pub(in crate::runtime) fn settle_assembled_header_restrictions(
        &self,
        slot: &crate::protocol::HeaderRestrictionsSlot,
        evidence: &[crate::protocol::RestrictionEvidence],
    ) -> Result<()> {
        if !evidence.is_empty()
            && let Err(error) = self.store.ingest_restrictions(evidence)
        {
            slot.poison_fence_on_ingest_failure();
            return Err(error);
        }
        let _ = slot.take_evidence();
        slot.acknowledge_fence();
        Ok(())
    }

    /// Drain retained header restriction evidence from `slot` exactly once and persist it.
    /// Acknowledges the fence only when `producer_stopped` is true AND ingest succeeded without
    /// any prior ingest failure on this slot; poisons fail-closed on ingest failure or when
    /// evidence was observed from an unfinished producer.
    pub(in crate::runtime) fn drain_and_settle_header_restrictions(
        &self,
        slot: &crate::protocol::HeaderRestrictionsSlot,
        producer_stopped: bool,
    ) -> Result<()> {
        let evidence = slot.take_evidence();
        if !evidence.is_empty()
            && let Err(error) = self.store.ingest_restrictions(&evidence)
        {
            slot.poison_fence_on_ingest_failure();
            return Err(error);
        }
        if slot.ingest_failed() {
            return Ok(());
        }
        if producer_stopped {
            slot.acknowledge_fence();
        } else if !evidence.is_empty() {
            slot.poison_fence_on_ingest_failure();
        }
        Ok(())
    }

    /// Drain any retained header restriction evidence from an aborted/cancelled read flight,
    /// persist it to the store (releasing the `RetryAdmissionFence` pending counter only if the
    /// producer has actually stopped), and cancel the matching ordinary or reconciliation flight.
    pub(in crate::runtime) fn cancel_read_flight(&mut self, flight: &ReadFlight) -> Result<()> {
        let ingest_result = self.drain_and_settle_header_restrictions(
            &flight.header_restrictions,
            flight.task.is_finished(),
        );
        let cancel_result = if matches!(flight.key, ReadKey::Operation { .. }) {
            self.store
                .cancel_reconciliation_read(&flight.key, flight.authority_epoch, flight.sequence)
                .map(|_| ())
        } else {
            self.store.cancel_read(&flight.key)
        };
        ingest_result?;
        cancel_result
    }

    /// Abort an in-flight read up to `deadline`, finalizing any response that completed
    /// before cancellation or otherwise draining header restrictions and cancelling the flight.
    pub(in crate::runtime) async fn abort_and_finalize_read(
        &mut self,
        flight: &mut ReadFlight,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        flight.abort(deadline).await;
        if let Some(result) = flight.take() {
            let _ = self.finish_read(flight, result)?;
            Ok(())
        } else {
            self.cancel_read_flight(flight)
        }
    }

    /// Unified current-credential `401` denial handler invoked BEFORE per-lane
    /// `observation_current()` checks for every authenticated `/challenge` completion
    /// (both coalesced ordinary flights and unshared targeted preflights).
    pub(in crate::runtime) fn handle_challenge_auth_denial(
        &mut self,
        flight_authority_epoch: u64,
        context: &crate::protocol::RequestContext,
        status: u16,
    ) {
        if status == 401
            && context.endpoint == Endpoint::Challenge
            && flight_authority_epoch == self.authority_epoch
            && context.credential_instance == self.protocol.credential_instance()
            && context.credential_reference == self.protocol.credential_reference()
        {
            self.permit = None;
            self.challenge_auth_denied = true;
            if let Some(identity) = self.identity.as_mut() {
                identity.superseded = true;
            }
            let _ = self.withdraw_ordinary_idle_extension(LaneId::Answer);
            let _ = self.withdraw_ordinary_idle_extension(LaneId::Mine);
        }
    }

    pub(in crate::runtime) fn finish_read(
        &mut self,
        flight: &ReadFlight,
        result: Result<HostedResponse>,
    ) -> Result<Option<Response>> {
        match result {
            Ok(hosted) => {
                let reconciliation = matches!(flight.key, ReadKey::Operation { .. });
                let restrictions = hosted.restrictions();
                if !reconciliation {
                    self.settle_assembled_header_restrictions(
                        &flight.header_restrictions,
                        &restrictions,
                    )?;
                    self.handle_challenge_auth_denial(
                        flight.authority_epoch,
                        &hosted.context,
                        hosted.response.status,
                    );
                    if !self.observation_current(flight)? {
                        self.store.cancel_read(&flight.key)?;
                        return Ok(None);
                    }
                }
                let mut category = crate::protocol::failure_category(&hosted.response);
                if reconciliation {
                    let complete = match hosted.response.read_failure {
                        None => hosted.response.body.is_object(),
                        Some(ReadFailure::BoundJobExpiryConflict) => {
                            hosted.context.endpoint == Endpoint::Job
                                && hosted.response.status == 408
                                && matches!(
                                    hosted.context.meta.owner,
                                    Some(LaneId::Answer | LaneId::Judge)
                                )
                        }
                        Some(_) => false,
                    };
                    let usable = if !complete {
                        false
                    } else if let ReadKey::Operation {
                        operation_id,
                        binding_revision,
                        ..
                    } = &flight.key
                    {
                        if let Some(op) = self.store.operation(*operation_id)? {
                            let context_matches = Store::operation_read_key(&op).as_ref()
                                == Some(&flight.key)
                                && op.binding_revision == *binding_revision
                                && hosted.context.meta.owner == Some(op.kind)
                                && hosted.context.meta.operation_id.as_deref()
                                    == Some(operation_id.to_string().as_str())
                                && hosted.context.meta.binding_revision
                                    == Some(*binding_revision as u64);
                            if !context_matches {
                                false
                            } else if let Some(tx) = op.txid.as_deref() {
                                if hosted.context.endpoint == Endpoint::Receipt
                                    && hosted
                                        .context
                                        .resource
                                        .as_deref()
                                        .is_some_and(|r| r.eq_ignore_ascii_case(tx))
                                {
                                    receipt_facts(
                                        op.kind,
                                        &hosted.response,
                                        tx,
                                        &self.config.network.address,
                                        true,
                                    )
                                    .0
                                    .usable
                                } else {
                                    false
                                }
                            } else if let Some(job) = op.job_id.as_deref() {
                                if hosted.context.endpoint == Endpoint::Job
                                    && hosted.context.resource.as_deref() == Some(job)
                                {
                                    let disputed = self.store.job_expiry_conflict(&op)?;
                                    let (facts_res, outcome) = crate::protocol::classify_wallet(
                                        op.kind,
                                        &hosted.response,
                                        ResponseSource::BoundJob,
                                        Some(job),
                                        true,
                                        disputed,
                                    );
                                    if hosted.response.status == 408
                                        && matches!(
                                            &outcome,
                                            Outcome::Unknown { reason }
                                                if reason == BOUND_JOB_EXPIRY_CONFLICT
                                        )
                                    {
                                        category = Some(BOUND_JOB_EXPIRY_CONFLICT);
                                    }
                                    facts_res.usable
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    let finished = self.store.finish_reconciliation_read(
                        &flight.key,
                        (flight.authority_epoch, flight.sequence),
                        ReconciliationReadCompletion {
                            status: Some(hosted.response.status),
                            category,
                            complete,
                            usable,
                        },
                        &restrictions,
                    )?;
                    let _ = flight.take_header_restrictions_evidence();
                    flight.acknowledge_header_fence();
                    if !finished {
                        return Ok(None);
                    }
                } else {
                    self.store.read_finished(
                        &flight.key,
                        Some(hosted.response.status),
                        category,
                    )?;
                }
                Ok(Some(hosted.response))
            }
            Err(error) => {
                self.drain_and_settle_header_restrictions(
                    &flight.header_restrictions,
                    flight.task.is_finished(),
                )?;
                if !matches!(flight.key, ReadKey::Operation { .. })
                    && !self.observation_current(flight)?
                {
                    self.store.cancel_read(&flight.key)?;
                    return Ok(None);
                }
                let category = transport_failure(&error);
                if flight.key == ReadKey::Identity {
                    self.store.complete_identity_read(
                        None,
                        Some(category.as_str()),
                        identity_read_failure(category),
                        self.identity_policy(),
                    )?;
                } else {
                    if matches!(flight.key, ReadKey::Operation { .. }) {
                        if !self.store.finish_reconciliation_read(
                            &flight.key,
                            (flight.authority_epoch, flight.sequence),
                            ReconciliationReadCompletion {
                                status: None,
                                category: Some(category.as_str()),
                                complete: false,
                                usable: false,
                            },
                            &[],
                        )? {
                            return Ok(None);
                        }
                    } else {
                        self.store
                            .read_finished(&flight.key, None, Some(category.as_str()))?;
                    }
                    self.evaluate_read(&flight.key, false)?;
                }
                Ok(None)
            }
        }
    }

    pub(in crate::runtime) fn identity_policy(&self) -> (u64, u64, u64) {
        let policy = &self.config.identity;
        (
            policy.retry_seconds,
            policy.backoff_max_seconds,
            stagger(&self.config, policy.jitter_seconds, "identity:retry"),
        )
    }

    pub(in crate::runtime) fn evaluate_read(&mut self, key: &ReadKey, usable: bool) -> Result<()> {
        self.evaluate_read_with_phase(key, usable, false)
    }

    pub(in crate::runtime) fn evaluate_read_with_phase(
        &mut self,
        key: &ReadKey,
        usable: bool,
        shared_retry_phase: bool,
    ) -> Result<()> {
        if usable {
            self.store.reset_read(key)?;
            if let ReadKey::Discovery { lane, .. } = key {
                self.last_discovery_failure[crate::runtime::registry::lane_index(*lane)] = None;
            }
            return Ok(());
        }
        let kind = match key {
            ReadKey::Discovery { lane, .. } => *lane,
            ReadKey::Assignment { .. } => LaneId::Judge,
            ReadKey::Operation { operation_id, .. } => {
                let Some(op) = self.store.operation(*operation_id)? else {
                    return Ok(());
                };
                op.kind
            }
            ReadKey::Identity => unreachable!("identity reads settle via complete_identity_read"),
        };
        let schedule = self.config.schedule(kind);
        let discovery = matches!(key, ReadKey::Discovery { .. });
        let base = if discovery {
            schedule
                .discovery_retry_seconds
                .unwrap_or(schedule.retry_seconds)
        } else {
            schedule.retry_seconds
        };
        let cap = if discovery {
            schedule
                .discovery_backoff_max_seconds
                .unwrap_or(schedule.backoff_max_seconds)
        } else {
            schedule.backoff_max_seconds
        };
        let use_shared_phase = shared_retry_phase
            && matches!(
                key,
                ReadKey::Discovery {
                    lane: LaneId::Answer | LaneId::Mine,
                    ..
                }
            );
        let jitter = if use_shared_phase {
            stagger(&self.config, schedule.jitter_seconds, "challenge:retry")
        } else {
            self.jitter(kind, "retry")
        };
        let backoff = self.store.fail_read(key, base, cap, jitter)?;
        // Failed targeted or ordinary discovery reads record live failure anchor metadata
        // and withdraw any known ordinary idle extension so a subsequent targeted reset
        // cannot re-expose it.
        if let ReadKey::Discovery { lane, .. } = key {
            self.last_discovery_failure[crate::runtime::registry::lane_index(*lane)] = backoff
                .last_failure_at
                .map(|failed_at| LastDiscoveryFailure {
                    failed_at,
                    failures: backoff.failures,
                    shared_retry_phase: use_shared_phase,
                });
            self.withdraw_ordinary_idle_extension(*lane)?;
        }
        Ok(())
    }

    pub(in crate::runtime) fn observation_current(&self, flight: &ReadFlight) -> Result<bool> {
        Ok(flight.authority_epoch == self.authority_epoch
            && flight.control == self.store.control()?
            && match &flight.lane_stamp {
                Some(stamp) => {
                    let kind = match &flight.key {
                        ReadKey::Discovery { lane, .. } => *lane,
                        ReadKey::Assignment { .. } => LaneId::Judge,
                        _ => return Ok(false),
                    };
                    *stamp == self.admission_stamp(kind)?
                }
                None => true,
            })
    }

    pub(in crate::runtime) fn claim_observation_current(
        &self,
        lane: LaneId,
        claim: &ChallengeClaim,
    ) -> Result<bool> {
        Ok(claim.authority_epoch == self.authority_epoch
            && claim.control == self.store.control()?
            && claim.lane_stamp == self.admission_stamp(lane)?)
    }

    /// Settle every ready physical ordinary `/challenge` flight once (persisting restrictions
    /// and running unified `401` credential-denial handling before `collect_identity()`).
    pub(in crate::runtime) fn collect_physical_challenge_flights(&mut self) -> Result<()> {
        let mut first_error: Option<anyhow::Error> = None;
        for idx in 0..self.physical_challenges.len() {
            if self.physical_challenges[idx].settled.is_some() {
                continue;
            }
            let recv = match self.physical_challenges[idx].completion.try_recv() {
                Ok(pair) => Some(Ok(pair)),
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => Some(Err(())),
            };
            let Some(recv) = recv else {
                continue;
            };
            let slot = self.physical_challenges[idx].header_restrictions.clone();
            match recv {
                Ok((completed_instant, Ok(hosted))) => {
                    let restrictions = hosted.restrictions();
                    let class_settlement = hosted.class_settlement.clone();
                    let outcome =
                        match self.settle_assembled_header_restrictions(&slot, &restrictions) {
                            Ok(()) => {
                                self.physical_challenges[idx].restrictions_settled = true;
                                let flight_epoch = self.physical_challenges[idx].authority_epoch;
                                self.handle_challenge_auth_denial(
                                    flight_epoch,
                                    &hosted.context,
                                    hosted.response.status,
                                );
                                Ok(hosted.response)
                            }
                            Err(error) => {
                                first_error.get_or_insert(error);
                                Err("restriction_ingest_failed".to_owned())
                            }
                        };
                    let class_settlement = outcome.is_ok().then_some(class_settlement).flatten();
                    self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                        completed_instant,
                        started_at: hosted.context.started_at,
                        completed_at: hosted.completed_at,
                        response: outcome,
                        class_settlement,
                    });
                }
                Ok((completed_instant, Err(error))) => {
                    match self.drain_and_settle_header_restrictions(&slot, true) {
                        Ok(()) if !slot.ingest_failed() => {
                            self.physical_challenges[idx].restrictions_settled = true;
                        }
                        Ok(()) => {}
                        Err(ingest_err) => {
                            first_error.get_or_insert(ingest_err);
                        }
                    }
                    let ts = now();
                    self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                        completed_instant,
                        started_at: ts,
                        completed_at: ts,
                        response: Err(transport_failure(&error).as_str().to_owned()),
                        class_settlement: None,
                    });
                }
                Err(()) => {
                    // Intentional abort/cancellation drains retained restrictions without charging
                    // a synthetic failure backoff; unexpected task closure settles as error so
                    // attached subscribers never wedge busy.
                    match self.drain_and_settle_header_restrictions(&slot, true) {
                        Ok(()) if !slot.ingest_failed() => {
                            self.physical_challenges[idx].restrictions_settled = true;
                        }
                        Ok(()) => {}
                        Err(ingest_err) => {
                            first_error.get_or_insert(ingest_err);
                        }
                    }
                    if !self.physical_challenges[idx].cancelled {
                        let ts = now();
                        self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                            completed_instant: Instant::now(),
                            started_at: ts,
                            completed_at: ts,
                            response: Err("request_failed".to_owned()),
                            class_settlement: None,
                        });
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub(in crate::runtime) fn take_settled_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: &ChallengeClaim,
    ) -> Option<PhysicalChallengeOutcome> {
        let pos = self
            .physical_challenges
            .iter()
            .position(|f| f.id == claim.flight_id)?;
        let outcome = self.physical_challenges[pos].settled.clone()?;
        self.physical_challenges[pos]
            .subscribers
            .retain(|sub| *sub != lane);
        if self.physical_challenges[pos].subscribers.is_empty()
            && self.physical_challenges[pos].restrictions_settled
            && !self.physical_challenges[pos]
                .header_restrictions
                .ingest_failed()
        {
            self.physical_challenges.swap_remove(pos);
        }
        Some(outcome)
    }

    fn observe_validated_challenge(
        &mut self,
        lane: LaneId,
        key: &ReadKey,
        stamp: LaneObservationStamp,
        admission: &AdmissionStampSnapshot,
        response: &Response,
        shared_retry_phase: bool,
    ) -> Result<Option<Challenge>> {
        let Ok(challenge) = parse_challenge(response) else {
            self.evaluate_read_with_phase(key, false, shared_retry_phase)?;
            return Ok(None);
        };
        let applied = self.store.observe_lane(
            lane,
            stamp,
            LaneObservation {
                epoch: challenge.epoch,
                answered: challenge.answered,
                fingerprint: &challenge.fingerprint,
                challenge: &response.body,
            },
            admission,
        )?;
        // Valid JSON with a regressed epoch is NOT usable; apply conservative read backoff.
        self.evaluate_read_with_phase(key, applied, shared_retry_phase)?;
        if applied {
            self.record_accepted_challenge_version(
                lane,
                challenge.epoch,
                stamp.completed_at,
                stamp.request_sequence,
                admission,
            );
            if lane == LaneId::Answer && !challenge.answered {
                // Epoch-223 guardrail: fresh `answered: false` always revokes any scheduled-idle
                // grant (and paired Mine grant if paired) without touching floors or history.
                self.revoke_scheduled_idle(LaneId::Answer);
            }
        }
        Ok(applied.then_some(challenge))
    }

    pub(in crate::runtime) fn finish_ordinary_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: &ChallengeClaim,
        outcome: &PhysicalChallengeOutcome,
    ) -> Result<Option<(Challenge, Observation)>> {
        self.finish_challenge_claim(lane, claim, outcome, true)
    }

    pub(in crate::runtime) fn finish_targeted_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: &ChallengeClaim,
        outcome: &PhysicalChallengeOutcome,
    ) -> Result<Option<(Challenge, Observation)>> {
        self.finish_challenge_claim(lane, claim, outcome, false)
    }

    fn finish_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: &ChallengeClaim,
        outcome: &PhysicalChallengeOutcome,
        ordinary: bool,
    ) -> Result<Option<(Challenge, Observation)>> {
        if !self.claim_observation_current(lane, claim)? {
            self.store.cancel_read(&claim.key)?;
            return Ok(None);
        }
        let shared_retry_phase = ordinary && claim.shared_retry_phase;
        match &outcome.response {
            Ok(response) => {
                let category = crate::protocol::failure_category(response);
                self.store
                    .read_finished(&claim.key, Some(response.status), category)?;
                let Some(challenge) = self.observe_validated_challenge(
                    lane,
                    &claim.key,
                    LaneObservationStamp {
                        authority_epoch: claim.authority_epoch,
                        generation: claim.control.generation,
                        request_sequence: claim.sequence,
                        started_at: outcome.started_at,
                        completed_at: outcome.completed_at,
                    },
                    &claim.lane_stamp,
                    response,
                    shared_retry_phase,
                )?
                else {
                    return Ok(None);
                };
                if let Some(settlement) = &outcome.class_settlement {
                    settlement.mark_valid();
                }
                let activity_kind = if ordinary {
                    crate::protocol::ActivityKind::ChallengeDiscovery
                } else {
                    crate::protocol::ActivityKind::ChallengeTarget
                };
                self.record_challenge_activity(
                    claim.activity_generation,
                    activity_kind,
                    lane,
                    &challenge,
                );
                let observation = self.build_observation(
                    lane,
                    claim.lane_stamp.clone(),
                    outcome.completed_instant,
                    outcome.completed_at,
                );
                let assessment = challenge_participation_assessment(
                    lane,
                    outcome.completed_at,
                    observation.admit_before_unix,
                    challenge.answered,
                );
                self.record_participation(lane, &observation, &assessment)?;
                if ordinary {
                    self.expire_challenge_wake_suppression(outcome.started_at);
                    let phase = if claim.shared_phase_locked {
                        "challenge:poll".to_owned()
                    } else {
                        format!("{}:poll", lane.as_str())
                    };
                    self.record_ordinary_discovery_applied_with_phase(lane, now(), &phase)?;
                    self.converge_phase_locked_challenge_deadline(lane)?;
                }
                Ok(Some((challenge, observation)))
            }
            Err(category) => {
                self.store
                    .read_finished(&claim.key, None, Some(category.as_str()))?;
                self.evaluate_read_with_phase(&claim.key, false, shared_retry_phase)?;
                Ok(None)
            }
        }
    }

    /// Fail-closed cancellation for a subscriber's `/challenge` claim (ordinary or targeted):
    /// preserve any already-assembled result, detach non-last subscribers without aborting
    /// siblings, abort the last subscriber up to `deadline` (retaining the flight if not
    /// stopped or ingest fails), settle header restrictions fail-closed, and finalize this
    /// lane's `read_state` reservation.
    pub(in crate::runtime) async fn cancel_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: ChallengeClaim,
        deadline: tokio::time::Instant,
        ordinary: bool,
    ) -> Result<Option<(Challenge, Observation)>> {
        let mut first_error: Option<anyhow::Error> = None;
        if let Err(err) = self.collect_physical_challenge_flights() {
            first_error = Some(err);
        }
        let result = if let Some(outcome) = self.take_settled_challenge_claim(lane, &claim) {
            self.finish_challenge_claim(lane, &claim, &outcome, ordinary)
        } else if let Some(pos) = self
            .physical_challenges
            .iter()
            .position(|f| f.id == claim.flight_id)
        {
            if self.physical_challenges[pos].subscribers.len() > 1 {
                self.physical_challenges[pos]
                    .subscribers
                    .retain(|sub| *sub != lane);
                self.store.cancel_read(&claim.key).map(|()| None)
            } else {
                self.physical_challenges[pos].cancelled = true;
                self.physical_challenges[pos].task.abort();
                let stopped =
                    tokio::time::timeout_at(deadline, &mut self.physical_challenges[pos].task)
                        .await
                        .is_ok();
                if let Err(err) = self.collect_physical_challenge_flights() {
                    first_error.get_or_insert(err);
                }
                if let Some(outcome) = self.take_settled_challenge_claim(lane, &claim) {
                    self.finish_challenge_claim(lane, &claim, &outcome, ordinary)
                } else {
                    if let Some(pos) = self
                        .physical_challenges
                        .iter()
                        .position(|f| f.id == claim.flight_id)
                    {
                        let slot = self.physical_challenges[pos].header_restrictions.clone();
                        let mut ingest_ok = !slot.ingest_failed();
                        if !self.physical_challenges[pos].restrictions_settled && ingest_ok {
                            match self.drain_and_settle_header_restrictions(&slot, stopped) {
                                Ok(()) if stopped && !slot.ingest_failed() => {
                                    self.physical_challenges[pos].restrictions_settled = true;
                                }
                                Ok(()) => {
                                    ingest_ok = !slot.ingest_failed();
                                }
                                Err(err) => {
                                    ingest_ok = false;
                                    first_error.get_or_insert(err);
                                }
                            }
                        }
                        self.physical_challenges[pos]
                            .subscribers
                            .retain(|sub| *sub != lane);
                        if stopped
                            && ingest_ok
                            && self.physical_challenges[pos].restrictions_settled
                            && self.physical_challenges[pos].subscribers.is_empty()
                        {
                            self.physical_challenges.swap_remove(pos);
                        }
                    }
                    self.store.cancel_read(&claim.key).map(|()| None)
                }
            }
        } else {
            self.store.cancel_read(&claim.key).map(|()| None)
        };
        first_error.map_or(result, Err)
    }

    pub(in crate::runtime) fn answer_mine_phase_locked(&self) -> bool {
        if !self.config.runtime.effective_coalesce_discovery() {
            return false;
        }
        let a_sched = self.config.schedule(LaneId::Answer);
        let m_sched = self.config.schedule(LaneId::Mine);
        a_sched.poll_seconds == m_sched.poll_seconds
            && a_sched.observation_max_age_seconds == m_sched.observation_max_age_seconds
            && a_sched.jitter_seconds == m_sched.jitter_seconds
            && a_sched.effective_idle_extension_seconds()
                == m_sched.effective_idle_extension_seconds()
            && self.config.timeouts(LaneId::Answer).read_http_seconds
                == self.config.timeouts(LaneId::Mine).read_http_seconds
    }

    #[cfg(test)]
    pub(in crate::runtime) fn observe_challenge(
        &mut self,
        kind: LaneId,
        flight: &ReadFlight,
        response: &Response,
    ) -> Result<Option<Challenge>> {
        if !self.observation_current(flight)? {
            return Ok(None);
        }
        let admission = flight
            .lane_stamp
            .as_ref()
            .context("lane observation admission stamp missing")?;
        let challenge = self.observe_validated_challenge(
            kind,
            &flight.key,
            LaneObservationStamp {
                authority_epoch: flight.authority_epoch,
                generation: flight.control.generation,
                request_sequence: flight.sequence,
                started_at: flight.started_at,
                completed_at: flight.completed_at,
            },
            admission,
            response,
            false,
        )?;
        if let Some(challenge) = &challenge {
            self.record_challenge_activity(
                flight.activity_generation,
                flight.activity_kind,
                kind,
                challenge,
            );
        }
        Ok(challenge)
    }

    pub(in crate::runtime) fn queued_job_next_at(
        &self,
        op: &Operation,
        submitted: bool,
    ) -> Result<i64> {
        let (since, retained) = self.store.operation_poll_timing(op.id)?;
        let delay = if let Some(policy) = self.config.schedule(op.kind).queued_job_polling {
            let interval = if submitted || op.state != "queued" {
                policy.initial_seconds
            } else if let Some(since) = since {
                queued_poll_interval(
                    policy.initial_seconds,
                    policy.max_seconds,
                    now().saturating_sub(since).max(0) as u64,
                )
            } else {
                policy.max_seconds
            };
            interval
                .saturating_add(self.jitter(op.kind, "queued-job"))
                .min(policy.max_seconds)
        } else {
            self.retry_delay(op.kind, None)
        };
        Ok(not_before(delay).max(retained))
    }

    #[cfg(test)]
    pub(in crate::runtime) fn recovery_response(
        &mut self,
        op: &mut Operation,
        key: &ReadKey,
        response: &Response,
    ) -> Result<()> {
        let activity_kind = if op.txid.is_some() {
            crate::protocol::ActivityKind::ReceiptCurrent
        } else {
            crate::protocol::ActivityKind::JobCurrent
        };
        let generation = self.traffic_generation();
        let _ = self.recovery_response_with_activity(
            op,
            key,
            response,
            activity_kind,
            generation,
            None,
        )?;
        Ok(())
    }

    pub(in crate::runtime) fn recovery_response_with_activity(
        &mut self,
        op: &mut Operation,
        key: &ReadKey,
        response: &Response,
        activity_kind: crate::protocol::ActivityKind,
        activity_generation: u64,
        flight_stamp: Option<(u64, u64)>,
    ) -> Result<bool> {
        if !self.store.read_current(key)? {
            return Ok(false);
        }
        let ReadKey::Operation {
            operation_id,
            binding_revision,
            ..
        } = key
        else {
            return Ok(false);
        };
        let Some(live) = self.store.operation(*operation_id)? else {
            return Ok(false);
        };
        if Store::operation_read_key(&live).as_ref() != Some(key)
            || live.id != op.id
            || live.kind != op.kind
            || live.binding_revision != *binding_revision
            || live.binding_revision != op.binding_revision
            || live.job_id != op.job_id
            || live.txid != op.txid
        {
            return Ok(false);
        }
        let mut semantically_usable = false;
        let prev_state = op.state.clone();
        let prev_binding_revision = op.binding_revision;
        if let Some(txid) = op.txid.as_deref() {
            let (result_facts, evidence) =
                receipt_facts(op.kind, response, txid, &self.config.network.address, true);
            self.evaluate_read(key, result_facts.usable)?;
            op.next_at = not_before(self.retry_delay(op.kind, None));
            let mut receipt_evidence = json!({
                "stage": "receipt",
                "route": op.kind,
                "status": response.status,
                "reason": match evidence {
                    Receipt::Final => "checkpoint_reported",
                    Receipt::Included => "included",
                    Receipt::Rejected => "rejected",
                    Receipt::Unresolved => "unresolved",
                },
                "shape": if response.body.is_object() {
                    "object"
                } else {
                    "unavailable"
                },
            });
            if let Some(retry_after) = response.retry_after_seconds {
                receipt_evidence["retry_after_seconds"] = json!(retry_after);
            }
            if let Some(category) = crate::protocol::failure_category(response) {
                receipt_evidence["error_category"] = json!(category);
            }
            self.store.record_evidence(op.id, &receipt_evidence)?;
            if result_facts.usable {
                self.store.safety_observed(op.id)?;
            }
            let event = match evidence {
                Receipt::Final => {
                    op.state = "final".into();
                    "checkpoint_coverage_reported"
                }
                Receipt::Included => {
                    op.state = "confirmed".into();
                    "receipt_included"
                }
                Receipt::Rejected => {
                    op.state = "rejected".into();
                    "receipt_rejected"
                }
                Receipt::Unresolved => "receipt_unresolved",
            };
            let binding = self.store.operation_binding(op)?;
            self.store.complete_reconciliation(&binding, op, event)?;
            // Populate runtime open-receipt witness ONLY after current stamped automatic receipt
            // settlement and successful application of `Receipt::Included` to `confirmed` (Section 7.1).
            let automatic_controller = self.controller && self.once.is_none();
            let mut recorded_open_witness = false;
            if automatic_controller
                && evidence == Receipt::Included
                && result_facts.usable
                && response.status == 200
                && let Some((flight_epoch, flight_seq)) = flight_stamp
                && flight_epoch == self.authority_epoch
                && let Ok(lane_revision) = self.config.lane_revision(op.kind)
                && let Some(ev) = self.store.committed_receipt_read_evidence(
                    op.id,
                    prev_binding_revision,
                    txid,
                    self.authority_epoch,
                )?
            {
                let witness_key = crate::store::HistoricalReceiptWitnessKey {
                    operation_id: op.id,
                    binding_revision: prev_binding_revision,
                    txid: txid.to_owned(),
                    authority_epoch: ev.authority_epoch,
                    control_generation: ev.control_generation,
                    lane_revision,
                };
                recorded_open_witness = self.historical_receipts.record_open_receipt(
                    op.kind,
                    witness_key,
                    crate::store::HistoricalReceiptTimestamps {
                        started_at: ev.started_at,
                        finished_at: ev.finished_at,
                        last_http_success_at: ev.last_http_success_at,
                        last_success_at: ev.last_success_at,
                        now_at: now(),
                    },
                    flight_seq,
                );
            }
            if !recorded_open_witness {
                if let Some((_, flight_seq)) = flight_stamp {
                    self.historical_receipts.finish_non_open(
                        op.id,
                        prev_binding_revision,
                        flight_seq,
                    );
                } else {
                    self.historical_receipts.invalidate_operation(op.id);
                }
            }
            if result_facts.usable {
                semantically_usable = true;
                let state_changed =
                    op.state != prev_state || op.binding_revision != prev_binding_revision;
                self.record_operation_activity(
                    activity_generation,
                    activity_kind,
                    op.id,
                    prev_binding_revision,
                    state_changed,
                    &response.body,
                );
            }
        } else if op.job_id.is_some() {
            if let Some((_, flight_seq)) = flight_stamp {
                self.historical_receipts
                    .finish_non_open(op.id, prev_binding_revision, flight_seq);
            } else {
                self.historical_receipts.invalidate_operation(op.id);
            }
            let disputed = self.store.job_expiry_conflict(op)?;
            let (result_facts, outcome) = crate::protocol::classify_wallet(
                op.kind,
                response,
                ResponseSource::BoundJob,
                op.job_id.as_deref(),
                true,
                disputed,
            );
            let expiry_conflict = matches!(
                &outcome,
                Outcome::Unknown { reason } if reason == BOUND_JOB_EXPIRY_CONFLICT
            );
            if !expiry_conflict {
                self.store.record_candidates(
                    op.id,
                    &serde_json::to_value(crate::protocol::response_candidates(response))?,
                )?;
            }
            let pending = result_facts.decision == crate::decision::outcome::Decision::PendingBound;
            self.evaluate_read(key, result_facts.usable)?;
            if pending {
                self.store.safety_observed(op.id)?;
                op.next_at = self.queued_job_next_at(op, false)?;
                op.state = "queued".into();
                let binding = self.store.operation_binding(op)?;
                self.store
                    .complete_reconciliation(&binding, op, "job_pending")?;
            } else {
                let mut evidence =
                    response_evidence(op.kind, ResponseSource::BoundJob, Some(response));
                if let Outcome::Unknown { reason } = &outcome {
                    evidence.reason = reason.clone();
                    if expiry_conflict {
                        evidence.error_category = Some(BOUND_JOB_EXPIRY_CONFLICT.to_owned());
                    }
                }
                self.store
                    .record_evidence(op.id, &serde_json::to_value(evidence)?)?;
                if result_facts.usable {
                    self.store.safety_observed(op.id)?;
                }
                self.outcome(op, outcome, false, response.retry_after_seconds, None)?;
            }
            if result_facts.usable {
                semantically_usable = true;
                let state_changed =
                    op.state != prev_state || op.binding_revision != prev_binding_revision;
                self.record_operation_activity(
                    activity_generation,
                    activity_kind,
                    op.id,
                    prev_binding_revision,
                    state_changed,
                    &response.body,
                );
            }
        }
        Ok(semantically_usable)
    }
}
#[cfg(test)]
mod recovery_tests {
    use super::super::tests::{accept, fixture_with, reply};
    use super::*;

    fn seed(runtime: &mut HostContext, db: &rusqlite::Connection, job: &str) -> Operation {
        let op = runtime
            .store
            .seed_operation_for_test(
                LaneId::Judge,
                job,
                "prepared",
                &json!({}),
                runtime.store.control().unwrap(),
                &runtime.config.lane_revision(LaneId::Judge).unwrap(),
            )
            .unwrap();
        db.execute(
            "UPDATE operations SET state='unknown',job_id=?1,binding_revision=1,next_at=0 WHERE id=?2",
            rusqlite::params![job, op.id],
        ).unwrap();
        runtime.store.operation(op.id).unwrap().unwrap()
    }

    #[tokio::test]
    async fn committed_effect_expiring_before_first_poll_keeps_uncertainty_without_http() {
        use super::super::tests::{identity_fixture, offer_mine, request};

        for expire_permit in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = Config::default();
            config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
            config.capabilities.mine.mode = Mode::Active;
            if expire_permit {
                config.identity.permit_ttl_seconds = Some(2);
            }
            let (_dir, mut runtime, _stop) = fixture_with(config);
            identity_fixture(&mut runtime, &listener).await;
            let control = runtime.store.control().unwrap();
            let revision = runtime.config.lane_revision(LaneId::Mine).unwrap();
            let op = runtime
                .store
                .seed_operation_for_test(
                    LaneId::Mine,
                    "8:mine",
                    "prepared",
                    &json!({"solver":request(LaneId::Mine)}),
                    control,
                    &revision,
                )
                .unwrap();
            let id = op.id;
            offer_mine(&mut runtime, op);
            let deadline = if expire_permit {
                runtime
                    .lanes
                    .mine
                    .ready
                    .as_mut()
                    .unwrap()
                    .observation
                    .admit_before = Instant::now() + Duration::from_secs(60);
                runtime.permit_admit_before().unwrap().unwrap()
            } else {
                let deadline = Instant::now() + Duration::from_millis(300);
                runtime
                    .lanes
                    .mine
                    .ready
                    .as_mut()
                    .unwrap()
                    .observation
                    .admit_before = deadline;
                deadline
            };
            runtime.arbitrate().unwrap();
            assert_eq!(runtime.store.database_identity().unwrap().1, 1);
            assert_eq!(
                runtime.store.operation(id).unwrap().unwrap().state,
                "dispatching"
            );
            assert!(runtime.effect.is_some());
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while runtime.effect.is_some() {
                    tokio::select! {
                        _ = listener.accept() => panic!("expired dispatch reached HTTP"),
                        _ = runtime.wake.notified() => {}
                    }
                    runtime.collect_effect().unwrap();
                }
            })
            .await
            .unwrap();
            assert_eq!(
                runtime.store.operation(id).unwrap().unwrap().state,
                "unknown"
            );
            assert_eq!(runtime.store.database_identity().unwrap().1, 1);
        }
    }

    async fn capture_job_dispute(
        runtime: &mut HostContext,
        listener: &tokio::net::TcpListener,
        op: &Operation,
        minimum: u64,
    ) -> (ReadFlight, HostedResponse) {
        let key = Store::operation_read_key(op).unwrap();
        let job = op.job_id.as_deref().unwrap();
        let mut flight = runtime
            .launch_read(LaneId::Judge, key, Endpoint::Job, Some(job), None)
            .unwrap()
            .unwrap();
        let (socket, path) = tokio::time::timeout(Duration::from_secs(5), accept(listener))
            .await
            .unwrap();
        assert!(path.contains(&format!("/api/job/{job}")));
        reply(
            socket,
            408,
            Some(minimum),
            json!({"error":{"state":"expired","processed":true}}),
        )
        .await;
        let completion = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(result) = flight.take() {
                    break result.unwrap();
                }
                runtime.wake.notified().await;
            }
        })
        .await
        .unwrap();
        (flight, completion)
    }

    #[tokio::test]
    async fn expiry_dispute_is_durable_before_recovery_applies_the_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let db =
            rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
        let original = seed(&mut runtime, &db, "disputed");
        let (flight, completion) =
            capture_job_dispute(&mut runtime, &listener, &original, u64::MAX).await;
        let retained = || -> (bool, Option<u16>, Option<i64>, Option<u64>) {
            db.query_row(
                "SELECT r.in_flight,r.status,json_extract(e.policy,'$.bound_job_expiry_conflict_revision'),
                        json_extract(e.policy,'$.reconciliation.active_request_sequence')
                 FROM operations o JOIN read_state r ON r.operation_id=o.id
                      JOIN operation_evidence e ON e.operation_id=o.id
                 WHERE o.id=?1 AND o.binding_revision=?2 AND r.binding_revision=?2
                       AND o.state=?3 AND o.job_id=?4 AND r.retired=0",
                rusqlite::params![original.id, original.binding_revision, original.state, original.job_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
        };
        let floor = || -> (Option<i64>, Option<i64>) {
            db.query_row(
                "SELECT MAX(server_minimum_seconds),MAX(not_before) FROM request_restrictions
                 WHERE scope='account_authenticated' AND basis='server_retry_after' AND source='job'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        db.execute_batch(
            "CREATE TRIGGER reject_disputed_read_finish BEFORE UPDATE OF finished_at ON read_state
             WHEN OLD.in_flight=1 AND NEW.status=408
               AND EXISTS(SELECT 1 FROM request_restrictions WHERE scope='account_authenticated'
                          AND source='job' AND server_minimum_seconds=9223372036854775807)
               AND EXISTS(SELECT 1 FROM operation_evidence WHERE operation_id=NEW.operation_id
                          AND json_extract(policy,'$.bound_job_expiry_conflict_revision')=NEW.binding_revision)
             BEGIN SELECT RAISE(ABORT,'fixture rejects read finish after floor and fence'); END;",
        )
        .unwrap();
        let error = runtime
            .finish_read(&flight, Ok(completion.clone()))
            .err()
            .expect("read finish must fail after writing the floor and fence");
        assert!(
            error
                .to_string()
                .contains("fixture rejects read finish after floor and fence")
        );
        assert_eq!(floor(), (None, None));
        assert_eq!(retained(), (true, None, None, Some(flight.sequence)));
        db.execute_batch("DROP TRIGGER reject_disputed_read_finish")
            .unwrap();
        assert!(
            runtime
                .finish_read(&flight, Ok(completion))
                .unwrap()
                .is_some()
        );
        // Crash cut: a separate connection sees the completed read, fence and
        // floor, before recovery_response or any outcome transition.
        drop(flight);
        drop(runtime);
        assert_eq!(
            retained(),
            (false, Some(408), Some(original.binding_revision), None)
        );
        assert_eq!(floor(), (Some(i64::MAX), Some(i64::MAX)));
    }

    #[tokio::test]
    async fn stale_expiry_dispute_only_retains_the_latest_saturated_floor() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let db =
            rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
        let mut original = seed(&mut runtime, &db, "obsolete");
        let minimum = i64::MAX - 1;
        let (flight, completion) =
            capture_job_dispute(&mut runtime, &listener, &original, minimum as u64).await;
        original.txid = Some("d".repeat(64));
        original.state = "included_pending".into();
        runtime
            .store
            .seed_transition_for_test(&original, "fixture_advanced_binding")
            .unwrap();
        let retained = || -> String {
            db.query_row(
                "SELECT json_array(o.state,o.binding_revision,o.job_id,o.txid,r.status,r.failure_category,
                                   r.in_flight,r.finished_at,e.policy,e.evidence)
                 FROM operations o JOIN read_state r ON r.operation_id=o.id
                      JOIN operation_evidence e ON e.operation_id=o.id
                 WHERE o.id=?1 AND r.binding_revision=?2 AND o.binding_revision<>?2",
                rusqlite::params![original.id, original.binding_revision],
                |row| row.get(0),
            )
            .unwrap()
        };
        let floor = || -> (i64, i64, i64, String) {
            db.query_row(
                "SELECT not_before,server_minimum_seconds,observed_at,request_id FROM request_restrictions
                 WHERE scope='account_authenticated' AND basis='server_retry_after' AND source='job'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
        };
        let binding = retained();
        assert!(
            runtime
                .finish_read(&flight, Ok(completion.clone()))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            floor(),
            (
                i64::MAX,
                minimum,
                completion.observed_at,
                completion.context.meta.request_id.clone(),
            )
        );
        // Exercise both arrival orders for equally saturated deadlines.
        let mut latest = completion.clone();
        latest.observed_at += 1;
        latest.context.meta.request_id.push_str(":later");
        latest.response.retry_after_seconds = Some(u64::MAX);
        let expected = (
            i64::MAX,
            i64::MAX,
            latest.observed_at,
            latest.context.meta.request_id.clone(),
        );
        assert!(runtime.finish_read(&flight, Ok(latest)).unwrap().is_none());
        assert!(
            runtime
                .finish_read(&flight, Ok(completion))
                .unwrap()
                .is_none()
        );
        assert_eq!(floor(), expected);
        assert_eq!(
            retained(),
            binding,
            "obsolete responses cannot write diagnostics or latch a dispute"
        );
    }

    fn schedule(db: &rusqlite::Connection, name: &str) -> (i64, i64, bool) {
        db.query_row(
            "SELECT next_at,COALESCE(CAST(cursor AS INTEGER),0),served_in_round FROM schedule WHERE kind=?1",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap()
    }

    #[tokio::test]
    async fn recovery_retains_history_behind_occupied_flights_and_claims_the_overdue_service() {
        for missing in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = Config::default();
            config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
            config.capabilities.judge.schedule.retry_seconds = 10;
            config.capabilities.judge.schedule.backoff_max_seconds = 50;
            let (_temp, mut runtime, _stop) = fixture_with(config);
            let db =
                rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
            let occupied = seed(&mut runtime, &db, "occupied");
            let flight = runtime
                .launch_read(
                    LaneId::Judge,
                    Store::operation_read_key(&occupied).unwrap(),
                    Endpoint::Job,
                    occupied.job_id.as_deref(),
                    None,
                )
                .unwrap()
                .unwrap();
            let mut recovery = Recovery {
                reads: vec![RecoveryRead {
                    op: occupied,
                    flight,
                }],
            };
            let (occupied_stream, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains("/api/job/occupied"));

            let historical = seed(&mut runtime, &db, "historical");
            let historical_key = Store::operation_read_key(&historical).unwrap();
            assert!(runtime.store.read_started(&historical_key).unwrap());
            runtime.store.cancel_read(&historical_key).unwrap();
            if missing {
                db.execute(
                    "UPDATE read_state SET status=404,failures=2 WHERE operation_id=?1",
                    [historical.id],
                )
                .unwrap();
            }
            seed(&mut runtime, &db, "recent");
            // Advance the durable cadence, not wall time, while the first
            // actual HTTP request remains outstanding.
            db.execute(
                "UPDATE schedule SET next_at=1 WHERE kind='reconciliation:judge'",
                [],
            )
            .unwrap();
            db.execute(
                "INSERT INTO schedule(kind,next_at) VALUES('reconciliation:fair:judge',2)",
                [],
            )
            .unwrap();
            recovery.plan(&mut runtime, LaneId::Judge, 2).unwrap();
            assert_eq!(recovery.reads.len(), 2);
            let (recent_stream, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains("/api/job/recent"));
            let fair = schedule(&db, "reconciliation:fair:judge");
            let missing_cursor = schedule(&db, "reconciliation:missing:judge");
            for job in ["arrival-1", "arrival-2", "arrival-3"] {
                seed(&mut runtime, &db, job);
                recovery.plan(&mut runtime, LaneId::Judge, 2).unwrap();
                assert_eq!(recovery.reads.len(), 2);
                assert_eq!(schedule(&db, "reconciliation:fair:judge"), fair);
                assert_eq!(
                    schedule(&db, "reconciliation:missing:judge"),
                    missing_cursor
                );
            }

            reply(recent_stream, 202, None, json!({"state":"queued"})).await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while recovery.reads.len() == 2 {
                    recovery.collect(&mut runtime).unwrap();
                    if recovery.reads.len() == 2 {
                        runtime.wake.notified().await;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(recovery.reads[0].op.job_id.as_deref(), Some("occupied"));
            db.execute(
                "UPDATE schedule SET next_at=3 WHERE kind='reconciliation:judge'",
                [],
            )
            .unwrap();
            recovery.plan(&mut runtime, LaneId::Judge, 2).unwrap();
            assert_eq!(recovery.reads.len(), 2);
            let (historical_stream, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains("/api/job/historical"), "{path}");
            assert_eq!(schedule(&db, "reconciliation:judge").0, 3);
            let claimed = schedule(&db, "reconciliation:fair:judge");
            assert!(claimed.0 > now());
            assert_eq!(claimed.2, missing);
            if missing {
                let claimed_missing = schedule(&db, "reconciliation:missing:judge");
                assert_eq!(claimed_missing.1, historical.id);
                assert!(claimed_missing.0 >= claimed.0 + 40);
            } else {
                assert_eq!(claimed.1, historical.id);
            }
            assert_eq!(
                runtime
                    .store
                    .operation(historical.id)
                    .unwrap()
                    .unwrap()
                    .state,
                "unknown"
            );
            recovery
                .cancel(
                    &mut runtime,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap();
            drop((occupied_stream, historical_stream));
        }
    }

    #[tokio::test]
    async fn mismatched_and_unusable_2xx_reconciliation_reads_do_not_advance_http_success_clock() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (status, body) in [
            (202u16, json!({"state":"queued","job_id":"different-job"})),
            (200u16, json!({"state":"done","ok":true})),
        ] {
            let mut config = Config::default();
            config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
            let (_temp, mut runtime, _stop) = fixture_with(config);
            let db =
                rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
            let mut op = seed(&mut runtime, &db, "bound-job-1");
            let key = Store::operation_read_key(&op).unwrap();
            let mut flight = runtime
                .launch_read(
                    LaneId::Judge,
                    key.clone(),
                    Endpoint::Job,
                    Some("bound-job-1"),
                    None,
                )
                .unwrap()
                .unwrap();
            let (socket, _) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                .await
                .unwrap();
            reply(socket, status, None, body).await;
            let completion = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(result) = flight.take() {
                        break result.unwrap();
                    }
                    runtime.wake.notified().await;
                }
            })
            .await
            .unwrap();
            let resp = runtime
                .finish_read(&flight, Ok(completion))
                .unwrap()
                .unwrap();
            runtime.recovery_response(&mut op, &key, &resp).unwrap();
            let (http_ok, last_ok): (Option<i64>, Option<i64>) = db
                .query_row(
                    "SELECT last_http_success_at, last_success_at FROM read_state
                     WHERE operation_id=?1 AND binding_revision=?2 AND retired=0",
                    rusqlite::params![op.id, op.binding_revision],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(http_ok, None);
            assert_eq!(last_ok, None);
            assert_eq!(op.job_id.as_deref(), Some("bound-job-1"));
            assert_eq!(op.state, "unknown");
        }
    }

    #[tokio::test]
    async fn receipt_failure_markers_block_finality_and_usable_clock() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tx = "a".repeat(64);
        for body in [
            json!({"status":"included","checkpoint_covered":true,"next_nonce":4,"halted":true}),
            json!({"status":"included","checkpoint_covered":true,"next_nonce":4,"error":"failed"}),
            json!({"status":"included","checkpoint_covered":true,"next_nonce":4,"error":{"halted":true}}),
            json!({"status":"included","checkpoint_covered":true,"next_nonce":4,"ok":false}),
            json!({"status":"included","checkpoint_covered":true,"next_nonce":4,"accepted":false}),
            json!({"status":42,"next_nonce":4}),
        ] {
            let mut config = Config::default();
            config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
            let (_temp, mut runtime, _stop) = fixture_with(config);
            let db =
                rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
            let mut op = seed(&mut runtime, &db, "receipt-job");
            op.txid = Some(tx.clone());
            op.state = "included_pending".into();
            runtime
                .store
                .seed_transition_for_test(&op, "fixture_tx")
                .unwrap();
            let mut op = runtime.store.operation(op.id).unwrap().unwrap();
            let key = Store::operation_read_key(&op).unwrap();
            let mut flight = runtime
                .launch_read(
                    LaneId::Judge,
                    key.clone(),
                    Endpoint::Receipt,
                    Some(&tx),
                    None,
                )
                .unwrap()
                .unwrap();
            let (socket, _) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                .await
                .unwrap();
            reply(socket, 200, None, body).await;
            let completion = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(result) = flight.take() {
                        break result.unwrap();
                    }
                    runtime.wake.notified().await;
                }
            })
            .await
            .unwrap();
            let resp = runtime
                .finish_read(&flight, Ok(completion))
                .unwrap()
                .unwrap();
            runtime.recovery_response(&mut op, &key, &resp).unwrap();
            let http_ok: Option<i64> = db
                .query_row(
                    "SELECT last_http_success_at FROM read_state
                     WHERE operation_id=?1 AND binding_revision=?2 AND retired=0",
                    rusqlite::params![op.id, op.binding_revision],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(http_ok, None);
            assert_eq!(op.state, "included_pending");
        }
    }

    #[tokio::test]
    async fn cancelled_recovery_flight_persists_header_restriction_after_reopen() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let reopen_config = runtime.config.clone();
        let db =
            rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
        let _op = seed(&mut runtime, &db, "bound-cancel-429");
        drop(db);

        let before = now();
        let mut recovery = Recovery::default();
        recovery.plan(&mut runtime, LaneId::Judge, 2).unwrap();
        assert_eq!(recovery.reads.len(), 1);

        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut socket, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains("/api/job/bound-cancel-429"));
            socket
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 600\r\nContent-Length: 100\r\n\r\n",
                )
                .await
                .unwrap();
            socket.flush().await.unwrap();
            let _ = release_rx.await;
            drop(socket);
        });

        tokio::time::timeout(
            Duration::from_secs(5),
            recovery.reads[0].flight.wait_header_restrictions(),
        )
        .await
        .unwrap();

        recovery
            .cancel(
                &mut runtime,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(recovery.reads.is_empty());
        let _ = release_tx.send(());
        server.await.unwrap();
        drop(runtime);

        let reopened = Store::read_only(&reopen_config).unwrap().unwrap();
        let job_floor = reopened
            .request_not_before(&reopen_config, Endpoint::Job, Some("bound-cancel-429"))
            .unwrap();
        let answer_floor = reopened
            .request_not_before(&reopen_config, Endpoint::Answer, None)
            .unwrap();
        assert!(job_floor >= before + 600);
        assert!(answer_floor >= before + 600);
        assert_eq!(job_floor, answer_floor);
    }

    #[tokio::test]
    async fn wave5_runtime_repeated_confirmed_open_receipt_records_witness_and_keeps_updated_at() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.participation.mode =
            crate::config::ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .answer
            .participation
            .uncertainty_grace_seconds = 0;
        config
            .capabilities
            .answer
            .participation
            .max_unresolved_operations = crate::config::CountLimit::Unbounded;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let db =
            rusqlite::Connection::open(runtime.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute("UPDATE control SET paused=0", []).unwrap();
        let txid = "b".repeat(64);
        let t0 = now();
        let control = runtime.store.control().unwrap();
        let lane_rev = runtime.config.lane_revision(LaneId::Answer).unwrap();
        runtime
            .store
            .runtime_state_for_instance(&runtime.config, false, false, None, None)
            .unwrap();
        let admission = runtime.admission_stamp(LaneId::Answer).unwrap();
        assert!(
            runtime
                .store
                .observe_lane(
                    LaneId::Answer,
                    crate::store::LaneObservationStamp {
                        authority_epoch: runtime.authority_epoch,
                        generation: control.generation,
                        request_sequence: 1,
                        started_at: t0,
                        completed_at: t0,
                    },
                    crate::store::LaneObservation {
                        epoch: 200,
                        answered: false,
                        fingerprint: "fp200",
                        challenge: &json!({}),
                    },
                    &admission,
                )
                .unwrap()
        );
        let op = runtime
            .store
            .seed_operation_for_test(
                LaneId::Answer,
                "hist-rt-190",
                "prepared",
                &json!({"solver":{"epoch":190}}),
                control,
                &lane_rev,
            )
            .unwrap();
        let initial_updated_at = t0 - 500;
        db.execute(
            "UPDATE operations SET state='confirmed', txid=?1, binding_revision=1, next_at=0, updated_at=?2 WHERE id=?3",
            rusqlite::params![txid, initial_updated_at, op.id],
        )
        .unwrap();

        let mut recovery = Recovery::default();
        let claimed = recovery.plan(&mut runtime, LaneId::Answer, 2).unwrap();
        assert_eq!(claimed, 1);

        let txid_resp = txid.clone();
        let server = tokio::spawn(async move {
            let (mut socket, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains(&format!("/api/receipt/{txid_resp}")));
            let body = json!({
                "status": "included",
                "txid": txid_resp,
                "next_nonce": 1,
                "valid_in_open_window": true
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            use tokio::io::AsyncWriteExt;
            socket.write_all(resp.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !recovery.reads.is_empty() && tokio::time::Instant::now() < deadline {
            recovery.collect(&mut runtime).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.await.unwrap();
        assert!(recovery.reads.is_empty());

        // 1. Confirmed -> confirmed Receipt::Included must preserve `updated_at` (no reset).
        let after_updated_at: i64 = db
            .query_row(
                "SELECT updated_at FROM operations WHERE id=?1",
                [op.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            after_updated_at, initial_updated_at,
            "repeated confirmed Receipt::Included must NOT reset operations.updated_at"
        );

        // 2. Witness ring recorded repeats=1 for op.id.
        let witness = runtime
            .historical_receipts
            .get(op.id)
            .expect("confirmed open-receipt read must record historical receipt witness");
        assert_eq!(witness.repeats, 1);

        // 3. Immediate follow-up automatic Recovery::plan must defer op.id (0 claimed) under C5 tier 1.
        let claimed_again = recovery.plan(&mut runtime, LaneId::Answer, 2).unwrap();
        assert_eq!(
            claimed_again, 0,
            "witnessed historical open receipt must be delayed on next automatic plan"
        );
    }
}
