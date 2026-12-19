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
    pub(in crate::runtime) fn poison_header_fence_on_ingest_failure(&self) {
        self.header_restrictions.poison_fence_on_ingest_failure();
    }
    #[cfg(test)]
    pub(in crate::runtime) async fn wait_header_restrictions(&self) {
        self.header_restrictions.wait_recorded().await;
    }
}

/// Partition key for sealing simultaneous ordinary background `/challenge` requests
/// into one physical GET. Deliberately excludes `lane_config_revision` and
/// `observation_max_age_seconds` so each subscriber validates its own lane stamp and TTL.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::runtime) struct ChallengeCoalesceKey {
    pub base_url: String,
    pub chain: String,
    pub address: String,
    pub credential_reference: String,
    pub credential_instance: u64,
    pub authority_epoch: u64,
    pub origin_policy_revision: String,
    pub origin_membership_fingerprint: String,
    pub read_http_seconds: u64,
}

// Redacted Debug: never print credential paths or account addresses.
impl std::fmt::Debug for ChallengeCoalesceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeCoalesceKey")
            .field("authority_epoch", &self.authority_epoch)
            .field("credential_instance", &self.credential_instance)
            .field("read_http_seconds", &self.read_http_seconds)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(in crate::runtime) struct PhysicalChallengeOutcome {
    pub completed_instant: Instant,
    pub started_at: i64,
    pub completed_at: i64,
    pub response: std::result::Result<Response, String>,
}

pub(in crate::runtime) struct ChallengeClaim {
    pub flight_id: u64,
    pub key: ReadKey,
    pub control: Control,
    pub authority_epoch: u64,
    pub lane_stamp: AdmissionStampSnapshot,
    pub sequence: u64,
    pub shared_phase_locked: bool,
}

pub(in crate::runtime) struct PhysicalChallengeFlight {
    pub id: u64,
    pub authority_epoch: u64,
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
            let response = runtime.finish_read(&read.flight, result)?;
            // Safety floors are retained even when finish_read discards an obsolete response.
            if !runtime.store.read_current(&read.flight.key)? {
                continue;
            }
            if let Some(response) = response {
                runtime.recovery_response(&mut read.op, &read.flight.key, &response)?;
            }
        }
        Ok(())
    }

    pub(in crate::runtime) fn plan(
        &mut self,
        runtime: &mut HostContext,
        kind: LaneId,
    ) -> Result<()> {
        if runtime.stopping() || self.reads.len() >= 2 {
            return Ok(());
        }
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
            runtime
                .store
                .reconciliation_plan(&runtime.config, kind, &mut runtime.reconciliation_pass)?
                .into_iter()
                .map(|(op, service)| (op, Some(service)))
                .collect()
        };
        for (op, service) in operations {
            if runtime.stopping() || self.reads.len() >= 2 {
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
                let meta = runtime.meta(Some(kind), Some(&key), None, None)?;
                let sequence = runtime.sequence;
                if !runtime.store.reconciliation_read_claimed(
                    &runtime.config,
                    kind,
                    &key,
                    service,
                    (runtime.authority_epoch, sequence),
                    &mut runtime.reconciliation_pass,
                )? {
                    continue;
                }
                Some(runtime.launch_reserved_read(
                    kind,
                    key.clone(),
                    endpoint,
                    Some(resource),
                    None,
                    (meta, sequence),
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
        Ok(())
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
            return Ok(None);
        }
        self.launch_reserved_read(kind, key, endpoint, resource, offset, (meta, sequence))
            .map(Some)
    }

    fn launch_reserved_read(
        &mut self,
        kind: LaneId,
        key: ReadKey,
        endpoint: Endpoint,
        resource: Option<&str>,
        offset: Option<u64>,
        (meta, sequence): (RequestMeta, u64),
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
        // F3: Capture retry-admission token synchronously after the SQLite admission check
        // and BEFORE handing off to the spawned async task.
        let fence_token = protocol.capture_fence_token();
        let header_restrictions = crate::protocol::HeaderRestrictionsSlot::new();
        let header_slot = header_restrictions.clone();
        let task = tokio::spawn(async move {
            let result = if let Some(offset) = offset {
                protocol
                    .assignment_page_with_header_slot_and_token(
                        offset,
                        100,
                        deadline,
                        meta,
                        header_slot,
                        fence_token,
                    )
                    .await
            } else {
                protocol
                    .get_with_header_slot_and_token(
                        endpoint,
                        resource.as_deref(),
                        deadline,
                        meta,
                        header_slot,
                        fence_token,
                    )
                    .await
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
        })
    }

    /// Drain any retained header restriction evidence from an aborted/cancelled read flight,
    /// persist it to the store (releasing the `RetryAdmissionFence` pending counter), and
    /// cancel the matching ordinary or reconciliation flight.
    pub(in crate::runtime) fn cancel_read_flight(&mut self, flight: &ReadFlight) -> Result<()> {
        let restrictions = flight.take_header_restrictions_evidence();
        let ingest_result = if !restrictions.is_empty() {
            self.store.ingest_restrictions(&restrictions)
        } else {
            Ok(())
        };
        if ingest_result.is_ok() {
            flight.acknowledge_header_fence();
        } else {
            flight.poison_header_fence_on_ingest_failure();
        }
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
                    if let Err(error) = self.store.ingest_restrictions(&restrictions) {
                        flight.poison_header_fence_on_ingest_failure();
                        return Err(error);
                    }
                    let _ = flight.take_header_restrictions_evidence();
                    flight.acknowledge_header_fence();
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
                let header_evidence = flight.take_header_restrictions_evidence();
                if !header_evidence.is_empty()
                    && let Err(ingest_err) = self.store.ingest_restrictions(&header_evidence)
                {
                    flight.poison_header_fence_on_ingest_failure();
                    return Err(ingest_err);
                }
                flight.acknowledge_header_fence();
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
                        None,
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

    pub(in crate::runtime) fn evaluate_read(&self, key: &ReadKey, usable: bool) -> Result<()> {
        if usable {
            return self.store.reset_read(key);
        }
        let (base, cap, jitter) = match key {
            ReadKey::Identity => self.identity_policy(),
            _ => {
                let kind = match key {
                    ReadKey::Discovery { lane, .. } => *lane,
                    ReadKey::Assignment { .. } => LaneId::Judge,
                    ReadKey::Operation { operation_id, .. } => {
                        let Some(op) = self.store.operation(*operation_id)? else {
                            return Ok(());
                        };
                        op.kind
                    }
                    ReadKey::Identity => unreachable!(),
                };
                let schedule = self.config.schedule(kind);
                let discovery = matches!(key, ReadKey::Discovery { .. });
                (
                    if discovery {
                        schedule
                            .discovery_retry_seconds
                            .unwrap_or(schedule.retry_seconds)
                    } else {
                        schedule.retry_seconds
                    },
                    if discovery {
                        schedule
                            .discovery_backoff_max_seconds
                            .unwrap_or(schedule.backoff_max_seconds)
                    } else {
                        schedule.backoff_max_seconds
                    },
                    self.jitter(kind, "retry"),
                )
            }
        };
        self.store.fail_read(key, base, cap, jitter, None)?;
        // W3-06: Failed targeted or ordinary discovery reads withdraw any known
        // ordinary idle extension so a subsequent targeted reset cannot re-expose it.
        if let ReadKey::Discovery { lane, .. } = key {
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
            match recv {
                Ok((completed_instant, Ok(hosted))) => {
                    let restrictions = hosted.restrictions();
                    if let Err(error) = self.store.ingest_restrictions(&restrictions) {
                        self.physical_challenges[idx]
                            .header_restrictions
                            .poison_fence_on_ingest_failure();
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                            completed_instant,
                            started_at: hosted.context.started_at,
                            completed_at: hosted.completed_at,
                            response: Err("restriction_ingest_failed".to_owned()),
                        });
                        continue;
                    }
                    let _ = self.physical_challenges[idx]
                        .header_restrictions
                        .take_evidence();
                    self.physical_challenges[idx]
                        .header_restrictions
                        .acknowledge_fence();
                    self.physical_challenges[idx].restrictions_settled = true;
                    let flight_epoch = self.physical_challenges[idx].authority_epoch;
                    self.handle_challenge_auth_denial(
                        flight_epoch,
                        &hosted.context,
                        hosted.response.status,
                    );
                    self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                        completed_instant,
                        started_at: hosted.context.started_at,
                        completed_at: hosted.completed_at,
                        response: Ok(hosted.response),
                    });
                }
                Ok((completed_instant, Err(error))) => {
                    let header_evidence = self.physical_challenges[idx]
                        .header_restrictions
                        .take_evidence();
                    if !header_evidence.is_empty()
                        && let Err(ingest_err) = self.store.ingest_restrictions(&header_evidence)
                    {
                        self.physical_challenges[idx]
                            .header_restrictions
                            .poison_fence_on_ingest_failure();
                        if first_error.is_none() {
                            first_error = Some(ingest_err);
                        }
                        self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                            completed_instant,
                            started_at: now(),
                            completed_at: now(),
                            response: Err(transport_failure(&error).as_str().to_owned()),
                        });
                        continue;
                    }
                    self.physical_challenges[idx]
                        .header_restrictions
                        .acknowledge_fence();
                    self.physical_challenges[idx].restrictions_settled = true;
                    self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                        completed_instant,
                        started_at: now(),
                        completed_at: now(),
                        response: Err(transport_failure(&error).as_str().to_owned()),
                    });
                }
                Err(()) => {
                    // Intentional abort/cancellation closes the sender cleanly: drain any
                    // retained header restrictions without charging a synthetic failure backoff.
                    // Unexpected task panic/closure (cancelled == false) settles as error so
                    // attached subscribers never wedge busy.
                    let header_evidence = self.physical_challenges[idx]
                        .header_restrictions
                        .take_evidence();
                    if !header_evidence.is_empty() {
                        if let Err(ingest_err) = self.store.ingest_restrictions(&header_evidence) {
                            self.physical_challenges[idx]
                                .header_restrictions
                                .poison_fence_on_ingest_failure();
                            if first_error.is_none() {
                                first_error = Some(ingest_err);
                            }
                        } else {
                            self.physical_challenges[idx]
                                .header_restrictions
                                .acknowledge_fence();
                            self.physical_challenges[idx].restrictions_settled = true;
                        }
                    } else {
                        self.physical_challenges[idx]
                            .header_restrictions
                            .acknowledge_fence();
                        self.physical_challenges[idx].restrictions_settled = true;
                    }
                    if !self.physical_challenges[idx].cancelled {
                        let ts = now();
                        self.physical_challenges[idx].settled = Some(PhysicalChallengeOutcome {
                            completed_instant: Instant::now(),
                            started_at: ts,
                            completed_at: ts,
                            response: Err("request_failed".to_owned()),
                        });
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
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
        if self.physical_challenges[pos].subscribers.is_empty() {
            self.physical_challenges.swap_remove(pos);
        }
        Some(outcome)
    }

    pub(in crate::runtime) fn finish_ordinary_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: &ChallengeClaim,
        outcome: &PhysicalChallengeOutcome,
    ) -> Result<Option<(Challenge, Observation)>> {
        if !self.claim_observation_current(lane, claim)? {
            self.store.cancel_read(&claim.key)?;
            return Ok(None);
        }
        match &outcome.response {
            Ok(response) => {
                let category = crate::protocol::failure_category(response);
                self.store
                    .read_finished(&claim.key, Some(response.status), category)?;
                let Ok(challenge) = parse_challenge(response) else {
                    self.evaluate_read(&claim.key, false)?;
                    return Ok(None);
                };
                let applied = self.store.observe_lane(
                    lane,
                    LaneObservationStamp {
                        authority_epoch: claim.authority_epoch,
                        generation: claim.control.generation,
                        request_sequence: claim.sequence,
                        started_at: outcome.started_at,
                        completed_at: outcome.completed_at,
                    },
                    LaneObservation {
                        epoch: challenge.epoch,
                        answered: challenge.answered,
                        fingerprint: &challenge.fingerprint,
                        challenge: &response.body,
                    },
                    &claim.lane_stamp,
                )?;
                self.evaluate_read(&claim.key, applied)?;
                if !applied {
                    return Ok(None);
                }
                let budget =
                    Duration::from_secs(self.config.schedule(lane).observation_max_age_seconds);
                let observation = Observation {
                    stamp: claim.lane_stamp.clone(),
                    admit_before: outcome.completed_instant + budget,
                    admit_before_unix: outcome
                        .completed_at
                        .saturating_add(i64::try_from(budget.as_secs()).unwrap_or(i64::MAX)),
                };
                let assessment = if lane == LaneId::Answer {
                    json!({
                        "source":"validated_challenge","observed_at":outcome.completed_at,
                        "valid_until":observation.admit_before_unix,"completeness":"single_challenge",
                        "observed_opportunities":1,
                        "locally_eligible":!challenge.answered,
                        "exclusion_reason":if challenge.answered { Some("already_answered") } else { None },
                        "assessment_creates_model_work":false,"outcome":"unobserved"
                    })
                } else {
                    json!({
                        "source":"validated_challenge","observed_at":outcome.completed_at,
                        "valid_until":observation.admit_before_unix,"completeness":"single_challenge",
                        "assessment_creates_model_work":false,"outcome":"unobserved"
                    })
                };
                self.record_participation(lane, &observation, &assessment)?;
                let phase = if claim.shared_phase_locked {
                    "challenge:poll".to_owned()
                } else {
                    format!("{}:poll", lane.as_str())
                };
                self.record_ordinary_discovery_applied_with_phase(lane, now(), &phase)?;
                Ok(Some((challenge, observation)))
            }
            Err(category) => {
                self.store
                    .read_finished(&claim.key, None, Some(category.as_str()))?;
                self.evaluate_read(&claim.key, false)?;
                Ok(None)
            }
        }
    }

    /// 6-step fail-closed cancellation for a subscriber's ordinary `/challenge` claim:
    /// 1) Preserve any already-assembled physical result before discarding logical claim.
    /// 2) Non-last detach cancels only this lane's `read_state`; sibling flight keeps running.
    /// 3) Last detach aborts the task up to `deadline` and retains flight ownership if producer
    ///    hasn't stopped before `deadline`.
    /// 4) Resolve any racing response + `401` denial, or drain retained header restrictions.
    /// 5) Acknowledge fence ONLY after successful SQLite ingestion (poison on failure).
    /// 6) Finalize this lane's durable `read_state` reservation cleanly.
    pub(in crate::runtime) async fn cancel_ordinary_challenge_claim(
        &mut self,
        lane: LaneId,
        claim: ChallengeClaim,
        deadline: tokio::time::Instant,
    ) -> Result<Option<(Challenge, Observation)>> {
        // Step 1: Check for an already-ready physical outcome before cancelling.
        let mut first_error: Option<anyhow::Error> = None;
        if let Err(err) = self.collect_physical_challenge_flights() {
            first_error = Some(err);
        }
        if let Some(outcome) = self.take_settled_challenge_claim(lane, &claim) {
            let applied = self.finish_ordinary_challenge_claim(lane, &claim, &outcome);
            if let Some(err) = first_error {
                return Err(err);
            }
            return applied;
        }

        let Some(pos) = self
            .physical_challenges
            .iter()
            .position(|f| f.id == claim.flight_id)
        else {
            self.store.cancel_read(&claim.key)?;
            if let Some(err) = first_error {
                return Err(err);
            }
            return Ok(None);
        };

        // Step 2: Non-last subscriber detaches without aborting the sibling's flight.
        if self.physical_challenges[pos].subscribers.len() > 1 {
            self.physical_challenges[pos]
                .subscribers
                .retain(|sub| *sub != lane);
            self.store.cancel_read(&claim.key)?;
            if let Some(err) = first_error {
                return Err(err);
            }
            return Ok(None);
        }

        // Step 3: Last subscriber aborts the physical task and awaits bounded termination.
        self.physical_challenges[pos].cancelled = true;
        self.physical_challenges[pos].task.abort();
        let stopped = tokio::time::timeout_at(deadline, &mut self.physical_challenges[pos].task)
            .await
            .is_ok();

        // Step 4: Resolve any racing response that completed before abort stopped it.
        if let Err(err) = self.collect_physical_challenge_flights()
            && first_error.is_none()
        {
            first_error = Some(err);
        }
        if let Some(outcome) = self.take_settled_challenge_claim(lane, &claim) {
            let applied = self.finish_ordinary_challenge_claim(lane, &claim, &outcome);
            if let Some(err) = first_error {
                return Err(err);
            }
            return applied;
        }

        // Otherwise drain retained header restrictions and acknowledge ONLY on Ok ingest.
        let mut ingest_ok = true;
        if let Some(pos) = self
            .physical_challenges
            .iter()
            .position(|f| f.id == claim.flight_id)
        {
            if !self.physical_challenges[pos].restrictions_settled {
                let restrictions = self.physical_challenges[pos]
                    .header_restrictions
                    .take_evidence();
                if !restrictions.is_empty() {
                    if let Err(err) = self.store.ingest_restrictions(&restrictions) {
                        self.physical_challenges[pos]
                            .header_restrictions
                            .poison_fence_on_ingest_failure();
                        ingest_ok = false;
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    } else if stopped {
                        self.physical_challenges[pos]
                            .header_restrictions
                            .acknowledge_fence();
                        self.physical_challenges[pos].restrictions_settled = true;
                    } else {
                        self.physical_challenges[pos]
                            .header_restrictions
                            .poison_fence_on_ingest_failure();
                    }
                } else if stopped {
                    self.physical_challenges[pos]
                        .header_restrictions
                        .acknowledge_fence();
                    self.physical_challenges[pos].restrictions_settled = true;
                }
            }
            self.physical_challenges[pos]
                .subscribers
                .retain(|sub| *sub != lane);
            // Retain the flight if the producer did not stop before deadline or ingest failed,
            // so fence ownership stays fail-closed rather than silently dropped.
            if stopped && ingest_ok && self.physical_challenges[pos].subscribers.is_empty() {
                self.physical_challenges.swap_remove(pos);
            }
        }

        // Step 6: Finalize logical reservation.
        let cancel_res = self.store.cancel_read(&claim.key);
        if let Some(err) = first_error {
            return Err(err);
        }
        cancel_res?;
        Ok(None)
    }

    pub(in crate::runtime) fn challenge_coalesce_key(&self, lane: LaneId) -> ChallengeCoalesceKey {
        ChallengeCoalesceKey {
            base_url: self.config.network.base_url.clone(),
            chain: self.config.network.chain.clone(),
            address: self.config.network.address.clone(),
            credential_reference: self.protocol.credential_reference().to_owned(),
            credential_instance: self.protocol.credential_instance(),
            authority_epoch: self.authority_epoch,
            origin_policy_revision: self.origin_policy_revision.clone(),
            origin_membership_fingerprint: self.origin_membership_fingerprint.clone(),
            read_http_seconds: self.config.timeouts(lane).read_http_seconds,
        }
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

    pub(in crate::runtime) fn observe_challenge(
        &self,
        kind: LaneId,
        flight: &ReadFlight,
        response: &Response,
    ) -> Result<Option<Challenge>> {
        let parsed = parse_challenge(response).ok();
        if !self.observation_current(flight)? {
            return Ok(None);
        }
        let Some(challenge) = parsed else {
            self.evaluate_read(&flight.key, false)?;
            return Ok(None);
        };
        let applied = self.store.observe_lane(
            kind,
            LaneObservationStamp {
                authority_epoch: flight.authority_epoch,
                generation: flight.control.generation,
                request_sequence: flight.sequence,
                started_at: flight.started_at,
                completed_at: flight.completed_at,
            },
            LaneObservation {
                epoch: challenge.epoch,
                answered: challenge.answered,
                fingerprint: &challenge.fingerprint,
                challenge: &response.body,
            },
            flight
                .lane_stamp
                .as_ref()
                .context("lane observation admission stamp missing")?,
        )?;
        // M2: Valid JSON with a regressed epoch is NOT usable; apply conservative read
        // backoff instead of resetting local backoff and spinning tight targeted GETs.
        self.evaluate_read(&flight.key, applied)?;
        if !applied {
            return Ok(None);
        }
        Ok(Some(challenge))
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

    pub(in crate::runtime) fn recovery_response(
        &mut self,
        op: &mut Operation,
        key: &ReadKey,
        response: &Response,
    ) -> Result<()> {
        if !self.store.read_current(key)? {
            return Ok(());
        }
        let ReadKey::Operation {
            operation_id,
            binding_revision,
            ..
        } = key
        else {
            return Ok(());
        };
        let Some(live) = self.store.operation(*operation_id)? else {
            return Ok(());
        };
        if Store::operation_read_key(&live).as_ref() != Some(key)
            || live.id != op.id
            || live.kind != op.kind
            || live.binding_revision != *binding_revision
            || live.binding_revision != op.binding_revision
            || live.job_id != op.job_id
            || live.txid != op.txid
        {
            return Ok(());
        }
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
        } else if op.job_id.is_some() {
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
        }
        Ok(())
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
            recovery.plan(&mut runtime, LaneId::Judge).unwrap();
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
                recovery.plan(&mut runtime, LaneId::Judge).unwrap();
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
            recovery.plan(&mut runtime, LaneId::Judge).unwrap();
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
        recovery.plan(&mut runtime, LaneId::Judge).unwrap();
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
}
