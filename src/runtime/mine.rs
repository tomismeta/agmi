use super::answer::challenge_matches;
use super::*;

struct ObservedChallenge {
    challenge: Challenge,
    observation: Observation,
}
#[derive(Default)]
pub(super) struct MineLane {
    read: Option<ChallengeReadSlot<Operation>>,
    observed: Option<ObservedChallenge>,
    pub(super) ready: Option<ReadyEffect>,
}
impl MineLane {
    pub(super) fn busy(&self) -> bool {
        self.read.is_some()
    }
    pub(super) fn has_read(&self) -> bool {
        self.read.is_some()
    }
    pub(super) fn read_source(&self) -> Option<u8> {
        match self.read.as_ref() {
            Some(ChallengeReadSlot::Targeted { .. }) => {
                Some(crate::runtime::read_adapter::SOURCE_TARGET)
            }
            Some(ChallengeReadSlot::Ordinary(_)) => {
                Some(crate::runtime::read_adapter::SOURCE_ORDINARY)
            }
            None => None,
        }
    }
    pub(super) fn probe_bid(
        &self,
        host: &super::host::HostContext,
        blocked_mask: u8,
    ) -> Result<super::registry::LaneProbeBid> {
        if self.read.is_some()
            || host.stopping()
            || !host.endpoint_class_open(crate::endpoints::Endpoint::Challenge, blocked_mask)
        {
            return Ok(super::registry::LaneProbeBid::NONE);
        }
        let ready_current = match self.ready.as_ref() {
            Some(ready) => host.scoped_ready_current(LaneId::Mine, ready)?,
            None => false,
        };
        let target = !ready_current
            && !host.discovery_backed_off(LaneId::Mine)?
            && host.active(LaneId::Mine)?
            && host.prepared_target_ready(LaneId::Mine)?;
        let ordinary_head = !target && host.discovery_allowed(LaneId::Mine)?;
        Ok(super::registry::LaneProbeBid {
            target,
            ordinary_immediate: false,
            ordinary_head,
        })
    }
    pub(super) fn ordinary_challenge_flight_id(&self) -> Option<u64> {
        match self.read.as_ref() {
            Some(ChallengeReadSlot::Ordinary(claim)) => Some(claim.flight_id),
            _ => None,
        }
    }
    pub(super) fn install_ordinary_challenge(&mut self, claim: ChallengeClaim) {
        debug_assert!(self.read.is_none());
        self.read = Some(ChallengeReadSlot::Ordinary(claim));
    }
    pub(super) fn install_targeted_challenge(&mut self, claim: ChallengeClaim, op: Operation) {
        debug_assert!(self.read.is_none());
        self.read = Some(ChallengeReadSlot::Targeted { claim, target: op });
    }
    pub(super) fn collect(&mut self, services: &mut MineServices<'_>) -> Result<()> {
        let _ = self.collect_with_idle_hint(services)?;
        Ok(())
    }

    pub(super) fn collect_with_idle_hint(
        &mut self,
        services: &mut MineServices<'_>,
    ) -> Result<Option<OrdinaryIdleHint>> {
        services.collect_reconciliation()?;
        if let Some(ChallengeReadSlot::Ordinary(claim)) = self.read.as_ref() {
            let Some(outcome) = services.take_settled_challenge(claim) else {
                return Ok(None);
            };
            let Some(ChallengeReadSlot::Ordinary(claim)) = self.read.take() else {
                unreachable!("ordinary mine challenge slot");
            };
            let (
                extension_seconds,
                source_epoch,
                source_fingerprint,
                evidence_until,
                elective_eligible,
                participation_limit_at,
            ) = if let Some((challenge, observation)) =
                services.finish_ordinary_challenge(&claim, &outcome)?
            {
                let ext = services.evaluate_mine_idle_extension(
                    &challenge,
                    &observation,
                    claim.shared_phase_locked,
                    outcome.completed_at,
                )?;
                let (elective, limit_at) = services.evaluate_mine_elective_idle(
                    &challenge,
                    &observation,
                    outcome.completed_at,
                )?;
                let epoch = challenge.epoch;
                let fp = challenge.fingerprint.clone();
                let valid_until = observation.admit_before_unix;
                self.observed = Some(ObservedChallenge {
                    challenge,
                    observation,
                });
                (ext, Some(epoch), Some(fp), valid_until, elective, limit_at)
            } else {
                services.withdraw_ordinary_idle_extension()?;
                (0, None, None, 0, false, None)
            };
            return Ok(Some(OrdinaryIdleHint {
                flight_id: claim.flight_id,
                shared_phase_locked: claim.shared_phase_locked,
                extension_seconds,
                started_at: outcome.started_at,
                completed_at: outcome.completed_at,
                evidence_until,
                source_epoch,
                source_fingerprint,
                source_sequence: claim.sequence,
                observation_stamp: claim.lane_stamp,
                elective_eligible,
                participation_limit_at,
            }));
        }
        let Some(ChallengeReadSlot::Targeted { claim, .. }) = self.read.as_ref() else {
            return Ok(None);
        };
        let Some(outcome) = services.take_settled_challenge(claim) else {
            return Ok(None);
        };
        let Some(ChallengeReadSlot::Targeted { claim, target: op }) = self.read.take() else {
            unreachable!("targeted mine challenge slot");
        };
        let Some((challenge, observation)) =
            services.finish_targeted_challenge(&claim, &outcome)?
        else {
            return Ok(None);
        };
        services.withdraw_ordinary_idle_extension()?;
        let binding = services.binding(&op)?;
        if !services.draft_current(&binding)? {
            return Ok(None);
        }
        let expected_prefix = format!("{}:", challenge.epoch);
        let supersession_detail =
            if op.strict_epoch != Some(challenge.epoch) || !op.key.starts_with(&expected_prefix) {
                Some("epoch_changed")
            } else {
                match <Input as serde::Deserialize>::deserialize(&op.request) {
                    Ok(input)
                        if challenge_matches(
                            &challenge,
                            &input.solver,
                            input.challenge_fingerprint.as_deref(),
                            false,
                        ) =>
                    {
                        None
                    }
                    Ok(_) => Some("challenge_changed"),
                    Err(_) => Some("request_invalid"),
                }
            };
        if supersession_detail.is_none() {
            self.ready =
                Some(services.emit_ready(crate::protocol::MineIntent, binding, observation)?);
        } else {
            services.retire_unsent_with_detail(
                &binding,
                "request_no_longer_current",
                supersession_detail,
            )?;
        }
        Ok(None)
    }
    pub(super) fn plan(&mut self, services: &mut MineServices<'_>) -> Result<()> {
        if let Some(ready) = self.ready.as_ref()
            && !services.ready_current(ready)?
        {
            self.ready = None;
        }
        if let Some(op) = services.preparation()?
            && self.ready.is_none()
            && services.active()?
        {
            if op.next_at > services.deadline_now() {
                services.record_wait_transition(op.id, "prepared_awaiting_operation_backoff");
            } else if self.read.is_none()
                && !services.has_staged_challenge()
                && services.can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
                && !services.discovery_backed_off()?
            {
                services.stage_targeted_prepared(op);
            } else if self.read.is_none()
                && !services.has_staged_challenge()
                && services.discovery_backed_off()?
            {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_backoff");
            } else {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_read");
            }
        }
        if self.read.is_none()
            && !services.has_staged_challenge()
            && services.discovery_allowed()?
        {
            services.stage_ordinary_discovery();
        }
        if !services.active()? || !services.effect_allowed() || services.has_preparation()? {
            return Ok(());
        }
        let Some(observed) = &self.observed else {
            return Ok(());
        };
        if !services.observation_current(&observed.observation)? {
            self.observed = None;
            return Ok(());
        }
        if services.begin_preparation(&observed.challenge, &observed.observation)? {
            self.observed = None;
        }
        Ok(())
    }
    pub(super) async fn cancel(
        &mut self,
        services: &mut MineServices<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut first_error: Option<anyhow::Error> = None;
        let mut record = |res: Result<()>| {
            if let Err(error) = res
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        };
        match self.read.take() {
            Some(ChallengeReadSlot::Ordinary(claim)) => {
                match services.cancel_challenge(claim, deadline, true).await {
                    Ok(Some((challenge, observation))) => {
                        self.observed = Some(ObservedChallenge {
                            challenge,
                            observation,
                        });
                    }
                    Ok(None) => {}
                    Err(err) => record(Err(err)),
                }
            }
            Some(ChallengeReadSlot::Targeted { claim, target: op }) => {
                match services.cancel_challenge(claim, deadline, false).await {
                    Ok(Some((challenge, observation))) => {
                        record(services.withdraw_ordinary_idle_extension());
                        if let Ok(binding) = services.binding(&op)
                            && services.draft_current(&binding).unwrap_or(false)
                        {
                            let expected_prefix = format!("{}:", challenge.epoch);
                            let supersession_detail = if op.strict_epoch != Some(challenge.epoch)
                                || !op.key.starts_with(&expected_prefix)
                            {
                                Some("epoch_changed")
                            } else {
                                match <Input as serde::Deserialize>::deserialize(&op.request) {
                                    Ok(input)
                                        if challenge_matches(
                                            &challenge,
                                            &input.solver,
                                            input.challenge_fingerprint.as_deref(),
                                            false,
                                        ) =>
                                    {
                                        None
                                    }
                                    Ok(_) => Some("challenge_changed"),
                                    Err(_) => Some("request_invalid"),
                                }
                            };
                            if supersession_detail.is_none() {
                                match services.emit_ready(
                                    crate::protocol::MineIntent,
                                    binding,
                                    observation,
                                ) {
                                    Ok(ready) => self.ready = Some(ready),
                                    Err(err) => record(Err(err)),
                                }
                            } else {
                                record(services.retire_unsent_with_detail(
                                    &binding,
                                    "request_no_longer_current",
                                    supersession_detail,
                                ));
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => record(Err(err)),
                }
            }
            None => {}
        }
        record(self.collect(services));
        record(services.cancel_reconciliation(deadline).await);
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
