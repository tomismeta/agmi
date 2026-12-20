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
    pub(super) fn install_ordinary_challenge(&mut self, claim: ChallengeClaim) {
        debug_assert!(self.read.is_none());
        self.read = Some(ChallengeReadSlot::Ordinary(claim));
    }
    pub(super) fn prepass_targeted_challenge(&mut self, host: &mut HostContext) {
        if let Some(slot) = self.read.as_mut() {
            slot.prepass_targeted(host);
        }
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
            let Some(outcome) = services.take_settled_ordinary_challenge(claim) else {
                return Ok(None);
            };
            let Some(ChallengeReadSlot::Ordinary(claim)) = self.read.take() else {
                unreachable!("ordinary mine challenge slot");
            };
            let extension_seconds = if let Some((challenge, observation)) =
                services.finish_ordinary_challenge(&claim, &outcome)?
            {
                let ext = services.evaluate_mine_idle_extension(
                    &challenge,
                    &observation,
                    claim.shared_phase_locked,
                    outcome.completed_at,
                )?;
                self.observed = Some(ObservedChallenge {
                    challenge,
                    observation,
                });
                ext
            } else {
                services.withdraw_ordinary_idle_extension()?;
                0
            };
            return Ok(Some(OrdinaryIdleHint {
                flight_id: claim.flight_id,
                shared_phase_locked: claim.shared_phase_locked,
                extension_seconds,
            }));
        }
        let Some((flight, op, result)) = ChallengeReadSlot::take_ready_targeted(&mut self.read)
        else {
            return Ok(None);
        };
        let class_settlement = result
            .as_ref()
            .ok()
            .and_then(|hosted| hosted.class_settlement.clone());
        let Some(response) = services.finish_read(&flight, result)? else {
            return Ok(None);
        };
        let Some(challenge) = services.observe_challenge(&flight, &response)? else {
            return Ok(None);
        };
        if let Some(settlement) = class_settlement {
            settlement.mark_valid();
        }
        // Targeted read may withdraw active idle relaxation (never grant or rebase).
        services.withdraw_ordinary_idle_extension()?;
        let observation = services.observation(&flight)?;
        let assessment = challenge_participation_assessment(
            LaneId::Mine,
            flight.completed_at,
            observation.admit_before_unix,
            challenge.answered,
        );
        services.participation(&observation, &assessment)?;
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
                && services.can_fresh(op.id, crate::runtime::host::FreshTarget::Prepared)
                && let Some(flight) = services.begin_targeted_discovery()?
            {
                services.consume_fresh(op.id, crate::runtime::host::FreshTarget::Prepared);
                self.read = Some(ChallengeReadSlot::targeted(flight, op));
                services.start_identity()?;
            } else if self.read.is_none() && services.discovery_backed_off()? {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_backoff");
            } else {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_read");
            }
        }
        if self.read.is_none() && services.discovery_allowed()? {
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
                match services.cancel_ordinary_challenge(claim, deadline).await {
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
            Some(ChallengeReadSlot::Targeted(mut slot)) => {
                slot.flight.abort(deadline).await;
                self.read = Some(ChallengeReadSlot::Targeted(slot));
                record(self.collect(services));
                if let Some(ChallengeReadSlot::Targeted(slot)) = self.read.take() {
                    record(services.cancel_read(&slot.flight));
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
