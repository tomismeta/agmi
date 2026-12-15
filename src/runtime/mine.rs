use super::answer::challenge_matches;
use super::*;

struct ChallengeRead {
    flight: ReadFlight,
    target: Option<Operation>,
}
struct ObservedChallenge {
    challenge: Challenge,
    observation: Observation,
}
#[derive(Default)]
pub(super) struct MineLane {
    read: Option<ChallengeRead>,
    observed: Option<ObservedChallenge>,
    pub(super) ready: Option<ReadyEffect>,
}
impl MineLane {
    pub(super) fn busy(&self) -> bool {
        self.read.is_some()
    }
    pub(super) fn collect(&mut self, services: &mut MineServices<'_>) -> Result<()> {
        services.collect_reconciliation()?;
        let Some(read) = self.read.as_mut() else {
            return Ok(());
        };
        let Some(result) = read.flight.take() else {
            return Ok(());
        };
        let read = self.read.take().expect("mine read completion");
        let Some(response) = services.finish_read(&read.flight, result)? else {
            return Ok(());
        };
        let Some(challenge) = services.observe_challenge(&read.flight, &response)? else {
            return Ok(());
        };
        let observation = services.observation(&read.flight)?;
        services.participation(
            &observation,
            &json!({
                "source":"validated_challenge","observed_at":read.flight.completed_at,
                "valid_until":observation.admit_before_unix,"completeness":"single_challenge",
                "assessment_creates_model_work":false,"outcome":"unobserved"
            }),
        )?;
        if let Some(op) = read.target {
            let binding = services.binding(&op)?;
            if !services.draft_current(&binding)? {
                return Ok(());
            }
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
                self.ready =
                    Some(services.emit_ready(crate::protocol::MineIntent, binding, observation)?);
            } else {
                services.retire_unsent_with_detail(
                    &binding,
                    "request_no_longer_current",
                    supersession_detail,
                )?;
            }
        } else {
            self.observed = Some(ObservedChallenge {
                challenge,
                observation,
            });
        }
        Ok(())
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
            {
                if let Some(flight) = services.begin_discovery()? {
                    services.consume_fresh(op.id, crate::runtime::host::FreshTarget::Prepared);
                    self.read = Some(ChallengeRead {
                        flight,
                        target: Some(op),
                    });
                    services.start_identity()?;
                } else if services.discovery_backed_off()? {
                    services.record_wait_transition(op.id, "prepared_awaiting_preflight_backoff");
                } else {
                    services.record_wait_transition(op.id, "prepared_awaiting_preflight_read");
                }
            } else {
                services.record_wait_transition(op.id, "prepared_awaiting_preflight_read");
            }
        }
        if self.read.is_none()
            && services.discovery_allowed()?
            && let Some(flight) = services.begin_discovery()?
        {
            services.discovered()?;
            self.read = Some(ChallengeRead {
                flight,
                target: None,
            });
        }
        // Plan foreground discovery & prepared preflight BEFORE background
        // reconciliation so live work launches ahead of historical polling.
        services.poll_reconciliation()?;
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
        if let Some(read) = self.read.as_mut() {
            read.flight.abort(deadline).await;
        }
        record(self.collect(services));
        if let Some(read) = self.read.take() {
            record(services.cancel_read(&read.flight));
        }
        record(services.cancel_reconciliation(deadline).await);
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
