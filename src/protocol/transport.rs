use super::{Protocol, Response, ResponseSource, project_wallet_facts};
use crate::{capability::LaneId, endpoints::Endpoint, net::origins::RetryAdmissionFence};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub(crate) struct EffectDispatchCutoff {
    pub observation_admit_before: Option<Instant>,
    pub identity_permit_admit_before: Option<Instant>,
    pub stop: Option<tokio::sync::watch::Receiver<bool>>,
}

impl EffectDispatchCutoff {
    pub(super) fn allows_send(&self) -> bool {
        if self.stop.as_ref().is_some_and(|stop| *stop.borrow()) {
            return false;
        }
        let now = Instant::now();
        if self
            .observation_admit_before
            .is_some_and(|before| now >= before)
        {
            return false;
        }
        if self
            .identity_permit_admit_before
            .is_some_and(|before| now >= before)
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ReadDeadline(pub(super) Duration);
#[derive(Clone, Copy)]
pub(crate) struct EffectDeadline(pub(super) Duration);
fn duration(seconds: u64) -> Result<Duration> {
    let value = Duration::from_secs(seconds);
    ensure!(
        seconds > 0
            && std::time::Instant::now().checked_add(value).is_some()
            && i64::try_from(seconds).is_ok(),
        "invalid HTTP deadline"
    );
    Ok(value)
}
impl ReadDeadline {
    pub fn seconds(seconds: u64) -> Result<Self> {
        Ok(Self(duration(seconds)?))
    }
}
impl EffectDeadline {
    pub fn seconds(seconds: u64) -> Result<Self> {
        Ok(Self(duration(seconds)?))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RequestMeta {
    pub request_id: String,
    pub database_id: String,
    pub authority_epoch: u64,
    pub owner: Option<LaneId>,
    pub operation_id: Option<String>,
    pub read_key: Option<String>,
    pub binding_revision: Option<u64>,
    pub dispatch_sequence: Option<u64>,
}

#[derive(Clone, Serialize)]
#[non_exhaustive]
pub(crate) struct RequestContext {
    pub meta: RequestMeta,
    pub origin: String,
    pub chain: String,
    pub address: String,
    pub credential_reference: String,
    pub credential_instance: u64,
    pub endpoint: Endpoint,
    pub method: String,
    pub resource: Option<String>,
    pub authenticated: bool,
    pub started_at: i64,
    #[serde(skip)]
    started_monotonic: Instant,
}
impl RequestContext {
    pub(crate) fn capture(
        protocol: &Protocol,
        endpoint: Endpoint,
        parameter: Option<&str>,
        meta: RequestMeta,
    ) -> Self {
        Self {
            meta,
            origin: protocol.origin.origin().ascii_serialization(),
            chain: protocol.chain.clone(),
            address: protocol.address.clone(),
            credential_reference: protocol.credential_reference.clone(),
            credential_instance: protocol.credential_instance,
            endpoint,
            method: endpoint.method().as_str().to_owned(),
            resource: parameter.map(str::to_owned),
            authenticated: endpoint.authenticated()
                || matches!(endpoint, Endpoint::Job | Endpoint::Receipt),
            started_at: observed_now(),
            started_monotonic: Instant::now(),
        }
    }

    pub(super) fn monotonic_observed_at(&self) -> i64 {
        let elapsed = i64::try_from(self.started_monotonic.elapsed().as_secs()).unwrap_or(i64::MAX);
        let floor = self.started_at.saturating_add(elapsed);
        retry_observed_now().max(floor)
    }

    pub(super) fn monotonic_completed_at(&self) -> i64 {
        let elapsed = i64::try_from(self.started_monotonic.elapsed().as_secs()).unwrap_or(i64::MAX);
        let floor = self.started_at.saturating_add(elapsed);
        observed_now().max(floor)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct HostedResponse {
    pub context: RequestContext,
    pub response: Response,
    pub header_retry_after_seconds: Option<u64>,
    #[serde(default)]
    pub header_retry_after_invalid: bool,
    pub observed_at: i64,
    pub completed_at: i64,
    #[serde(skip)]
    pub(crate) class_settlement: Option<Arc<crate::net::origins::ClassSettlement>>,
}

pub(crate) type HeaderIngest = Box<dyn FnOnce(&[RestrictionEvidence]) -> Result<()> + Send>;

#[derive(Default)]
struct HeaderRestrictionsInner {
    slot: Mutex<Vec<RestrictionEvidence>>,
    ingest_on_receipt: Mutex<Option<HeaderIngest>>,
    #[cfg(test)]
    notify: tokio::sync::Notify,
    pending_fence: Mutex<Option<Arc<RetryAdmissionFence>>>,
    ingest_failed: AtomicBool,
}

#[derive(Clone, Default)]
pub(crate) struct HeaderRestrictionsSlot {
    inner: Arc<HeaderRestrictionsInner>,
}

impl HeaderRestrictionsSlot {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_header_ingest(ingest: HeaderIngest) -> Self {
        Self {
            inner: Arc::new(HeaderRestrictionsInner {
                ingest_on_receipt: Mutex::new(Some(ingest)),
                ..Default::default()
            }),
        }
    }

    // No await between receipt and commit: aborting the body must not lose a floor.
    // Leave evidence in the slot and leave the retry fence pending until authoritative
    // assembled settlement or confirmed producer-stop drain completes.
    pub(super) fn persist_header(&self) -> Result<()> {
        let Some(ingest) = self
            .inner
            .ingest_on_receipt
            .lock()
            .map_err(|_| anyhow::anyhow!("restriction ingester poisoned"))?
            .take()
        else {
            return Ok(());
        };
        let evidence = self
            .inner
            .slot
            .lock()
            .map_err(|_| anyhow::anyhow!("restriction evidence poisoned"))?;
        if !evidence.is_empty() {
            ingest(&evidence)?;
        }
        Ok(())
    }

    pub(crate) fn record_with_fence(
        &self,
        restrictions: Vec<RestrictionEvidence>,
        fence: &Arc<RetryAdmissionFence>,
        restriction_signal: bool,
    ) {
        let should_fence = !restrictions.is_empty() || restriction_signal;
        if should_fence && let Ok(mut pending) = self.inner.pending_fence.lock() {
            if pending.is_none() {
                fence.note_restriction_received();
                *pending = Some(Arc::clone(fence));
            } else {
                fence.note_restriction_received();
                fence.acknowledge_restriction_drained();
            }
        }
        if restrictions.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.inner.slot.lock() {
            *guard = restrictions;
        }
        #[cfg(test)]
        self.inner.notify.notify_waiters();
    }

    pub(crate) fn peek_evidence(&self) -> Vec<RestrictionEvidence> {
        self.inner
            .slot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub(crate) fn take_evidence(&self) -> Vec<RestrictionEvidence> {
        self.inner
            .slot
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }

    pub(crate) fn acknowledge_fence(&self) {
        if self.inner.ingest_failed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut pending) = self.inner.pending_fence.lock()
            && let Some(fence) = pending.take()
        {
            fence.acknowledge_restriction_drained();
        }
    }

    pub(crate) fn poison_fence_on_ingest_failure(&self) {
        self.inner.ingest_failed.store(true, Ordering::Release);
        if let Ok(guard) = self.inner.pending_fence.lock()
            && let Some(fence) = guard.as_ref()
        {
            fence.revoke_authority();
        }
    }

    pub(crate) fn ingest_failed(&self) -> bool {
        self.inner.ingest_failed.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) async fn wait_recorded(&self) {
        loop {
            let notified = self.inner.notify.notified();
            if self.inner.slot.lock().is_ok_and(|guard| !guard.is_empty()) {
                return;
            }
            notified.await;
        }
    }
}

pub(super) fn header_restrictions(
    context: &RequestContext,
    status: u16,
    header_delay: Option<u64>,
    observed_at: i64,
) -> Vec<RestrictionEvidence> {
    let mut evidence = Vec::new();
    if let Some(delay) = header_delay {
        let scope = if context.authenticated {
            RestrictionScope::AccountAuthenticated
        } else if context.endpoint == Endpoint::ExplorerTx
            && matches!(status, 429 | 503)
            && let Some(id) = context
                .resource
                .as_deref()
                .filter(|id| super::valid_txid(id))
        {
            RestrictionScope::Resource {
                endpoint: Endpoint::ExplorerTx,
                resource: id.to_owned(),
            }
        } else {
            return evidence;
        };
        evidence.push(RestrictionEvidence {
            context: context.clone(),
            scope,
            basis: RestrictionBasis::ServerRetryAfter,
            observed_at,
            not_before: observed_at.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX)),
            server_minimum_seconds: Some(delay),
            policy: None,
            provenance: RestrictionProvenance::Request,
        });
    } else if context.authenticated && status == 429 {
        evidence.push(RestrictionEvidence {
            context: context.clone(),
            scope: RestrictionScope::AccountAuthenticated,
            basis: RestrictionBasis::LocalUnscoped429Cooldown,
            observed_at,
            not_before: observed_at.saturating_add(30),
            server_minimum_seconds: None,
            policy: Some("agmi.local_bare_429_cooldown.v1".to_owned()),
            provenance: RestrictionProvenance::Request,
        });
    }
    evidence
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub(crate) enum RestrictionScope {
    AccountAuthenticated,
    Resource {
        endpoint: Endpoint,
        resource: String,
    },
    AnswerJudgeEffects,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RestrictionBasis {
    ServerRetryAfter,
    LocalUnscoped429Cooldown,
}

pub(crate) enum HostedIdentityBody<'a> {
    Verified(&'a str),
    Invalid,
    Mismatch,
}

impl Response {
    pub(crate) fn hosted_identity_body(
        &self,
        expected_address: Option<&str>,
        expected_chain: &str,
    ) -> HostedIdentityBody<'_> {
        use crate::config::{safe_segment, valid_address};
        use HostedIdentityBody::*;

        if super::failed(&self.body)
            || ["ok", "success"].iter().any(|field| {
                self.body
                    .get(field)
                    .is_some_and(|value| value.as_bool() != Some(true))
            })
        {
            return Invalid;
        }
        let Some(address) = self
            .body
            .get("address")
            .and_then(serde_json::Value::as_str)
            .filter(|address| valid_address(address))
        else {
            return Invalid;
        };
        let chain = match self.body.get("chain_id") {
            Some(value) => match value.as_str().filter(|chain| safe_segment(chain, 64)) {
                Some(chain) => Some(chain),
                None => return Invalid,
            },
            None => None,
        };
        if expected_address.is_some_and(|expected| address != expected)
            || chain.is_some_and(|chain| chain != expected_chain)
        {
            Mismatch
        } else {
            Verified(address)
        }
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum RestrictionProvenance {
    Request,
    QueuedSubmission,
}

#[derive(Clone, Serialize)]
pub(crate) struct RestrictionEvidence {
    context: RequestContext,
    scope: RestrictionScope,
    basis: RestrictionBasis,
    observed_at: i64,
    not_before: i64,
    server_minimum_seconds: Option<u64>,
    policy: Option<String>,
    provenance: RestrictionProvenance,
}

impl RestrictionEvidence {
    pub fn context(&self) -> &RequestContext {
        &self.context
    }
    pub fn scope(&self) -> &RestrictionScope {
        &self.scope
    }
    pub fn basis(&self) -> RestrictionBasis {
        self.basis
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn not_before(&self) -> i64 {
        self.not_before
    }
    pub(crate) fn server_minimum_seconds(&self) -> Option<u64> {
        self.server_minimum_seconds
    }
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    pub(crate) fn resource_matches_context(&self) -> bool {
        let RestrictionScope::Resource { endpoint, resource } = &self.scope else {
            return false;
        };
        match self.provenance {
            RestrictionProvenance::Request => {
                *endpoint == self.context.endpoint
                    && self.context.resource.as_deref() == Some(resource.as_str())
            }
            RestrictionProvenance::QueuedSubmission => {
                *endpoint == Endpoint::Job
                    && matches!(
                        (self.context.meta.owner, self.context.endpoint),
                        (Some(LaneId::Answer), Endpoint::Answer)
                            | (Some(LaneId::Judge), Endpoint::Grade)
                            | (Some(LaneId::Mine), Endpoint::Mine)
                    )
                    && self
                        .context
                        .meta
                        .operation_id
                        .as_deref()
                        .is_some_and(|id| !id.is_empty())
                    && self
                        .context
                        .meta
                        .dispatch_sequence
                        .is_some_and(|value| value > 0)
            }
        }
    }
}

impl HostedResponse {
    fn server_retry_minimum(&self) -> Option<u64> {
        let body_delay = (self.response.read_failure.is_none() && self.response.body.is_object())
            .then(|| {
                self.response
                    .body
                    .get("retry_after_seconds")
                    .and_then(serde_json::Value::as_u64)
            })
            .flatten();
        crate::decision::outcome::minimum(
            crate::decision::outcome::minimum(
                self.header_retry_after_seconds,
                self.response.retry_after_seconds,
            ),
            body_delay,
        )
    }

    pub(crate) fn authenticated_retry_minimum(&self) -> Option<(u64, RestrictionBasis)> {
        if !self.context.authenticated {
            return None;
        }
        let server_minimum = self.server_retry_minimum();
        let headerless_429 =
            self.response.status == 429 && self.header_retry_after_seconds.is_none();
        if headerless_429 {
            match server_minimum {
                Some(delay) if delay >= 30 => Some((delay, RestrictionBasis::ServerRetryAfter)),
                _ => Some((30, RestrictionBasis::LocalUnscoped429Cooldown)),
            }
        } else {
            server_minimum.map(|delay| (delay, RestrictionBasis::ServerRetryAfter))
        }
    }

    pub(crate) fn restrictions(&self) -> Vec<RestrictionEvidence> {
        let server_minimum = self.server_retry_minimum();
        if !self.context.authenticated {
            return header_restrictions(
                &self.context,
                self.response.status,
                server_minimum,
                self.observed_at,
            );
        }
        let headerless_429 =
            self.response.status == 429 && self.header_retry_after_seconds.is_none();
        let mut evidence = Vec::new();
        if let Some(delay) = server_minimum {
            let (scope, provenance) = self.wallet_outcome_scope().unwrap_or((
                RestrictionScope::AccountAuthenticated,
                RestrictionProvenance::Request,
            ));
            evidence.push(RestrictionEvidence {
                context: self.context.clone(),
                scope,
                basis: RestrictionBasis::ServerRetryAfter,
                observed_at: self.observed_at,
                not_before: self
                    .observed_at
                    .saturating_add(i64::try_from(delay).unwrap_or(i64::MAX)),
                server_minimum_seconds: Some(delay),
                policy: None,
                provenance,
            });
        }
        if headerless_429 {
            evidence.push(RestrictionEvidence {
                context: self.context.clone(),
                scope: RestrictionScope::AccountAuthenticated,
                basis: RestrictionBasis::LocalUnscoped429Cooldown,
                observed_at: self.observed_at,
                not_before: self.observed_at.saturating_add(30),
                server_minimum_seconds: None,
                policy: Some("agmi.local_bare_429_cooldown.v1".to_owned()),
                provenance: RestrictionProvenance::Request,
            });
        }
        evidence
    }

    fn wallet_outcome_scope(&self) -> Option<(RestrictionScope, RestrictionProvenance)> {
        use crate::decision::outcome::Scope;
        let kind = self.context.meta.owner?;
        let source = if self.context.endpoint == Endpoint::Job {
            ResponseSource::BoundJob
        } else if self.context.endpoint.is_effect() {
            ResponseSource::Submit
        } else {
            return None;
        };
        let expected_job = (source == ResponseSource::BoundJob)
            .then_some(self.context.resource.as_deref())
            .flatten();
        let bound_current = source == ResponseSource::Submit || expected_job.is_some();
        let (facts, _, _) = project_wallet_facts(
            kind,
            &self.response,
            source,
            expected_job,
            bound_current,
            false,
        );
        let result = crate::decision::outcome::decide(&facts);
        match result.scope {
            Scope::Resource => {
                let resource = match source {
                    ResponseSource::Submit => self
                        .response
                        .body
                        .get("job_id")
                        .and_then(serde_json::Value::as_str)?
                        .to_owned(),
                    ResponseSource::BoundJob => expected_job?.to_owned(),
                };
                let provenance = if self.context.endpoint.is_effect() {
                    RestrictionProvenance::QueuedSubmission
                } else {
                    RestrictionProvenance::Request
                };
                Some((
                    RestrictionScope::Resource {
                        endpoint: Endpoint::Job,
                        resource,
                    },
                    provenance,
                ))
            }
            Scope::AnswerJudgeEffects => Some((
                RestrictionScope::AnswerJudgeEffects,
                RestrictionProvenance::Request,
            )),
            Scope::Account | Scope::None => None,
        }
    }
}

pub(super) fn observed_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}

pub(super) fn retry_observed_now() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(elapsed.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(elapsed.subsec_nanos() != 0))
}

#[cfg(test)]
async fn receive_headers(stream: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let mut request = [0; 4096];
    let mut used: usize = 0;
    loop {
        let received = stream.read(&mut request[used..]).await.unwrap();
        assert!(received > 0, "fixture request closed before its headers");
        let start = used.saturating_sub(3);
        used += received;
        if request[start..used]
            .windows(4)
            .any(|bytes| bytes == b"\r\n\r\n")
        {
            return;
        }
        assert!(
            used < request.len(),
            "fixture request headers exceeded buffer"
        );
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
