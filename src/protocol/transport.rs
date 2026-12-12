use super::{Protocol, Response, ResponseSource, project_wallet_facts};
use crate::{capability::LaneId, endpoints::Endpoint};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

// Private request/resource identifiers: deliberately not Debug or Deserialize.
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
            // Job capabilities and bound receipts are account recovery, even
            // where their route does not carry an X-Api-Key header.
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
    pub observed_at: i64,
    pub completed_at: i64,
}

#[derive(Clone, Default)]
pub(crate) struct HeaderRestrictionsSlot {
    slot: std::sync::Arc<std::sync::Mutex<Vec<RestrictionEvidence>>>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

impl HeaderRestrictionsSlot {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(&self, restrictions: Vec<RestrictionEvidence>) {
        if restrictions.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.slot.lock() {
            *guard = restrictions;
        }
        self.notify.notify_waiters();
    }

    pub(crate) fn take(&self) -> Vec<RestrictionEvidence> {
        self.slot
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) async fn wait_recorded(&self) {
        loop {
            let notified = self.notify.notified();
            if self.slot.lock().is_ok_and(|guard| !guard.is_empty()) {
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
    if !context.authenticated {
        return Vec::new();
    }
    let mut evidence = Vec::new();
    if let Some(delay) = header_delay {
        evidence.push(RestrictionEvidence {
            context: context.clone(),
            scope: RestrictionScope::AccountAuthenticated,
            basis: RestrictionBasis::ServerRetryAfter,
            observed_at,
            not_before: observed_at.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX)),
            server_minimum_seconds: Some(delay),
            policy: None,
            provenance: RestrictionProvenance::Request,
        });
    } else if status == 429 {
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
    /// A complete successful identity body may omit its chain, but a supplied
    /// chain must be valid before any account or chain mismatch is established.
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
            // The transport alone captures this target from a validated queued
            // response. Callers cannot retarget the scope or dispatch context.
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
        if !self.context.authenticated {
            return Vec::new();
        }
        let server_minimum = self.server_retry_minimum();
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

// Backoff origins round up so a whole-second deadline never retries early.
// Observation timestamps round down; they must not appear to come from the future.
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
mod tests {
    use super::super::classify_source;
    use super::*;
    use crate::{config::Config, protocol::ReadFailure};
    use serde_json::{Value, json};

    fn meta() -> RequestMeta {
        RequestMeta {
            request_id: "captured-request".into(),
            database_id: "journal".into(),
            authority_epoch: 7,
            owner: Some(LaneId::Answer),
            operation_id: Some("operation".into()),
            read_key: Some("job:1".into()),
            binding_revision: Some(1),
            dispatch_sequence: None,
        }
    }
    fn observed(
        endpoint: Endpoint,
        body: Value,
        status: u16,
        delay: Option<u64>,
    ) -> HostedResponse {
        let protocol = Protocol::new(&Config::default()).unwrap();
        HostedResponse {
            context: RequestContext::capture(&protocol, endpoint, Some("old-job"), meta()),
            response: Response {
                status,
                body,
                retry_after_seconds: delay,
                read_failure: None,
            },
            header_retry_after_seconds: delay,
            observed_at: 100,
            completed_at: 120,
        }
    }

    #[test]
    fn bare_429_uses_original_observation_and_versioned_local_basis() {
        let mut response = observed(Endpoint::Job, Value::Null, 429, None);
        response.response.read_failure = Some(ReadFailure::BodyInterrupted);
        let evidence = response.restrictions().pop().unwrap();
        assert_eq!(evidence.not_before, 130);
        assert_eq!(evidence.observed_at, 100);
        assert_eq!(evidence.basis, RestrictionBasis::LocalUnscoped429Cooldown);
        assert_eq!(evidence.server_minimum_seconds, None);
        assert_eq!(
            evidence.policy.as_deref(),
            Some("agmi.local_bare_429_cooldown.v1")
        );
        response.completed_at = 999;
        assert_eq!(response.restrictions()[0].not_before, 130);
        for delay in [None, Some(9)] {
            let anonymous = observed(Endpoint::ExplorerTx, Value::Null, 429, delay);
            assert_eq!(anonymous.response.retry_after_seconds, delay);
            assert_eq!(anonymous.authenticated_retry_minimum(), None);
            assert!(anonymous.restrictions().is_empty());
        }
    }

    #[test]
    fn queued_minimum_is_actual_resource_only_after_body_validation() {
        let mut response = observed(
            Endpoint::Job,
            json!({"job_id":"old-job","state":"queued"}),
            202,
            Some(90),
        );
        let evidence = response.restrictions().pop().unwrap();
        assert_eq!(
            evidence.scope,
            RestrictionScope::Resource {
                endpoint: Endpoint::Job,
                resource: "old-job".into()
            }
        );
        assert_eq!(evidence.context.meta.binding_revision, Some(1));
        assert_eq!(evidence.not_before, 190);
        for body in [
            Value::Null,
            json!({"job_id":"replacement-job"}),
            json!({"job_id":"old-job","state":"done"}),
            json!({"job_id":"old-job","txid":"a".repeat(64)}),
            json!({"error":"unavailable","job_id":"old-job"}),
        ] {
            response.response.body = body;
            assert_eq!(
                response.restrictions()[0].scope,
                RestrictionScope::AccountAuthenticated
            );
        }
        response.response.body = json!({"state":"running"});
        assert!(matches!(
            response.restrictions()[0].scope,
            RestrictionScope::Resource { .. }
        ));
        response.response.read_failure = Some(ReadFailure::BodyInterrupted);
        assert_eq!(
            response.restrictions()[0].scope,
            RestrictionScope::AccountAuthenticated
        );
    }

    #[test]
    fn exact_halt_minimum_does_not_expand_to_mine_or_reads() {
        let mut response = observed(
            Endpoint::Answer,
            json!({"error":super::super::HALT_MIDDLEWARE_ERROR}),
            503,
            Some(60),
        );
        assert_eq!(
            response.restrictions()[0].scope,
            RestrictionScope::AnswerJudgeEffects
        );
        response.context.endpoint = Endpoint::Mine;
        response.context.meta.owner = Some(LaneId::Mine);
        assert_eq!(
            response.restrictions()[0].scope,
            RestrictionScope::AccountAuthenticated
        );
    }

    #[tokio::test]
    async fn assembled_body_minimum_preserves_headerless_429_local_cooldown() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let protocol = Protocol::new(&config).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_headers(&mut stream).await;
            let body = r#"{"retry_after_seconds":7,"error":"limited"}"#;
            stream.write_all(format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream.write_all(body.as_bytes()).await.unwrap();
        });
        let result = protocol
            .get(
                Endpoint::Job,
                Some("old-job"),
                ReadDeadline::seconds(2).unwrap(),
                meta(),
            )
            .await
            .unwrap();
        let observed_through = observed_now();
        assert!(result.context.started_at <= observed_through);
        assert!(result.completed_at <= observed_through);
        assert_eq!(result.header_retry_after_seconds, None);
        assert_eq!(result.response.retry_after_seconds, Some(7));
        assert_eq!(
            result.authenticated_retry_minimum(),
            Some((30, RestrictionBasis::LocalUnscoped429Cooldown))
        );
        let restrictions = result.restrictions();
        assert_eq!(restrictions.len(), 2);
        let server_floor = restrictions
            .iter()
            .find(|item| item.basis == RestrictionBasis::ServerRetryAfter)
            .unwrap();
        assert_eq!(server_floor.server_minimum_seconds, Some(7));
        assert_eq!(server_floor.not_before, result.observed_at + 7);
        assert_eq!(server_floor.policy, None);
        let local_floor = restrictions
            .iter()
            .find(|item| item.basis == RestrictionBasis::LocalUnscoped429Cooldown)
            .unwrap();
        assert_eq!(local_floor.scope, RestrictionScope::AccountAuthenticated);
        assert_eq!(local_floor.server_minimum_seconds, None);
        assert_eq!(local_floor.not_before, result.observed_at + 30);
        assert_eq!(
            local_floor.policy.as_deref(),
            Some("agmi.local_bare_429_cooldown.v1")
        );
        let effective = restrictions
            .iter()
            .map(RestrictionEvidence::not_before)
            .max()
            .unwrap();
        assert!(effective >= result.observed_at + 30);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn assembled_bound_expiry_conflict_preserves_authenticated_retry_minimum() {
        use super::super::{BOUND_JOB_EXPIRY_CONFLICT, response_candidates, unknown};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let protocol = Protocol::with_key(
            &config,
            Some(reqwest::header::HeaderValue::from_static("pk_fixture")),
        )
        .unwrap();
        let cases = [
            (LaneId::Answer, "", "13", 13),
            (
                LaneId::Judge,
                "Retry-After: 9\r\n",
                r#"24,"retry_after_seconds":6"#,
                24,
            ),
            (
                LaneId::Answer,
                "Retry-After: 2\r\n",
                r#"19,"retry_after_seconds":"60""#,
                19,
            ),
            (LaneId::Judge, "Retry-After: 31\r\n", "8", 31),
            (
                LaneId::Answer,
                "Retry-After: 7\r\nRetry-After: 18446744073709551616\r\n",
                "8",
                u64::MAX,
            ),
        ];
        let server = tokio::spawn(async move {
            for (_, header, delays, _) in cases {
                let (mut stream, _) = listener.accept().await.unwrap();
                receive_headers(&mut stream).await;
                let body = format!(
                    concat!(
                        r#"{{"state":"expired","error":"job_expired","processed":true,"processed":false,"#,
                        r#""job_id":"other-job","txid":"{}","metadata":{{"retry_after_seconds":900}},"#,
                        r#""retry_after_seconds":{}}}"#,
                    ),
                    "a".repeat(64),
                    delays,
                );
                let reply = format!(
                    "HTTP/1.1 408 Request Timeout\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });

        for (kind, _, _, expected) in cases {
            let result = protocol
                .get(
                    Endpoint::Job,
                    Some("old-job"),
                    ReadDeadline::seconds(2).unwrap(),
                    RequestMeta {
                        owner: Some(kind),
                        ..meta()
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                result.response.read_failure,
                Some(super::super::ReadFailure::BoundJobExpiryConflict)
            );
            assert_eq!(
                classify_source(kind, &result.response, ResponseSource::BoundJob),
                unknown(BOUND_JOB_EXPIRY_CONFLICT),
            );
            let candidates = response_candidates(&result.response);
            assert!(candidates.job_id.is_none());
            assert!(candidates.transaction_ids.is_empty());

            let restrictions = result.restrictions();
            let [restriction] = restrictions.as_slice() else {
                panic!("expected exactly one authenticated retry restriction");
            };
            assert_eq!(restriction.scope, RestrictionScope::AccountAuthenticated);
            assert_eq!(restriction.basis, RestrictionBasis::ServerRetryAfter);
            assert_eq!(restriction.server_minimum_seconds, Some(expected));
            assert_eq!(
                restriction.not_before,
                result
                    .observed_at
                    .saturating_add(i64::try_from(expected).unwrap_or(i64::MAX))
            );
            assert_eq!(restriction.context.resource.as_deref(), Some("old-job"));
            assert_eq!(restriction.context.meta.binding_revision, Some(1));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn independent_owner_deadlines_bound_complete_bodies_including_mine() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut protocol = Protocol::new(&config).unwrap();
        protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
        protocol.address = "configured-account".into();
        let server = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                tasks.push(tokio::spawn(async move {
                    receive_headers(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 202 Accepted\r\nRetry-After: 9\r\nContent-Length: 20\r\nConnection: close\r\n\r\n").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1300)).await;
                    let _ = stream.write_all(b"{\"job_id\":\"old-job\"}").await;
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });
        let mut mine_meta = meta();
        mine_meta.owner = Some(LaneId::Mine);
        let payload = json!({});
        let mine = protocol
            .prepare_submission(
                LaneId::Mine,
                &payload,
                EffectDeadline::seconds(1).unwrap(),
                mine_meta,
            )
            .unwrap();
        let (short, long, mine) = tokio::join!(
            protocol.get(
                Endpoint::Job,
                Some("old-job"),
                ReadDeadline::seconds(1).unwrap(),
                meta()
            ),
            protocol.get(
                Endpoint::Job,
                Some("old-job"),
                ReadDeadline::seconds(3).unwrap(),
                meta()
            ),
            mine,
        );
        let short = short.unwrap();
        let long = long.unwrap();
        let mine = mine.unwrap();
        assert_eq!(short.response.read_failure, Some(ReadFailure::Timeout));
        assert_eq!(mine.response.read_failure, Some(ReadFailure::Timeout));
        assert_eq!(mine.context.method, "GET");
        assert_eq!(long.response.read_failure, None);
        assert_eq!(short.response.retry_after_seconds, Some(9));
        assert_eq!(
            short.restrictions()[0].scope,
            RestrictionScope::AccountAuthenticated
        );
        assert!(matches!(
            long.restrictions()[0].scope,
            RestrictionScope::Resource { .. }
        ));
        server.await.unwrap();
    }
}

#[cfg(test)]
mod authority_tests {
    use super::super::{Outcome, classify_source};
    use super::*;
    use crate::config::Config;

    #[cfg(unix)]
    #[test]
    fn credential_instance_survives_lane_reload_but_not_material_rotation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("credential");
        std::fs::write(&key, "pk_original_fixture").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut config = Config::default();
        config.network.credential_file = key.clone();
        let first = Protocol::new(&config).unwrap();
        config.capabilities.judge.timeouts.read_http_seconds += 1;
        let unchanged = Protocol::reload(&config, &first).unwrap();
        assert_eq!(first.credential_instance(), unchanged.credential_instance());
        std::fs::write(&key, "pk_rotated_fixture").unwrap();
        let rotated = Protocol::reload(&config, &unchanged).unwrap();
        assert_ne!(
            unchanged.credential_instance(),
            rotated.credential_instance()
        );
    }

    #[tokio::test]
    async fn prepared_effect_owns_request_without_polling_network() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut protocol = Protocol::new(&config).unwrap();
        protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
        protocol.address = "configured-account".into();
        let meta = RequestMeta {
            request_id: "effect".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Mine),
            operation_id: Some("mine".into()),
            read_key: None,
            binding_revision: None,
            dispatch_sequence: Some(1),
        };
        let payload = serde_json::json!({});
        let future = protocol
            .prepare_submission(
                LaneId::Mine,
                &payload,
                EffectDeadline::seconds(2).unwrap(),
                meta,
            )
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        drop(payload);
        drop(protocol);
        let task = tokio::spawn(future);
        let (mut stream, _) = listener.accept().await.unwrap();
        receive_headers(&mut stream).await;
        let body = r#"{"ok":true,"attested":0}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let response = task.await.unwrap().unwrap();
        assert_eq!(response.context.endpoint, Endpoint::Mine);
        assert_eq!(response.context.meta.dispatch_sequence, Some(1));
        assert_eq!(
            classify_source(LaneId::Mine, &response.response, ResponseSource::Submit),
            Outcome::Completed
        );
    }

    #[tokio::test]
    async fn idempotent_get_retries_once_on_stale_pooled_socket_but_mine_never_retries() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut protocol = Protocol::new(&config).unwrap();
        protocol.key = Some(reqwest::header::HeaderValue::from_static("pk_fixture"));
        protocol.address = "configured-account".into();

        // 1. Prime keep-alive pool with one successful GET /challenge, then drop the pooled
        //    connection immediately when the second GET arrives (simulating idle NAT/CDN close)
        //    and answer the transparent retry on a fresh socket.
        let challenge_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&challenge_hits);
        let server = tokio::spawn(async move {
            // Connection 1: serve request 1 (keep-alive), then close abruptly on request 2.
            let (mut s1, _) = listener.accept().await.unwrap();
            receive_headers(&mut s1).await;
            hits.fetch_add(1, Ordering::SeqCst);
            let body =
                r#"{"epoch":1,"words":["burn"],"min_chars":4,"max_chars":100,"answered":false}"#;
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // Read request 2 on the same socket and drop without replying (stale keep-alive EOF).
            receive_headers(&mut s1).await;
            hits.fetch_add(1, Ordering::SeqCst);
            drop(s1);

            // Connection 2 (retry): succeed.
            let (mut s2, _) = listener.accept().await.unwrap();
            receive_headers(&mut s2).await;
            hits.fetch_add(1, Ordering::SeqCst);
            s2.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // Connection 3 (Endpoint::Mine effectful GET): drop abruptly; MUST NOT retry.
            let (mut s3, _) = listener.accept().await.unwrap();
            receive_headers(&mut s3).await;
            hits.fetch_add(1, Ordering::SeqCst);
            drop(s3);

            // Confirm no retry connection arrives for Mine.
            let extra = tokio::time::timeout(Duration::from_millis(150), listener.accept()).await;
            assert!(
                extra.is_err(),
                "effectful GET /mine must never auto-retry on socket drop"
            );
        });

        let meta = |id: &str| RequestMeta {
            request_id: id.into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Answer),
            operation_id: None,
            read_key: None,
            binding_revision: None,
            dispatch_sequence: None,
        };
        let r1 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                meta("c1"),
            )
            .await
            .unwrap();
        assert_eq!(r1.response.status, 200);

        let r2 = protocol
            .get(
                Endpoint::Challenge,
                None,
                ReadDeadline::seconds(3).unwrap(),
                meta("c2"),
            )
            .await
            .expect(
                "idempotent GET /challenge should transparently retry once on stale socket drop",
            );
        assert_eq!(r2.response.status, 200);
        assert_eq!(challenge_hits.load(Ordering::SeqCst), 3);

        // Now test Endpoint::Mine (effectful GET): must fail immediately with zero retry.
        let mine_meta = RequestMeta {
            request_id: "m1".into(),
            database_id: "journal".into(),
            authority_epoch: 1,
            owner: Some(LaneId::Mine),
            operation_id: Some("mine-1".into()),
            read_key: None,
            binding_revision: None,
            dispatch_sequence: Some(1),
        };
        let mine_res = protocol
            .prepare_submission(
                LaneId::Mine,
                &serde_json::json!({}),
                EffectDeadline::seconds(3).unwrap(),
                mine_meta,
            )
            .unwrap()
            .await;
        assert!(
            mine_res.is_err(),
            "dropped Mine socket must error without retry"
        );
        server.await.unwrap();
        assert_eq!(challenge_hits.load(Ordering::SeqCst), 4);
    }
}
