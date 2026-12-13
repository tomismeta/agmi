//! Hosted API compatibility is based on <https://minepoa.com/go.md>,
//! <https://minepoa.com/openapi.yaml> and <https://minepoa.com/client/poa.mjs>.
//! HTTP success is not ledger finality. Unknown write outcomes never authorize replay.
use crate::capability::LaneId;
use crate::config::{Config, safe_segment};
use crate::endpoints::{ApiEndpoints, Endpoint};
use anyhow::{Result, ensure};
use reqwest::{
    Client, Url,
    header::{HeaderValue, RETRY_AFTER},
};
use serde::{Deserialize, Serialize, de};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path,
    time::{Duration, SystemTime},
};

pub mod reports;
mod transport;
use std::sync::atomic::{AtomicU64, Ordering};
pub(crate) use transport::HostedIdentityBody;
pub(crate) use transport::{
    EffectDeadline, HeaderRestrictionsSlot, HostedResponse, ReadDeadline, RequestContext,
    RequestMeta, RestrictionBasis, RestrictionEvidence, RestrictionScope,
};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TEXT_CHARS: usize = 16384;
pub(crate) const MAX_CHALLENGE_ANSWER_CHARS: usize = 10_000;
pub(crate) const MAX_CHALLENGE_WORD_BYTES: usize = 128;

/// Role-specific validation tokens; canonical payload ownership remains in the journal.
pub(crate) struct AnswerIntent(());
pub(crate) struct GradeIntent(());
pub(crate) struct MineIntent;
impl AnswerIntent {
    pub(crate) fn new(payload: &Value) -> Result<Self> {
        validate_payload(LaneId::Answer, payload)?;
        Ok(Self(()))
    }

    /// Validate an Answer payload AND verify the actual outgoing answer satisfies the live
    /// challenge's UTF-16 length bounds and required seed words (`None` on mismatch).
    pub(crate) fn new_for_challenge(
        payload: &Value,
        challenge: &Challenge,
    ) -> Result<Option<Self>> {
        validate_payload(LaneId::Answer, payload)?;
        let Some(answer) = payload.get("answer").and_then(Value::as_str) else {
            return Ok(None);
        };
        let length = answer.encode_utf16().count();
        if length < challenge.min_chars
            || length > challenge.max_chars
            || !has_required_words(answer, &challenge.words)
        {
            return Ok(None);
        }
        Ok(Some(Self(())))
    }
}
impl GradeIntent {
    /// Validate a Grade payload AND verify its canonical target assignment matches the
    /// observed assignment that authorized readiness (`None` when targeting a different ID).
    pub(crate) fn new_for_assignment(
        payload: &Value,
        expected_assignment: &str,
    ) -> Result<Option<Self>> {
        validate_payload(LaneId::Judge, payload)?;
        let expected = canonical_txid(expected_assignment)?;
        let payload_assignment = payload
            .get("assignment")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("grade payload assignment missing"))?;
        if canonical_txid(payload_assignment)? != expected {
            return Ok(None);
        }
        Ok(Some(Self(())))
    }
}
pub(crate) enum EffectIntent {
    Answer(AnswerIntent),
    Grade(GradeIntent),
    Mine(MineIntent),
}
impl EffectIntent {
    pub(crate) fn lane(&self) -> LaneId {
        match self {
            Self::Answer(_) => LaneId::Answer,
            Self::Grade(_) => LaneId::Judge,
            Self::Mine(_) => LaneId::Mine,
        }
    }
    pub(crate) fn endpoint(&self) -> Endpoint {
        match self {
            Self::Answer(_) => Endpoint::Answer,
            Self::Grade(_) => Endpoint::Grade,
            Self::Mine(_) => Endpoint::Mine,
        }
    }
    pub(crate) fn prepare_with_header_slot(
        &self,
        protocol: &Protocol,
        payload: &Value,
        deadline: EffectDeadline,
        meta: RequestMeta,
        header_slot: HeaderRestrictionsSlot,
    ) -> Result<impl Future<Output = Result<HostedResponse>> + Send + 'static + use<>> {
        protocol.prepare_submission_with_slot(
            self.lane(),
            payload,
            deadline,
            meta,
            Some(header_slot),
        )
    }
}
const HALT_MIDDLEWARE_ERROR: &str = "endpoint temporarily halted — API hardening in progress";
pub(crate) const BOUND_JOB_EXPIRY_CONFLICT: &str = "bound_job_expiry_conflict";

/// Bounded diagnostics only; these categories never establish a write outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadFailure {
    Timeout,
    Connect,
    Request,
    BodyInterrupted,
    ResponseTooLarge,
    InvalidJson,
    CredentialEchoRedacted,
    BoundJobExpiryConflict,
}

impl ReadFailure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Request => "request",
            Self::BodyInterrupted => "body_interrupted",
            Self::ResponseTooLarge => "response_too_large",
            Self::InvalidJson => "invalid_json",
            Self::CredentialEchoRedacted => "credential_echo_redacted",
            Self::BoundJobExpiryConflict => BOUND_JOB_EXPIRY_CONFLICT,
        }
    }
}

impl std::fmt::Display for ReadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for ReadFailure {}

pub(crate) fn transport_failure(error: &anyhow::Error) -> ReadFailure {
    error
        .downcast_ref::<ReadFailure>()
        .copied()
        .unwrap_or(ReadFailure::Request)
}

fn request_failure(error: &reqwest::Error) -> ReadFailure {
    if error.is_timeout() {
        ReadFailure::Timeout
    } else if error.is_connect() {
        ReadFailure::Connect
    } else {
        ReadFailure::Request
    }
}

pub(crate) struct RawResponse {
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
    pub retry_after_invalid: bool,
    pub bytes: Vec<u8>,
}

pub(crate) async fn complete_raw_response(request: reqwest::RequestBuilder) -> Result<RawResponse> {
    let mut response = request
        .send()
        .await
        .map_err(|error| anyhow::Error::new(request_failure(&error)))?;
    let status = response.status().as_u16();
    let (retry_after_seconds, retry_after_invalid) =
        parse_retry_after_headers_at(response.headers(), SystemTime::now());
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(ReadFailure::ResponseTooLarge.into());
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_RESPONSE_BYTES - bytes.len() => {
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Ok(Some(_)) => return Err(ReadFailure::ResponseTooLarge.into()),
            Err(error) => {
                return Err(if error.is_timeout() {
                    ReadFailure::Timeout
                } else {
                    ReadFailure::BodyInterrupted
                }
                .into());
            }
        }
    }
    Ok(RawResponse {
        status,
        retry_after_seconds,
        retry_after_invalid,
        bytes,
    })
}

// Deliberately no Debug: authentication and queued-job identifiers must not enter logs.
pub(crate) struct Protocol {
    client: Client,
    credential_reference: String,
    credential_instance: u64,
    origin: Url,
    api: ApiEndpoints,
    chain: String,
    address: String,
    key: Option<HeaderValue>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Response {
    pub status: u16,
    pub body: Value,
    pub retry_after_seconds: Option<u64>,
    #[serde(default)]
    pub read_failure: Option<ReadFailure>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Queued {
        job_id: String,
    },
    Included {
        txid: String,
    },
    Rejected {
        code: String,
    },
    /// Terminal processed rejection is not proof of unchanged nonce.
    ProcessedRejected {
        code: String,
        next_nonce: Option<u64>,
    },
    Retry {
        after_seconds: u64,
    },
    Expired,
    Unknown {
        reason: String,
    },
    Completed,
}

/// BoundJob is valid only when the identifier was durably learned from this
/// operation's submit response. An operator-supplied capability is not binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResponseSource {
    Submit,
    BoundJob,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MiningEvidence {
    pub ok: bool,
    pub attested: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct DiagnosticEvidence {
    pub stage: ResponseSource,
    pub route: LaneId,
    pub status: Option<u16>,
    pub reason: String,
    pub retry_after_seconds: Option<u64>,
    pub shape: String,
    /// Diagnostic vocabulary only; it never grants retry or recovery authority.
    #[serde(default)]
    pub error_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mining: Option<MiningEvidence>,
}

/// Private, untrusted leads only. Deliberately no Debug: job IDs are bearer
/// capabilities. This type must not enter public events/health or authorize
/// reconciliation. Keep it separate from the dispatch's proven identifiers.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct ResponseCandidates {
    pub job_id: Option<String>,
    pub transaction_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceCoverage {
    #[default]
    Missing,
    /// Supplied by the selected row; not a claim of exhaustive author history.
    Supplied,
    Truncated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthorPrior {
    pub epoch: u64,
    pub answer_txid: String,
    pub answer_text: String,
    pub seed_words: Vec<String>,
    pub text_truncated: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthorHistory {
    pub entries: Vec<AuthorPrior>,
    pub coverage: EvidenceCoverage,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Challenge {
    pub epoch: u64,
    pub words: Vec<String>,
    pub answered: bool,
    pub min_chars: usize,
    pub max_chars: usize,
    pub fingerprint: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Assignment {
    pub id: String,
    pub epoch: u64,
    pub answer: String,
    pub words: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub author_prior: AuthorHistory,
}
#[derive(Debug)]
pub(crate) struct CredentialFormatError;

impl CredentialFormatError {
    pub(crate) const MESSAGE: &str = "Hosted API key format is invalid. Paste only pk_ followed by letters, digits, '-' or '_', without quotes, spaces, extra lines or terminal control characters.";
}

impl std::fmt::Display for CredentialFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for CredentialFormatError {}

struct QueryRequest<'a> {
    endpoint: Endpoint,
    parameter: Option<&'a str>,
    payload: Option<&'a Value>,
    page: Option<(u64, u64)>,
    deadline: Duration,
    meta: RequestMeta,
    header_slot: Option<HeaderRestrictionsSlot>,
}

impl Protocol {
    pub fn new(config: &Config) -> Result<Self> {
        config.validate()?;
        let key = if config.network.credential_file.as_os_str().is_empty() {
            None
        } else {
            Some(read_credential(&config.network.credential_file)?)
        };
        Self::with_key(config, key)
    }

    /// Read-only administration can validate a replacement without persisting it.
    pub(crate) fn with_credential(config: &Config, bytes: &[u8]) -> Result<Self> {
        config.validate()?;
        Self::with_key(config, Some(parse_credential(bytes)?))
    }

    /// Reloading an unchanged credential retains its opaque authority instance
    /// and reuses the existing HTTP client / TLS root store.
    pub(crate) fn reload(config: &Config, previous: &Self) -> Result<Self> {
        config.validate()?;
        let key = if config.network.credential_file.as_os_str().is_empty() {
            None
        } else {
            Some(read_credential(&config.network.credential_file)?)
        };
        let mut protocol = Self::with_key_and_client(config, key, Some(previous.client.clone()))?;
        if protocol.key == previous.key {
            protocol.credential_instance = previous.credential_instance;
        }
        Ok(protocol)
    }

    pub(crate) fn credential_instance(&self) -> u64 {
        self.credential_instance
    }

    fn with_key(config: &Config, key: Option<HeaderValue>) -> Result<Self> {
        Self::with_key_and_client(config, key, None)
    }

    fn with_key_and_client(
        config: &Config,
        key: Option<HeaderValue>,
        existing_client: Option<Client>,
    ) -> Result<Self> {
        static NEXT_CREDENTIAL_INSTANCE: AtomicU64 = AtomicU64::new(1);
        let client = match existing_client {
            Some(client) => client,
            None => crate::net::client(crate::net::ClientKind::Hosted)?,
        };
        Ok(Self {
            client,
            credential_reference: config
                .network
                .credential_file
                .to_string_lossy()
                .into_owned(),
            credential_instance: NEXT_CREDENTIAL_INSTANCE.fetch_add(1, Ordering::Relaxed),
            origin: config.network.origin()?,
            api: config.network.api.clone(),
            chain: config.network.chain.clone(),
            address: config.network.address.clone(),
            key,
        })
    }
    pub async fn get(
        &self,
        endpoint: Endpoint,
        parameter: Option<&str>,
        deadline: ReadDeadline,
        meta: RequestMeta,
    ) -> Result<HostedResponse> {
        self.get_with_slot(endpoint, parameter, deadline, meta, None)
            .await
    }

    pub(crate) async fn get_with_header_slot(
        &self,
        endpoint: Endpoint,
        parameter: Option<&str>,
        deadline: ReadDeadline,
        meta: RequestMeta,
        header_slot: HeaderRestrictionsSlot,
    ) -> Result<HostedResponse> {
        self.get_with_slot(endpoint, parameter, deadline, meta, Some(header_slot))
            .await
    }

    async fn get_with_slot(
        &self,
        endpoint: Endpoint,
        parameter: Option<&str>,
        deadline: ReadDeadline,
        meta: RequestMeta,
        header_slot: Option<HeaderRestrictionsSlot>,
    ) -> Result<HostedResponse> {
        ensure!(
            !endpoint.is_effect(),
            "effect endpoint is not a read permission"
        );
        if matches!(
            endpoint,
            Endpoint::AddressAssignments | Endpoint::ExplorerAddress | Endpoint::Established
        ) {
            ensure!(
                !self.address.is_empty() && parameter == Some(self.address.as_str()),
                "read endpoint belongs to a different account"
            );
        }
        self.request_query(QueryRequest {
            endpoint,
            parameter,
            payload: None,
            page: None,
            deadline: deadline.0,
            meta,
            header_slot,
        })?
        .await
    }

    #[cfg(test)]
    pub(crate) async fn assignment_page(
        &self,
        offset: u64,
        limit: u64,
        deadline: ReadDeadline,
        meta: RequestMeta,
    ) -> Result<HostedResponse> {
        self.assignment_page_with_slot(offset, limit, deadline, meta, None)
            .await
    }

    pub(crate) async fn assignment_page_with_header_slot(
        &self,
        offset: u64,
        limit: u64,
        deadline: ReadDeadline,
        meta: RequestMeta,
        header_slot: HeaderRestrictionsSlot,
    ) -> Result<HostedResponse> {
        self.assignment_page_with_slot(offset, limit, deadline, meta, Some(header_slot))
            .await
    }

    async fn assignment_page_with_slot(
        &self,
        offset: u64,
        limit: u64,
        deadline: ReadDeadline,
        meta: RequestMeta,
        header_slot: Option<HeaderRestrictionsSlot>,
    ) -> Result<HostedResponse> {
        ensure!((1..=100).contains(&limit), "invalid inventory page bounds");
        self.request_query(QueryRequest {
            endpoint: Endpoint::Assignments,
            parameter: None,
            payload: None,
            page: Some((offset, limit)),
            deadline: deadline.0,
            meta,
            header_slot,
        })?
        .await
    }

    #[cfg(test)]
    fn prepare_submission(
        &self,
        kind: LaneId,
        payload: &Value,
        deadline: EffectDeadline,
        meta: RequestMeta,
    ) -> Result<impl Future<Output = Result<HostedResponse>> + Send + 'static + use<>> {
        self.prepare_submission_with_slot(kind, payload, deadline, meta, None)
    }

    fn prepare_submission_with_slot(
        &self,
        kind: LaneId,
        payload: &Value,
        deadline: EffectDeadline,
        meta: RequestMeta,
        header_slot: Option<HeaderRestrictionsSlot>,
    ) -> Result<impl Future<Output = Result<HostedResponse>> + Send + 'static + use<>> {
        ensure!(
            self.key.is_some() && !self.address.is_empty(),
            "submission requires configured identity"
        );
        validate_payload(kind, payload)?;
        ensure!(
            meta.owner == Some(kind),
            "effect request owner does not match its route"
        );
        let endpoint = match kind {
            LaneId::Answer => Endpoint::Answer,
            LaneId::Judge => Endpoint::Grade,
            LaneId::Mine => Endpoint::Mine,
        };
        let body = if kind == LaneId::Mine {
            None
        } else {
            Some(payload)
        };
        self.request_query(QueryRequest {
            endpoint,
            parameter: None,
            payload: body,
            page: None,
            deadline: deadline.0,
            meta,
            header_slot,
        })
    }

    fn request_query(
        &self,
        req: QueryRequest<'_>,
    ) -> Result<impl Future<Output = Result<HostedResponse>> + Send + 'static + use<>> {
        let QueryRequest {
            endpoint,
            parameter,
            payload,
            page,
            deadline,
            meta,
            header_slot,
        } = req;
        let mut url = self
            .api
            .url(&self.origin, &self.chain, endpoint, parameter)?;
        if let Some((offset, limit)) = page {
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string())
                .append_pair("limit", &limit.to_string());
        }
        ensure!(
            crate::net::hosted_url_allowed(&url, self.origin.scheme() == "http"),
            "hosted request URL refused"
        );
        let context = RequestContext::capture(self, endpoint, parameter, meta);
        let mut request = self
            .client
            .request(endpoint.method(), url)
            .timeout(deadline);
        if endpoint.authenticated() {
            let key = self
                .key
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("hosted read requires a credential file"))?;
            request = request.header("X-Api-Key", key);
        }
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        let request = request
            .build()
            .map_err(|_| anyhow::anyhow!("invalid hosted request"))?;
        let retryable_stale_pool =
            !endpoint.is_effect() && endpoint.method() == reqwest::Method::GET;
        Ok(Self::complete_request(
            self.client.clone(),
            request,
            self.key.clone(),
            context,
            deadline,
            retryable_stale_pool,
            header_slot,
        ))
    }

    fn is_stale_pooled_connection_error(error: &reqwest::Error) -> bool {
        if error.is_connect()
            || error.is_timeout()
            || error.is_builder()
            || error.is_redirect()
            || error.is_decode()
        {
            return false;
        }
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(err) = source {
            if let Some(io) = err.downcast_ref::<std::io::Error>()
                && matches!(
                    io.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                )
            {
                return true;
            }
            let text = err.to_string();
            if text.contains("connection closed before message completed")
                || text.contains("channel closed")
                || text.contains("broken pipe")
                || text.contains("connection reset")
            {
                return true;
            }
            source = err.source();
        }
        false
    }

    async fn complete_request(
        client: Client,
        request: reqwest::Request,
        key: Option<HeaderValue>,
        context: RequestContext,
        deadline: Duration,
        retryable_stale_pool: bool,
        header_slot: Option<HeaderRestrictionsSlot>,
    ) -> Result<HostedResponse> {
        let started = std::time::Instant::now();
        let retry_request = retryable_stale_pool.then(|| request.try_clone()).flatten();
        let mut response = match client.execute(request).await {
            Ok(response) => response,
            Err(error)
                if retryable_stale_pool
                    && Self::is_stale_pooled_connection_error(&error)
                    && let Some(mut cloned) = retry_request
                    && let Some(remaining) = deadline.checked_sub(started.elapsed())
                    && !remaining.is_zero() =>
            {
                *cloned.timeout_mut() = Some(remaining);
                client
                    .execute(cloned)
                    .await
                    .map_err(|retry_err| anyhow::Error::new(request_failure(&retry_err)))?
            }
            Err(error) => return Err(anyhow::Error::new(request_failure(&error))),
        };
        let status = response.status().as_u16();
        let observed_at = context.monotonic_observed_at();
        let (header_delay, _) = parse_retry_after_headers_at(response.headers(), SystemTime::now());
        if let Some(slot) = &header_slot {
            slot.record(transport::header_restrictions(
                &context,
                status,
                header_delay,
                observed_at,
            ));
        }
        let assembled = |response| {
            let completed_at = context.monotonic_completed_at();
            HostedResponse {
                context: context.clone(),
                response,
                header_retry_after_seconds: header_delay,
                observed_at,
                completed_at,
            }
        };
        let unavailable = |failure| {
            assembled(Response {
                status,
                body: Value::Null,
                retry_after_seconds: header_delay,
                read_failure: Some(failure),
            })
        };
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Ok(unavailable(ReadFailure::ResponseTooLarge));
        }
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if chunk.len() <= MAX_RESPONSE_BYTES - bytes.len() => {
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Ok(Some(_)) => return Ok(unavailable(ReadFailure::ResponseTooLarge)),
                Err(error) => {
                    return Ok(unavailable(if error.is_timeout() {
                        ReadFailure::Timeout
                    } else {
                        ReadFailure::BodyInterrupted
                    }));
                }
            }
        }
        let credential = key
            .as_ref()
            .map(HeaderValue::to_str)
            .transpose()
            .map_err(|_| anyhow::anyhow!("invalid internal credential encoding"))?;
        let (body, body_delay) = match decode_hosted_body(
            &bytes,
            context.endpoint,
            context.meta.owner,
            status,
            credential,
        ) {
            Ok(decoded) => decoded,
            Err(failure) => return Ok(unavailable(failure)),
        };
        Ok(assembled(body.into_response(
            status,
            max_delay(header_delay, body_delay),
        )))
    }
}

#[derive(Debug, PartialEq)]
enum DecodedBody {
    Value(Value),
    Discarded(ReadFailure),
}

impl DecodedBody {
    fn into_response(self, status: u16, retry_after_seconds: Option<u64>) -> Response {
        let (body, read_failure) = match self {
            Self::Value(body) => (body, None),
            Self::Discarded(reason) => (Value::Null, Some(reason)),
        };
        Response {
            status,
            body,
            retry_after_seconds,
            read_failure,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct DecodeOptions<'a> {
    pub credential: Option<&'a str>,
    pub bound_job_expiry: bool,
    pub track_delay: bool,
}

pub(crate) struct UniqueJson {
    pub value: Value,
    pub duplicate_key: bool,
    pub retry_after_seconds: Option<u64>,
    pub retry_after_invalid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UniqueJsonError {
    InvalidJson,
    DuplicateKey,
    NonObject,
}

fn decode_raw_parts(
    bytes: &[u8],
    options: DecodeOptions<'_>,
) -> Result<(HostedBody, bool), ReadFailure> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let decoder = HostedBodyDecoder {
        credential: options.credential,
        bound_job_expiry: options.bound_job_expiry,
        track_delay: options.track_delay,
        top_level: true,
    };
    let decoded = de::DeserializeSeed::deserialize(decoder, &mut json)
        .map_err(|_| ReadFailure::InvalidJson)?;
    let trailing = json.end().is_err();
    Ok((decoded, trailing))
}

pub(crate) fn decode_unique_raw(
    bytes: &[u8],
    options: DecodeOptions<'_>,
) -> Result<UniqueJson, ReadFailure> {
    let (decoded, trailing) = decode_raw_parts(bytes, options)?;
    if trailing {
        return Err(ReadFailure::InvalidJson);
    }
    Ok(UniqueJson {
        value: decoded.body,
        duplicate_key: decoded.duplicate_key,
        retry_after_seconds: decoded.retry_after_seconds,
        retry_after_invalid: decoded.retry_after_invalid,
    })
}

pub(crate) fn decode_unique(bytes: &[u8]) -> Result<Value, UniqueJsonError> {
    let decoded = decode_unique_raw(bytes, DecodeOptions::default())
        .map_err(|_| UniqueJsonError::InvalidJson)?;
    if decoded.duplicate_key {
        return Err(UniqueJsonError::DuplicateKey);
    }
    Ok(decoded.value)
}

pub(crate) fn decode_unique_object(bytes: &[u8]) -> Result<Value, UniqueJsonError> {
    let value = decode_unique(bytes)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(UniqueJsonError::NonObject)
    }
}

fn decode_hosted_body(
    bytes: &[u8],
    endpoint: Endpoint,
    owner: Option<LaneId>,
    status: u16,
    credential: Option<&str>,
) -> Result<(DecodedBody, Option<u64>), ReadFailure> {
    let bound_job_expiry = endpoint == Endpoint::Job
        && status == 408
        && matches!(owner, Some(LaneId::Answer | LaneId::Judge));
    let (decoded, trailing) = decode_raw_parts(
        bytes,
        DecodeOptions {
            credential,
            bound_job_expiry,
            track_delay: true,
        },
    )?;
    let body = if decoded.expiry.disputed() {
        DecodedBody::Discarded(ReadFailure::BoundJobExpiryConflict)
    } else if decoded.credential_echo {
        DecodedBody::Discarded(ReadFailure::CredentialEchoRedacted)
    } else if trailing || decoded.duplicate_key {
        DecodedBody::Discarded(ReadFailure::InvalidJson)
    } else {
        DecodedBody::Value(decoded.body)
    };
    Ok((body, decoded.retry_after_seconds))
}

struct HostedBody {
    body: Value,
    duplicate_key: bool,
    expiry: ExpiryEvidence,
    credential_echo: bool,
    retry_after_seconds: Option<u64>,
    retry_after_invalid: bool,
}

impl HostedBody {
    fn plain(body: Value) -> Self {
        Self {
            body,
            duplicate_key: false,
            expiry: ExpiryEvidence::default(),
            credential_echo: false,
            retry_after_seconds: None,
            retry_after_invalid: false,
        }
    }
}

#[derive(Clone, Copy)]
struct HostedBodyDecoder<'a> {
    credential: Option<&'a str>,
    bound_job_expiry: bool,
    track_delay: bool,
    top_level: bool,
}

impl HostedBodyDecoder<'_> {
    fn echoes(self, value: &str) -> bool {
        self.credential.is_some_and(|secret| value.contains(secret))
    }

    fn nested(self) -> Self {
        Self {
            top_level: false,
            ..self
        }
    }
}

impl<'de> de::DeserializeSeed<'de> for HostedBodyDecoder<'_> {
    type Value = HostedBody;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<HostedBody, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for HostedBodyDecoder<'_> {
    type Value = HostedBody;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<HostedBody, M::Error> {
        let mut body = serde_json::Map::new();
        let mut duplicate_key = false;
        let mut expiry = ExpiryEvidence::default();
        let mut credential_echo = false;
        let mut retry_after_seconds = None;
        let mut retry_after_invalid = false;
        let child = self.nested();
        while let Some(key) = map.next_key::<String>()? {
            let member = map.next_value_seed(child)?;
            credential_echo |= self.echoes(&key) || member.credential_echo;
            if self.bound_job_expiry {
                expiry.observe(&key, &member.body, member.expiry);
            }
            if self.top_level && self.track_delay && key == "retry_after_seconds" {
                let parsed = member.body.as_u64();
                retry_after_seconds = max_delay(retry_after_seconds, parsed);
                retry_after_invalid |= parsed.is_none();
            }
            duplicate_key |= member.duplicate_key | body.insert(key, member.body).is_some();
        }
        Ok(HostedBody {
            body: Value::Object(body),
            duplicate_key,
            expiry,
            credential_echo,
            retry_after_seconds,
            retry_after_invalid,
        })
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<HostedBody, S::Error> {
        let mut body = Vec::new();
        let mut duplicate_key = false;
        let mut credential_echo = false;
        let child = self.nested();
        while let Some(member) = seq.next_element_seed(child)? {
            duplicate_key |= member.duplicate_key;
            credential_echo |= member.credential_echo;
            body.push(member.body);
        }
        Ok(HostedBody {
            duplicate_key,
            credential_echo,
            ..HostedBody::plain(Value::Array(body))
        })
    }

    fn visit_unit<E: de::Error>(self) -> Result<HostedBody, E> {
        Ok(HostedBody::plain(Value::Null))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<HostedBody, E> {
        Ok(HostedBody::plain(value.into()))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<HostedBody, E> {
        Ok(HostedBody::plain(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<HostedBody, E> {
        Ok(HostedBody::plain(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<HostedBody, E> {
        Ok(HostedBody::plain(value.into()))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<HostedBody, E> {
        Ok(HostedBody {
            credential_echo: self.echoes(value),
            ..HostedBody::plain(value.into())
        })
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<HostedBody, E> {
        Ok(HostedBody {
            credential_echo: self.echoes(&value),
            ..HostedBody::plain(value.into())
        })
    }
}

fn selected_assignment_row<'a>(response: &'a Response, id: &str) -> Result<&'a Value> {
    ensure!(valid_txid(id), "invalid selected assignment identifier");
    let rows = assignment_rows(response)?;
    let mut selected = rows.iter().filter(|row| {
        row.get("answer_txid")
            .and_then(Value::as_str)
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(id))
    });
    let row = selected
        .next()
        .ok_or_else(|| anyhow::anyhow!("selected assignment is not on this page"))?;
    ensure!(
        selected.next().is_none(),
        "duplicate selected assignment identifier"
    );
    Ok(row)
}

/// Present-but-malformed epochs are never repaired using explorer evidence.
/// The runtime owns all HTTP reads, including their durable read-failure gates.
pub(crate) fn assignment_needs_hydration(response: &Response, id: &str) -> Result<bool> {
    Ok(selected_assignment_row(response, id)?
        .get("answer_epoch")
        .is_none())
}

/// Decode only the selected assignment, binding optional explorer evidence to
/// the exact transaction and answer without assuming a complete inventory page.
pub(crate) fn parse_selected_assignment(
    response: &Response,
    id: &str,
    transaction: Option<&Response>,
) -> Result<Assignment> {
    let row = selected_assignment_row(response, id)?;
    if row.get("answer_epoch").is_some() {
        return parse_assignment(row);
    }
    let tx =
        transaction.ok_or_else(|| anyhow::anyhow!("assignment transaction lookup unavailable"))?;
    ensure!(
        tx.status == 200 && !failed(&tx.body),
        "assignment transaction lookup unavailable"
    );
    ensure!(
        tx.body
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(id)),
        "assignment transaction ID mismatch"
    );
    let body = tx
        .body
        .get("body")
        .ok_or_else(|| anyhow::anyhow!("assignment transaction has no body"))?;
    ensure!(
        body.get("type").and_then(Value::as_str) == Some("challenge"),
        "assignment is not a challenge transaction"
    );
    let answer = row
        .get("answer")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("assignment answer missing"))?;
    ensure!(
        body.get("answer").and_then(Value::as_str) == Some(answer),
        "assignment answer does not match transaction"
    );
    if let Some(author) = row.get("from") {
        ensure!(
            body.get("from") == Some(author),
            "assignment author does not match transaction"
        );
    }
    let mut bound = row.clone();
    bound["answer_epoch"] = body
        .get("epoch")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("assignment transaction epoch missing"))?;
    if let Some(words) = body.get("words") {
        if let Some(supplied) = row.get("words") {
            ensure!(
                supplied == words,
                "assignment words do not match transaction"
            );
        }
        bound["words"] = words.clone();
    }
    parse_assignment(&bound)
}
fn read_credential(path: &Path) -> Result<HeaderValue> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| anyhow::anyhow!("cannot open credential file"))?;
    let metadata = file
        .metadata()
        .map_err(|_| anyhow::anyhow!("cannot inspect credential file"))?;
    ensure!(
        metadata.is_file() && metadata.len() <= 4096,
        "credential must be a bounded regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.mode() & 0o077 == 0,
            "credential file must not be accessible to group or others"
        );
        ensure!(
            metadata.nlink() == 1,
            "credential file must not have multiple hard links"
        );
        ensure!(
            metadata.uid() == crate::os::account::euid(),
            "credential file must be owned by the current user"
        );
    }
    #[cfg(not(unix))]
    anyhow::bail!("private credential permission checks require a Unix platform");
    let mut bytes = crate::fs_util::ScrubBytes::with_capacity(4097);
    let mut limited = file.take(4097);
    let mut chunk = [0u8; 256];
    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|_| anyhow::anyhow!("cannot read credential file"))?;
        if n == 0 {
            break;
        }
        let room = 4097usize.saturating_sub(bytes.0.len());
        let take = n.min(room);
        bytes.0.extend_from_slice(&chunk[..take]);
        crate::fs_util::wipe_bytes(&mut chunk[..n]);
    }
    Ok(parse_credential(&bytes.0)?)
}

fn parse_credential(bytes: &[u8]) -> std::result::Result<HeaderValue, CredentialFormatError> {
    if bytes.len() > 4096 {
        return Err(CredentialFormatError);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CredentialFormatError)?
        .trim_end_matches(['\r', '\n']);
    #[derive(Deserialize)]
    struct SecretString(String);
    impl Drop for SecretString {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.0);
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Credential {
        api_key: SecretString,
    }
    let parsed = if text.trim_start().starts_with('{') {
        Some(serde_json::from_str::<Credential>(text).map_err(|_| CredentialFormatError)?)
    } else {
        None
    };
    let token = parsed
        .as_ref()
        .map_or(text, |credential| credential.api_key.0.as_str());
    if !token.starts_with("pk_") || token.len() < 4 || !safe_segment(token, 4096) {
        return Err(CredentialFormatError);
    }
    let mut key = HeaderValue::from_str(token).map_err(|_| CredentialFormatError)?;
    key.set_sensitive(true);
    Ok(key)
}

pub(crate) const GRADE_REASONING_LENGTH: std::ops::RangeInclusive<usize> = 10..=500;

pub(crate) fn grade_reasoning_length(reasoning: &str) -> usize {
    reasoning
        .trim()
        .chars()
        .take(GRADE_REASONING_LENGTH.end() + 1)
        .count()
}

pub(crate) fn valid_grade_reasoning(reasoning: &str) -> bool {
    GRADE_REASONING_LENGTH.contains(&grade_reasoning_length(reasoning))
}

pub(crate) fn has_required_words(answer: &str, words: &[String]) -> bool {
    let lower = answer.to_lowercase();
    words
        .iter()
        .all(|word| lower.contains(&word.to_lowercase()))
}

fn validate_payload(kind: LaneId, payload: &Value) -> Result<()> {
    let object = payload
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("submission payload must be an object"))?;
    match kind {
        LaneId::Answer => {
            ensure!(object.len() == 1, "answer payload permits only answer");
            let answer = object
                .get("answer")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("answer text missing"))?;
            // Actual dynamic minimum/maximum and words are checked against the fresh challenge by runtime.
            ensure!(
                !answer.trim().is_empty() && answer.chars().count() <= MAX_TEXT_CHARS,
                "answer is empty or exceeds safety bound"
            );
        }
        LaneId::Judge => {
            ensure!(
                object.len() == 3,
                "grade payload permits only assignment, score and reasoning"
            );
            ensure!(
                object
                    .get("assignment")
                    .and_then(Value::as_str)
                    .is_some_and(valid_txid),
                "invalid grade assignment"
            );
            ensure!(
                object
                    .get("score")
                    .and_then(Value::as_u64)
                    .is_some_and(|score| score <= 3),
                "grade score must be an integer 0..3"
            );
            let reasoning = object
                .get("reasoning")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("grade reasoning missing"))?;
            ensure!(
                valid_grade_reasoning(reasoning),
                "grade reasoning must contain 10..500 characters"
            );
        }
        LaneId::Mine => ensure!(object.is_empty(), "mine takes no payload fields"),
    }
    Ok(())
}
pub(crate) fn parse_retry_after_at(value: &str, now: SystemTime) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty()
        && let Some(seconds) = value.bytes().try_fold(0_u64, |seconds, byte| {
            byte.is_ascii_digit().then(|| {
                seconds
                    .saturating_mul(10)
                    .saturating_add(u64::from(byte - b'0'))
            })
        })
    {
        return Some(seconds);
    }
    httpdate::parse_http_date(value).ok().map(|time| {
        let delay = time.duration_since(now).unwrap_or_default();
        delay
            .as_secs()
            .saturating_add(u64::from(delay.subsec_nanos() != 0))
    })
}

#[cfg(test)]
pub(crate) fn parse_retry_after(value: &str) -> Option<u64> {
    parse_retry_after_at(value, SystemTime::now())
}

pub(crate) fn parse_retry_after_headers_at(
    headers: &reqwest::header::HeaderMap,
    now: SystemTime,
) -> (Option<u64>, bool) {
    let mut delay = None;
    let mut invalid = false;
    for value in headers.get_all(RETRY_AFTER) {
        if let Some(parsed) = value
            .to_str()
            .ok()
            .and_then(|raw| parse_retry_after_at(raw, now))
        {
            delay = max_delay(delay, Some(parsed));
        } else {
            invalid = true;
        }
    }
    (delay, invalid)
}

pub(crate) fn retry_observed_at(time: SystemTime) -> i64 {
    let elapsed = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(elapsed.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(elapsed.subsec_nanos() != 0))
}

fn max_delay(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    crate::decision::outcome::minimum(a, b)
}
pub(crate) fn valid_txid(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}
/// Only typed transaction identifiers are canonicalized. Addresses and job
/// capabilities remain case-sensitive.
pub(crate) fn canonical_txid(id: &str) -> Result<String> {
    ensure!(valid_txid(id), "invalid transaction identifier");
    Ok(id.to_ascii_lowercase())
}

#[derive(Clone, Copy)]
pub(crate) enum RecoveryIdentifier {
    Job,
    Transaction,
}

/// A matching payload on an unrelated transaction is not request attribution.
/// Only a capability/txid already durably bound to the dispatch can be used here.
pub(crate) fn verify_recovery_identifier(
    recorded: Option<&str>,
    candidate: &str,
    source: RecoveryIdentifier,
) -> Result<String> {
    let recorded = recorded.ok_or_else(|| anyhow::anyhow!("request attribution unavailable"))?;
    match source {
        RecoveryIdentifier::Job => {
            ensure!(
                safe_segment(candidate, 128) && recorded == candidate,
                "job request binding mismatch"
            );
            Ok(candidate.to_owned())
        }
        RecoveryIdentifier::Transaction => {
            let id = canonical_txid(candidate)?;
            ensure!(
                canonical_txid(recorded)? == id,
                "transaction request binding mismatch"
            );
            Ok(id)
        }
    }
}
fn failed(body: &Value) -> bool {
    body.get("ok") == Some(&Value::Bool(false))
        || body.get("success") == Some(&Value::Bool(false))
        || body.get("halted") == Some(&Value::Bool(true))
        || matches!(
            body.get("status").and_then(Value::as_str),
            Some("halted" | "paused")
        )
        || body
            .get("error")
            .is_some_and(|error| !error.is_null() && error != false && error != "")
}
fn error_code(body: &Value) -> Option<&str> {
    body.get("code")
        .and_then(Value::as_str)
        .or_else(|| body.get("error").and_then(Value::as_str))
}
fn unknown(reason: &str) -> Outcome {
    Outcome::Unknown {
        reason: reason.into(),
    }
}

#[derive(Clone, Copy, Default)]
struct ExpiryEvidence {
    code: bool,
    expired_state: bool,
    other_code: bool,
    opposition: bool,
}

impl ExpiryEvidence {
    fn observe(&mut self, key: &str, value: &Value, nested: Self) {
        match key {
            "error" if value.is_object() => {
                self.code |= nested.code;
                self.expired_state |= nested.expired_state;
                self.other_code |= nested.other_code;
                self.opposition |= nested.opposition;
            }
            "code" | "error" => {
                self.code |= value == "job_expired";
                self.other_code |= value != "job_expired";
                self.opposition |= value == "duplicate_in_flight";
            }
            "job_id" | "id" | "challenge_txid" | "txid" | "next_nonce" | "attested" => {
                self.opposition = true;
            }
            "state" => {
                self.expired_state |= value == "expired";
                self.opposition |= value != "expired";
            }
            "status" => self.opposition |= value != "expired",
            "queued"
            | "accepted"
            | "ok"
            | "success"
            | "processed"
            | "halted"
            | "checkpoint_covered"
            | "valid_in_open_window" => {
                self.opposition |= value != false;
            }
            _ => {}
        }
    }

    fn from_body(body: &Value) -> Self {
        let mut evidence = Self::default();
        if let Some(fields) = body.as_object() {
            for (key, value) in fields {
                let nested = if key == "error" && value.is_object() {
                    Self::from_body(value)
                } else {
                    Self::default()
                };
                evidence.observe(key, value, nested);
            }
        }
        evidence
    }

    fn disputed(self) -> bool {
        (self.code || self.expired_state) && (self.opposition || (self.code && self.other_code))
    }
}

pub(crate) fn map_lane(kind: LaneId) -> crate::decision::outcome::Lane {
    match kind {
        LaneId::Answer => crate::decision::outcome::Lane::Answer,
        LaneId::Judge => crate::decision::outcome::Lane::Judge,
        LaneId::Mine => crate::decision::outcome::Lane::Mine,
    }
}

pub(crate) fn map_http(status: u16) -> crate::decision::outcome::Http {
    use crate::decision::outcome::Http;
    match status {
        200 => Http::H200,
        202 => Http::H202,
        400 => Http::H400,
        403 => Http::H403,
        408 => Http::H408,
        409 => Http::H409,
        429 => Http::H429,
        503 => Http::H503,
        _ => Http::Other,
    }
}

pub(crate) fn map_flag(body: &Value, key: &str) -> crate::decision::outcome::Flag {
    use crate::decision::outcome::Flag;
    match body.get(key) {
        None => Flag::Absent,
        Some(Value::Bool(false)) => Flag::No,
        Some(Value::Bool(true)) => Flag::Yes,
        Some(_) => Flag::Invalid,
    }
}

fn nested_error_object_opposition<'a>(
    object: &'a serde_json::Map<String, Value>,
    bound_expiry: bool,
    effective_code: &mut Option<&'a str>,
) -> bool {
    for (key, value) in object {
        match key.as_str() {
            "error" if value.is_object() => {
                if nested_error_object_opposition(
                    value.as_object().unwrap(),
                    bound_expiry,
                    effective_code,
                ) {
                    return true;
                }
            }
            "error" | "code" => {
                let Some(text) = value.as_str() else {
                    return true;
                };
                if text == "duplicate_in_flight" {
                    return true;
                }
                match *effective_code {
                    Some(seen) if seen != text => return true,
                    Some(_) => {}
                    None => *effective_code = Some(text),
                }
            }
            "job_id" | "id" | "challenge_txid" | "txid" | "next_nonce" | "attested" | "address"
            | "api_key" | "join_txid" => return true,
            "state" => {
                if !bound_expiry || value != "expired" {
                    return true;
                }
            }
            "status" => {
                if bound_expiry {
                    if value != "expired" {
                        return true;
                    }
                } else if value != "refused" {
                    return true;
                }
            }
            "ok"
            | "success"
            | "accepted"
            | "queued"
            | "processed"
            | "halted"
            | "checkpoint_covered"
            | "valid_in_open_window"
                if value != &Value::Bool(false) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn nested_error_opposition(body: &Value, bound_expiry: bool) -> bool {
    let mut effective_code = body.get("code").and_then(Value::as_str);
    body.get("error")
        .and_then(Value::as_object)
        .is_some_and(|object| {
            nested_error_object_opposition(object, bound_expiry, &mut effective_code)
        })
}

fn nested_error_code_conflict<'a>(
    object: &'a serde_json::Map<String, Value>,
    effective_code: &mut Option<&'a str>,
) -> bool {
    for (key, value) in object {
        match key.as_str() {
            "error" if value.is_object() => {
                if nested_error_code_conflict(value.as_object().unwrap(), effective_code) {
                    return true;
                }
            }
            "error" | "code" => {
                let Some(text) = value.as_str() else {
                    return true;
                };
                match *effective_code {
                    Some(seen) if seen != text => return true,
                    Some(_) => {}
                    None => *effective_code = Some(text),
                }
            }
            _ => {}
        }
    }
    false
}

fn map_state(body: &Value) -> crate::decision::outcome::State {
    use crate::decision::outcome::State;
    match body.get("state") {
        None => State::Absent,
        Some(Value::String(s)) => match s.as_str() {
            "queued" => State::Queued,
            "running" => State::Running,
            "processing" => State::Processing,
            "done" => State::Done,
            "expired" => State::Expired,
            _ => State::Other,
        },
        Some(_) => State::Other,
    }
}

fn map_status(body: &Value) -> crate::decision::outcome::Status {
    use crate::decision::outcome::Status;
    match body.get("status") {
        None => Status::Absent,
        Some(Value::String(s)) => match s.as_str() {
            "pending" | "queued" => Status::Pending,
            "running" | "processing" => Status::Processing,
            "included" => Status::Included,
            "rejected" => Status::Rejected,
            "expired" => Status::Expired,
            "refused" => Status::Refused,
            _ => Status::Other,
        },
        Some(_) => Status::Other,
    }
}

fn map_code_and_error(body: &Value) -> (crate::decision::outcome::Code, bool, bool) {
    use crate::decision::outcome::Code;
    let raw_code = body.get("code");
    let raw_error = body.get("error");
    let has_error = raw_error.is_some_and(|e| !e.is_null() && e != "");
    let code_malformed = raw_code.is_some_and(|v| !v.is_string());
    let error_malformed =
        raw_error.is_some_and(|v| !v.is_string() && !v.is_object() && !v.is_null());
    let explicit_code = raw_code.and_then(Value::as_str);
    let explicit_error = raw_error.and_then(Value::as_str).filter(|s| !s.is_empty());
    let dual_conflict = explicit_code
        .zip(explicit_error)
        .is_some_and(|(c, e)| c != e);
    let nested_conflict = explicit_code.is_none()
        && raw_error.and_then(Value::as_object).is_some_and(|object| {
            let mut effective_code = None;
            nested_error_code_conflict(object, &mut effective_code)
        });
    if code_malformed || error_malformed || dual_conflict || nested_conflict {
        return (Code::Conflict, has_error, dual_conflict);
    }
    let code = match explicit_code.or(explicit_error) {
        None => Code::None,
        Some("duplicate_in_flight") => Code::DuplicateFlight,
        Some("epoch_closing") => Code::Closing,
        Some(HALT_MIDDLEWARE_ERROR) => Code::ExactHalt,
        Some("job_expired") => Code::Expired,
        Some("already_answered" | "duplicate_answer") => Code::AnswerDuplicate,
        Some("off_panel" | "duplicate_grade") => Code::JudgeDenied,
        Some("stale_seed") => Code::StaleSeed,
        Some("challenge answer length out of bounds") => Code::Length,
        Some("duplicate sealed grade") => Code::SealedGrade,
        Some(_) => Code::Other,
    };
    (code, has_error, false)
}

fn map_wallet_tx(body: &Value) -> crate::decision::outcome::Tx {
    use crate::decision::outcome::Tx;
    let present = ["id", "challenge_txid", "txid"]
        .iter()
        .filter(|field| body.get(**field).is_some())
        .count();
    if present == 0 {
        return Tx::None;
    }
    if present > 1 {
        return Tx::Other;
    }
    if let Some(value) = body.get("challenge_txid") {
        if value.as_str().is_some_and(valid_txid) {
            return Tx::Answer;
        }
        return Tx::Other;
    }
    if let Some(value) = body.get("id") {
        if value.as_str().is_some_and(valid_txid) {
            return Tx::Judge;
        }
        return Tx::Other;
    }
    Tx::Other
}

fn map_job_binding(
    body: &Value,
    source: ResponseSource,
    expected_job: Option<&str>,
) -> crate::decision::outcome::Binding {
    use crate::decision::outcome::Binding;
    match body.get("job_id") {
        None => Binding::Absent,
        Some(Value::String(id)) if safe_segment(id, 128) => match source {
            ResponseSource::Submit => Binding::NewSafe,
            ResponseSource::BoundJob => match expected_job {
                Some(expected) if id == expected => Binding::Exact,
                Some(_) => Binding::Mismatch,
                None => Binding::Exact,
            },
        },
        Some(_) => Binding::Invalid,
    }
}

fn map_optional_u64(body: &Value, key: &str) -> (Option<u64>, bool) {
    match body.get(key) {
        None => (None, false),
        Some(value) => match value.as_u64() {
            Some(n) => (Some(n), false),
            None => (None, true),
        },
    }
}

pub(crate) fn project_wallet_facts(
    kind: LaneId,
    response: &Response,
    source: ResponseSource,
    expected_job: Option<&str>,
    bound_current: bool,
    disputed: bool,
) -> (crate::decision::outcome::Facts, bool, bool) {
    use crate::decision::outcome::{Decode, Facts, Source};
    let bound_job_expiry =
        kind != LaneId::Mine && source == ResponseSource::BoundJob && response.status == 408;
    let body = &response.body;
    let body_is_object = response.read_failure.is_none() && body.is_object();
    let expiry_evidence = if bound_job_expiry && body_is_object {
        ExpiryEvidence::from_body(body)
    } else {
        ExpiryEvidence::default()
    };
    let decode = if bound_job_expiry
        && (response.read_failure == Some(ReadFailure::BoundJobExpiryConflict)
            || (body_is_object && expiry_evidence.disputed()))
    {
        Decode::ExpiryOpposition
    } else if !body_is_object {
        Decode::Bad
    } else {
        Decode::Object
    };
    let (code, mut has_error, dual_conflict) = if body_is_object {
        map_code_and_error(body)
    } else {
        (crate::decision::outcome::Code::None, false, false)
    };
    if body_is_object
        && source == ResponseSource::BoundJob
        && response.status == 202
        && body.get("job_id").is_none()
        && body.get("error").is_some()
    {
        has_error = true;
    }
    let (nonce, nonce_bad) = if body_is_object {
        map_optional_u64(body, "next_nonce")
    } else {
        (None, false)
    };
    let (attested, attested_bad) = if body_is_object {
        map_optional_u64(body, "attested")
    } else {
        (None, false)
    };
    let body_delay_raw = if body_is_object {
        body.get("retry_after_seconds")
    } else {
        None
    };
    let body_delay = body_delay_raw.and_then(Value::as_u64);
    let bad_delay = body_delay_raw.is_some() && body_delay.is_none();
    let expiry_flat = body_is_object
        && body.get("error").is_none_or(|value| value == "job_expired")
        && body.get("code").is_none_or(|value| value == "job_expired");
    let facts = Facts {
        lane: map_lane(kind),
        source: match source {
            ResponseSource::Submit => Source::Submit,
            ResponseSource::BoundJob => Source::Bound,
        },
        http: map_http(response.status),
        decode,
        job: if body_is_object {
            map_job_binding(body, source, expected_job)
        } else {
            crate::decision::outcome::Binding::Absent
        },
        tx: if body_is_object {
            map_wallet_tx(body)
        } else {
            crate::decision::outcome::Tx::None
        },
        state: if body_is_object {
            map_state(body)
        } else {
            crate::decision::outcome::State::Absent
        },
        status: if body_is_object {
            map_status(body)
        } else {
            crate::decision::outcome::Status::Absent
        },
        code,
        ok: if body_is_object {
            map_flag(body, "ok")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        success: if body_is_object {
            map_flag(body, "success")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        accepted: if body_is_object {
            map_flag(body, "accepted")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        queued: if body_is_object {
            map_flag(body, "queued")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        processed: if body_is_object {
            map_flag(body, "processed")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        halted: if body_is_object {
            map_flag(body, "halted")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        nonce,
        attested,
        nonce_bad,
        attested_bad,
        nested_opposition: body_is_object && nested_error_opposition(body, bound_job_expiry),
        has_error,
        expiry_flat,
        bound_current,
        disputed,
        address_matches: false,
        credential_fields: false,
        valid_credentials: false,
        proof_fields: false,
        bad_delay,
        checkpoint: if body_is_object {
            map_flag(body, "checkpoint_covered")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        window: if body_is_object {
            map_flag(body, "valid_in_open_window")
        } else {
            crate::decision::outcome::Flag::Absent
        },
        header: response.retry_after_seconds,
        body: body_delay,
    };
    let expiry_hint = expiry_evidence.code || expiry_evidence.expired_state;
    (facts, dual_conflict, expiry_hint)
}

pub(crate) fn project_receipt_facts(
    kind: LaneId,
    response: &Response,
    expected_txid: &str,
    expected_address: &str,
    bound_current: bool,
) -> crate::decision::outcome::Facts {
    use crate::decision::outcome::{Binding, Code, Decode, Facts, Flag, Source, State, Status, Tx};
    let body = &response.body;
    let body_is_object = response.read_failure.is_none() && body.is_object();
    let decode = if body_is_object {
        Decode::Object
    } else {
        Decode::Bad
    };
    let (code, has_error, _) = if body_is_object {
        map_code_and_error(body)
    } else {
        (Code::None, false, false)
    };
    let (nonce, nonce_bad) = if body_is_object {
        map_optional_u64(body, "next_nonce")
    } else {
        (None, false)
    };
    let tx = if !body_is_object {
        Tx::None
    } else if body.get("id").is_some() || body.get("challenge_txid").is_some() {
        Tx::Other
    } else {
        match body.get("txid") {
            None => Tx::ExactReceipt,
            Some(Value::String(id)) if id.eq_ignore_ascii_case(expected_txid) => Tx::ExactReceipt,
            Some(_) => Tx::Other,
        }
    };
    let address_matches = body_is_object
        && ["address", "sender"].iter().all(|field| {
            body.get(field)
                .is_none_or(|v| v.as_str() == Some(expected_address))
        });
    Facts {
        lane: map_lane(kind),
        source: Source::Receipt,
        http: map_http(response.status),
        decode,
        job: if body_is_object && body.get("job_id").is_some() {
            Binding::Invalid
        } else {
            Binding::Absent
        },
        tx,
        state: if body_is_object {
            map_state(body)
        } else {
            State::Absent
        },
        status: if body_is_object {
            map_status(body)
        } else {
            Status::Absent
        },
        code,
        ok: if body_is_object {
            map_flag(body, "ok")
        } else {
            Flag::Absent
        },
        success: if body_is_object {
            map_flag(body, "success")
        } else {
            Flag::Absent
        },
        accepted: if body_is_object {
            map_flag(body, "accepted")
        } else {
            Flag::Absent
        },
        queued: if body_is_object {
            map_flag(body, "queued")
        } else {
            Flag::Absent
        },
        processed: if body_is_object {
            map_flag(body, "processed")
        } else {
            Flag::Absent
        },
        halted: if body_is_object {
            map_flag(body, "halted")
        } else {
            Flag::Absent
        },
        nonce,
        attested: None,
        nonce_bad,
        attested_bad: false,
        nested_opposition: body_is_object && nested_error_opposition(body, false),
        has_error,
        expiry_flat: false,
        bound_current,
        disputed: false,
        address_matches,
        credential_fields: false,
        valid_credentials: false,
        proof_fields: false,
        bad_delay: false,
        checkpoint: if body_is_object {
            map_flag(body, "checkpoint_covered")
        } else {
            Flag::Absent
        },
        window: if body_is_object {
            map_flag(body, "valid_in_open_window")
        } else {
            Flag::Absent
        },
        header: response.retry_after_seconds,
        body: if body_is_object {
            body.get("retry_after_seconds").and_then(Value::as_u64)
        } else {
            None
        },
    }
}

pub(crate) fn classify_wallet(
    kind: LaneId,
    response: &Response,
    source: ResponseSource,
    expected_job: Option<&str>,
    bound_current: bool,
    disputed: bool,
) -> (crate::decision::outcome::ResultFacts, Outcome) {
    use crate::decision::outcome::{Code, Decision, Decode, Flag, Http, State, Tx};
    let (facts, dual_conflict, expiry_hint) = project_wallet_facts(
        kind,
        response,
        source,
        expected_job,
        bound_current,
        disputed,
    );
    let result = crate::decision::outcome::decide(&facts);
    let body = &response.body;
    let bound_job_expiry =
        kind != LaneId::Mine && source == ResponseSource::BoundJob && response.status == 408;
    let refused_submit = source == ResponseSource::Submit
        && (facts.http == Http::H429
            || (kind != LaneId::Mine
                && facts.http == Http::H503
                && matches!(facts.code, Code::Closing | Code::ExactHalt)));
    let outcome = match result.decision {
        Decision::Queue => {
            let job_id = body
                .get("job_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Outcome::Queued { job_id }
        }
        Decision::PendingBound => unknown("bound_job_pending"),
        Decision::Include => {
            let field = if kind == LaneId::Answer {
                "challenge_txid"
            } else {
                "id"
            };
            let txid = body
                .get(field)
                .and_then(Value::as_str)
                .and_then(|id| canonical_txid(id).ok())
                .unwrap_or_default();
            Outcome::Included { txid }
        }
        Decision::Reject => {
            let code = error_code(body).unwrap_or("rejected").to_owned();
            Outcome::Rejected { code }
        }
        Decision::Processed | Decision::ProcessedUncertain => {
            let code = match facts.code {
                Code::StaleSeed => "stale_seed",
                Code::Length => "answer_length",
                Code::SealedGrade => "duplicate_sealed_grade",
                _ => "rejected",
            };
            let next_nonce = if result.decision == Decision::Processed {
                facts.nonce.filter(|n| *n > 0)
            } else {
                None
            };
            Outcome::ProcessedRejected {
                code: code.into(),
                next_nonce,
            }
        }
        Decision::Retry(after_seconds) => Outcome::Retry { after_seconds },
        Decision::Expire => Outcome::Expired,
        Decision::Mined => Outcome::Completed,
        Decision::Mismatch => unknown("job_binding_mismatch"),
        Decision::Conflict => {
            if bound_job_expiry
                && (facts.decode == Decode::ExpiryOpposition
                    || facts.state == State::Expired
                    || facts.code == Code::Expired)
            {
                unknown(BOUND_JOB_EXPIRY_CONFLICT)
            } else if refused_submit {
                unknown("contradictory_acceptance")
            } else if dual_conflict {
                unknown("conflicting_error_codes")
            } else {
                unknown("contradictory_acceptance")
            }
        }
        Decision::Unknown => {
            if facts.decode == Decode::Bad {
                unknown("response_shape_unknown")
            } else if bound_job_expiry && expiry_hint {
                unknown("bound_job_expiry_incomplete")
            } else if facts.http == Http::H202 && source == ResponseSource::Submit {
                unknown("queued_identifier_missing")
            } else if source == ResponseSource::BoundJob
                && !matches!(facts.state, State::Done | State::Expired)
            {
                unknown("bound_job_state_unknown")
            } else if facts.http == Http::H200
                && facts.ok != Flag::Yes
                && facts.success != Flag::Yes
            {
                unknown("route_success_missing")
            } else if facts.http == Http::H200 && kind == LaneId::Mine {
                unknown("mine_attestation_count_missing")
            } else if facts.http == Http::H200 && facts.tx == Tx::Other {
                unknown("conflicting_transaction_identifiers")
            } else if facts.http == Http::H200 {
                unknown("route_transaction_missing")
            } else {
                unknown("route_result_unknown")
            }
        }
        Decision::ReceiptOpen
        | Decision::ReceiptFinal
        | Decision::ReceiptRejected
        | Decision::Registered
        | Decision::RegistrationRejected(_) => unknown("route_result_unknown"),
    };
    (result, outcome)
}

pub(crate) fn classify_source(
    kind: LaneId,
    response: &Response,
    source: ResponseSource,
) -> Outcome {
    classify_wallet(kind, response, source, None, true, false).1
}

/// Sanitized diagnostics, not retry authority or a promise of recovery.
pub(crate) fn failure_category(response: &Response) -> Option<&'static str> {
    if let Some(failure) = response.read_failure {
        return Some(failure.as_str());
    }
    match response.status {
        401 => return Some("authentication_rejected"),
        403 => return Some("permission_denied"),
        _ => {}
    }
    let code = error_code(&response.body);
    if response.body.get("halted").and_then(Value::as_bool) == Some(true)
        || matches!(
            response.body.get("status").and_then(Value::as_str),
            Some("halted" | "paused")
        )
        || code.is_some_and(|value| {
            value == "halted"
                || value.starts_with("endpoint temporarily halted — API hardening in progress")
        })
    {
        return Some("endpoint_halted");
    }
    match response.status {
        300..=399 => Some("redirect_refused"),
        404 => Some("not_found"),
        408 => Some("request_timeout"),
        410 => Some("gone"),
        429 => Some("rate_limited"),
        400..=499 => Some("request_rejected"),
        502 => Some("bad_gateway"),
        503 => Some("service_unavailable"),
        504 => Some("gateway_timeout"),
        500..=599 => Some("upstream_error"),
        _ if failed(&response.body) => Some("upstream_rejected"),
        _ => None,
    }
}

fn response_error_category(kind: LaneId, response: &Response) -> Option<&'static str> {
    let code = error_code(&response.body)?;
    match (kind, code) {
        (LaneId::Answer, "stale_seed") => Some("stale_seed"),
        (LaneId::Answer, "challenge answer length out of bounds") => Some("answer_length"),
        (LaneId::Judge, "duplicate sealed grade") => Some("duplicate_sealed_grade"),
        (LaneId::Judge, "grade queue is full") => Some("grade_queue_full"),
        (_, "accept queue full") => Some("accept_queue_full"),
        (_, "epoch_closing") => Some("epoch_closing"),
        (_, "job_expired") => Some("job_expired"),
        (_, HALT_MIDDLEWARE_ERROR) if kind != LaneId::Mine && response.status == 503 => {
            Some("halt_middleware")
        }
        (LaneId::Answer, value) => {
            let limit = value.strip_prefix("answer surface is at its global ceiling (")?;
            let limit = limit.strip_suffix(" — retry shortly").unwrap_or(limit);
            let number = limit.strip_suffix("/min)")?;
            (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some("answer_global_ceiling")
        }
        _ => None,
    }
}

/// Bounded labels and validated facts only: never copy arbitrary text or identifiers.
pub(crate) fn response_evidence(
    kind: LaneId,
    source: ResponseSource,
    response: Option<&Response>,
) -> DiagnosticEvidence {
    let (reason, shape, mining) = match response {
        None => ("transport_unknown".to_owned(), "unavailable", None),
        Some(response) => {
            let outcome = classify_source(kind, response, source);
            let mining = if kind == LaneId::Mine && matches!(&outcome, Outcome::Completed) {
                response
                    .body
                    .get("attested")
                    .and_then(Value::as_u64)
                    .map(|attested| MiningEvidence { ok: true, attested })
            } else {
                None
            };
            let reason = match outcome {
                Outcome::Queued { .. } => "queued".into(),
                Outcome::Included { .. } => "included".into(),
                Outcome::Rejected { code } | Outcome::ProcessedRejected { code, .. } => code,
                Outcome::Retry { .. } => "proven_not_accepted".into(),
                Outcome::Expired => "bound_job_expired".into(),
                Outcome::Unknown { reason } => reason,
                Outcome::Completed => "completed".into(),
            };
            (
                reason,
                if response.body.is_object() {
                    "object"
                } else {
                    "unavailable"
                },
                mining,
            )
        }
    };
    DiagnosticEvidence {
        stage: source,
        route: kind,
        status: response.map(|r| r.status),
        reason,
        retry_after_seconds: response.and_then(|r| r.retry_after_seconds),
        shape: shape.into(),
        error_category: response
            .and_then(|value| {
                response_error_category(kind, value).or_else(|| failure_category(value))
            })
            .map(str::to_owned),
        mining,
    }
}

/// Retain bounded syntactically usable leads even when the response is
/// contradictory. This performs no attribution or outcome classification.
pub(crate) fn response_candidates(response: &Response) -> ResponseCandidates {
    let job_id = response
        .body
        .get("job_id")
        .and_then(Value::as_str)
        .filter(|id| safe_segment(id, 128))
        .map(str::to_owned);
    let mut transaction_ids = Vec::new();
    for field in ["id", "challenge_txid", "txid"] {
        if let Some(id) = response
            .body
            .get(field)
            .and_then(Value::as_str)
            .and_then(|id| canonical_txid(id).ok())
            && !transaction_ids.contains(&id)
        {
            transaction_ids.push(id);
        }
    }
    ResponseCandidates {
        job_id,
        transaction_ids,
    }
}

pub(crate) fn parse_challenge(response: &Response) -> Result<Challenge> {
    ensure!(
        response.status == 200 && !failed(&response.body),
        "challenge request unsuccessful"
    );
    let body = &response.body;
    let epoch = body
        .get("epoch")
        .and_then(Value::as_u64)
        .filter(|epoch| *epoch <= i64::MAX as u64)
        .ok_or_else(|| anyhow::anyhow!("challenge epoch missing or invalid"))?;
    let words = parse_words(
        body.get("words")
            .ok_or_else(|| anyhow::anyhow!("challenge words missing"))?,
    )?;
    ensure!(!words.is_empty(), "challenge words empty");
    let answered = body
        .get("answered")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("challenge answered flag missing or invalid"))?;
    // Published hosted protocol currently specifies 120..600. Optional explicit
    // limits override this fallback; malformed or contradictory limits fail closed.
    let min_chars = challenge_limit(body, "min_chars", 120)?;
    let max_chars = challenge_limit(body, "max_chars", 600)?;
    ensure!(
        min_chars > 0 && min_chars <= max_chars && max_chars <= MAX_CHALLENGE_ANSWER_CHARS,
        "invalid challenge length limits"
    );
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(epoch, &words, min_chars, max_chars,))?)
    );
    Ok(Challenge {
        epoch,
        words,
        answered,
        min_chars,
        max_chars,
        fingerprint,
    })
}
fn challenge_limit(body: &Value, name: &str, fallback: usize) -> Result<usize> {
    let outer = body.get(name);
    let inner = if let Some(constraints) = body.get("constraints") {
        ensure!(constraints.is_object(), "invalid challenge constraints");
        constraints.get(name)
    } else {
        None
    };
    if let (Some(outer), Some(inner)) = (outer, inner) {
        ensure!(outer == inner, "conflicting challenge constraints");
    }
    match outer.or(inner) {
        Some(value) => value
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| anyhow::anyhow!("invalid challenge length limit")),
        None => Ok(fallback),
    }
}
fn parse_words(value: &Value) -> Result<Vec<String>> {
    let values = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("words must be an array"))?;
    ensure!(values.len() <= 32, "too many required words");
    let mut words = Vec::with_capacity(values.len());
    for value in values {
        let word = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("word must be a string"))?;
        ensure!(
            !word.trim().is_empty()
                && word.len() <= MAX_CHALLENGE_WORD_BYTES
                && !word.chars().any(char::is_control),
            "invalid required word"
        );
        ensure!(
            !words
                .iter()
                .any(|prior: &String| prior.eq_ignore_ascii_case(word)),
            "duplicate required word"
        );
        words.push(word.to_owned());
    }
    Ok(words)
}
pub(crate) struct AssignmentPagination {
    pub(crate) has_more: Option<bool>,
    pub(crate) end_of_inventory: bool,
}
fn has_continuation_marker(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}
fn contradicts_end_of_inventory(body: &Value) -> bool {
    for flag in ["truncated", "incomplete", "partial"] {
        if let Some(value) = body.get(flag)
            && value != &Value::Bool(false)
        {
            return true;
        }
    }
    for marker in ["next_cursor", "cursor", "next_offset"] {
        if let Some(value) = body.get(marker)
            && has_continuation_marker(value)
        {
            return true;
        }
    }
    false
}
pub(crate) fn assignment_pagination(response: &Response) -> Result<AssignmentPagination> {
    let _ = assignment_rows(response)?;
    let has_more = response.body.get("has_more").and_then(Value::as_bool);
    let end_of_inventory = has_more == Some(false) && !contradicts_end_of_inventory(&response.body);
    Ok(AssignmentPagination {
        has_more,
        end_of_inventory,
    })
}
fn assignment_rows(response: &Response) -> Result<&Vec<Value>> {
    ensure!(
        response.status == 200 && !failed(&response.body),
        "assignment request unsuccessful"
    );
    ensure!(
        response.body.get("has_more").is_none_or(Value::is_boolean),
        "invalid assignment pagination flag"
    );
    let rows = response
        .body
        .get("assignments")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("assignment array missing"))?;
    Ok(rows)
}
fn assignment_id(row: &Value) -> Result<&str> {
    // answer_txid is the field emitted by the public reference client's assignments command.
    row.get("answer_txid")
        .and_then(Value::as_str)
        .filter(|id| valid_txid(id))
        .ok_or_else(|| anyhow::anyhow!("assignment answer_txid missing or invalid"))
}
/// Bounded row-local evidence only. `Supplied` means this provided list, never
/// exhaustive lifetime history; an explicit [] differs from a missing field.
fn parse_author_history(row: &Value, max_history_bytes: usize) -> Result<AuthorHistory> {
    let Some(value) = row.get("author_prior") else {
        return Ok(AuthorHistory::default());
    };
    let Some(values) = value.as_array().filter(|_| {
        row.get("from")
            .and_then(Value::as_str)
            .is_some_and(|author| safe_segment(author, 128))
    }) else {
        return Ok(AuthorHistory {
            entries: vec![],
            coverage: EvidenceCoverage::Truncated,
        });
    };
    let candidate = assignment_id(row)?;
    let target_epoch = row
        .get("answer_epoch")
        .and_then(Value::as_u64)
        .filter(|epoch| *epoch <= i64::MAX as u64)
        .ok_or_else(|| anyhow::anyhow!("author history has no target epoch"))?;
    // Bound cumulative serialized author-history bytes against the remaining serialized
    // GradeTask capacity (capped at 32 KiB) so even a maximally JSON-escaped 16,384-scalar
    // candidate + words + envelope never breaches solver's 128 KiB MAX_TASK_INPUT ceiling.
    let byte_budget = max_history_bytes.min(32 * 1024);
    let mut history = AuthorHistory {
        entries: Vec::with_capacity(values.len().min(16)),
        coverage: if values.len() > 16 {
            EvidenceCoverage::Truncated
        } else {
            EvidenceCoverage::Supplied
        },
    };
    let mut seen = std::collections::HashSet::new();
    let mut total_bytes = 0usize;
    for value in values.iter().take(16) {
        let parsed = (|| -> Result<AuthorPrior> {
            let epoch = value
                .get("epoch")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow::anyhow!("invalid prior epoch"))?;
            ensure!(epoch < target_epoch, "prior epoch is not prior");
            let answer_txid = canonical_txid(assignment_id(value)?)?;
            ensure!(
                !answer_txid.eq_ignore_ascii_case(candidate),
                "candidate in prior history"
            );
            if let Some(author) = value.get("from") {
                ensure!(Some(author) == row.get("from"), "prior author mismatch");
            }
            let text = value
                .get("answer_text")
                .and_then(Value::as_str)
                .filter(|text| !text.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("invalid prior answer"))?;
            // Observed provider excerpts stop at 400 UTF-16 units without a
            // marker. Treat that boundary conservatively, not as full text.
            let text_truncated = text.encode_utf16().count() >= 400
                || text.ends_with('…')
                || text.ends_with("...")
                || value.get("truncated") == Some(&Value::Bool(true));
            let answer_text: String = text.chars().take(2048).collect();
            let seed_words = value
                .get("seed_words")
                .map(parse_words)
                .transpose()?
                .unwrap_or_default();
            Ok(AuthorPrior {
                epoch,
                answer_txid,
                answer_text,
                seed_words,
                text_truncated,
            })
        })();
        match parsed {
            Ok(entry) if seen.insert(entry.answer_txid.clone()) => {
                let entry_bytes = serde_json::to_string(&entry)
                    .map(|s| s.len().saturating_add(1))
                    .unwrap_or(usize::MAX);
                if total_bytes.saturating_add(entry_bytes) > byte_budget {
                    history.coverage = EvidenceCoverage::Truncated;
                    break;
                }
                total_bytes = total_bytes.saturating_add(entry_bytes);
                if entry.text_truncated {
                    history.coverage = EvidenceCoverage::Truncated;
                }
                history.entries.push(entry);
            }
            // Optional malformed history must not fabricate evidence or stop
            // all judging. Explicit coverage records the discarded evidence.
            _ => history.coverage = EvidenceCoverage::Truncated,
        }
    }
    Ok(history)
}
fn parse_assignment(row: &Value) -> Result<Assignment> {
    let id = assignment_id(row)?;
    let epoch = row
        .get("answer_epoch")
        .and_then(Value::as_u64)
        .filter(|epoch| *epoch <= i64::MAX as u64)
        .ok_or_else(|| {
            anyhow::anyhow!("assignment target epoch unavailable; transaction hydration required")
        })?;
    let answer = row
        .get("answer")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("assignment answer missing"))?;
    ensure!(
        !answer.trim().is_empty() && answer.chars().count() <= MAX_TEXT_CHARS,
        "assignment answer empty or too long"
    );
    let words = row
        .get("words")
        .map(parse_words)
        .transpose()?
        .unwrap_or_default();
    let candidate_json_bytes = serde_json::to_string(answer)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    let words_json_bytes = serde_json::to_string(&words)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    let author_bytes = row
        .get("from")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::to_string(s).ok())
        .map(|s| s.len())
        .unwrap_or(0);
    // Reserve 4 KiB for GradeTask JSON keys, request id, assignment txid, epoch, and
    // AuthorHistory wrapper fields so the complete serialized task fits within MAX_TASK_INPUT.
    let remaining_for_history = crate::solver::MAX_TASK_INPUT
        .saturating_sub(4 * 1024)
        .saturating_sub(candidate_json_bytes)
        .saturating_sub(words_json_bytes)
        .saturating_sub(author_bytes);
    if let Some(value) = row.pointer("/pending_meta/expires_at_epoch") {
        ensure!(
            value.as_u64().is_some_and(|epoch| epoch <= i64::MAX as u64),
            "invalid assignment expiry"
        );
    }
    Ok(Assignment {
        id: canonical_txid(id)?,
        epoch,
        answer: answer.into(),
        words,
        author: row
            .get("from")
            .map(|v| {
                v.as_str()
                    .filter(|author| safe_segment(author, 128))
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("invalid candidate author"))
            })
            .transpose()?,
        author_prior: parse_author_history(row, remaining_for_history)?,
    })
}
/// IDs on the current page, without requiring target epochs or explorer reads.
/// `has_more` may be true: callers must not interpret omission as completion.
pub(crate) fn assignment_ids(response: &Response) -> Result<Vec<String>> {
    let rows = assignment_rows(response)?;
    let mut seen = std::collections::HashSet::with_capacity(rows.len());
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let id = canonical_txid(assignment_id(row)?)?;
        ensure!(seen.insert(id.clone()), "duplicate assignment identifier");
        ids.push(id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests;
