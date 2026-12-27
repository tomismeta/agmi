//! Built-in POSIX spool transport behind `src/solver/launch.rs`.
//!
//! Shares `NativeRequest`, `validated_result()`, retry accounting, AnswerLoop
//! orchestration, and SQLite journal format 5 identically with native harnesses.

use super::contract::*;
use super::launch::ExecutionDeadline;
use super::{NativeFailure, SolverNotStarted};
use crate::config::{ModelConfig, SpoolConfig};
use crate::net::{ClientKind, client as http_client};
#[cfg(unix)]
use crate::spool::{
    IndexEntry, MAX_REQUEST_BYTES, OutputSchemaPayload, PreflightSlotGuard, RequestPayload,
    ResponseKind, ResponseRecord, SpoolDir, SpoolTask, VoidReason, WaiterGuard, expand_spool_dir,
    now_unix_ms,
};
use anyhow::{Result, ensure};
use aws_lc_rs::hmac;
use serde_json::json;
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::io::Write as _;

const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
const MAX_WEBHOOK_SECRET_BYTES: usize = 4096;

#[cfg(not(test))]
const POLL_INTERVAL: Duration = Duration::from_millis(200);
#[cfg(test)]
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[cfg(unix)]
pub(super) struct PendingSpool {
    spool: SpoolDir,
    slot_guard: PreflightSlotGuard,
    config: SpoolConfig,
    policy: String,
    prompt: String,
    report_grace: Duration,
    webhook_secret: Option<Zeroizing<Vec<u8>>>,
}

#[cfg(not(unix))]
pub(super) struct PendingSpool;

#[cfg(unix)]
pub(super) struct ActiveSpool {
    spool: SpoolDir,
    waiter: WaiterGuard,
    index: IndexEntry,
    config: SpoolConfig,
    webhook_secret: Option<Zeroizing<Vec<u8>>>,
    claim_deadline_instant: Instant,
    terminalized: bool,
}

#[cfg(not(unix))]
pub(super) struct ActiveSpool;

#[cfg(unix)]
impl Drop for ActiveSpool {
    fn drop(&mut self) {
        if !self.terminalized
            && let Err(err) =
                self.spool
                    .waiter_try_void(&self.waiter, &self.index, VoidReason::Withdrawn)
        {
            let _ = writeln!(
                std::io::stderr().lock(),
                "Spool withdrawal unconfirmed ({}); run spool repair after waiter exit.",
                err.reason
            );
        }
    }
}

#[cfg(unix)]
impl ActiveSpool {
    pub(super) fn request_id(&self) -> &str {
        &self.index.request_id
    }

    pub(super) fn payload_sha256(&self) -> &str {
        &self.index.payload_sha256
    }

    pub(super) fn spool_id(&self) -> &str {
        &self.spool.meta().spool_id
    }

    pub(super) fn profile_digest(&self) -> &str {
        &self.spool.meta().profile_digest
    }
}

#[cfg(unix)]
pub(super) struct ReceivedSpool {
    pub record: ResponseRecord,
    pub expected_payload_sha256: String,
    pub request_id: String,
    pub provider: String,
    pub model: String,
}

#[cfg(unix)]
impl ReceivedSpool {
    pub(super) fn verify(
        self,
        reported: &mut NativeReportedEvidence,
    ) -> Result<(String, String, String, String)> {
        // Honest provenance: the local spool cannot cryptographically verify which
        // remote model generated the artifact, so leave reported provider/model None.
        reported.provider = None;
        reported.model = None;

        ensure!(
            self.record.request_id == self.request_id
                && self.record.payload_sha256 == self.expected_payload_sha256,
            NativeFailure("spool_claim_unbound")
        );
        reported.tool_count = Some(Reported {
            value: u64::from(self.record.tools_used),
            source: EvidenceSource::AdapterContract,
        });
        reported.fallback_used = Some(Reported {
            value: self.record.fallback_used,
            source: EvidenceSource::AdapterContract,
        });
        if self.record.tools_used || self.record.fallback_used {
            return Err(NativeFailure("native_provenance_mismatch").into());
        }

        match self.record.kind {
            ResponseKind::Fail => Err(NativeFailure("spool_fault").into()),
            ResponseKind::Ok => {
                let artifact = self
                    .record
                    .artifact
                    .ok_or(NativeFailure("native_envelope_invalid"))?;
                let run_id = match self.record.run_id {
                    Some(raw) if safe_identifier(&raw) => {
                        reported.run_id = Some(Reported {
                            value: raw.clone(),
                            source: EvidenceSource::AdapterContract,
                        });
                        raw
                    }
                    _ => {
                        reported.run_id = None;
                        format!("spool-{}", self.request_id)
                    }
                };
                Ok((self.provider, self.model, run_id, artifact))
            }
        }
    }
}

#[cfg(unix)]
fn spool_task_for(request: &NativeRequest) -> SpoolTask {
    match request {
        NativeRequest::Answer(_) => SpoolTask::Answer,
        NativeRequest::Grade(_) => SpoolTask::Judge,
        NativeRequest::Sharpen(_) => SpoolTask::Sharpen,
        NativeRequest::Select(_) => SpoolTask::Select,
    }
}

#[cfg(unix)]
fn build_request_payload(
    request: &NativeRequest,
    invocation_id: &str,
    policy: &str,
    prompt: &str,
    expires_unix_ms: u64,
    claim_deadline_unix_ms: u64,
) -> RequestPayload {
    let (schema_name, schema_body) = request.output_schema();
    RequestPayload {
        request_id: invocation_id.to_owned(),
        task: spool_task_for(request),
        expires_unix_ms,
        claim_deadline_unix_ms,
        policy: policy.to_owned(),
        prompt: prompt.to_owned(),
        output_schema: OutputSchemaPayload {
            name: schema_name.to_owned(),
            schema: schema_body,
        },
    }
}

#[cfg(unix)]
fn freeze_report_grace(budget: Duration) -> Duration {
    let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis((budget_ms / 20).clamp(2_000, 15_000))
}

#[cfg(unix)]
pub(super) fn preflight(
    model: &ModelConfig,
    request: &NativeRequest,
    policy: &str,
    prompt: &str,
    invocation_id: &str,
    deadline: ExecutionDeadline,
    reserved: Option<&crate::fs_util::ReservedContext<'_>>,
) -> Result<PendingSpool> {
    let spool_cfg = model
        .spool
        .as_ref()
        .ok_or(SolverNotStarted("invalid_solver_setup"))?;

    let (budget, _) = deadline
        .remaining_before_spawn()
        .ok_or(SolverNotStarted("model_deadline_exceeded"))?;
    let report_grace = freeze_report_grace(budget);

    let spool = SpoolDir::open(&spool_cfg.dir).map_err(|_| SolverNotStarted("spool_fault"))?;
    let meta = spool.meta();

    ensure!(
        meta.context_isolation
            .satisfies(spool_cfg.context_isolation)
            && meta.tool_isolation.satisfies(spool_cfg.tool_isolation),
        SolverNotStarted("spool_isolation_refused")
    );
    ensure!(
        meta.credential_separation
            .satisfies(spool_cfg.credential_separation),
        SolverNotStarted("spool_credential_separation_refused")
    );

    let min_budget_ms = meta.min_budget_seconds.saturating_mul(1000);
    let grace_ms = u64::try_from(report_grace.as_millis()).unwrap_or(u64::MAX);
    let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX);
    ensure!(
        budget_ms >= min_budget_ms.saturating_add(grace_ms),
        SolverNotStarted("model_deadline_exceeded")
    );

    let webhook_secret = match (
        &spool_cfg.webhook_url,
        spool_cfg.webhook_secret_file.as_deref(),
    ) {
        (Some(_), Some(path)) => Some(
            read_webhook_secret_checked(
                reserved.ok_or(SolverNotStarted("invalid_solver_setup"))?,
                path,
            )
            .map_err(|_| SolverNotStarted("invalid_solver_setup"))?,
        ),
        (None, None) => None,
        _ => return Err(SolverNotStarted("invalid_solver_setup").into()),
    };

    // Validate worst-case serialized payload size during preflight so publish cannot
    // fail on payload size after SQLite admission.
    let probe_payload =
        build_request_payload(request, invocation_id, policy, prompt, u64::MAX, u64::MAX);
    let encoded_len = serde_json::to_vec(&probe_payload)
        .map_err(|_| SolverNotStarted("invalid_solver_setup"))?
        .len();
    ensure!(
        encoded_len <= MAX_REQUEST_BYTES,
        SolverNotStarted("invalid_solver_setup")
    );

    let slot_guard = spool.preflight_reserve().map_err(|err| {
        if err.reason == "spool_busy" {
            SolverNotStarted("spool_busy")
        } else {
            SolverNotStarted("spool_fault")
        }
    })?;

    Ok(PendingSpool {
        spool,
        slot_guard,
        config: spool_cfg.clone(),
        policy: policy.to_owned(),
        prompt: prompt.to_owned(),
        report_grace,
        webhook_secret,
    })
}

#[cfg(not(unix))]
pub(super) fn preflight(
    _model: &ModelConfig,
    _request: &NativeRequest,
    _policy: &str,
    _prompt: &str,
    _invocation_id: &str,
    _deadline: ExecutionDeadline,
    _reserved: Option<&crate::fs_util::ReservedContext<'_>>,
) -> Result<PendingSpool> {
    Err(SolverNotStarted("invalid_solver_setup").into())
}

#[cfg(unix)]
pub(super) fn publish(
    pending: PendingSpool,
    request: &NativeRequest,
    invocation_id: &str,
    deadline: ExecutionDeadline,
    admit_before: Option<std::time::Instant>,
) -> Result<ActiveSpool> {
    let PendingSpool {
        spool,
        slot_guard,
        config,
        policy,
        prompt,
        report_grace,
        webhook_secret,
    } = pending;
    let sampled_at = Instant::now();
    let Some((remaining, deadline_unix_ms)) = deadline.remaining_before_spawn() else {
        drop(slot_guard);
        return Err(SolverNotStarted("model_deadline_exceeded").into());
    };
    let min_budget = Duration::from_secs(spool.meta().min_budget_seconds);
    let grace_ms = u64::try_from(report_grace.as_millis()).unwrap_or(u64::MAX);
    let min_claim_ms = spool.meta().min_claim_seconds.saturating_mul(1000);
    let now_ms = now_unix_ms();
    let expires_unix_ms = deadline_unix_ms.saturating_sub(grace_ms);
    let claim_deadline_unix_ms = expires_unix_ms.saturating_sub(min_claim_ms);
    if remaining < report_grace.saturating_add(min_budget) || claim_deadline_unix_ms <= now_ms {
        drop(slot_guard);
        return Err(SolverNotStarted("model_deadline_exceeded").into());
    }
    let claim_window_mono = remaining
        .saturating_sub(report_grace)
        .saturating_sub(Duration::from_millis(min_claim_ms));
    let claim_deadline_instant = sampled_at + claim_window_mono;

    let payload = build_request_payload(
        request,
        invocation_id,
        &policy,
        &prompt,
        expires_unix_ms,
        claim_deadline_unix_ms,
    );
    let (waiter, index) = spool
        .publish_request_before(
            slot_guard,
            &payload,
            Some(claim_deadline_instant.into_std()),
            admit_before,
        )
        .map_err(|err| -> anyhow::Error {
            match err.reason {
                "spool_publish_post_visibility_fault" => NativeFailure("spool_fault").into(),
                "model_launch_no_longer_current" => {
                    SolverNotStarted("model_launch_no_longer_current").into()
                }
                "spool_request_expired" => SolverNotStarted("model_deadline_exceeded").into(),
                "spool_busy" => SolverNotStarted("spool_busy").into(),
                _ => SolverNotStarted("spool_fault").into(),
            }
        })?;

    Ok(ActiveSpool {
        spool,
        waiter,
        index,
        config,
        webhook_secret,
        claim_deadline_instant,
        terminalized: false,
    })
}

#[cfg(unix)]
pub(crate) fn sign_webhook_body(secret: &[u8], unix_ts: i64, raw_body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(unix_ts.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(raw_body);
    let tag = ctx.sign();
    let mut hex = String::with_capacity(tag.as_ref().len() * 2);
    for b in tag.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("t={unix_ts},v1={hex}")
}

#[cfg(unix)]
async fn send_webhook_attempt(
    url: &str,
    secret: &[u8],
    request_id: &str,
    task: SpoolTask,
) -> std::result::Result<u16, &'static str> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "request_failed")?;
    let client = {
        #[cfg(test)]
        {
            if parsed.scheme() == "http" && crate::net::is_loopback(&parsed) {
                crate::net::test_http_client(Duration::from_secs(5))
            } else {
                http_client(ClientKind::SpoolWebhook)
            }
        }
        #[cfg(not(test))]
        {
            http_client(ClientKind::SpoolWebhook)
        }
    }
    .map_err(|_| "request_failed")?;

    let body = serde_json::to_vec(&json!({
        "request_id": request_id,
        "task": task.as_str(),
    }))
    .map_err(|_| "request_failed")?;
    let ts = crate::fs_util::now_unix_seconds();
    let sig = sign_webhook_body(secret, ts, &body);

    let resp = client
        .post(parsed)
        .header("content-type", "application/json")
        .header("x-agmi-signature", sig)
        .body(body)
        .send()
        .await
        .map_err(|e| classify_webhook_transport_error(&e))?;
    Ok(resp.status().as_u16())
}

#[cfg(unix)]
fn map_collect_error(err: crate::spool::SpoolError) -> NativeFailure {
    if err.reason == "spool_response_late" {
        NativeFailure("spool_response_late")
    } else {
        NativeFailure("spool_fault")
    }
}

#[cfg(unix)]
enum WaiterVoidOutcome {
    ProvenVoid,
    ClaimedOrUncertain,
    Busy,
}

#[cfg(unix)]
fn try_void_classified(
    active: &ActiveSpool,
    reason: VoidReason,
) -> std::result::Result<WaiterVoidOutcome, NativeFailure> {
    match active
        .spool
        .waiter_try_void(&active.waiter, &active.index, reason)
    {
        Ok(true) => Ok(WaiterVoidOutcome::ProvenVoid),
        Ok(false) => Ok(WaiterVoidOutcome::ClaimedOrUncertain),
        Err(err) if err.reason == "spool_busy" => Ok(WaiterVoidOutcome::Busy),
        Err(_) => Err(NativeFailure("spool_fault")),
    }
}

#[cfg(unix)]
pub(super) async fn dispatch(
    active: &mut ActiveSpool,
    deadline: ExecutionDeadline,
) -> Result<ResponseRecord> {
    let mut webhook_attempts: u32 = 0;
    let mut webhook_acked = false;
    let mut first_webhook_at: Option<Instant> = None;
    let mut next_webhook_at: Option<Instant> =
        active.config.webhook_url.as_ref().map(|_| Instant::now());
    let mut claim_cutoff_checked = false;
    let retry_interval = Duration::from_secs(active.config.webhook_retry_seconds);

    loop {
        match active
            .spool
            .waiter_try_collect_response(&active.waiter, &active.index)
        {
            Ok(Some(record)) => {
                active.terminalized = true;
                return Ok(record);
            }
            Ok(None) => {}
            Err(err) => {
                active.terminalized = true;
                return Err(map_collect_error(err).into());
            }
        }

        let now_inst = Instant::now();
        if deadline.remaining_before_spawn().is_none() || now_inst >= deadline.at {
            let outcome = try_void_classified(active, VoidReason::ExpiredUnclaimed)?;
            active.terminalized = true;
            if matches!(outcome, WaiterVoidOutcome::ProvenVoid) {
                return Err(SolverNotStarted("model_deadline_exceeded").into());
            }
            return Err(NativeFailure("model_deadline_exceeded").into());
        }

        // Enforce claim-deadline voiding while unclaimed.
        if !claim_cutoff_checked
            && (now_inst >= active.claim_deadline_instant
                || now_unix_ms() >= active.index.claim_deadline_unix_ms)
        {
            match try_void_classified(active, VoidReason::ExpiredUnclaimed)? {
                WaiterVoidOutcome::ProvenVoid => {
                    active.terminalized = true;
                    return Err(SolverNotStarted("model_deadline_exceeded").into());
                }
                WaiterVoidOutcome::ClaimedOrUncertain => {
                    claim_cutoff_checked = true;
                }
                // Transient `.lock` contention proves neither void nor claim; retry on next poll.
                WaiterVoidOutcome::Busy => {}
            }
        }

        // Optional signed HTTPS webhook notifications while unclaimed.
        if let (Some(url), Some(secret)) = (
            active.config.webhook_url.as_deref(),
            active.webhook_secret.as_deref(),
        ) && !webhook_acked
        {
            if let Some(due) = next_webhook_at
                && now_inst >= due
                && webhook_attempts < active.config.webhook_max_attempts
            {
                let claimed = active
                    .spool
                    .is_claimed(&active.index.request_id)
                    .map_err(|_| NativeFailure("spool_fault"))?;
                if claimed {
                    next_webhook_at = None;
                } else {
                    if first_webhook_at.is_none() {
                        first_webhook_at = Some(now_inst);
                    }
                    webhook_attempts += 1;
                    let remaining_to_deadline = deadline.at.saturating_duration_since(now_inst);
                    let send_result = tokio::time::timeout(
                        remaining_to_deadline.min(Duration::from_secs(10)),
                        send_webhook_attempt(
                            url,
                            secret,
                            &active.index.request_id,
                            active.index.task,
                        ),
                    )
                    .await;
                    let status_json = match send_result {
                        Ok(Ok(code)) => {
                            if (200..300).contains(&code) {
                                webhook_acked = true;
                            }
                            json!({
                                "request_id": active.index.request_id,
                                "attempt": webhook_attempts,
                                "ok": (200..300).contains(&code),
                                "http_status": code,
                                "at_ms": now_unix_ms(),
                            })
                        }
                        Ok(Err(err)) => json!({
                            "request_id": active.index.request_id,
                            "attempt": webhook_attempts,
                            "ok": false,
                            "error": err,
                            "at_ms": now_unix_ms(),
                        }),
                        Err(_) => json!({
                            "request_id": active.index.request_id,
                            "attempt": webhook_attempts,
                            "ok": false,
                            "error": "timeout",
                            "at_ms": now_unix_ms(),
                        }),
                    };
                    active
                        .spool
                        .record_webhook_status(status_json)
                        .map_err(|_| NativeFailure("spool_fault"))?;

                    if !webhook_acked && webhook_attempts < active.config.webhook_max_attempts {
                        next_webhook_at = Some(Instant::now() + retry_interval);
                    } else {
                        next_webhook_at = None;
                    }
                }
            }

            // Early Void{Withdrawn} when zero attempts received 2xx and the request
            // remains unclaimed past webhook_retry_seconds (and retries are exhausted).
            if !webhook_acked
                && webhook_attempts >= active.config.webhook_max_attempts
                && first_webhook_at.is_some_and(|t0| {
                    Instant::now().saturating_duration_since(t0) >= retry_interval
                })
                && matches!(
                    try_void_classified(active, VoidReason::Withdrawn)?,
                    WaiterVoidOutcome::ProvenVoid
                )
            {
                active.terminalized = true;
                return Err(SolverNotStarted("spool_fault").into());
            }
        }

        let wake_at = (Instant::now() + POLL_INTERVAL).min(deadline.at);
        tokio::time::sleep_until(wake_at).await;
    }
}

fn sanitize_webhook_endpoint(parsed: &reqwest::Url) -> String {
    let mut out = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));
    if let Some(port) = parsed.port() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, ":{port}");
    }
    out
}

fn classify_webhook_transport_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connect_failed"
    } else {
        "request_failed"
    }
}

fn lifecycle_err(code: &'static str, message: &'static str) -> anyhow::Error {
    crate::lifecycle::LifecycleError { code, message }.into()
}

#[cfg(unix)]
fn read_webhook_secret_checked(
    reserved: &crate::fs_util::ReservedContext<'_>,
    secret_path: &Path,
) -> Result<Zeroizing<Vec<u8>>> {
    let abs = expand_spool_dir(secret_path).map_err(|_| {
        lifecycle_err(
            "webhook_secret_invalid",
            "Webhook secret path could not be resolved.",
        )
    })?;
    let raw = crate::fs_util::read_bounded_regular_checked(
        &abs,
        MAX_WEBHOOK_SECRET_BYTES.saturating_add(2),
        true,
        reserved,
    )
    .map_err(|err| {
        let msg = match err {
            crate::fs_util::RegularReadError::NotFound => "Webhook secret file does not exist.",
            crate::fs_util::RegularReadError::TooLarge => {
                "Webhook secret file exceeds the 4096-byte limit."
            }
            crate::fs_util::RegularReadError::ReservedTarget => {
                "Webhook secret file must not point to a reserved config, credential, state, or lock path."
            }
            crate::fs_util::RegularReadError::UnsafeFile
            | crate::fs_util::RegularReadError::Io => {
                "Webhook secret file must be a private (0600) regular file owned by this user."
            }
        };
        lifecycle_err("webhook_secret_invalid", msg)
    })?;
    let mut buf = Zeroizing::new(raw);
    if buf.ends_with(b"\r\n") {
        let trimmed = buf.len() - 2;
        buf.truncate(trimmed);
    } else if buf.ends_with(b"\n") {
        buf.pop();
    }
    if !(MIN_WEBHOOK_SECRET_BYTES..=MAX_WEBHOOK_SECRET_BYTES).contains(&buf.len()) {
        return Err(lifecycle_err(
            "webhook_secret_invalid",
            "Webhook secret must be 32..=4096 bytes after optional single trailing newline.",
        ));
    }
    Ok(buf)
}

/// Core-owned webhook self-test (`agmi lane webhook-test <answer|judge> [--confirm]`).
/// Preview never reads `webhook_secret_file` or contacts the network; `--confirm` sends
/// one bounded signed ping attempt (`event: "agmi.webhook.ping"`) without touching the
/// spool directory or SQLite journal.
pub(crate) async fn test_configured_webhook(
    config_path: &Path,
    config: &crate::config::Config,
    lane: crate::capability::LaneId,
    confirm: bool,
) -> Result<serde_json::Value> {
    let Some(model) = config.model(lane) else {
        return Err(lifecycle_err(
            "webhook_not_supported",
            "The selected lane does not use a model harness or spool webhook.",
        ));
    };
    if model.harness != crate::config::Harness::Spool {
        return Err(lifecycle_err(
            "webhook_not_configured",
            "The selected lane is not configured with harness = \"spool\".",
        ));
    }
    let Some(spool_cfg) = model.spool.as_ref() else {
        return Err(lifecycle_err(
            "webhook_not_configured",
            "The selected spool lane is missing its [spool] configuration.",
        ));
    };
    let Some(raw_url) = spool_cfg.webhook_url.as_deref() else {
        return Err(lifecycle_err(
            "webhook_not_configured",
            "The selected spool lane has no configured webhook_url (polling mode).",
        ));
    };
    let Some(secret_path) = spool_cfg.webhook_secret_file.as_deref() else {
        return Err(lifecycle_err(
            "webhook_not_configured",
            "The selected spool lane has no configured webhook_secret_file.",
        ));
    };
    let parsed = reqwest::Url::parse(raw_url).map_err(|_| {
        lifecycle_err(
            "webhook_url_invalid",
            "Configured webhook_url is malformed.",
        )
    })?;
    let scheme_ok = {
        #[cfg(test)]
        {
            parsed.scheme() == "https"
                || (parsed.scheme() == "http" && crate::net::is_loopback(&parsed))
        }
        #[cfg(not(test))]
        {
            parsed.scheme() == "https"
        }
    };
    if !scheme_ok
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
        || parsed.fragment().is_some()
    {
        return Err(lifecycle_err(
            "webhook_url_invalid",
            "Configured webhook_url must be an HTTPS endpoint without embedded credentials or fragments.",
        ));
    }

    let endpoint = sanitize_webhook_endpoint(&parsed);
    let payload = json!({
        "event": "agmi.webhook.ping",
        "lane": lane.as_str(),
        "ping": true,
    });
    if !confirm {
        return Ok(json!({
            "lane": lane.as_str(),
            "confirmed": false,
            "sent": false,
            "accepted": serde_json::Value::Null,
            "http_status": serde_json::Value::Null,
            "error": serde_json::Value::Null,
            "endpoint": endpoint,
            "payload": payload,
            "signature_header": "X-Agmi-Signature: t=<unix_ts>,v1=<hmac_sha256_hex>",
            "note": "Preview only; secret file was not read and no network request was sent. Pass --confirm to send one bounded signed ping. Receivers should enforce X-Agmi-Signature and handle event=='agmi.webhook.ping' before normal spool claim routing. HTTP 2xx proves HMAC verification only if the receiver enforces X-Agmi-Signature, not worker execution."
        }));
    }

    #[cfg(not(unix))]
    {
        let _ = (config_path, secret_path);
        return Err(lifecycle_err(
            "webhook_unsupported_platform",
            "Spool webhook testing is supported on Unix platforms only.",
        ));
    }

    #[cfg(unix)]
    {
        let reserved = crate::fs_util::ReservedContext {
            config_path,
            credential_file: &config.network.credential_file,
            state_dir: &config.state_dir,
        };
        let secret = read_webhook_secret_checked(&reserved, secret_path)?;
        let client = {
            #[cfg(test)]
            {
                if parsed.scheme() == "http" && crate::net::is_loopback(&parsed) {
                    crate::net::test_http_client(Duration::from_secs(5))
                } else {
                    http_client(ClientKind::SpoolWebhook)
                }
            }
            #[cfg(not(test))]
            {
                http_client(ClientKind::SpoolWebhook)
            }
        }
        .map_err(|_| {
            lifecycle_err(
                "webhook_client_failed",
                "Could not initialize HTTPS webhook client.",
            )
        })?;

        let body = serde_json::to_vec(&payload)?;
        let ts = crate::fs_util::now_unix_seconds();
        let sig = sign_webhook_body(&secret, ts, &body);
        let outcome = tokio::time::timeout(
            Duration::from_secs(12),
            client
                .post(parsed)
                .header("content-type", "application/json")
                .header("x-agmi-signature", sig)
                .body(body)
                .send(),
        )
        .await;

        let (http_status, accepted, error_code) = match outcome {
            Ok(Ok(resp)) => {
                let code = resp.status().as_u16();
                let ok = (200..300).contains(&code);
                (Some(code), ok, if ok { None } else { Some("http_non_2xx") })
            }
            Ok(Err(err)) => (None, false, Some(classify_webhook_transport_error(&err))),
            Err(_) => (None, false, Some("timeout")),
        };

        let sent = !matches!(error_code, Some("connect_failed"));
        let note = if accepted {
            "Receiver returned HTTP 2xx; proves HMAC verification only if the receiver enforces X-Agmi-Signature, not worker execution."
        } else if matches!(error_code, Some("connect_failed")) {
            "Not sent (pre-send connection failure). No spool or journal state was modified."
        } else if matches!(error_code, Some("timeout" | "request_failed")) {
            "Delivery unknown; the receiver may have processed the ping. No spool or journal state was modified."
        } else {
            "Receiver returned non-2xx HTTP status. No spool or journal state was modified."
        };
        Ok(json!({
            "lane": lane.as_str(),
            "confirmed": true,
            "sent": sent,
            "accepted": accepted,
            "http_status": http_status,
            "error": error_code,
            "endpoint": endpoint,
            "payload": payload,
            "note": note
        }))
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;
    use crate::capability::LaneId;
    use crate::config::{Harness, ModelConfig, SpoolConfig};
    use crate::solver::SolverRequest;
    use crate::solver::launch::{
        InferenceStart, PreflightCompletion, PreflightStart, start_preflight,
    };
    use crate::spool::{
        ClaimSelector, ContextIsolation, CredentialSeparation, InitSettings, SlotOnTimeout,
        SpoolDir, ToolIsolation, init_spool,
    };
    use std::num::NonZeroU32;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn persistent_dir() -> tempfile::TempDir {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".cache"))
            .expect("HOME required");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix("agmi-solver-spool-test-")
            .tempdir_in(&base)
            .unwrap()
    }

    fn test_settings() -> InitSettings {
        InitSettings {
            slots: NonZeroU32::new(1).unwrap(),
            min_budget_seconds: 2,
            min_claim_seconds: 1,
            context_isolation: ContextIsolation::Isolated,
            tool_isolation: ToolIsolation::TransportOnly,
            credential_separation: CredentialSeparation::None,
            slot_on_timeout: SlotOnTimeout::Free,
        }
    }

    fn spool_model(
        dir: &Path,
        webhook_url: Option<String>,
        secret: Option<PathBuf>,
    ) -> ModelConfig {
        ModelConfig {
            harness: Harness::Spool,
            executable: PathBuf::new(),
            provider: None,
            model: "external/default".into(),
            reasoning: "off".into(),
            hermes_api_url: crate::config::default_hermes_api_url(),
            omp: None,
            spool: Some(SpoolConfig {
                dir: dir.to_path_buf(),
                webhook_url,
                webhook_secret_file: secret,
                webhook_retry_seconds: 1,
                webhook_max_attempts: 2,
                context_isolation: ContextIsolation::Isolated,
                tool_isolation: ToolIsolation::TransportOnly,
                credential_separation: CredentialSeparation::None,
            }),
            guidance_file: None,
            core_guidance_file: None,
            core_guidance: Arc::from("Answer cleanly."),
            guidance: Arc::from(""),
        }
    }

    fn answer_request() -> NativeRequest {
        let req = SolverRequest {
            id: "req-answer-210".into(),
            kind: LaneId::Answer,
            epoch: 210,
            words: vec!["consensus".into()],
            min_chars: 10,
            max_chars: 280,
            assignment: None,
            candidate: None,
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Answer concisely.".into(),
            candidate_author: None,
            author_history: None,
        };
        NativeRequest::Answer(AnswerTask::new(req).unwrap())
    }

    fn grade_request() -> NativeRequest {
        let req = SolverRequest {
            id: "req-grade-210".into(),
            kind: LaneId::Judge,
            epoch: 210,
            words: vec!["consensus".into()],
            min_chars: 10,
            max_chars: 280,
            assignment: Some("a".repeat(64)),
            candidate: Some("Deterministic consensus aligns state cleanly across nodes.".into()),
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Grade fairly.".into(),
            candidate_author: None,
            author_history: None,
        };
        NativeRequest::Grade(GradeTask::new(req).unwrap())
    }

    async fn run_preflight(
        req: NativeRequest,
        model: &ModelConfig,
        budget: Duration,
    ) -> PreflightCompletion {
        let selection = ModelSelection::new(model).unwrap();
        let root = model.spool.as_ref().unwrap().dir.parent().unwrap();
        let reserved = crate::fs_util::ReservedContext {
            config_path: &root.join("config.toml"),
            credential_file: &root.join("credential"),
            state_dir: &root.join("state"),
        };
        match start_preflight(req, selection, budget) {
            PreflightStart::Started(flight) => flight.collect_with_reserved(Some(&reserved)).await,
            PreflightStart::Finished(done) => PreflightCompletion::Finished(done),
        }
    }

    #[tokio::test]
    async fn spool_happy_path_answer_and_judge_preserve_honest_provenance() {
        let tmp = persistent_dir();
        let spool_dir = tmp.path().join("spool");
        let meta = init_spool(&spool_dir, test_settings()).unwrap();
        let model = spool_model(&spool_dir, None, None);

        // 1. Answer happy path with omitted run_id -> fallback spool-<id>, reported provider/model None
        let pending = match run_preflight(answer_request(), &model, Duration::from_secs(30)).await {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };

        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("ans.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let claimed = sp
                .claim(ClaimSelector::Next { task: None }, &claim_file, "worker-a")
                .unwrap();
            let payload = sp.show(&claimed.request_id, &claim_file).unwrap();
            let val: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(val["task"], "answer");
            assert_eq!(val["output_schema"]["name"], "agmi_answer");
            let artifact = r#"{"answer":"Deterministic consensus aligns replicated nodes reliably.","score":null,"reasoning":null}"#;
            sp.respond(
                &claimed.request_id,
                &claim_file,
                artifact.to_owned(),
                false,
                None,
            )
            .unwrap();
            claimed.request_id
        });

        let comp = flight.receive().await.finish();
        let req_id = worker.await.unwrap();
        assert_eq!(comp.evidence.execution, NativeExecution::Completed);
        assert_eq!(comp.evidence.outcome, NativeOutcome::Captured);
        assert_eq!(comp.evidence.reported.provider, None);
        assert_eq!(comp.evidence.reported.model, None);
        assert_eq!(comp.evidence.reported.run_id, None);
        assert_eq!(
            comp.evidence.reported.spool_id.as_deref(),
            Some(meta.spool_id.as_str())
        );
        assert_eq!(
            comp.evidence.reported.spool_profile_digest.as_deref(),
            Some(meta.profile_digest.as_str())
        );
        let result = comp.result.unwrap().into_result();
        assert_eq!(result.run_id, format!("spool-{req_id}"));
        assert_eq!(result.provider, "external");

        // 2. Judge happy path with custom worker run_id
        let pending = match run_preflight(grade_request(), &model, Duration::from_secs(30)).await {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("judge.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let claimed = sp
                .claim(
                    ClaimSelector::Next {
                        task: Some(SpoolTask::Judge),
                    },
                    &claim_file,
                    "grader-isolated",
                )
                .unwrap();
            let artifact = r#"{"answer":null,"score":3,"reasoning":"Clear, accurate explanation matching every rule."}"#;
            sp.respond(
                &claimed.request_id,
                &claim_file,
                artifact.to_owned(),
                false,
                Some("grader-run-42".into()),
            )
            .unwrap();
        });
        let comp = flight.receive().await.finish();
        worker.await.unwrap();
        assert_eq!(comp.evidence.execution, NativeExecution::Completed);
        assert_eq!(comp.evidence.outcome, NativeOutcome::Captured);
        assert_eq!(
            comp.evidence
                .reported
                .run_id
                .as_ref()
                .map(|r| r.value.as_str()),
            Some("grader-run-42")
        );
        let result = comp.result.unwrap().into_result();
        assert_eq!(result.score, Some(3));
        assert_eq!(result.run_id, "grader-run-42");
    }

    #[tokio::test]
    async fn spool_preflight_refusals_and_post_publish_classifications() {
        let tmp = persistent_dir();
        let spool_dir = tmp.path().join("spool");
        init_spool(&spool_dir, test_settings()).unwrap();
        let base_model = spool_model(&spool_dir, None, None);

        // 1. Isolation refusal (spool has transport_only, config demands disabled) -> NotStarted
        let mut strict_tool = base_model.clone();
        strict_tool.spool.as_mut().unwrap().tool_isolation = ToolIsolation::Disabled;
        let PreflightCompletion::Finished(comp) =
            run_preflight(answer_request(), &strict_tool, Duration::from_secs(30)).await
        else {
            panic!("expected isolation refusal");
        };
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::SpoolIsolationRefused
        );

        // 2. Credential separation refusal -> NotStarted
        let mut strict_cred = base_model.clone();
        strict_cred.spool.as_mut().unwrap().credential_separation =
            CredentialSeparation::OsEnforced;
        let PreflightCompletion::Finished(comp) =
            run_preflight(answer_request(), &strict_cred, Duration::from_secs(30)).await
        else {
            panic!("expected credential refusal");
        };
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::SpoolCredentialSeparationRefused
        );

        // 3. Budget below min_budget + report_grace -> NotStarted
        let PreflightCompletion::Finished(comp) =
            run_preflight(answer_request(), &base_model, Duration::from_secs(3)).await
        else {
            panic!("expected budget refusal");
        };
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );

        // 4. Busy slot refusal -> NotStarted / SpoolBusy
        let sp = SpoolDir::open(&spool_dir).unwrap();
        let held = sp.preflight_reserve().unwrap();
        let PreflightCompletion::Finished(comp) =
            run_preflight(answer_request(), &base_model, Duration::from_secs(30)).await
        else {
            panic!("expected spool_busy");
        };
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(comp.evidence.reason_code, NativeReasonCode::SpoolBusy);
        drop(held);

        // 5. Post-publish unclaimed past claim cutoff -> Void{ExpiredUnclaimed} -> NotStarted!
        let pending =
            match run_preflight(answer_request(), &base_model, Duration::from_secs(5)).await {
                PreflightCompletion::Pending(p) => p,
                PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
            };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let comp = flight.receive().await.finish();
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );

        // 6. Claimed with tools_used=true -> Unknown / NativeProvenanceMismatch
        let pending =
            match run_preflight(answer_request(), &base_model, Duration::from_secs(30)).await {
                PreflightCompletion::Pending(p) => p,
                PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
            };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("tools.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let c = sp
                .claim(ClaimSelector::Next { task: None }, &claim_file, "w")
                .unwrap();
            let art = r#"{"answer":"Deterministic consensus aligns nodes cleanly.","score":null,"reasoning":null}"#;
            sp.respond(&c.request_id, &claim_file, art.to_owned(), true, None)
                .unwrap();
        });
        let comp = flight.receive().await.finish();
        worker.await.unwrap();
        assert_eq!(comp.evidence.execution, NativeExecution::Unknown);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::NativeProvenanceMismatch
        );

        // 7. Claimed with conclusively invalid grade JSON -> Completed / Invalid
        let pending =
            match run_preflight(grade_request(), &base_model, Duration::from_secs(30)).await {
                PreflightCompletion::Pending(p) => p,
                PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
            };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("badgrade.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let c = sp
                .claim(ClaimSelector::Next { task: None }, &claim_file, "w")
                .unwrap();
            let art = r#"{"answer":null,"score":9,"reasoning":"Score out of bounds."}"#;
            sp.respond(&c.request_id, &claim_file, art.to_owned(), false, None)
                .unwrap();
        });
        let comp = flight.receive().await.finish();
        worker.await.unwrap();
        assert_eq!(comp.evidence.execution, NativeExecution::Completed);
        assert_eq!(comp.evidence.outcome, NativeOutcome::Invalid);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ArtifactGradeInvalid
        );

        // 8. Claimed with no response before ExecutionDeadline -> Unknown (never free retry!)
        let pending =
            match run_preflight(answer_request(), &base_model, Duration::from_secs(5)).await {
                PreflightCompletion::Pending(p) => p,
                PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
            };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("silent.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let _ = sp
                .claim(ClaimSelector::Next { task: None }, &claim_file, "w")
                .unwrap();
        });
        worker.await.unwrap();
        let comp = flight.receive().await.finish();
        assert_eq!(comp.evidence.execution, NativeExecution::Unknown);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );
    }

    #[tokio::test]
    async fn spool_webhook_signs_hmac_retries_and_withdraws_early_when_unacked() {
        let tmp = persistent_dir();
        let spool_dir = tmp.path().join("spool");
        init_spool(&spool_dir, test_settings()).unwrap();

        let secret_bytes = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret_path = tmp.path().join("webhook.secret");
        std::fs::write(&secret_path, secret_bytes).unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Scenario A: First attempt returns 500, second attempt verifies HMAC + body-free payload
        // and returns 200, then worker responds.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("wh.claim");

        let server = tokio::spawn(async move {
            for attempt in 1..=2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut raw = vec![0u8; 4096];
                let n = stream.read(&mut raw).await.unwrap();
                let req_str = String::from_utf8_lossy(&raw[..n]).to_string();
                let (head, body) = req_str.split_once("\r\n\r\n").unwrap();
                let sig_header = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("x-agmi-signature:"))
                    .unwrap()
                    .split_once(':')
                    .unwrap()
                    .1
                    .trim();
                let (t_part, v1_part) = sig_header.split_once(',').unwrap();
                let ts: i64 = t_part.strip_prefix("t=").unwrap().parse().unwrap();
                let expected = sign_webhook_body(secret_bytes, ts, body.as_bytes());
                assert_eq!(format!("{t_part},{v1_part}"), expected);

                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(parsed["task"], "answer");
                assert!(parsed.get("prompt").is_none());
                assert!(parsed.get("policy").is_none());
                let req_id = parsed["request_id"].as_str().unwrap().to_owned();
                hits_srv.fetch_add(1, Ordering::SeqCst);

                if attempt == 1 {
                    stream
                        .write_all(b"HTTP/1.1 500 Internal Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    let sp = SpoolDir::open(&worker_dir).unwrap();
                    sp.claim(ClaimSelector::Id(req_id.clone()), &claim_file, "wh-worker")
                        .unwrap();
                    let art = r#"{"answer":"Deterministic consensus aligns nodes reliably.","score":null,"reasoning":null}"#;
                    sp.respond(&req_id, &claim_file, art.to_owned(), false, None)
                        .unwrap();
                }
            }
        });

        let model = spool_model(
            &spool_dir,
            Some(format!("http://{addr}/hook")),
            Some(secret_path.clone()),
        );
        let pending = match run_preflight(answer_request(), &model, Duration::from_secs(30)).await {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let comp = flight.receive().await.finish();
        server.await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(comp.evidence.execution, NativeExecution::Completed);
        assert_eq!(comp.evidence.outcome, NativeOutcome::Captured);

        // Scenario B: All webhook attempts fail (503) and nobody claims -> early Void{Withdrawn}
        // well before the 30-second execution deadline -> uncharged NotStarted!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener2.accept().await.unwrap();
                let mut raw = vec![0u8; 4096];
                let _ = stream.read(&mut raw).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let model2 = spool_model(
            &spool_dir,
            Some(format!("http://{addr2}/hook")),
            Some(secret_path),
        );
        let pending = match run_preflight(answer_request(), &model2, Duration::from_secs(30)).await
        {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };
        let started = std::time::Instant::now();
        let comp = flight.receive().await.finish();
        server2.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "early Void{{Withdrawn}} should return well before 30s deadline"
        );
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(comp.evidence.reason_code, NativeReasonCode::SpoolFault);
    }

    #[tokio::test]
    async fn w3_01_late_response_in_report_grace_window_is_unknown_spool_response_late() {
        let tmp = persistent_dir();
        let spool_dir = tmp.path().join("spool");
        init_spool(&spool_dir, test_settings()).unwrap();
        let model = spool_model(&spool_dir, None, None);

        // 5s budget -> 2s report_grace, so expires_unix_ms is ~3s after publish while
        // dispatch() still polls through the 2s grace window up to ~5s.
        let pending = match run_preflight(answer_request(), &model, Duration::from_secs(5)).await {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        let deadline = pending.execution_deadline();
        let flight = match pending.start(deadline) {
            InferenceStart::Started(f) => f,
            InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
        };

        let worker_dir = spool_dir.clone();
        let claim_file = tmp.path().join("late.claim");
        let worker = tokio::spawn(async move {
            let sp = SpoolDir::open(&worker_dir).unwrap();
            let claimed = sp
                .claim(ClaimSelector::Next { task: None }, &claim_file, "w-late")
                .unwrap();
            // Sleep past expires_unix_ms while still inside the 2s report grace window.
            let wait_ms = claimed
                .expires_unix_ms
                .saturating_sub(now_unix_ms())
                .saturating_add(150);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            let art = r#"{"answer":"Deterministic consensus aligns replicated nodes reliably.","score":null,"reasoning":null}"#;
            sp.respond(
                &claimed.request_id,
                &claim_file,
                art.to_owned(),
                false,
                None,
            )
            .unwrap();
        });

        let comp = flight.receive().await.finish();
        worker.await.unwrap();
        assert!(comp.result.is_err());
        assert_eq!(comp.evidence.execution, NativeExecution::Unknown);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::SpoolResponseLate
        );
    }

    #[tokio::test]
    async fn w3_06_publish_rejects_shortened_deadline_below_min_budget_as_not_started() {
        let tmp = persistent_dir();
        let spool_dir = tmp.path().join("spool");
        init_spool(&spool_dir, test_settings()).unwrap();
        let model = spool_model(&spool_dir, None, None);

        // Preflight succeeds with 30s budget (report_grace = 2s, min_budget = 2s).
        let pending = match run_preflight(answer_request(), &model, Duration::from_secs(30)).await {
            PreflightCompletion::Pending(p) => p,
            PreflightCompletion::Finished(c) => panic!("unexpected preflight finish: {c:?}"),
        };
        // Launch deadline re-derived to 3.5s (< min_budget 2s + report_grace 2s = 4s).
        let shortened =
            ExecutionDeadline::from_budget_capped(Duration::from_millis(3_500), i64::MAX).unwrap();
        let InferenceStart::Finished(comp) = pending.start(shortened) else {
            panic!("expected publish to refuse shortened deadline below min_budget + grace");
        };
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );
        let sp = SpoolDir::open(&spool_dir).unwrap();
        assert!(sp.list().unwrap().requests.is_empty());
        // Slot must be released cleanly on refusal.
        let _guard = sp.preflight_reserve().unwrap();
    }

    #[test]
    fn live_preflight_rejects_reserved_signing_material_and_missing_context() {
        let tmp = persistent_dir();
        let dir = tmp.path().join("spool");
        init_spool(&dir, test_settings()).unwrap();
        let credential = tmp.path().join("custom-auth-file");
        std::fs::write(&credential, [b'x'; 64]).unwrap();
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
        let reserved = crate::fs_util::ReservedContext {
            config_path: &tmp.path().join("config.toml"),
            credential_file: &credential,
            state_dir: &tmp.path().join("state"),
        };
        let model = spool_model(
            &dir,
            Some("https:hook.invalid".into()),
            Some(credential.clone()),
        );
        for context in [None, Some(&reserved)] {
            let deadline =
                ExecutionDeadline::from_budget_capped(Duration::from_secs(30), i64::MAX).unwrap();
            let failure = preflight(
                &model,
                &answer_request(),
                "policy",
                "prompt",
                "request",
                deadline,
                context,
            )
            .err()
            .expect("reserved credential cannot sign webhook");
            assert_eq!(
                failure.downcast_ref::<SolverNotStarted>().unwrap().0,
                "invalid_solver_setup"
            );
        }
    }

    #[test]
    fn w3_07_webhook_secret_size_and_single_newline_trim_boundaries() {
        let tmp = persistent_dir();
        let reserved = crate::fs_util::ReservedContext {
            config_path: &tmp.path().join("config.toml"),
            credential_file: &tmp.path().join("credential"),
            state_dir: &tmp.path().join("state"),
        };
        let read_webhook_secret = |path: &Path| read_webhook_secret_checked(&reserved, path);
        let write_secret = |name: &str, bytes: &[u8]| {
            let p = tmp.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            p
        };

        // 31 bytes + LF -> too short (31 < 32).
        let mut too_short = vec![b'a'; 31];
        too_short.push(b'\n');
        assert!(read_webhook_secret(&write_secret("short", &too_short)).is_err());

        // 32 bytes + LF -> trimmed to exact 32 bytes.
        let mut min_lf = vec![b'k'; 32];
        min_lf.push(b'\n');
        assert_eq!(
            read_webhook_secret(&write_secret("min_lf", &min_lf))
                .unwrap()
                .as_slice(),
            &[b'k'; 32]
        );

        // 4096 bytes + CRLF -> trimmed to exact 4096 bytes.
        let mut max_crlf = vec![b'm'; MAX_WEBHOOK_SECRET_BYTES];
        max_crlf.extend_from_slice(b"\r\n");
        assert_eq!(
            read_webhook_secret(&write_secret("max_crlf", &max_crlf))
                .unwrap()
                .len(),
            MAX_WEBHOOK_SECRET_BYTES
        );

        // 4097 bytes (no newline) -> rejected.
        let over_raw = vec![b'x'; MAX_WEBHOOK_SECRET_BYTES + 1];
        assert!(read_webhook_secret(&write_secret("over_raw", &over_raw)).is_err());

        // Oversized file ending in newline -> rejected (never silently truncated to prefix).
        let mut over_lf = vec![b'y'; MAX_WEBHOOK_SECRET_BYTES + 128];
        over_lf.push(b'\n');
        assert!(read_webhook_secret(&write_secret("over_lf", &over_lf)).is_err());

        // 4096 bytes + two trailing newlines -> rejected (only one trailing newline allowed).
        let mut double_lf = vec![b'z'; MAX_WEBHOOK_SECRET_BYTES];
        double_lf.extend_from_slice(b"\n\n");
        assert!(read_webhook_secret(&write_secret("double_lf", &double_lf)).is_err());
    }

    #[tokio::test]
    async fn w5b_webhook_test_preview_confirm_hmac_reserved_target_and_non_2xx() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, b"").unwrap();
        let secret_path = dir.path().join("webhook.secret");
        let secret_bytes = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(&secret_path, [secret_bytes.as_slice(), b"\n"].concat()).unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let spool_dir = dir.path().join("unused-spool");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut cfg = crate::config::Config {
            state_dir: dir.path().join("state"),
            ..Default::default()
        };
        cfg.network.credential_file = dir.path().join("api.key");
        cfg.capabilities.answer.model.harness = Harness::Spool;
        cfg.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: spool_dir.clone(),
            webhook_url: Some(format!(
                "http://{addr}/hooks/PATH_SECRET_TOKEN?token=SECRET_QUERY"
            )),
            webhook_secret_file: Some(dir.path().join("missing-secret-on-preview")),
            webhook_retry_seconds: 75,
            webhook_max_attempts: 2,
            context_isolation: crate::spool::ContextIsolation::Procedural,
            tool_isolation: crate::spool::ToolIsolation::TransportOnly,
            credential_separation: crate::spool::CredentialSeparation::None,
        });

        // 1. Preview succeeds without reading secret and redacts path + query tokens (origin-only).
        let preview = test_configured_webhook(&cfg_path, &cfg, LaneId::Answer, false)
            .await
            .unwrap();
        assert_eq!(preview["confirmed"], false);
        assert_eq!(preview["sent"], false);
        assert_eq!(preview["endpoint"], format!("http://{addr}"));
        assert!(!preview.to_string().contains("PATH_SECRET_TOKEN"));
        assert!(!preview.to_string().contains("SECRET_QUERY"));
        assert_eq!(preview["payload"]["event"], "agmi.webhook.ping");
        assert!(preview["payload"].get("request_id").is_none());

        // 2. Mine lane refused cleanly.
        let mine_err = test_configured_webhook(&cfg_path, &cfg, LaneId::Mine, false)
            .await
            .unwrap_err();
        assert_eq!(
            mine_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .map(|e| e.code),
            Some("webhook_not_supported")
        );

        // 3. Reserved target (`config_path`) refused on confirm.
        cfg.capabilities
            .answer
            .model
            .spool
            .as_mut()
            .unwrap()
            .webhook_secret_file = Some(cfg_path.clone());
        let reserved_err = test_configured_webhook(&cfg_path, &cfg, LaneId::Answer, true)
            .await
            .unwrap_err();
        assert_eq!(
            reserved_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .map(|e| e.code),
            Some("webhook_secret_invalid")
        );

        // 4. Confirm sends one HMAC-signed ping over raw secret bytes, returns 200, touches no spool.
        cfg.capabilities
            .answer
            .model
            .spool
            .as_mut()
            .unwrap()
            .webhook_secret_file = Some(secret_path.clone());
        let server_task = tokio::spawn(async move {
            // Serve 200 on first request, 401 on second; read full headers + Content-Length body
            // with explicit 64 KiB caps on accumulated headers and declared body size (W5B-14).
            const MAX_TEST_HTTP_BYTES: usize = 64 * 1024;
            for status_line in ["HTTP/1.1 200 OK", "HTTP/1.1 401 Unauthorized"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 1024];
                let header_end = loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "EOF before end of HTTP headers");
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        assert!(
                            pos + 4 <= MAX_TEST_HTTP_BYTES,
                            "HTTP headers exceeded 64 KiB cap"
                        );
                        break pos + 4;
                    }
                    assert!(
                        raw.len() <= MAX_TEST_HTTP_BYTES,
                        "HTTP headers exceeded 64 KiB cap"
                    );
                };
                let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .expect("webhook POST must send Content-Length");
                assert!(
                    content_len <= MAX_TEST_HTTP_BYTES,
                    "Content-Length {content_len} exceeded 64 KiB cap"
                );
                let total_expected = header_end + content_len;
                while raw.len() < total_expected {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "EOF before full Content-Length body");
                    raw.extend_from_slice(&chunk[..n]);
                    assert!(
                        raw.len() <= total_expected + chunk.len(),
                        "unexpected over-read beyond declared Content-Length"
                    );
                }
                let body =
                    String::from_utf8(raw[header_end..header_end + content_len].to_vec()).unwrap();
                let sig_line = headers
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("x-agmi-signature:"))
                    .unwrap();
                let sig_val = sig_line.split_once(':').unwrap().1.trim();
                let ts_str = sig_val
                    .split(',')
                    .find_map(|p| p.strip_prefix("t="))
                    .unwrap();
                let ts: i64 = ts_str.parse().unwrap();
                let expected = sign_webhook_body(secret_bytes, ts, body.as_bytes());
                assert_eq!(sig_val, expected, "signature must match raw secret bytes");
                let parsed_body: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(parsed_body["event"], "agmi.webhook.ping");
                assert_eq!(parsed_body["lane"], "answer");
                assert_eq!(parsed_body["ping"], true);
                let resp =
                    format!("{status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let ok_res = test_configured_webhook(&cfg_path, &cfg, LaneId::Answer, true)
            .await
            .unwrap();
        assert_eq!(ok_res["confirmed"], true);
        assert_eq!(ok_res["sent"], true);
        assert_eq!(ok_res["accepted"], true);
        assert_eq!(ok_res["http_status"], 200);
        assert_eq!(ok_res["endpoint"], format!("http://{addr}"));
        assert!(!ok_res.to_string().contains("PATH_SECRET_TOKEN"));
        assert!(!ok_res.to_string().contains("SECRET_QUERY"));
        assert!(
            !spool_dir.exists(),
            "webhook-test must never create or touch spool"
        );

        let unauth_res = test_configured_webhook(&cfg_path, &cfg, LaneId::Answer, true)
            .await
            .unwrap();
        assert_eq!(unauth_res["confirmed"], true);
        assert_eq!(unauth_res["sent"], true);
        assert_eq!(unauth_res["accepted"], false);
        assert_eq!(unauth_res["http_status"], 401);
        assert_eq!(unauth_res["error"], "http_non_2xx");
        assert!(!unauth_res.to_string().contains("PATH_SECRET_TOKEN"));

        server_task.await.unwrap();

        // 5. Closed listener reports connect_failed with sent: false.
        let closed_res = test_configured_webhook(&cfg_path, &cfg, LaneId::Answer, true)
            .await
            .unwrap();
        assert_eq!(closed_res["confirmed"], true);
        assert_eq!(closed_res["sent"], false);
        assert_eq!(closed_res["accepted"], false);
        assert!(closed_res["http_status"].is_null());
        assert_eq!(closed_res["error"], "connect_failed");
        assert!(!closed_res.to_string().contains("PATH_SECRET_TOKEN"));
        assert!(!closed_res.to_string().contains("SECRET_QUERY"));
    }

    #[tokio::test]
    async fn waiter_void_meta_lock_contention_retries_and_preserves_semantics() {
        // Long spool dispatches keep process-wide native `Scratch` cleanup active for
        // several seconds; isolate in a subprocess so concurrent `simulate::tests`
        // cleanup drains never see our test-only lock holds.
        const ISOLATED: &str = "AGMI_TEST_ISOLATED_SPOOL_VOID_CONTENTION";
        if std::env::var_os(ISOLATED).is_none() {
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "solver::spool::tests::waiter_void_meta_lock_contention_retries_and_preserves_semantics",
                        "--nocapture",
                    ])
                    .env(ISOLATED, "1")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("isolated spool lock contention test timed out")
            .expect("failed to launch isolated spool lock contention test");
            assert!(
                output.status.success(),
                "isolated spool lock contention test failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let lock_meta_exclusively = |dir: &Path| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.join(".lock"))
                .unwrap();
            assert!(crate::os::files::try_lock_exclusive(&file).unwrap());
            file
        };

        // Run all 4 independent spools concurrently so wall time stays ~5s total.
        let case1 = async {
            // 1. Claim-cutoff `spool_busy` retries once `.lock` clears -> proves unclaimed NotStarted.
            let tmp = persistent_dir();
            let spool_dir = tmp.path().join("spool");
            init_spool(&spool_dir, test_settings()).unwrap();
            let base_model = spool_model(&spool_dir, None, None);
            let pending =
                match run_preflight(answer_request(), &base_model, Duration::from_secs(5)).await {
                    PreflightCompletion::Pending(p) => p,
                    PreflightCompletion::Finished(c) => {
                        panic!("unexpected preflight finish: {c:?}")
                    }
                };
            let deadline = pending.execution_deadline();
            let flight = match pending.start(deadline) {
                InferenceStart::Started(f) => f,
                InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
            };
            let lock_file = lock_meta_exclusively(&spool_dir);
            let releaser = tokio::spawn(async move {
                // Hold `.lock` across claim cutoff (~2s into 5s budget), then release before expiry
                // so retry cleanly proves unclaimed `NotStarted`.
                tokio::time::sleep(Duration::from_millis(2300)).await;
                drop(lock_file);
            });
            let comp = flight.receive().await.finish();
            releaser.await.unwrap();
            assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
            assert_eq!(
                comp.evidence.reason_code,
                NativeReasonCode::ModelDeadlineExceeded
            );
        };

        let case2 = async {
            // 2. Claim-cutoff `spool_busy` while a worker claims & responds -> survives and captures!
            let tmp = persistent_dir();
            let spool_dir = tmp.path().join("spool");
            init_spool(&spool_dir, test_settings()).unwrap();
            let base_model = spool_model(&spool_dir, None, None);
            let pending =
                match run_preflight(answer_request(), &base_model, Duration::from_secs(6)).await {
                    PreflightCompletion::Pending(p) => p,
                    PreflightCompletion::Finished(c) => {
                        panic!("unexpected preflight finish: {c:?}")
                    }
                };
            let deadline = pending.execution_deadline();
            let flight = match pending.start(deadline) {
                InferenceStart::Started(f) => f,
                InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
            };
            let worker_dir = spool_dir.clone();
            let claim_file = tmp.path().join("busy_claimed.claim");
            let worker = tokio::spawn(async move {
                let sp = SpoolDir::open(&worker_dir).unwrap();
                let c = sp
                    .claim(ClaimSelector::Next { task: None }, &claim_file, "w")
                    .unwrap();
                // Hold `.lock` across claim cutoff (~3s into 6s budget), then release and respond.
                let lock_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(worker_dir.join(".lock"))
                    .unwrap();
                assert!(crate::os::files::try_lock_exclusive(&lock_file).unwrap());
                tokio::time::sleep(Duration::from_millis(3250)).await;
                drop(lock_file);
                let art = r#"{"answer":"Survived busy cutoff with consensus precision.","score":null,"reasoning":null}"#;
                sp.respond(&c.request_id, &claim_file, art.to_owned(), false, None)
                    .unwrap();
            });
            let comp = flight.receive().await.finish();
            worker.await.unwrap();
            assert_eq!(comp.evidence.execution, NativeExecution::Completed);
            assert_eq!(comp.evidence.reason_code, NativeReasonCode::Captured);
        };

        let case3 = async {
            // 3. Final deadline expiry under held `.lock` -> conservative Unknown (`model_deadline_exceeded`),
            //    never `NotStarted` and never flattened into `spool_fault`.
            let tmp = persistent_dir();
            let spool_dir = tmp.path().join("spool");
            init_spool(&spool_dir, test_settings()).unwrap();
            let base_model = spool_model(&spool_dir, None, None);
            let pending =
                match run_preflight(answer_request(), &base_model, Duration::from_secs(5)).await {
                    PreflightCompletion::Pending(p) => p,
                    PreflightCompletion::Finished(c) => {
                        panic!("unexpected preflight finish: {c:?}")
                    }
                };
            let deadline = pending.execution_deadline();
            let flight = match pending.start(deadline) {
                InferenceStart::Started(f) => f,
                InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
            };
            let lock_file = lock_meta_exclusively(&spool_dir);
            let comp = flight.receive().await.finish();
            drop(lock_file);
            assert_eq!(comp.evidence.execution, NativeExecution::Unknown);
            assert_eq!(
                comp.evidence.reason_code,
                NativeReasonCode::ModelDeadlineExceeded
            );
        };

        let case4 = async {
            // 4. Webhook exhaustion while `.lock` is held -> retries once lock clears and withdraws cleanly
            //    as `NotStarted` (`spool_fault`), never aborting with `Unknown/spool_fault`.
            let tmp = persistent_dir();
            let spool_dir = tmp.path().join("spool");
            init_spool(&spool_dir, test_settings()).unwrap();
            let secret_path = tmp.path().join("busy_wh.secret");
            std::fs::write(&secret_path, b"0123456789abcdef0123456789abcdef").unwrap();
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            // Wire-only HTTP webhook handler: sends 500 and notifies a separate test-side actor
            // over a channel so the mock HTTP server never opens or locks spool files directly.
            let (wh_done_tx, wh_done_rx) = tokio::sync::oneshot::channel::<()>();
            let srv = tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = wh_done_tx.send(());
                }
            });
            let spool_dir_wh = spool_dir.clone();
            let lock_actor = tokio::spawn(async move {
                let _ = wh_done_rx.await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let lock_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(spool_dir_wh.join(".lock"))
                    .unwrap();
                assert!(crate::os::files::try_lock_exclusive(&lock_file).unwrap());
                tokio::time::sleep(Duration::from_millis(1200)).await;
                drop(lock_file);
            });
            let mut wh_model = spool_model(
                &spool_dir,
                Some(format!("http://{addr}/hook")),
                Some(secret_path),
            );
            if let Some(sp) = wh_model.spool.as_mut() {
                sp.webhook_max_attempts = 1;
                sp.webhook_retry_seconds = 1;
            }
            let pending =
                match run_preflight(answer_request(), &wh_model, Duration::from_secs(6)).await {
                    PreflightCompletion::Pending(p) => p,
                    PreflightCompletion::Finished(c) => {
                        panic!("unexpected preflight finish: {c:?}")
                    }
                };
            let deadline = pending.execution_deadline();
            let flight = match pending.start(deadline) {
                InferenceStart::Started(f) => f,
                InferenceStart::Finished(c) => panic!("unexpected start finish: {c:?}"),
            };
            let comp = flight.receive().await.finish();
            srv.await.unwrap();
            lock_actor.await.unwrap();
            assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
            assert_eq!(comp.evidence.reason_code, NativeReasonCode::SpoolFault);
        };

        tokio::join!(case1, case2, case3, case4);
    }
}
