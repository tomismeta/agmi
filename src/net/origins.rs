//! Bounded, explicitly authorized origin fallback routing and retry-admission fencing.
//!
//! Delivery mirrors remain purely a transport concern: canonical backend identity,
//! credential authorization, SQLite restrictions, and operation bindings never change
//! when a request is delivered to an authorized alternate origin.
use crate::decision::circuit_breaker::{AIMD_MAX_LIMIT, ObservationKind, SCOPE_CLASS};
use crate::decision::origin_routing as kernel;
use crate::net::circuit_breaker::{CircuitBreakerSet, ReserveDecision};
use anyhow::{Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static NEXT_ROUTER_TOKEN: AtomicU64 = AtomicU64::new(1);

fn next_router_token() -> u64 {
    loop {
        let token = NEXT_ROUTER_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token != 0 {
            return token;
        }
    }
}

pub const MAX_FALLBACK_ORIGINS: usize = 3;
pub const MAX_CANDIDATE_ORIGINS: usize = 1 + MAX_FALLBACK_ORIGINS;
pub const MAX_ATTEMPTS_CAP: u8 = 5;
pub const DEFAULT_CONNECT_TIMEOUT_SECONDS: u64 = 5;
pub const MIN_CONNECT_TIMEOUT_SECONDS: u64 = 1;
pub const MAX_CONNECT_TIMEOUT_SECONDS: u64 = 15;
pub const DEFAULT_READ_ATTEMPT_SECONDS: u64 = 15;
pub const MIN_READ_ATTEMPT_SECONDS: u64 = 1;
pub const MAX_READ_ATTEMPT_SECONDS: u64 = 60;
pub const DEFAULT_STICKY_SECONDS: u64 = 300;
pub const MAX_STICKY_SECONDS: u64 = 3600;
pub const WINDOW_BUCKET_COUNT: usize = 60;
pub const SHORT_WINDOW_SECONDS: u64 = 15 * 60;
pub const LONG_WINDOW_SECONDS: u64 = 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowFailureReason {
    Connect,
    HeaderTimeout,
    StaleConnection,
    EdgeUnavailable,
    UnusableHttp,
}

impl WindowFailureReason {
    pub fn from_origin(failure: OriginFailure) -> Self {
        match failure {
            OriginFailure::Connect => Self::Connect,
            OriginFailure::HeaderTimeout => Self::HeaderTimeout,
            OriginFailure::StaleConnection => Self::StaleConnection,
            OriginFailure::EdgeUnavailable => Self::EdgeUnavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowOutcome {
    Success,
    Failure(WindowFailureReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginFailure {
    Connect,
    HeaderTimeout,
    StaleConnection,
    EdgeUnavailable,
}

impl OriginFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::HeaderTimeout => "header_timeout",
            Self::StaleConnection => "stale_connection",
            Self::EdgeUnavailable => "edge_unavailable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginPlan {
    origins: Vec<Url>,
    max_attempts: u8,
    connect_timeout_seconds: u64,
    read_attempt_seconds: u64,
    sticky_seconds: u64,
    configured: bool,
    effective_revision: String,
    membership_fingerprint: String,
}

impl OriginPlan {
    pub fn primary_only(primary: Url) -> Self {
        let origins = vec![primary];
        let membership_fingerprint = compute_membership_fingerprint(&origins);
        let effective_revision = compute_effective_revision(
            &origins,
            2,
            super::DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS,
            DEFAULT_READ_ATTEMPT_SECONDS,
            0,
            false,
        );
        Self {
            origins,
            max_attempts: 2,
            connect_timeout_seconds: super::DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS,
            read_attempt_seconds: DEFAULT_READ_ATTEMPT_SECONDS,
            sticky_seconds: 0,
            configured: false,
            effective_revision,
            membership_fingerprint,
        }
    }

    pub fn validated(
        primary: Url,
        fallbacks: Vec<Url>,
        max_attempts: Option<u8>,
        connect_timeout_seconds: u64,
        read_attempt_seconds: u64,
        sticky_seconds: u64,
        configured: bool,
    ) -> Result<Self> {
        ensure!(
            fallbacks.len() <= MAX_FALLBACK_ORIGINS,
            "at most {MAX_FALLBACK_ORIGINS} fallback origins are supported"
        );
        ensure!(
            (MIN_CONNECT_TIMEOUT_SECONDS..=MAX_CONNECT_TIMEOUT_SECONDS)
                .contains(&connect_timeout_seconds),
            "connect_timeout_seconds must be within {MIN_CONNECT_TIMEOUT_SECONDS}..={MAX_CONNECT_TIMEOUT_SECONDS}"
        );
        ensure!(
            (MIN_READ_ATTEMPT_SECONDS..=MAX_READ_ATTEMPT_SECONDS).contains(&read_attempt_seconds),
            "read_attempt_seconds must be within {MIN_READ_ATTEMPT_SECONDS}..={MAX_READ_ATTEMPT_SECONDS}"
        );
        ensure!(
            sticky_seconds <= MAX_STICKY_SECONDS,
            "sticky_seconds must be within 0..={MAX_STICKY_SECONDS}"
        );

        let primary_is_https = primary.scheme() == "https";
        let primary_is_loopback_http = primary.scheme() == "http" && super::is_loopback(&primary);
        ensure!(
            primary_is_https || primary_is_loopback_http,
            "primary origin must be HTTPS or loopback HTTP"
        );

        let mut origins = Vec::with_capacity(1 + fallbacks.len());
        origins.push(primary);
        for fb in fallbacks {
            if primary_is_https {
                ensure!(
                    fb.scheme() == "https",
                    "HTTPS plans cannot downgrade to an HTTP fallback origin"
                );
            } else {
                ensure!(
                    fb.scheme() == "http" && super::is_loopback(&fb),
                    "loopback fixture plans accept only loopback HTTP fallback origins"
                );
            }
            let normalized = fb.origin().ascii_serialization();
            ensure!(
                !origins
                    .iter()
                    .any(|existing| existing.origin().ascii_serialization() == normalized),
                "fallback origins must be distinct from the primary and each other"
            );
            origins.push(fb);
        }

        let count = u8::try_from(origins.len()).unwrap_or(u8::MAX);
        let max_allowed = count.saturating_add(1).min(MAX_ATTEMPTS_CAP);
        let resolved_attempts = max_attempts.unwrap_or(max_allowed);
        ensure!(
            kernel::valid_budget_bounds(count, resolved_attempts),
            "max_attempts must be within {count}..={max_allowed}"
        );

        let effective_connect = if configured {
            connect_timeout_seconds
        } else {
            super::DEFAULT_HOSTED_CONNECT_TIMEOUT_SECONDS
        };
        let effective_sticky = if origins.len() > 1 { sticky_seconds } else { 0 };
        let membership_fingerprint = compute_membership_fingerprint(&origins);
        let effective_revision = compute_effective_revision(
            &origins,
            resolved_attempts,
            effective_connect,
            read_attempt_seconds,
            effective_sticky,
            configured,
        );
        Ok(Self {
            origins,
            max_attempts: resolved_attempts,
            connect_timeout_seconds: effective_connect,
            read_attempt_seconds,
            sticky_seconds: effective_sticky,
            configured,
            effective_revision,
            membership_fingerprint,
        })
    }

    /// Intersect an authorized origin plan with the shipped official MinePOA public-report origins.
    pub fn intersect_official_reports(&self) -> Option<Self> {
        let primary = self.origins.first()?;
        let primary_str = primary.origin().ascii_serialization();
        if !matches!(
            primary_str.as_str(),
            super::MINEPOA_PRIMARY_ORIGIN | super::MINEPOA_MIRROR_ORIGIN
        ) {
            return None;
        }
        let fallbacks: Vec<Url> = self
            .origins
            .iter()
            .skip(1)
            .filter(|url| {
                matches!(
                    url.origin().ascii_serialization().as_str(),
                    super::MINEPOA_PRIMARY_ORIGIN | super::MINEPOA_MIRROR_ORIGIN
                )
            })
            .cloned()
            .collect();
        let count = u8::try_from(1 + fallbacks.len()).unwrap_or(1);
        let clamped_attempts = self
            .max_attempts
            .clamp(count, count.saturating_add(1).min(MAX_ATTEMPTS_CAP));
        Self::validated(
            primary.clone(),
            fallbacks,
            Some(clamped_attempts),
            self.connect_timeout_seconds,
            self.read_attempt_seconds,
            self.sticky_seconds,
            self.configured,
        )
        .ok()
    }

    pub fn origins(&self) -> &[Url] {
        &self.origins
    }

    pub fn primary(&self) -> &Url {
        &self.origins[0]
    }

    pub fn has_fallbacks(&self) -> bool {
        self.origins.len() > 1
    }

    pub fn configured(&self) -> bool {
        self.configured
    }

    pub fn max_attempts(&self) -> u8 {
        self.max_attempts
    }

    pub fn connect_timeout_seconds(&self) -> u64 {
        self.connect_timeout_seconds
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_seconds)
    }

    pub fn read_attempt_seconds(&self) -> u64 {
        self.read_attempt_seconds
    }

    pub fn read_attempt_timeout(&self) -> Duration {
        Duration::from_secs(self.read_attempt_seconds)
    }

    pub fn sticky_seconds(&self) -> u64 {
        self.sticky_seconds
    }

    pub fn sticky_duration(&self) -> Duration {
        Duration::from_secs(self.sticky_seconds)
    }

    pub fn effective_revision(&self) -> &str {
        &self.effective_revision
    }

    pub fn membership_fingerprint(&self) -> &str {
        &self.membership_fingerprint
    }
}

fn compute_membership_fingerprint(origins: &[Url]) -> String {
    let list: Vec<String> = origins
        .iter()
        .map(|url| url.origin().ascii_serialization())
        .collect();
    let bytes = serde_json::to_vec(&list).unwrap_or_default();
    crate::fs_util::sha256_hex(&bytes)
}

fn compute_effective_revision(
    origins: &[Url],
    max_attempts: u8,
    connect_timeout_seconds: u64,
    read_attempt_seconds: u64,
    sticky_seconds: u64,
    configured: bool,
) -> String {
    let list: Vec<String> = origins
        .iter()
        .map(|url| url.origin().ascii_serialization())
        .collect();
    let payload = json!({
        "configured": configured,
        "origins": list,
        "max_attempts": max_attempts,
        "connect_timeout_seconds": connect_timeout_seconds,
        "read_attempt_seconds": read_attempt_seconds,
        "sticky_seconds": sticky_seconds,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    crate::fs_util::sha256_hex(&bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryFenceToken {
    generation: u64,
    eligible: bool,
}

#[derive(Default)]
struct FenceState {
    generation: u64,
    pending_restrictions: u64,
}

/// Account-scoped fence spanning router replacements. Any newly observed HTTP restriction
/// or authority/policy revocation immediately invalidates in-flight secondary origin attempts
/// across concurrent lanes before the coordinator even finishes draining/persisting state.
#[derive(Default)]
pub struct RetryAdmissionFence {
    state: Mutex<FenceState>,
}

impl RetryAdmissionFence {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn capture_token(&self) -> RetryFenceToken {
        match self.state.lock() {
            Ok(guard) => {
                let (generation, eligible) =
                    kernel::fence_capture(guard.generation, guard.pending_restrictions);
                RetryFenceToken {
                    generation,
                    eligible,
                }
            }
            Err(_) => RetryFenceToken {
                generation: 0,
                eligible: false,
            },
        }
    }

    /// Call immediately upon receiving restriction headers or body-only restriction floors
    /// to veto secondary attempts on sibling lanes until durable persistence drains.
    pub fn note_restriction_received(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let (next_gen, next_pending) =
                kernel::fence_note_restriction(guard.generation, guard.pending_restrictions);
            guard.generation = next_gen;
            guard.pending_restrictions = next_pending;
        }
    }

    /// Call on authority changes, mirror revocations, or fail-closed policy downgrades to
    /// immediately invalidate every outstanding secondary-attempt token across in-flight tasks.
    pub fn revoke_authority(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let (next_gen, next_pending) =
                kernel::fence_revoke_authority(guard.generation, guard.pending_restrictions);
            guard.generation = next_gen;
            guard.pending_restrictions = next_pending;
        }
    }

    /// Call once the coordinator has persisted or finalized a previously noted restriction.
    pub fn acknowledge_restriction_drained(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let (next_gen, next_pending) =
                kernel::fence_ack_drain(guard.generation, guard.pending_restrictions);
            guard.generation = next_gen;
            guard.pending_restrictions = next_pending;
        }
    }

    pub fn secondary_attempt_allowed(&self, token: RetryFenceToken) -> bool {
        self.state.lock().is_ok_and(|guard| {
            kernel::fence_allows(
                token.generation,
                token.eligible,
                guard.generation,
                guard.pending_restrictions,
            )
        })
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginRole {
    Primary,
    Fallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginEndpointClass {
    Read,
    Effect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginEndpointStatus {
    pub index: usize,
    pub role: OriginRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_endpoint_class: Option<OriginEndpointClass>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub usable_completions: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginDeliverySnapshot {
    pub enabled: bool,
    pub policy_revision: String,
    pub configured_origins: usize,
    pub preferred_index: usize,
    pub last_switch_at: Option<i64>,
    pub preference_until: Option<i64>,
    pub last_switch_reason: Option<String>,
    pub failover_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failover_at: Option<i64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub logical_requests_attempting_fallback: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub usable_fallback_completions: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<OriginEndpointStatus>,
}

#[derive(Clone, Copy, Default)]
struct OriginStatusState {
    last_success_at: Option<i64>,
    last_failure_at: Option<i64>,
    last_failure_reason: Option<OriginFailure>,
    last_endpoint_class: Option<OriginEndpointClass>,
    usable_completions: u64,
    last_outcome_failed: bool,
}

impl OriginStatusState {
    fn has_activity(&self) -> bool {
        self.last_success_at.is_some()
            || self.last_failure_at.is_some()
            || self.usable_completions > 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginLatencyHistogram {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub le_250: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub le_1000: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub le_3000: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub le_10000: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gt_10000: u64,
}

impl OriginLatencyHistogram {
    pub fn is_empty(&self) -> bool {
        self.le_250 == 0
            && self.le_1000 == 0
            && self.le_3000 == 0
            && self.le_10000 == 0
            && self.gt_10000 == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginWindowEndpoint {
    pub index: usize,
    pub role: OriginRole,
    pub requests: u64,
    pub successes: u64,
    pub failures: u64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub failures_by_reason: std::collections::BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms_histogram: Option<OriginLatencyHistogram>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginWindowSummary {
    pub window_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<OriginWindowEndpoint>,
}

/// Separate sibling snapshot for rolling 15m/1h origin telemetry stored OUTSIDE
/// `origin_delivery` so prior-release strict `OriginDeliverySnapshot` round-trip validation
/// remains 100% intact across bidirectional N-1 rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginDeliveryWindowsSnapshot {
    pub policy_revision: String,
    pub configured_origins: usize,
    pub sampled_at: i64,
    pub preference_explanation: String,
    pub window_15m: OriginWindowSummary,
    pub window_1h: OriginWindowSummary,
}

impl OriginDeliveryWindowsSnapshot {
    pub fn has_activity(&self) -> bool {
        self.window_15m.origins.iter().any(|o| o.requests > 0)
            || self.window_1h.origins.iter().any(|o| o.requests > 0)
    }

    pub fn is_valid(&self) -> bool {
        let valid_explanation = matches!(
            self.preference_explanation.as_str(),
            "primary_only_configured"
                | "primary_preferred"
                | "sticky_fallback_active"
                | "primary_reprobe_due"
                | "primary_probe_in_flight"
        );
        if !valid_explanation
            || self.configured_origins == 0
            || self.configured_origins > MAX_CANDIDATE_ORIGINS
            || !crate::fs_util::is_lower_hex(&self.policy_revision, 64)
            || self.sampled_at < 0
            || self.window_15m.window_seconds != SHORT_WINDOW_SECONDS
            || self.window_1h.window_seconds != LONG_WINDOW_SECONDS
        {
            return false;
        }
        let valid_window = |w: &OriginWindowSummary| -> bool {
            if w.origins.len() > self.configured_origins {
                return false;
            }
            let mut seen = std::collections::HashSet::with_capacity(w.origins.len());
            for ep in &w.origins {
                let expected_role = if ep.index == 0 {
                    OriginRole::Primary
                } else {
                    OriginRole::Fallback
                };
                if ep.index >= self.configured_origins
                    || !seen.insert(ep.index)
                    || ep.role != expected_role
                    || ep.requests != ep.successes.saturating_add(ep.failures)
                    || ep.failures_by_reason.keys().any(|k| {
                        !matches!(
                            k.as_str(),
                            "connect"
                                | "header_timeout"
                                | "stale_connection"
                                | "edge_unavailable"
                                | "unusable_http"
                        )
                    })
                {
                    return false;
                }
            }
            true
        };
        valid_window(&self.window_15m) && valid_window(&self.window_1h)
    }
}

#[derive(Clone, Copy, Default)]
struct MinuteBucket {
    minute: i64,
    successes: u32,
    failures: u32,
    failure_connect: u32,
    failure_header_timeout: u32,
    failure_stale_connection: u32,
    failure_edge_unavailable: u32,
    failure_unusable_http: u32,
    latency: [u32; 5],
}

impl MinuteBucket {
    fn reset(&mut self, minute: i64) {
        *self = Self {
            minute,
            ..Self::default()
        };
    }

    fn record(&mut self, outcome: WindowOutcome, elapsed_ms: Option<u64>) {
        match outcome {
            WindowOutcome::Success => self.successes = self.successes.saturating_add(1),
            WindowOutcome::Failure(reason) => {
                self.failures = self.failures.saturating_add(1);
                match reason {
                    WindowFailureReason::Connect => {
                        self.failure_connect = self.failure_connect.saturating_add(1);
                    }
                    WindowFailureReason::HeaderTimeout => {
                        self.failure_header_timeout = self.failure_header_timeout.saturating_add(1);
                    }
                    WindowFailureReason::StaleConnection => {
                        self.failure_stale_connection =
                            self.failure_stale_connection.saturating_add(1);
                    }
                    WindowFailureReason::EdgeUnavailable => {
                        self.failure_edge_unavailable =
                            self.failure_edge_unavailable.saturating_add(1);
                    }
                    WindowFailureReason::UnusableHttp => {
                        self.failure_unusable_http = self.failure_unusable_http.saturating_add(1);
                    }
                }
            }
        }
        if let Some(ms) = elapsed_ms {
            let slot = if ms <= 250 {
                0
            } else if ms <= 1000 {
                1
            } else if ms <= 3000 {
                2
            } else if ms <= 10_000 {
                3
            } else {
                4
            };
            self.latency[slot] = self.latency[slot].saturating_add(1);
        }
    }
}

struct RouterState {
    preferred: usize,
    sticky_until: Option<Instant>,
    preference_until_unix: Option<i64>,
    last_switch_at: Option<i64>,
    last_failover_at: Option<i64>,
    last_switch_reason: Option<OriginFailure>,
    failover_count: u64,
    logical_requests_attempting_fallback: u64,
    usable_fallback_completions: u64,
    origins: [OriginStatusState; MAX_CANDIDATE_ORIGINS],
    window_buckets: [[MinuteBucket; WINDOW_BUCKET_COUNT]; MAX_CANDIDATE_ORIGINS],
    generation: u64,
    router_epoch: u64,
    router_token: u64,
    observation_generation: u64,
    telemetry_revision: u64,
    window_telemetry_revision: u64,
    probe_in_flight: bool,
    breakers: CircuitBreakerSet,
}

impl RouterState {
    fn new(router_token: u64, origin_count: usize) -> Self {
        Self {
            router_token,
            breakers: CircuitBreakerSet::new(origin_count, Instant::now()),
            ..Self::default()
        }
    }
}

impl Default for RouterState {
    fn default() -> Self {
        Self {
            preferred: 0,
            sticky_until: None,
            preference_until_unix: None,
            last_switch_at: None,
            last_failover_at: None,
            last_switch_reason: None,
            failover_count: 0,
            logical_requests_attempting_fallback: 0,
            usable_fallback_completions: 0,
            origins: [OriginStatusState::default(); MAX_CANDIDATE_ORIGINS],
            window_buckets: [[MinuteBucket::default(); WINDOW_BUCKET_COUNT]; MAX_CANDIDATE_ORIGINS],
            generation: 0,
            router_epoch: 0,
            router_token: 0,
            observation_generation: 0,
            telemetry_revision: 0,
            window_telemetry_revision: 0,
            probe_in_flight: false,
            breakers: CircuitBreakerSet::new(1, Instant::now()),
        }
    }
}

pub struct ProbeClaim {
    state: Arc<Mutex<RouterState>>,
    generation: u64,
    released: bool,
}

impl ProbeClaim {
    fn disarm(&mut self) {
        self.released = true;
    }

    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut guard) = self.state.lock() {
            let ks = kernel::StickyState {
                origin_count: MAX_CANDIDATE_ORIGINS as u8,
                preferred: u8::try_from(guard.preferred).unwrap_or(0),
                sticky_active: guard.sticky_until.is_some(),
                sticky_expired: false,
                probe_in_flight: guard.probe_in_flight,
                generation: guard.generation,
            };
            let was_probe = guard.probe_in_flight;
            guard.probe_in_flight =
                kernel::release_cancelled_probe(ks, self.generation).probe_in_flight;
            if guard.probe_in_flight != was_probe {
                guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
            }
        }
    }
}

impl Drop for ProbeClaim {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct AttemptPlan {
    candidates: [usize; MAX_CANDIDATE_ORIGINS],
    budget: kernel::AttemptBudget,
    generation: u64,
    is_primary_probe: bool,
    endpoint_class: OriginEndpointClass,
    fallback_accounted: bool,
    origin_completion_recorded: bool,
    probe_claim: Option<ProbeClaim>,
}

impl AttemptPlan {
    pub fn is_primary_probe(&self) -> bool {
        self.is_primary_probe
    }

    pub fn endpoint_class(&self) -> OriginEndpointClass {
        self.endpoint_class
    }

    pub fn attempted_fallback(&self) -> bool {
        self.budget.visited_origins > 1
    }

    fn take_fallback_accounting(&mut self) -> bool {
        if self.fallback_accounted || !self.attempted_fallback() {
            return false;
        }
        self.fallback_accounted = true;
        true
    }

    pub(crate) fn budget(&self) -> kernel::AttemptBudget {
        self.budget
    }

    pub fn take_next_origin(&mut self) -> Option<usize> {
        let idx = usize::from(self.budget.visited_origins);
        let next = kernel::take_next_origin(self.budget)?;
        self.budget = next;
        Some(self.candidates[idx])
    }

    pub fn unvisited_distinct(&self) -> usize {
        usize::from(kernel::unvisited_distinct(self.budget))
    }

    /// True iff a single stale-pooled-socket recovery attempt is permitted on the
    /// current origin without consuming budget reserved for remaining distinct origins.
    pub fn try_claim_stale_socket_retry(&mut self) -> bool {
        let Some(next) = kernel::claim_stale_socket_retry(self.budget) else {
            return false;
        };
        self.budget = next;
        true
    }

    /// Compute the per-attempt header budget for an eligible read:
    /// - When alternate distinct origins remain (`k > 1`), bound to `min(remaining / k, read_attempt_timeout)`.
    /// - For the final candidate origin (`k <= 1`), grant the full `remaining` logical deadline.
    pub fn read_header_budget(
        &self,
        remaining: Duration,
        read_attempt_timeout: Duration,
    ) -> Duration {
        let k = self.unvisited_distinct().saturating_add(1);
        if k <= 1 {
            return remaining;
        }
        let share = remaining / u32::try_from(k).unwrap_or(u32::MAX);
        let bounded = share.min(read_attempt_timeout);
        if bounded.is_zero() && !remaining.is_zero() {
            Duration::from_millis(1).min(remaining)
        } else {
            bounded
        }
    }

    /// Disarm the RAII probe claim without reacquiring the router mutex.
    /// Must only be called while the caller already holds `RouterState`'s mutex lock.
    fn disarm_probe(&mut self) {
        if let Some(mut claim) = self.probe_claim.take() {
            claim.disarm();
        }
    }

    pub fn release_probe(&mut self) {
        if let Some(mut claim) = self.probe_claim.take() {
            claim.release();
        }
    }
}

/// RAII handle for acquired circuit-breaker probe/flight ownership (Section 5).
/// Released exactly once on transport settlement or drop (sent-aware).
pub(crate) struct BreakerLease {
    state: Arc<Mutex<RouterState>>,
    router_token: u64,
    breaker_generation: u64,
    start_seq: u64,
    endpoint_class_id: usize,
    probe_owner: Option<u64>,
    acquired_mask: u8,
    probe_origin: usize,
    sent: bool,
    had_prior_transport_loss: bool,
    settled: bool,
}

impl BreakerLease {
    pub(crate) fn mark_sent(&mut self) {
        self.sent = true;
    }

    pub(crate) fn mark_transport_loss(&mut self) {
        self.had_prior_transport_loss = true;
    }
}

impl Drop for BreakerLease {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let Some(owner) = self.probe_owner else {
            return;
        };
        if self.acquired_mask == 0 {
            return;
        }
        if let Ok(mut guard) = self.state.lock()
            && guard.router_token == self.router_token
        {
            guard.breakers.release_acquired_scopes(
                Instant::now(),
                self.breaker_generation,
                owner,
                self.acquired_mask,
                self.probe_origin,
                self.endpoint_class_id,
                self.sent,
            );
        }
    }
}

/// RAII token attached to an unrestricted 2xx `HostedResponse` so semantic validation
/// in the runtime settles the endpoint-class circuit breaker (Section 5, C3).
/// Dropping without calling `mark_valid()` releases any held `SCOPE_CLASS` probe
/// with `sent = true` and grants no class success credit.
pub(crate) struct ClassSettlement {
    state: Arc<Mutex<RouterState>>,
    router_token: u64,
    breaker_generation: u64,
    start_seq: u64,
    probe_owner: Option<u64>,
    remaining_class_mask: u8,
    probe_origin: usize,
    endpoint_class_id: usize,
    settled: AtomicBool,
}

impl ClassSettlement {
    pub(crate) fn mark_valid(&self) {
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut guard) = self.state.lock()
            && guard.router_token == self.router_token
        {
            guard.breakers.settle_class_semantic_valid(
                Instant::now(),
                self.breaker_generation,
                self.start_seq,
                self.probe_owner,
                self.endpoint_class_id,
            );
        }
    }
}

impl Drop for ClassSettlement {
    fn drop(&mut self) {
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        if (self.remaining_class_mask & SCOPE_CLASS) == 0 {
            return;
        }
        let Some(owner) = self.probe_owner else {
            return;
        };
        if let Ok(mut guard) = self.state.lock()
            && guard.router_token == self.router_token
        {
            guard.breakers.release_acquired_scopes(
                Instant::now(),
                self.breaker_generation,
                owner,
                SCOPE_CLASS,
                self.probe_origin,
                self.endpoint_class_id,
                true,
            );
        }
    }
}

/// Synchronous, non-cloneable RAII route/probe lease obtained BEFORE SQLite read
/// reservation and transferred into async protocol execution (Section 4.2 H4).
/// Dropping the lease releases all acquired probe/pressure scopes cleanly.
pub struct RouteLease {
    attempt_plan: AttemptPlan,
    breaker_lease: Option<BreakerLease>,
    router_token: u64,
    endpoint_class_id: u8,
}

impl RouteLease {
    pub fn router_token(&self) -> u64 {
        self.router_token
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn endpoint_class_id(&self) -> u8 {
        self.endpoint_class_id
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_primary_probe(&self) -> bool {
        self.attempt_plan.is_primary_probe()
    }

    pub(crate) fn into_parts(self) -> (AttemptPlan, Option<BreakerLease>) {
        (self.attempt_plan, self.breaker_lease)
    }
}

pub struct OriginRouter {
    plan: OriginPlan,
    state: Arc<Mutex<RouterState>>,
    fence: Arc<RetryAdmissionFence>,
    router_epoch: u64,
    router_token: u64,
}

impl OriginRouter {
    pub fn new(plan: OriginPlan, fence: Arc<RetryAdmissionFence>) -> Self {
        let router_token = next_router_token();
        let state = RouterState::new(router_token, plan.origins.len());
        Self {
            plan,
            state: Arc::new(Mutex::new(state)),
            fence,
            router_epoch: 0,
            router_token,
        }
    }

    pub fn plan(&self) -> &OriginPlan {
        &self.plan
    }

    pub fn fence(&self) -> &Arc<RetryAdmissionFence> {
        &self.fence
    }

    pub fn router_token(&self) -> u64 {
        self.router_token
    }

    /// Synchronously obtain a generation-bound read route & circuit-breaker lease
    /// BEFORE SQLite claim. Single lock acquisition; works identically for single-origin
    /// and multi-origin plans; fails open on poisoned mutex (Section 5).
    pub fn reserve_read_lease(&self, endpoint_class_id: u8) -> Option<RouteLease> {
        self.reserve_read_lease_at(Instant::now(), endpoint_class_id)
    }

    pub fn reserve_read_lease_at(&self, now: Instant, endpoint_class_id: u8) -> Option<RouteLease> {
        let len = self.plan.origins.len().min(MAX_CANDIDATE_ORIGINS);
        let origin_count = u8::try_from(len).unwrap_or(1);
        let mut base_candidates = [0usize; MAX_CANDIDATE_ORIGINS];
        for (slot, index) in base_candidates.iter_mut().take(len).enumerate() {
            *index = slot;
        }
        let Ok(mut guard) = self.state.lock() else {
            // Poisoned mutex fails open for breaker gating (Section 5).
            let fresh_budget = kernel::AttemptBudget {
                origin_count,
                max_attempts: self.plan.max_attempts,
                visited_origins: 0,
                attempts_used: 0,
                stale_retry_used: false,
            };
            return Some(RouteLease {
                attempt_plan: AttemptPlan {
                    candidates: base_candidates,
                    budget: fresh_budget,
                    generation: 0,
                    is_primary_probe: false,
                    endpoint_class: OriginEndpointClass::Read,
                    fallback_accounted: false,
                    origin_completion_recorded: false,
                    probe_claim: None,
                },
                breaker_lease: None,
                router_token: self.router_token,
                endpoint_class_id,
            });
        };
        if guard.router_token != self.router_token || self.router_epoch != guard.router_epoch {
            return None;
        }

        // Compute sticky candidate ordering without committing sticky probe yet.
        let (wanted_primary_probe, sticky_gen) = if len > 1 {
            let preferred = guard.preferred.min(len - 1);
            let sticky_active =
                self.plan.sticky_seconds > 0 && guard.sticky_until.is_some_and(|until| now < until);
            let sticky_expired = self.plan.sticky_seconds > 0
                && preferred != 0
                && guard.sticky_until.is_none_or(|until| now >= until);
            let ks = kernel::StickyState {
                origin_count,
                preferred: u8::try_from(preferred).unwrap_or(0),
                sticky_active,
                sticky_expired,
                probe_in_flight: guard.probe_in_flight,
                generation: guard.generation,
            };
            let begun = kernel::begin_route(ks, true);
            let start_origin = usize::from(begun.start_origin);
            if start_origin != 0 {
                base_candidates[0] = start_origin;
                let mut pos = 1;
                for index in 0..len {
                    if index != start_origin {
                        base_candidates[pos] = index;
                        pos += 1;
                    }
                }
            } else if begun.claimed_probe && preferred != 0 {
                base_candidates[0] = 0;
                base_candidates[1] = preferred;
                let mut pos = 2;
                for index in 1..len {
                    if index != preferred {
                        base_candidates[pos] = index;
                        pos += 1;
                    }
                }
            }
            (begun.claimed_probe, begun.state.generation)
        } else {
            (false, 0)
        };

        let decision = guard.breakers.reserve_read_plan(
            now,
            &base_candidates[..len],
            origin_count,
            self.plan.max_attempts,
            usize::from(endpoint_class_id),
        );

        match decision {
            ReserveDecision::Denied => None,
            ReserveDecision::Probe {
                origin_index,
                owner,
                acquired_mask,
                breaker_generation,
                start_seq,
                budget,
            } => {
                let mut candidates = [0usize; MAX_CANDIDATE_ORIGINS];
                candidates[0] = origin_index;
                // Section 5: Disarm/skip sticky failback probe if redirected away from primary.
                let commit_sticky_probe = wanted_primary_probe && origin_index == 0;
                let probe_claim = if commit_sticky_probe {
                    guard.probe_in_flight = true;
                    guard.window_telemetry_revision =
                        guard.window_telemetry_revision.saturating_add(1);
                    Some(ProbeClaim {
                        state: Arc::clone(&self.state),
                        generation: sticky_gen,
                        released: false,
                    })
                } else {
                    None
                };
                Some(RouteLease {
                    attempt_plan: AttemptPlan {
                        candidates,
                        budget: kernel::AttemptBudget {
                            origin_count: 1,
                            max_attempts: budget,
                            visited_origins: 0,
                            attempts_used: 0,
                            stale_retry_used: false,
                        },
                        generation: sticky_gen,
                        is_primary_probe: commit_sticky_probe,
                        endpoint_class: OriginEndpointClass::Read,
                        fallback_accounted: false,
                        origin_completion_recorded: false,
                        probe_claim,
                    },
                    breaker_lease: Some(BreakerLease {
                        state: Arc::clone(&self.state),
                        router_token: self.router_token,
                        breaker_generation,
                        start_seq,
                        endpoint_class_id: usize::from(endpoint_class_id),
                        probe_owner: Some(owner),
                        acquired_mask,
                        probe_origin: origin_index,
                        sent: false,
                        had_prior_transport_loss: false,
                        settled: false,
                    }),
                    router_token: self.router_token,
                    endpoint_class_id,
                })
            }
            ReserveDecision::Normal {
                candidates,
                active_count,
                budget,
                breaker_generation,
                start_seq,
            } => {
                let commit_sticky_probe =
                    wanted_primary_probe && active_count > 0 && candidates[0] == 0;
                let probe_claim = if commit_sticky_probe {
                    guard.probe_in_flight = true;
                    guard.window_telemetry_revision =
                        guard.window_telemetry_revision.saturating_add(1);
                    Some(ProbeClaim {
                        state: Arc::clone(&self.state),
                        generation: sticky_gen,
                        released: false,
                    })
                } else {
                    None
                };
                Some(RouteLease {
                    attempt_plan: AttemptPlan {
                        candidates,
                        budget: kernel::AttemptBudget {
                            origin_count: u8::try_from(active_count).unwrap_or(1),
                            max_attempts: budget,
                            visited_origins: 0,
                            attempts_used: 0,
                            stale_retry_used: false,
                        },
                        generation: sticky_gen,
                        is_primary_probe: commit_sticky_probe,
                        endpoint_class: OriginEndpointClass::Read,
                        fallback_accounted: false,
                        origin_completion_recorded: false,
                        probe_claim,
                    },
                    breaker_lease: Some(BreakerLease {
                        state: Arc::clone(&self.state),
                        router_token: self.router_token,
                        breaker_generation,
                        start_seq,
                        endpoint_class_id: usize::from(endpoint_class_id),
                        probe_owner: None,
                        acquired_mask: 0,
                        probe_origin: candidates[0],
                        sent: false,
                        had_prior_transport_loss: false,
                        settled: false,
                    }),
                    router_token: self.router_token,
                    endpoint_class_id,
                })
            }
        }
    }

    /// Record an intermediate transport outage on one candidate origin before advancing
    /// to an alternate origin. Runs unconditionally for single- and multi-origin plans.
    pub(crate) fn record_breaker_intermediate_outage(
        &self,
        lease: &mut BreakerLease,
        origin_index: usize,
    ) {
        lease.mark_transport_loss();
        if lease.settled || lease.router_token != self.router_token {
            return;
        }
        if let Ok(mut guard) = self.state.lock()
            && guard.router_token == self.router_token
            && self.router_epoch == guard.router_epoch
        {
            guard.breakers.record_intermediate_origin_outage(
                Instant::now(),
                lease.breaker_generation,
                lease.start_seq,
                origin_index,
            );
        }
    }

    /// Settle the circuit-breaker lease at transport completion.
    /// Returns a `ClassSettlement` RAII token when an unrestricted 2xx response defers
    /// endpoint-class validation to the runtime semantic validator.
    pub(crate) fn settle_breaker_transport(
        &self,
        lease: Option<&mut BreakerLease>,
        origin_index: usize,
        kind: ObservationKind,
        restricted: bool,
    ) -> Option<ClassSettlement> {
        let lease = lease?;
        if lease.settled {
            return None;
        }
        lease.settled = true;
        if lease.router_token != self.router_token {
            return None;
        }
        let Ok(mut guard) = self.state.lock() else {
            return None;
        };
        if guard.router_token != self.router_token || self.router_epoch != guard.router_epoch {
            return None;
        }
        let remaining_class_mask = guard.breakers.settle_transport_outcome(
            Instant::now(),
            lease.breaker_generation,
            lease.start_seq,
            lease.probe_owner,
            lease.acquired_mask,
            origin_index,
            lease.endpoint_class_id,
            kind,
            restricted,
            lease.had_prior_transport_loss,
        );
        if !restricted && kind == ObservationKind::Http2xxUnresolved {
            Some(ClassSettlement {
                state: Arc::clone(&self.state),
                router_token: self.router_token,
                breaker_generation: lease.breaker_generation,
                start_seq: lease.start_seq,
                probe_owner: lease.probe_owner,
                remaining_class_mask,
                probe_origin: origin_index,
                endpoint_class_id: lease.endpoint_class_id,
                settled: AtomicBool::new(false),
            })
        } else {
            None
        }
    }

    /// Verify that a pre-reserved `RouteLease` still belongs to the live router generation.
    pub fn lease_is_current(&self, lease: &RouteLease) -> bool {
        let token = lease.router_token();
        if token == 0 || token != self.router_token() {
            return false;
        }
        match self.state.lock() {
            Ok(guard) => guard.router_token == token,
            // Poisoned mutex fails open for breaker/lease gating (Section 5).
            Err(_) => true,
        }
    }

    /// Read-only mask of currently blocked (non-probe-eligible open) endpoint classes.
    /// Fails open (`0`) on poisoned mutex.
    pub fn blocked_classes_mask(&self) -> u8 {
        match self.state.lock() {
            Ok(guard) if guard.router_token == self.router_token => {
                guard.breakers.blocked_classes_mask(Instant::now())
            }
            _ => 0,
        }
    }

    /// Monotonic pressure generation token used to reset ephemeral partial-class cursors.
    pub fn pressure_generation(&self) -> u64 {
        match self.state.lock() {
            Ok(guard) if guard.router_token == self.router_token => {
                guard.breakers.pressure_generation()
            }
            _ => self.router_token,
        }
    }

    /// Current AIMD background concurrency limit (`1..=6`); fails open to max on poison.
    pub fn effective_aimd_limit(&self) -> u8 {
        match self.state.lock() {
            Ok(guard) if guard.router_token == self.router_token => {
                guard.breakers.aimd_limit().clamp(1, AIMD_MAX_LIMIT)
            }
            _ => AIMD_MAX_LIMIT,
        }
    }

    /// Planner-facing pressure state for one dense endpoint class (`0..=5`).
    pub(crate) fn class_pressure_state(
        &self,
        endpoint_class_id: u8,
        now_tick: u64,
    ) -> crate::runtime::read_planner::ClassPressureState {
        match self.state.lock() {
            Ok(guard) if guard.router_token == self.router_token => guard
                .breakers
                .class_pressure_state(usize::from(endpoint_class_id), Instant::now(), now_tick),
            _ => crate::runtime::read_planner::ClassPressureState::default(),
        }
    }

    /// Bounded pressure telemetry view for `request_activity` snapshots (Section 3).
    pub fn pressure_view(
        &self,
        wall_now: i64,
        background_in_flight: u8,
        class_names: &[&str; crate::net::traffic::CLASS_COUNT],
    ) -> crate::net::traffic::PressureView {
        match self.state.lock() {
            Ok(guard) if guard.router_token == self.router_token => guard.breakers.pressure_view(
                Instant::now(),
                wall_now,
                background_in_flight,
                class_names,
            ),
            _ => crate::net::traffic::PressureView::healthy(background_in_flight),
        }
    }

    /// Reconfigure the router across a hot reload while ALWAYS retaining the account's
    /// shared `RetryAdmissionFence`. Preserves sticky preference only when membership
    /// and order are unchanged and `reset_preference` is false. Authority/membership
    /// changes revoke outstanding secondary-attempt tokens immediately; same-membership
    /// tuning changes advance routing generation so obsolete plans cannot reapply old TTLs.
    pub fn reconfigure(&self, new_plan: OriginPlan, reset_preference: bool) -> Self {
        let same_membership =
            self.plan.membership_fingerprint() == new_plan.membership_fingerprint();
        if !reset_preference && same_membership && new_plan.has_fallbacks() {
            let policy_changed = self.plan.sticky_seconds() != new_plan.sticky_seconds()
                || self.plan.max_attempts() != new_plan.max_attempts()
                || self.plan.read_attempt_seconds() != new_plan.read_attempt_seconds()
                || self.plan.connect_timeout_seconds() != new_plan.connect_timeout_seconds();
            let mut next_epoch = self.router_epoch;
            let mut next_token = self.router_token;
            if let Ok(mut guard) = self.state.lock() {
                if policy_changed {
                    guard.router_epoch = guard.router_epoch.saturating_add(1);
                    guard.generation = guard.generation.saturating_add(1);
                    guard.probe_in_flight = false;
                    next_token = next_router_token();
                    guard.router_token = next_token;
                    guard
                        .breakers
                        .reset_for_reload(new_plan.origins.len(), Instant::now());
                }
                next_epoch = guard.router_epoch;
                if new_plan.sticky_seconds() == 0 {
                    guard.preferred = 0;
                    guard.sticky_until = None;
                    guard.preference_until_unix = None;
                    guard.probe_in_flight = false;
                } else if let Some(until) = guard.sticky_until {
                    let max_until = Instant::now() + new_plan.sticky_duration();
                    if until > max_until {
                        guard.sticky_until = Some(max_until);
                        let now_unix = crate::fs_util::now_unix_seconds();
                        guard.preference_until_unix = Some(now_unix.saturating_add(
                            i64::try_from(new_plan.sticky_seconds()).unwrap_or(i64::MAX),
                        ));
                    }
                }
                guard.observation_generation = guard.observation_generation.saturating_add(1);
                guard.telemetry_revision = guard.telemetry_revision.saturating_add(1);
                guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
            }
            Self {
                plan: new_plan,
                state: Arc::clone(&self.state),
                fence: Arc::clone(&self.fence),
                router_epoch: next_epoch,
                router_token: next_token,
            }
        } else {
            self.fence.revoke_authority();
            let fresh_token = next_router_token();
            let mut fresh = RouterState::new(fresh_token, new_plan.origins.len());
            if let Ok(mut prev) = self.state.lock() {
                prev.router_epoch = prev.router_epoch.saturating_add(1);
                prev.router_token = 0;
                prev.probe_in_flight = false;
                fresh.observation_generation = prev.observation_generation.saturating_add(1);
                fresh.telemetry_revision = prev.telemetry_revision.saturating_add(1);
                fresh.window_telemetry_revision = prev.window_telemetry_revision.saturating_add(1);
                fresh
                    .breakers
                    .set_pressure_generation(prev.breakers.pressure_generation().saturating_add(1));
            }
            Self {
                plan: new_plan,
                state: Arc::new(Mutex::new(fresh)),
                fence: Arc::clone(&self.fence),
                router_epoch: 0,
                router_token: fresh_token,
            }
        }
    }

    pub fn begin(&self, allow_probe: bool) -> AttemptPlan {
        self.begin_at(Instant::now(), allow_probe)
    }

    pub fn begin_at(&self, now: Instant, allow_probe: bool) -> AttemptPlan {
        let endpoint_class = if allow_probe {
            OriginEndpointClass::Read
        } else {
            OriginEndpointClass::Effect
        };
        let len = self.plan.origins.len().min(MAX_CANDIDATE_ORIGINS);
        let mut candidates = [0usize; MAX_CANDIDATE_ORIGINS];
        for (slot, index) in candidates.iter_mut().take(len).enumerate() {
            *index = slot;
        }
        let origin_count = u8::try_from(len).unwrap_or(1);
        let fresh_budget = kernel::AttemptBudget {
            origin_count,
            max_attempts: self.plan.max_attempts,
            visited_origins: 0,
            attempts_used: 0,
            stale_retry_used: false,
        };
        if len <= 1 {
            return AttemptPlan {
                candidates,
                budget: fresh_budget,
                generation: 0,
                is_primary_probe: false,
                endpoint_class,
                fallback_accounted: false,
                origin_completion_recorded: false,
                probe_claim: None,
            };
        }

        let (start_origin, sticky_mirror, generation, is_primary_probe, probe_claim) =
            match self.state.lock() {
                Ok(mut guard) if self.router_epoch == guard.router_epoch => {
                    let preferred = guard.preferred.min(len - 1);
                    let sticky_active = self.plan.sticky_seconds > 0
                        && guard.sticky_until.is_some_and(|until| now < until);
                    let sticky_expired = self.plan.sticky_seconds > 0
                        && preferred != 0
                        && guard.sticky_until.is_none_or(|until| now >= until);
                    let ks = kernel::StickyState {
                        origin_count,
                        preferred: u8::try_from(preferred).unwrap_or(0),
                        sticky_active,
                        sticky_expired,
                        probe_in_flight: guard.probe_in_flight,
                        generation: guard.generation,
                    };
                    let begun = kernel::begin_route(ks, allow_probe);
                    let was_probe = guard.probe_in_flight;
                    guard.probe_in_flight = begun.state.probe_in_flight;
                    if guard.probe_in_flight != was_probe {
                        guard.window_telemetry_revision =
                            guard.window_telemetry_revision.saturating_add(1);
                    }
                    let claim = begun.claimed_probe.then(|| ProbeClaim {
                        state: Arc::clone(&self.state),
                        generation: begun.state.generation,
                        released: false,
                    });
                    (
                        usize::from(begun.start_origin),
                        preferred,
                        begun.state.generation,
                        begun.claimed_probe,
                        claim,
                    )
                }
                Ok(_) | Err(_) => (0, 0, 0, false, None),
            };

        if start_origin != 0 {
            candidates[0] = start_origin;
            let mut pos = 1;
            for index in 0..len {
                if index != start_origin {
                    candidates[pos] = index;
                    pos += 1;
                }
            }
        } else if is_primary_probe && sticky_mirror != 0 {
            // Probe primary first, then prefer the currently sticky mirror before other alternates.
            candidates[0] = 0;
            candidates[1] = sticky_mirror;
            let mut pos = 2;
            for index in 1..len {
                if index != sticky_mirror {
                    candidates[pos] = index;
                    pos += 1;
                }
            }
        }

        AttemptPlan {
            candidates,
            budget: fresh_budget,
            generation,
            is_primary_probe,
            endpoint_class,
            fallback_accounted: false,
            origin_completion_recorded: false,
            probe_claim,
        }
    }

    pub fn record_origin_failure(
        &self,
        origin_index: usize,
        reason: OriginFailure,
        endpoint_class: OriginEndpointClass,
    ) {
        self.record_origin_failure_at(
            crate::fs_util::now_unix_seconds(),
            origin_index,
            reason,
            endpoint_class,
        );
    }

    pub fn record_origin_failure_at(
        &self,
        wall_now: i64,
        origin_index: usize,
        reason: OriginFailure,
        endpoint_class: OriginEndpointClass,
    ) {
        if !self.plan.has_fallbacks()
            || origin_index >= self.plan.origins.len()
            || origin_index >= MAX_CANDIDATE_ORIGINS
        {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if self.router_epoch != guard.router_epoch {
            return;
        }
        let entry = &mut guard.origins[origin_index];
        let status_changed =
            !entry.last_outcome_failed || entry.last_failure_reason != Some(reason);
        entry.last_failure_at = Some(wall_now);
        entry.last_failure_reason = Some(reason);
        entry.last_endpoint_class = Some(endpoint_class);
        entry.last_outcome_failed = true;
        guard.telemetry_revision = guard.telemetry_revision.saturating_add(1);
        if status_changed {
            guard.observation_generation = guard.observation_generation.saturating_add(1);
        }
    }

    pub fn record_success(
        &self,
        plan: &mut AttemptPlan,
        origin_index: usize,
        failed_over: bool,
        reason: Option<OriginFailure>,
    ) {
        self.record_success_at(
            Instant::now(),
            crate::fs_util::now_unix_seconds(),
            plan,
            origin_index,
            failed_over,
            reason,
        );
    }

    pub fn record_success_at(
        &self,
        now: Instant,
        wall_now: i64,
        plan: &mut AttemptPlan,
        origin_index: usize,
        failed_over: bool,
        reason: Option<OriginFailure>,
    ) {
        let was_probe = plan.is_primary_probe;
        let start_gen = plan.generation;
        if !self.plan.has_fallbacks()
            || origin_index >= self.plan.origins.len()
            || origin_index >= MAX_CANDIDATE_ORIGINS
        {
            plan.release_probe();
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            plan.disarm_probe();
            return;
        };
        // Disarm the RAII probe claim atomically under the same mutex lock used to commit.
        plan.disarm_probe();
        if self.router_epoch != guard.router_epoch {
            return;
        }

        let mut material_change = false;
        let mut telemetry_changed = false;
        if !plan.origin_completion_recorded {
            plan.origin_completion_recorded = true;
            let entry = &mut guard.origins[origin_index];
            let recovered = entry.last_outcome_failed;
            entry.last_success_at = Some(wall_now);
            entry.last_endpoint_class = Some(plan.endpoint_class);
            entry.usable_completions = entry.usable_completions.saturating_add(1);
            entry.last_outcome_failed = false;
            telemetry_changed = true;
            if recovered {
                material_change = true;
            }
        }
        if plan.take_fallback_accounting() {
            guard.logical_requests_attempting_fallback =
                guard.logical_requests_attempting_fallback.saturating_add(1);
            if origin_index != plan.candidates[0] {
                guard.usable_fallback_completions =
                    guard.usable_fallback_completions.saturating_add(1);
            }
            material_change = true;
        }

        let origin_count = u8::try_from(self.plan.origins.len()).unwrap_or(1);
        let prev_gen = guard.generation;
        let prev_preferred = guard.preferred;
        let sticky_enabled = self.plan.sticky_seconds > 0;
        let ks = kernel::StickyState {
            origin_count,
            preferred: u8::try_from(guard.preferred).unwrap_or(0),
            sticky_active: sticky_enabled && guard.sticky_until.is_some_and(|until| now < until),
            sticky_expired: sticky_enabled
                && guard.preferred != 0
                && guard.sticky_until.is_none_or(|until| now >= until),
            probe_in_flight: guard.probe_in_flight,
            generation: guard.generation,
        };
        let next = kernel::complete_route(
            ks,
            start_gen,
            was_probe,
            u8::try_from(origin_index).unwrap_or(u8::MAX),
            failed_over,
            sticky_enabled,
        );
        let prev_probe = guard.probe_in_flight;
        guard.probe_in_flight = next.probe_in_flight;
        if next.generation == prev_gen {
            if guard.probe_in_flight != prev_probe {
                guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
            }
            if failed_over && origin_index != 0 && !sticky_enabled && start_gen == prev_gen {
                guard.failover_count = guard.failover_count.saturating_add(1);
                guard.last_switch_at = Some(wall_now);
                guard.last_failover_at = Some(wall_now);
                guard.last_switch_reason = reason;
                material_change = true;
            }
            if material_change {
                guard.observation_generation = guard.observation_generation.saturating_add(1);
            }
            if material_change || telemetry_changed {
                guard.telemetry_revision = guard.telemetry_revision.saturating_add(1);
            }
            return;
        }
        guard.preferred = usize::from(next.preferred);
        guard.generation = next.generation;
        guard.last_switch_at = Some(wall_now);
        if next.preferred != 0 {
            if usize::from(next.preferred) != prev_preferred {
                guard.failover_count = guard.failover_count.saturating_add(1);
                guard.last_failover_at = Some(wall_now);
            }
            if next.sticky_active {
                guard.sticky_until = Some(now + self.plan.sticky_duration());
                guard.preference_until_unix =
                    Some(wall_now.saturating_add(
                        i64::try_from(self.plan.sticky_seconds).unwrap_or(i64::MAX),
                    ));
            } else {
                guard.sticky_until = None;
                guard.preference_until_unix = None;
            }
            guard.last_switch_reason = reason;
        } else {
            guard.sticky_until = None;
            guard.preference_until_unix = None;
            if failed_over && origin_index != 0 {
                guard.failover_count = guard.failover_count.saturating_add(1);
                guard.last_failover_at = Some(wall_now);
                guard.last_switch_reason = reason;
            } else {
                guard.last_switch_reason = None;
            }
        }
        guard.observation_generation = guard.observation_generation.saturating_add(1);
        guard.telemetry_revision = guard.telemetry_revision.saturating_add(1);
        guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
    }

    pub fn record_unusable_completion(
        &self,
        plan: &mut AttemptPlan,
        probe_outage_reason: Option<OriginFailure>,
    ) {
        self.record_unusable_completion_at(
            Instant::now(),
            crate::fs_util::now_unix_seconds(),
            plan,
            probe_outage_reason,
        );
    }

    pub fn record_unusable_completion_at(
        &self,
        now: Instant,
        wall_now: i64,
        plan: &mut AttemptPlan,
        probe_outage_reason: Option<OriginFailure>,
    ) {
        if !self.plan.has_fallbacks() {
            plan.release_probe();
            return;
        }
        let was_probe = plan.is_primary_probe;
        let start_gen = plan.generation;
        let Ok(mut guard) = self.state.lock() else {
            plan.disarm_probe();
            return;
        };
        plan.disarm_probe();
        if self.router_epoch != guard.router_epoch {
            return;
        }

        let mut material_change = false;
        if plan.take_fallback_accounting() {
            guard.logical_requests_attempting_fallback =
                guard.logical_requests_attempting_fallback.saturating_add(1);
            material_change = true;
        }

        let prev_probe = guard.probe_in_flight;
        if was_probe {
            match probe_outage_reason {
                Some(reason) if start_gen >= guard.generation && guard.preferred != 0 => {
                    if self.plan.sticky_seconds > 0 {
                        guard.sticky_until = Some(now + self.plan.sticky_duration());
                        guard.preference_until_unix = Some(wall_now.saturating_add(
                            i64::try_from(self.plan.sticky_seconds).unwrap_or(i64::MAX),
                        ));
                    }
                    guard.last_switch_reason = Some(reason);
                    guard.probe_in_flight = false;
                    guard.generation = guard.generation.saturating_add(1);
                    if !guard.origins[0].last_outcome_failed {
                        guard.origins[0].last_failure_at = Some(wall_now);
                        guard.origins[0].last_failure_reason = Some(reason);
                        guard.origins[0].last_endpoint_class = Some(plan.endpoint_class);
                        guard.origins[0].last_outcome_failed = true;
                    }
                    material_change = true;
                }
                _ if start_gen == guard.generation => {
                    guard.probe_in_flight = false;
                }
                _ => {}
            }
        }

        if material_change || guard.probe_in_flight != prev_probe {
            guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
        }
        if material_change {
            guard.observation_generation = guard.observation_generation.saturating_add(1);
            guard.telemetry_revision = guard.telemetry_revision.saturating_add(1);
        }
    }

    #[cfg(test)]
    pub fn record_probe_outage_at(
        &self,
        now: Instant,
        wall_now: i64,
        plan: &mut AttemptPlan,
        reason: OriginFailure,
    ) {
        if !plan.is_primary_probe {
            return;
        }
        self.record_unusable_completion_at(now, wall_now, plan, Some(reason));
    }

    pub fn delivery_generation(&self) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.observation_generation)
            .unwrap_or(0)
    }

    pub fn telemetry_revision(&self) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.telemetry_revision)
            .unwrap_or(0)
    }

    pub fn window_telemetry_revision(&self) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.window_telemetry_revision)
            .unwrap_or(0)
    }

    fn preference_explanation(&self, guard: &RouterState, now_instant: Instant) -> &'static str {
        if !self.plan.has_fallbacks() {
            "primary_only_configured"
        } else if guard.probe_in_flight {
            "primary_probe_in_flight"
        } else if guard.preferred == 0 {
            "primary_preferred"
        } else if self.plan.sticky_seconds > 0
            && guard.sticky_until.is_some_and(|u| now_instant < u)
        {
            "sticky_fallback_active"
        } else {
            "primary_reprobe_due"
        }
    }

    pub fn current_preference_explanation(&self) -> &'static str {
        self.current_preference_explanation_at(Instant::now())
    }

    pub fn current_preference_explanation_at(&self, now_instant: Instant) -> &'static str {
        if !self.plan.has_fallbacks() {
            return "primary_only_configured";
        }
        match self.state.lock() {
            Ok(guard) => self.preference_explanation(&guard, now_instant),
            Err(_) => "primary_preferred",
        }
    }

    pub fn record_window_outcome(
        &self,
        origin_index: usize,
        outcome: WindowOutcome,
        elapsed_ms: Option<u64>,
    ) {
        self.record_window_outcome_at(
            crate::fs_util::now_unix_seconds(),
            origin_index,
            outcome,
            elapsed_ms,
        );
    }

    pub fn record_window_outcome_at(
        &self,
        wall_now: i64,
        origin_index: usize,
        outcome: WindowOutcome,
        elapsed_ms: Option<u64>,
    ) {
        if wall_now < 0
            || origin_index >= self.plan.origins.len()
            || origin_index >= MAX_CANDIDATE_ORIGINS
        {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if self.router_epoch != guard.router_epoch {
            return;
        }
        let minute = wall_now / 60;
        let slot = (minute.rem_euclid(WINDOW_BUCKET_COUNT as i64)) as usize;
        let bucket = &mut guard.window_buckets[origin_index][slot];
        if bucket.minute != minute {
            bucket.reset(minute);
        }
        bucket.record(outcome, elapsed_ms);
        guard.window_telemetry_revision = guard.window_telemetry_revision.saturating_add(1);
    }

    pub fn delivery_windows_snapshot(&self) -> OriginDeliveryWindowsSnapshot {
        self.delivery_windows_snapshot_at(Instant::now(), crate::fs_util::now_unix_seconds())
    }

    pub fn delivery_windows_snapshot_at(
        &self,
        now_instant: Instant,
        wall_now: i64,
    ) -> OriginDeliveryWindowsSnapshot {
        let configured_origins = self.plan.origins.len().min(MAX_CANDIDATE_ORIGINS);
        let policy_revision = self.plan.effective_revision.clone();
        let current_minute = wall_now.max(0) / 60;
        let summarize = |buckets: &[[MinuteBucket; WINDOW_BUCKET_COUNT]; MAX_CANDIDATE_ORIGINS],
                         window_minutes: i64,
                         window_seconds: u64| {
            let min_minute = current_minute.saturating_sub(window_minutes.saturating_sub(1));
            let mut origins = Vec::with_capacity(configured_origins);
            for (index, origin_buckets) in buckets.iter().enumerate().take(configured_origins) {
                let mut successes = 0u64;
                let mut failures = 0u64;
                let mut connect = 0u64;
                let mut header_timeout = 0u64;
                let mut stale_connection = 0u64;
                let mut edge_unavailable = 0u64;
                let mut unusable_http = 0u64;
                let mut hist = OriginLatencyHistogram::default();
                for b in origin_buckets {
                    if b.minute < min_minute || b.minute > current_minute {
                        continue;
                    }
                    if b.successes == 0 && b.failures == 0 {
                        continue;
                    }
                    successes = successes.saturating_add(u64::from(b.successes));
                    failures = failures.saturating_add(u64::from(b.failures));
                    connect = connect.saturating_add(u64::from(b.failure_connect));
                    header_timeout =
                        header_timeout.saturating_add(u64::from(b.failure_header_timeout));
                    stale_connection =
                        stale_connection.saturating_add(u64::from(b.failure_stale_connection));
                    edge_unavailable =
                        edge_unavailable.saturating_add(u64::from(b.failure_edge_unavailable));
                    unusable_http =
                        unusable_http.saturating_add(u64::from(b.failure_unusable_http));
                    hist.le_250 = hist.le_250.saturating_add(u64::from(b.latency[0]));
                    hist.le_1000 = hist.le_1000.saturating_add(u64::from(b.latency[1]));
                    hist.le_3000 = hist.le_3000.saturating_add(u64::from(b.latency[2]));
                    hist.le_10000 = hist.le_10000.saturating_add(u64::from(b.latency[3]));
                    hist.gt_10000 = hist.gt_10000.saturating_add(u64::from(b.latency[4]));
                }
                let requests = successes.saturating_add(failures);
                let mut failures_by_reason = std::collections::BTreeMap::new();
                for (k, v) in [
                    ("connect", connect),
                    ("header_timeout", header_timeout),
                    ("stale_connection", stale_connection),
                    ("edge_unavailable", edge_unavailable),
                    ("unusable_http", unusable_http),
                ] {
                    if v > 0 {
                        failures_by_reason.insert(k.to_owned(), v);
                    }
                }
                origins.push(OriginWindowEndpoint {
                    index,
                    role: if index == 0 {
                        OriginRole::Primary
                    } else {
                        OriginRole::Fallback
                    },
                    requests,
                    successes,
                    failures,
                    failures_by_reason,
                    latency_ms_histogram: (!hist.is_empty()).then_some(hist),
                });
            }
            OriginWindowSummary {
                window_seconds,
                origins,
            }
        };
        match self.state.lock() {
            Ok(guard) => {
                let explanation = self.preference_explanation(&guard, now_instant);
                OriginDeliveryWindowsSnapshot {
                    policy_revision,
                    configured_origins,
                    sampled_at: wall_now.max(0),
                    preference_explanation: explanation.to_owned(),
                    window_15m: summarize(&guard.window_buckets, 15, SHORT_WINDOW_SECONDS),
                    window_1h: summarize(&guard.window_buckets, 60, LONG_WINDOW_SECONDS),
                }
            }
            Err(_) => {
                let empty_buckets =
                    [[MinuteBucket::default(); WINDOW_BUCKET_COUNT]; MAX_CANDIDATE_ORIGINS];
                OriginDeliveryWindowsSnapshot {
                    policy_revision,
                    configured_origins,
                    sampled_at: wall_now.max(0),
                    preference_explanation: if self.plan.has_fallbacks() {
                        "primary_preferred"
                    } else {
                        "primary_only_configured"
                    }
                    .to_owned(),
                    window_15m: summarize(&empty_buckets, 15, SHORT_WINDOW_SECONDS),
                    window_1h: summarize(&empty_buckets, 60, LONG_WINDOW_SECONDS),
                }
            }
        }
    }

    pub fn delivery_snapshot(&self) -> OriginDeliverySnapshot {
        let enabled = self.plan.has_fallbacks();
        let configured_origins = self.plan.origins.len();
        let policy_revision = self.plan.effective_revision.clone();
        match self.state.lock() {
            Ok(guard) => {
                let origins = if enabled {
                    let active_len = configured_origins.min(MAX_CANDIDATE_ORIGINS);
                    if guard.origins[..active_len]
                        .iter()
                        .any(OriginStatusState::has_activity)
                    {
                        guard.origins[..active_len]
                            .iter()
                            .enumerate()
                            .map(|(index, entry)| OriginEndpointStatus {
                                index,
                                role: if index == 0 {
                                    OriginRole::Primary
                                } else {
                                    OriginRole::Fallback
                                },
                                last_success_at: entry.last_success_at,
                                last_failure_at: entry.last_failure_at,
                                last_failure_reason: entry
                                    .last_failure_reason
                                    .map(|r| r.as_str().to_owned()),
                                last_endpoint_class: entry.last_endpoint_class,
                                usable_completions: entry.usable_completions,
                            })
                            .collect()
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                OriginDeliverySnapshot {
                    enabled,
                    policy_revision,
                    configured_origins,
                    preferred_index: if enabled { guard.preferred } else { 0 },
                    last_switch_at: guard.last_switch_at,
                    preference_until: guard.preference_until_unix,
                    last_switch_reason: guard.last_switch_reason.map(|r| r.as_str().to_owned()),
                    failover_count: guard.failover_count,
                    last_failover_at: guard.last_failover_at,
                    logical_requests_attempting_fallback: guard
                        .logical_requests_attempting_fallback,
                    usable_fallback_completions: guard.usable_fallback_completions,
                    origins,
                }
            }
            Err(_) => OriginDeliverySnapshot {
                enabled,
                policy_revision,
                configured_origins,
                preferred_index: 0,
                last_switch_at: None,
                preference_until: None,
                last_switch_reason: None,
                failover_count: 0,
                last_failover_at: None,
                logical_requests_attempting_fallback: 0,
                usable_fallback_completions: 0,
                origins: Vec::new(),
            },
        }
    }
}

/// Conservative pre-send connector failure check for effectful mutations
/// (`Answer` POST, `Grade` POST, `Mine` GET). Intentionally excludes timeouts,
/// body/decode/redirect/builder errors so any potentially transmitted request stays terminal.
pub(crate) fn is_effect_preconnect_failure(error: &reqwest::Error) -> bool {
    error.is_connect()
        && !error.is_timeout()
        && !error.is_builder()
        && !error.is_redirect()
        && !error.is_body()
        && !error.is_decode()
}

/// Read-only transport failure classifier prior to receiving HTTP response headers.
pub(crate) fn classify_read_transport_failure(error: &reqwest::Error) -> Option<OriginFailure> {
    if error.is_builder() || error.is_redirect() || error.is_body() || error.is_decode() {
        return None;
    }
    if error.is_connect() {
        Some(OriginFailure::Connect)
    } else if error.is_timeout() {
        Some(OriginFailure::HeaderTimeout)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "origins_tests.rs"]
mod tests;
