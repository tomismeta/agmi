//! Keyless, fixed-authority report evidence. Never a participation client.
use super::{canonical_txid, valid_txid};
use crate::config::Config;
use crate::net::origins::{OriginPlan, classify_read_transport_failure};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime};

pub const ORIGIN: &str = crate::net::MINEPOA_PRIMARY_ORIGIN;
pub const MIRROR_ORIGIN: &str = crate::net::MINEPOA_MIRROR_ORIGIN;
pub const MAX_MATCHES: usize = 4096;
#[derive(Clone)]
pub struct ReportSource {
    client: reqwest::Client,
    origins: Vec<String>,
    read_attempt_timeout: Duration,
    alternate_used: Arc<AtomicBool>,
}
impl ReportSource {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let primary = config
            .network
            .origin()
            .map_err(|_| FailureReason::UnsupportedSource)?;
        let plan = OriginPlan::primary_only(primary);
        Self::new_with_plan(config, &plan)
    }

    /// Construct a keyless public-report source intersecting the validated origin plan
    /// with the shipped official MinePOA report replicas (`.com`, `.org`).
    pub fn new_with_plan(config: &Config, plan: &OriginPlan) -> anyhow::Result<Self> {
        let intersected = plan
            .intersect_official_reports()
            .ok_or(FailureReason::UnsupportedSource)?;
        anyhow::ensure!(
            config.network.chain == "poa-mainnet-1"
                && intersected.primary().origin().ascii_serialization() == ORIGIN
                && config.network.api == crate::config::NetworkConfig::default().api
                && crate::config::valid_address(&config.network.address),
            FailureReason::UnsupportedSource
        );
        let origins = intersected
            .origins()
            .iter()
            .map(|url| url.origin().ascii_serialization())
            .collect();
        Ok(Self {
            client: crate::net::client(crate::net::ClientKind::PublicReports)?,
            origins,
            read_attempt_timeout: intersected.read_attempt_timeout().min(REQUEST_TIMEOUT),
            alternate_used: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn alternate_used(&self) -> bool {
        self.alternate_used.load(Ordering::Relaxed)
    }

    pub fn configured_origins(&self) -> usize {
        self.origins.len()
    }

    #[cfg(test)]
    pub(crate) fn fixture(origin: String) -> Self {
        Self {
            client: crate::net::test_http_client(Duration::from_secs(5)).unwrap(),
            origins: vec![origin],
            read_attempt_timeout: REQUEST_TIMEOUT,
            alternate_used: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_with_origins(origins: Vec<String>) -> Self {
        Self {
            client: crate::net::test_http_client(Duration::from_secs(5)).unwrap(),
            origins,
            read_attempt_timeout: REQUEST_TIMEOUT,
            alternate_used: Arc::new(AtomicBool::new(false)),
        }
    }
}
#[derive(Clone, Default)]
pub struct ReportInterest {
    pub account: String,
    pub answers: BTreeSet<String>,
    pub candidates: BTreeSet<String>,
    pub truncated: bool,
}
impl ReportInterest {
    pub fn new(account: String) -> Self {
        Self {
            account,
            ..Self::default()
        }
    }
    pub fn add_answer(&mut self, tx: &str) {
        if self.answers.len() < MAX_MATCHES {
            if let Ok(tx) = canonical_txid(tx) {
                self.answers.insert(tx);
            }
        } else {
            self.truncated = true;
        }
    }
    pub fn add_candidate(&mut self, tx: &str) {
        if self.candidates.len() < MAX_MATCHES {
            if let Ok(tx) = canonical_txid(tx) {
                self.candidates.insert(tx);
            }
        } else {
            self.truncated = true;
        }
    }
    fn known(&self, tx: &str) -> bool {
        self.answers.contains(tx) || self.candidates.contains(tx)
    }
}
macro_rules! failure_reasons {
    ($($variant:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
        pub enum FailureReason { $(#[serde(rename=$code)] $variant),+ }
        impl FailureReason { pub fn code(self)->&'static str { match self { $(Self::$variant=>$code),+ } } }
        impl From<&str> for FailureReason { fn from(code:&str)->Self {match code {$($code=>Self::$variant),+, _=>Self::MalformedReport}} }
    }
}
failure_reasons! {
    Deadline=>"deadline", Transport=>"transport", HttpStatus=>"http_status", BodyLimit=>"body_limit",
    BodyRead=>"body_read", MalformedReport=>"malformed_report", EpochOrCount=>"epoch_or_count",
    EpochMismatch=>"epoch_mismatch", InvalidExpiryAggregate=>"invalid_expiry_aggregate",
    UnsupportedComponent=>"unsupported_component", InvalidIndex=>"invalid_index", IndexBinding=>"index_binding",
    DuplicateIndexEpoch=>"duplicate_index_epoch", CloseNotIndexed=>"close_not_indexed", InvalidIndexEntry=>"invalid_index_entry",
    LengthMismatch=>"length_mismatch", TemporaryFile=>"temporary_file", TemporaryWrite=>"temporary_write",
    HashOrLengthMismatch=>"hash_or_length_mismatch", TemporaryRead=>"temporary_read", InvalidRawReport=>"invalid_raw_report",
    TrailingRawData=>"trailing_raw_data", RawBindingOrSchema=>"raw_binding_or_schema", RetryAfter=>"retry_after",
    UnsupportedSource=>"unsupported_report_source"
}
impl std::fmt::Display for FailureReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}
impl std::error::Error for FailureReason {}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failure {
    pub reason: FailureReason,
    pub retry_not_before: Option<i64>,
}
impl Failure {
    fn new(reason: &str) -> Self {
        Self {
            reason: reason.into(),
            retry_not_before: None,
        }
    }
}
pub type CompactAttempt = Result<Value, Failure>;
pub type RawAttempt = Result<Value, Failure>;
pub fn now() -> i64 {
    crate::fs_util::now_unix_seconds()
}
fn hash(bytes: &[u8]) -> String {
    crate::fs_util::sha256_hex(bytes)
}
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn response_from_origin(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    header_budget: Duration,
    outer_timeout: Duration,
) -> Result<reqwest::Response, (Failure, bool)> {
    if outer_timeout.is_zero() {
        return Err((Failure::new("deadline"), false));
    }
    let send_fut = client
        .get(format!("{origin}{path}"))
        .timeout(outer_timeout)
        .send();
    let response = if header_budget < outer_timeout {
        match tokio::time::timeout(header_budget, send_fut).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                let eligible = classify_read_transport_failure(&err).is_some();
                return Err((Failure::new("transport"), eligible));
            }
            Err(_) => return Err((Failure::new("transport"), true)),
        }
    } else {
        send_fut.await.map_err(|err| {
            let eligible = classify_read_transport_failure(&err).is_some();
            (Failure::new("transport"), eligible)
        })?
    };
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let mut failure = Failure::new("http_status");
        let observed = SystemTime::now();
        let (delay, retry_after_invalid) =
            super::parse_retry_after_headers_at(response.headers(), observed);
        if matches!(status, 429 | 503) {
            failure.retry_not_before = delay.map(|seconds| {
                super::retry_observed_at(observed)
                    .saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
            });
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let header_eligible = crate::net::is_mirror_failover_status(status)
            && delay.is_none()
            && !retry_after_invalid;
        if header_eligible {
            // Bounded check that an edge 5xx body does not carry a retry/halt/JSON directive.
            let mut preview = Vec::new();
            let mut resp = response;
            let mut readable = resp.content_length().is_none_or(|n| n <= 64 * 1024);
            while readable {
                match resp.chunk().await {
                    Ok(Some(chunk)) if preview.len().saturating_add(chunk.len()) <= 64 * 1024 => {
                        preview.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    _ => {
                        readable = false;
                        break;
                    }
                }
            }
            let body_eligible = readable
                && super::is_edge_failover_response_safe(content_type.as_deref(), &preview, None);
            return Err((failure, body_eligible));
        }
        return Err((failure, false));
    }
    Ok(response)
}

async fn response_with_preferred(
    source: &ReportSource,
    path: &str,
    deadline: Instant,
    preferred_start: usize,
) -> Result<(reqwest::Response, usize), Failure> {
    let count = source.origins.len();
    if count == 0 {
        return Err(Failure::new("unsupported_report_source"));
    }
    let start = preferred_start.min(count - 1);
    let mut order = Vec::with_capacity(count);
    order.push(start);
    for idx in 0..count {
        if idx != start {
            order.push(idx);
        }
    }
    let mut last_err = Failure::new("deadline");
    for (pos, &origin_idx) in order.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(if pos == 0 {
                Failure::new("deadline")
            } else {
                last_err
            });
        }
        let outer = remaining.min(REQUEST_TIMEOUT);
        let k = order.len() - pos;
        let header_budget = if k > 1 {
            (outer / u32::try_from(k).unwrap_or(u32::MAX))
                .min(source.read_attempt_timeout)
                .max(Duration::from_millis(1).min(outer))
        } else {
            outer
        };
        match response_from_origin(
            &source.client,
            &source.origins[origin_idx],
            path,
            header_budget,
            outer,
        )
        .await
        {
            Ok(resp) => {
                if origin_idx != 0 {
                    source.alternate_used.store(true, Ordering::Relaxed);
                }
                return Ok((resp, origin_idx));
            }
            Err((err, true)) if pos + 1 < order.len() => {
                last_err = err;
            }
            Err((err, _)) => return Err(err),
        }
    }
    Err(last_err)
}

async fn body_with_preferred(
    source: &ReportSource,
    path: &str,
    cap: usize,
    deadline: Instant,
    preferred_start: usize,
) -> Result<(Vec<u8>, usize), Failure> {
    let (mut response, origin_idx) =
        response_with_preferred(source, path, deadline, preferred_start).await?;
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Err(Failure::new("body_limit"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Failure::new("body_read"))?
    {
        if Instant::now() >= deadline {
            return Err(Failure::new("deadline"));
        }
        if bytes.len().saturating_add(chunk.len()) > cap {
            return Err(Failure::new("body_limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((bytes, origin_idx))
}

async fn body(
    source: &ReportSource,
    path: &str,
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Failure> {
    body_with_preferred(source, path, cap, deadline, 0)
        .await
        .map(|(bytes, _)| bytes)
}
#[derive(Deserialize)]
struct Settled {
    epoch: u64,
    count: usize,
    rows: Vec<SettledEntry>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum SettledEntry {
    Known(SettledRow),
    Unsupported(IgnoredAny),
}
#[derive(Deserialize)]
struct SettledRow {
    answer: String,
    from: String,
    outcome: String,
    jury: Vec<Jury>,
}
#[derive(Deserialize)]
struct Jury {
    grader: String,
    aligned: bool,
}
#[derive(Deserialize, Serialize)]
struct Close {
    close_epoch: u64,
    close_ts: u64,
    settled_count: u64,
}
#[derive(Deserialize, Serialize)]
struct Expiry {
    as_of_close: u64,
    pending_ttl_epochs: u64,
    total_pending: u64,
    schedule: Vec<ExpiryRow>,
}
#[derive(Deserialize, Serialize)]
struct ExpiryRow {
    expires_at_close: u64,
    total: u64,
}
/// Each requested compact component has its own attempt and last-good timestamp.
pub async fn fetch_compact(
    source: &ReportSource,
    component: &str,
    epoch: u64,
    interest: &ReportInterest,
    deadline: Instant,
) -> CompactAttempt {
    if !matches!(component, "settled" | "close-report" | "expiry-schedule") {
        return Err(Failure::new("unsupported_component"));
    }
    let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let bytes = body(
        source,
        &format!("/api/{component}?epoch={epoch}"),
        8 * 1024 * 1024,
        deadline,
    )
    .await?;
    let mut value = parse_compact_until(component, epoch, interest, &bytes, deadline)?;
    if Instant::now() >= deadline {
        return Err(Failure::new("deadline"));
    }
    value["content_hash"] = json!(hash(&bytes));
    value["checked_at"] = json!(now());
    Ok(value)
}
pub fn parse_compact(
    component: &str,
    epoch: u64,
    interest: &ReportInterest,
    bytes: &[u8],
) -> CompactAttempt {
    parse_compact_until(
        component,
        epoch,
        interest,
        bytes,
        Instant::now() + Duration::from_secs(5),
    )
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], deadline: Instant) -> Result<T, Failure> {
    serde_json::from_reader(std::io::BufReader::new(DeadlineReader {
        inner: bytes,
        deadline,
    }))
    .map_err(|_| Failure::new("malformed_report"))
}
fn parse_compact_until(
    component: &str,
    epoch: u64,
    interest: &ReportInterest,
    bytes: &[u8],
    deadline: Instant,
) -> CompactAttempt {
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(Failure::new("body_limit"));
    }
    match component {
        "settled" => {
            let report: Settled = decode(bytes, deadline)?;
            if report.epoch != epoch || report.count != report.rows.len() {
                return Err(Failure::new("epoch_or_count"));
            }
            let mut seen = BTreeSet::new();
            let mut rows: Vec<Value> = Vec::new();
            let mut matched_tx = BTreeSet::new();
            let mut unlinked_by_tx = BTreeMap::<String, String>::new();
            let mut complete = true;
            for entry in report.rows {
                if Instant::now() >= deadline {
                    return Err(Failure::new("deadline"));
                }
                let SettledEntry::Known(row) = entry else {
                    complete = false;
                    continue;
                };
                let Ok(tx) = canonical_txid(&row.answer) else {
                    complete = false;
                    continue;
                };
                if !seen.insert(tx.clone()) {
                    rows.retain(|r| r["tx"] != tx);
                    unlinked_by_tx.remove(&tx);
                    matched_tx.remove(&tx);
                    complete = false;
                    continue;
                }
                if !crate::config::valid_address(&row.from)
                    || !matches!(row.outcome.as_str(), "passed" | "failed" | "expired")
                    || row.jury.len() > 1024
                {
                    complete = false;
                    continue;
                }
                let mut graders = BTreeSet::new();
                let mut own_jury = None;
                let mut valid = true;
                let jury_size = row.jury.len();
                let mut jury_aligned = 0usize;
                for juror in row.jury {
                    if !crate::config::valid_address(&juror.grader)
                        || !graders.insert(juror.grader.clone())
                    {
                        valid = false;
                        break;
                    }
                    if juror.grader == interest.account {
                        own_jury = Some(juror.aligned);
                    }
                    if juror.aligned {
                        jury_aligned += 1;
                    }
                }
                if !valid {
                    complete = false;
                    continue;
                }
                let own = row.from == interest.account;
                let own_binding = own && interest.answers.contains(&tx);
                if own && !own_binding {
                    unlinked_by_tx.insert(tx.clone(), row.outcome.clone());
                }
                if own_binding || (own_jury.is_some() && interest.candidates.contains(&tx)) {
                    matched_tx.insert(tx.clone());
                    if rows.len() < MAX_MATCHES {
                        rows.push(json!({"tx":tx,"outcome":if own_binding{Some(row.outcome)}else{None},"jury_alignment":own_jury,"own_answer":own_binding,"jury_size":jury_size,"jury_aligned":jury_aligned}));
                    }
                }
            }
            let matched = matched_tx.len();
            let unlinked = unlinked_by_tx.len();
            let mut unlinked_outcomes = BTreeMap::<String, usize>::new();
            for outcome in unlinked_by_tx.into_values() {
                *unlinked_outcomes.entry(outcome).or_default() += 1;
            }
            Ok(
                json!({"close_epoch":epoch,"rows":rows,"matched":matched,"retained":rows.len(),"unlinked_account_rows":unlinked,"unlinked_account_outcomes":unlinked_outcomes,
                "validation_complete":complete,"coverage":if !complete || matched>rows.len() || interest.truncated{"partial"}else{"complete_source"},"truncated":matched>rows.len()}),
            )
        }
        "close-report" => {
            let report: Close = decode(bytes, deadline)?;
            if report.close_epoch != epoch {
                return Err(Failure::new("epoch_mismatch"));
            }
            Ok(
                json!({"report":report,"coverage":"aggregate_only","account_earnings":"not_established"}),
            )
        }
        "expiry-schedule" => {
            let report: Expiry = decode(bytes, deadline)?;
            if report.as_of_close > epoch
                || report.schedule.len() > 4096
                || report
                    .schedule
                    .iter()
                    .try_fold(0u64, |n, r| n.checked_add(r.total))
                    != Some(report.total_pending)
            {
                return Err(Failure::new("invalid_expiry_aggregate"));
            }
            Ok(
                json!({"report":report,"coverage":"aggregate_only","per_answer_expiry":"not_established"}),
            )
        }
        _ => Err(Failure::new("unsupported_component")),
    }
}
#[derive(Deserialize)]
struct Index {
    chain_id: String,
    v: u64,
    count: usize,
    epochs: Vec<IndexEntry>,
}
#[derive(Deserialize)]
struct IndexEntry {
    n: u64,
    sha256: String,
    bytes: u64,
    key: String,
}
pub async fn fetch_raw(
    source: &ReportSource,
    epoch: u64,
    interest: &ReportInterest,
    deadline: Instant,
    directory: &std::path::Path,
) -> RawAttempt {
    let (index_bytes, index_origin_idx) =
        body_with_preferred(source, "/api/epochs", 1024 * 1024, deadline, 0).await?;
    let index: Index =
        serde_json::from_slice(&index_bytes).map_err(|_| Failure::new("invalid_index"))?;
    if index.chain_id != "poa-mainnet-1" || index.v != 1 || index.count != index.epochs.len() {
        return Err(Failure::new("index_binding"));
    }
    let mut seen = BTreeSet::new();
    let mut entry = None;
    for item in index.epochs {
        if !seen.insert(item.n) {
            return Err(Failure::new("duplicate_index_epoch"));
        }
        if item.n == epoch {
            entry = Some(item);
        }
    }
    let entry = entry.ok_or_else(|| Failure::new("close_not_indexed"))?;
    if entry.key != format!("epochs/poa-mainnet-1/{epoch}.json")
        || !valid_txid(&entry.sha256)
        || entry.bytes == 0
        || entry.bytes > 64 * 1024 * 1024
    {
        return Err(Failure::new("invalid_index_entry"));
    }
    // Prefer the origin that supplied the verified index; permit only pre-body failover
    // to another approved replica while verifying downloaded bytes against this exact index entry.
    let (mut response, _) = response_with_preferred(
        source,
        &format!("/api/epochs/{epoch}"),
        deadline,
        index_origin_idx,
    )
    .await?;
    if response.content_length().is_some_and(|n| n != entry.bytes) {
        return Err(Failure::new("length_mismatch"));
    }
    let dir = directory.to_path_buf();
    let mut temp = tokio::task::spawn_blocking(move || tempfile::tempfile_in(&dir))
        .await
        .map_err(|_| Failure::new("temporary_file"))?
        .map_err(|_| Failure::new("temporary_file"))?;
    let mut digest = Sha256::new();
    let mut length = 0u64;
    let mut buffer = Vec::with_capacity(256 * 1024);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Failure::new("body_read"))?
    {
        if Instant::now() >= deadline {
            return Err(Failure::new("deadline"));
        }
        length = length.saturating_add(chunk.len() as u64);
        if length > entry.bytes {
            return Err(Failure::new("length_mismatch"));
        }
        digest.update(&chunk);
        buffer.extend_from_slice(&chunk);
        if buffer.len() >= 256 * 1024 {
            let to_write = std::mem::take(&mut buffer);
            temp = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
                temp.write_all(&to_write)?;
                Ok(temp)
            })
            .await
            .map_err(|_| Failure::new("temporary_write"))?
            .map_err(|_| Failure::new("temporary_write"))?;
        }
    }
    if !buffer.is_empty() {
        let to_write = std::mem::take(&mut buffer);
        temp = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            temp.write_all(&to_write)?;
            Ok(temp)
        })
        .await
        .map_err(|_| Failure::new("temporary_write"))?
        .map_err(|_| Failure::new("temporary_write"))?;
    }
    let body_hash = format!("{:x}", digest.finalize());
    if length != entry.bytes || body_hash != entry.sha256.to_ascii_lowercase() {
        return Err(Failure::new("hash_or_length_mismatch"));
    }
    let interest_clone = interest.clone();
    let mut value = tokio::task::spawn_blocking(move || -> RawAttempt {
        temp.rewind().map_err(|_| Failure::new("temporary_read"))?;
        parse_raw(temp, epoch, &interest_clone, deadline)
    })
    .await
    .map_err(|_| Failure::new("invalid_raw_report"))??;
    value["index_hash"] = json!(hash(&index_bytes));
    value["body_hash"] = json!(body_hash);
    value["bytes"] = json!(length);
    value["checked_at"] = json!(now());
    value["account_reward"]["source"] = json!("indexed_raw_close");
    value["account_reward"]["body_hash"] = value["body_hash"].clone();
    value["account_reward"]["checked_at"] = value["checked_at"].clone();
    value["account_reward"]["integrity"] = json!("index_hash_verified");
    Ok(value)
}
/// Exact fixed-six decimal scaled units; never floating point.
pub fn reward_units(value: &str) -> Option<u128> {
    let (whole, fraction) = value.split_once('.')?;
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || fraction.len() != 6
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    whole
        .parse::<u128>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(fraction.parse::<u128>().ok()?)
}
struct DeadlineReader<R> {
    inner: R,
    deadline: Instant,
}
impl<R: Read> Read for DeadlineReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "report deadline",
            ));
        }
        self.inner.read(buffer)
    }
}
#[derive(Default)]
struct RawData {
    epoch: Option<u64>,
    rewards: bool,
    basis: bool,
    pending_seen: bool,
    reward: Option<String>,
    pending: BTreeMap<String, u64>,
}
#[derive(Clone, Copy)]
enum Scope {
    Root,
    Rewards,
    Basis,
    Pending,
}
struct Filter<'a> {
    scope: Scope,
    interest: &'a ReportInterest,
    data: &'a mut RawData,
    deadline: Instant,
}
impl<'de> DeserializeSeed<'de> for Filter<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for Filter<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("report object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut seen = BTreeSet::new();
        while let Some(mut key) = map.next_key::<String>()? {
            if matches!(self.scope, Scope::Pending) && valid_txid(&key) {
                key.make_ascii_lowercase();
            }
            if Instant::now() >= self.deadline {
                return Err(de::Error::custom("deadline"));
            }
            // Track only relevant keys: unrelated maps can contain millions of keys.
            let relevant = match self.scope {
                Scope::Root => matches!(key.as_str(), "epoch" | "rewards" | "basis"),
                Scope::Basis => key == "pending",
                Scope::Rewards => key == self.interest.account,
                Scope::Pending => self.interest.known(&key),
            };
            if relevant && !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate report field"));
            }
            match (self.scope, key.as_str()) {
                (Scope::Root, "epoch") => self.data.epoch = Some(map.next_value()?),
                (Scope::Root, "rewards") => {
                    self.data.rewards = true;
                    map.next_value_seed(Filter {
                        scope: Scope::Rewards,
                        interest: self.interest,
                        data: &mut *self.data,
                        deadline: self.deadline,
                    })?;
                }
                (Scope::Root, "basis") => {
                    self.data.basis = true;
                    map.next_value_seed(Filter {
                        scope: Scope::Basis,
                        interest: self.interest,
                        data: &mut *self.data,
                        deadline: self.deadline,
                    })?;
                }
                (Scope::Basis, "pending") => {
                    self.data.pending_seen = true;
                    map.next_value_seed(Filter {
                        scope: Scope::Pending,
                        interest: self.interest,
                        data: &mut *self.data,
                        deadline: self.deadline,
                    })?;
                }
                (Scope::Rewards, _) if relevant => {
                    let amount: String = map.next_value()?;
                    if reward_units(&amount).is_none() {
                        return Err(de::Error::custom("invalid reward"));
                    }
                    self.data.reward = Some(amount);
                }
                (Scope::Pending, _) if relevant => {
                    #[derive(Deserialize)]
                    struct Pending {
                        since: u64,
                    }
                    let value: Pending = map.next_value()?;
                    if self.data.pending.len() < MAX_MATCHES {
                        self.data.pending.insert(key, value.since);
                    } else {
                        return Err(de::Error::custom("pending retention limit"));
                    }
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}
pub fn parse_raw<R: Read>(
    reader: R,
    epoch: u64,
    interest: &ReportInterest,
    deadline: Instant,
) -> RawAttempt {
    let mut data = RawData::default();
    let mut deserializer =
        serde_json::Deserializer::from_reader(std::io::BufReader::new(DeadlineReader {
            inner: reader,
            deadline,
        }));
    Filter {
        scope: Scope::Root,
        interest,
        data: &mut data,
        deadline,
    }
    .deserialize(&mut deserializer)
    .map_err(|_| Failure::new("invalid_raw_report"))?;
    deserializer
        .end()
        .map_err(|_| Failure::new("trailing_raw_data"))?;
    if data.epoch != Some(epoch)
        || !data.rewards
        || !data.basis
        || !data.pending_seen
        || data.pending.values().any(|&since| since > epoch)
    {
        return Err(Failure::new("raw_binding_or_schema"));
    }
    Ok(
        json!({"close_epoch":epoch,"pending_matches":data.pending,"coverage":if interest.truncated{"partial"}else{"known_bindings_only"},
        "account_reward":{"status":if data.reward.is_some(){"node_reported"}else{"not_listed"},"amount":data.reward,"close_epoch":epoch,
        "integrity":"not_verified","independent_ledger_verification":false,"allocation":"account_close_only"}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) async fn server(
        replies: Vec<(u16, String, Vec<u8>)>,
    ) -> (ReportSource, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = ReportSource::fixture(format!("http://{}", listener.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let mut paths = Vec::new();
            for (status, extra, body) in replies {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(3), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|b| b == b"\r\n\r\n") {
                    let n = stream.read(&mut buffer).await.unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buffer[..n]);
                    assert!(request.len() < 16384);
                }
                paths.push(
                    String::from_utf8(request)
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_owned(),
                );
                let headers = format!(
                    "HTTP/1.1 {status} fixture\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                    body.len()
                );
                stream.write_all(headers.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
            paths
        });
        (source, task)
    }
    pub(super) fn raw_fixture() -> (ReportInterest, Vec<u8>) {
        let account = format!("poa1{}", "1".repeat(32));
        let mut interest = ReportInterest::new(account.clone());
        interest.add_answer(&"a".repeat(64));
        let body=serde_json::to_vec(&json!({"epoch":9,"rewards":{account:"0.000000"},"basis":{"pending":{"a".repeat(64):{"since":4,"grades":{"ignored":"large"}}}}})).unwrap();
        (interest, body)
    }
    pub(super) fn index(body: &[u8], digest: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"chain_id":"poa-mainnet-1","v":1,"count":1,"epochs":[{"n":9,"sha256":digest,"bytes":body.len(),"key":"epochs/poa-mainnet-1/9.json"}]})).unwrap()
    }
    #[tokio::test]
    async fn verified_raw_close_hashes_streamed_bytes_and_deletes_tempfile() {
        let (interest, body) = raw_fixture();
        let digest = hash(&body);
        let (source, task) = server(vec![
            (200, String::new(), index(&body, &digest)),
            (200, String::new(), body),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        let result = fetch_raw(
            &source,
            9,
            &interest,
            Instant::now() + Duration::from_secs(5),
            dir.path(),
        )
        .await
        .unwrap();
        assert_eq!(result["body_hash"], digest);
        assert_eq!(result["account_reward"]["amount"], "0.000000");
        assert_eq!(result["account_reward"]["integrity"], "index_hash_verified");
        assert_eq!(result["pending_matches"]["a".repeat(64)], 4);
        assert_eq!(fs_count(dir.path()), 0);
        assert_eq!(
            task.await.unwrap(),
            vec!["GET /api/epochs HTTP/1.1", "GET /api/epochs/9 HTTP/1.1"]
        );
    }
    pub(super) fn fs_count(path: &std::path::Path) -> usize {
        std::fs::read_dir(path).unwrap().count()
    }
    #[tokio::test]
    async fn wrong_raw_hash_never_produces_reward_or_leaves_body() {
        let (interest, body) = raw_fixture();
        let (source, task) = server(vec![
            (200, String::new(), index(&body, &"0".repeat(64))),
            (200, String::new(), body),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        let error = fetch_raw(
            &source,
            9,
            &interest,
            Instant::now() + Duration::from_secs(5),
            dir.path(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.reason, FailureReason::HashOrLengthMismatch);
        assert_eq!(fs_count(dir.path()), 0);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn raw_request_caps_individual_http_timeout_at_five_seconds() {
        let (interest, body) = raw_fixture();
        let digest = hash(&body);
        let index_bytes = index(&body, &digest);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = ReportSource::fixture(format!("http://{}", listener.local_addr().unwrap()));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|b| b == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
            }
            let headers = format!(
                "HTTP/1.1 200 fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                index_bytes.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(&index_bytes).await.unwrap();
            drop(stream);

            let (mut raw_stream, _) = listener.accept().await.unwrap();
            let mut raw_req = Vec::new();
            while !raw_req.windows(4).any(|b| b == b"\r\n\r\n") {
                let n = raw_stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw_req.extend_from_slice(&buf[..n]);
            }
            let _ = release_rx.await;
        });
        let dir = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let error = fetch_raw(
            &source,
            9,
            &interest,
            Instant::now() + Duration::from_secs(60),
            dir.path(),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        task.await.unwrap();
        assert_eq!(error.reason, FailureReason::Transport);
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(12),
            "expected ~5s per-request timeout, got {elapsed:?}"
        );
        assert_eq!(fs_count(dir.path()), 0);
    }
    #[tokio::test]
    async fn invalid_index_path_prevents_body_request() {
        let (interest, body) = raw_fixture();
        let mut value: Value = serde_json::from_slice(&index(&body, &hash(&body))).unwrap();
        value["epochs"][0]["key"] = json!("https://foreign.invalid/report");
        let (source, task) = server(vec![(
            200,
            String::new(),
            serde_json::to_vec(&value).unwrap(),
        )])
        .await;
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            fetch_raw(
                &source,
                9,
                &interest,
                Instant::now() + Duration::from_secs(5),
                dir.path()
            )
            .await
            .unwrap_err()
            .reason,
            FailureReason::InvalidIndexEntry
        );
        assert_eq!(task.await.unwrap().len(), 1);
        assert_eq!(fs_count(dir.path()), 0);
    }
    #[tokio::test]
    async fn retry_after_is_source_evidence_and_redirect_is_not_followed() {
        let (source, task) = server(vec![
            (503, "Retry-After: 120\r\n".into(), Vec::new()),
            (
                302,
                "Location: https://foreign.invalid/\r\n".into(),
                Vec::new(),
            ),
        ])
        .await;
        let before = now();
        let first = fetch_compact(
            &source,
            "settled",
            9,
            &ReportInterest::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(first.retry_not_before.unwrap() >= before + 120);
        let second = fetch_compact(
            &source,
            "settled",
            9,
            &ReportInterest::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(second.reason, FailureReason::HttpStatus);
        assert_eq!(task.await.unwrap().len(), 2);
    }
}

#[cfg(test)]
pub(crate) use tests::server as fixture_server;

#[cfg(test)]
mod index_bounds_tests {
    use super::*;
    #[tokio::test]
    async fn foreign_duplicate_and_oversized_index_entries_never_fetch_a_body() {
        let entry =
            json!({"n":9,"sha256":"a".repeat(64),"bytes":1,"key":"epochs/poa-mainnet-1/9.json"});
        let normal = json!({"chain_id":"poa-mainnet-1","v":1,"count":1,"epochs":[entry.clone()]});
        let mut foreign = normal.clone();
        foreign["chain_id"] = json!("foreign");
        let mut duplicate = normal.clone();
        duplicate["epochs"] = json!([entry.clone(), entry]);
        duplicate["count"] = json!(2);
        let mut oversized = normal;
        oversized["epochs"][0]["bytes"] = json!(64 * 1024 * 1024 + 1);
        for (index, reason) in [
            (foreign, FailureReason::IndexBinding),
            (duplicate, FailureReason::DuplicateIndexEpoch),
            (oversized, FailureReason::InvalidIndexEntry),
        ] {
            let (source, task) = tests::server(vec![(
                200,
                String::new(),
                serde_json::to_vec(&index).unwrap(),
            )])
            .await;
            let dir = tempfile::tempdir().unwrap();
            let failure = fetch_raw(
                &source,
                9,
                &ReportInterest::default(),
                Instant::now() + Duration::from_secs(5),
                dir.path(),
            )
            .await
            .unwrap_err();
            assert_eq!(failure.reason, reason);
            assert_eq!(task.await.unwrap().len(), 1);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn reports_failover_respects_official_intersection_retry_after_and_hash_integrity() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. ReportSource::new_with_plan intersects ONLY shipped official origins (.com, .org).
        let mut cfg = Config::for_onboarding();
        cfg.network.address = format!("poa1{}", "1".repeat(32));
        cfg.network
            .trusted_origins
            .push("https://custom.invalid".into());
        let plan = OriginPlan::validated(
            reqwest::Url::parse(ORIGIN).unwrap(),
            vec![
                reqwest::Url::parse(MIRROR_ORIGIN).unwrap(),
                reqwest::Url::parse("https://custom.invalid").unwrap(),
            ],
            None,
            5,
            15,
            300,
            true,
        )
        .unwrap();
        let src = ReportSource::new_with_plan(&cfg, &plan).unwrap();
        assert_eq!(src.configured_origins(), 2);

        // 2. Two-server fixture: 502 without Retry-After fails over; 503 + Retry-After does NOT.
        let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", p.local_addr().unwrap());
        let m_url = format!("http://{}", m.local_addr().unwrap());

        let p_task = tokio::spawn(async move {
            // Request 1: 502 Bad Gateway -> eligible for failover.
            let (mut s1, _) = p.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s1.read(&mut buf).await;
            s1.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            // Request 2: 503 + Retry-After: 90 -> terminal, MUST NOT touch mirror.
            let (mut s2, _) = p.accept().await.unwrap();
            let _ = s2.read(&mut buf).await;
            s2.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let m_task = tokio::spawn(async move {
            let (mut s1, _) = m.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s1.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            // Public reports must never send X-Api-Key.
            assert!(!text.to_ascii_lowercase().contains("x-api-key"));
            let body = br#"{"epoch":9,"count":0,"rows":[]}"#;
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s1.write_all(body).await.unwrap();

            let extra = tokio::time::timeout(Duration::from_millis(200), m.accept()).await;
            assert!(
                extra.is_err(),
                "503 + Retry-After must never fail over to mirror"
            );
        });

        let source = ReportSource::fixture_with_origins(vec![p_url, m_url]);
        let ok = fetch_compact(
            &source,
            "settled",
            9,
            &ReportInterest::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(ok["coverage"], "complete_source");
        assert_eq!(ok["rows"], json!([]));
        assert!(source.alternate_used());

        let blocked = fetch_compact(
            &source,
            "settled",
            9,
            &ReportInterest::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(blocked.reason, FailureReason::HttpStatus);
        assert!(blocked.retry_not_before.is_some());

        p_task.await.unwrap();
        m_task.await.unwrap();
    }

    #[tokio::test]
    async fn reports_raw_failover_index_affinity_and_hash_rejection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let (interest, body) = super::tests::raw_fixture();
        let good_digest = hash(&body);
        let good_index = super::tests::index(&body, &good_digest);
        let bad_index = super::tests::index(&body, &"0".repeat(64));

        // 1. Primary returns 502 on /api/epochs; mirror serves /api/epochs AND receives
        //    the subsequent /api/epochs/9 fetch directly (index-origin affinity, 0 extra hits on primary).
        let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_url = format!("http://{}", p.local_addr().unwrap());
        let m_url = format!("http://{}", m.local_addr().unwrap());
        let body_clone = body.clone();
        let good_index_clone = good_index.clone();
        let bad_index_clone = bad_index.clone();

        let p_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // Request 1 (run 1 /api/epochs): 502 -> fails over to mirror.
            let (mut s1, _) = p.accept().await.unwrap();
            let n = s1.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /api/epochs "));
            s1.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            // Request 2 (run 2 /api/epochs): 502 -> fails over to mirror with mismatched hash.
            let (mut s2, _) = p.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n2]).starts_with("GET /api/epochs "),
                "primary must not receive /api/epochs/9 when mirror served /api/epochs"
            );
            s2.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let m_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // Run 1: mirror serves /api/epochs AND /api/epochs/9 (affinity).
            for (expected_prefix, payload) in [
                ("GET /api/epochs ", good_index_clone),
                ("GET /api/epochs/9 ", body_clone.clone()),
                ("GET /api/epochs ", bad_index_clone),
                ("GET /api/epochs/9 ", body_clone),
            ] {
                let (mut s, _) = m.accept().await.unwrap();
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with(expected_prefix), "unexpected req: {req}");
                assert!(!req.to_ascii_lowercase().contains("x-api-key"));
                s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                s.write_all(&payload).await.unwrap();
            }
        });

        let source = ReportSource::fixture_with_origins(vec![p_url, m_url]);
        let dir = tempfile::tempdir().unwrap();
        let ok = fetch_raw(
            &source,
            9,
            &interest,
            Instant::now() + Duration::from_secs(5),
            dir.path(),
        )
        .await
        .unwrap();
        assert_eq!(ok["close_epoch"], 9);
        assert!(source.alternate_used());

        // Run 2: alternate serves raw payload whose SHA-256 does not match index -> HashOrLengthMismatch.
        let dir2 = tempfile::tempdir().unwrap();
        let err = fetch_raw(
            &source,
            9,
            &interest,
            Instant::now() + Duration::from_secs(5),
            dir2.path(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.reason, FailureReason::HashOrLengthMismatch);
        assert_eq!(super::tests::fs_count(dir2.path()), 0);

        p_task.await.unwrap();
        m_task.await.unwrap();
    }
}
