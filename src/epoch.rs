//! Read-only local epoch evidence and explicitly requested public-source refreshes.
use crate::config::Config;
use crate::protocol::reports::{self, ReportInterest, ReportSource};
use crate::store::Store;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CACHE_BYTES: usize = 1024 * 1024;
const COMPONENTS: [&str; 3] = ["settled", "close-report", "expiry-schedule"];
#[derive(Clone, Debug)]
pub struct EpochQuery {
    pub work_epoch: Option<u64>,
    pub close_epoch: Option<u64>,
    pub before: Option<i64>,
    pub limit: usize,
    pub private: bool,
}
impl Default for EpochQuery {
    fn default() -> Self {
        Self {
            work_epoch: None,
            close_epoch: None,
            before: None,
            limit: 50,
            private: false,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    format: u8,
    origin: String,
    chain: String,
    account: String,
    close_epoch: u64,
    components: BTreeMap<String, Component>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Component {
    last_attempt: Option<Attempt>,
    last_good: Option<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    at: i64,
    outcome: String,
    reason: Option<String>,
    retry_not_before: Option<i64>,
}
impl Cache {
    fn new(config: &Config, epoch: u64) -> Self {
        Self {
            format: 1,
            origin: reports::ORIGIN.into(),
            chain: config.network.chain.clone(),
            account: config.network.address.clone(),
            close_epoch: epoch,
            components: BTreeMap::new(),
        }
    }
    fn matches(&self, config: &Config, epoch: u64) -> bool {
        self.format == 1
            && self.origin == reports::ORIGIN
            && self.chain == "poa-mainnet-1"
            && config.network.base_url.trim_end_matches('/') == reports::ORIGIN
            && self.chain == config.network.chain
            && self.account == config.network.address
            && self.close_epoch == epoch
            && self.components.len() <= 4
            && self
                .components
                .keys()
                .all(|k| COMPONENTS.contains(&k.as_str()) || k == "raw")
            && self.components.iter().all(|(name, c)| {
                c.last_good
                    .as_ref()
                    .is_none_or(|v| valid_good(name, v, epoch))
                    && c.last_attempt.as_ref().is_none_or(|a| {
                        a.at >= 0
                            && matches!(a.outcome.as_str(), "success" | "failed")
                            && a.reason.as_ref().is_none_or(|r| {
                                r == "incomplete_validation"
                                    || serde_json::from_value::<reports::FailureReason>(json!(r))
                                        .is_ok()
                            })
                    })
            })
    }
}
fn valid_good(name: &str, v: &Value, epoch: u64) -> bool {
    if !v.is_object()
        || v["checked_at"].as_i64().is_none_or(|at| at < 0)
        || !matches!(
            v["coverage"].as_str(),
            Some("partial" | "complete_source" | "aggregate_only" | "known_bindings_only")
        )
    {
        return false;
    }
    let hash_key = if name == "raw" {
        "body_hash"
    } else {
        "content_hash"
    };
    if v[hash_key]
        .as_str()
        .is_none_or(|s| !crate::protocol::valid_txid(s))
    {
        return false;
    }
    if name == "settled" && !v["rows"].is_array() {
        return false;
    }
    if name == "raw"
        && (!v["pending_matches"].is_object()
            || v["index_hash"]
                .as_str()
                .is_none_or(|s| !crate::protocol::valid_txid(s))
            || v["bytes"]
                .as_u64()
                .is_none_or(|n| n == 0 || n > 64 * 1024 * 1024)
            || v["account_reward"]["integrity"] != "index_hash_verified"
            || v["account_reward"]["independent_ledger_verification"] != false
            || !matches!(
                v["account_reward"]["status"].as_str(),
                Some("node_reported" | "not_listed")
            )
            || (v["account_reward"]["status"] == "not_listed")
                != v["account_reward"]["amount"].is_null())
    {
        return false;
    }
    if name == "close-report"
        && (v["report"]["close_epoch"] != epoch
            || v["report"]["close_ts"].as_u64().is_none()
            || v["report"]["settled_count"].as_u64().is_none())
    {
        return false;
    }
    if name == "expiry-schedule"
        && (v["report"]["as_of_close"]
            .as_u64()
            .is_none_or(|n| n > epoch)
            || v["report"]["total_pending"].as_u64().is_none()
            || v["report"]["pending_ttl_epochs"].as_u64().is_none()
            || v["report"]["schedule"].as_array().is_none_or(|s| {
                s.len() > 4096
                    || s.iter().any(|r| {
                        r["expires_at_close"].as_u64().is_none() || r["total"].as_u64().is_none()
                    })
            }))
    {
        return false;
    }
    if let Some(rows) = v.get("rows") {
        let Some(rows) = rows.as_array() else {
            return false;
        };
        if rows.len() > reports::MAX_MATCHES || v["close_epoch"] != epoch {
            return false;
        }
        let mut seen = std::collections::BTreeSet::new();
        for row in rows {
            let Some(tx) = row["tx"].as_str() else {
                return false;
            };
            if crate::protocol::canonical_txid(tx).ok().as_deref() != Some(tx)
                || !seen.insert(tx)
                || (!row["outcome"].is_null()
                    && !matches!(
                        row["outcome"].as_str(),
                        Some("passed" | "failed" | "expired")
                    ))
                || (!row["jury_alignment"].is_null() && !row["jury_alignment"].is_boolean())
            {
                return false;
            }
        }
    }
    if let Some(pending) = v.get("pending_matches") {
        let Some(pending) = pending.as_object() else {
            return false;
        };
        if v["close_epoch"] != epoch
            || pending.len() > reports::MAX_MATCHES
            || pending.iter().any(|(tx, since)| {
                !crate::protocol::valid_txid(tx) || since.as_u64().is_none_or(|n| n > epoch)
            })
        {
            return false;
        }
        if !v["account_reward"]["amount"].is_null()
            && v["account_reward"]["amount"]
                .as_str()
                .and_then(reports::reward_units)
                .is_none()
        {
            return false;
        }
    }
    true
}
fn directory(config: &Config) -> PathBuf {
    config.state_dir.join("reports")
}
fn path(config: &Config, epoch: u64) -> PathBuf {
    directory(config).join(format!("epoch-{epoch}.json"))
}
fn private_metadata(path: &Path, directory: bool) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        !metadata.file_type().is_symlink()
            && if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
        "unsafe_report_cache"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.uid() == crate::os::account::euid()
                && metadata.mode() & 0o077 == 0
                && (directory || metadata.nlink() == 1),
            "unsafe_report_cache"
        );
    }
    Ok(metadata)
}
fn open_private(path: &Path, create: bool) -> Result<File> {
    if path.try_exists()? {
        private_metadata(path, false)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(create).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    let current = private_metadata(path, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            opened.dev() == current.dev() && opened.ino() == current.ino(),
            "report_cache_changed"
        );
    }
    Ok(file)
}
fn read_cache(config: &Config, epoch: u64) -> Result<Option<Cache>> {
    if !directory(config).try_exists()? {
        return Ok(None);
    }
    private_metadata(&config.state_dir, true)?;
    private_metadata(&directory(config), true)?;
    if !path(config, epoch).try_exists()? {
        return Ok(None);
    }
    let file = open_private(&path(config, epoch), false)?;
    ensure!(
        file.metadata()?.len() <= CACHE_BYTES as u64,
        "report_cache_limit"
    );
    let mut bytes = Vec::new();
    file.take((CACHE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= CACHE_BYTES, "report_cache_limit");
    let cache: Cache = serde_json::from_slice(&bytes)?;
    ensure!(
        cache.matches(config, epoch),
        "foreign_or_invalid_report_cache"
    );
    Ok(Some(cache))
}
async fn persist_cache_bytes(
    config: &Config,
    directory: &std::path::Path,
    initial_directory: &fs::Metadata,
    close_epoch: u64,
    bytes: Vec<u8>,
) -> Result<()> {
    let state_dir = config.state_dir.clone();
    let dir_clone = directory.to_path_buf();
    let cache_path = path(config, close_epoch);
    #[cfg(unix)]
    let (init_dev, init_ino) = {
        use std::os::unix::fs::MetadataExt;
        (initial_directory.dev(), initial_directory.ino())
    };
    #[cfg(not(unix))]
    let _ = initial_directory;
    tokio::task::spawn_blocking(move || -> Result<()> {
        private_metadata(&state_dir, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let dir_file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&dir_clone)?;
            let current = dir_file.metadata()?;
            ensure!(
                current.is_dir()
                    && current.uid() == crate::os::account::euid()
                    && current.mode() & 0o077 == 0
                    && init_dev == current.dev()
                    && init_ino == current.ino(),
                "report_directory_changed"
            );
            let cache_name = cache_path
                .file_name()
                .context("report cache path missing filename")?;
            crate::fs_util::atomic_write_in_dir(&dir_file, cache_name, &bytes, "agmi-epoch")
                .map_err(anyhow::Error::from)
        }
        #[cfg(not(unix))]
        {
            private_metadata(&dir_clone, true)?;
            crate::admin::persist(&cache_path, &bytes)
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("cache persist task panicked"))
    .and_then(|res| res)
}
pub const MAX_RECENT_EPOCHS: usize = 20;
pub const MAX_AUTO_CLOSE_PROBES: usize = 4;

/// Bounded local multi-epoch overview across the most recent distinct local work epochs.
/// Never queries the network or guesses settlement close epochs.
pub fn view_recent(
    config: &Config,
    count: usize,
    limit_per_epoch: usize,
    private: bool,
) -> Result<Value> {
    ensure!(
        (1..=MAX_RECENT_EPOCHS).contains(&count),
        "recent epoch count must be 1..={MAX_RECENT_EPOCHS}"
    );
    ensure!(
        (1..=100).contains(&limit_per_epoch),
        "epoch pagination requires limit 1..100"
    );
    let store = Store::read_only(config)?;
    let epochs = match store.as_ref() {
        Some(store) => store.recent_work_epochs(count)?,
        None => Vec::new(),
    };
    let mut rendered = Vec::with_capacity(epochs.len());
    for work_epoch in epochs {
        rendered.push(render_with_store(
            config,
            store.as_ref(),
            EpochQuery {
                work_epoch: Some(work_epoch),
                close_epoch: None,
                before: None,
                limit: limit_per_epoch,
                private,
            },
            None,
            "not_selected",
        )?);
    }
    Ok(json!({
        "recent": true,
        "requested_epochs": count,
        "returned_epochs": rendered.len(),
        "per_epoch_limit": limit_per_epoch,
        "private": private,
        "epochs": rendered,
        "authority": "report_evidence_only",
        "absence_means": "unknown",
    }))
}

/// Pure local view: missing/corrupt/foreign report cache is unavailable, never an account error.
/// When neither selector is supplied, resolves the latest locally evidenced work epoch from the
/// read-only store (returning an explicit unobserved/empty result if no local work exists yet).
pub fn view(config: &Config, mut query: EpochQuery) -> Result<Value> {
    ensure!(
        (1..=100).contains(&query.limit) && query.before.is_none_or(|n| n > 0),
        "epoch pagination requires limit 1..100 and positive before"
    );
    let store = Store::read_only(config)?;
    if query.work_epoch.is_none() && query.close_epoch.is_none() {
        query.work_epoch = match store.as_ref() {
            Some(store) => store.latest_work_epoch()?,
            None => None,
        };
    }
    let (cache, cache_status) = match query.close_epoch {
        Some(epoch) => match read_cache(config, epoch) {
            Ok(Some(c)) => (Some(c), "available"),
            Ok(None) => (None, "missing"),
            Err(_) => (None, "unavailable"),
        },
        None => (None, "not_selected"),
    };
    render_with_store(config, store.as_ref(), query, cache, cache_status)
}
fn render(
    config: &Config,
    query: EpochQuery,
    cache: Option<Cache>,
    cache_status: &str,
) -> Result<Value> {
    let store = Store::read_only(config)?;
    render_with_store(config, store.as_ref(), query, cache, cache_status)
}
fn render_with_store(
    config: &Config,
    store: Option<&Store>,
    query: EpochQuery,
    cache: Option<Cache>,
    cache_status: &str,
) -> Result<Value> {
    let settled = cache
        .as_ref()
        .and_then(|c| c.components.get("settled"))
        .and_then(|c| c.last_good.as_ref());
    let raw = cache
        .as_ref()
        .and_then(|c| c.components.get("raw"))
        .and_then(|c| c.last_good.as_ref());
    let mut matched = Vec::new();
    if let Some(rows) = settled.and_then(|v| v["rows"].as_array()) {
        for row in rows {
            if let Some(tx) = row["tx"].as_str() {
                matched.push(tx.to_owned());
            }
        }
    }
    if let Some(pending) = raw.and_then(|v| v["pending_matches"].as_object()) {
        matched.extend(pending.keys().cloned());
    }
    let mut page = match query.work_epoch.or(query.close_epoch) {
        Some(work) => match store {
            Some(store) => store.epoch_page_with_config(crate::store::EpochPageQuery {
                config: Some(config),
                work,
                exact_work: query.work_epoch.is_some(),
                matches: &matched,
                before: query.before,
                limit: query.limit,
                private: query.private,
            })?,
            None => json!({"rows":[],"truncated":false,"next_before":null}),
        },
        None => json!({"rows":[],"truncated":false,"next_before":null}),
    };
    let mut sourced = 0u64;
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut expired = 0u64;
    let mut answer_rows = 0u64;
    let mut dispatched_answer_rows = 0u64;
    let mut pending = 0u64;
    let mut jury = 0u64;
    let mut al_quality_rows = 0u64;
    let mut al_select_tie_count = 0u64;
    let mut al_invalid_slot_count = 0u64;
    let mut al_lint_tags = std::collections::BTreeSet::<String>::new();
    let mut page_observability_highlights = std::collections::BTreeSet::<String>::new();
    let mut page_executed_calls = 0u64;
    let mut page_reported_calls = 0u64;
    let mut page_input_tokens: Option<u64> = None;
    let mut page_output_tokens: Option<u64> = None;
    let mut page_cache_read_tokens: Option<u64> = None;
    let mut page_cache_write_tokens: Option<u64> = None;
    let mut page_reasoning_tokens: Option<u64> = None;
    let mut discarded_attempts = 0u64;
    let mut discarded_with_usage = 0u64;
    let mut discarded_without_usage = 0u64;
    let mut discarded_reported_calls = 0u64;
    let mut discarded_executed_calls = 0u64;
    let mut discarded_all_reported_complete = true;
    let mut discarded_input_tokens: Option<u64> = None;
    let mut discarded_output_tokens: Option<u64> = None;
    let mut discarded_cache_read_tokens: Option<u64> = None;
    let mut discarded_cache_write_tokens: Option<u64> = None;
    let mut discarded_reasoning_tokens: Option<u64> = None;
    let mut discarded_by_supersession = BTreeMap::<String, u64>::new();
    if let Some(rows) = page["rows"].as_array_mut() {
        for row in rows {
            let tx = row["_tx"].as_str().map(str::to_owned);
            let candidate = row["_candidate"].as_str().map(str::to_owned);
            let was_dispatched = row["_dispatched"].as_bool().unwrap_or(false);
            let model_execution = row["_model_execution"].as_str().map(str::to_owned);
            if row["kind"] == "answer" {
                answer_rows += 1;
                if was_dispatched {
                    dispatched_answer_rows += 1;
                }
            }
            if matches!(row["kind"].as_str(), Some("answer" | "judge"))
                && row["payload_reused"].as_bool() != Some(true)
            {
                let row_usage = row["answerloop"]
                    .get("usage")
                    .filter(|v| v.is_object())
                    .or_else(|| row.get("usage").filter(|v| v.is_object()));
                let row_exec = if row.get("answerloop").is_some_and(Value::is_object) {
                    if let Some(finished) = row["answerloop"]
                        .pointer("/observability/executed_calls")
                        .and_then(Value::as_u64)
                    {
                        finished
                    } else if matches!(
                        row["answerloop"]["status"].as_str(),
                        Some("active" | "running" | "pending")
                    ) {
                        0
                    } else {
                        row["answerloop"]
                            .get("slots_executed")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    }
                } else if let Some(u) = row_usage {
                    u["executed_calls"]
                        .as_u64()
                        .or_else(|| u["reported_calls"].as_u64())
                        .unwrap_or(1)
                } else if matches!(model_execution.as_deref(), Some("completed" | "unknown")) {
                    1
                } else {
                    0
                };
                page_executed_calls = page_executed_calls.saturating_add(row_exec);
                if let Some(u) = row_usage {
                    page_reported_calls = page_reported_calls
                        .saturating_add(u["reported_calls"].as_u64().unwrap_or(1));
                    let acc = |dst: &mut Option<u64>, val: Option<u64>| {
                        if let Some(v) = val {
                            *dst = Some(dst.unwrap_or(0).saturating_add(v));
                        }
                    };
                    acc(&mut page_input_tokens, u["input_tokens"].as_u64());
                    acc(&mut page_output_tokens, u["output_tokens"].as_u64());
                    acc(&mut page_cache_read_tokens, u["cache_read_tokens"].as_u64());
                    acc(
                        &mut page_cache_write_tokens,
                        u["cache_write_tokens"].as_u64(),
                    );
                    acc(&mut page_reasoning_tokens, u["reasoning_tokens"].as_u64());
                }
            }
            if let Some(obs_highlights) = row["answerloop"]
                .get("observability")
                .and_then(|o| o.get("highlights"))
                .and_then(Value::as_array)
            {
                for h in obs_highlights.iter().filter_map(Value::as_str) {
                    page_observability_highlights.insert(h.to_owned());
                }
            }
            if let Some(qt) = row["answerloop"]
                .get("quality_telemetry")
                .filter(|v| v.is_object())
            {
                al_quality_rows = al_quality_rows.saturating_add(1);
                al_select_tie_count = al_select_tie_count
                    .saturating_add(qt["select_tie_count"].as_u64().unwrap_or(0));
                al_invalid_slot_count = al_invalid_slot_count
                    .saturating_add(qt["invalid_slot_count"].as_u64().unwrap_or(0));
                if let Some(tags) = qt["lint_tags"].as_array() {
                    for tag in tags.iter().filter_map(Value::as_str) {
                        al_lint_tags.insert(tag.to_owned());
                    }
                }
            }
            let is_discarded_model_work = matches!(row["kind"].as_str(), Some("answer" | "judge"))
                && !was_dispatched
                && matches!(
                    row["local_effect"].as_str(),
                    Some(
                        "discarded"
                            | "stale"
                            | "abandoned_model"
                            | "superseded_model_unknown"
                            | "locally_rejected"
                            | "abstained"
                            | "rejected"
                            | "retry_model"
                    )
                )
                && row["payload_reused"].as_bool() != Some(true);
            let confirmed_not_started = if row.get("answerloop").is_some_and(Value::is_object) {
                row["answerloop"]
                    .get("slots_executed")
                    .and_then(Value::as_u64)
                    == Some(0)
            } else {
                model_execution.as_deref() == Some("not_started")
            };
            if is_discarded_model_work && !confirmed_not_started {
                discarded_attempts = discarded_attempts.saturating_add(1);
                if let Some(sub) = row["supersession_reason"].as_str() {
                    *discarded_by_supersession.entry(sub.to_owned()).or_insert(0) += 1;
                }
                let usage = row["answerloop"]
                    .get("usage")
                    .filter(|v| v.is_object())
                    .or_else(|| row.get("usage").filter(|v| v.is_object()));
                let row_executed_calls = if row.get("answerloop").is_some_and(Value::is_object) {
                    row["answerloop"]
                        .get("slots_executed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                } else if let Some(u) = usage {
                    u["executed_calls"]
                        .as_u64()
                        .or_else(|| u["reported_calls"].as_u64())
                        .unwrap_or(1)
                } else if model_execution.as_deref() == Some("completed") {
                    1
                } else {
                    0
                };
                discarded_executed_calls =
                    discarded_executed_calls.saturating_add(row_executed_calls);
                if let Some(u) = usage {
                    discarded_with_usage = discarded_with_usage.saturating_add(1);
                    let rep = u["reported_calls"].as_u64().unwrap_or(1);
                    discarded_reported_calls = discarded_reported_calls.saturating_add(rep);
                    if rep < row_executed_calls {
                        discarded_all_reported_complete = false;
                    }
                    let acc = |dst: &mut Option<u64>, val: Option<u64>| {
                        if let Some(v) = val {
                            *dst = Some(dst.unwrap_or(0).saturating_add(v));
                        }
                    };
                    acc(&mut discarded_input_tokens, u["input_tokens"].as_u64());
                    acc(&mut discarded_output_tokens, u["output_tokens"].as_u64());
                    acc(
                        &mut discarded_cache_read_tokens,
                        u["cache_read_tokens"].as_u64(),
                    );
                    acc(
                        &mut discarded_cache_write_tokens,
                        u["cache_write_tokens"].as_u64(),
                    );
                    acc(
                        &mut discarded_reasoning_tokens,
                        u["reasoning_tokens"].as_u64(),
                    );
                } else {
                    discarded_without_usage = discarded_without_usage.saturating_add(1);
                }
            }
            if let Some(evidence) = settled.and_then(|v| v["rows"].as_array()) {
                for source in evidence {
                    if row["kind"] == "answer"
                        && source["own_answer"] == true
                        && tx.as_deref() == source["tx"].as_str()
                        && !source["outcome"].is_null()
                    {
                        row["settlement"] = json!({"status":source["outcome"],"graded":source["outcome"]!="expired","close_epoch":query.close_epoch,"source":"settled","checked_at":settled.map(|v|&v["checked_at"])});
                        sourced += 1;
                        match source["outcome"].as_str() {
                            Some("passed") => passed += 1,
                            Some("failed") => failed += 1,
                            Some("expired") => expired += 1,
                            _ => {}
                        }
                        row["jury"] = json!({"members":source["jury_size"],"aligned_count":source["jury_aligned"],"close_epoch":query.close_epoch,"scope":"answer_outcome_jury"});
                    }
                    if row["kind"] == "judge"
                        && candidate.as_deref() == source["tx"].as_str()
                        && source["jury_alignment"].is_boolean()
                    {
                        row["jury"] = json!({"aligned":source["jury_alignment"],"close_epoch":query.close_epoch,"scope":"candidate_jury_participation_not_grade_transaction_settlement"});
                        jury += 1;
                    }
                }
            }
            if row["kind"] == "answer"
                && row["settlement"]["status"] == "unknown"
                && tx
                    .as_ref()
                    .is_some_and(|tx| raw.is_some_and(|r| r["pending_matches"].get(tx).is_some()))
            {
                row["settlement"] = json!({"status":"pending_as_of_close","close_epoch":query.close_epoch,"source":"index_hash_verified_raw_basis","checked_at":raw.map(|v|&v["checked_at"])});
                pending += 1;
            }
            if let Some(object) = row.as_object_mut() {
                object.remove("_tx");
                object.remove("_candidate");
                object.remove("_dispatched");
                object.remove("_model_execution");
            }
        }
    }
    let mut sources = serde_json::Map::new();
    if let Some(cache) = &cache {
        for (name, component) in &cache.components {
            let good = component.last_good.as_ref();
            let mut source = json!({"last_attempt":component.last_attempt,"checked_at":good.map(|v|&v["checked_at"]),
            "age_seconds":good.and_then(|v|v["checked_at"].as_i64()).and_then(|at|reports::now().checked_sub(at)).filter(|n|*n>=0),
            "coverage":good.map(|v|&v["coverage"]),"last_good_available":good.is_some()});
            if name == "settled" {
                source["matched"] = good
                    .and_then(|v| v["matched"].as_u64())
                    .map_or(Value::Null, |n| json!(n));
                source["unlinked_account_rows"] = good
                    .and_then(|v| v["unlinked_account_rows"].as_u64())
                    .map_or(Value::Null, |n| json!(n));
                source["unlinked_account_outcomes"] = good
                    .filter(|v| v["unlinked_account_outcomes"].is_object())
                    .map(|v| {
                        json!({"scope":"account_source_rows_without_local_binding",
                "passed":v["unlinked_account_outcomes"]["passed"].as_u64().unwrap_or(0),
                "failed":v["unlinked_account_outcomes"]["failed"].as_u64().unwrap_or(0),
                "expired":v["unlinked_account_outcomes"]["expired"].as_u64().unwrap_or(0),
                "coverage":v["coverage"]})
                    })
                    .unwrap_or(Value::Null);
            }
            if name == "close-report" {
                source["aggregate"]=good.map(|v|json!({"close_epoch":v["report"]["close_epoch"],"close_ts":v["report"]["close_ts"],"settled_count":v["report"]["settled_count"]})).unwrap_or(Value::Null);
            }
            if name == "expiry-schedule" {
                source["aggregate"]=good.map(|v|json!({"as_of_close":v["report"]["as_of_close"],"pending_ttl_epochs":v["report"]["pending_ttl_epochs"],"total_pending":v["report"]["total_pending"],
            "schedule_count":v["report"]["schedule"].as_array().map_or(0,Vec::len),
            "schedule_truncated":v["report"]["schedule"].as_array().is_some_and(|rows|rows.len()>32),
            "schedule":v["report"]["schedule"].as_array().map(|rows|rows.iter().take(32).map(|r|json!({"expires_at_close":r["expires_at_close"],"total":r["total"]})).collect::<Vec<_>>())})).unwrap_or(Value::Null);
            }
            sources.insert(name.clone(), source);
        }
    }
    let reward=raw.map(|v|{let r=&v["account_reward"];json!({"status":r["status"],"amount":r["amount"],"close_epoch":query.close_epoch,
        "source":"indexed_raw_close","body_hash":v["body_hash"],"checked_at":v["checked_at"],"integrity":"index_hash_verified",
        "independent_ledger_verification":false,"allocation":"account_close_only"})}).unwrap_or_else(||json!({"status":"not_verified","amount":null,"independent_ledger_verification":false}));
    let mut output = json!({"work_epoch":query.work_epoch,"close_epoch":query.close_epoch,"private":query.private,
        "cache":cache_status,"rows":page["rows"],"next_before":page["next_before"],"truncated":page["truncated"],
        "summary":{"scope":"selected_local_operation_page","local_rows":page["rows"].as_array().map_or(0,Vec::len),
            "answer_rows":answer_rows,"dispatched_answer_rows":dispatched_answer_rows,
            "unsent_answer_rows":answer_rows.saturating_sub(dispatched_answer_rows),
            "sourced_outcomes":sourced,"graded":passed+failed,"passed":passed,"failed":failed,"expired":expired,
            "pending_as_of_close":pending,"unknown_answer_outcomes":answer_rows-sourced-pending,
            "dispatched_unknown_answer_outcomes":dispatched_answer_rows.saturating_sub(sourced+pending),
            "jury_facts":jury,
            "page_truncated":page["truncated"],"settlement_source_coverage":settled.map(|v|&v["coverage"]).unwrap_or(&Value::Null)},
        "sources":sources,"account_close_reward":reward,"authority":"report_evidence_only","absence_means":"unknown",
        "settlement_source":if query.close_epoch.is_some(){"selected_close"}else{"not_selected"}});
    if let Some(work_ep) = query.work_epoch
        && let Some(store) = store
        && store.challenge_observed_answered(work_ep)?
    {
        output["summary"]["challenge_observed_answered"] = json!(true);
    }
    if page_executed_calls > 0 {
        let coverage = if page_reported_calls == 0 {
            "unavailable"
        } else if page_reported_calls >= page_executed_calls {
            "complete"
        } else {
            "partial"
        };
        let mut us = serde_json::Map::new();
        us.insert("scope".into(), json!("selected_local_operation_page"));
        us.insert("executed_calls".into(), json!(page_executed_calls));
        us.insert("reported_calls".into(), json!(page_reported_calls));
        us.insert(
            "missing_usage_calls".into(),
            json!(page_executed_calls.saturating_sub(page_reported_calls)),
        );
        us.insert("coverage".into(), json!(coverage));
        for (key, val) in [
            ("input_tokens", page_input_tokens),
            ("output_tokens", page_output_tokens),
            ("cache_read_tokens", page_cache_read_tokens),
            ("cache_write_tokens", page_cache_write_tokens),
            ("reasoning_tokens", page_reasoning_tokens),
        ] {
            if let Some(n) = val {
                us.insert(key.into(), json!(n));
            }
        }
        output["summary"]["usage_summary"] = Value::Object(us);
    }
    if !page_observability_highlights.is_empty() {
        output["summary"]["observability_highlights"] = json!(
            page_observability_highlights
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
    if al_quality_rows > 0 {
        output["summary"]["quality_telemetry"] = json!({
            "select_tie_count": al_select_tie_count,
            "invalid_slot_count": al_invalid_slot_count,
            "lint_tags": al_lint_tags.into_iter().collect::<Vec<_>>(),
        });
    }
    if discarded_attempts > 0 {
        let coverage = if discarded_with_usage == 0 {
            "unavailable"
        } else if discarded_without_usage == 0 && discarded_all_reported_complete {
            "complete"
        } else {
            "partial"
        };
        let mut du = serde_json::Map::new();
        du.insert("scope".into(), json!("selected_local_operation_page"));
        du.insert("discarded_attempts".into(), json!(discarded_attempts));
        du.insert("attempts_with_usage".into(), json!(discarded_with_usage));
        du.insert(
            "attempts_without_usage".into(),
            json!(discarded_without_usage),
        );
        du.insert("reported_calls".into(), json!(discarded_reported_calls));
        du.insert("executed_calls".into(), json!(discarded_executed_calls));
        du.insert("coverage".into(), json!(coverage));
        for (key, val) in [
            ("input_tokens", discarded_input_tokens),
            ("output_tokens", discarded_output_tokens),
            ("cache_read_tokens", discarded_cache_read_tokens),
            ("cache_write_tokens", discarded_cache_write_tokens),
            ("reasoning_tokens", discarded_reasoning_tokens),
        ] {
            if let Some(n) = val {
                du.insert(key.into(), json!(n));
            }
        }
        if !discarded_by_supersession.is_empty() {
            du.insert(
                "by_supersession_reason".into(),
                json!(discarded_by_supersession),
            );
        }
        output["summary"]["discarded_usage"] = Value::Object(du);
    }
    if query.private
        && let Some(cache) = cache
    {
        output["private_provenance"] =
            json!({"origin":cache.origin,"chain":cache.chain,"account":cache.account});
    }
    Ok(output)
}
/// Explicit refresh only. Failures preserve every component's original last-good observation.
/// Callers must return nonzero when refresh_ok is false, even with retained positive evidence.
pub async fn refresh(config: &Config, query: EpochQuery, raw: bool) -> Result<Value> {
    let source = ReportSource::new(config)?;
    refresh_with_source(config, query, raw, source).await
}

pub async fn refresh_with_plan(
    config: &Config,
    query: EpochQuery,
    raw: bool,
    plan: &crate::net::origins::OriginPlan,
) -> Result<Value> {
    let source = ReportSource::new_with_plan(config, plan)?;
    refresh_with_source(config, query, raw, source).await
}
async fn refresh_with_source(
    config: &Config,
    mut query: EpochQuery,
    raw: bool,
    source: ReportSource,
) -> Result<Value> {
    ensure!(
        (1..=100).contains(&query.limit) && query.before.is_none_or(|n| n > 0),
        "epoch pagination requires limit 1..100 and positive before"
    );
    let config_for_interest = config.clone();
    let query_work = query.work_epoch;
    let query_before = query.before;
    let query_limit = query.limit;
    let need_discovery = query.close_epoch.is_none();
    let (interest, resolved_work, local_answer_txs, local_candidate_txs) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut int = ReportInterest::new(config_for_interest.network.address.clone());
            let Some(store) = Store::read_only(&config_for_interest)? else {
                return Ok((int, query_work, Vec::new(), Vec::new()));
            };
            let work = match query_work {
                Some(ep) => Some(ep),
                None if need_discovery => store.latest_work_epoch()?,
                None => None,
            };
            let mut ans_txs = std::collections::BTreeSet::<String>::new();
            let mut cand_txs = std::collections::BTreeSet::<String>::new();
            if let Some(work_ep) = work {
                let page = store.epoch_page_with_config(crate::store::EpochPageQuery {
                    config: None,
                    work: work_ep,
                    exact_work: true,
                    matches: &[],
                    before: query_before,
                    limit: query_limit,
                    private: false,
                })?;
                if let Some(rows) = page["rows"].as_array() {
                    for row in rows {
                        if row["kind"] == "answer"
                            && let Some(tx) = row["_tx"].as_str()
                        {
                            int.add_answer(tx);
                            ans_txs.insert(tx.to_owned());
                        }
                        if row["kind"] == "judge"
                            && let Some(cand) = row["_candidate"].as_str()
                        {
                            int.add_candidate(cand);
                            cand_txs.insert(cand.to_owned());
                        }
                    }
                }
            }
            store.epoch_interest_into(&mut int)?;
            Ok((
                int,
                work,
                ans_txs.into_iter().collect(),
                cand_txs.into_iter().collect(),
            ))
        })
        .await
        .context("epoch interest task panicked")??; // Drop the read-only connection before HTTP.
    if need_discovery {
        query.work_epoch = resolved_work;
    }
    if need_discovery && resolved_work.is_none() {
        let config_for_render = config.clone();
        let mut output = tokio::task::spawn_blocking(move || {
            render(&config_for_render, query, None, "not_selected")
        })
        .await
        .context("epoch render task panicked")??;
        output["close_discovery"] = json!({
            "status": "no_local_work",
            "probed_close_epochs": [],
            "matched_close_epochs": [],
        });
        output["refresh_ok"] = json!(true);
        output["errors"] = json!([]);
        return Ok(output);
    }
    if need_discovery && local_answer_txs.is_empty() && local_candidate_txs.is_empty() {
        let config_for_render = config.clone();
        let mut output = tokio::task::spawn_blocking(move || {
            render(&config_for_render, query, None, "not_selected")
        })
        .await
        .context("epoch render task panicked")??;
        output["close_discovery"] = json!({
            "status": "no_local_bindings",
            "probed_close_epochs": [],
            "matched_close_epochs": [],
        });
        output["refresh_ok"] = json!(true);
        output["errors"] = json!([]);
        return Ok(output);
    }
    if !config.state_dir.try_exists()? {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&config.state_dir)?;
    }
    private_metadata(&config.state_dir, true)?;
    let directory = directory(config);
    if !directory.try_exists()? {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&directory)?;
    }
    let initial_directory = private_metadata(&directory, true)?;
    let lease = open_private(&directory.join("refresh.lock"), true)?;
    #[cfg(unix)]
    ensure!(
        crate::os::files::try_lock_exclusive(&lease).unwrap_or(false),
        "report_refresh_in_progress"
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut prefetched_settled: Option<(u64, Result<Value, reports::Failure>)> = None;
    let mut close_discovery_json: Option<Value> = None;
    let close_epoch = if let Some(explicit_close) = query.close_epoch {
        explicit_close
    } else {
        let work_ep = resolved_work.expect("resolved work epoch checked above");
        let candidates: Vec<u64> = (1..=MAX_AUTO_CLOSE_PROBES)
            .filter_map(|delta| work_ep.checked_add(delta as u64))
            .collect();
        let mut probed = Vec::new();
        let mut matched = Vec::new();
        let mut matched_payload: Option<(u64, Value)> = None;
        let mut probe_errors = Vec::new();
        for cand_close in candidates {
            if Instant::now() >= deadline {
                probe_errors.push(json!({
                    "component": "settled",
                    "close_epoch": cand_close,
                    "reason": "deadline",
                }));
                break;
            }
            probed.push(cand_close);
            let existing_cache = read_cache(config, cand_close);
            let existing_floor = existing_cache
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .and_then(|c| {
                    c.components
                        .get("settled")
                        .and_then(|comp| comp.last_attempt.as_ref())
                        .and_then(|a| a.retry_not_before)
                })
                .filter(|&at| at > reports::now());
            let (used_existing_floor, attempt) = if let Some(floor) = existing_floor {
                (
                    true,
                    Err(reports::Failure {
                        reason: "retry_after".into(),
                        retry_not_before: Some(floor),
                    }),
                )
            } else {
                (
                    false,
                    reports::fetch_compact(&source, "settled", cand_close, &interest, deadline)
                        .await,
                )
            };
            match attempt {
                Ok(good) => {
                    let incomplete =
                        good["validation_complete"] == false || good["truncated"] == true;
                    let has_match = good["rows"].as_array().is_some_and(|rows| {
                        rows.iter().any(|r| {
                            let Some(tx) = r["tx"].as_str() else {
                                return false;
                            };
                            (r["own_answer"] == true
                                && !r["outcome"].is_null()
                                && local_answer_txs.iter().any(|local| local == tx))
                                || (r["jury_alignment"].is_boolean()
                                    && local_candidate_txs.iter().any(|local| local == tx))
                        })
                    });
                    if has_match {
                        matched.push(cand_close);
                        if matched.len() == 1 && !incomplete {
                            matched_payload = Some((cand_close, good.clone()));
                        }
                    }
                    if incomplete {
                        probe_errors.push(json!({
                            "component": "settled",
                            "close_epoch": cand_close,
                            "reason": "incomplete_validation",
                        }));
                        if let Ok(existing_opt) = existing_cache {
                            let mut probe_cache =
                                existing_opt.unwrap_or_else(|| Cache::new(config, cand_close));
                            let comp = probe_cache.components.entry("settled".into()).or_default();
                            let mut ignored = Vec::new();
                            let probe_res = if good["validation_complete"] == false {
                                Ok(good)
                            } else {
                                Err(reports::Failure {
                                    reason: "incomplete_validation".into(),
                                    retry_not_before: None,
                                })
                            };
                            apply(comp, "settled", probe_res, &mut ignored);
                            if let Ok(bytes) = serde_json::to_vec(&probe_cache)
                                && bytes.len() <= CACHE_BYTES
                            {
                                let _ = persist_cache_bytes(
                                    config,
                                    &directory,
                                    &initial_directory,
                                    cand_close,
                                    bytes,
                                )
                                .await;
                            }
                        }
                    }
                }
                Err(failure) => {
                    let mut effective_floor = failure.retry_not_before;
                    if !used_existing_floor && let Ok(existing_opt) = existing_cache {
                        let mut probe_cache =
                            existing_opt.unwrap_or_else(|| Cache::new(config, cand_close));
                        let comp = probe_cache.components.entry("settled".into()).or_default();
                        let mut ignored = Vec::new();
                        apply(comp, "settled", Err(failure.clone()), &mut ignored);
                        effective_floor =
                            comp.last_attempt.as_ref().and_then(|a| a.retry_not_before);
                        if let Ok(bytes) = serde_json::to_vec(&probe_cache)
                            && bytes.len() <= CACHE_BYTES
                        {
                            let _ = persist_cache_bytes(
                                config,
                                &directory,
                                &initial_directory,
                                cand_close,
                                bytes,
                            )
                            .await;
                        }
                    }
                    probe_errors.push(json!({
                        "component": "settled",
                        "close_epoch": cand_close,
                        "reason": failure.reason,
                        "retry_not_before": effective_floor,
                    }));
                }
            }
        }
        if matched.len() == 1 && probe_errors.is_empty() {
            let (found_close, good_settled) = matched_payload.expect("single match payload");
            query.close_epoch = Some(found_close);
            prefetched_settled = Some((found_close, Ok(good_settled)));
            close_discovery_json = Some(json!({
                "status": "matched",
                "probed_close_epochs": probed,
                "matched_close_epochs": matched,
            }));
            found_close
        } else {
            let status = if matched.len() > 1 {
                "ambiguous"
            } else if probe_errors.is_empty() {
                "unmatched"
            } else {
                "unavailable"
            };
            let mut errs = probe_errors;
            if matched.len() > 1 {
                errs.push(json!({
                    "component": "close_discovery",
                    "reason": "ambiguous_close_match",
                }));
            }
            let config_for_render = config.clone();
            let mut output = tokio::task::spawn_blocking(move || {
                render(&config_for_render, query, None, "not_selected")
            })
            .await
            .context("epoch render task panicked")??;
            output["close_discovery"] = json!({
                "status": status,
                "probed_close_epochs": probed,
                "matched_close_epochs": matched,
            });
            output["refresh_ok"] = json!(errs.is_empty());
            output["errors"] = json!(errs);
            if source.configured_origins() > 1 || source.alternate_used() {
                output["delivery"] = json!({
                    "alternate_used": source.alternate_used(),
                    "configured_origins": source.configured_origins(),
                });
            }
            drop(lease);
            return Ok(output);
        }
    };
    let (mut cache, cache_error) = match read_cache(config, close_epoch) {
        Ok(Some(cache)) => (cache, false),
        Ok(None) => (Cache::new(config, close_epoch), false),
        Err(_) => (Cache::new(config, close_epoch), true),
    };
    let mut errors = Vec::new();
    if cache_error {
        errors.push(json!({"component":"cache","reason":"prior_cache_unavailable"}));
    }
    for name in COMPONENTS {
        let component = cache.components.entry(name.into()).or_default();
        let attempt = if name == "settled"
            && let Some((ep, pre)) = prefetched_settled.take()
            && ep == close_epoch
        {
            pre
        } else if component
            .last_attempt
            .as_ref()
            .and_then(|a| a.retry_not_before)
            .is_some_and(|at| at > reports::now())
        {
            Err(reports::Failure {
                reason: "retry_after".into(),
                retry_not_before: component
                    .last_attempt
                    .as_ref()
                    .and_then(|a| a.retry_not_before),
            })
        } else {
            reports::fetch_compact(&source, name, close_epoch, &interest, deadline).await
        };
        apply(component, name, attempt, &mut errors);
    }
    if raw {
        let component = cache.components.entry("raw".into()).or_default();
        let attempt = if component
            .last_attempt
            .as_ref()
            .and_then(|a| a.retry_not_before)
            .is_some_and(|at| at > reports::now())
        {
            Err(reports::Failure {
                reason: "retry_after".into(),
                retry_not_before: component
                    .last_attempt
                    .as_ref()
                    .and_then(|a| a.retry_not_before),
            })
        } else {
            reports::fetch_raw(
                &source,
                close_epoch,
                &interest,
                Instant::now() + Duration::from_secs(60),
                &directory,
            )
            .await
        };
        apply(component, "raw", attempt, &mut errors);
    }
    // Bounded retention preserves positives, explicitly marks partial coverage, and never asserts absence.
    let mut bytes = serde_json::to_vec(&cache)?;
    while bytes.len() > CACHE_BYTES {
        let settled = cache
            .components
            .get_mut("settled")
            .and_then(|c| c.last_good.as_mut());
        if let Some(good) = settled
            && let Some(rows) = good["rows"].as_array_mut()
            && !rows.is_empty()
        {
            rows.truncate(rows.len() / 2);
            good["truncated"] = json!(true);
            good["coverage"] = json!("partial");
            good["retained"] = json!(good["rows"].as_array().map_or(0, Vec::len));
            bytes = serde_json::to_vec(&cache)?;
            continue;
        }
        errors.push(json!({"component":"cache","reason":"cache_byte_limit"}));
        break;
    }
    if bytes.len() <= CACHE_BYTES {
        let persisted =
            persist_cache_bytes(config, &directory, &initial_directory, close_epoch, bytes).await;
        if persisted.is_err() {
            errors.push(json!({"component":"cache","reason":"cache_write_failed"}));
        }
    }
    let config_for_render = config.clone();
    let mut output = tokio::task::spawn_blocking(move || {
        render(
            &config_for_render,
            query,
            Some(cache),
            "refreshed_in_memory",
        )
    })
    .await
    .context("epoch render task panicked")??;
    output["refresh_ok"] = json!(errors.is_empty());
    output["errors"] = json!(errors);
    if let Some(disc) = close_discovery_json {
        output["close_discovery"] = disc;
    }
    if source.configured_origins() > 1 || source.alternate_used() {
        output["delivery"] = json!({
            "alternate_used": source.alternate_used(),
            "configured_origins": source.configured_origins(),
        });
    }
    drop(lease);
    Ok(output)
}
fn apply(
    component: &mut Component,
    name: &str,
    result: Result<Value, reports::Failure>,
    errors: &mut Vec<Value>,
) {
    let current_now = reports::now();
    let prior_floor = component
        .last_attempt
        .as_ref()
        .and_then(|attempt| attempt.retry_not_before);
    let active_prior = prior_floor.filter(|at| *at > current_now);
    match result {
        Ok(good) if good["validation_complete"] == false => {
            errors.push(json!({"component":name,"reason":"incomplete_validation"}));
            component.last_attempt = Some(Attempt {
                at: current_now,
                outcome: "failed".into(),
                reason: Some("incomplete_validation".into()),
                retry_not_before: active_prior,
            });
            if component.last_good.is_none() {
                component.last_good = Some(good);
            }
        }
        Ok(good) => {
            component.last_attempt = Some(Attempt {
                at: current_now,
                outcome: "success".into(),
                reason: None,
                retry_not_before: active_prior,
            });
            component.last_good = Some(good);
        }
        Err(failure) => {
            let floor = match (prior_floor, failure.retry_not_before) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            errors.push(json!({"component":name,"reason":failure.reason,"retry_not_before":floor}));
            component.last_attempt = Some(Attempt {
                at: current_now,
                outcome: "failed".into(),
                reason: Some(failure.reason.code().to_owned()),
                retry_not_before: floor,
            });
        }
    }
}

#[cfg(test)]
#[path = "epoch_tests.rs"]
mod tests;
