use crate::capability::LaneId;
use crate::config::{Config, Mode};
use crate::endpoints::Endpoint;
use crate::fs_util::Sha256;
use crate::protocol::{
    Assignment, Challenge, EffectDeadline, HostedIdentityBody, HostedResponse, Outcome, Protocol,
    ReadDeadline, RequestMeta, Response, ResponseSource, classify_source, has_required_words,
    parse_challenge, response_evidence, transport_failure, valid_grade_reasoning,
};
use crate::solver::{SolverRequest, SolverResult};
use crate::store::{
    AccountAdmissionGuard, AccountLock, AdmissionCutoff, Control, DiscoverySource,
    HostedIdentityOutcome, Operation, ReadKey, Store, digest, not_before, now,
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot, watch};

use super::*;
#[path = "answerloop.rs"]
mod answerloop;
#[path = "challenge_batch.rs"]
mod challenge_batch;
#[path = "coordinator.rs"]
mod coordinator;
#[path = "driver.rs"]
mod driver;
#[path = "io.rs"]
mod io;
#[path = "model.rs"]
mod model;
#[path = "ports.rs"]
mod ports;
#[path = "scheduling.rs"]
mod scheduling;
pub(super) use answerloop::{AnswerLoopSlot, PendingLoopKey};
pub(super) use coordinator::ReadyEffect;
use coordinator::{EffectInFlight, IdentityPermit, IdentityRead};
pub(super) use driver::FreshTarget;
use driver::OncePlan;
pub(super) use io::{
    ChallengeClaim, ChallengeReadSlot, OrdinaryIdleHint, PhysicalChallengeOutcome, ReadFlight,
};
use io::{PhysicalChallengeFlight, Recovery};
pub(super) use model::{AnswerModelSlot, GradeModelSlot};

pub(super) fn is_transient_sqlite_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code: rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked,
                    ..
                },
                _
            ))
        )
    })
}

pub fn build_info() -> Value {
    json!({"commit":env!("AGMI_BUILD_COMMIT"),"source_dirty":env!("AGMI_BUILD_DIRTY"),
        "target":env!("AGMI_BUILD_TARGET"),"profile":env!("AGMI_BUILD_PROFILE"),
        "journal_schema":env!("AGMI_JOURNAL_SCHEMA"),"version":env!("CARGO_PKG_VERSION")})
}

pub fn recovery_inspect(config: &Config, operation: i64) -> Result<Value> {
    Store::read_only(config)?
        .context("journal not initialized")?
        .inspect_with_config(Some(config), operation)
}

pub fn recovery_adopt(
    config: &Config,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<()> {
    if let Some((_account, mut store)) =
        AccountLock::adopt_authority_with_guard(config, guard.as_deref_mut())?
    {
        let _gate = AccountAdmissionGuard::acquire(config)?;
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        store.recover()?;
    }
    Ok(())
}

pub fn recovery_authorize(
    config: &Config,
    epoch: u64,
    kind: LaneId,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    if config.participation(kind).mode != crate::config::ParticipationMode::Manual
        || config.mode(kind) != Mode::Active
    {
        bail!(
            "manual authorization requires manual participation mode and an allowed active capability"
        );
    }
    let (_account, _gate, mut store) = AccountLock::acquire_existing_matching_routing(config)?;
    store.authorize_with_guard(config, epoch, kind, guard)
}

pub fn recovery_ack(
    config: &Config,
    operation: i64,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let (_account, _gate, mut store) = AccountLock::acquire_existing_matching_routing(config)?;
    store.acknowledge_uncertain_operation_with_guard(operation, guard)
}

pub fn preselect_recovery_ack_bucket(
    config: &Config,
    bucket: crate::store::BulkAckBucket,
    lane: Option<LaneId>,
    older_than_seconds: Option<u64>,
) -> Result<crate::store::BulkAckPlan> {
    Store::preselect_ack_plan_for_config(config, bucket, lane, older_than_seconds)
}

pub fn apply_recovery_ack_batch(
    config: &Config,
    lane: Option<LaneId>,
    older_than_seconds: Option<u64>,
    plan: crate::store::BulkAckPlan,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let (_account, _gate, mut store) = AccountLock::acquire_existing_matching_routing(config)?;
    store.acknowledge_historical_batch_with_plan_guarded(
        config,
        lane,
        older_than_seconds,
        plan,
        guard,
    )
}

pub fn preview_recovery_ack_bucket(
    config: &Config,
    bucket: crate::store::BulkAckBucket,
    lane: Option<LaneId>,
    older_than_seconds: Option<u64>,
) -> Result<Value> {
    let existing = Store::read_only(config)?.context("journal not initialized")?;
    existing.preview_acknowledge_batch(config, bucket, lane, older_than_seconds)
}

pub fn recovery_triage_filtered(
    config: &Config,
    filter: crate::store::TriageFilter,
) -> Result<Value> {
    match Store::read_only(config)? {
        Some(store) => {
            let mut report = store.uncertainty_triage_filtered(config, filter)?;
            report["journal_initialized"] = json!(true);
            Ok(report)
        }
        None => Ok(json!({
            "journal_initialized": false,
            "status": "not_initialized",
            "checked_at": now(),
            "latest_observed_epoch": null,
            "total_unresolved": 0,
            "operational_disposition": crate::store::state::OperationalDisposition::default(),
            "replay_authorized": false,
            "filters": {
                "lane": filter.lane.map(|l| l.as_str()),
                "epoch": filter.epoch,
                "unacknowledged": filter.unacknowledged,
                "hide_retired": filter.hide_retired,
            },
            "buckets": {},
            "note": "Journal not initialized."
        })),
    }
}

pub async fn recovery_resolve(
    config_path: &Path,
    operation: i64,
    job_id: Option<&str>,
    txid: Option<&str>,
) -> Result<Value> {
    use crate::protocol::{RecoveryIdentifier, verify_recovery_identifier};
    let mut managed_control = crate::lifecycle::guard_managed_recovery_mutation(config_path)?;
    let config_guard = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load_metadata(config_path)?;
    let origin_policy = config.load_origin_policy(config_path)?;
    let check_op = |op: &crate::store::Operation| -> Result<()> {
        if !matches!(
            op.state.as_str(),
            "unknown" | "queued" | "included_pending" | "confirmed"
        ) {
            bail!("operation has no unresolved wallet effect");
        }
        if let Some(candidate) = job_id {
            verify_recovery_identifier(op.job_id.as_deref(), candidate, RecoveryIdentifier::Job)?;
        }
        if let Some(candidate) = txid {
            verify_recovery_identifier(
                op.txid.as_deref(),
                candidate,
                RecoveryIdentifier::Transaction,
            )?;
        }
        if op.job_id.is_none() && op.txid.is_none() {
            bail!(
                "recovery blocked: no authoritative request attribution; upstream terminal single-request binding is required"
            );
        }
        Ok(())
    };
    {
        let ro = Store::read_only(&config)?.context("journal not initialized")?;
        ro.routing_change_allowed(&config)?;
        let op_ro = ro.operation(operation)?.context("operation not found")?;
        check_op(&op_ro)?;
    }
    let protocol = Arc::new(
        Protocol::new_with_plan(&config, origin_policy.plan)
            .map_err(|_| anyhow::anyhow!("cannot initialize recovery protocol"))?,
    );
    let (_account, gate, mut store) =
        AccountLock::acquire_existing_with_precheck(&config, managed_control.as_mut(), |ro| {
            ro.routing_change_allowed(&config)?;
            let pre_op = ro.operation(operation)?.context("operation not found")?;
            check_op(&pre_op)
        })?;
    drop(config_guard);
    store.bind_routing(&config)?;
    store.publish_dispatch_witness()?;
    store.recover()?;
    drop(gate);
    let op = store.operation(operation)?.context("operation not found")?;
    let initial_state = op.state.clone();
    check_op(&op)?;
    let (_sender, stop) = watch::channel(false);
    let mut runtime =
        HostAccess::new(config_path.to_owned(), config, protocol, store, stop, false)?;
    runtime.start_identity(op.kind)?;
    while runtime.identity.is_some() {
        runtime.collect_identity()?;
        if runtime.identity.is_none() {
            break;
        }
        tokio::select! {
            _ = runtime.wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            _ = tokio::signal::ctrl_c() => {
                if let Some(mut read) = runtime.identity.take() {
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
                    runtime.abort_and_finalize_read(&mut read.flight, deadline).await
                        .context("recovery interrupted; failed to finalize identity read")?;
                }
                bail!("recovery interrupted");
            }
        }
    }
    if !runtime.permit_current()? {
        bail!("recovery identity unverified");
    }
    let mut seen = Vec::new();
    let mut usable_evidence = false;
    let mut response_received = false;
    for _ in 0..2 {
        let mut op = runtime
            .store
            .operation(operation)?
            .context("operation missing")?;
        if op.next_at > now() {
            break;
        }
        let Some(key) = Store::operation_read_key(&op) else {
            break;
        };
        if seen.contains(&key) {
            break;
        }
        let (endpoint, resource) = if let Some(txid) = op.txid.as_deref() {
            (Endpoint::Receipt, txid)
        } else if let Some(job) = op.job_id.as_deref() {
            (Endpoint::Job, job)
        } else {
            break;
        };
        let Some(mut flight) =
            runtime.launch_read(op.kind, key.clone(), endpoint, Some(resource), None)?
        else {
            break;
        };
        seen.push(key.clone());
        let result = loop {
            if let Some(result) = flight.take() {
                break result;
            }
            tokio::select! {
                _ = runtime.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                _ = tokio::signal::ctrl_c() => {
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
                    runtime.abort_and_finalize_read(&mut flight, deadline).await
                        .context("recovery interrupted; failed to finalize reconciliation read")?;
                    bail!("recovery interrupted");
                }
            }
        };
        let class_settlement = result
            .as_ref()
            .ok()
            .and_then(|hosted| hosted.class_settlement.clone());
        if let Some(response) = runtime.finish_read(&flight, result)? {
            response_received = true;
            let usable = runtime.recovery_response_with_activity(
                &mut op,
                &key,
                &response,
                flight.activity_kind,
                flight.activity_generation,
                None,
            )?;
            usable_evidence |= usable;
            if let Some(settlement) = class_settlement {
                settlement.record_validation(usable);
            }
        }
    }
    let op = runtime
        .store
        .operation(operation)?
        .context("operation missing")?;
    let resolved = !matches!(
        op.state.as_str(),
        "unknown" | "queued" | "included_pending" | "dispatching"
    ) && (initial_state != "confirmed" || op.state != "confirmed");
    let attempted = !seen.is_empty();
    let at = now();
    let restriction = if resolved {
        None
    } else {
        let inspection = runtime
            .store
            .operation_inspection(&runtime.config, &[op.id], at)?;
        let floors = &inspection
            .first()
            .context("operation missing")?
            .reconciliation["floors"];
        [
            ("operation", "operation_poll"),
            ("local", "local_backoff"),
            ("retained", "retained_floor"),
            ("service", "reconciliation_service"),
            ("server", "server_restriction"),
            ("source", "request_restriction"),
        ]
        .into_iter()
        .filter_map(|(key, reason)| Some((reason, floors[key].as_i64()?)))
        .filter(|&(_, deadline)| deadline > at)
        .max_by_key(|&(_, deadline)| deadline)
    };
    let evidence = if usable_evidence {
        "authenticated_bound_request"
    } else if response_received {
        "unusable_bound_response"
    } else {
        "retained_journal"
    };
    Ok(json!({
        "operation_id":op.id,"state":op.state,"resolved":resolved,
        "target_request_attempted":attempted,
        "skip_reason":(!attempted).then(|| restriction.map_or("read_not_admitted", |(reason, _)| reason)),
        "active_restriction":restriction.map(|(reason, _)| reason),
        "retry_at":restriction.map(|(_, deadline)| deadline),
        "network_requests_reset":false,"evidence":evidence,
        "finality":if usable_evidence { "node_reported_only" } else { "not_verified" }
    }))
}
pub(crate) fn status_evidence(config: &Config) -> Result<Value> {
    Ok(match Store::read_only(config)? {
        Some(store) => store.status(config)?,
        None => json!({"initialized":false,"paused":true,"generation":0,
            "configured_revision":config.optional_revision()?,"effective_runtime":null,
            "hosted_identity_verified":null,"pending":null,"operations":[],
            "hosted_identity":{"status":"unobserved","observed_at":null,
                "last_verified_at":null,"rejection":null,"legacy_failure":false},
            "capabilities":config.capabilities,"observations":{},"legacy_observation":null,
            "reads":[],"reads_truncated":false,"work":{},
            "participation":{"policy_source":"unavailable","unresolved_count":0,
                "risk_admissions":0,"lanes":null}}),
    })
}

pub fn status(config_path: &Path, config: &Config) -> Result<Value> {
    let mut status = crate::health::local_status(config_path, config, now())?;
    crate::health::enrich_status(&mut status, crate::health::Options::default(), now());
    Ok(status)
}

pub fn status_compact(config_path: &Path, config: &Config) -> Result<Value> {
    let mut status = crate::health::local_status_compact(config_path, config, now())?;
    crate::health::enrich_status(&mut status, crate::health::Options::default(), now());
    Ok(status)
}

pub fn reads(config: &Config) -> Result<Value> {
    match Store::read_only(config)? {
        Some(store) => store.reads_projection(),
        None => Ok(json!({"reads":[],"reads_truncated":false})),
    }
}

pub fn operations_list_query(
    config: &Config,
    filter: crate::store::OperationsFilter<'_>,
) -> Result<Value> {
    crate::store::validate_page(filter.before, filter.limit)?;
    match Store::read_only(config)? {
        Some(store) => store.operations_list_query(config, filter),
        None => Ok(json!({"operations":[],"next_before":null})),
    }
}

pub fn recovery_grants(config: &Config, before: Option<i64>, limit: usize) -> Result<Value> {
    crate::store::validate_page(before, limit)?;
    match Store::read_only(config)? {
        Some(store) => store.grants(before, limit),
        None => Ok(json!({"grants":[],"next_before":null})),
    }
}

pub fn recovery_revoke(
    config: &Config,
    grant_id: i64,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    if grant_id <= 0 {
        bail!("grant ID must be positive");
    }
    Store::read_only(config)?.context("journal not initialized")?;
    let (_account, _gate, mut store) = AccountLock::acquire_existing_nonmutating(config)?;
    store.revoke_grant_with_guard(grant_id, guard)
}
pub fn events(config: &Config, limit: usize) -> Result<Value> {
    match Store::read_only(config)? {
        Some(store) => store.events(limit),
        None => Ok(json!([])),
    }
}
pub fn pause(config: &Config) -> Result<()> {
    let gate = AccountAdmissionGuard::for_control(config)?;
    AccountLock::control_store(config, &gate)?.set_paused(true, &gate)
}

pub async fn test_lane_webhook(
    config_path: &Path,
    config: &Config,
    lane: LaneId,
    confirm: bool,
) -> Result<Value> {
    crate::solver::test_configured_webhook(config_path, config, lane, confirm).await
}

#[derive(Clone, Debug, Default)]
struct DrainProbeReport {
    journal_verified: bool,
    database_id: Option<String>,
    paused: bool,
    generation: i64,
    active_answerloops: u64,
    generating_ops: u64,
    dispatching_ops: u64,
    spool_active_requests: u64,
    spool_held_slots: u64,
    spool_corrupt_entries: u64,
    spools_checked: u64,
    indeterminate: bool,
}

impl DrainProbeReport {
    fn is_idle(&self) -> bool {
        self.journal_verified
            && !self.indeterminate
            && self.active_answerloops == 0
            && self.generating_ops == 0
            && self.dispatching_ops == 0
            && self.spool_active_requests == 0
            && self.spool_held_slots == 0
            && self.spool_corrupt_entries == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Phase3Decision {
    drained: bool,
    control_changed: bool,
    concurrent_resume: bool,
    paused: bool,
}

fn evaluate_phase3_probe(probe: &DrainProbeReport, paused_generation: i64) -> Phase3Decision {
    let observed_paused = probe.journal_verified && probe.paused;
    if probe.journal_verified && (!probe.paused || probe.generation != paused_generation) {
        return Phase3Decision {
            drained: false,
            control_changed: true,
            concurrent_resume: !probe.paused,
            paused: observed_paused,
        };
    }
    Phase3Decision {
        drained: probe.is_idle(),
        control_changed: false,
        concurrent_resume: false,
        paused: observed_paused,
    }
}

fn probe_drain_once(
    config: &Config,
    expected_db_id: &str,
    seen_spools: &mut std::collections::BTreeSet<PathBuf>,
) -> DrainProbeReport {
    let mut report = DrainProbeReport::default();
    let Ok(Some(store)) = Store::read_only(config) else {
        report.indeterminate = true;
        return report;
    };
    let Ok(snap) = store.drain_snapshot(config) else {
        report.indeterminate = true;
        return report;
    };
    if snap.database_id != expected_db_id {
        report.indeterminate = true;
        return report;
    }
    report.journal_verified = true;
    report.database_id = Some(snap.database_id);
    report.paused = snap.paused;
    report.generation = snap.generation;
    report.active_answerloops = snap.active_answerloops;
    report.generating_ops = snap.generating_ops;
    report.dispatching_ops = snap.dispatching_ops;
    seen_spools.extend(snap.spool_dirs);
    drop(store);

    #[cfg(unix)]
    {
        for dir in seen_spools.iter() {
            report.spools_checked += 1;
            let opened = {
                #[cfg(test)]
                {
                    crate::spool::SpoolDir::open_for_test(dir)
                }
                #[cfg(not(test))]
                {
                    crate::spool::SpoolDir::open(dir)
                }
            };
            match opened.and_then(|s| s.drain_probe()) {
                Ok(sp) => {
                    report.spool_active_requests = report
                        .spool_active_requests
                        .saturating_add(sp.active_requests as u64);
                    report.spool_held_slots =
                        report.spool_held_slots.saturating_add(sp.held_slots as u64);
                    report.spool_corrupt_entries = report
                        .spool_corrupt_entries
                        .saturating_add(sp.corrupt_entries as u64);
                    if sp.corrupt_entries > 0 {
                        report.indeterminate = true;
                    }
                }
                Err(_) => {
                    report.indeterminate = true;
                }
            }
        }
    }

    if !seen_spools.is_empty() {
        match Store::read_only(config)
            .ok()
            .flatten()
            .and_then(|s| s.drain_snapshot(config).ok())
        {
            Some(post) if post.database_id == expected_db_id => {
                report.paused = post.paused;
                report.generation = post.generation;
                report.active_answerloops = report.active_answerloops.max(post.active_answerloops);
                report.generating_ops = report.generating_ops.max(post.generating_ops);
                report.dispatching_ops = report.dispatching_ops.max(post.dispatching_ops);
                let prev_spools = seen_spools.len();
                seen_spools.extend(post.spool_dirs);
                if seen_spools.len() > prev_spools {
                    report.indeterminate = true;
                }
            }
            _ => {
                report.journal_verified = false;
                report.indeterminate = true;
            }
        }
    }
    report
}

fn probe_phase1_fenced(
    config: &Config,
    expected_db_id: &str,
    seen_spools: &mut std::collections::BTreeSet<PathBuf>,
) -> (DrainProbeReport, bool) {
    let answer_gate = match crate::store::LaneAdmissionGuard::try_acquire_with_timeout(
        config,
        LaneId::Answer,
        std::time::Duration::from_millis(250),
    ) {
        Ok(gate) => Some(gate),
        Err(err)
            if err.chain().any(|cause| {
                matches!(
                    cause.downcast_ref::<crate::store::LaneControlError>(),
                    Some(crate::store::LaneControlError::Busy)
                )
            }) =>
        {
            return (DrainProbeReport::default(), true);
        }
        Err(_) => None,
    };
    let report = probe_drain_once(config, expected_db_id, seen_spools);
    drop(answer_gate);
    (report, false)
}

pub async fn pause_with_drain(config_path: &Path, drain_seconds: u64) -> Result<Value> {
    let initial_config = Config::load_metadata(config_path)?;
    let store = match Store::read_only(&initial_config)? {
        Some(store) => store,
        None => {
            {
                let mut managed = crate::lifecycle::guard_managed_mutation(config_path)?;
                let _cfg_lock = crate::admin::lock_config_directory(config_path)?;
                let fresh_config = Config::load_metadata(config_path)?;
                crate::store::set_paused_with_guard(&fresh_config, true, managed.as_mut())?;
            }
            Store::read_only(&initial_config)?
                .context("journal missing immediately after initialization")?
        }
    };
    let initial_snap = store.drain_snapshot(&initial_config)?;
    let expected_db_id = initial_snap.database_id.clone();
    let mut seen_spools: std::collections::BTreeSet<PathBuf> =
        initial_snap.spool_dirs.into_iter().collect();
    drop(store);

    let fence = crate::lifecycle::acquire_update_drain_fence(&initial_config.state_dir)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(drain_seconds);

    loop {
        let (probe, answer_busy) =
            probe_phase1_fenced(&initial_config, &expected_db_id, &mut seen_spools);
        if (!answer_busy && probe.is_idle()) || tokio::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(std::time::Duration::from_millis(250))).await;
    }

    let paused_generation = {
        let mut managed = crate::lifecycle::guard_managed_mutation(config_path)?;
        let _cfg_lock = crate::admin::lock_config_directory(config_path)?;
        let fresh_config = Config::load_metadata(config_path)?;
        crate::store::set_paused_with_guard(&fresh_config, true, managed.as_mut())?;
        let post = Store::read_only(&fresh_config)?
            .context("bound journal missing immediately after pause")?;
        let post_snap = post.drain_snapshot(&fresh_config)?;
        anyhow::ensure!(
            post_snap.database_id == expected_db_id && post_snap.paused,
            "pause state could not be verified after commit"
        );
        seen_spools.extend(post_snap.spool_dirs);
        post_snap.generation
    };
    drop(fence);

    let verify_config = Config::load_metadata(config_path)?;
    let mut final_probe;
    let mut decision;
    loop {
        final_probe = probe_drain_once(&verify_config, &expected_db_id, &mut seen_spools);
        decision = evaluate_phase3_probe(&final_probe, paused_generation);
        if decision.control_changed || decision.drained || tokio::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(std::time::Duration::from_millis(250))).await;
    }

    let timed_out =
        !decision.drained && !decision.control_changed && tokio::time::Instant::now() >= deadline;
    Ok(json!({
        "paused": decision.paused,
        "drained": decision.drained,
        "drain_seconds": drain_seconds,
        "timed_out": timed_out,
        "indeterminate": final_probe.indeterminate,
        "control_changed": decision.control_changed,
        "concurrent_resume": decision.concurrent_resume,
        "active_answerloops": final_probe.active_answerloops,
        "generating_ops": final_probe.generating_ops,
        "dispatching_ops": final_probe.dispatching_ops,
        "spool_active_requests": final_probe.spool_active_requests,
        "spool_held_slots": final_probe.spool_held_slots,
        "spool_corrupt_entries": final_probe.spool_corrupt_entries,
        "spools_checked": final_probe.spools_checked,
        "intent": "pause",
        "controller_started": false,
        "server_auto_mining": "not_controlled",
    }))
}
pub fn resume(config: &Config) -> Result<()> {
    config.validate()?;
    if config.network.address.is_empty() || config.network.credential_file.as_os_str().is_empty() {
        bail!("resume requires a configured account and credential file");
    }
    let gate = AccountAdmissionGuard::for_control(config)?;
    AccountLock::control_store(config, &gate)?.set_paused(false, &gate)
}

/// Wait for an already-paused journal to finish draining in-flight work without bumping
/// `control.generation` a second time (used on interrupted `profile switch` draining retry).
pub(crate) async fn wait_paused_drain(config_path: &Path, drain_seconds: u64) -> Result<Value> {
    let config = Config::load_metadata(config_path)?;
    let Some(store) = Store::read_only(&config)? else {
        return Ok(json!({"paused": true, "drained": true}));
    };
    let snap = store.drain_snapshot(&config)?;
    anyhow::ensure!(
        snap.paused,
        "source profile is no longer paused during drain recovery"
    );
    let expected_db_id = snap.database_id;
    let paused_generation = snap.generation;
    let mut seen_spools: std::collections::BTreeSet<std::path::PathBuf> =
        snap.spool_dirs.into_iter().collect();
    drop(store);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(drain_seconds);
    let mut final_probe;
    let mut decision;
    loop {
        final_probe = probe_drain_once(&config, &expected_db_id, &mut seen_spools);
        decision = evaluate_phase3_probe(&final_probe, paused_generation);
        if decision.control_changed || decision.drained || tokio::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(std::time::Duration::from_millis(250))).await;
    }
    Ok(json!({
        "paused": decision.paused,
        "drained": decision.drained,
        "control_changed": decision.control_changed,
    }))
}

pub(crate) fn init_control_store(config: &Config) -> Result<(String, i64, bool)> {
    config.validate()?;
    if config.network.address.is_empty() || config.network.credential_file.as_os_str().is_empty() {
        bail!("initializing profile control requires a configured account and credential file");
    }
    let gate = AccountAdmissionGuard::for_control(config)?;
    let store = AccountLock::control_store(config, &gate)?;
    let (db_id, _) = store.database_identity()?;
    let ctl = store.control()?;
    Ok((db_id, ctl.generation, ctl.paused))
}

pub(crate) fn restore_update_pause(
    config: &Config,
    database_id: &str,
    expected_generation: i64,
    expected_paused: bool,
    desired_paused: bool,
) -> Result<Value> {
    if !desired_paused {
        config.validate()?;
        if config.network.address.is_empty()
            || config.network.credential_file.as_os_str().is_empty()
        {
            bail!("resume requires a configured account and credential file");
        }
    }
    let gate = AccountAdmissionGuard::acquire(config)?;
    AccountLock::control_store(config, &gate)?.restore_update_pause(
        database_id,
        expected_generation,
        expected_paused,
        desired_paused,
        &gate,
    )
}

pub fn recover_model(
    config: &Config,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<usize> {
    let (_account, _gate, mut store) = AccountLock::acquire_existing_nonmutating(config)?;
    store.routing_change_allowed(config)?;
    if let Some(g) = guard.as_mut() {
        g.cancel_before_effect()?;
    }
    store.bind_routing(config)?;
    store.publish_dispatch_witness()?;
    store
        .recover()
        .context("failed to recover interrupted work before model abandonment")?;
    store.abandon_models()
}

fn same_identity(a: &Config, b: &Config) -> bool {
    a.network.base_url == b.network.base_url
        && a.network.api == b.network.api
        && a.network.chain == b.network.chain
        && a.network.address == b.network.address
        && a.network.credential_file == b.network.credential_file
        && a.state_dir == b.state_dir
}
fn stagger(config: &Config, bound: u64, phase: &str) -> u64 {
    if bound == 0 {
        return 0;
    }
    let mut hash = Sha256::new();
    for part in [
        config.network.chain.as_bytes(),
        config.network.address.as_bytes(),
        phase.as_bytes(),
    ] {
        hash.update(part);
        hash.update(b"\0");
    }
    let bytes = hash.finalize();
    let value = u64::from_be_bytes(bytes[..8].try_into().expect("SHA-256 prefix"));
    if bound == u64::MAX {
        value
    } else {
        value % (bound + 1)
    }
}

fn queued_poll_interval(initial: u64, cap: u64, mut elapsed: u64) -> u64 {
    let mut interval = initial;
    while interval < cap && elapsed >= interval {
        elapsed -= interval;
        interval = interval.saturating_mul(2).min(cap);
    }
    interval
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct RuntimeStateKey {
    pub(super) revision: String,
    pub(super) reload_blocked: bool,
    pub(super) once: bool,
    pub(super) account_generation: i64,
    pub(super) authority_epoch: u64,
    pub(super) origin_policy_revision: String,
    pub(super) origin_delivery_generation: u64,
    pub(super) traffic_generation: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct AdmissionObservationKey {
    pub(super) stamp: crate::store::AdmissionStampSnapshot,
    pub(super) state: &'static str,
    pub(super) reasons: Vec<&'static str>,
    pub(super) valid_until: Option<i64>,
}

#[derive(Default)]
pub(super) struct TrafficDigestTracker {
    stamp: Option<(u64, u64, u64, i64, [i64; LaneId::COUNT])>,
    last_now: Option<i64>,
    identity: Option<HostedIdentityOutcome>,
    challenge: [Option<[u8; 32]>; LaneId::COUNT],
    inventory: [std::collections::BTreeMap<u64, [u8; 32]>; 2],
    hydration: std::collections::BTreeMap<String, [u8; 32]>,
    operations: std::collections::BTreeMap<(i64, i64, u8), [u8; 32]>,
}

impl TrafficDigestTracker {
    const MAX_INVENTORY_PAGES: usize = 64;
    const MAX_HYDRATION_ENTRIES: usize = 64;
    const MAX_OPERATION_ENTRIES: usize = 256;

    pub(super) fn clear(&mut self) {
        self.identity = None;
        self.challenge = [None; LaneId::COUNT];
        for pages in &mut self.inventory {
            pages.clear();
        }
        self.hydration.clear();
        self.operations.clear();
    }

    pub(super) fn sync(&mut self, stamp: (u64, u64, u64, i64, [i64; LaneId::COUNT]), now_s: i64) {
        if self.stamp != Some(stamp) || self.last_now.is_some_and(|prev| now_s < prev) {
            self.clear();
            self.stamp = Some(stamp);
        }
        self.last_now = Some(now_s);
    }

    pub(super) fn observe_identity(&mut self, outcome: HostedIdentityOutcome) -> bool {
        let changed = self.identity != Some(outcome);
        self.identity = Some(outcome);
        changed
    }

    pub(super) fn observe_challenge(&mut self, lane: LaneId, digest: [u8; 32]) -> bool {
        let idx = crate::runtime::registry::lane_index(lane);
        let changed = self.challenge[idx] != Some(digest);
        self.challenge[idx] = Some(digest);
        changed
    }

    fn observe_inventory(&mut self, targeted: bool, offset: u64, digest: [u8; 32]) -> bool {
        let pages = &mut self.inventory[usize::from(targeted)];
        // Keep the head of a sweep stable. Pages outside the comparison budget
        // are usable, but carry no evidence of a change on repeated traversals.
        if pages.len() == Self::MAX_INVENTORY_PAGES
            && pages
                .last_key_value()
                .is_some_and(|(&last, _)| offset > last)
        {
            return false;
        }
        let changed = pages.insert(offset, digest) != Some(digest);
        if pages.len() > Self::MAX_INVENTORY_PAGES {
            pages.pop_last();
        }
        changed
    }

    pub(super) fn observe_hydration(&mut self, id: &str, digest: [u8; 32]) -> bool {
        let changed = self.hydration.get(id) != Some(&digest);
        if !self.hydration.contains_key(id) && self.hydration.len() >= Self::MAX_HYDRATION_ENTRIES {
            self.hydration.pop_first();
        }
        self.hydration.insert(id.to_owned(), digest);
        changed
    }

    pub(super) fn observe_operation(
        &mut self,
        op_id: i64,
        binding_revision: i64,
        phase: u8,
        digest: [u8; 32],
    ) -> bool {
        self.operations
            .retain(|&(id, rev, _), _| id != op_id || rev == binding_revision);
        let key = (op_id, binding_revision, phase);
        let changed = self.operations.get(&key) != Some(&digest);
        if !self.operations.contains_key(&key)
            && self.operations.len() >= Self::MAX_OPERATION_ENTRIES
        {
            self.operations.pop_first();
        }
        self.operations.insert(key, digest);
        changed
    }
}

pub(super) struct HostContext {
    config_path: PathBuf,
    config: Config,
    protocol: Arc<Protocol>,
    store: Store,
    stop: watch::Receiver<bool>,
    controller: bool,
    reload_blocked: bool,
    authority: String,
    authority_instance: String,
    authority_epoch: u64,
    origin_policy_revision: String,
    origin_membership_fingerprint: String,
    origin_digest_generation: u64,
    credential_digest: Option<String>,
    sequence: u64,
    wake: Arc<Notify>,
    recovery: Vec<Recovery>,
    reconciliation_pass: crate::store::ReconciliationPass,
    identity: Option<IdentityRead>,
    permit: Option<IdentityPermit>,
    challenge_auth_denied: bool,
    effect: Option<EffectInFlight>,
    once: Option<OncePlan>,
    identity_nonblocking: bool,
    answerloop_prune_needed: bool,
    last_table_prune_at: Option<Instant>,
    last_runtime_state: Option<(RuntimeStateKey, Instant)>,
    last_delivery_telemetry_revision: Option<u64>,
    last_window_telemetry_revision: Option<(u64, i64, bool, &'static str)>,
    last_activity_telemetry_revision: Option<(u64, i64, bool)>,
    traffic: Arc<crate::net::traffic::TrafficCounter>,
    traffic_digests: TrafficDigestTracker,
    planner: crate::runtime::read_planner::ReadPlanner,
    pub(in crate::runtime) historical_receipts: crate::store::HistoricalReceiptWitnessRing,
    last_admission_observations: [Option<(AdmissionObservationKey, Instant)>; LaneId::COUNT],
    fresh_pace: [Option<(i64, FreshTarget, Instant)>; LaneId::COUNT],
    last_wait: [Option<(i64, &'static str)>; LaneId::COUNT],
    spool_busy_streak: [u32; LaneId::COUNT],
    ordinary_base_deadline: [Option<i64>; LaneId::COUNT],
    last_discovery_failure: [Option<LastDiscoveryFailure>; LaneId::COUNT],
    pub(in crate::runtime) staged_challenges: Vec<StagedChallenge>,
    physical_challenges: Vec<PhysicalChallengeFlight>,
    next_physical_challenge_id: u64,
    pub(in crate::runtime) scheduled_idle: [Option<ScheduledIdleGrant>; LaneId::COUNT],
    pub(in crate::runtime) accepted_challenge_epoch: Option<u64>,
    pub(in crate::runtime) pending_wakes: Vec<PendingWake>,
    pub(in crate::runtime) causal_recheck: [Option<PendingWake>; 2],
    pub(in crate::runtime) last_causal_accel_at: [Option<i64>; 2],
    pub(in crate::runtime) suppressed_challenge_wake_epoch: Option<(u64, i64)>,
    pub(in crate::runtime) last_read_schedule_json: Option<String>,
    pub(in crate::runtime) causal_seq: u64,
    pub(in crate::runtime) deferred_active: u16,
    pub(in crate::runtime) defer_reads: Option<u8>,
    pub(in crate::runtime) deferred_identity_lanes: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct ScheduledIdleGrant {
    pub wake_at: i64,
    pub ordinary_at: i64,
    pub evidence_until: i64,
    pub source_observed_at: i64,
    pub source_sequence: Option<u64>,
    pub source_epoch: Option<u64>,
    pub source_fingerprint: Option<String>,
    pub authority_epoch: u64,
    pub control_generation: i64,
    pub lane_control_revision: i64,
    pub lane_revision: String,
    pub origin_digest_generation: u64,
    pub paired: bool,
    pub participation_limit_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) enum WakeDestination {
    Judge = 0,
    Challenge = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) enum WakeReason {
    NewSourceVersion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct PendingWake {
    pub destination: WakeDestination,
    pub reason: WakeReason,
    pub source_version: u64,
    pub causal_order: u64,
    pub authority_epoch: u64,
    pub control_generation: i64,
    pub origin_digest_generation: u64,
    pub dest_lane_revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct LastDiscoveryFailure {
    pub failed_at: i64,
    pub failures: u32,
    pub shared_retry_phase: bool,
}

pub(in crate::runtime) enum StagedChallengeKind {
    Ordinary,
    AnswerPending(super::answer::PendingTarget),
    AnswerPrepared(Box<Operation>),
    MinePrepared(Box<Operation>),
}

pub(in crate::runtime) struct StagedChallenge {
    pub lane: LaneId,
    pub kind: StagedChallengeKind,
}

impl HostContext {
    pub(in crate::runtime) fn traffic_generation(&self) -> u64 {
        self.traffic.generation()
    }

    pub(in crate::runtime) fn next_causal_seq(&mut self) -> u64 {
        self.causal_seq = self.causal_seq.saturating_add(1);
        self.causal_seq
    }

    pub(in crate::runtime) fn record_deferred_transition(
        &mut self,
        kind: crate::protocol::ActivityKind,
    ) {
        let bit = 1u16 << (kind as usize);
        if (self.deferred_active & bit) == 0 {
            self.deferred_active |= bit;
            self.record_activity(kind, crate::net::traffic::Counter::Deferred, 1);
        }
    }

    pub(in crate::runtime) fn clear_deferred_transition(
        &mut self,
        kind: crate::protocol::ActivityKind,
    ) {
        self.deferred_active &= !(1u16 << (kind as usize));
    }

    pub(in crate::runtime) fn reset_traffic(&mut self) {
        self.traffic.reset(now());
        self.traffic_digests.clear();
        self.planner.reset_for_generation();
        self.historical_receipts.clear();
        self.last_discovery_failure = [None; LaneId::COUNT];
        self.deferred_active = 0;
        self.clear_runtime_schedule_overlays();
        self.last_activity_telemetry_revision = None;
    }

    pub(in crate::runtime) fn flight_activity(
        &self,
        kind: crate::protocol::ActivityKind,
    ) -> Option<crate::net::traffic::FlightActivity> {
        self.controller.then(|| {
            crate::net::traffic::FlightActivity::new(
                Arc::clone(&self.traffic),
                self.traffic.generation(),
                kind as usize,
            )
        })
    }

    pub(in crate::runtime) fn record_activity(
        &self,
        kind: crate::protocol::ActivityKind,
        counter: crate::net::traffic::Counter,
        delta: u64,
    ) {
        self.record_activity_for_gen(self.traffic.generation(), kind, counter, delta);
    }

    pub(in crate::runtime) fn record_activity_for_gen(
        &self,
        generation: u64,
        kind: crate::protocol::ActivityKind,
        counter: crate::net::traffic::Counter,
        delta: u64,
    ) {
        if self.controller && delta > 0 {
            self.traffic
                .record(generation, kind as usize, counter, delta);
        }
    }

    pub(in crate::runtime) fn request_activity_snapshot(
        &self,
    ) -> Option<crate::net::traffic::RequestActivitySnapshot> {
        let now_unix = now();
        let bg_in_flight = u8::try_from(
            self.recovery
                .iter()
                .map(|r| r.reads.len())
                .sum::<usize>()
                .min(usize::from(crate::net::traffic::MAX_BACKGROUND_LIMIT)),
        )
        .unwrap_or(0);
        let pressure = self.protocol.pressure_view(now_unix, bg_in_flight);
        self.traffic.snapshot(
            now_unix,
            crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
            &crate::protocol::ACTIVITY_KIND_NAMES,
            pressure,
        )
    }

    fn sync_traffic_digests(&mut self) -> Result<()> {
        let account_gen = self.store.control()?.generation;
        let mut lane_revs = [0i64; LaneId::COUNT];
        for (idx, lane) in LaneId::ALL.into_iter().enumerate() {
            lane_revs[idx] = self.store.lane_control(lane)?.control_revision;
        }
        let stamp = (
            self.authority_epoch,
            self.traffic.generation(),
            self.origin_digest_generation,
            account_gen,
            lane_revs,
        );
        self.traffic_digests.sync(stamp, now());
        Ok(())
    }

    fn finish_usable_activity(
        &mut self,
        generation: u64,
        kind: crate::protocol::ActivityKind,
        observe: impl FnOnce(&mut TrafficDigestTracker) -> bool,
    ) {
        let changed = if self.sync_traffic_digests().is_ok() {
            observe(&mut self.traffic_digests)
        } else {
            self.traffic_digests = TrafficDigestTracker::default();
            true
        };
        self.record_activity_for_gen(generation, kind, crate::net::traffic::Counter::Usable, 1);
        if changed {
            self.record_activity_for_gen(
                generation,
                kind,
                crate::net::traffic::Counter::Changed,
                1,
            );
        }
    }

    pub(in crate::runtime) fn record_identity_activity(
        &mut self,
        generation: u64,
        outcome: HostedIdentityOutcome,
    ) {
        if !self.controller || generation != self.traffic.generation() {
            return;
        }
        if matches!(
            outcome,
            HostedIdentityOutcome::Verified | HostedIdentityOutcome::IdentityMismatch
        ) {
            self.finish_usable_activity(generation, crate::protocol::ActivityKind::Identity, |d| {
                d.observe_identity(outcome)
            });
        }
    }

    pub(in crate::runtime) fn record_challenge_activity(
        &mut self,
        generation: u64,
        kind: crate::protocol::ActivityKind,
        lane: LaneId,
        challenge: &Challenge,
    ) {
        if !self.controller || generation != self.traffic.generation() {
            return;
        }
        let mut h = Sha256::new();
        h.update(challenge.epoch.to_le_bytes());
        h.update([u8::from(challenge.answered)]);
        h.update((challenge.fingerprint.len() as u64).to_le_bytes());
        h.update(challenge.fingerprint.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        self.finish_usable_activity(generation, kind, |d| d.observe_challenge(lane, digest));
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn record_inventory_activity(
        &mut self,
        generation: u64,
        kind: crate::protocol::ActivityKind,
        targeted: bool,
        offset: u64,
        has_more: Option<bool>,
        page_complete: bool,
        ids: &[String],
        rows_json: &Value,
    ) {
        if !self.controller || generation != self.traffic.generation() {
            return;
        }
        let mut h = Sha256::new();
        h.update([match has_more {
            None => 0u8,
            Some(false) => 1u8,
            Some(true) => 2u8,
        }]);
        h.update([u8::from(page_complete)]);
        for id in ids {
            h.update((id.len() as u64).to_le_bytes());
            h.update(id.as_bytes());
        }
        hash_json_into(&mut h, rows_json);
        let digest: [u8; 32] = h.finalize().into();
        self.finish_usable_activity(generation, kind, |d| {
            d.observe_inventory(targeted, offset, digest)
        });
    }

    pub(in crate::runtime) fn record_hydration_activity(
        &mut self,
        generation: u64,
        assignment_id: &str,
        body: &Value,
    ) {
        if !self.controller || generation != self.traffic.generation() {
            return;
        }
        let mut h = Sha256::new();
        h.update((assignment_id.len() as u64).to_le_bytes());
        h.update(assignment_id.as_bytes());
        hash_json_into(&mut h, body);
        let digest: [u8; 32] = h.finalize().into();
        self.finish_usable_activity(generation, crate::protocol::ActivityKind::Hydration, |d| {
            d.observe_hydration(assignment_id, digest)
        });
    }

    pub(in crate::runtime) fn record_operation_activity(
        &mut self,
        generation: u64,
        kind: crate::protocol::ActivityKind,
        op_id: i64,
        binding_revision: i64,
        state_changed: bool,
        body: &Value,
    ) {
        if !self.controller || generation != self.traffic.generation() {
            return;
        }
        let phase = match kind {
            crate::protocol::ActivityKind::JobCurrent
            | crate::protocol::ActivityKind::JobHistorical => 0u8,
            _ => 1u8,
        };
        let mut h = Sha256::new();
        h.update(op_id.to_le_bytes());
        h.update(binding_revision.to_le_bytes());
        h.update([phase]);
        hash_json_into(&mut h, body);
        let digest: [u8; 32] = h.finalize().into();
        self.finish_usable_activity(generation, kind, |d| {
            d.observe_operation(op_id, binding_revision, phase, digest) || state_changed
        });
    }
}

struct Sha256Writer<'a> {
    hasher: &'a mut Sha256,
    written: u64,
}
impl std::io::Write for Sha256Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn hash_json_into(hasher: &mut Sha256, value: &Value) {
    let mut writer = Sha256Writer { hasher, written: 0 };
    let _ = serde_json::to_writer(&mut writer, value);
    let len = writer.written;
    hasher.update(len.to_le_bytes());
}

pub(super) struct HostAccess {
    pub(super) ctx: HostContext,
    pub(super) lanes: NativeLanes,
    pub(super) ready_pending: bool,
}

impl std::ops::Deref for HostAccess {
    type Target = HostContext;
    fn deref(&self) -> &Self::Target {
        &self.ctx
    }
}

impl std::ops::DerefMut for HostAccess {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ctx
    }
}

fn authority_fingerprint(config: &Config, protocol: &Protocol) -> Result<String> {
    let origin = reqwest::Url::parse(&config.network.base_url)?
        .origin()
        .ascii_serialization();
    let mut trusted = config
        .network
        .trusted_origins
        .iter()
        .map(|origin| reqwest::Url::parse(origin).map(|url| url.origin().ascii_serialization()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    trusted.sort_unstable();
    trusted.dedup();
    let origin_membership_fingerprint = protocol.origin_plan().membership_fingerprint();
    Ok(digest(serde_json::to_vec(
        &json!({"origin":origin,"chain":config.network.chain,
        "address":config.network.address,"state":std::fs::canonicalize(&config.state_dir)?,
        "credential_reference":config.network.credential_file,"credential_instance":protocol.credential_instance(),
        "api":config.network.api,"trusted_origins":trusted,
        "origin_membership_fingerprint":origin_membership_fingerprint,"identity":config.identity}),
    )?))
}

fn identity_read_failure(failure: crate::protocol::ReadFailure) -> HostedIdentityOutcome {
    use crate::protocol::ReadFailure;
    match failure {
        ReadFailure::Timeout
        | ReadFailure::Connect
        | ReadFailure::Request
        | ReadFailure::BodyInterrupted => HostedIdentityOutcome::Unavailable,
        ReadFailure::ResponseTooLarge
        | ReadFailure::UnsupportedContentEncoding
        | ReadFailure::InvalidJson
        | ReadFailure::CredentialEchoRedacted
        | ReadFailure::BoundJobExpiryConflict => HostedIdentityOutcome::InvalidResponse,
    }
}

fn classify_hosted_identity(config: &Config, response: &Response) -> HostedIdentityOutcome {
    if matches!(response.status, 401 | 403) {
        return HostedIdentityOutcome::AuthenticationFailed;
    }
    if matches!(response.status, 408 | 429) || (500..600).contains(&response.status) {
        return HostedIdentityOutcome::Unavailable;
    }
    if let Some(failure) = response.read_failure {
        return identity_read_failure(failure);
    }
    if !(200..300).contains(&response.status) {
        return HostedIdentityOutcome::InvalidResponse;
    }
    match response.hosted_identity_body(Some(&config.network.address), &config.network.chain) {
        HostedIdentityBody::Verified(_) => HostedIdentityOutcome::Verified,
        HostedIdentityBody::Invalid => HostedIdentityOutcome::InvalidResponse,
        HostedIdentityBody::Mismatch => HostedIdentityOutcome::IdentityMismatch,
    }
}
pub fn disable_core_dumps() {
    crate::os::process::disable_core_dumps();
}

pub async fn run(config_path: &Path, once: bool) -> Result<()> {
    run_with_managed_target(config_path, once, None).await
}

pub async fn run_with_managed_target(
    config_path: &Path,
    once: bool,
    managed_target: Option<&crate::profile::ManagedTarget>,
) -> Result<()> {
    if let Some(target) = managed_target {
        // Run the updater restoration fence FIRST so authorized restoration
        // is distinguished from a conflicting update before checking profile startup.
        crate::lifecycle::guard_managed_run_for_target(target)?;
        crate::profile::guard_managed_active_startup_in_home(&target.home, target, false)?;
    } else {
        crate::lifecycle::guard_managed_run(config_path)?;
    }
    let config_guard = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load(config_path)?;
    config.validate()?;
    let origin_policy = config.load_origin_policy(config_path)?;
    let protocol = Arc::new(
        Protocol::new_with_plan(&config, origin_policy.plan).map_err(|_| {
            anyhow::anyhow!(
                "cannot initialize protocol client; check local identity and credential permissions"
            )
        })?,
    );
    if let Some(target) = managed_target {
        // Re-verify selection generation and fences immediately BEFORE acquiring writer
        // authority so stale startups never initialize a journal or `.binding`.
        crate::profile::verify_managed_target_unchanged(target)?;
        crate::lifecycle::guard_managed_run_for_target(target)?;
        crate::profile::guard_managed_active_startup_in_home(&target.home, target, false)?;
    }
    let (_account, mut store) = AccountLock::acquire(&config)?;
    if let Some(target) = managed_target {
        // Re-verify again AFTER acquiring writer authority and BEFORE any journal recovery
        // or runtime_state write.
        crate::profile::verify_managed_target_unchanged(target)?;
        crate::lifecycle::guard_managed_run_for_target(target)?;
        crate::profile::guard_managed_active_startup_in_home(&target.home, target, false)?;
    }
    drop(config_guard);
    {
        let _gate = AccountAdmissionGuard::acquire(&config)?;
        store.recover()?;
        if config.effective_answer_loop().is_none() {
            store.retire_answerloop_runs(&config, "answerloop_disabled")?;
        }
        store.runtime_state_for_instance(
            &config,
            false,
            once,
            None,
            Some(&protocol.delivery_snapshot()),
        )?;
    }
    let (stop_tx, stop) = watch::channel(false);
    let mut runtime = HostAccess::new(config_path.to_owned(), config, protocol, store, stop, true)?;
    runtime.ready_pending = true;
    let signal_stop = stop_tx.clone();
    let signal = tokio::spawn(async move {
        #[cfg(unix)]
        {
            if let Ok(mut terminate) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        crate::os::process::sd_notify("STOPPING=1");
        let _ = signal_stop.send(true);
    });
    let advisory = if !once && crate::update::advisory::background_policy()["enabled"] == true {
        Some(tokio::spawn(crate::update::advisory::run(
            config_path.to_owned(),
            runtime.stop.clone(),
        )))
    } else {
        None
    };
    let result = runtime.run_loop(once).await;
    crate::os::process::sd_notify("STOPPING=1");
    let _ = stop_tx.send(true);
    if let Some(task) = advisory {
        crate::update::advisory::finish_background(task).await;
    }
    signal.abort();
    result
}
#[cfg(test)]
use crate::runtime::judge::assignment_matches;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelRole {
    Answer,
    Judge,
}

fn model_payload(role: ModelRole, request: &SolverRequest, result: &SolverResult) -> Result<Value> {
    match role {
        ModelRole::Answer => {
            let answer = result.answer.as_deref().context("missing model answer")?;
            let length = answer.encode_utf16().count();
            if length < request.min_chars || length > request.max_chars || answer.trim().is_empty()
            {
                bail!("answer outside challenge bounds");
            }
            if !has_required_words(answer, &request.words) {
                bail!("missing challenge word");
            }
            Ok(json!({"answer":answer}))
        }
        ModelRole::Judge => {
            let score = result.score.context("missing judgment score")?;
            let reasoning = result
                .reasoning
                .as_deref()
                .context("missing judgment reasoning")?;
            if score > 3 || !valid_grade_reasoning(reasoning) {
                bail!("invalid judgment");
            }
            Ok(
                json!({"assignment":request.assignment.as_deref().context("missing assignment")?,"score":score,"reasoning":reasoning}),
            )
        }
    }
}

#[cfg(test)]
fn payload(request: &SolverRequest, result: &SolverResult) -> Result<Value> {
    match request.kind {
        LaneId::Answer => model_payload(ModelRole::Answer, request, result),
        LaneId::Judge => model_payload(ModelRole::Judge, request, result),
        LaneId::Mine => bail!("mining has no model payload"),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Receipt {
    Final,
    Included,
    Rejected,
    Unresolved,
}

fn receipt_facts(
    kind: LaneId,
    response: &Response,
    txid: &str,
    address: &str,
    bound_current: bool,
) -> (crate::decision::outcome::ResultFacts, Receipt) {
    use crate::decision::outcome::Decision;
    let facts =
        crate::protocol::project_receipt_facts(kind, response, txid, address, bound_current);
    let result = crate::decision::outcome::decide(&facts);
    let receipt = match result.decision {
        Decision::ReceiptFinal => Receipt::Final,
        Decision::ReceiptOpen => Receipt::Included,
        Decision::ReceiptRejected => Receipt::Rejected,
        _ => Receipt::Unresolved,
    };
    (result, receipt)
}

#[cfg(test)]
fn receipt(response: &Response, txid: &str, address: &str) -> Receipt {
    receipt_facts(LaneId::Answer, response, txid, address, true).1
}

#[cfg(test)]
#[path = "tests.rs"]
pub(in crate::runtime) mod tests;

#[cfg(test)]
mod drain_tests {
    use super::*;

    #[test]
    fn w5b_02_07_evaluate_phase3_probe_distinguishes_resume_second_pause_and_unreadable_spool() {
        let clean = DrainProbeReport {
            journal_verified: true,
            paused: true,
            generation: 5,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase3_probe(&clean, 5),
            Phase3Decision {
                drained: true,
                control_changed: false,
                concurrent_resume: false,
                paused: true,
            }
        );

        let resumed = DrainProbeReport {
            journal_verified: true,
            paused: false,
            generation: 6,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase3_probe(&resumed, 5),
            Phase3Decision {
                drained: false,
                control_changed: true,
                concurrent_resume: true,
                paused: false,
            }
        );

        let second_pause = DrainProbeReport {
            journal_verified: true,
            paused: true,
            generation: 6,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase3_probe(&second_pause, 5),
            Phase3Decision {
                drained: false,
                control_changed: true,
                concurrent_resume: false,
                paused: true,
            }
        );

        let resumed_with_bad_spool = DrainProbeReport {
            journal_verified: true,
            paused: false,
            generation: 6,
            indeterminate: true,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase3_probe(&resumed_with_bad_spool, 5),
            Phase3Decision {
                drained: false,
                control_changed: true,
                concurrent_resume: true,
                paused: false,
            }
        );

        let unverified = DrainProbeReport {
            journal_verified: false,
            paused: true,
            generation: 5,
            indeterminate: true,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase3_probe(&unverified, 5),
            Phase3Decision {
                drained: false,
                control_changed: false,
                concurrent_resume: false,
                paused: false,
            }
        );
    }

    #[test]
    fn w5b_04_phase1_fenced_probe_treats_held_answer_gate_as_busy() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            state_dir: dir.path().join("state"),
            ..Default::default()
        };
        cfg.network.chain = format!(
            "w5b04-{}",
            dir.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .replace('.', "")
        );
        cfg.network.address = format!("poa1{}", "1".repeat(32));
        cfg.network.credential_file = dir.path().join("api.key");
        std::fs::write(&cfg.network.credential_file, "pk_test_0000000000000000").unwrap();
        pause(&cfg).unwrap();
        let store = Store::read_only(&cfg).unwrap().unwrap();
        let db_id = store.drain_snapshot(&cfg).unwrap().database_id;
        drop(store);

        let held_gate = crate::store::LaneAdmissionGuard::try_acquire_with_timeout(
            &cfg,
            LaneId::Answer,
            std::time::Duration::from_secs(2),
        )
        .unwrap();
        let mut spools = std::collections::BTreeSet::new();
        let (_report, busy) = probe_phase1_fenced(&cfg, &db_id, &mut spools);
        assert!(
            busy,
            "held Answer lane admission gate must mark phase 1 busy"
        );
        drop(held_gate);

        let (report, busy_after) = probe_phase1_fenced(&cfg, &db_id, &mut spools);
        assert!(!busy_after);
        assert!(report.is_idle());
    }
}
