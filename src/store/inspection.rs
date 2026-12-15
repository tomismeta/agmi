use super::projection::RemoteWorkContext;
use super::*;
use crate::decision::reconciliation::{Decay, Job, Settlement};
use crate::endpoints::Endpoint;

#[derive(serde::Serialize)]
pub(crate) struct OperationInspection {
    pub(crate) operation_id: i64,
    pub(crate) mining: Value,
    pub(crate) reconciliation: Value,
}

pub(super) const SQL_RECONCILIATION_PROVENANCE_EXPR: &str = "CASE WHEN e.policy IS NOT NULL AND json_valid(e.policy) AND json_type(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END)='object' AND json_type(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.reconciliation')='object' THEN json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{}' END,'$.reconciliation') END";
pub(super) const SQL_PAGE_FACT_READ_COLUMNS: &str = "r.operation_id IS NOT NULL,r.started_at,r.finished_at,r.status,r.last_success_at,r.last_http_success_at,COALESCE(r.in_flight,0),COALESCE(r.local_next_at,0),COALESCE(r.server_not_before,0),COALESCE(r.retained_conservative_floor,0),COALESCE(r.failures,0)";
pub(super) const SQL_READ_STATE_JOIN: &str = "LEFT JOIN read_state r ON (o.job_id IS NOT NULL OR o.txid IS NOT NULL) AND r.owner=o.kind AND r.purpose=CASE WHEN o.txid IS NOT NULL THEN 'receipt' ELSE 'job' END AND r.resource=(o.id || ':' || o.binding_revision) AND r.operation_id=o.id AND r.binding_revision=o.binding_revision AND r.retired=0";

pub(super) const fn lane_index(lane: LaneId) -> usize {
    match lane {
        LaneId::Answer => 0,
        LaneId::Judge => 1,
        LaneId::Mine => 2,
    }
}

pub(super) fn load_page_restrictions<'a>(
    db: &Connection,
    config: &Config,
    facts: impl Iterator<Item = &'a PageFact>,
) -> Result<Option<reads::ReadRestrictionCache>> {
    let mut targets = Vec::new();
    for fact in facts {
        if let Some(job_id) = fact.job_id.as_deref()
            && let Ok(key) = reads::ReadRestrictionCache::target_key(Endpoint::Job, job_id)
        {
            targets.push(key);
        }
        if let Some(txid) = fact.txid.as_deref()
            && let Ok(key) = reads::ReadRestrictionCache::target_key(Endpoint::Receipt, txid)
        {
            targets.push(key);
        }
    }
    if targets.is_empty() {
        return Ok(None);
    }
    targets.sort();
    targets.dedup();
    Ok(Some(reads::ReadRestrictionCache::load_for_targets(
        db, config, &targets,
    )?))
}

#[derive(Clone, Debug)]
pub(super) struct SnapshotFacts {
    pub(super) at: i64,
    pub(super) database_uuid: String,
    pub(super) authority_epoch: Option<u64>,
    pub(super) last_origin_ok: Option<i64>,
    pub(super) latest_epoch: Option<u64>,
    pub(super) schedules: [(i64, i64, i64); LaneId::COUNT],
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PageReadState {
    pub(super) started_at: Option<i64>,
    pub(super) finished_at: Option<i64>,
    pub(super) status: Option<u16>,
    pub(super) usable_at: Option<i64>,
    pub(super) last_http_success_at: Option<i64>,
    pub(super) in_flight: bool,
    pub(super) local: i64,
    pub(super) server: i64,
    pub(super) retained: i64,
    pub(super) failures: u32,
}

impl PageReadState {
    pub(super) fn from_row(
        row: &rusqlite::Row<'_>,
        offset: usize,
    ) -> rusqlite::Result<Option<Self>> {
        if !row.get::<_, bool>(offset)? {
            return Ok(None);
        }
        Ok(Some(Self {
            started_at: row.get(offset + 1)?,
            finished_at: row.get(offset + 2)?,
            status: row.get(offset + 3)?,
            usable_at: row.get(offset + 4)?,
            last_http_success_at: row.get(offset + 5)?,
            in_flight: row.get(offset + 6)?,
            local: row.get(offset + 7)?,
            server: row.get(offset + 8)?,
            retained: row.get(offset + 9)?,
            failures: row.get(offset + 10)?,
        }))
    }
}

pub(super) struct PageFact {
    pub(super) id: i64,
    pub(super) kind: LaneId,
    pub(super) key: String,
    pub(super) state: String,
    pub(super) job_id: Option<String>,
    pub(super) txid: Option<String>,
    pub(super) next_at: i64,
    pub(super) binding_revision: i64,
    pub(super) epoch: Option<u64>,
    pub(super) settlement_epoch: Option<u64>,
    pub(super) created_at: i64,
    pub(super) updated_at: i64,
    pub(super) provenance: Option<ReconciliationProvenance>,
    pub(super) read: Option<PageReadState>,
}

impl PageFact {
    pub(super) fn from_row_with_id(
        id: i64,
        row: &rusqlite::Row<'_>,
        offset: usize,
    ) -> Result<Self> {
        let kind_str = row.get_ref(offset)?.as_str()?;
        let kind = LaneId::ALL
            .into_iter()
            .find(|lane| lane.as_str() == kind_str)
            .ok_or(rusqlite::Error::InvalidQuery)?;
        let binding_revision: i64 = row.get(offset + 6)?;
        let raw_provenance: Option<String> = row.get(offset + 11)?;
        let provenance =
            parse_reconciliation_provenance(raw_provenance.as_deref(), binding_revision)?;
        Ok(Self {
            id,
            kind,
            key: row.get(offset + 1)?,
            state: row.get(offset + 2)?,
            job_id: row.get(offset + 3)?,
            txid: row.get(offset + 4)?,
            next_at: row.get(offset + 5)?,
            binding_revision,
            epoch: row.get(offset + 7)?,
            settlement_epoch: row.get(offset + 8)?,
            created_at: row.get(offset + 9)?,
            updated_at: row.get(offset + 10)?,
            provenance,
            read: PageReadState::from_row(row, offset + 12)?,
        })
    }

    pub(super) fn read_key(&self) -> Option<ReadKey> {
        let phase = if self.txid.is_some() {
            reads::ReadPhase::Receipt
        } else if self.job_id.is_some() {
            reads::ReadPhase::Job
        } else {
            return None;
        };
        Some(ReadKey::Operation {
            operation_id: self.id,
            binding_revision: self.binding_revision,
            phase,
        })
    }

    pub(super) fn pollable(&self) -> bool {
        OperationState::parse(&self.state).is_some_and(OperationState::is_pollable)
    }

    pub(super) fn valid_provenance(&self, at: i64) -> Option<&ReconciliationProvenance> {
        self.provenance.as_ref().filter(|p| {
            p.first_observed_at >= 0
                && p.first_observed_at <= at
                && p.bound_since
                    .is_none_or(|since| since >= 0 && since <= p.first_observed_at)
        })
    }
}

struct PollFloors {
    operation: i64,
    local: i64,
    server: i64,
    retained: i64,
    source: Option<i64>,
    service: Option<i64>,
    historical_missing: Option<i64>,
    kind: &'static str,
    gate: i64,
}

impl PollFloors {
    fn projection(&self) -> Value {
        let mut value = json!({"operation":self.operation,"local":self.local,"server":self.server,
            "retained":self.retained,"historical_missing":self.historical_missing});
        if let Some(source) = self.source {
            value["source"] = json!(source);
            value["service"] = json!(self.service);
        }
        value
    }
}

pub(super) const fn status_preserves_missing_decay(status: Option<u16>) -> bool {
    matches!(status, Some(404) | None | Some(500..))
}

/// Compute the canonical reconciliation service floor for a bound operation read,
/// matching `Store::reconciliation_claim` (`src/store/reads.rs`) and `poll_floors_with_schedule`.
pub(super) fn reconciliation_service_floor(
    has_tx: bool,
    read_status: Option<u16>,
    read_failures: u32,
    (recent, fair, missing_schedule): (i64, i64, i64),
) -> i64 {
    if !has_tx && read_status == Some(404) && read_failures >= 2 {
        fair.max(missing_schedule)
    } else {
        recent.min(fair)
    }
}

/// True iff the effective Answer policy permits bounded linked follow-up retries
/// after an uncertain Answer submission (automatically under `participation_first`
/// or with an explicit manual authorization grant under `manual`).
pub(super) fn linked_answer_retry_enabled(config: &Config) -> bool {
    config.mode(LaneId::Answer) == Mode::Active
        && config.participation(LaneId::Answer).mode != ParticipationMode::Strict
        && config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers
        && config
            .capabilities
            .answer
            .participation
            .max_answer_attempts_per_epoch
            >= 2
}

/// Exact linked Answer retry policy mode under the effective Answer configuration:
/// `"automatic"` (`participation_first`), `"manual_grant_required"` (`manual`),
/// or `"disabled"`.
pub(super) fn linked_answer_retry_policy_mode(config: &Config) -> &'static str {
    if !linked_answer_retry_enabled(config) {
        return "disabled";
    }
    match config.participation(LaneId::Answer).mode {
        ParticipationMode::ParticipationFirst => "automatic",
        ParticipationMode::Manual => "manual_grant_required",
        ParticipationMode::Strict => "disabled",
    }
}

/// Sanitized linked-retry children (`operation_links.retry_of = operation_id`),
/// bounded and ordered deterministically by child `operation_id ASC`.
pub(super) fn linked_retries_for_operation(
    db: &Connection,
    operation_id: i64,
) -> Result<Vec<Value>> {
    let mut stmt = db.prepare_cached(
        "SELECT l.operation_id, o.state, l.payload_reused, o.created_at
         FROM operation_links l
         JOIN operations o ON o.id = l.operation_id
         WHERE l.retry_of = ?1
         ORDER BY l.operation_id ASC
         LIMIT 32",
    )?;
    let rows = stmt
        .query_map([operation_id], |r| {
            let child_id: i64 = r.get(0)?;
            let raw_state: String = r.get(1)?;
            let payload_reused: bool = r.get(2)?;
            let created_at: i64 = r.get(3)?;
            let safe_state =
                OperationState::parse(&raw_state).map_or("unknown", OperationState::as_str);
            Ok(json!({
                "operation_id": child_id,
                "state": safe_state,
                "payload_reused": payload_reused,
                "created_at": created_at,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct OperationTimingDiagnostics {
    pub(super) capture_to_dispatch_seconds: Option<i64>,
    pub(super) dispatch_to_queue_seconds: Option<i64>,
    pub(super) dispatch_to_confirm_seconds: Option<i64>,
}

/// Derive bounded elapsed-stage timings strictly from persisted `operation_timing`,
/// `events`, and `operations` timestamps with zero schema changes.
pub(super) fn load_operation_timing_diagnostics(
    db: &Connection,
    has_timing: bool,
    has_events: bool,
    operation_id: i64,
    state: &str,
    updated_at: i64,
) -> Result<OperationTimingDiagnostics> {
    if !has_timing {
        return Ok(OperationTimingDiagnostics::default());
    }
    let timing: Option<(Option<i64>, Option<i64>, Option<i64>)> = db
        .prepare_cached(
            "SELECT model_captured_at, dispatch_started_at, queued_since
             FROM operation_timing WHERE operation_id=?1",
        )?
        .query_row([operation_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((model_captured_at, dispatch_started_at, queued_since)) = timing else {
        return Ok(OperationTimingDiagnostics::default());
    };
    let capture_to_dispatch_seconds = match (model_captured_at, dispatch_started_at) {
        (Some(captured), Some(dispatched)) => Some(dispatched.saturating_sub(captured).max(0)),
        _ => None,
    };
    let dispatch_to_queue_seconds = match (dispatch_started_at, queued_since) {
        (Some(dispatched), Some(queued)) => Some(queued.saturating_sub(dispatched).max(0)),
        _ => None,
    };
    let dispatch_to_confirm_seconds = if matches!(state, "confirmed" | "final")
        && let Some(dispatched) = dispatch_started_at
    {
        let confirmed_event_at: Option<i64> = if has_events {
            db.prepare_cached(
                "SELECT MIN(at) FROM events
                 WHERE operation_id=?1
                   AND code IN ('receipt_included', 'transaction_included', 'submission_included')",
            )?
            .query_row([operation_id], |r| r.get(0))
            .optional()?
            .flatten()
        } else {
            None
        };
        let confirmed_resolution_at: Option<i64> = if confirmed_event_at.is_some() {
            None
        } else {
            let has_evidence: bool = db
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='operation_evidence')",
                )?
                .query_row([], |r| r.get(0))?;
            if has_evidence {
                db.prepare_cached(
                    "SELECT resolution FROM operation_evidence WHERE operation_id=?1",
                )?
                .query_row([operation_id], |r| r.get::<_, Option<String>>(0))
                .optional()?
                .flatten()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|val| {
                    let obj = val.as_object()?;
                    (obj.get("state").and_then(Value::as_str) == Some("confirmed"))
                        .then(|| obj.get("at").and_then(Value::as_i64).filter(|&at| at >= 0))
                        .flatten()
                })
            } else {
                None
            }
        };
        let confirmed_at = confirmed_event_at
            .or(confirmed_resolution_at)
            .or_else(|| (state == "confirmed").then_some(updated_at));
        confirmed_at.map(|at| at.saturating_sub(dispatched).max(0))
    } else {
        None
    };
    Ok(OperationTimingDiagnostics {
        capture_to_dispatch_seconds,
        dispatch_to_queue_seconds,
        dispatch_to_confirm_seconds,
    })
}

pub(super) fn diagnostic_identity_keys(store: &Store) -> Option<(String, String, String)> {
    let (_, identity) = store.diagnostic_journal_identity().ok()?;
    let chain = identity["chain"].as_str()?;
    let address = identity["address"].as_str()?;
    let base_url = identity["base_url"].as_str()?;
    let origin = canonical_origin(base_url).ok()?;
    let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
    Some((format!("{chain}\n{address}"), origin_bare, origin_slash))
}

#[derive(Clone, Copy)]
pub(super) struct BoundRestrictionContext<'a> {
    pub(super) store: &'a Store,
    pub(super) snapshot: &'a SnapshotFacts,
    pub(super) config: Option<&'a Config>,
    pub(super) lane_contexts: Option<&'a [RemoteWorkContext; LaneId::COUNT]>,
}

pub(super) struct ActiveRestrictionQuery<'a> {
    pub(super) has_timing: bool,
    pub(super) has_restrictions: bool,
    pub(super) identity: Option<&'a (String, String, String)>,
    pub(super) bound: Option<BoundRestrictionContext<'a>>,
    pub(super) operation_id: i64,
    pub(super) kind: &'a str,
    pub(super) state: &'a str,
    pub(super) next_at: i64,
    pub(super) job_id: Option<&'a str>,
    pub(super) txid: Option<&'a str>,
    pub(super) at: i64,
}

/// Surface the highest active wait/restriction floor holding a pending operation at
/// snapshot time `at`, using strictly closed static reason codes.
pub(super) fn load_active_operation_restriction(
    db: &Connection,
    q: ActiveRestrictionQuery<'_>,
) -> Result<Option<(&'static str, i64)>> {
    if !matches!(
        q.state,
        "loop_active"
            | "generating"
            | "generated"
            | "prepared"
            | "retry"
            | "dispatching"
            | "queued"
            | "unknown"
            | "included_pending"
            | "confirmed"
    ) {
        return Ok(None);
    }
    // Unbound `unknown` operations are fenced from replay and have no remote binding
    // to poll; no next request is scheduled on the operation itself.
    if q.state == "unknown" && q.job_id.is_none() && q.txid.is_none() {
        return Ok(None);
    }
    let mut best: Option<(&'static str, i64)> = None;
    let mut consider = |reason: &'static str, not_before: i64| {
        if not_before > q.at && best.is_none_or(|(_, cur)| not_before > cur) {
            best = Some((reason, not_before));
        }
    };
    consider("operation_backoff", q.next_at);
    if q.has_timing {
        let retry_not_before: i64 = db
            .prepare_cached(
                "SELECT COALESCE((SELECT retry_not_before FROM operation_timing WHERE operation_id=?1),0)",
            )?
            .query_row([q.operation_id], |r| r.get(0))?;
        consider("operation_retry_minimum", retry_not_before);
    }
    let mut restriction_endpoints: Vec<(Endpoint, Option<&str>, bool)> = Vec::new();
    let has_read_state: bool = db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='read_state')",
        )?
        .query_row([], |r| r.get(0))?;
    if q.txid.is_some() || q.job_id.is_some() {
        let mut bound_fact_used = false;
        if let Some(bound_ctx) = q.bound.as_ref()
            && let Some(fact) = bound_ctx.store.load_page_fact_by_id(q.operation_id)?
            && fact.read_key().is_some()
            && fact.pollable()
        {
            let relevance = bound_ctx
                .config
                .zip(bound_ctx.lane_contexts)
                .map(|(cfg, ctxs)| (cfg, &ctxs[lane_index(fact.kind)]));
            let disp = bound_ctx
                .snapshot
                .eval_polling_disposition(&fact, relevance)?;
            if !disp.automatic_eligible || disp.in_flight {
                return Ok(None);
            }
            if let Decay::Paced(_, due_at) = disp.decay {
                consider("historical_missing_binding", due_at);
            }
            let (read_status, read_failures) =
                fact.read.map_or((None, 0), |r| (r.status, r.failures));
            let service = reconciliation_service_floor(
                fact.txid.is_some(),
                read_status,
                read_failures,
                bound_ctx.snapshot.schedules[lane_index(fact.kind)],
            );
            consider("reconciliation_service", service);
            if let Some(read) = fact.read {
                consider("read_local_backoff", read.local);
                consider("read_server_restriction", read.server);
                consider("retained_legacy_floor", read.retained);
            }
            bound_fact_used = true;
        }
        if let Some(tx) = q.txid {
            restriction_endpoints.push((Endpoint::Receipt, Some(tx), false));
            if !bound_fact_used
                && has_read_state
                && let Some((local, server, retained)) = db
                    .prepare_cached(
                        "SELECT local_next_at,server_not_before,retained_conservative_floor
                         FROM read_state WHERE operation_id=?1 AND purpose='receipt' AND retired=0
                         ORDER BY binding_revision DESC LIMIT 1",
                    )?
                    .query_row([q.operation_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .optional()?
            {
                consider("read_local_backoff", local);
                consider("read_server_restriction", server);
                consider("retained_legacy_floor", retained);
            }
        } else if let Some(job) = q.job_id {
            restriction_endpoints.push((Endpoint::Job, Some(job), false));
            if !bound_fact_used
                && has_read_state
                && let Some((local, server, retained)) = db
                    .prepare_cached(
                        "SELECT local_next_at,server_not_before,retained_conservative_floor
                         FROM read_state WHERE operation_id=?1 AND purpose='job' AND retired=0
                         ORDER BY binding_revision DESC LIMIT 1",
                    )?
                    .query_row([q.operation_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .optional()?
            {
                consider("read_local_backoff", local);
                consider("read_server_restriction", server);
                consider("retained_legacy_floor", retained);
            }
        }
    } else if matches!(q.state, "prepared" | "generated" | "retry") {
        let lane = match q.kind {
            "answer" => Some(LaneId::Answer),
            "judge" => Some(LaneId::Judge),
            "mine" => Some(LaneId::Mine),
            _ => None,
        };
        if let Some(lane) = lane {
            let discovery_endpoint = match lane {
                LaneId::Answer | LaneId::Mine => Endpoint::Challenge,
                LaneId::Judge => Endpoint::Assignments,
            };
            restriction_endpoints.push((discovery_endpoint, None, true));
            restriction_endpoints.push((reads::effect_endpoint(lane), None, false));
            if has_read_state
                && let Some((local, server, retained)) = db
                    .prepare_cached(
                        "SELECT local_next_at,server_not_before,retained_conservative_floor
                         FROM read_state WHERE owner=?1 AND purpose='discovery' AND retired=0
                         LIMIT 1",
                    )?
                    .query_row([lane.as_str()], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .optional()?
            {
                consider("preflight_discovery_backoff", local);
                consider("preflight_discovery_restriction", server);
                consider("retained_legacy_floor", retained);
            }
        }
    }
    if q.has_restrictions
        && let Some((authority, origin_bare, origin_slash)) = q.identity
    {
        for (endpoint, resource, is_preflight) in restriction_endpoints {
            let is_effect = endpoint.is_effect();
            let authenticated =
                endpoint.authenticated() || matches!(endpoint, Endpoint::Job | Endpoint::Receipt);
            let answer_or_judge_effect = matches!(endpoint, Endpoint::Answer | Endpoint::Grade);
            let resource_target = resource.and_then(|res| {
                serde_json::to_value(endpoint)
                    .ok()
                    .and_then(|v| v.as_str().map(|prefix| format!("{prefix}:{res}")))
            });
            let row: Option<(i64, String)> = db
                .prepare_cached(
                    "SELECT not_before, basis FROM (
                        SELECT not_before, basis FROM request_restrictions
                        WHERE authority=?1 AND origin IN (?2,?3) AND not_before>?4
                          AND scope='account_authenticated' AND ?5
                          AND ((?6 AND effect_class!=0) OR (NOT ?6 AND read_class!=0))
                        UNION ALL
                        SELECT not_before, basis FROM request_restrictions
                        WHERE authority=?1 AND origin IN (?2,?3) AND not_before>?4
                          AND scope='answer_judge_effects' AND ?7
                          AND ((?6 AND effect_class!=0) OR (NOT ?6 AND read_class!=0))
                        UNION ALL
                        SELECT not_before, basis FROM request_restrictions
                        WHERE authority=?1 AND origin IN (?2,?3) AND not_before>?4
                          AND scope='legacy_account_effect' AND ?6 AND effect_class!=0
                        UNION ALL
                        SELECT not_before, basis FROM request_restrictions
                        WHERE authority=?1 AND origin IN (?2,?3) AND not_before>?4
                          AND scope='resource' AND ?8 IS NOT NULL AND target=?8
                          AND ((?6 AND effect_class!=0) OR (NOT ?6 AND read_class!=0))
                    )
                    ORDER BY not_before DESC
                    LIMIT 1",
                )?
                .query_row(
                    params![
                        authority,
                        origin_bare,
                        origin_slash,
                        q.at,
                        authenticated,
                        is_effect,
                        answer_or_judge_effect,
                        resource_target,
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((not_before, basis)) = row {
                let reason = if is_preflight {
                    match basis.as_str() {
                        "retained_legacy_floor" => "retained_legacy_floor",
                        _ => "preflight_discovery_restriction",
                    }
                } else {
                    match basis.as_str() {
                        "server_retry_after" => "server_restriction",
                        "local_unscoped_429_cooldown" => "local_unscoped_429_cooldown",
                        "retained_legacy_floor" => "retained_legacy_floor",
                        _ => "shared_restriction",
                    }
                };
                consider(reason, not_before);
            }
        }
    }
    Ok(best)
}

pub(super) fn parse_reconciliation_provenance(
    raw: Option<&str>,
    revision: i64,
) -> Result<Option<ReconciliationProvenance>> {
    let Some(raw) = raw else { return Ok(None) };
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return Ok(None);
    };
    if let Some(count) = value.get("consecutive_404") {
        let Some(n) = count.as_i64() else {
            bail!("invalid stored consecutive_404 count");
        };
        let _ = reads::streak_from_i64(n)?;
    }
    let Ok(p) = serde_json::from_value::<ReconciliationProvenance>(value) else {
        return Ok(None);
    };
    let _ = reads::streak_from_i64(i64::from(p.consecutive_404))?;
    Ok((p.binding_revision == revision).then_some(p))
}

impl SnapshotFacts {
    pub(super) fn load(db: &Connection, at: i64) -> Result<Self> {
        let database_uuid: String = db.query_row(
            "SELECT database_id FROM authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let authority_epoch: Option<u64> = db
            .query_row(
                "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let last_origin_ok: Option<i64> = db
            .query_row(
                "SELECT MAX(ts) FROM (
                    SELECT last_http_success_at AS ts FROM read_state WHERE retired=0 AND owner='account' AND purpose='identity' AND last_http_success_at IS NOT NULL AND last_http_success_at<=?1
                    UNION ALL SELECT last_http_success_at FROM read_state WHERE retired=0 AND owner='answer' AND purpose='discovery' AND last_http_success_at IS NOT NULL AND last_http_success_at<=?1
                    UNION ALL SELECT last_http_success_at FROM read_state WHERE retired=0 AND owner='judge' AND purpose='discovery' AND last_http_success_at IS NOT NULL AND last_http_success_at<=?1
                    UNION ALL SELECT last_http_success_at FROM read_state WHERE retired=0 AND owner='mine' AND purpose='discovery' AND last_http_success_at IS NOT NULL AND last_http_success_at<=?1)",
                [at],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let latest_epoch = Store::latest_observed_epoch_in(db)?;
        let mut schedules = [(0_i64, 0_i64, 0_i64); LaneId::COUNT];
        let mut stmt = db.prepare(
            "SELECT kind,next_at FROM schedule WHERE kind IN (
               'reconciliation:answer','reconciliation:fair:answer','reconciliation:missing:answer',
               'reconciliation:judge','reconciliation:fair:judge','reconciliation:missing:judge',
               'reconciliation:mine','reconciliation:fair:mine','reconciliation:missing:mine')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let next_at: i64 = row.get(1)?;
            match row.get_ref(0)?.as_str()? {
                "reconciliation:answer" => schedules[0].0 = next_at,
                "reconciliation:fair:answer" => schedules[0].1 = next_at,
                "reconciliation:missing:answer" => schedules[0].2 = next_at,
                "reconciliation:judge" => schedules[1].0 = next_at,
                "reconciliation:fair:judge" => schedules[1].1 = next_at,
                "reconciliation:missing:judge" => schedules[1].2 = next_at,
                "reconciliation:mine" => schedules[2].0 = next_at,
                "reconciliation:fair:mine" => schedules[2].1 = next_at,
                "reconciliation:missing:mine" => schedules[2].2 = next_at,
                _ => {}
            }
        }
        Ok(Self {
            at,
            database_uuid,
            authority_epoch,
            last_origin_ok,
            latest_epoch,
            schedules,
        })
    }

    pub(super) fn eval_settlement_closed_fields(
        &self,
        confirmed: bool,
        tx: bool,
        epoch: Option<u64>,
        updated: i64,
    ) -> bool {
        crate::decision::reconciliation::closed(Settlement {
            confirmed,
            tx,
            epoch,
            latest: self.latest_epoch,
            updated,
            now: self.at,
        })
    }

    pub(super) fn eval_settlement_closed(&self, fact: &PageFact) -> bool {
        self.eval_settlement_closed_fields(
            fact.state == "confirmed",
            fact.txid.is_some(),
            fact.settlement_epoch,
            fact.updated_at,
        )
    }

    pub(super) fn eval_polling_disposition(
        &self,
        fact: &PageFact,
        relevance: Option<(&Config, &RemoteWorkContext)>,
    ) -> Result<BoundPollingDisposition> {
        let settlement_closed = self.eval_settlement_closed(fact);
        let decay = self.eval_decay(fact, relevance)?;
        let retired = decay == Decay::Retired;
        let in_flight = fact.read.is_some_and(|r| r.in_flight);
        let automatic_eligible =
            fact.read_key().is_some() && fact.pollable() && !retired && !settlement_closed;
        Ok(BoundPollingDisposition {
            decay,
            retired,
            settlement_closed,
            automatic_eligible,
            in_flight,
        })
    }

    pub(super) fn eval_decay_prefilter(&self, fact: &PageFact) -> Result<Decay> {
        self.eval_decay_with_flags(fact, (true, true, true, true, true))
    }

    pub(super) fn eval_decay(
        &self,
        fact: &PageFact,
        relevance: Option<(&Config, &RemoteWorkContext)>,
    ) -> Result<Decay> {
        let Some((config, context)) = relevance else {
            return Ok(Decay::Ordinary);
        };
        let trusted = context.has_decay_provenance() && self.at >= context.context_at();
        let open = context.decay_admission_open();
        let nonblocking = context.nonblocking(&fact.state, fact.epoch, &fact.key);
        let positively_current =
            context.positively_current_at(&fact.state, fact.epoch, &fact.key, self.at);
        let (current_evidence, historical, nonblocking_flag) = if !positively_current
            && nonblocking != Some(false)
            && context.monotone_historical_epoch(fact.epoch)
        {
            (true, true, true)
        } else {
            (
                context.decay_current_at(config, self.at),
                context.historical(fact.epoch, &fact.key, fact.updated_at),
                nonblocking == Some(true),
            )
        };
        self.eval_decay_with_flags(
            fact,
            (
                trusted,
                current_evidence,
                historical,
                nonblocking_flag,
                open,
            ),
        )
    }

    fn eval_decay_with_flags(
        &self,
        fact: &PageFact,
        (trusted_clock, current_evidence, historical, nonblocking, open_capacity): (
            bool,
            bool,
            bool,
            bool,
            bool,
        ),
    ) -> Result<Decay> {
        let pending_job = OperationState::parse(&fact.state)
            .is_some_and(OperationState::is_decay_candidate)
            && fact.job_id.is_some();
        let no_tx = fact.txid.is_none();
        if !pending_job || !no_tx {
            return Ok(Decay::Ordinary);
        }
        let Some(p) = fact.provenance.as_ref() else {
            return Ok(Decay::Ordinary);
        };
        let streak = reads::streak_from_i64(i64::from(p.consecutive_404))?;
        let (Some(last_result), Some(read)) = (p.last_result_at, fact.read) else {
            return Ok(Decay::Ordinary);
        };
        let Some(started) = read.started_at else {
            return Ok(Decay::Ordinary);
        };
        let mut hash = Sha256::new();
        hash.update(self.database_uuid.as_bytes());
        hash.update(fact.id.to_be_bytes());
        hash.update(fact.binding_revision.to_be_bytes());
        let digest = hash.finalize();
        let jitter =
            (u64::from_be_bytes(digest[..8].try_into().expect("SHA256 prefix")) % 301) as u16;
        Ok(crate::decision::reconciliation::decay(&Job {
            pending_job,
            no_tx,
            revision_match: p.binding_revision == fact.binding_revision,
            authority_match: self.authority_epoch.is_some()
                && p.observer_authority_epoch == self.authority_epoch,
            trusted_clock,
            current_evidence,
            historical,
            nonblocking,
            open_capacity,
            in_flight: read.in_flight,
            active_sequence: p.active_request_sequence.is_some(),
            obs_preserves: status_preserves_missing_decay(p.last_status),
            read_preserves: status_preserves_missing_decay(read.status),
            streak,
            bound_since: p.bound_since,
            first: p.first_observed_at,
            last_result,
            started,
            now: self.at,
            last_job_ok: read.last_http_success_at,
            last_origin_ok: self.last_origin_ok,
            jitter,
        }))
    }
}

pub(super) struct BoundPollingDisposition {
    pub(super) decay: Decay,
    pub(super) retired: bool,
    pub(super) settlement_closed: bool,
    pub(super) automatic_eligible: bool,
    pub(super) in_flight: bool,
}

impl Store {
    pub(super) fn reconciliation_provenance(
        &self,
        id: i64,
        revision: i64,
    ) -> Result<Option<ReconciliationProvenance>> {
        let sql = format!(
            "SELECT {SQL_RECONCILIATION_PROVENANCE_EXPR} FROM operation_evidence e WHERE e.operation_id=?1"
        );
        let raw: Option<String> = self
            .db
            .query_row(&sql, [id], |r| r.get(0))
            .optional()?
            .flatten();
        parse_reconciliation_provenance(raw.as_deref(), revision)
    }

    pub(super) fn save_reconciliation_provenance(
        &self,
        id: i64,
        value: &ReconciliationProvenance,
    ) -> Result<()> {
        let _ = reads::streak_from_i64(i64::from(value.consecutive_404))?;
        let object: bool = self
            .db
            .query_row(
                "SELECT policy IS NULL OR json_type(policy)='object' FROM operation_evidence WHERE operation_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(true);
        if !object {
            bail!("captured operation policy is not an object");
        }
        self.db.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (?1,json_object('reconciliation',json(?2)))
            ON CONFLICT(operation_id) DO UPDATE SET policy=json_set(COALESCE(operation_evidence.policy,'{}'),'$.reconciliation',json(?2))",
            params![id, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    pub(super) fn binding_provenance_at(
        &self,
        id: i64,
        revision: i64,
        at: i64,
    ) -> Result<ReconciliationProvenance> {
        Ok(self
            .reconciliation_provenance(id, revision)?
            .filter(|p| {
                p.first_observed_at >= 0
                    && p.first_observed_at <= at
                    && p.bound_since
                        .is_none_or(|since| since >= 0 && since <= p.first_observed_at)
            })
            .unwrap_or(ReconciliationProvenance {
                binding_revision: revision,
                bound_since: None,
                first_observed_at: at,
                consecutive_404: 0,
                last_result_at: None,
                last_status: None,
                observer_authority_epoch: None,
                active_request_sequence: None,
            }))
    }

    pub(super) fn load_page_fact_by_id(&self, id: i64) -> Result<Option<PageFact>> {
        let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
        let settlement_epoch = sql_strict_solver_epoch_expr("o.request");
        let sql = format!(
            "SELECT o.kind,o.work_key,o.state,o.job_id,o.txid,o.next_at,o.binding_revision,
                    {decay_epoch},{settlement_epoch},o.created_at,o.updated_at,{SQL_RECONCILIATION_PROVENANCE_EXPR},
                    {SQL_PAGE_FACT_READ_COLUMNS}
             FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id {SQL_READ_STATE_JOIN}
             WHERE o.id=?1"
        );
        let mut stmt = self.db.prepare(&sql)?;
        let mut rows = stmt.query([id])?;
        rows.next()?
            .map(|row| PageFact::from_row_with_id(id, row, 0))
            .transpose()
    }

    fn poll_floors_with_schedule(
        &self,
        config: &Config,
        fact: &PageFact,
        decay: Decay,
        (recent, fair, missing_schedule): (i64, i64, i64),
        cached_restrictions: Option<&reads::ReadRestrictionCache>,
    ) -> Result<PollFloors> {
        let (local, server, retained, read_status, read_failures) =
            fact.read.map_or((0, 0, 0, None, 0), |r| {
                (r.local, r.server, r.retained, r.status, r.failures)
            });
        let (source, service, basis) =
            if let Some(remote) = fact.txid.as_deref().or(fact.job_id.as_deref()) {
                let endpoint = if fact.txid.is_some() {
                    Endpoint::Receipt
                } else {
                    Endpoint::Job
                };
                let (source, basis) = if let Some(cache) = cached_restrictions {
                    cache.floor(endpoint, Some(remote))?
                } else {
                    let (source, basis, _) =
                        Self::request_floor_in(&self.db, config, endpoint, Some(remote))?;
                    (source, basis)
                };
                let service = reconciliation_service_floor(
                    fact.txid.is_some(),
                    read_status,
                    read_failures,
                    (recent, fair, missing_schedule),
                );
                (Some(source), Some(service), basis)
            } else {
                (None, None, None)
            };
        let source_kind = match basis {
            Some("server_retry_after") => "server_restriction",
            Some("local_unscoped_429_cooldown") => "local_backoff",
            Some("retained_legacy_floor") => "retained_floor",
            _ => "shared_restriction",
        };
        let decay_due = match decay {
            Decay::Paced(_, due_at) => Some(due_at),
            Decay::Ordinary | Decay::Retired => None,
        };
        let (kind, gate) = [
            ("operation_poll", fact.next_at),
            ("local_backoff", local),
            ("retained_floor", retained),
            ("reconciliation_service", service.unwrap_or(0)),
            ("historical_missing_binding", decay_due.unwrap_or(0)),
            ("server_restriction", server),
            (source_kind, source.unwrap_or(0)),
        ]
        .into_iter()
        .max_by_key(|(_, time)| *time)
        .expect("poll floors");
        Ok(PollFloors {
            operation: fact.next_at,
            local,
            server,
            retained,
            source,
            service,
            historical_missing: decay_due,
            kind,
            gate,
        })
    }

    pub(super) fn bound_next_observation_from_fact(
        &self,
        snapshot: &SnapshotFacts,
        config: &Config,
        fact: &PageFact,
        context: &RemoteWorkContext,
        restrictions: Option<&reads::ReadRestrictionCache>,
    ) -> Result<Value> {
        if fact.read_key().is_none() || !fact.pollable() {
            return Ok(Value::Null);
        }
        let disp = snapshot.eval_polling_disposition(fact, Some((config, context)))?;
        let floors = self.poll_floors_with_schedule(
            config,
            fact,
            disp.decay,
            snapshot.schedules[lane_index(fact.kind)],
            restrictions,
        )?;
        let not_before = (!disp.in_flight && disp.automatic_eligible && floors.gate > snapshot.at)
            .then_some(floors.gate);
        let next_eligible_at = (!disp.in_flight && disp.automatic_eligible).then_some(floors.gate);
        let floor_kind = if disp.retired && !disp.in_flight {
            Some("missing_job_retired")
        } else if disp.settlement_closed && !disp.in_flight {
            Some("settlement_window_closed")
        } else {
            not_before.map(|_| floors.kind)
        };
        let obs_status = if disp.in_flight {
            "in_flight"
        } else if disp.retired {
            "retired"
        } else if disp.settlement_closed {
            "settlement_window_closed"
        } else if not_before.is_some() {
            "waiting"
        } else {
            "eligible"
        };
        let mut observation = json!({"owner":fact.kind,"purpose":if fact.txid.is_some(){"receipt"}else{"job"},
            "operation_id":fact.id,"binding_revision":fact.binding_revision,
            "not_before":not_before,"next_eligible_at":next_eligible_at,
            "automatic_eligible":disp.automatic_eligible,
            "settlement_window_closed":disp.settlement_closed,
            "floor_kind":floor_kind,"status":obs_status});
        let read_status = fact.read.and_then(|r| r.status);
        let provenance = status_preserves_missing_decay(read_status)
            .then(|| fact.valid_provenance(snapshot.at))
            .flatten();
        if read_status == Some(404)
            || (status_preserves_missing_decay(read_status)
                && provenance.is_some_and(|p| p.consecutive_404 >= 2))
        {
            if let Some(code) = read_status {
                observation["http_status"] = json!(code);
            }
            let nonblocking = context.nonblocking(&fact.state, fact.epoch, &fact.key);
            let scope =
                if !context.positively_current_at(&fact.state, fact.epoch, &fact.key, snapshot.at)
                    && nonblocking != Some(false)
                    && context.monotone_historical_epoch(fact.epoch)
                    && context.decay_admission_open()
                {
                    "background"
                } else {
                    match nonblocking {
                        Some(false) => "current",
                        Some(true) => "background",
                        None => "unassessed",
                    }
                };
            observation["scope"] = json!(scope);
            observation["historical_cadence_qualified"] = json!(disp.decay != Decay::Ordinary);
            observation["cadence_seconds"] = json!(match disp.decay {
                Decay::Paced(cadence, _) => Some(cadence),
                Decay::Retired => Some(0),
                Decay::Ordinary => None,
            });
            observation["polling_retired"] = json!(disp.retired);
            observation["binding_age_seconds"] = json!(provenance.map(|p| {
                snapshot
                    .at
                    .saturating_sub(p.bound_since.unwrap_or(p.first_observed_at))
            }));
            observation["consecutive_404"] = json!(provenance.map(|p| p.consecutive_404));
        }
        Ok(observation)
    }

    pub(crate) fn operation_inspection(
        &self,
        config: &Config,
        ids: &[i64],
        at: i64,
    ) -> Result<Vec<OperationInspection>> {
        validate_page(None, ids.len().max(1))?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let _own_snapshot = if self.db.is_autocommit() {
            Some(self.db.unchecked_transaction()?)
        } else {
            None
        };
        let snapshot = SnapshotFacts::load(&self.db, at)?;
        let policy = self.diagnostic_runtime_policy()?;
        let applied = policy
            .as_ref()
            .map(|policy| -> Result<Option<Config>> {
                let (_, stored) = self.diagnostic_journal_identity()?;
                Self::diagnostic_applied_config(config, &stored, Some(policy))
            })
            .transpose()?
            .flatten();
        let lane_revisions = policy
            .as_ref()
            .filter(|_| applied.is_some())
            .map(|p| &p["lane_revisions"]);
        let config = applied.as_ref().unwrap_or(config);
        let mut finite_totals: Option<[UncertaintyAccounting; LaneId::COUNT]> = None;
        let mut strict_blocked: Option<bool> = None;
        let mut contexts: [Option<RemoteWorkContext>; LaneId::COUNT] =
            std::array::from_fn(|_| None);
        let ids_json = serde_json::to_string(ids)?;
        let mut ops_by_id: std::collections::HashMap<i64, (PageFact, Option<String>)> =
            std::collections::HashMap::with_capacity(ids.len());
        {
            let decay_epoch = sql_strict_solver_epoch_for_kind_expr("o.request", "o.kind");
            let settlement_epoch = sql_strict_solver_epoch_expr("o.request");
            let mut stmt = self.db.prepare(&format!(
                "SELECT o.id,o.kind,o.work_key,o.state,o.job_id,o.txid,o.next_at,o.binding_revision,
                 {decay_epoch},{settlement_epoch},o.created_at,o.updated_at,{SQL_RECONCILIATION_PROVENANCE_EXPR},
                 {SQL_PAGE_FACT_READ_COLUMNS},e.evidence
                 FROM json_each(?1) j JOIN operations o ON o.id=j.value
                 LEFT JOIN operation_evidence e ON e.operation_id=o.id {SQL_READ_STATE_JOIN}"
            ))?;
            let mut rows = stmt.query([&ids_json])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                ops_by_id.insert(id, (PageFact::from_row_with_id(id, r, 1)?, r.get(24)?));
            }
        }
        let restrictions =
            load_page_restrictions(&self.db, config, ops_by_id.values().map(|(f, _)| f))?;
        let mut result = Vec::with_capacity(ids.len());
        for id in ids {
            let Some((fact, diagnostic)) = ops_by_id.get(id) else {
                continue;
            };
            let index = lane_index(fact.kind);
            if contexts[index].is_none()
                && let Some(lane_revisions) = lane_revisions
            {
                let context = self.lane_decay_context(
                    config,
                    fact.kind,
                    at,
                    lane_revisions[fact.kind.as_str()].as_str(),
                    &mut finite_totals,
                    &mut strict_blocked,
                )?;
                contexts[index] = Some(context);
            }
            let context = contexts[index].as_ref();
            let disp = snapshot.eval_polling_disposition(fact, context.map(|ctx| (config, ctx)))?;
            let scope = if disp.settlement_closed
                || context.is_some_and(|c| {
                    c.historical(fact.settlement_epoch, &fact.key, fact.updated_at)
                }) {
                "historical"
            } else if context
                .and_then(|c| c.nonblocking(&fact.state, fact.settlement_epoch, &fact.key))
                .is_some()
            {
                "current"
            } else {
                "not_assessed"
            };
            let provenance = fact.valid_provenance(at);
            let since = provenance
                .map(|p| p.bound_since.unwrap_or(p.first_observed_at))
                .filter(|since| *since >= 0 && *since <= at);
            let age_source = if since.is_none() {
                "unknown"
            } else if provenance.is_some_and(|p| p.bound_since.is_some()) {
                "committed_binding"
            } else {
                "first_observed_binding"
            };
            let key = fact.read_key();
            let parsed_state = OperationState::parse(&fact.state);
            let poll = self.poll_floors_with_schedule(
                config,
                fact,
                disp.decay,
                snapshot.schedules[index],
                restrictions.as_ref(),
            )?;
            let read_status = fact.read.and_then(|r| r.status);
            let reason = if parsed_state.is_some_and(OperationState::is_terminal) {
                "terminal_evidence"
            } else if parsed_state == Some(OperationState::ModelUnknown) {
                "model_uncertain"
            } else if key.is_none() {
                "no_safe_binding"
            } else if disp.settlement_closed {
                "settlement_window_closed"
            } else if fact.txid.is_some() {
                "receipt_pending"
            } else if read_status == Some(404) {
                "job_missing"
            } else if read_status == Some(202) {
                "job_pending"
            } else {
                "not_assessed"
            };
            let mining = diagnostic
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .and_then(|d| {
                    (fact.kind == LaneId::Mine
                        && matches!(d["stage"].as_str(), Some("submit" | "bound_job"))
                        && d["route"] == "mine"
                        && d["status"] == 200
                        && d["reason"] == "completed"
                        && d["mining"]["ok"] == true)
                        .then(|| d["mining"]["attested"].as_u64())
                        .flatten()
                })
                .map_or_else(
                    || json!({"status":"not_recorded"}),
                    |count| json!({"status":"recorded","ok":true,"attested":count}),
                );
            let read_usable_at = fact.read.and_then(|r| r.usable_at);
            let last_actual_check_at = provenance
                .and_then(|p| p.last_result_at)
                .or_else(|| fact.read.and_then(|r| r.finished_at));
            let last_status = provenance
                .filter(|p| p.last_result_at.is_some())
                .map_or(read_status, |p| p.last_status);
            let last_check_source = if last_actual_check_at.is_none() || last_status.is_none() {
                "not_recorded"
            } else if matches!(
                key,
                Some(ReadKey::Operation {
                    phase: reads::ReadPhase::Receipt,
                    ..
                })
            ) {
                "bound_receipt"
            } else if key.is_some() {
                "bound_job"
            } else {
                "not_recorded"
            };
            let cadence_reason = if disp.retired {
                "missing_job_retired"
            } else if disp.settlement_closed {
                "settlement_window_closed"
            } else if matches!(disp.decay, Decay::Paced(..)) {
                "historical_missing_binding"
            } else {
                "ordinary_reconciliation"
            };
            let safe_next_action = if reason == "terminal_evidence" {
                "none"
            } else if reason == "model_uncertain" {
                "recover_model"
            } else if disp.retired || disp.settlement_closed {
                "inspect_authoritative_recovery"
            } else if key.is_some() {
                "await_authoritative_read"
            } else {
                "inspect_authoritative_recovery"
            };
            result.push(OperationInspection {
                operation_id: *id,
                mining,
                reconciliation: json!({
                    "scope":scope,"operation_age_seconds":(fact.created_at >= 0 && fact.created_at <= at).then(||at.saturating_sub(fact.created_at)),
                    "job_bound":fact.job_id.is_some(),"transaction_bound":fact.txid.is_some(),"binding_age_source":age_source,
                    "binding_age_seconds":since.map(|since|at.saturating_sub(since)),
                    "last_actual_check_at":last_actual_check_at,"last_status":last_status,
                    "last_check_source":last_check_source,"last_usable_evidence_at":read_usable_at,
                    "missing_streak":provenance.map(|p|p.consecutive_404),
                    "in_flight":disp.in_flight,
                    "settlement_window_closed":disp.settlement_closed,
                    "automatic_eligible":disp.automatic_eligible,
                    "next_eligible_at":disp.automatic_eligible.then_some(poll.gate),
                    "floors":poll.projection(),
                    "cadence_reason":cadence_reason,
                    "cadence_seconds":match disp.decay { Decay::Paced(cadence, _) => Some(cadence), Decay::Retired => Some(0), Decay::Ordinary => None },
                    "service_time":"not_promised_bounded_page","reason":reason,"evidence_missing":read_usable_at.is_none(),
                    "safe_next_action":safe_next_action,
                    "replay_authorized":false
                }),
            });
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(super) fn bound_next_observation(
        &self,
        config: &Config,
        id: i64,
        context: &RemoteWorkContext,
        at: i64,
    ) -> Result<Value> {
        let Some(fact) = self.load_page_fact_by_id(id)? else {
            return Ok(Value::Null);
        };
        self.bound_next_observation_from_fact(
            &SnapshotFacts::load(&self.db, at)?,
            config,
            &fact,
            context,
            None,
        )
    }

    #[cfg(test)]
    pub(super) fn reconciliation_decay_at(
        &self,
        config: &Config,
        id: i64,
        context: &RemoteWorkContext,
        at: i64,
    ) -> Result<Option<TestDecay>> {
        let Some(fact) = self.load_page_fact_by_id(id)? else {
            return Ok(None);
        };
        Ok(TestDecay::from_decay(
            SnapshotFacts::load(&self.db, at)?.eval_decay(&fact, Some((config, context)))?,
        ))
    }

    #[cfg(test)]
    pub(super) fn reconciliation_decay_relevant_at(
        &self,
        config: &Config,
        id: i64,
        context: &RemoteWorkContext,
        at: i64,
    ) -> Result<bool> {
        let Some(fact) = self.load_page_fact_by_id(id)? else {
            return Ok(false);
        };
        Ok(
            SnapshotFacts::load(&self.db, at)?.eval_decay(&fact, Some((config, context)))?
                != Decay::Ordinary,
        )
    }

    #[cfg(test)]
    pub(super) fn reconciliation_decay_binding_at(
        &self,
        id: i64,
        at: i64,
    ) -> Result<Option<TestDecay>> {
        let Some(fact) = self.load_page_fact_by_id(id)? else {
            return Ok(None);
        };
        Ok(TestDecay::from_decay(
            SnapshotFacts::load(&self.db, at)?.eval_decay_prefilter(&fact)?,
        ))
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestDecay(pub(super) Decay);

#[cfg(test)]
impl TestDecay {
    fn from_decay(d: Decay) -> Option<Self> {
        match d {
            Decay::Ordinary => None,
            other => Some(Self(other)),
        }
    }
    pub(super) const fn due_at(self) -> Option<i64> {
        match self.0 {
            Decay::Paced(_, due_at) => Some(due_at),
            _ => None,
        }
    }
    pub(super) const fn cadence(self) -> Option<i64> {
        match self.0 {
            Decay::Paced(cadence, _) => Some(cadence),
            _ => None,
        }
    }
    pub(super) const fn is_retired(self) -> bool {
        matches!(self.0, Decay::Retired)
    }
}
