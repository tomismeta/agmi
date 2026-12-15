//! Sanitized journal event cursor and streaming read surface.
use super::*;

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct JournalEvent {
    pub id: i64,
    pub at: i64,
    pub event: String,
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<i64>,
}

#[derive(Debug)]
pub(super) struct EventJournal {
    pub(super) database_id: String,
    pub(super) dispatch_sequence: i64,
    pub(super) file: fs::Metadata,
}

#[derive(Debug, Default)]
pub(crate) struct EventCursor {
    pub(super) journal: Option<EventJournal>,
    pub(super) after: i64,
    pub(super) observed_through: i64,
}

#[derive(Debug)]
pub(crate) struct EventPage {
    pub cursor: EventCursor,
    pub events: Vec<JournalEvent>,
    pub more: bool,
}

#[derive(Debug)]
pub(crate) enum EventCursorError {
    Replaced,
    Regressed,
    Gap,
}

impl std::fmt::Display for EventCursorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Replaced => "journal identity changed while following logs",
            Self::Regressed => "journal cursor regressed while following logs",
            Self::Gap => "retained journal history no longer covers the log cursor",
        })
    }
}

impl std::error::Error for EventCursorError {}

impl Store {
    /// Every page owns a short read snapshot, never a transaction across output
    /// or polling. An absent journal is itself a cursor: its first events must
    /// be read from ID 1 rather than taking another, potentially lossy tail.
    pub(crate) fn follow_events(
        config: &Config,
        cursor: Option<&EventCursor>,
        initial_limit: usize,
    ) -> Result<EventPage> {
        const PAGE_SIZE: i64 = 1000;
        let path = config.state_dir.join("state.sqlite3");
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(journal) = cursor.and_then(|cursor| cursor.journal.as_ref())
            && !before
                .as_ref()
                .is_some_and(|metadata| same_journal_file(&journal.file, metadata))
        {
            return Err(EventCursorError::Replaced.into());
        }
        let opened = Self::read_only(config).map_err(|error| {
            if cursor.and_then(|cursor| cursor.journal.as_ref()).is_some()
                && error.downcast_ref::<LaneControlError>().is_some()
            {
                error.context(EventCursorError::Replaced)
            } else {
                error
            }
        })?;
        let Some(store) = opened else {
            if before.is_some() {
                return Err(EventCursorError::Replaced.into());
            }
            return Ok(EventPage {
                cursor: EventCursor::default(),
                events: Vec::new(),
                more: false,
            });
        };
        let before = before.ok_or(EventCursorError::Replaced)?;
        let snapshot = store.db.unchecked_transaction()?;
        let (database_id, dispatch_sequence) = store.database_identity()?;
        if database_id.len() != 32
            || !database_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || dispatch_sequence < 0
        {
            bail!("invalid journal authority");
        }
        let high_water: i64 =
            snapshot.query_row("SELECT COALESCE(MAX(id),0) FROM events", [], |row| {
                row.get(0)
            })?;
        if high_water < 0 {
            return Err(EventCursorError::Regressed.into());
        }
        if let Some(cursor) = cursor {
            if let Some(journal) = &cursor.journal {
                if database_id != journal.database_id {
                    return Err(EventCursorError::Replaced.into());
                }
                if dispatch_sequence < journal.dispatch_sequence {
                    return Err(EventCursorError::Regressed.into());
                }
            }
            if high_water < cursor.observed_through {
                return Err(EventCursorError::Regressed.into());
            }
        }
        let after = match cursor {
            Some(cursor) => cursor.after,
            None if initial_limit == 0 => high_water,
            None => snapshot.query_row(
                "SELECT COALESCE(
                    (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1),
                    (SELECT MIN(id) FROM events),1)-1",
                [initial_limit.min(i64::MAX as usize) as i64 - 1],
                |row| row.get(0),
            )?,
        };
        let events = {
            let mut statement = snapshot.prepare(
                "SELECT id,at,code,kind,operation_id FROM events
                 WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3",
            )?;
            statement
                .query_map(params![after, high_water, PAGE_SIZE], |row| {
                    Ok(JournalEvent {
                        id: row.get(0)?,
                        at: row.get(1)?,
                        event: row.get(2)?,
                        kind: row.get(3)?,
                        operation_id: row.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut after = after;
        for event in &events {
            if after.checked_add(1) != Some(event.id) {
                return Err(EventCursorError::Gap.into());
            }
            after = event.id;
        }
        if events.is_empty() && after < high_water {
            return Err(EventCursorError::Gap.into());
        }
        snapshot.commit()?;
        let current = fs::symlink_metadata(&path).map_err(|_| EventCursorError::Replaced)?;
        if !same_journal_file(&before, &current) {
            return Err(EventCursorError::Replaced.into());
        }
        Ok(EventPage {
            cursor: EventCursor {
                journal: Some(EventJournal {
                    database_id,
                    dispatch_sequence,
                    file: before,
                }),
                after,
                observed_through: high_water,
            },
            events,
            more: after < high_water,
        })
    }

    pub(crate) fn events(&self, limit: usize) -> Result<Value> {
        let has_links = self.has_table("operation_links")?;
        let has_evidence = self.has_table("operation_evidence")?;
        let has_operations = self.has_table("operations")?;
        let has_risk = self.has_table("risk_admissions")?;
        let (link_cols, link_join) = if has_links {
            (
                "l.retry_of,l.payload_reused",
                "LEFT JOIN operation_links l ON l.operation_id=e.operation_id",
            )
        } else {
            ("NULL,NULL", "")
        };
        let (ev_cols, ev_join) = if has_evidence {
            (
                "oe.evidence,oe.observed_at,json_extract(CASE WHEN json_valid(oe.policy) THEN oe.policy ELSE '{}' END,'$.supersession_reason')",
                "LEFT JOIN operation_evidence oe ON oe.operation_id=e.operation_id",
            )
        } else {
            ("NULL,NULL,NULL", "")
        };
        let (op_cols, op_join) = if has_operations {
            (
                "o.state,o.job_id IS NOT NULL",
                "LEFT JOIN operations o ON o.id=e.operation_id",
            )
        } else {
            ("NULL,NULL", "")
        };
        let risk_col = if has_risk {
            "CASE WHEN e.code='participation_risk_admitted' AND e.operation_id IS NOT NULL THEN \
             (SELECT r.manual_grant_id IS NOT NULL FROM risk_admissions r \
              WHERE r.operation_id=e.operation_id ORDER BY r.dispatch_sequence DESC LIMIT 1) END"
        } else {
            "NULL"
        };
        let latest_ev_col = format!(
            "CASE WHEN e.operation_id IS NOT NULL THEN NOT EXISTS(\
             SELECT 1 FROM events later \
             WHERE later.operation_id=e.operation_id \
               AND later.id>e.id \
               AND later.code IN {EVIDENCE_BEARING_EVENTS_SQL}) ELSE 0 END"
        );
        let sql = format!(
            "SELECT e.at,e.code,e.kind,e.operation_id,{link_cols},{ev_cols},{op_cols},{risk_col},{latest_ev_col} \
             FROM events e {link_join} {ev_join} {op_join} \
             ORDER BY e.id DESC LIMIT ?1"
        );
        let mut stmt = self.db.prepare(&sql)?;
        let rows = stmt
            .query_map([limit.min(1000) as i64], |r| {
                let at: i64 = r.get(0)?;
                let code: String = r.get(1)?;
                let kind: Option<String> = r.get(2)?;
                let op_id: Option<i64> = r.get(3)?;
                let retry_of: Option<i64> = r.get(4)?;
                let payload_reused: Option<bool> = r.get(5)?;
                let evidence_raw: Option<String> = r.get(6)?;
                let evidence_observed_at: Option<i64> = r.get(7)?;
                let raw_supersession_reason: Option<String> = r.get(8)?;
                let op_state: Option<String> = r.get(9)?;
                let has_job_id = r.get::<_, Option<bool>>(10)?.unwrap_or(false);
                let manual_grant = r.get::<_, Option<bool>>(11)?.unwrap_or(false);
                let is_latest_evidence_event = r.get::<_, Option<bool>>(12)?.unwrap_or(false);
                let supersession_reason = (code == "request_no_longer_current")
                    .then(|| {
                        raw_supersession_reason
                            .as_deref()
                            .and_then(safe_supersession_reason)
                    })
                    .flatten();
                let evidence_attributable = is_latest_evidence_event
                    && evidence_observed_at.is_some_and(|obs| {
                        obs <= at && at.saturating_sub(obs) <= EVIDENCE_ATTRIBUTION_LAG_SECONDS
                    });
                let parsed_evidence = evidence_attributable
                    .then(|| ParsedEvidence::parse(evidence_raw.as_deref()))
                    .flatten();
                let diag = project_event_diagnostic(&EventContext {
                    code: &code,
                    retry_of,
                    op_state: op_state.as_deref(),
                    has_job_id,
                    manual_grant,
                    evidence: parsed_evidence.as_ref(),
                });
                let mut obj = json!({
                    "at": at,
                    "event": code,
                    "kind": kind,
                });
                if let Some(op_id) = op_id {
                    obj["operation_id"] = json!(op_id);
                }
                if let Some(origin_id) = retry_of {
                    obj["retry_of"] = json!(origin_id);
                    if let Some(reused) = payload_reused {
                        obj["payload_reused"] = json!(reused);
                    }
                }
                if let Some(stage) = diag.stage {
                    obj["stage"] = json!(stage);
                }
                if let Some(failure_class) = diag.failure_class {
                    obj["failure_class"] = json!(failure_class);
                }
                if let Some(body_failure) = diag.body_failure {
                    obj["body_failure"] = json!(body_failure);
                }
                if let Some(http_status) = diag.http_status {
                    obj["http_status"] = json!(http_status);
                }
                if let Some(retry_decision) = diag.retry_decision {
                    obj["retry_decision"] = json!(retry_decision);
                }
                if let Some(retry_reason) = diag.retry_reason {
                    obj["retry_reason"] = json!(retry_reason);
                }
                if let Some(sub_reason) = supersession_reason {
                    obj["supersession_reason"] = json!(sub_reason);
                }
                Ok(obj)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(json!(rows))
    }
}

const EVIDENCE_ATTRIBUTION_LAG_SECONDS: i64 = 1;

const EVIDENCE_BEARING_EVENTS_SQL: &str = "('dispatch_outcome_unknown','bound_job_poll_outcome_unknown','submission_backoff','submission_rejected','processed_submission_rejected','job_binding_mismatch','queued_job_expired','unbound_job_expiry','receipt_unresolved','receipt_rejected','submission_queued','transaction_included_unconfirmed','receipt_included','checkpoint_coverage_reported','receipt_final','mine_completed','unknown')";

struct ParsedEvidence {
    stage: Option<String>,
    status: Option<u16>,
    reason: Option<String>,
    error_category: Option<String>,
    shape: Option<String>,
    retry_after_present: bool,
}

impl ParsedEvidence {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let value: Value = serde_json::from_str(raw?).ok()?;
        let obj = value.as_object()?;
        let status = obj
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|code| u16::try_from(code).ok())
            .filter(|code| (100..=599).contains(code));
        Some(Self {
            stage: obj.get("stage").and_then(Value::as_str).map(str::to_owned),
            status,
            reason: obj.get("reason").and_then(Value::as_str).map(str::to_owned),
            error_category: obj
                .get("error_category")
                .and_then(Value::as_str)
                .map(str::to_owned),
            shape: obj.get("shape").and_then(Value::as_str).map(str::to_owned),
            retry_after_present: obj
                .get("retry_after_seconds")
                .and_then(Value::as_u64)
                .is_some(),
        })
    }
}

struct EventContext<'a> {
    code: &'a str,
    retry_of: Option<i64>,
    op_state: Option<&'a str>,
    has_job_id: bool,
    manual_grant: bool,
    evidence: Option<&'a ParsedEvidence>,
}

struct EventDiagnostic {
    stage: Option<&'static str>,
    failure_class: Option<&'static str>,
    body_failure: Option<&'static str>,
    http_status: Option<u16>,
    retry_decision: Option<&'static str>,
    retry_reason: Option<&'static str>,
}

fn event_stage(code: &str, has_job_id: bool) -> Option<&'static str> {
    match code {
        "dispatch_intent"
        | "dispatch_outcome_unknown"
        | "submission_backoff"
        | "submission_queued"
        | "submission_preflight_rejected"
        | "unbound_job_expiry"
        | "unknown"
        | "prepared_awaiting_dispatch_slot"
        | "prepared_awaiting_identity_permit"
        | "prepared_awaiting_admission"
        | "prepared_awaiting_effect_restriction" => Some("dispatch"),
        "bound_job_poll_outcome_unknown"
        | "job_pending"
        | "job_binding_mismatch"
        | "queued_job_expired"
        | "processed_submission_rejected" => Some("bound_poll"),
        "receipt_unresolved"
        | "receipt_included"
        | "receipt_rejected"
        | "checkpoint_coverage_reported"
        | "receipt_final" => Some("receipt_poll"),
        "submission_rejected" | "transaction_included_unconfirmed" | "mine_completed" => {
            Some(if has_job_id { "bound_poll" } else { "dispatch" })
        }
        "prepared"
        | "generating"
        | "generated"
        | "loop_active"
        | "prepared_awaiting_preflight_read"
        | "prepared_awaiting_preflight_backoff"
        | "prepared_awaiting_operation_backoff"
        | "model_result_captured"
        | "model_launch_unknown"
        | "model_unknown"
        | "model_abandoned"
        | "model_retry_deferred"
        | "executable_unavailable"
        | "request_no_longer_current"
        | "unsent_admission_closed"
        | "assignment_evidence_insufficient"
        | "invalid_solver_setup" => Some("preparation"),
        "participation_risk_admitted"
        | "participation_authorized"
        | "historical_refusal_retired" => Some("retry_policy"),
        _ if code.starts_with("answerloop_") || code.starts_with("select_invalid_") => {
            Some("preparation")
        }
        _ => None,
    }
}

fn evidence_matches_event(code: &str, stage: Option<&str>, evidence: &ParsedEvidence) -> bool {
    let expected_stage = match stage {
        Some("dispatch") => "submit",
        Some("bound_poll") => "bound_job",
        Some("receipt_poll") => "receipt",
        _ => return false,
    };
    if evidence.stage.as_deref() != Some(expected_stage) {
        return false;
    }
    let reason = evidence.reason.as_deref();
    match code {
        "dispatch_outcome_unknown" => !matches!(
            reason,
            Some("queued" | "included" | "completed" | "proven_not_accepted")
        ),
        "bound_job_poll_outcome_unknown" => !matches!(
            reason,
            Some("queued" | "included" | "completed" | "bound_job_expired")
        ),
        "submission_backoff" => reason == Some("proven_not_accepted"),
        "submission_rejected" => {
            !matches!(
                reason,
                Some(
                    "queued"
                        | "included"
                        | "completed"
                        | "proven_not_accepted"
                        | "transport_unknown"
                )
            ) && evidence
                .status
                .is_some_and(|status| (400..=499).contains(&status))
        }
        "processed_submission_rejected" => !matches!(
            reason,
            Some("queued" | "included" | "completed" | "bound_job_expired")
        ),
        "job_binding_mismatch" => reason == Some("job_binding_mismatch"),
        "queued_job_expired" | "unbound_job_expiry" => {
            reason == Some("bound_job_expired") || evidence.status == Some(408)
        }
        "receipt_unresolved" => reason == Some("unresolved"),
        "receipt_rejected" => reason == Some("rejected"),
        "submission_queued" => reason == Some("queued"),
        "transaction_included_unconfirmed" | "receipt_included" => reason == Some("included"),
        "checkpoint_coverage_reported" | "receipt_final" => reason == Some("checkpoint_reported"),
        "mine_completed" => reason == Some("completed"),
        _ => false,
    }
}

fn classify_evidence_failure(evidence: &ParsedEvidence) -> Option<&'static str> {
    match evidence.error_category.as_deref() {
        Some("timeout") => return Some("transport_timeout"),
        Some("connect") => return Some("transport_connect"),
        Some("body_interrupted") => return Some("transport_interrupted"),
        Some("request") => return Some("transport_error"),
        Some("response_too_large") => return Some("response_too_large"),
        Some("credential_echo_redacted") => return Some("credential_redacted"),
        Some(crate::protocol::BOUND_JOB_EXPIRY_CONFLICT) => return Some("conflict"),
        _ => {}
    }
    if let Some(
        crate::protocol::BOUND_JOB_EXPIRY_CONFLICT
        | "contradictory_acceptance"
        | "conflicting_error_codes"
        | "conflicting_transaction_identifiers"
        | "job_binding_mismatch",
    ) = evidence.reason.as_deref()
    {
        return Some("conflict");
    }
    match evidence.status {
        Some(429) => return Some("http_429"),
        Some(500..=599) => return Some("http_5xx"),
        Some(400..=499) => return Some("http_4xx"),
        Some(300..=399) => return Some("redirect_refused"),
        _ => {}
    }
    if evidence.error_category.as_deref() == Some("invalid_json") {
        return Some("invalid_json");
    }
    match evidence.error_category.as_deref() {
        Some(
            "rate_limited" | "accept_queue_full" | "grade_queue_full" | "answer_global_ceiling",
        ) => return Some("http_429"),
        Some(
            "service_unavailable"
            | "bad_gateway"
            | "gateway_timeout"
            | "upstream_error"
            | "endpoint_halted"
            | "halt_middleware"
            | "epoch_closing",
        ) => return Some("http_5xx"),
        Some(
            "authentication_rejected"
            | "permission_denied"
            | "not_found"
            | "request_timeout"
            | "gone"
            | "request_rejected",
        ) => return Some("http_4xx"),
        Some("redirect_refused") => return Some("redirect_refused"),
        _ => {}
    }
    match evidence.reason.as_deref() {
        Some("transport_unknown") => Some("transport_error"),
        Some(
            "response_shape_unknown"
            | "queued_identifier_missing"
            | "bound_job_state_unknown"
            | "bound_job_expiry_incomplete"
            | "route_success_missing"
            | "route_transaction_missing"
            | "mine_attestation_count_missing"
            | "route_result_unknown"
            | "unresolved",
        ) => Some("ambiguous_body"),
        _ if evidence.shape.as_deref() == Some("unavailable") => Some("ambiguous_body"),
        _ => None,
    }
}

fn project_event_diagnostic(ctx: &EventContext<'_>) -> EventDiagnostic {
    let stage = if ctx.code == "dispatch_outcome_unknown" && ctx.has_job_id {
        if ctx
            .evidence
            .is_some_and(|ev| evidence_matches_event(ctx.code, Some("dispatch"), ev))
        {
            Some("dispatch")
        } else {
            None
        }
    } else {
        event_stage(ctx.code, ctx.has_job_id)
    };
    let matched = ctx
        .evidence
        .filter(|ev| evidence_matches_event(ctx.code, stage, ev));
    let http_status = matched.and_then(|ev| ev.status);
    let (failure_class, retry_decision, retry_reason) = match ctx.code {
        "dispatch_outcome_unknown" => {
            let class = matched.and_then(classify_evidence_failure);
            let reason = if class == Some("conflict") {
                "contradictory_response_fenced"
            } else {
                "duplicate_risk_fenced"
            };
            (class, Some("fenced_unknown"), Some(reason))
        }
        "bound_job_poll_outcome_unknown" => {
            let class = matched.and_then(classify_evidence_failure);
            let reason = if matched.and_then(|ev| ev.reason.as_deref())
                == Some(crate::protocol::BOUND_JOB_EXPIRY_CONFLICT)
            {
                crate::protocol::BOUND_JOB_EXPIRY_CONFLICT
            } else {
                "bound_job_poll_uncertain"
            };
            (class, Some("fenced_unknown"), Some(reason))
        }
        "unknown" => (
            matched
                .and_then(classify_evidence_failure)
                .or(Some("cancelled")),
            Some("fenced_unknown"),
            Some("dispatch_interrupted_fenced"),
        ),
        "job_binding_mismatch" => (
            Some("conflict"),
            Some("fenced_unknown"),
            Some("job_binding_mismatch"),
        ),
        "unbound_job_expiry" => (
            Some("expired"),
            Some("fenced_unknown"),
            Some("unbound_job_expiry"),
        ),
        "submission_backoff" => {
            let class = matched
                .and_then(classify_evidence_failure)
                .or(Some("refused"));
            let reason = if matched.is_some_and(|ev| ev.retry_after_present) {
                "server_retry_floor"
            } else {
                "proven_not_accepted_backoff"
            };
            (class, Some("backoff_scheduled"), Some(reason))
        }
        "queued_job_expired" => (
            Some("expired"),
            Some("backoff_scheduled"),
            Some("queued_job_expired"),
        ),
        "receipt_unresolved" => (
            matched.and_then(classify_evidence_failure),
            Some("backoff_scheduled"),
            Some("receipt_poll_unresolved"),
        ),
        "submission_rejected" | "receipt_rejected" => (
            Some("refused"),
            Some("policy_blocked"),
            Some("terminal_rejection"),
        ),
        "processed_submission_rejected" => {
            if ctx.op_state == Some("unknown") {
                (
                    Some("refused"),
                    Some("fenced_unknown"),
                    Some("processed_rejection_uncertain"),
                )
            } else {
                (
                    Some("refused"),
                    Some("policy_blocked"),
                    Some("terminal_rejection"),
                )
            }
        }
        "submission_preflight_rejected" => (
            Some("preflight_rejected"),
            Some("policy_blocked"),
            Some("submission_preflight_rejected"),
        ),
        "submission_queued" => (None, Some("accepted_no_retry"), Some("job_bound")),
        "job_pending" => (None, Some("accepted_no_retry"), Some("bound_job_pending")),
        "transaction_included_unconfirmed" => (
            None,
            Some("accepted_no_retry"),
            Some("transaction_included"),
        ),
        "receipt_included" => (None, Some("accepted_no_retry"), Some("receipt_included")),
        "checkpoint_coverage_reported" | "receipt_final" => {
            (None, Some("accepted_no_retry"), Some("checkpoint_final"))
        }
        "mine_completed" => (None, Some("accepted_no_retry"), Some("mine_completed")),
        "participation_risk_admitted" => {
            let decision = if ctx.retry_of.is_some() {
                "eligible_linked_retry"
            } else {
                "accepted_no_retry"
            };
            let reason = if ctx.manual_grant {
                "manual_grant_authorized"
            } else if ctx.retry_of.is_some() {
                "uncertain_answer_retry_policy"
            } else {
                "participation_risk_policy"
            };
            (None, Some(decision), Some(reason))
        }
        "participation_authorized" => (None, None, Some("manual_grant_authorized")),
        "historical_refusal_retired" => (
            Some("refused"),
            Some("policy_blocked"),
            Some("historical_refusal_retired"),
        ),
        "prepared" | "generating" | "loop_active" | "dispatch_intent" if ctx.retry_of.is_some() => {
            (
                None,
                Some("eligible_linked_retry"),
                Some("uncertain_answer_retry_policy"),
            )
        }
        "prepared_awaiting_preflight_read" => {
            (None, Some("waiting"), Some("preflight_read_pending"))
        }
        "prepared_awaiting_preflight_backoff" => {
            (None, Some("waiting"), Some("preflight_discovery_backoff"))
        }
        "prepared_awaiting_operation_backoff" => (None, Some("waiting"), Some("operation_backoff")),
        "prepared_awaiting_dispatch_slot" => (None, Some("waiting"), Some("dispatch_slot_busy")),
        "prepared_awaiting_identity_permit" => {
            (None, Some("waiting"), Some("identity_permit_pending"))
        }
        "prepared_awaiting_admission" => (None, Some("waiting"), Some("admission_closed")),
        "prepared_awaiting_effect_restriction" => {
            (None, Some("waiting"), Some("effect_restriction_active"))
        }
        "unsent_admission_closed" => (
            Some("cancelled"),
            Some("policy_blocked"),
            Some("admission_closed"),
        ),
        "request_no_longer_current" => (
            Some("cancelled"),
            Some("policy_blocked"),
            Some("request_superseded"),
        ),
        "model_launch_unknown" | "model_unknown" => (
            Some("model_unknown"),
            Some("fenced_unknown"),
            Some("model_outcome_unknown"),
        ),
        "model_retry_deferred" => (
            None,
            Some("backoff_scheduled"),
            Some("model_retry_cooldown"),
        ),
        "model_abandoned" => (
            Some("cancelled"),
            Some("policy_blocked"),
            Some("model_abandoned"),
        ),
        "executable_unavailable" | "invalid_solver_setup" => (
            Some("preparation_failed"),
            Some("policy_blocked"),
            Some("solver_unavailable"),
        ),
        "answerloop_aborted_budget" => (
            Some("cancelled"),
            Some("retry_exhausted"),
            Some("answerloop_budget_exhausted"),
        ),
        _ => (None, None, None),
    };
    let body_failure = matched
        .filter(|ev| {
            ev.error_category.as_deref() == Some("invalid_json")
                && failure_class != Some("invalid_json")
        })
        .map(|_| "invalid_json");
    EventDiagnostic {
        stage,
        failure_class,
        body_failure,
        http_status,
        retry_decision,
        retry_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_fixture() -> (tempfile::TempDir, Store) {
        let temp = tempfile::tempdir().unwrap();
        let config = Config {
            state_dir: temp.path().join("state"),
            ..Config::default()
        };
        let store = Store::open(&config).unwrap();
        (temp, store)
    }

    #[test]
    fn events_project_sanitized_stage_failure_retry_and_lineage_without_leaking_raw_strings() {
        let (_temp, store) = event_fixture();
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,created_at,updated_at)
                 VALUES (1,'answer','8:fp','unknown','{}',NULL,0,'rev',100,100),
                        (2,'answer','8:fp','confirmed','{}','secret-job-bearer-canary',0,'rev',110,120)",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (2,1,1)",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,evidence,observed_at)
                 VALUES (1,?1,100),(2,?2,120)",
                params![
                    json!({
                        "stage": "submit",
                        "route": "answer",
                        "status": 503,
                        "reason": "response_shape_unknown",
                        "shape": "unavailable",
                        "error_category": "invalid_json",
                        "raw_secret": "https://secret.invalid/?token=never-leak"
                    })
                    .to_string(),
                    json!({
                        "stage": "receipt",
                        "route": "answer",
                        "status": 200,
                        "reason": "included",
                        "shape": "object"
                    })
                    .to_string(),
                ],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (100,'dispatch_outcome_unknown','answer',1),
                        (110,'prepared','answer',2),
                        (111,'participation_risk_admitted','answer',2),
                        (112,'bound_job_poll_outcome_unknown','answer',2),
                        (120,'receipt_included','answer',2)",
                [],
            )
            .unwrap();

        let rows = store.events(20).unwrap();
        let encoded = rows.to_string();
        assert!(!encoded.contains("secret-job-bearer-canary"));
        assert!(!encoded.contains("secret.invalid"));
        assert!(!encoded.contains("never-leak"));

        let list = rows.as_array().unwrap();
        let find = |code: &str, op_id: i64| {
            list.iter()
                .find(|row| row["event"] == code && row["operation_id"] == op_id)
                .expect("expected event row")
        };

        let dispatch_unknown = find("dispatch_outcome_unknown", 1);
        assert_eq!(dispatch_unknown["stage"], "dispatch");
        assert_eq!(dispatch_unknown["failure_class"], "http_5xx");
        assert_eq!(dispatch_unknown["body_failure"], "invalid_json");
        assert_eq!(dispatch_unknown["http_status"], 503);
        assert_eq!(dispatch_unknown["retry_decision"], "fenced_unknown");
        assert_eq!(dispatch_unknown["retry_reason"], "duplicate_risk_fenced");
        assert!(dispatch_unknown.get("retry_of").is_none());

        // HTTP 200 with invalid_json stays primary failure_class="invalid_json" without duplicate body_failure.
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,created_at,updated_at)
                 VALUES (3,'answer','9:fp','unknown','{}',NULL,0,'rev',130,130)",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,evidence,observed_at)
                 VALUES (3,?1,130)",
                params![
                    json!({
                        "stage": "submit",
                        "route": "answer",
                        "status": 200,
                        "reason": "response_shape_unknown",
                        "shape": "unavailable",
                        "error_category": "invalid_json"
                    })
                    .to_string()
                ],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO events(at,code,kind,operation_id) VALUES (130,'dispatch_outcome_unknown','answer',3)",
                [],
            )
            .unwrap();
        let rows_with_200 = store.events(20).unwrap();
        let ok_bad_json = rows_with_200
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation_id"] == 3 && r["event"] == "dispatch_outcome_unknown")
            .expect("200 invalid_json event");
        assert_eq!(ok_bad_json["failure_class"], "invalid_json");
        assert!(ok_bad_json.get("body_failure").is_none());
        assert_eq!(ok_bad_json["http_status"], 200);

        let retry_prepared = find("prepared", 2);
        assert_eq!(retry_prepared["retry_of"], 1);
        assert_eq!(retry_prepared["payload_reused"], true);
        assert_eq!(retry_prepared["stage"], "preparation");
        assert_eq!(retry_prepared["retry_decision"], "eligible_linked_retry");
        assert_eq!(
            retry_prepared["retry_reason"],
            "uncertain_answer_retry_policy"
        );

        let risk = find("participation_risk_admitted", 2);
        assert_eq!(risk["retry_of"], 1);
        assert_eq!(risk["stage"], "retry_policy");
        assert_eq!(risk["retry_decision"], "eligible_linked_retry");
        assert_eq!(risk["retry_reason"], "uncertain_answer_retry_policy");

        // Op #2 later recovered via receipt poll (`stage: receipt, status: 200`);
        // its earlier `bound_job_poll_outcome_unknown` must NOT borrow that 200 status.
        let bound_unknown = find("bound_job_poll_outcome_unknown", 2);
        assert_eq!(bound_unknown["retry_of"], 1);
        assert_eq!(bound_unknown["stage"], "bound_poll");
        assert_eq!(bound_unknown["retry_decision"], "fenced_unknown");
        assert_eq!(bound_unknown["retry_reason"], "bound_job_poll_uncertain");
        assert!(bound_unknown.get("http_status").is_none());
        assert!(bound_unknown.get("failure_class").is_none());

        let receipt_ok = find("receipt_included", 2);
        assert_eq!(receipt_ok["retry_of"], 1);
        assert_eq!(receipt_ok["stage"], "receipt_poll");
        assert_eq!(receipt_ok["http_status"], 200);
        assert_eq!(receipt_ok["retry_decision"], "accepted_no_retry");
        assert_eq!(receipt_ok["retry_reason"], "receipt_included");
        assert!(receipt_ok.get("failure_class").is_none());
    }

    #[test]
    fn events_do_not_inherit_later_overwritten_evidence_or_mislabel_legacy_bound_dispatch_unknown()
    {
        let (_temp, store) = event_fixture();
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,created_at,updated_at)
                 VALUES (10,'answer','9:fp','unknown','{}','job-10',0,'rev',1000,1060),
                        (11,'answer','9:fp','unknown','{}','job-11',0,'rev',1000,1000),
                        (12,'answer','9:fp','unknown','{}','job-12',0,'rev',1000,1001)",
                [],
            )
            .unwrap();
        // Op #10: bound_job_poll_outcome_unknown at t=1000 (originally 503), silently overwritten
        // by a later 404 poll at t=1060 without emitting a new state-transition event.
        // Op #11: legacy v0.4.4 `dispatch_outcome_unknown` on a bound job without attributable
        // dispatch (`stage: "submit"`) evidence (bound_job evidence at same timestamp).
        // Op #12: same-second later evidence-bearing event supersedes earlier event's attribution.
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,evidence,observed_at)
                 VALUES (10,?1,1060),(11,?2,1000),(12,?3,1001)",
                params![
                    json!({
                        "stage": "bound_job",
                        "route": "answer",
                        "status": 404,
                        "reason": "not_found",
                        "error_category": "not_found",
                        "shape": "object"
                    })
                    .to_string(),
                    json!({
                        "stage": "bound_job",
                        "route": "answer",
                        "status": 503,
                        "reason": "response_shape_unknown",
                        "error_category": "service_unavailable",
                        "shape": "unavailable"
                    })
                    .to_string(),
                    json!({
                        "stage": "bound_job",
                        "route": "answer",
                        "status": 404,
                        "reason": "not_found",
                        "error_category": "not_found",
                        "shape": "object"
                    })
                    .to_string(),
                ],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO events(at,code,kind,operation_id)
                 VALUES (1000,'bound_job_poll_outcome_unknown','answer',10),
                        (1000,'dispatch_outcome_unknown','answer',11),
                        (1000,'bound_job_poll_outcome_unknown','answer',12),
                        (1001,'processed_submission_rejected','answer',12)",
                [],
            )
            .unwrap();

        let rows = store.events(20).unwrap();
        let list = rows.as_array().unwrap();
        let find = |code: &str, op_id: i64| {
            list.iter()
                .find(|row| row["event"] == code && row["operation_id"] == op_id)
                .expect("expected event row")
        };

        // 1. Overwritten 404 evidence at t=1060 must NOT attach to t=1000 unknown poll event.
        let op10 = find("bound_job_poll_outcome_unknown", 10);
        assert_eq!(op10["stage"], "bound_poll");
        assert_eq!(op10["retry_decision"], "fenced_unknown");
        assert_eq!(op10["retry_reason"], "bound_job_poll_uncertain");
        assert!(op10.get("http_status").is_none());
        assert!(op10.get("failure_class").is_none());

        // 2. Legacy v0.4.4 bound `dispatch_outcome_unknown` without attributable "submit"
        // evidence must omit `stage` rather than claiming `stage="dispatch"`.
        let op11 = find("dispatch_outcome_unknown", 11);
        assert!(op11.get("stage").is_none());
        assert!(op11.get("http_status").is_none());
        assert!(op11.get("failure_class").is_none());
        assert_eq!(op11["retry_decision"], "fenced_unknown");
        assert_eq!(op11["retry_reason"], "duplicate_risk_fenced");

        // 3. Earlier event on op #12 must NOT inherit later event's 404 evidence even within 1s.
        let op12_early = find("bound_job_poll_outcome_unknown", 12);
        assert_eq!(op12_early["stage"], "bound_poll");
        assert!(op12_early.get("http_status").is_none());
        assert!(op12_early.get("failure_class").is_none());

        let op12_late = find("processed_submission_rejected", 12);
        assert_eq!(op12_late["stage"], "bound_poll");
        assert_eq!(op12_late["http_status"], 404);

        // 4. Even a +1s future overwrite (e.g. 1-second zero-jitter retry) must NOT attach
        // retroactively to an earlier event at t=1000.
        store
            .db
            .execute(
                "UPDATE operation_evidence SET observed_at=1001 WHERE operation_id=10",
                [],
            )
            .unwrap();
        let rows_future = store.events(20).unwrap();
        let op10_future = rows_future
            .as_array()
            .unwrap()
            .iter()
            .find(|row| {
                row["event"] == "bound_job_poll_outcome_unknown" && row["operation_id"] == 10
            })
            .expect("op 10 row");
        assert!(op10_future.get("http_status").is_none());
        assert!(op10_future.get("failure_class").is_none());
    }

    #[test]
    fn wave2_wait_transitions_dedup_no_work_revision_bump_and_supersession_allowlist() {
        let (_temp, mut store) = event_fixture();
        store
            .db
            .execute("UPDATE control SET paused=0 WHERE singleton=1", [])
            .unwrap();
        let control = store.control().unwrap();
        let op = store
            .seed_operation_for_test(
                LaneId::Answer,
                "9:fp-wait",
                "prepared",
                &json!({"solver":{"kind":"answer","epoch":9}}),
                control,
                "rev",
            )
            .unwrap();
        let rev_before = store.work_revision().unwrap();
        let wait_codes = [
            (
                "prepared_awaiting_preflight_read",
                "preparation",
                "preflight_read_pending",
            ),
            (
                "prepared_awaiting_preflight_backoff",
                "preparation",
                "preflight_discovery_backoff",
            ),
            (
                "prepared_awaiting_operation_backoff",
                "preparation",
                "operation_backoff",
            ),
            (
                "prepared_awaiting_dispatch_slot",
                "dispatch",
                "dispatch_slot_busy",
            ),
            (
                "prepared_awaiting_identity_permit",
                "dispatch",
                "identity_permit_pending",
            ),
            (
                "prepared_awaiting_admission",
                "dispatch",
                "admission_closed",
            ),
            (
                "prepared_awaiting_effect_restriction",
                "dispatch",
                "effect_restriction_active",
            ),
        ];
        for (code, _, _) in wait_codes {
            assert!(
                store
                    .record_operation_wait_transition(op.id, LaneId::Answer, code)
                    .unwrap(),
                "first transition to {code} must record"
            );
            assert!(
                !store
                    .record_operation_wait_transition(op.id, LaneId::Answer, code)
                    .unwrap(),
                "duplicate transition to {code} must deduplicate"
            );
        }
        assert!(
            store
                .record_operation_wait_transition(op.id, LaneId::Answer, "bogus_code")
                .is_err()
        );
        let rev_after = store.work_revision().unwrap();
        assert_eq!(
            rev_before, rev_after,
            "prepared wait transitions must never bump work_revision"
        );

        // Retire with typed supersession reason and verify non-allowlisted raw policy strings never leak.
        let binding = store.operation_binding(&op).unwrap();
        store
            .retire_unsent_with_detail(&binding, "request_no_longer_current", Some("epoch_changed"))
            .unwrap();
        let events = store.events(50).unwrap();
        let list = events.as_array().unwrap();
        for (code, expected_stage, expected_reason) in wait_codes {
            let matches: Vec<&Value> = list
                .iter()
                .filter(|r| r["event"] == code && r["operation_id"] == op.id)
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "expected exactly 1 deduplicated row for {code}"
            );
            assert_eq!(matches[0]["stage"], expected_stage);
            assert_eq!(matches[0]["retry_decision"], "waiting");
            assert_eq!(matches[0]["retry_reason"], expected_reason);
            assert!(matches[0].get("supersession_reason").is_none());
        }
        let retired = list
            .iter()
            .find(|r| r["event"] == "request_no_longer_current" && r["operation_id"] == op.id)
            .expect("retired event");
        assert_eq!(retired["retry_decision"], "policy_blocked");
        assert_eq!(retired["retry_reason"], "request_superseded");
        assert_eq!(retired["supersession_reason"], "epoch_changed");

        // Injected non-allowlisted supersession_reason in damaged DB must be dropped cleanly.
        store
            .db
            .execute(
                "UPDATE operation_evidence SET policy=?1 WHERE operation_id=?2",
                params![
                    json!({"supersession_reason": "https://secret.invalid/?tok=leak"}).to_string(),
                    op.id
                ],
            )
            .unwrap();
        let sanitized = store.events(50).unwrap();
        assert!(!sanitized.to_string().contains("secret.invalid"));
        let sanitized_retired = sanitized
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["event"] == "request_no_longer_current" && r["operation_id"] == op.id)
            .unwrap();
        assert!(sanitized_retired.get("supersession_reason").is_none());
    }
}
