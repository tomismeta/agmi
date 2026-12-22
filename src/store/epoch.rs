use super::*;
use crate::protocol::reports::ReportInterest;

pub(super) fn analyze_answer_row_naturalness(
    raw_ctx: Option<&str>,
) -> Option<crate::answerloop::AnswerNaturalnessReport> {
    let ctx: Value = serde_json::from_str(raw_ctx?).ok()?;
    let ans = ctx["answer"].as_str().filter(|s| !s.trim().is_empty())?;
    let words: Vec<String> = ctx["words"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    if words.is_empty() {
        return None;
    }
    let history: Vec<String> = ctx["history"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Some(crate::answerloop::analyze_answer_naturalness(
        ans, &words, &history,
    ))
}

fn sanitize_public_route_token(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains(":/")
    {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-'))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn sanitize_public_requested_route(raw_json: &str) -> Option<Value> {
    let parsed: Value = serde_json::from_str(raw_json).ok()?;
    let harness = sanitize_public_route_token(parsed["harness"].as_str());
    let provider = sanitize_public_route_token(parsed["provider"].as_str());
    let model = sanitize_public_route_token(parsed["model"].as_str());
    let reasoning_effort = sanitize_public_route_token(parsed["reasoning_effort"].as_str());
    if harness.is_none() && provider.is_none() && model.is_none() && reasoning_effort.is_none() {
        return None;
    }
    Some(json!({
        "harness": harness,
        "provider": provider,
        "model": model,
        "reasoning_effort": reasoning_effort,
    }))
}

#[derive(Default)]
struct UsageAccumulator {
    reported_calls: u64,
    output_reported_calls: u64,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cache_read_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
}

impl UsageAccumulator {
    fn add(&mut self, usage: &crate::solver::contract::NativeUsageEvidence) {
        if usage.is_empty() {
            return;
        }
        self.reported_calls = self.reported_calls.saturating_add(1);
        if usage.output_tokens.is_some() {
            self.output_reported_calls = self.output_reported_calls.saturating_add(1);
        }
        let acc = |dst: &mut Option<u64>, src: Option<u64>| {
            if let Some(v) = src {
                *dst = Some(dst.unwrap_or(0).saturating_add(v));
            }
        };
        acc(&mut self.input_tokens, usage.input_tokens);
        acc(&mut self.output_tokens, usage.output_tokens);
        acc(&mut self.cache_read_tokens, usage.cache_read_tokens);
        acc(&mut self.cache_write_tokens, usage.cache_write_tokens);
        acc(&mut self.reasoning_tokens, usage.reasoning_tokens);
    }

    fn to_json(&self, executed_calls: u64) -> Option<Value> {
        if self.reported_calls == 0 {
            return None;
        }
        let mut map = serde_json::Map::new();
        map.insert("reported_calls".into(), json!(self.reported_calls));
        map.insert("executed_calls".into(), json!(executed_calls));
        for (key, val) in [
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("cache_read_tokens", self.cache_read_tokens),
            ("cache_write_tokens", self.cache_write_tokens),
            ("reasoning_tokens", self.reasoning_tokens),
        ] {
            if let Some(n) = val {
                map.insert(key.into(), json!(n));
            }
        }
        Some(Value::Object(map))
    }
}

pub(super) fn sanitize_timeout_attribution(raw: Option<&Value>) -> Option<Value> {
    let obj = raw?.as_object()?;
    let limit = match obj.get("controlling_limit").and_then(Value::as_str)? {
        "slot_timeout" => "slot_timeout",
        "wall_headroom" => "wall_headroom",
        "monotonic_headroom" => "monotonic_headroom",
        _ => return None,
    };
    let adapter = match obj.get("adapter").and_then(Value::as_str)? {
        "omp" => "omp",
        "hermes" => "hermes",
        "openclaw" => "openclaw",
        "spool" => "spool",
        _ => return None,
    };
    let stage = match obj.get("stage").and_then(Value::as_str)? {
        "pitch" => "pitch",
        "sharpen" => "sharpen",
        "select" => "select",
        "answer" => "answer",
        "judge" => "judge",
        _ => return None,
    };
    Some(json!({
        "controlling_limit": limit,
        "adapter": adapter,
        "stage": stage,
    }))
}

fn sanitize_select_rationale_length(raw: Option<&Value>) -> Option<(u64, Option<u64>)> {
    let obj = raw?.as_object()?;
    let chars = obj
        .get("select_rationale_chars")
        .and_then(Value::as_u64)
        .filter(|&n| (1..=1_000_000).contains(&n))?;
    let limit = obj
        .get("select_rationale_limit")
        .and_then(Value::as_u64)
        .filter(|&n| (1..=100_000).contains(&n));
    Some((chars, limit))
}

pub(super) fn usage_coverage_label(
    reported_calls: u64,
    executed_calls: u64,
) -> Option<&'static str> {
    if executed_calls == 0 {
        None
    } else if reported_calls == 0 {
        Some("unavailable")
    } else if reported_calls >= executed_calls {
        Some("complete")
    } else {
        Some("partial")
    }
}

pub(super) fn unknown_artifact_reason<'a>(
    outcome: &str,
    reason: Option<&'a str>,
) -> Option<&'a str> {
    reason.filter(|code| {
        outcome == "unknown"
            && matches!(
                *code,
                "artifact_json_invalid"
                    | "artifact_select_invalid"
                    | "native_artifact_invalid"
                    | "protocol_output_invalid"
                    | "artifact_version_mismatch"
                    | "artifact_request_id_mismatch"
                    | "artifact_request_digest_mismatch"
                    | "artifact_kind_mismatch"
            )
    })
}

pub(super) struct AnswerLoopObservabilityInput {
    pub(super) executed_calls: u64,
    pub(super) reported_calls: u64,
    pub(super) output_reported_calls: u64,
    pub(super) output_tokens: Option<u64>,
    pub(super) duration_seconds: Option<u64>,
    pub(super) max_slot_duration_seconds: Option<u64>,
    pub(super) invalid_slot_count: u64,
    pub(super) unknown_artifact_count: u64,
    pub(super) select_tie_count: u64,
}

/// Read-only, coverage-aware soft cost/latency highlights shared by `epoch` and `health --summary`.
/// Never fabricates zero usage when telemetry is missing and never gates admission or health.
pub(super) fn build_answerloop_observability(input: &AnswerLoopObservabilityInput) -> Value {
    let coverage = usage_coverage_label(input.reported_calls, input.executed_calls);
    let output_complete =
        input.executed_calls > 0 && input.output_reported_calls >= input.executed_calls;
    let mut highlights: Vec<&'static str> = Vec::new();
    if matches!(coverage, Some("partial" | "unavailable")) {
        highlights.push("missing_usage_telemetry");
    }
    if input.max_slot_duration_seconds.is_some_and(|s| s >= 90) {
        highlights.push("slow_slot");
    }
    if input.invalid_slot_count >= 2 {
        highlights.push("high_invalid_slots");
    }
    if input.unknown_artifact_count > 0 {
        highlights.push("unknown_artifact");
    }
    if output_complete && input.output_tokens.is_some_and(|t| t >= 6_000) {
        highlights.push("high_output_tokens");
    }
    if input.select_tie_count >= 2 {
        highlights.push("high_select_ties");
    }
    let mut obj = serde_json::Map::new();
    obj.insert(
        "usage_coverage".into(),
        json!(coverage.unwrap_or("not_applicable")),
    );
    obj.insert("reported_calls".into(), json!(input.reported_calls));
    obj.insert("executed_calls".into(), json!(input.executed_calls));
    if let Some(d) = input.duration_seconds {
        obj.insert("duration_seconds".into(), json!(d));
    }
    if let Some(m) = input.max_slot_duration_seconds {
        obj.insert("max_slot_duration_seconds".into(), json!(m));
    }
    if let Some(out) = input.output_tokens {
        obj.insert("output_tokens".into(), json!(out));
    }
    if input.unknown_artifact_count > 0 {
        obj.insert(
            "unknown_artifact_count".into(),
            json!(input.unknown_artifact_count),
        );
    }
    obj.insert("highlights".into(), json!(highlights));
    Value::Object(obj)
}

pub(super) fn sanitize_observed_usage(
    raw_json: Option<&str>,
) -> Option<crate::solver::contract::NativeUsageEvidence> {
    let parsed: Value = serde_json::from_str(raw_json?).ok()?;
    crate::solver::contract::parse_usage(parsed.get("usage")?, None)
}

fn sanitize_model_attempt_usage(raw_json: Option<&str>) -> Option<Value> {
    let parsed: Value = serde_json::from_str(raw_json?).ok()?;
    let usage =
        crate::solver::contract::parse_usage(parsed.pointer("/completion/reported/usage")?, None)?;
    let mut acc = UsageAccumulator::default();
    acc.add(&usage);
    let mut obj = acc.to_json(1)?;
    if let Some(scope) = usage.scope {
        obj["scope"] = json!(scope);
    }
    Some(obj)
}

fn sanitize_public_observed_route(raw_json: Option<&str>) -> Option<Value> {
    let parsed: Value = serde_json::from_str(raw_json?).ok()?;
    // Null-honest projection: never substitute requested model/provider into observed fields.
    let provider = sanitize_public_route_token(parsed["provider"].as_str());
    let model = sanitize_public_route_token(parsed["model"].as_str());
    let winner_provider = sanitize_public_route_token(parsed["winner_provider"].as_str());
    let winner_model = sanitize_public_route_token(parsed["winner_model"].as_str());
    let reasoning_effort = sanitize_public_route_token(parsed["reasoning_effort"].as_str());
    if provider.is_none()
        && model.is_none()
        && winner_provider.is_none()
        && winner_model.is_none()
        && reasoning_effort.is_none()
    {
        return None;
    }
    Some(json!({
        "provider": provider,
        "model": model,
        "winner_provider": winner_provider,
        "winner_model": winner_model,
        "reasoning_effort": reasoning_effort,
    }))
}

pub(super) fn sanitize_public_stage(raw: &str) -> &'static str {
    match raw {
        "pitch" => "pitch",
        "sharpen" => "sharpen",
        "select" => "select",
        _ => "unknown",
    }
}

fn naturalness_lint_tags(
    report: Option<&crate::answerloop::AnswerNaturalnessReport>,
) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if let Some(r) = report {
        if r.one_word_sentence_triplet {
            tags.push("one_word_sentence_triplet");
        }
        if r.crammed_all_words_single_sentence {
            tags.push("crammed_all_words_single_sentence");
        }
        if r.high_history_overlap {
            tags.push("high_history_overlap");
        }
    }
    tags
}

fn sanitize_public_slot_outcome(raw: &str) -> &'static str {
    match raw {
        "pending" => "pending",
        "captured" => "captured",
        "invalid" => "invalid",
        "not_started" => "not_started",
        "unknown" => "unknown",
        "skipped" => "skipped",
        _ => "unknown",
    }
}

pub(super) fn sanitize_public_stop_reason(raw: Option<&str>) -> Option<&'static str> {
    let value = raw.filter(|s| !s.is_empty())?;
    Some(match value {
        "plan_completed" => "plan_completed",
        "incumbent_kept_after_slot_unknown" => "incumbent_kept_after_slot_unknown",
        "deadline_reached_with_incumbent" => "deadline_reached_with_incumbent",
        "prelaunch_stopped_select" => "prelaunch_stopped_select",
        "prelaunch_stopped_additional_pitches" => "prelaunch_stopped_additional_pitches",
        "prelaunch_stopped_sharpen" => "prelaunch_stopped_sharpen",
        "budget_headroom_exhausted" => "budget_headroom_exhausted",
        "aborted_unknown" => "aborted_unknown",
        "aborted_deadline" => "aborted_deadline",
        "aborted_prelaunch" => "aborted_prelaunch",
        "aborted_budget" => "aborted_budget",
        "no_valid_candidate" => "no_valid_candidate",
        "retired" => "retired",
        "invalidated" => "invalidated",
        "interrupted_recovery" => "interrupted_recovery",
        _ => "unknown_reason",
    })
}

pub(crate) struct EpochPageQuery<'a> {
    pub(crate) config: Option<&'a Config>,
    pub(crate) work: u64,
    pub(crate) exact_work: bool,
    pub(crate) matches: &'a [String],
    pub(crate) before: Option<i64>,
    pub(crate) limit: usize,
    pub(crate) private: bool,
}

impl Store {
    /// Fill remaining bounded transaction interest from global history, preserving any
    /// selected-page bindings already prioritized by the caller.
    pub(crate) fn epoch_interest_into(&self, interest: &mut ReportInterest) -> Result<()> {
        let mut query = self.db.prepare("SELECT kind,txid,json_extract(request,'$.solver.assignment') FROM operations WHERE txid IS NOT NULL OR kind='judge' ORDER BY id DESC LIMIT 4097")?;
        let mut rows = query.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > 4096 {
                interest.truncated = true;
                break;
            }
            let kind: String = row.get(0)?;
            let tx: Option<String> = row.get(1)?;
            let candidate: Option<String> = row.get(2)?;
            if kind == "answer"
                && let Some(tx) = tx
            {
                interest.add_answer(&tx);
            }
            if kind == "judge"
                && let Some(cand) = candidate
            {
                interest.add_candidate(&cand);
            }
        }
        Ok(())
    }

    /// Highest locally recorded work epoch in `operations` (strictly by numeric
    /// epoch, never by wall clock, last-updated row, or close cache).
    pub(crate) fn latest_work_epoch(&self) -> Result<Option<u64>> {
        let strict_epoch = sql_strict_solver_epoch_expr("request");
        let sql = format!(
            "SELECT MAX({strict_epoch}) FROM operations
             WHERE {strict_epoch} IS NOT NULL
               AND json_extract(CASE WHEN json_valid(request) THEN request ELSE '{{}}' END,'$.solver.kind')=kind"
        );
        let latest: Option<i64> = self.db.query_row(&sql, [], |row| row.get(0))?;
        Ok(latest.and_then(|v| u64::try_from(v).ok()))
    }

    /// Distinct locally recorded work epochs in descending numeric order, bounded to `limit`.
    pub(crate) fn recent_work_epochs(&self, limit: usize) -> Result<Vec<u64>> {
        let strict_epoch = sql_strict_solver_epoch_expr("request");
        let sql = format!(
            "SELECT DISTINCT {strict_epoch} AS ep FROM operations
             WHERE {strict_epoch} IS NOT NULL
               AND json_extract(CASE WHEN json_valid(request) THEN request ELSE '{{}}' END,'$.solver.kind')=kind
             ORDER BY ep DESC LIMIT ?1"
        );
        let mut stmt = self.db.prepare(&sql)?;
        let rows = stmt
            .query_map([i64::try_from(limit).unwrap_or(20)], |row| {
                row.get::<_, i64>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|v| u64::try_from(v).ok())
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn epoch_page(
        &self,
        work: u64,
        exact_work: bool,
        matches: &[String],
        before: Option<i64>,
        limit: usize,
        private: bool,
    ) -> Result<Value> {
        self.epoch_page_with_config(EpochPageQuery {
            config: None,
            work,
            exact_work,
            matches,
            before,
            limit,
            private,
        })
    }

    pub(crate) fn epoch_page_with_config(&self, query: EpochPageQuery<'_>) -> Result<Value> {
        let EpochPageQuery {
            config,
            work,
            exact_work,
            matches,
            before,
            limit,
            private,
        } = query;
        let matches = serde_json::to_string(matches)?;
        let strict_epoch = sql_strict_solver_epoch_expr("o.request");
        let has_links = self.has_table("operation_links")?;
        let has_timing = self.has_table("operation_timing")?;
        let has_events = self.has_table("events")?;
        let has_restrictions = self.has_table("request_restrictions")?;
        let has_read_state = self.has_table("read_state")?;
        let id_keys = inspection::diagnostic_identity_keys(self);
        let snapshot_at = now();
        let (snapshot, snapshot_unavailable) =
            match inspection::SnapshotFacts::load(&self.db, snapshot_at) {
                Ok(snapshot) => (Some(snapshot), false),
                Err(_) => (None, true),
            };
        let lane_contexts = match (config, snapshot.as_ref()) {
            (Some(cfg), Some(_)) => {
                let accounting = accounting::AccountingReadSnapshot::load(&self.db, cfg)?;
                Some([
                    self.remote_work_context(cfg, LaneId::Answer, snapshot_at, &accounting)?,
                    self.remote_work_context(cfg, LaneId::Judge, snapshot_at, &accounting)?,
                    self.remote_work_context(cfg, LaneId::Mine, snapshot_at, &accounting)?,
                ])
            }
            _ => None,
        };
        let dispatched_expr = if has_events {
            "(o.job_id IS NOT NULL OR o.txid IS NOT NULL OR e.dispatch_sequence IS NOT NULL OR EXISTS(SELECT 1 FROM events de WHERE de.operation_id=o.id AND de.code='dispatch_intent'))"
        } else {
            "(o.job_id IS NOT NULL OR o.txid IS NOT NULL OR e.dispatch_sequence IS NOT NULL)"
        };
        let mut statement = self.db.prepare(&format!(
            "SELECT o.id,o.kind,o.state,o.txid,o.job_id,
            {strict_epoch},json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.kind'),
            json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.assignment'),e.evidence,
            CASE WHEN ?6 THEN json_object('answer',json_extract(o.payload,'$.answer'),
            'history',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.history'),
            'author_history',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.author_history'),
            'provider',json_extract(o.result,'$.provider'),'model',json_extract(o.result,'$.model')) ELSE NULL END,
            CASE WHEN o.kind='answer' THEN json_object(
                'answer',json_extract(CASE WHEN json_valid(o.payload) THEN o.payload ELSE '{{}}' END,'$.answer'),
                'words',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.words'),
                'history',json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.history')
            ) ELSE NULL END,
            e.model_attempt,o.updated_at,o.next_at,
            json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{{}}' END,'$.supersession_reason'),
            {dispatched_expr},
            json_extract(CASE WHEN json_valid(e.model_attempt) THEN e.model_attempt ELSE '{{}}' END,'$.completion.execution'),
            json_extract(CASE WHEN json_valid(e.policy) THEN e.policy ELSE '{{}}' END,'$.timeout_attribution')
            FROM operations o LEFT JOIN operation_evidence e ON e.operation_id=o.id
            WHERE (?1 IS NULL OR o.id<?1) AND (({strict_epoch}=?2 AND json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.kind')=o.kind)
              OR (?3=0 AND (lower(o.txid) IN (SELECT value FROM json_each(?4))
                OR lower(json_extract(CASE WHEN json_valid(o.request) THEN o.request ELSE '{{}}' END,'$.solver.assignment')) IN (SELECT value FROM json_each(?4)))))
            ORDER BY o.id DESC LIMIT ?5"
        ))?;
        let mut rows = statement.query(params![
            before,
            i64::try_from(work).ok(),
            exact_work,
            matches,
            (limit + 1) as i64,
            private
        ])?;
        let mut output = Vec::new();
        let mut bytes = 0usize;
        let mut has_more = false;
        let mut byte_truncated = false;
        let mut next = None;
        while let Some(row) = rows.next()? {
            if output.len() == limit {
                has_more = true;
                break;
            }
            let id: i64 = row.get(0)?;
            let kind: String = row.get(1)?;
            let state: String = row.get(2)?;
            let tx: Option<String> = row.get(3)?;
            let job: Option<String> = row.get(4)?;
            let epoch: Option<u64> = row.get(5)?;
            let captured_kind: Option<String> = row.get(6)?;
            let candidate: Option<String> = row.get(7)?;
            let evidence: Option<String> = row.get(8)?;
            let updated_at: i64 = row.get(12)?;
            let next_at: i64 = row.get(13)?;
            let raw_supersession_reason: Option<String> = row.get(14)?;
            let was_dispatched: bool = row.get::<_, Option<bool>>(15)?.unwrap_or(false);
            let raw_model_execution: Option<String> = row.get(16)?;
            let raw_timeout_attr: Option<String> = row.get(17)?;
            let timeout_attribution = raw_timeout_attr
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| sanitize_timeout_attribution(Some(&v)));
            let model_execution = match raw_model_execution.as_deref() {
                Some("completed") => Some("completed"),
                Some("not_started") => Some("not_started"),
                Some("unknown") => Some("unknown"),
                _ => None,
            };
            let supersession_reason = matches!(state.as_str(), "discarded" | "stale")
                .then(|| {
                    raw_supersession_reason
                        .as_deref()
                        .and_then(safe_supersession_reason)
                })
                .flatten();
            let mining = evidence
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .filter(|e| {
                    kind == "mine"
                        && e["route"] == "mine"
                        && e["status"] == 200
                        && e["mining"]["ok"] == true
                        && e["reason"] == "completed"
                        && matches!(e["stage"].as_str(), Some("submit" | "bound_job"))
                })
                .and_then(|e| e["mining"]["attested"].as_u64());
            let mut value = json!({"operation_id":id,"kind":kind,"work_epoch":epoch.filter(|_|captured_kind.as_deref()==Some(kind.as_str())),
                "local_effect":state,"inclusion":if matches!(state.as_str(),"included_pending"|"confirmed"|"final") {"observed"}else{"not_recorded"},
                "checkpoint_coverage":if state=="final"{"covered"}else{"not_recorded"},
                "mining":{"status":if mining.is_some(){"recorded"}else{"not_recorded"},"attested":mining},
                "settlement":{"status":"unknown"},"jury":null,
                "_tx":tx.as_deref().and_then(|s|crate::protocol::canonical_txid(s).ok()),
                "_candidate":candidate.as_deref().and_then(|s|crate::protocol::canonical_txid(s).ok()),
                "_dispatched":was_dispatched,
                "_model_execution":model_execution});
            if let Some(sub_reason) = supersession_reason {
                value["supersession_reason"] = json!(sub_reason);
            }
            if let Some(attr) = timeout_attribution {
                value["timeout_attribution"] = attr;
            }
            let naturalness_report = if kind == "answer" {
                analyze_answer_row_naturalness(row.get::<_, Option<String>>(10)?.as_deref())
            } else {
                None
            };
            let has_al = if kind == "answer"
                && let Some(summary) =
                    self.answerloop_epoch_summary(id, naturalness_report.as_ref())?
            {
                value["answerloop"] = summary;
                true
            } else {
                false
            };
            let link: Option<(i64, bool)> = if has_links {
                self.db
                    .prepare_cached(
                        "SELECT retry_of, payload_reused FROM operation_links WHERE operation_id=?1",
                    )?
                    .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?
            } else {
                None
            };
            let linked_retries = if has_links {
                inspection::linked_retries_for_operation(&self.db, id)?
            } else {
                Vec::new()
            };
            if kind == "answer" {
                if has_al {
                    value["mode"] = json!("answerloop");
                } else if let Some((retry_of, true)) = link {
                    let al_origin = Self::answerloop_origin_root_in(&self.db, id)
                        .ok()
                        .flatten()
                        .filter(|&root| root != id);
                    value["payload_reused"] = json!(true);
                    if let Some(origin_id) = al_origin {
                        value["mode"] = json!("answerloop_reused");
                        value["reused_from_operation_id"] = json!(origin_id);
                    } else {
                        value["mode"] = json!("single-shot");
                        value["reused_from_operation_id"] = json!(retry_of);
                    }
                } else {
                    value["mode"] = json!("single-shot");
                }
            }
            if let Some((retry_of, _)) = link {
                value["retry_of"] = json!(retry_of);
            }
            if !linked_retries.is_empty() {
                value["linked_retries"] = json!(linked_retries);
            }
            if !has_al {
                if let Some(usage) =
                    sanitize_model_attempt_usage(row.get::<_, Option<String>>(11)?.as_deref())
                {
                    value["usage"] = usage;
                    value["usage_coverage"] = json!("complete");
                } else if matches!(kind.as_str(), "answer" | "judge")
                    && !matches!(link, Some((_, true)))
                    && matches!(model_execution, Some("completed" | "unknown"))
                {
                    value["usage_coverage"] = json!("unavailable");
                }
            }
            if let Some(report) = naturalness_report {
                value["naturalness"] = serde_json::to_value(&report)?;
            }
            let timing_diag = inspection::load_operation_timing_diagnostics(
                &self.db, has_timing, has_events, id, &state, updated_at,
            )?;
            if let Some(secs) = timing_diag.capture_to_dispatch_seconds {
                value["capture_to_dispatch_seconds"] = json!(secs);
            }
            if let Some(secs) = timing_diag.dispatch_to_queue_seconds {
                value["dispatch_to_queue_seconds"] = json!(secs);
            }
            if let Some(secs) = timing_diag.dispatch_to_confirm_seconds {
                value["dispatch_to_confirm_seconds"] = json!(secs);
            }
            if let Some((reason, not_before)) = inspection::load_active_operation_restriction(
                &self.db,
                inspection::ActiveRestrictionQuery {
                    has_timing,
                    has_restrictions,
                    has_read_state,
                    identity: id_keys.as_ref(),
                    bound: snapshot
                        .as_ref()
                        .map(|snap| inspection::BoundRestrictionContext {
                            store: self,
                            snapshot: snap,
                            config,
                            lane_contexts: lane_contexts.as_ref(),
                        }),
                    operation_id: id,
                    kind: &kind,
                    state: &state,
                    next_at,
                    job_id: job.as_deref(),
                    txid: tx.as_deref(),
                    at: snapshot_at,
                },
            )? {
                value["active_restriction_reason"] = json!(reason);
                value["active_restriction_not_before"] = json!(not_before);
            }
            if private {
                let material: Option<String> = row.get(9)?;
                let (mut history, history_corrupt) = match material {
                    Some(raw) => match serde_json::from_str::<Value>(&raw) {
                        Ok(value) => (value, false),
                        Err(_) => (json!({"status": "corrupt"}), true),
                    },
                    None => (Value::Null, false),
                };
                if !history_corrupt && let Some(object) = history.as_object_mut() {
                    let available = object.values().any(|v| !v.is_null());
                    object.insert(
                        "status".into(),
                        json!(if available { "captured" } else { "unavailable" }),
                    );
                    object.insert(
                        "capture_source".into(),
                        json!("persisted_operation_payload_and_solver_context"),
                    );
                }
                value["private"] = json!({"txid":tx,"job_id":job,"candidate":candidate,"mechanism_history":history,
                    "coverage":"captured_context_not_exhaustive","automatic_answer_context_limit":8});
                let size = serde_json::to_vec(&value)?.len();
                if bytes.saturating_add(size) > 750 * 1024 {
                    value["private"] =
                        json!({"status":"unavailable","reason":"page_byte_limit","truncated":true});
                    byte_truncated = true;
                } else {
                    bytes += size;
                }
            }
            next = Some(id);
            output.push(value);
        }
        let mut page = json!({
            "rows": output,
            "next_before": if has_more { next } else { None },
            "truncated": has_more || byte_truncated,
        });
        if snapshot_unavailable {
            page["snapshot_unavailable"] = json!(true);
        }
        Ok(page)
    }

    /// Sanitized per-operation AnswerLoop telemetry for `agmi epoch` rows: slot counts
    /// by stage, stop reason, duration, and bounded validation rejection counts.
    /// Allowlists public stop/rejection codes so damaged or imported journals can never
    /// leak arbitrary persisted text into non-`--private` output.
    fn answerloop_epoch_summary(
        &self,
        operation_id: i64,
        naturalness: Option<&crate::answerloop::AnswerNaturalnessReport>,
    ) -> Result<Option<Value>> {
        fn sanitize_public_rejection_code(raw: &str) -> &'static str {
            match raw {
                "answer_too_short" => "answer_too_short",
                "answer_too_long" => "answer_too_long",
                "answer_missing_required_word" => "answer_missing_required_word",
                "answer_duplicate_history" => "answer_duplicate_history",
                "artifact_select_invalid" => "artifact_select_invalid",
                "artifact_json_invalid" => "artifact_json_invalid",
                "protocol_output_invalid" => "protocol_output_invalid",
                "sharpen_identical_to_incumbent" => "sharpen_identical_to_incumbent",
                "native_artifact_invalid" => "native_artifact_invalid",
                "invalid_answer_output" => "invalid_answer_output",
                "invalid_select_verdict" => "invalid_select_verdict",
                "candidate_invalid" => "candidate_invalid",
                "rule_violation" => "rule_violation",
                "empty_output" => "empty_output",
                "truncated_output" => "truncated_output",
                "ambiguous_output" => "ambiguous_output",
                "invalid_json" => "invalid_json",
                "schema_mismatch" => "schema_mismatch",
                _ => "unknown_reason",
            }
        }
        struct RunRow {
            status: String,
            stop_reason: Option<String>,
            plan_json: String,
            run_deadline_at: i64,
            winner_slot_id: Option<i64>,
            created_at: i64,
            updated_at: i64,
        }
        let run = self
            .db
            .query_row(
                "SELECT status, stop_reason, plan_json, run_deadline_at, winner_slot_id, created_at, updated_at
                 FROM answerloop_run WHERE operation_id=?1",
                [operation_id],
                |r| {
                    Ok(RunRow {
                        status: r.get(0)?,
                        stop_reason: r.get(1)?,
                        plan_json: r.get(2)?,
                        run_deadline_at: r.get(3)?,
                        winner_slot_id: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .optional()?;
        let Some(RunRow {
            status,
            stop_reason,
            plan_json,
            run_deadline_at,
            winner_slot_id,
            created_at,
            updated_at,
        }) = run
        else {
            return Ok(None);
        };
        let (plan, plan_corrupt) = match serde_json::from_str::<Value>(&plan_json) {
            Ok(value) => (value, false),
            Err(_) => (json!({}), true),
        };
        let mut stmt = self.db.prepare(
            "SELECT slot_index, stage, execution, outcome, decision, reason_code, launch_at, completed_at,
                    requested_route_json, observed_route_json
             FROM answerloop_slot WHERE operation_id=?1 ORDER BY slot_index ASC",
        )?;
        let active_run = matches!(status.as_str(), "active" | "running" | "pending");
        let mut recorded_slots = 0u64;
        let mut executed_slots = 0u64;
        let mut finished_slots = 0u64;
        let mut pitch_slots = 0u64;
        let mut sharpen_slots = 0u64;
        let mut select_slots = 0u64;
        let mut select_tie_count = 0u64;
        let mut invalid_slot_count = 0u64;
        let mut unknown_artifact_count = 0u64;
        let mut first_launch: Option<i64> = None;
        let mut last_finish: Option<i64> = None;
        let mut max_slot_duration: Option<u64> = None;
        let mut has_interrupted_slot = false;
        let mut rejections = std::collections::BTreeMap::<&'static str, u64>::new();
        let mut stage_routes =
            std::collections::BTreeMap::<&'static str, (Option<Value>, Option<Value>)>::new();
        let mut usage_acc = UsageAccumulator::default();
        let mut slots = Vec::new();
        let mut slot_rows = stmt.query([operation_id])?;
        while let Some(r) = slot_rows.next()? {
            recorded_slots = recorded_slots.saturating_add(1);
            let slot_index: i64 = r.get(0)?;
            let stage: String = r.get(1)?;
            let execution: String = r.get(2)?;
            let outcome: String = r.get(3)?;
            let decision: Option<String> = r.get(4)?;
            let reason_code: Option<String> = r.get(5)?;
            let launch_at: Option<i64> = r.get(6)?;
            let completed_at: Option<i64> = r.get(7)?;
            let requested_route_raw: String = r.get(8)?;
            let observed_route_raw: Option<String> = r.get(9)?;
            let observed_parsed = observed_route_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
            let stage_key = sanitize_public_stage(&stage);
            let was_executed = matches!(execution.as_str(), "completed" | "unknown")
                || (execution == "reserved" && launch_at.is_some());
            let is_finished = matches!(execution.as_str(), "completed" | "unknown")
                || (!active_run && execution == "reserved" && launch_at.is_some());
            let recovery_interrupted =
                execution == "unknown" && reason_code.as_deref() == Some("interrupted");
            if recovery_interrupted {
                has_interrupted_slot = true;
            }
            if was_executed {
                executed_slots = executed_slots.saturating_add(1);
                match stage_key {
                    "pitch" => pitch_slots = pitch_slots.saturating_add(1),
                    "sharpen" => sharpen_slots = sharpen_slots.saturating_add(1),
                    "select" => select_slots = select_slots.saturating_add(1),
                    _ => {}
                }
                if stage_key != "unknown" {
                    let req_route = sanitize_public_requested_route(&requested_route_raw);
                    let obs_route = sanitize_public_observed_route(observed_route_raw.as_deref());
                    if req_route.is_some() || obs_route.is_some() {
                        let entry = stage_routes.entry(stage_key).or_insert((None, None));
                        if entry.0.is_none() {
                            entry.0 = req_route;
                        }
                        if obs_route.is_some() {
                            entry.1 = obs_route;
                        }
                    }
                }
            }
            if is_finished {
                finished_slots = finished_slots.saturating_add(1);
                if let Some(slot_usage) = sanitize_observed_usage(observed_route_raw.as_deref()) {
                    usage_acc.add(&slot_usage);
                }
            }
            if !recovery_interrupted {
                if let Some(ts) = launch_at {
                    first_launch = Some(first_launch.map_or(ts, |prev| prev.min(ts)));
                }
                if let Some(ts) = completed_at {
                    last_finish = Some(last_finish.map_or(ts, |prev| prev.max(ts)));
                }
            }
            let slot_duration = if recovery_interrupted {
                None
            } else {
                match (launch_at, completed_at) {
                    (Some(s), Some(e)) if e >= s => Some((e - s) as u64),
                    _ => None,
                }
            };
            if let Some(d) = slot_duration {
                max_slot_duration = Some(max_slot_duration.map_or(d, |prev| prev.max(d)));
            }
            let mut slot_obj = json!({
                "slot_index": slot_index,
                "stage": stage_key,
                "outcome": sanitize_public_slot_outcome(&outcome),
                "duration_seconds": slot_duration,
            });
            if let Some(attr) = observed_parsed
                .as_ref()
                .and_then(|v| sanitize_timeout_attribution(v.get("timeout_attribution")))
            {
                slot_obj["timeout_attribution"] = attr;
            }
            if let Some((chars, limit)) = sanitize_select_rationale_length(observed_parsed.as_ref())
            {
                slot_obj["rationale_chars"] = json!(chars);
                if let Some(lim) = limit {
                    slot_obj["rationale_limit"] = json!(lim);
                }
            }
            if let Some(code) = unknown_artifact_reason(&outcome, reason_code.as_deref()) {
                slot_obj["reason_code"] = json!(code);
                unknown_artifact_count += 1;
            }
            slots.push(slot_obj);
            if stage_key == "select" && reason_code.as_deref() == Some("incumbent_kept_tie") {
                select_tie_count = select_tie_count.saturating_add(1);
            }
            if outcome == "invalid" || decision.as_deref() == Some("candidate_invalid") {
                invalid_slot_count = invalid_slot_count.saturating_add(1);
                if let Some(rc) = reason_code.as_deref().filter(|s| !s.is_empty()) {
                    *rejections
                        .entry(sanitize_public_rejection_code(rc))
                        .or_insert(0) += 1;
                }
            }
        }
        let measured_duration = match (first_launch, last_finish) {
            (Some(s), Some(e)) if e >= s => Some((e - s) as u64),
            _ => None,
        };
        let duration_seconds = if has_interrupted_slot {
            measured_duration
        } else {
            measured_duration
                .or_else(|| (updated_at >= created_at).then_some((updated_at - created_at) as u64))
        };
        let deadline_headroom_seconds = last_finish.map(|end| run_deadline_at.saturating_sub(end));
        let winner_local_select_grade = if let Some(wid) = winner_slot_id {
            self.answerloop_latest_select_critique(operation_id, wid)?
                .map(|crit| crit.own_grade)
        } else {
            None
        };
        let mut stage_routes_json = serde_json::Map::new();
        for (stage_key, (req, obs)) in stage_routes {
            stage_routes_json.insert(
                stage_key.to_owned(),
                json!({
                    "requested": req,
                    "observed": obs,
                }),
            );
        }
        let mut summary = json!({
            "status": status,
            "stop_reason": sanitize_public_stop_reason(stop_reason.as_deref()),
            "slots_executed": executed_slots,
            "slots_recorded": recorded_slots,
            "max_calls_per_run": plan["max_calls_per_run"].as_u64(),
            "stages": {
                "pitch": pitch_slots,
                "sharpen": sharpen_slots,
                "select": select_slots,
            },
            "stage_routes": stage_routes_json,
            "slots": slots,
            "duration_seconds": duration_seconds,
            "deadline_headroom_seconds": deadline_headroom_seconds,
            "loop_headroom_at_finish_seconds": deadline_headroom_seconds,
            "winner_local_select_grade": winner_local_select_grade,
            "validation_rejections": rejections,
            "quality_telemetry": {
                "select_tie_count": select_tie_count,
                "invalid_slot_count": invalid_slot_count,
                "unknown_artifact_count": unknown_artifact_count,
                "lint_tags": naturalness_lint_tags(naturalness),
            },
        });
        if let Some(usage_json) = usage_acc.to_json(finished_slots) {
            summary["usage"] = usage_json;
        }
        if plan_corrupt {
            summary["plan_corrupt"] = json!(true);
        }
        if let Some(cov) = usage_coverage_label(usage_acc.reported_calls, finished_slots) {
            summary["usage_coverage"] = json!(cov);
        }
        if finished_slots > 0 {
            summary["observability"] =
                build_answerloop_observability(&AnswerLoopObservabilityInput {
                    executed_calls: finished_slots,
                    reported_calls: usage_acc.reported_calls,
                    output_reported_calls: usage_acc.output_reported_calls,
                    output_tokens: usage_acc.output_tokens,
                    duration_seconds: measured_duration,
                    max_slot_duration_seconds: max_slot_duration,
                    invalid_slot_count,
                    unknown_artifact_count,
                    select_tie_count,
                });
        }
        Ok(Some(summary))
    }
}

#[cfg(test)]
#[path = "epoch_tests.rs"]
mod tests;
