//! Operator recovery inspection, refusal handling, and paged operation listing.
use super::*;

pub fn recovery_refusal(config_path: &Path, operation: i64, apply: Option<&str>) -> Result<Value> {
    let _configuration = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load_metadata(config_path)?;
    let store = Store::read_only(&config)?.context("journal not initialized")?;
    store.routing_change_allowed(&config)?;
    // Bind approval to file bytes, including metadata-only configuration changes.
    let revision = digest(fs::read(config_path)?);
    if let Some(token) = apply {
        drop(store);
        let (_account, mut store) = AccountLock::acquire(&config)?;
        let _gate = AccountAdmissionGuard::acquire(&config)?;
        store.resolve_refusal(operation, &revision, token)
    } else {
        let snapshot = store.db.unchecked_transaction()?;
        let (preview, _) = Store::refusal_preview(&snapshot, operation, &revision)?;
        snapshot.commit()?;
        Ok(preview)
    }
}

/// Apply only the frozen preview. The stopped-writer guards and each operation's
/// token determine whether that exact candidate can still be repaired.
pub(crate) fn doctor_repairs(config_path: &Path, apply: Option<&Value>) -> Result<Value> {
    let _configuration = crate::admin::lock_config_directory(config_path)?;
    let config = Config::load_metadata(config_path)?;
    let revision = digest(fs::read(config_path)?);
    if apply.is_some_and(|expected| expected["config_revision"].as_str() != Some(revision.as_str()))
    {
        return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
    }
    let mut report = json!({"config_revision":revision,"eligible":[],"ineligible":[],
        "applied":[],"skipped":[],"failure":null,
        "restoration":{"manager_action":"none","runtime":"unchanged","verified":null}});
    let Some(store) = Store::read_only(&config)? else {
        if apply.is_some() {
            return Err(RefusalRecoveryError("refusal_recovery_conflict").into());
        }
        return Ok(report);
    };
    store.routing_change_allowed(&config)?;
    let Some(apply) = apply else {
        let snapshot = store.db.unchecked_transaction()?;
        let (mut eligible, ineligible) = Store::refusal_candidates(&snapshot, &revision)?;
        let (identity, _) = Store::identity_normalization_preview(&snapshot, &revision)?;
        if identity["eligible"] == true {
            eligible.push(identity);
        }
        report["eligible"] = Value::Array(eligible);
        report["ineligible"] = Value::Array(ineligible);
        snapshot.commit()?;
        return Ok(report);
    };
    let eligible = apply["eligible"]
        .as_array()
        .context(RefusalRecoveryError("repair_report_invalid"))?;
    // Writer acquisition may bind a new routing profile. That must not reset
    // observations as a side effect of local identity normalization.
    if eligible.iter().any(|row| row["kind"] == "identity")
        && store.routing_status(&config)?["matches_config"] != true
    {
        return Err(RefusalRecoveryError("identity_evidence_changed").into());
    }
    drop(store);
    let (_account, mut store) = AccountLock::acquire(&config)
        .map_err(|error| error.context(RefusalRecoveryError("doctor_account_unavailable")))?;
    let _gate = AccountAdmissionGuard::acquire(&config)?;
    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    let mut failure = None;
    for preview in eligible {
        if failure.is_some() {
            skipped.push(skipped_doctor_repair(preview, "earlier_repair_failed"));
            continue;
        }
        let identity = preview["kind"] == "identity";
        let result = match (
            identity,
            preview["operation_id"].as_i64(),
            preview["preview_token"].as_str(),
        ) {
            (true, _, Some(token)) => store.normalize_legacy_identity(&revision, token),
            (false, Some(id), Some(token)) => store.resolve_refusal(id, &revision, token),
            _ => Err(RefusalRecoveryError("repair_report_invalid").into()),
        };
        match result {
            Ok(result) if result["applied"] == true => applied.push(result),
            Ok(result) => skipped.push(result),
            Err(error) => {
                let code = if let Some(error) = error.downcast_ref::<RefusalRecoveryError>() {
                    error.0
                } else if identity {
                    "identity_normalization_failed"
                } else if error.downcast_ref::<MissingRefusalOperation>().is_some() {
                    "refusal_recovery_ineligible"
                } else {
                    "refusal_recovery_failed"
                };
                if !matches!(
                    code,
                    "identity_evidence_changed"
                        | "refusal_recovery_conflict"
                        | "refusal_recovery_ineligible"
                ) {
                    failure = Some(code);
                }
                skipped.push(skipped_doctor_repair(preview, code));
            }
        }
    }
    report["applied"] = Value::Array(applied);
    report["skipped"] = Value::Array(skipped);
    report["failure"] = json!(failure);
    report["execution"] = json!(if failure.is_some() {
        "partial"
    } else {
        "complete"
    });
    Ok(report)
}

pub(crate) fn skipped_doctor_repair(preview: &Value, reason: &str) -> Value {
    json!({"operation_id":preview["operation_id"],"kind":preview["kind"],
        "classification":preview["classification"],"eligible":false,"applied":false,"reason":reason})
}

// SQLite may see a new inode only after its raw creation descriptor is closed.

impl Store {
    pub(crate) fn inspect(&self, id: i64) -> Result<Value> {
        let op = self.operation(id)?.context("operation not found")?;
        let policy = self.db.query_row("SELECT policy,evidence,dispatch_sequence,blocked_since,resolution FROM operation_evidence WHERE operation_id=?1",
            [id], |r| Ok(json!({"captured_policy":r.get::<_,Option<String>>(0)?,
                "evidence":r.get::<_,Option<String>>(1)?,"dispatch_sequence":r.get::<_,Option<i64>>(2)?,
                "blocked_since":r.get::<_,Option<i64>>(3)?,"resolution":r.get::<_,Option<String>>(4)?}))).optional()?;
        let candidates = self
            .db
            .query_row(
                "SELECT candidates,truncated FROM operation_candidates WHERE operation_id=?1",
                [id],
                |r| {
                    Ok(json!({"untrusted":true,"candidates":r.get::<_,String>(0)?,
                "truncated":r.get::<_,bool>(1)?}))
                },
            )
            .optional()?;
        let window: (i64, i64) = self.db.query_row(
            "SELECT created_at,updated_at FROM operations WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let identity_text: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity_text)?;
        let mut admissions = if self.has_table("risk_admissions")? {
            let mut statement = self.db.prepare(
                "SELECT dispatch_sequence,policy,revision,blocker_ids,retry_of,manual_grant_id,admitted_at
                FROM risk_admissions WHERE operation_id=?1 ORDER BY dispatch_sequence",
            )?;
            statement.query_map([id], |r| Ok(json!({
                "dispatch_sequence":r.get::<_,i64>(0)?,"policy":r.get::<_,String>(1)?,
                "revision":r.get::<_,String>(2)?,"blocker_ids":r.get::<_,String>(3)?,
                "retry_of":r.get::<_,Option<i64>>(4)?,"manual_grant_id":r.get::<_,Option<i64>>(5)?,
                "admitted_at":r.get::<_,i64>(6)?,
            })))?.collect::<std::result::Result<Vec<_>,_>>()?
        } else {
            Vec::new()
        };
        if self.has_table("risk_historical_answers")? {
            let mut query = self.db.prepare(
                "SELECT operation_id,accepted_answer_id FROM risk_historical_answers
                WHERE dispatch_sequence=?1 ORDER BY operation_id",
            )?;
            for admission in &mut admissions {
                let links = query
                    .query_map(
                        [admission["dispatch_sequence"]
                            .as_i64()
                            .context("risk sequence missing")?],
                        |row| {
                            Ok(HistoricalAnswer {
                                operation_id: row.get(0)?,
                                accepted_answer_id: row.get(1)?,
                            })
                        },
                    )?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                admission["historical_unknown_answers"] = serde_json::to_value(links)?;
            }
        }
        if self.has_table("risk_accounting_snapshots")? {
            for admission in &mut admissions {
                let sequence = admission["dispatch_sequence"]
                    .as_i64()
                    .context("risk sequence missing")?;
                let snapshot: Option<(i64, u64, u64, u64)> = self
                    .db
                    .query_row(
                        "SELECT witness_revision,unresolved_count,eligible_count,exempt_count
                     FROM risk_accounting_snapshots WHERE dispatch_sequence=?1",
                        [sequence],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                if let Some((revision, total, eligible, exempt)) = snapshot {
                    let mut query = self.db.prepare(
                        "SELECT e.original_id,e.accepted_answer_id
                         FROM historical_answer_accounting_events e
                         WHERE e.revision<=?1 AND e.accepted_answer_id IS NOT NULL AND ?2>0
                         AND NOT EXISTS(SELECT 1 FROM historical_answer_accounting_events newer
                            WHERE newer.original_id=e.original_id
                            AND newer.revision>e.revision AND newer.revision<=?1)
                         ORDER BY e.original_id LIMIT ?3",
                    )?;
                    let examples = query
                        .query_map(
                            params![revision, exempt, HISTORICAL_EXAMPLE_LIMIT as i64],
                            |r| {
                                Ok(HistoricalAnswer {
                                    operation_id: r.get(0)?,
                                    accepted_answer_id: r.get(1)?,
                                })
                            },
                        )?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    admission["accounting"] = json!({
                        "witness_revision":revision,"unresolved_count":total,
                        "historical_eligible_count":eligible,"capacity_exempt_count":exempt,
                        "own_charged_count":total-exempt,"blocker_ids_scope":"account_uncertainty",
                    });
                    admission["historical_unknown_answers_truncated"] =
                        json!(exempt > examples.len() as u64);
                    admission["historical_unknown_answer_count"] = json!(exempt);
                    admission["historical_unknown_answers"] = serde_json::to_value(examples)?;
                }
            }
        }
        let linkage: Option<(i64, bool)> = if self.has_table("operation_links")? {
            self.db
                .query_row(
                    "SELECT retry_of,payload_reused FROM operation_links WHERE operation_id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
        } else {
            None
        };
        let mut out = json!({"private":true,"operation_id":id,"kind":op.kind,"state":op.state,
            "identity":{"chain":identity["chain"],"address":identity["address"],"origin":identity["base_url"]},
            "input_digest":digest(serde_json::to_vec(&op.request)?),
            "work_key":op.key,"request":op.request,"result":op.result,"payload":op.payload,
            "payload_digest":op.payload.as_ref().map(serde_json::to_vec).transpose()?.map(digest),
            "job_id":op.job_id,"txid":op.txid,"attempt_started_at":window.0,"last_transition_at":window.1,
            "untrusted_identifier_candidates":candidates,
            "risk_admissions":admissions,"retry_of":linkage.map(|l| l.0),
            "payload_reused":linkage.map(|l| l.1).unwrap_or(false),
            "details":policy,"binding_requirement":"persisted request identifier and authoritative terminal response; similarity is insufficient"});
        if self.has_table("answerloop_run")?
            && let Some(answerloop) = self.answerloop_inspection(id)?
        {
            out["answerloop"] = answerloop;
        }
        Ok(out)
    }

    pub(crate) fn operations_list(
        &self,
        config: &Config,
        kind: Option<LaneId>,
        state: Option<&str>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Value> {
        validate_page(before, limit)?;
        if state.is_some_and(|state| {
            state.is_empty()
                || state.len() > 64
                || !state.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) {
            bail!("invalid operation state filter");
        }
        let snapshot = self.db.unchecked_transaction()?;
        let current = now();
        let waits = self.wait_evidence()?;
        let (link_columns, link_join) = if self.has_table("operation_links")? {
            (
                "l.retry_of,COALESCE(l.payload_reused,0)",
                "LEFT JOIN operation_links l ON l.operation_id=o.id",
            )
        } else {
            ("NULL,0", "")
        };
        let (evidence_columns, evidence_join, model_column) =
            if self.has_table("operation_evidence")? {
                (
                    "e.blocked_since,e.model_deadline,e.http_deadline",
                    "LEFT JOIN operation_evidence e ON e.operation_id=o.id",
                    "e.model_attempt",
                )
            } else {
                ("NULL,NULL,NULL", "", "NULL")
            };
        let (timing_column, timing_join) = if self.has_table("operation_timing")? {
            (
                "t.retry_not_before",
                "LEFT JOIN operation_timing t ON t.operation_id=o.id",
            )
        } else {
            ("NULL", "")
        };
        let mut statement = self.db.prepare(&format!(
            "SELECT o.id,o.kind,o.state,
                CASE WHEN json_type(o.request,'$.solver.epoch')='integer'
                     AND json_extract(o.request,'$.solver.epoch')>=0
                     THEN json_extract(o.request,'$.solver.epoch') END,
                o.created_at,o.updated_at,o.next_at,o.generation,
                o.job_id IS NOT NULL,o.txid IS NOT NULL,{link_columns},{evidence_columns},{timing_column},{model_column}
            FROM operations o {link_join} {evidence_join} {timing_join}
            WHERE (?1 IS NULL OR o.kind=?1) AND (?2 IS NULL OR o.state=?2)
                AND (?3 IS NULL OR o.id<?3) ORDER BY o.id DESC LIMIT ?4",
        ))?;
        let rows = statement.query_map(
            params![kind.map(|k| k.as_str()),state,before,(limit+1) as i64],
            |r| Ok((json!({
                "operation_id":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,
                "state":r.get::<_,String>(2)?,"epoch":r.get::<_,Option<u64>>(3)?,
                "created_at":r.get::<_,i64>(4)?,
                "updated_at":r.get::<_,i64>(5)?,"next_at":r.get::<_,i64>(6)?,
                "generation":r.get::<_,i64>(7)?,"has_job_id":r.get::<_,bool>(8)?,
                "has_txid":r.get::<_,bool>(9)?,"retry_of":r.get::<_,Option<i64>>(10)?,
                "payload_reused":r.get::<_,bool>(11)?,"blocked_since":r.get::<_,Option<i64>>(12)?,
                "model_deadline":r.get::<_,Option<i64>>(13)?,"http_deadline":r.get::<_,Option<i64>>(14)?,
                "retry_not_before":r.get::<_,Option<i64>>(15)?,
            }),r.get::<_,Option<String>>(16)?)),
        )?;
        let mut operations = Vec::with_capacity(limit);
        let mut more = false;
        for row in rows {
            let (mut operation, model_attempt) = row?;
            if operations.len() == limit {
                more = true;
                break;
            }
            operation["model_attempt"] = model_attempt
                .map(|value| serde_json::from_str::<Value>(&value))
                .transpose()?
                .unwrap_or(Value::Null);
            let empty = WaitEvidence::default();
            operation["wait"] = waits
                .get(&operation["operation_id"].as_i64().unwrap_or(-1))
                .unwrap_or(&empty)
                .projection(
                    operation["state"].as_str().unwrap_or_default(),
                    operation["blocked_since"].as_i64(),
                    current,
                );
            operations.push(operation);
        }
        let ids: Vec<_> = operations
            .iter()
            .filter_map(|row| row["operation_id"].as_i64())
            .collect();
        let inspections = self.operation_inspection(config, &ids, current)?;
        if inspections.len() != operations.len() {
            bail!("operation inspection snapshot is incomplete");
        }
        for (row, inspection) in operations.iter_mut().zip(inspections) {
            if row["operation_id"].as_i64() != Some(inspection.operation_id) {
                bail!("operation inspection snapshot mismatch");
            }
            row["mining"] = inspection.mining;
            row["reconciliation"] = inspection.reconciliation;
        }
        let next_before = more
            .then(|| operations.last().and_then(|op| op["operation_id"].as_i64()))
            .flatten();
        snapshot.commit()?;
        Ok(json!({"operations":operations,"next_before":next_before}))
    }

    pub(crate) fn grants(&self, before: Option<i64>, limit: usize) -> Result<Value> {
        validate_page(before, limit)?;
        let snapshot = self.db.unchecked_transaction()?;
        let control = self.control()?;
        let mut statement = self.db.prepare(
            "SELECT g.id,g.epoch,g.kind,g.generation,g.created_at,g.consumed_by,r.revoked_at,
                g.lane_control_revision,COALESCE(g.lane_control_revision=l.control_revision,0)
            FROM manual_grants g LEFT JOIN lane_control l ON l.lane=g.kind
            LEFT JOIN manual_grant_revocations r ON r.grant_id=g.id
            WHERE (?1 IS NULL OR g.id<?1) ORDER BY g.id DESC LIMIT ?2",
        )?;
        let mut grants = statement.query_map(params![before,(limit+1) as i64], |r| {
            let generation: i64 = r.get(3)?;
            let consumed_by: Option<i64> = r.get(5)?;
            let revoked_at: Option<i64> = r.get(6)?;
            let current_lane_control: bool = r.get(8)?;
            Ok(json!({"grant_id":r.get::<_,i64>(0)?,"epoch":r.get::<_,u64>(1)?,
                "kind":r.get::<_,String>(2)?,"generation":generation,"created_at":r.get::<_,i64>(4)?,
                "consumed_by":consumed_by,"revoked_at":revoked_at,
                "state":if revoked_at.is_some() {"revoked"} else if consumed_by.is_some() {"consumed"}
                    else if generation!=control.generation || !current_lane_control {"expired"} else {"pending"},
                "lane_control_revision":r.get::<_,Option<i64>>(7)?,"current_lane_control":current_lane_control,
                "current_generation":generation==control.generation}))
        })?.collect::<std::result::Result<Vec<_>,_>>()?;
        let more = grants.len() > limit;
        grants.truncate(limit);
        let next_before = more
            .then(|| grants.last().and_then(|g| g["grant_id"].as_i64()))
            .flatten();
        snapshot.commit()?;
        Ok(json!({"grants":grants,"next_before":next_before}))
    }

    pub(crate) fn revoke_grant(&mut self, grant_id: i64) -> Result<Value> {
        self.continuity()?;
        if grant_id <= 0 {
            bail!("grant ID must be positive");
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let consumed: Option<Option<i64>> = tx
            .query_row(
                "SELECT consumed_by FROM manual_grants WHERE id=?1",
                [grant_id],
                |r| r.get(0),
            )
            .optional()?;
        if consumed.context("manual grant not found")?.is_some() {
            bail!("a consumed manual grant cannot be revoked");
        }
        let changed = tx.execute(
            "INSERT OR IGNORE INTO manual_grant_revocations VALUES (?1,?2)",
            params![grant_id, now()],
        )?;
        if changed == 1 {
            tx.execute(
                "INSERT INTO events(at,code) VALUES (?1,'participation_authorization_revoked')",
                [now()],
            )?;
        }
        let revoked_at: i64 = tx.query_row(
            "SELECT revoked_at FROM manual_grant_revocations WHERE grant_id=?1",
            [grant_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(json!({"grant_id":grant_id,"revoked":true,"revoked_at":revoked_at}))
    }
}
