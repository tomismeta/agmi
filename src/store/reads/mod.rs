use super::*;
use crate::endpoints::Endpoint;
use crate::protocol::{RestrictionBasis, RestrictionEvidence, RestrictionScope};

mod history;
mod reconciliation;
mod schedule;

#[cfg(test)]
pub(crate) use history::MAX_HISTORICAL_RECEIPT_WITNESSES;
pub(crate) use history::{
    HistoricalReceiptTimestamps, HistoricalReceiptWitnessKey, HistoricalReceiptWitnessRing,
};
pub(crate) use reconciliation::{
    ReconciliationPass, ReconciliationReadCompletion, ReconciliationSelectionMeta,
    ReconciliationService, RecoveryHeadOffer,
};
pub(super) use reconciliation::{effective_read_backoff_cap, streak_from_i64};
#[cfg(test)]
pub(crate) use schedule::MAX_READ_SCHEDULE_BYTES;
pub(crate) use schedule::{
    QualifiedReadScheduleLane, READ_SCHEDULE_SCHEMA, ReadScheduleLane, ReadScheduleSnapshot,
    valid_lowerhex_64,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadPhase {
    Job,
    Receipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DiscoverySource {
    Challenge,
    Assignments,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ReadKey {
    Identity,
    Discovery {
        lane: LaneId,
        source: DiscoverySource,
    },
    Assignment {
        assignment_id: String,
    },
    Operation {
        operation_id: i64,
        binding_revision: i64,
        phase: ReadPhase,
    },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LaneObservationStamp {
    pub(crate) authority_epoch: u64,
    pub(crate) generation: i64,
    pub(crate) request_sequence: u64,
    pub(crate) started_at: i64,
    pub(crate) completed_at: i64,
}

pub(crate) struct LaneObservation<'a> {
    pub(crate) epoch: u64,
    pub(crate) answered: bool,
    pub(crate) fingerprint: &'a str,
    pub(crate) challenge: &'a Value,
}

pub(super) fn effect_endpoint(kind: LaneId) -> Endpoint {
    match kind {
        LaneId::Answer => Endpoint::Answer,
        LaneId::Judge => Endpoint::Grade,
        LaneId::Mine => Endpoint::Mine,
    }
}

fn endpoint_name(endpoint: Endpoint) -> Result<String> {
    serde_json::to_value(endpoint)?
        .as_str()
        .map(str::to_owned)
        .context("invalid endpoint name")
}

fn resource_target(endpoint: Endpoint, resource: &str) -> Result<String> {
    Ok(format!("{}:{resource}", endpoint_name(endpoint)?))
}

pub(crate) struct ChallengeBatchCandidate<'a> {
    pub(crate) lane: LaneId,
    pub(crate) ordinary_base_deadline: Option<i64>,
    pub(crate) ordinary_failure_jitter: u64,
    pub(crate) allow_ordinary_failure_overlay: bool,
    pub(crate) expected_stamp: &'a crate::store::AdmissionStampSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdmittedChallenge {
    pub(crate) lane: LaneId,
    pub(crate) ordinary_base_deadline: Option<i64>,
    pub(crate) pre_failures: u32,
}

impl Store {
    pub(crate) fn operation_read_key(op: &Operation) -> Option<ReadKey> {
        let phase = if op.txid.is_some() {
            ReadPhase::Receipt
        } else if op.job_id.is_some() {
            ReadPhase::Job
        } else {
            return None;
        };
        Some(ReadKey::Operation {
            operation_id: op.id,
            binding_revision: op.persisted_binding_revision.get(),
            phase,
        })
    }

    pub(super) fn read_parts(
        &self,
        key: &ReadKey,
    ) -> Result<(String, &'static str, String, Option<String>)> {
        Ok(match key {
            ReadKey::Identity => ("account".into(), "identity", "identity".into(), None),
            ReadKey::Discovery { lane, source } => (
                lane.as_str().into(),
                "discovery",
                match source {
                    DiscoverySource::Challenge => "challenge",
                    DiscoverySource::Assignments => "assignments",
                }
                .into(),
                None,
            ),
            ReadKey::Assignment { assignment_id } => (
                "judge".into(),
                "assignment",
                assignment_id.clone(),
                Some(assignment_id.clone()),
            ),
            ReadKey::Operation {
                operation_id,
                binding_revision,
                phase,
            } => {
                let (owner, remote): (String, Option<String>) = self.db.query_row(
                    "SELECT kind,CASE WHEN ?2='receipt' THEN txid ELSE job_id END FROM operations WHERE id=?1",
                    params![
                        operation_id,
                        if *phase == ReadPhase::Receipt {
                            "receipt"
                        } else {
                            "job"
                        }
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                (
                    owner,
                    if *phase == ReadPhase::Receipt {
                        "receipt"
                    } else {
                        "job"
                    },
                    format!("{operation_id}:{binding_revision}"),
                    remote,
                )
            }
        })
    }

    pub(crate) fn read_key_projection(&self, key: &ReadKey) -> Result<Value> {
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(json!({"owner":owner,"purpose":purpose,"resource":resource}))
    }

    pub(crate) fn read_current(&self, key: &ReadKey) -> Result<bool> {
        let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        else {
            return Ok(true);
        };
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND binding_revision=?2
             AND state IN ('queued','unknown','included_pending','confirmed')
             AND ((?3='receipt' AND txid IS NOT NULL) OR (?3='job' AND txid IS NULL AND job_id IS NOT NULL)))",
            params![
                operation_id,
                binding_revision,
                if *phase == ReadPhase::Receipt {
                    "receipt"
                } else {
                    "job"
                }
            ],
            |r| r.get(0),
        )?)
    }

    fn ensure_read_row(&self, key: &ReadKey) -> Result<bool> {
        if !self.read_current(key)? {
            return Ok(false);
        }
        let (owner, purpose, resource, remote) = self.read_parts(key)?;
        let (id, revision) = match key {
            ReadKey::Operation {
                operation_id,
                binding_revision,
                ..
            } => (Some(*operation_id), Some(*binding_revision)),
            _ => (None, None),
        };
        self.db.execute(
            "INSERT OR IGNORE INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource)
            VALUES (?1,?2,?3,?4,?5,?6)",
            params![owner, purpose, resource, id, revision, remote],
        )?;
        if let Some(remote) = &remote {
            let endpoint = if purpose == "receipt" {
                Endpoint::Receipt
            } else {
                Endpoint::Job
            };
            if matches!(key, ReadKey::Operation { .. }) {
                let identity: String = self.db.query_row(
                    "SELECT identity FROM control WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )?;
                let identity: Value = serde_json::from_str(&identity)?;
                let origin = canonical_origin(
                    identity["base_url"]
                        .as_str()
                        .context("journal origin missing")?,
                )?;
                let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
                self.db.execute(
                    "UPDATE read_state SET server_not_before=MAX(server_not_before,
                    COALESCE((SELECT MAX(not_before) FROM request_restrictions WHERE scope='resource'
                        AND target=?4 AND origin IN (?5,?6) AND authority=(SELECT json_extract(identity,'$.chain')||char(10)||json_extract(identity,'$.address') FROM control)),0))
                    WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                    params![
                        owner,
                        purpose,
                        resource,
                        resource_target(endpoint, remote)?,
                        origin_bare,
                        origin_slash
                    ],
                )?;
            }
        }
        Ok(true)
    }

    pub(crate) fn read_backoff(&self, key: &ReadKey) -> Result<ReadBackoff> {
        if !self.read_current(key)? {
            return Ok(ReadBackoff {
                failures: 0,
                next_at: i64::MAX,
                last_failure_at: None,
            });
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(self
            .db
            .query_row(
                "SELECT failures,MAX(local_next_at,server_not_before,retained_conservative_floor),last_failure_at
            FROM read_state WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                params![owner, purpose, resource],
                |r| {
                    let failures: u32 = r.get(0)?;
                    let next_at: i64 = r.get(1)?;
                    let last_failure_at = if failures > 0 { r.get(2)? } else { None };
                    Ok(ReadBackoff {
                        failures,
                        next_at,
                        last_failure_at,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    fn has_stamped_operation_read(&self, key: &ReadKey) -> Result<bool> {
        if let ReadKey::Operation {
            operation_id,
            binding_revision,
            ..
        } = key
        {
            return Ok(self
                .reconciliation_provenance(*operation_id, *binding_revision)?
                .is_some_and(|p| p.active_request_sequence.is_some()));
        }
        Ok(false)
    }

    fn invalidate_untracked_flight(&self, key: &ReadKey) -> Result<()> {
        if let ReadKey::Operation {
            operation_id,
            binding_revision,
            phase,
        } = key
        {
            let mut p = if *phase == ReadPhase::Job {
                self.binding_provenance_at(*operation_id, *binding_revision, now())?
            } else if let Some(p) =
                self.reconciliation_provenance(*operation_id, *binding_revision)?
            {
                p
            } else {
                return Ok(());
            };
            p.consecutive_404 = 0;
            p.observer_authority_epoch = None;
            p.active_request_sequence = None;
            self.save_reconciliation_provenance(*operation_id, &p)?;
        }
        Ok(())
    }

    pub(self) fn write_read_finished(
        &self,
        key: &ReadKey,
        status: Option<u16>,
        category: Option<&str>,
        cancel: bool,
        record_http_success: bool,
    ) -> Result<()> {
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        self.db.execute(
            "UPDATE read_state SET in_flight=0,finished_at=?4,
            status=CASE WHEN ?7 THEN status ELSE ?5 END,
            failure_category=CASE WHEN ?7 OR (?5 IS NULL AND ?6 IS NULL) THEN failure_category ELSE ?6 END,
            last_http_success_at=CASE WHEN NOT ?7 AND ?8 AND ?5>=200 AND ?5<300 THEN ?4 ELSE last_http_success_at END
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![
                owner,
                purpose,
                resource,
                now(),
                status,
                category.map(safe_read_category),
                cancel,
                record_http_success
            ],
        )?;
        Ok(())
    }

    pub(crate) fn read_started(&self, key: &ReadKey) -> Result<bool> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let started = self.start_read_in(key, now())?;
        if started {
            self.invalidate_untracked_flight(key)?;
        }
        tx.commit()?;
        Ok(started)
    }

    pub(crate) fn reserve_challenge_batch(
        &self,
        config: &Config,
        candidates: &[ChallengeBatchCandidate<'_>],
        launch_at: i64,
        eligibility_cutoff: i64,
    ) -> Result<Vec<AdmittedChallenge>> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let endpoint_floor = self.request_not_before(config, Endpoint::Challenge, None)?;
        if endpoint_floor > eligibility_cutoff {
            return Ok(Vec::new());
        }
        let mut admitted = Vec::with_capacity(candidates.len());
        for cand in candidates {
            if !Self::observation_stamp_matches(&self.db, cand.lane, cand.expected_stamp)? {
                continue;
            }
            let key = ReadKey::Discovery {
                lane: cand.lane,
                source: DiscoverySource::Challenge,
            };
            let backoff = self.read_backoff(&key)?;
            if cand.ordinary_base_deadline.is_some() {
                let ordinary_next_at = if cand.allow_ordinary_failure_overlay {
                    self.ordinary_discovery_next_at_with_jitter(
                        config,
                        cand.lane,
                        &backoff,
                        cand.ordinary_failure_jitter,
                        launch_at,
                    )?
                } else {
                    self.discovery_next_at(config, cand.lane, &backoff)?
                };
                if ordinary_next_at > eligibility_cutoff {
                    continue;
                }
            } else if backoff.next_at > eligibility_cutoff {
                continue;
            }
            if !self.start_read_in(&key, launch_at)? {
                continue;
            }
            if let Some(base_deadline) = cand.ordinary_base_deadline {
                self.db.execute(
                    "INSERT INTO schedule(kind,next_at) VALUES (?1,?2)
                     ON CONFLICT(kind) DO UPDATE SET next_at=excluded.next_at",
                    params![cand.lane.as_str(), base_deadline],
                )?;
            }
            admitted.push(AdmittedChallenge {
                lane: cand.lane,
                ordinary_base_deadline: cand.ordinary_base_deadline,
                pre_failures: backoff.failures,
            });
        }
        tx.commit()?;
        Ok(admitted)
    }

    pub(self) fn start_read_in(&self, key: &ReadKey, at: i64) -> Result<bool> {
        if !self.ensure_read_row(key)? || self.read_backoff(key)?.next_at > at {
            return Ok(false);
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        Ok(self.db.execute(
            "UPDATE read_state SET in_flight=1,started_at=?4
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0 AND in_flight=0",
            params![owner, purpose, resource, at],
        )? == 1)
    }

    pub(crate) fn cancel_read(&self, key: &ReadKey) -> Result<()> {
        self.continuity()?;
        if self.has_stamped_operation_read(key)? {
            return Ok(());
        }
        if !self.read_current(key)? {
            return Ok(());
        }
        self.invalidate_untracked_flight(key)?;
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        self.db.execute(
            "UPDATE read_state SET in_flight=0,finished_at=?4
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![owner, purpose, resource, now()],
        )?;
        Ok(())
    }

    pub(crate) fn read_finished(
        &self,
        key: &ReadKey,
        status: Option<u16>,
        category: Option<&str>,
    ) -> Result<()> {
        self.continuity()?;
        if self.has_stamped_operation_read(key)? {
            return Ok(());
        }
        if !self.ensure_read_row(key)? {
            return Ok(());
        }
        self.invalidate_untracked_flight(key)?;
        self.write_read_finished(key, status, category, false, true)?;
        Ok(())
    }

    pub(crate) fn fail_read(
        &self,
        key: &ReadKey,
        base: u64,
        cap: u64,
        jitter: u64,
    ) -> Result<ReadBackoff> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let result = self.fail_read_in(&tx, key, base, cap, jitter)?;
        tx.commit()?;
        Ok(result)
    }

    pub(super) fn fail_read_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &ReadKey,
        base: u64,
        cap: u64,
        jitter: u64,
    ) -> Result<ReadBackoff> {
        if !self.ensure_read_row(key)? {
            return self.read_backoff(key);
        }
        let failures = self.read_backoff(key)?.failures.saturating_add(1);
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        let effective_cap = effective_read_backoff_cap(purpose, failures, cap);
        let local = not_before(read_delay(failures, base, effective_cap, jitter));
        tx.execute(
            "UPDATE read_state SET failures=?4,last_failure_at=?5,local_next_at=?6,
            failure_category=COALESCE(failure_category,'unusable_response')
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![owner, purpose, resource, failures, now(), local],
        )?;
        self.read_backoff(key)
    }

    pub(crate) fn reset_read(&self, key: &ReadKey) -> Result<()> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.reset_read_in(&tx, key)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn reset_read_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &ReadKey,
    ) -> Result<()> {
        if !self.ensure_read_row(key)? {
            return Ok(());
        }
        let (owner, purpose, resource, _) = self.read_parts(key)?;
        tx.execute(
            "UPDATE read_state SET failures=0,local_next_at=0,last_success_at=?4,failure_category=NULL
            WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
            params![owner, purpose, resource, now()],
        )?;
        Ok(())
    }

    pub(crate) fn reschedule_all_reads(&self, config: &Config) -> Result<()> {
        self.continuity()?;
        let at = now();
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let rows: Vec<(String, String, String, u32, i64)> = {
            let mut statement = tx.prepare(
                "SELECT owner,purpose,resource,failures,last_failure_at
                 FROM read_state
                 WHERE retired=0 AND failures>0 AND last_failure_at IS NOT NULL",
            )?;
            let mapped = statement.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (owner, purpose, resource, failures, failed_at) in rows {
            let (base, cap, jitter) = if owner == "account" {
                (
                    config.identity.retry_seconds,
                    config.identity.backoff_max_seconds,
                    config.identity.jitter_seconds,
                )
            } else {
                let lane = match owner.as_str() {
                    "answer" => LaneId::Answer,
                    "judge" => LaneId::Judge,
                    "mine" => LaneId::Mine,
                    _ => bail!("invalid read owner"),
                };
                let schedule = config.schedule(lane);
                let discovery = purpose == "discovery";
                (
                    if discovery {
                        schedule
                            .discovery_retry_seconds
                            .unwrap_or(schedule.retry_seconds)
                    } else {
                        schedule.retry_seconds
                    },
                    if discovery {
                        schedule
                            .discovery_backoff_max_seconds
                            .unwrap_or(schedule.backoff_max_seconds)
                    } else {
                        schedule.backoff_max_seconds
                    },
                    schedule.jitter_seconds,
                )
            };
            let effective_cap = effective_read_backoff_cap(&purpose, failures, cap);
            let deadline = failed_at
                .saturating_add(
                    read_delay(failures, base, effective_cap, jitter).min(i64::MAX as u64) as i64,
                )
                .saturating_add(1);
            tx.execute(
                "UPDATE read_state SET local_next_at=?4
                 WHERE owner=?1 AND purpose=?2 AND resource=?3 AND retired=0",
                params![owner, purpose, resource, deadline],
            )?;
        }
        Self::prune_retained_tables_in(&tx, at)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn prune_retained_observation_tables(&mut self, at: i64) -> Result<()> {
        self.continuity()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::prune_retained_tables_in(&tx, at)?;
        tx.commit()?;
        Ok(())
    }

    fn prune_retained_tables_in(tx: &rusqlite::Transaction<'_>, at: i64) -> Result<()> {
        const RETAIN_LANE_OBSERVATION_EVIDENCE_PER_LANE: i64 = 1_000;
        const EXPIRED_RESTRICTION_GRACE_SECONDS: i64 = 86_400;
        const IDLE_ASSIGNMENT_READ_RETENTION_SECONDS: i64 = 86_400;
        const RETIRED_READ_RETENTION_SECONDS: i64 = 7 * 86_400;
        tx.execute(
            "DELETE FROM request_restrictions WHERE not_before < ?1",
            [at.saturating_sub(EXPIRED_RESTRICTION_GRACE_SECONDS)],
        )?;
        tx.execute(
            "DELETE FROM read_state
             WHERE retired=1 AND MAX(COALESCE(finished_at, 0), COALESCE(started_at, 0)) < ?1",
            [at.saturating_sub(RETIRED_READ_RETENTION_SECONDS)],
        )?;
        tx.execute(
            "DELETE FROM read_state
             WHERE purpose='assignment' AND retired=0 AND in_flight=0
               AND operation_id IS NULL
               AND local_next_at <= ?1 AND server_not_before <= ?1
               AND retained_conservative_floor <= ?1
               AND MAX(COALESCE(finished_at, 0), COALESCE(started_at, 0)) < ?2",
            params![
                at,
                at.saturating_sub(IDLE_ASSIGNMENT_READ_RETENTION_SECONDS)
            ],
        )?;
        for lane in [LaneId::Answer, LaneId::Mine] {
            tx.execute(
                "DELETE FROM lane_observation_evidence
                 WHERE lane=?1 AND rowid NOT IN (
                     SELECT rowid FROM lane_observation_evidence
                     WHERE lane=?1
                     ORDER BY observed_at DESC, authority_epoch DESC, generation DESC, request_sequence DESC
                     LIMIT ?2
                 )",
                params![lane.as_str(), RETAIN_LANE_OBSERVATION_EVIDENCE_PER_LANE],
            )?;
        }
        Ok(())
    }

    pub(crate) fn header_restriction_ingest(&self) -> Option<crate::protocol::HeaderIngest> {
        self.database_file
            .is_some()
            .then(|| Box::new(self.public_header_ingest()) as _)
    }

    // A transport task cannot borrow the controller's connection. Lazily open the
    // same journal only on a header minimum, carrying all original continuity guards.
    pub(crate) fn public_header_ingest(
        &self,
    ) -> impl FnOnce(&[RestrictionEvidence]) -> Result<()> + Send + 'static + use<> {
        let binding = self.binding.clone();
        let writer_path = self.writer_path.clone();
        let database_file = self.database_file.clone();
        move |evidence| {
            let (path, expected) = database_file.as_ref().context("journal path missing")?;
            lane_control::check_file_identity(path, expected)?;
            let db = {
                let _opening = DATABASE_OPEN
                    .lock()
                    .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
                Connection::open_with_flags(
                    path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?
            };
            db.busy_timeout(std::time::Duration::from_secs(5))?;
            db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
            Self {
                db,
                binding,
                writer_path,
                database_file,
            }
            .ingest_restrictions(evidence)
        }
    }

    pub(crate) fn ingest_restrictions(&self, evidence: &[RestrictionEvidence]) -> Result<()> {
        self.continuity()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        self.ingest_restrictions_in(&tx, evidence)?;
        tx.commit()?;
        Ok(())
    }

    pub(self) fn ingest_restrictions_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        evidence: &[RestrictionEvidence],
    ) -> Result<()> {
        if evidence.is_empty() {
            return Ok(());
        }
        let (database_id, _) = self.database_identity()?;
        let identity: String =
            self.db
                .query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
                    r.get(0)
                })?;
        let identity: Value = serde_json::from_str(&identity)?;
        let current_authority = format!(
            "{}\n{}",
            identity["chain"]
                .as_str()
                .context("journal chain missing")?,
            identity["address"]
                .as_str()
                .context("journal address missing")?
        );
        let current_origin = canonical_origin(
            identity["base_url"]
                .as_str()
                .context("journal origin missing")?,
        )?;
        for item in evidence {
            let context = item.context();
            if context.meta.database_id != database_id
                || context.meta.request_id.is_empty()
                || context.method != context.endpoint.method().as_str()
                || item.observed_at() < context.started_at
                || item.not_before() < item.observed_at()
            {
                bail!("invalid request-bound restriction evidence");
            }
            let origin = canonical_origin(&context.origin)?;
            if origin != context.origin {
                bail!("noncanonical restriction origin");
            }
            let authority = format!("{}\n{}", context.chain, context.address);
            let (scope, target, reads, effects) = match item.scope() {
                RestrictionScope::AccountAuthenticated if context.authenticated => {
                    ("account_authenticated", "*".into(), true, true)
                }
                RestrictionScope::Resource { endpoint, resource }
                    if item.resource_matches_context() =>
                {
                    (
                        "resource",
                        resource_target(*endpoint, resource)?,
                        !endpoint.is_effect(),
                        endpoint.is_effect(),
                    )
                }
                RestrictionScope::AnswerJudgeEffects
                    if matches!(context.endpoint, Endpoint::Answer | Endpoint::Grade) =>
                {
                    ("answer_judge_effects", "*".into(), false, true)
                }
                _ => bail!("restriction scope does not match actual request"),
            };
            let basis = match item.basis() {
                RestrictionBasis::ServerRetryAfter => "server_retry_after",
                RestrictionBasis::LocalUnscoped429Cooldown => "local_unscoped_429_cooldown",
            };
            let server_minimum = item
                .server_minimum_seconds()
                .map(|seconds| i64::try_from(seconds).unwrap_or(i64::MAX));
            tx.execute(
                "INSERT INTO request_restrictions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                ON CONFLICT(authority,origin,scope,target,basis) DO UPDATE SET
                not_before=excluded.not_before,observed_at=excluded.observed_at,
                request_id=excluded.request_id,source=excluded.source,
                server_minimum_seconds=excluded.server_minimum_seconds,policy=excluded.policy
                WHERE excluded.not_before>not_before
                    OR (excluded.not_before=?14 AND not_before=?14 AND excluded.observed_at>=observed_at)",
                params![
                    authority,
                    origin,
                    scope,
                    target,
                    basis,
                    item.not_before(),
                    item.observed_at(),
                    context.meta.request_id,
                    endpoint_name(context.endpoint)?,
                    reads,
                    effects,
                    server_minimum,
                    item.policy(),
                    i64::MAX
                ],
            )?;
            if scope == "resource"
                && authority == current_authority
                && origin == current_origin
                && let (Some(id), Some(revision)) =
                    (&context.meta.operation_id, context.meta.binding_revision)
                && let Ok(id) = id.parse::<i64>()
            {
                tx.execute(
                    "UPDATE read_state SET server_not_before=MAX(server_not_before,?1)
                    WHERE operation_id=?2 AND binding_revision=?3 AND remote_resource=?4 AND retired=0
                    AND EXISTS(SELECT 1 FROM operations WHERE id=?2 AND binding_revision=?3)",
                    params![item.not_before(), id, revision, context.resource],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn request_floor_in(
        db: &Connection,
        config: &Config,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<(i64, Option<&'static str>, Option<String>)> {
        let origin = canonical_origin_for_config(config)?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let authority = format!("{}\n{}", config.network.chain, config.network.address);
        let target = resource
            .map(|r| resource_target(endpoint, r))
            .transpose()?
            .unwrap_or_default();
        let authenticated =
            endpoint.authenticated() || matches!(endpoint, Endpoint::Job | Endpoint::Receipt);
        Ok(db
            .query_row(
                "SELECT not_before,basis,scope FROM (
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='account_authenticated'
                        AND ?5 AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='resource' AND target=?6
                        AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='answer_judge_effects'
                        AND ?7 AND ((?4 AND effect_class) OR (NOT ?4 AND read_class))
                    UNION ALL
                    SELECT not_before,basis,scope,observed_at,origin FROM request_restrictions
                    WHERE authority=?1 AND origin IN (?2,?3) AND scope='legacy_account_effect'
                        AND ?4 AND effect_class)
                ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC LIMIT 1",
                params![
                    authority,
                    origin_bare,
                    origin_slash,
                    endpoint.is_effect(),
                    authenticated,
                    target,
                    matches!(endpoint, Endpoint::Answer | Endpoint::Grade)
                ],
                |r| {
                    let basis = parse_restriction_basis(r.get_ref(1)?.as_str()?);
                    Ok((r.get(0)?, basis, r.get(2)?))
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub(crate) fn request_not_before(
        &self,
        config: &Config,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<i64> {
        Ok(Self::request_floor_in(&self.db, config, endpoint, resource)?.0)
    }

    pub(crate) fn set_authority_epoch(&self, authority_epoch: u64) -> Result<()> {
        self.continuity()?;
        self.db.execute(
            "INSERT INTO runtime_authority VALUES(1,?1)
            ON CONFLICT(singleton) DO UPDATE SET authority_epoch=excluded.authority_epoch",
            [authority_epoch],
        )?;
        Ok(())
    }

    pub(crate) fn observe_lane(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
        admission: &AdmissionStampSnapshot,
    ) -> Result<bool> {
        self.observe_lane_in(lane, stamp, observation, Some(admission))
    }

    #[cfg(test)]
    pub(crate) fn seed_lane_observation_for_test(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
    ) -> Result<bool> {
        self.observe_lane_in(lane, stamp, observation, None)
    }

    fn observe_lane_in(
        &self,
        lane: LaneId,
        stamp: LaneObservationStamp,
        observation: LaneObservation<'_>,
        admission: Option<&AdmissionStampSnapshot>,
    ) -> Result<bool> {
        let LaneObservation {
            epoch,
            answered,
            fingerprint,
            challenge,
        } = observation;
        let LaneObservationStamp {
            authority_epoch,
            generation,
            request_sequence,
            started_at,
            completed_at,
        } = stamp;
        self.continuity()?;
        if lane == LaneId::Judge {
            bail!("judge has no challenge snapshot");
        }
        if completed_at < started_at {
            bail!("snapshot completion precedes request start");
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        if let Some(admission) = admission
            && (generation != admission.account_generation
                || authority_epoch != admission.authority_epoch
                || !Self::observation_stamp_matches(&tx, lane, admission)?)
        {
            return Ok(false);
        }
        let previous: Option<(u64, bool, bool)> = tx
            .query_row(
                "SELECT epoch,answered,authority_epoch=?2 AND generation=?3 AND fingerprint=?4
                 FROM lane_observations WHERE lane=?1",
                params![lane.as_str(), authority_epoch, generation, fingerprint],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let changed = tx.execute(
            "INSERT INTO lane_observations SELECT ?1,?2,?3,?4,?5,?6,?7,?6,?8,?9,?10
            WHERE EXISTS(SELECT 1 FROM control WHERE generation=?3)
              AND EXISTS(SELECT 1 FROM runtime_authority WHERE authority_epoch=?2)
            ON CONFLICT(lane) DO UPDATE SET authority_epoch=excluded.authority_epoch,generation=excluded.generation,
            request_sequence=excluded.request_sequence,started_at=excluded.started_at,observed_at=excluded.observed_at,
            epoch=excluded.epoch,first_observed_at=CASE WHEN epoch=excluded.epoch THEN first_observed_at ELSE excluded.first_observed_at END,
            answered=excluded.answered,fingerprint=excluded.fingerprint,challenge=excluded.challenge
            WHERE excluded.epoch>=epoch AND (excluded.authority_epoch!=authority_epoch OR
                (excluded.authority_epoch=authority_epoch AND excluded.generation>=generation AND excluded.request_sequence>request_sequence))",
            params![
                lane.as_str(),
                authority_epoch,
                generation,
                request_sequence,
                started_at,
                completed_at,
                epoch,
                answered,
                fingerprint,
                serde_json::to_string(challenge)?
            ],
        )?;
        if changed == 1 && previous != Some((epoch, answered, true)) {
            tx.execute(
                "INSERT OR IGNORE INTO lane_observation_evidence VALUES (?1,?2,?3,?4,?5,?6,?7,1)",
                params![
                    lane.as_str(),
                    authority_epoch,
                    generation,
                    request_sequence,
                    completed_at,
                    epoch,
                    fingerprint
                ],
            )?;
        } else if changed == 0 {
            tx.execute(
                "INSERT OR IGNORE INTO lane_observation_evidence
                 SELECT ?1,?2,?3,?4,?5,?6,?7,0
                 WHERE NOT EXISTS(SELECT 1 FROM lane_observation_evidence INDEXED BY lane_observation_rejected
                    WHERE lane=?1 AND authority_epoch=?2 AND generation=?3
                    AND epoch=?6 AND fingerprint=?7 AND applied=0)",
                params![
                    lane.as_str(),
                    authority_epoch,
                    generation,
                    request_sequence,
                    completed_at,
                    epoch,
                    fingerprint
                ],
            )?;
        }
        if changed == 1 {
            let path = format!("$.challenge_provenance.{}", lane.as_str());
            if let Some(stamp) = admission {
                tx.execute(
                    "UPDATE runtime_state SET lane_participation=json_set(
                    COALESCE(lane_participation,'{}'),?1,json(?2)) WHERE singleton=1",
                    params![
                        path,
                        serde_json::to_string(
                            &json!({"stamp":stamp,"request_sequence":request_sequence})
                        )?
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE runtime_state SET lane_participation=json_remove(
                    COALESCE(lane_participation,'{}'),?1) WHERE singleton=1",
                    [path],
                )?;
            }
            if previous.map(|p| p.0) != Some(epoch) {
                tx.execute(
                    "INSERT INTO events(at,code,kind) VALUES(?1,'epoch_observed',?2)",
                    params![completed_at, lane.as_str()],
                )?;
            }
            if previous.map(|p| (p.0, p.1)) != Some((epoch, answered)) {
                tx.execute(
                    "INSERT INTO events(at,code,kind) VALUES(?1,?2,?3)",
                    params![
                        completed_at,
                        if answered {
                            "challenge_answered"
                        } else {
                            "challenge_unanswered"
                        },
                        lane.as_str()
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(changed == 1)
    }

    pub(crate) fn lane_observation(&self, lane: LaneId) -> Result<Option<Value>> {
        self.db
            .query_row(
                "SELECT authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge
            FROM lane_observations WHERE lane=?1",
                [lane.as_str()],
                |r| {
                    Ok((
                        json!({
                            "lane": lane,
                            "authority_epoch": r.get::<_, u64>(0)?,
                            "generation": r.get::<_, i64>(1)?,
                            "request_sequence": r.get::<_, u64>(2)?,
                            "started_at": r.get::<_, i64>(3)?,
                            "observed_at": r.get::<_, i64>(4)?,
                            "epoch": r.get::<_, u64>(5)?,
                            "first_observed_at": r.get::<_, i64>(6)?,
                            "answered": r.get::<_, bool>(7)?,
                            "fingerprint": r.get::<_, String>(8)?,
                            "basis": "lane_authenticated_observation"
                        }),
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .optional()?
            .map(|(mut value, challenge)| -> Result<Value> {
                value["challenge"] = serde_json::from_str(&challenge)?;
                Ok(value)
            })
            .transpose()
    }
}

fn parse_restriction_basis(raw: &str) -> Option<&'static str> {
    match raw {
        "server_retry_after" => Some("server_retry_after"),
        "local_unscoped_429_cooldown" => Some("local_unscoped_429_cooldown"),
        "retained_legacy_floor" => Some("retained_legacy_floor"),
        _ => None,
    }
}

pub(super) struct ReadRestrictionCache {
    account_authenticated: Option<(i64, Option<&'static str>)>,
    resources: std::collections::HashMap<String, (i64, Option<&'static str>)>,
}

impl ReadRestrictionCache {
    pub(super) fn load_for_targets(
        db: &Connection,
        config: &Config,
        targets: &[String],
    ) -> Result<Self> {
        let origin = canonical_origin_for_config(config)?;
        let (origin_bare, origin_slash) = origin_lookup_keys(&origin);
        let authority = format!("{}\n{}", config.network.chain, config.network.address);
        let account_authenticated: Option<(i64, Option<&'static str>)> = db
            .query_row(
                "SELECT not_before,basis FROM request_restrictions
                 WHERE authority=?1 AND origin IN (?2,?3) AND read_class!=0
                   AND scope='account_authenticated'
                 ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC LIMIT 1",
                params![authority, origin_bare, origin_slash],
                |r| {
                    let not_before: i64 = r.get(0)?;
                    let basis = parse_restriction_basis(r.get_ref(1)?.as_str()?);
                    Ok((not_before, basis))
                },
            )
            .optional()?;
        let mut resources: std::collections::HashMap<String, (i64, Option<&'static str>)> =
            std::collections::HashMap::with_capacity(targets.len());
        for chunk in targets.chunks(256) {
            let placeholders = (4..4 + chunk.len())
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT target,not_before,basis FROM request_restrictions
                 WHERE authority=?1 AND origin IN (?2,?3) AND read_class!=0
                   AND scope='resource' AND target IN ({placeholders})
                 ORDER BY not_before DESC, observed_at DESC, (origin = ?2) DESC"
            );
            let mut stmt = db.prepare(&sql)?;
            let mut bind_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 3);
            bind_params.push(&authority);
            bind_params.push(&origin_bare);
            bind_params.push(&origin_slash);
            for target in chunk {
                bind_params.push(target);
            }
            let mut rows = stmt.query(bind_params.as_slice())?;
            while let Some(r) = rows.next()? {
                let target: String = r.get(0)?;
                let not_before: i64 = r.get(1)?;
                let basis = parse_restriction_basis(r.get_ref(2)?.as_str()?);
                resources.entry(target).or_insert((not_before, basis));
            }
        }
        Ok(Self {
            account_authenticated,
            resources,
        })
    }

    pub(super) fn target_key(endpoint: Endpoint, raw: &str) -> Result<String> {
        resource_target(endpoint, raw)
    }

    pub(super) fn floor(
        &self,
        endpoint: Endpoint,
        resource: Option<&str>,
    ) -> Result<(i64, Option<&'static str>)> {
        debug_assert!(
            matches!(endpoint, Endpoint::Job | Endpoint::Receipt),
            "ReadRestrictionCache only covers authenticated job/receipt reads"
        );
        let mut best = self.account_authenticated;
        if let Some(raw) = resource {
            let target = resource_target(endpoint, raw)?;
            if let Some(&(not_before, basis)) = self.resources.get(&target)
                && best.is_none_or(|(cur, _)| not_before > cur)
            {
                best = Some((not_before, basis));
            }
        }
        Ok(best.unwrap_or((0, None)))
    }
}
