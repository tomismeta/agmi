use super::*;
use serde::{Deserialize, Serialize};

pub(crate) const READ_SCHEDULE_SCHEMA: u32 = 1;
pub(crate) const MAX_READ_SCHEDULE_BYTES: usize = 4 * 1024;
pub(crate) const SCHEDULED_IDLE_CHALLENGE_OBJECTIVE_SECONDS: u64 = 210;
pub(crate) const SCHEDULED_IDLE_JUDGE_OBJECTIVE_SECONDS: u64 = 105;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadScheduleLane {
    pub lane: String,
    pub control_revision: i64,
    pub config_revision: String,
    #[serde(default)]
    pub source_seq: Option<u64>,
    pub source_at: i64,
    pub evidence_until: i64,
    pub ordinary_at: i64,
    #[serde(default)]
    pub wake_at: Option<i64>,
    pub reason: String,
    #[serde(default)]
    pub paired: bool,
    pub historical_count: u16,
    #[serde(default)]
    pub earliest_historical_recheck_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadScheduleSnapshot {
    pub schema: u32,
    pub sampled_at: i64,
    pub lanes: Vec<ReadScheduleLane>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QualifiedReadScheduleLane {
    pub lane: String,
    pub reason: String,
    pub wake_at: Option<i64>,
    pub evidence_until: Option<i64>,
    pub evidence_expired: bool,
    pub ordinary_at: i64,
    pub next_ordinary_at: Option<i64>,
    pub paired: bool,
    pub historical_count: u16,
    pub earliest_historical_recheck_at: Option<i64>,
}

impl QualifiedReadScheduleLane {
    pub(crate) fn status_view(&self) -> Option<Value> {
        let wake_at = self.wake_at?;
        let evidence_until = self.evidence_until?;
        Some(json!({
            "state": "scheduled_idle",
            "reason": self.reason,
            "wake_at": wake_at,
            "evidence_until": evidence_until,
            "evidence_expired": self.evidence_expired,
            "no_dispatch_authority": true,
        }))
    }

    pub(crate) fn reads_view(&self) -> Value {
        let mut obj =
            if let (Some(wake_at), Some(evidence_until)) = (self.wake_at, self.evidence_until) {
                json!({
                    "lane": self.lane,
                    "state": "scheduled_idle",
                    "reason": self.reason,
                    "wake_at": wake_at,
                    "evidence_until": evidence_until,
                    "evidence_expired": self.evidence_expired,
                    "ordinary_at": self.ordinary_at,
                    "paired": self.paired,
                    "historical_count": self.historical_count,
                    "no_dispatch_authority": true,
                })
            } else {
                json!({
                    "lane": self.lane,
                    "state": "ordinary",
                    "reason": self.reason,
                    "ordinary_at": self.ordinary_at,
                    "paired": false,
                    "historical_count": self.historical_count,
                    "no_dispatch_authority": true,
                })
            };
        if let Some(next) = self.next_ordinary_at {
            obj["next_ordinary_at"] = json!(next);
        }
        if let Some(ts) = self.earliest_historical_recheck_at {
            obj["earliest_historical_recheck_at"] = json!(ts);
        }
        obj
    }
}

pub(crate) fn valid_lowerhex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ReadScheduleSnapshot {
    pub(crate) fn objective_seconds_for(kind: LaneId) -> u64 {
        match kind {
            LaneId::Answer | LaneId::Mine => SCHEDULED_IDLE_CHALLENGE_OBJECTIVE_SECONDS,
            LaneId::Judge => SCHEDULED_IDLE_JUDGE_OBJECTIVE_SECONDS,
        }
    }

    pub(crate) fn validate(&self) -> bool {
        if self.schema != READ_SCHEDULE_SCHEMA
            || self.sampled_at < 0
            || self.lanes.is_empty()
            || self.lanes.len() > 3
        {
            return false;
        }
        let mut prev_lane: Option<&str> = None;
        let mut answer_paired: Option<&ReadScheduleLane> = None;
        let mut mine_paired: Option<&ReadScheduleLane> = None;
        for row in &self.lanes {
            let Some(kind) = LaneId::parse(&row.lane) else {
                return false;
            };
            if prev_lane.is_some_and(|prev| prev >= row.lane.as_str()) {
                return false;
            }
            prev_lane = Some(row.lane.as_str());
            if row.control_revision < 0
                || !valid_lowerhex_64(&row.config_revision)
                || row.ordinary_at < 0
                || row.earliest_historical_recheck_at.is_some_and(|ts| ts < 0)
            {
                return false;
            }
            match row.reason.as_str() {
                "settled" | "empty" => {
                    let Some(wake_at) = row.wake_at else {
                        return false;
                    };
                    let seq_ok = match kind {
                        LaneId::Answer | LaneId::Mine => {
                            row.reason == "settled" && row.source_seq.is_some_and(|s| s > 0)
                        }
                        LaneId::Judge => row.reason == "empty" && row.source_seq.is_none(),
                    };
                    if !seq_ok
                        || row.source_at < 0
                        || row.evidence_until < row.source_at
                        || wake_at <= row.source_at
                        || wake_at <= row.ordinary_at
                    {
                        return false;
                    }
                }
                "ordinary" | "ordinary_retry" | "pressure" => {
                    if row.source_seq.is_some()
                        || row.source_at != 0
                        || row.evidence_until != 0
                        || row.wake_at.is_some()
                        || row.paired
                    {
                        return false;
                    }
                }
                _ => return false,
            }
            if row.paired {
                match kind {
                    LaneId::Answer => answer_paired = Some(row),
                    LaneId::Mine => mine_paired = Some(row),
                    LaneId::Judge => return false,
                }
            }
        }
        match (answer_paired, mine_paired) {
            (None, None) => {}
            (Some(a), Some(m))
                if a.source_at == m.source_at
                    && a.evidence_until == m.evidence_until
                    && a.wake_at == m.wake_at => {}
            _ => return false,
        }
        crate::net::traffic::json_serialized_len(self)
            .is_some_and(|len| len <= MAX_READ_SCHEDULE_BYTES)
    }
}

impl Store {
    pub(crate) fn discovery_next_at(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
    ) -> Result<i64> {
        let (success, persisted_next_at) = if backoff.failures > 0 {
            (None, 0)
        } else {
            (self.discovery_last_success_at(lane)?, self.next_at(lane)?)
        };
        let endpoint = if lane == LaneId::Judge {
            Endpoint::Assignments
        } else {
            Endpoint::Challenge
        };
        let server_not_before = self.request_not_before(config, endpoint, None)?;
        Ok(crate::decision::pacing::clamp_durable_deadline(
            crate::decision::pacing::DurableDeadlineInput {
                persisted_next_at,
                last_success_at: success,
                backoff_failures: backoff.failures,
                backoff_next_at: backoff.next_at,
                server_not_before,
                max_ceiling_seconds: config.ordinary_discovery_max_ceiling_seconds(lane),
            },
        ))
    }

    pub(crate) fn ordinary_discovery_failure_overlay(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        jitter: u64,
        now_unix: i64,
    ) -> Option<i64> {
        let schedule = config.schedule(lane);
        let configured_base = schedule
            .discovery_retry_seconds
            .unwrap_or(schedule.retry_seconds);
        let configured_cap = schedule
            .discovery_backoff_max_seconds
            .unwrap_or(schedule.backoff_max_seconds);
        crate::decision::pacing::ordinary_failure_overlay_deadline(
            backoff.last_failure_at,
            backoff.failures,
            configured_base,
            configured_cap,
            schedule.poll_seconds,
            schedule.observation_max_age_seconds,
            jitter,
            now_unix,
        )
    }

    pub(crate) fn ordinary_discovery_next_at_with_jitter(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        jitter: u64,
        now_unix: i64,
    ) -> Result<i64> {
        let mandatory = self.discovery_next_at(config, lane, backoff)?;
        let overlay =
            self.ordinary_discovery_failure_overlay(config, lane, backoff, jitter, now_unix);
        Ok(overlay.map_or(mandatory, |gate| mandatory.max(gate)))
    }

    pub(crate) fn ordinary_discovery_next_at(
        &self,
        config: &Config,
        lane: LaneId,
        backoff: &ReadBackoff,
        now_unix: i64,
    ) -> Result<i64> {
        let max_jitter = config.schedule(lane).jitter_seconds;
        self.ordinary_discovery_next_at_with_jitter(config, lane, backoff, max_jitter, now_unix)
    }

    pub(crate) fn discovery_last_success_at(&self, lane: LaneId) -> Result<Option<i64>> {
        let resource = if lane == LaneId::Judge {
            "assignments"
        } else {
            "challenge"
        };
        Ok(self
            .db
            .query_row(
                "SELECT last_success_at FROM read_state
                 WHERE owner=?1 AND purpose='discovery' AND resource=?2 AND retired=0",
                params![lane.as_str(), resource],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub(crate) fn lane_has_ordinary_idle_blockers(
        &self,
        lane: LaneId,
        epoch_prefix: Option<u64>,
    ) -> Result<bool> {
        self.has_idle_blockers(
            lane,
            epoch_prefix,
            crate::store::state::OperationState::NON_TERMINAL_SQL_IN_LIST,
        )
    }

    fn has_idle_blockers(
        &self,
        lane: LaneId,
        epoch_prefix: Option<u64>,
        in_list: &str,
    ) -> Result<bool> {
        let (lo, hi) = epoch_prefix
            .map(|epoch| (Some(format!("{epoch}:")), Some(format!("{epoch};"))))
            .unwrap_or((None, None));
        // A retry label remains in the attempt ledger after a replacement wins.
        // Only a later success for that same model work item makes it idle history.
        let exists: bool = self.db.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM operations o
                 WHERE o.kind=?1 AND (?2 IS NULL OR (o.work_key>=?2 AND o.work_key<?3))
                 AND o.state IN ({in_list})
                 AND (o.state!='retry_model' OR NOT EXISTS(
                    SELECT 1 FROM operations later
                    WHERE later.kind=o.kind AND later.work_key=o.work_key COLLATE NOCASE
                    AND later.id>o.id AND later.state IN ('completed','confirmed','final')
                 )))"
            ),
            params![lane.as_str(), lo, hi],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    pub(crate) fn lane_scheduled_idle_operations_clear(
        &self,
        config: &Config,
        kind: LaneId,
        current_work: Option<(u64, &str)>,
        at: i64,
    ) -> Result<bool> {
        let current_epoch = current_work.map(|(epoch, _)| epoch);
        let mut totals = Self::uncertainty_accounting(&self.db, config, kind, None, None, false)?;
        if !self.fresh_lane_admission_open(config, kind, current_epoch, at, &mut totals)? {
            return Ok(false);
        }
        if self.has_idle_blockers(
            kind,
            None,
            "'generating','loop_active','retry_model','model_unknown',
             'generated','prepared','retry','dispatching'",
        )? {
            return Ok(false);
        }
        let mut stmt = self.db.prepare(
            "SELECT state, work_key, txid FROM operations
             WHERE kind=?1 AND state IN ('queued','included_pending','unknown','confirmed')",
        )?;
        let mut rows = stmt.query([kind.as_str()])?;
        let parse_work_key_epoch = |wk: &str| -> Option<u64> {
            wk.split_once(':')
                .and_then(|(ep, _)| ep.parse::<u64>().ok())
        };
        let exact_key = current_work.map(|(ep, fp)| format!("{ep}:{fp}"));
        let mut current_confirmed = 0u32;
        while let Some(row) = rows.next()? {
            let state = row.get_ref(0)?.as_str()?;
            let work_key = row.get_ref(1)?.as_str()?;
            let txid = row.get_ref(2)?.as_str_or_null()?;
            match state {
                "queued" | "included_pending" | "unknown" => {
                    let strictly_historical = matches!(kind, LaneId::Answer | LaneId::Mine)
                        && current_epoch.is_some_and(|cur| {
                            parse_work_key_epoch(work_key).is_some_and(|ep| ep < cur)
                        });
                    if !strictly_historical {
                        return Ok(false);
                    }
                }
                "confirmed" => {
                    if txid.is_none_or(|t| t.is_empty()) {
                        return Ok(false);
                    }
                    match kind {
                        LaneId::Answer | LaneId::Mine => {
                            let Some(cur_epoch) = current_epoch else {
                                return Ok(false);
                            };
                            if exact_key.as_deref() == Some(work_key) {
                                current_confirmed = current_confirmed.saturating_add(1);
                                if current_confirmed > 1 {
                                    return Ok(false);
                                }
                            } else if parse_work_key_epoch(work_key)
                                .is_none_or(|ep| ep >= cur_epoch)
                            {
                                return Ok(false);
                            }
                        }
                        LaneId::Judge => {}
                    }
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    pub(crate) fn latest_completed_mine_id_for_epoch(&self, epoch: u64) -> Result<Option<i64>> {
        Ok(self
            .db
            .query_row(
                "SELECT CASE WHEN state IN ('completed','confirmed','final') THEN id END FROM operations
                 WHERE kind='mine' AND work_key>=?1 AND work_key<?2 ORDER BY id DESC LIMIT 1",
                params![format!("{epoch}:"), format!("{epoch};")],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten())
    }

    pub(crate) fn lane_participation_stamp_current(
        &self,
        lane: LaneId,
        stamp: &crate::store::AdmissionStampSnapshot,
    ) -> Result<bool> {
        if !Self::observation_stamp_matches(&self.db, lane, stamp)? {
            return Ok(false);
        }
        let stored: Option<String> = self
            .db
            .query_row(
                "SELECT lane_participation FROM runtime_state WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(raw) = stored else {
            return Ok(false);
        };
        let parsed: Value = serde_json::from_str(&raw)?;
        let expected = serde_json::to_value(stamp)?;
        Ok(parsed[lane.as_str()]["stamp"] == expected)
    }

    pub(crate) fn wake_delay(&self, config: &Config, fallback: u64) -> Result<u64> {
        self.wake_delay_at(config, fallback, now())
    }

    pub(super) fn wake_delay_at(
        &self,
        config: &Config,
        fallback: u64,
        current: i64,
    ) -> Result<u64> {
        let mut deadline = current.saturating_add(fallback.min(i64::MAX as u64) as i64);
        for lane in [LaneId::Answer, LaneId::Judge, LaneId::Mine] {
            if config.mode(lane) != Mode::Off {
                let key = ReadKey::Discovery {
                    lane,
                    source: if lane == LaneId::Judge {
                        DiscoverySource::Assignments
                    } else {
                        DiscoverySource::Challenge
                    },
                };
                let backoff = self.read_backoff(&key)?;
                let has_targeted_wait: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM operations WHERE kind=?1 AND state='prepared')",
                    [lane.as_str()],
                    |row| row.get(0),
                )?;
                let next = if has_targeted_wait {
                    self.discovery_next_at(config, lane, &backoff)?
                } else {
                    self.ordinary_discovery_next_at(config, lane, &backoff, current)?
                };
                if next > current {
                    deadline = deadline.min(next);
                }
            }
            let pending: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations INDEXED BY operations_reconciliation
                WHERE kind=?1 AND state IN ('queued','unknown','included_pending','confirmed')
                AND (job_id IS NOT NULL OR txid IS NOT NULL))",
                [lane.as_str()],
                |row| row.get(0),
            )?;
            if pending {
                let schedule = config.schedule(lane);
                let interval = schedule
                    .queued_job_polling
                    .map_or(schedule.retry_seconds, |policy| policy.initial_seconds)
                    .max(1);
                deadline =
                    deadline.min(current.saturating_add(interval.min(i64::MAX as u64) as i64));
                for name in [
                    format!("reconciliation:{}", lane.as_str()),
                    format!("reconciliation:fair:{}", lane.as_str()),
                    format!("reconciliation:missing:{}", lane.as_str()),
                ] {
                    let next = self.reconciliation_schedule(&name)?.0;
                    if next > current {
                        deadline = deadline.min(next);
                    }
                }
            }
        }
        let restriction: Option<i64> = self
            .db
            .query_row(
                "SELECT not_before FROM request_restrictions WHERE not_before>?1
                ORDER BY not_before LIMIT 1",
                [current],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(next) = restriction {
            deadline = deadline.min(next);
        }
        Ok(deadline.saturating_sub(current).max(1) as u64)
    }
}
