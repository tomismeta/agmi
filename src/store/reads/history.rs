use super::*;

pub(crate) const MAX_HISTORICAL_RECEIPT_WITNESSES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HistoricalReceiptWitnessKey {
    pub(crate) operation_id: i64,
    pub(crate) binding_revision: i64,
    pub(crate) txid: String,
    pub(crate) authority_epoch: u64,
    pub(crate) control_generation: i64,
    pub(crate) lane_revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalReceiptTimestamps {
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
    pub(crate) now_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommittedReceiptReadEvidence {
    pub(crate) authority_epoch: u64,
    pub(crate) control_generation: i64,
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalReceiptWitness {
    pub(crate) key: HistoricalReceiptWitnessKey,
    pub(crate) lane: LaneId,
    pub(crate) started_at: i64,
    pub(crate) finished_at: i64,
    pub(crate) last_http_success_at: i64,
    pub(crate) last_success_at: i64,
    pub(crate) request_sequence: u64,
    pub(crate) repeats: u8,
    pub(crate) verified_due_at: Option<i64>,
}

#[derive(Debug)]
struct ReceiptPrior {
    lane: LaneId,
    key: HistoricalReceiptWitnessKey,
    repeats: u8,
}

#[derive(Default, Debug)]
pub(crate) struct HistoricalReceiptWitnessRing {
    entries: std::collections::BTreeMap<i64, HistoricalReceiptWitness>,
    in_flight_prior: std::collections::BTreeMap<(i64, i64, u64), ReceiptPrior>,
}

impl HistoricalReceiptWitnessRing {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn get(&self, operation_id: i64) -> Option<&HistoricalReceiptWitness> {
        self.entries.get(&operation_id)
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.in_flight_prior.clear();
    }

    pub(crate) fn invalidate_lane(&mut self, lane: LaneId) {
        self.entries.retain(|_, w| w.lane != lane);
        self.in_flight_prior.retain(|_, prior| prior.lane != lane);
    }

    pub(crate) fn invalidate_operation(&mut self, operation_id: i64) {
        self.entries.remove(&operation_id);
        self.in_flight_prior
            .retain(|(op_id, _, _), _| *op_id != operation_id);
    }

    pub(crate) fn record_in_flight_start(
        &mut self,
        operation_id: i64,
        binding_revision: i64,
        request_sequence: u64,
        automatic: bool,
    ) {
        let prev = self.entries.remove(&operation_id);
        if !automatic {
            self.in_flight_prior
                .retain(|(op_id, _, _), _| *op_id != operation_id);
            return;
        }
        if let Some(witness) = prev
            && witness.key.binding_revision == binding_revision
        {
            if self.in_flight_prior.len() >= MAX_HISTORICAL_RECEIPT_WITNESSES
                && let Some(oldest_key) = self.in_flight_prior.keys().next().cloned()
            {
                self.in_flight_prior.remove(&oldest_key);
            }
            self.in_flight_prior.insert(
                (operation_id, binding_revision, request_sequence),
                ReceiptPrior {
                    lane: witness.lane,
                    key: witness.key,
                    repeats: witness.repeats,
                },
            );
        }
    }

    pub(crate) fn finish_non_open(
        &mut self,
        operation_id: i64,
        binding_revision: i64,
        request_sequence: u64,
    ) {
        self.entries.remove(&operation_id);
        self.in_flight_prior
            .remove(&(operation_id, binding_revision, request_sequence));
    }

    pub(crate) fn record_open_receipt(
        &mut self,
        lane: LaneId,
        key: HistoricalReceiptWitnessKey,
        ts: HistoricalReceiptTimestamps,
        request_sequence: u64,
    ) -> bool {
        let valid_ts = ts.started_at >= 0
            && ts.started_at <= ts.finished_at
            && ts.finished_at == ts.last_http_success_at
            && ts.last_http_success_at <= ts.last_success_at
            && ts.last_success_at <= ts.now_at;
        let prior = self.in_flight_prior.remove(&(
            key.operation_id,
            key.binding_revision,
            request_sequence,
        ));
        if !valid_ts {
            self.invalidate_operation(key.operation_id);
            return false;
        }
        let repeats = match prior {
            Some(prior) if prior.lane == lane && prior.key == key => {
                prior.repeats.saturating_add(1)
            }
            _ => 1,
        };
        let op_id = key.operation_id;
        self.entries.remove(&op_id);
        if self.entries.len() >= MAX_HISTORICAL_RECEIPT_WITNESSES
            && let Some((&evict_id, _)) = self
                .entries
                .iter()
                .min_by_key(|(_, w)| (w.finished_at, w.key.operation_id))
        {
            self.entries.remove(&evict_id);
        }
        self.entries.insert(
            op_id,
            HistoricalReceiptWitness {
                key,
                lane,
                started_at: ts.started_at,
                finished_at: ts.finished_at,
                last_http_success_at: ts.last_http_success_at,
                last_success_at: ts.last_success_at,
                request_sequence,
                repeats,
                verified_due_at: None,
            },
        );
        true
    }

    pub(crate) fn set_verified_due_at(&mut self, operation_id: i64, due_at: Option<i64>) {
        if let Some(w) = self.entries.get_mut(&operation_id) {
            w.verified_due_at = due_at;
        }
    }

    pub(crate) fn lane_summary(&self, lane: LaneId, now_s: i64) -> (u32, Option<i64>) {
        let mut count = 0u32;
        let mut earliest: Option<i64> = None;
        for w in self.entries.values() {
            if w.lane == lane
                && let Some(due) = w.verified_due_at
                && due > now_s
            {
                count = count.saturating_add(1);
                earliest = Some(earliest.map_or(due, |prev| prev.min(due)));
            }
        }
        (count, earliest)
    }

    pub(super) fn candidate_for_fact(
        &self,
        fact: &inspection::PageFact,
    ) -> Option<&HistoricalReceiptWitness> {
        if fact.state != "confirmed" {
            return None;
        }
        let txid = fact.txid.as_deref()?;
        let w = self.entries.get(&fact.id)?;
        (w.key.binding_revision == fact.binding_revision && w.key.txid == txid).then_some(w)
    }

    pub(super) fn validate_for_fact(
        &self,
        fact: &inspection::PageFact,
        snapshot: &inspection::SnapshotFacts,
        stamp: &AdmissionStampSnapshot,
        at: i64,
    ) -> Option<&HistoricalReceiptWitness> {
        let w = self.candidate_for_fact(fact)?;
        fact.settlement_epoch?;
        if snapshot.authority_epoch != Some(stamp.authority_epoch) {
            return None;
        }
        if w.key.authority_epoch != stamp.authority_epoch
            || w.key.control_generation != stamp.account_generation
            || w.key.lane_revision != stamp.lane_config_revision
        {
            return None;
        }
        let read = fact.read?;
        if read.in_flight || read.status != Some(200) || read.failures != 0 {
            return None;
        }
        let p = fact.provenance.as_ref()?;
        if p.binding_revision != fact.binding_revision
            || p.active_request_sequence.is_some()
            || p.observer_authority_epoch != Some(stamp.authority_epoch)
        {
            return None;
        }
        if read.started_at != Some(w.started_at)
            || read.finished_at != Some(w.finished_at)
            || read.last_http_success_at != Some(w.last_http_success_at)
            || read.usable_at != Some(w.last_success_at)
        {
            return None;
        }
        if w.started_at < 0
            || w.started_at > w.finished_at
            || w.finished_at != w.last_http_success_at
            || w.last_http_success_at > w.last_success_at
            || w.last_success_at > at
        {
            return None;
        }
        Some(w)
    }
}

impl Store {
    pub(crate) fn committed_receipt_read_evidence(
        &self,
        operation_id: i64,
        binding_revision: i64,
        expected_txid: &str,
        expected_authority_epoch: u64,
    ) -> Result<Option<CommittedReceiptReadEvidence>> {
        let Some(row) = self
            .db
            .query_row(
                "SELECT a.authority_epoch, c.generation, o.state, o.binding_revision, o.txid,
                        r.started_at, r.finished_at, r.last_http_success_at, r.last_success_at,
                        r.status, r.failures, r.in_flight
                 FROM runtime_authority a, control c, operations o, read_state r
                 WHERE a.singleton=1 AND c.singleton=1
                   AND o.id=?1 AND r.operation_id=o.id
                   AND r.binding_revision=o.binding_revision AND r.purpose='receipt' AND r.retired=0",
                [operation_id],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                        r.get::<_, Option<u16>>(9)?,
                        r.get::<_, u32>(10)?,
                        r.get::<_, bool>(11)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        let (
            authority_epoch,
            control_generation,
            state,
            live_revision,
            live_txid,
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
            status,
            failures,
            in_flight,
        ) = row;
        if authority_epoch != expected_authority_epoch
            || state != "confirmed"
            || live_revision != binding_revision
            || live_txid.as_deref() != Some(expected_txid)
            || status != Some(200)
            || failures != 0
            || in_flight
        {
            return Ok(None);
        }
        let Some(p) = self.reconciliation_provenance(operation_id, binding_revision)? else {
            return Ok(None);
        };
        if p.active_request_sequence.is_some()
            || p.observer_authority_epoch != Some(expected_authority_epoch)
        {
            return Ok(None);
        }
        let (
            Some(started_at),
            Some(finished_at),
            Some(last_http_success_at),
            Some(last_success_at),
        ) = (
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
        )
        else {
            return Ok(None);
        };
        if started_at < 0
            || started_at > finished_at
            || finished_at != last_http_success_at
            || last_http_success_at > last_success_at
        {
            return Ok(None);
        }
        Ok(Some(CommittedReceiptReadEvidence {
            authority_epoch,
            control_generation,
            started_at,
            finished_at,
            last_http_success_at,
            last_success_at,
        }))
    }
}
