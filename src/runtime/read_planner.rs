#![forbid(unsafe_code)]

use crate::decision::fairness;
use crate::decision::read_demand::{
    Admission, MAX_GROUPS, Plan, ReadDemand, Tick, admit_read, fair_commit_mask, tick_to_bid,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) const CLOCK_DRIFT_TOLERANCE_MS: i128 = 2_000;

pub(crate) const DEFAULT_RECONSIDER_MS: Tick = 1_000;

pub(crate) const FOREGROUND_SOURCES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClockSample {
    pub now_tick: Tick,
    pub unix_ms: i64,
    pub drift_detected: bool,
}

impl ClockSample {
    #[cfg(test)]
    pub(crate) fn tick_to_unix_s(&self, deadline_tick: Tick) -> i64 {
        let remaining_ms = deadline_tick.saturating_sub(self.now_tick);
        let total_ms = (self.unix_ms as i128).saturating_add(remaining_ms as i128);
        let secs = total_ms.div_euclid(1_000) + i128::from(total_ms.rem_euclid(1_000) != 0);
        secs.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    pub(crate) fn unix_s_to_tick(&self, wall_s: i64) -> Tick {
        let wall_ms = (wall_s as i128).saturating_mul(1_000);
        self.unix_ms_to_tick_i128(wall_ms)
    }

    #[cfg(test)]
    pub(crate) fn unix_ms_to_tick(&self, wall_ms: i64) -> Tick {
        self.unix_ms_to_tick_i128(wall_ms as i128)
    }

    fn unix_ms_to_tick_i128(&self, wall_ms: i128) -> Tick {
        let delta_ms = wall_ms - (self.unix_ms as i128);
        if delta_ms <= 0 {
            self.now_tick
        } else {
            let delta = u64::try_from(delta_ms).unwrap_or(u64::MAX);
            self.now_tick.saturating_add(delta)
        }
    }

    pub(crate) fn at_max_tick(&self) -> bool {
        self.now_tick == u64::MAX
    }

    pub(crate) fn reconsider_at(&self, hint: Option<Tick>) -> Tick {
        if self.at_max_tick() {
            return u64::MAX;
        }
        hint.filter(|&h| h > self.now_tick)
            .unwrap_or_else(|| self.now_tick.saturating_add(DEFAULT_RECONSIDER_MS))
    }
}

#[derive(Debug)]
pub(crate) struct PlannerClock {
    origin: Instant,
    last_sample: Option<(i64, Tick)>,
}

impl PlannerClock {
    pub(crate) fn new() -> Self {
        Self::new_at(Instant::now())
    }

    pub(crate) fn new_at(origin: Instant) -> Self {
        Self {
            origin,
            last_sample: None,
        }
    }

    pub(crate) fn sample_now(&mut self) -> ClockSample {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        self.sample_at(Instant::now(), unix_ms)
    }

    pub(crate) fn sample_at(&mut self, now_instant: Instant, unix_ms: i64) -> ClockSample {
        let elapsed_ms = now_instant
            .saturating_duration_since(self.origin)
            .as_millis();
        let now_tick = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);
        self.sample_raw(now_tick, unix_ms)
    }

    pub(crate) fn sample_raw(&mut self, now_tick: Tick, unix_ms: i64) -> ClockSample {
        let drift_detected = if let Some((prev_unix_ms, prev_tick)) = self.last_sample {
            if unix_ms < prev_unix_ms || now_tick < prev_tick {
                true
            } else {
                let wall_delta = (unix_ms as i128) - (prev_unix_ms as i128);
                let mono_delta = (now_tick as i128) - (prev_tick as i128);
                (wall_delta - mono_delta).abs() > CLOCK_DRIFT_TOLERANCE_MS
            }
        } else {
            false
        };
        self.last_sample = Some((unix_ms, now_tick));
        ClockSample {
            now_tick,
            unix_ms,
            drift_detected,
        }
    }
}

impl Default for PlannerClock {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EphemeralPartialTraversal {
    pub seen_newest_id: i64,
    pub recent_continuation_cursor: i64,
    pub fair_continuation_cursor: i64,
    pub missing_continuation_cursor: i64,
    pub blocked_mask: u8,
    pub pressure_generation: u64,
}

impl EphemeralPartialTraversal {
    pub(crate) fn sync_pressure(&mut self, blocked_mask: u8, pressure_generation: u64) {
        if self.blocked_mask != blocked_mask || self.pressure_generation != pressure_generation {
            *self = Self {
                blocked_mask,
                pressure_generation,
                ..Self::default()
            };
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClassPressureState {
    pub pressure_until: Tick,
    pub probe_required: bool,
    pub probe_free: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GroupOffer {
    pub due_ms: Tick,
    pub latest_start_ms: Tick,
    pub source: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbeArbitration {
    pub is_recovery: bool,
    pub choice: fairness::Choice,
    pub source: u8,
}

#[derive(Debug)]
pub(crate) struct ReadPlanner {
    clock: PlannerClock,
    pending_drift: bool,
    recovery_fair_mask: u8,
    foreground_probe_fair_mask: u8,
    recovery_probe_fair_mask: u8,
    probe_pool_next_recovery: bool,
    foreground_source_order: [[u8; FOREGROUND_SOURCES]; MAX_GROUPS as usize],
    ephemeral_traversals: [EphemeralPartialTraversal; MAX_GROUPS as usize],
}

impl Default for ReadPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadPlanner {
    pub(crate) fn new() -> Self {
        Self::with_clock(PlannerClock::new())
    }

    pub(crate) fn with_clock(clock: PlannerClock) -> Self {
        Self {
            clock,
            pending_drift: false,
            recovery_fair_mask: 0,
            foreground_probe_fair_mask: 0,
            recovery_probe_fair_mask: 0,
            probe_pool_next_recovery: false,
            foreground_source_order: [[0, 1, 2]; MAX_GROUPS as usize],
            ephemeral_traversals: [EphemeralPartialTraversal::default(); MAX_GROUPS as usize],
        }
    }

    pub(crate) fn sample_clock(&mut self) -> ClockSample {
        let sample = self.clock.sample_now();
        if sample.drift_detected {
            self.pending_drift = true;
        }
        sample
    }

    pub(crate) fn take_clock_drift(&mut self) -> bool {
        std::mem::replace(&mut self.pending_drift, false)
    }

    #[cfg(test)]
    pub(crate) fn sample_clock_raw(&mut self, now_tick: Tick, unix_ms: i64) -> ClockSample {
        let sample = self.clock.sample_raw(now_tick, unix_ms);
        if sample.drift_detected {
            self.pending_drift = true;
        }
        sample
    }

    pub(crate) fn admit(&self, now: Tick, demand: ReadDemand, admission: Admission) -> Plan {
        admit_read(now, demand, admission)
    }

    pub(crate) fn choose_recovery_group(
        &self,
        now: Tick,
        offers: &[Option<GroupOffer>; MAX_GROUPS as usize],
    ) -> Option<fairness::Choice> {
        let mut bids = [None; MAX_GROUPS as usize];
        for (group, offer) in offers.iter().enumerate() {
            if let Some(offer) = offer {
                bids[group] = Some(tick_to_bid(
                    self.recovery_fair_mask,
                    group as u8,
                    now,
                    offer.due_ms,
                    offer.latest_start_ms,
                ));
            }
        }
        fairness::choose(&bids)
    }

    pub(crate) fn commit_recovery_choice(
        &mut self,
        winner: Option<u8>,
        reset_mask: u8,
        committed: bool,
    ) {
        self.recovery_fair_mask =
            fair_commit_mask(self.recovery_fair_mask, winner, reset_mask, committed);
    }

    pub(crate) fn choose_probe(
        &self,
        now: Tick,
        foreground: &[Option<GroupOffer>; MAX_GROUPS as usize],
        recovery: &[Option<GroupOffer>; MAX_GROUPS as usize],
    ) -> Option<ProbeArbitration> {
        let fg_choice = self.choose_probe_pool(now, self.foreground_probe_fair_mask, foreground);
        let rec_choice = self.choose_probe_pool(now, self.recovery_probe_fair_mask, recovery);
        match (fg_choice, rec_choice) {
            (Some(fg), Some(rec)) => {
                if self.probe_pool_next_recovery {
                    Some(ProbeArbitration {
                        is_recovery: true,
                        choice: rec,
                        source: recovery[usize::from(rec.winner)].map_or(0, |o| o.source),
                    })
                } else {
                    Some(ProbeArbitration {
                        is_recovery: false,
                        choice: fg,
                        source: foreground[usize::from(fg.winner)].map_or(0, |o| o.source),
                    })
                }
            }
            (Some(fg), None) => Some(ProbeArbitration {
                is_recovery: false,
                choice: fg,
                source: foreground[usize::from(fg.winner)].map_or(0, |o| o.source),
            }),
            (None, Some(rec)) => Some(ProbeArbitration {
                is_recovery: true,
                choice: rec,
                source: recovery[usize::from(rec.winner)].map_or(0, |o| o.source),
            }),
            (None, None) => None,
        }
    }

    fn choose_probe_pool(
        &self,
        now: Tick,
        fair_mask: u8,
        offers: &[Option<GroupOffer>; MAX_GROUPS as usize],
    ) -> Option<fairness::Choice> {
        let mut bids = [None; MAX_GROUPS as usize];
        for (group, offer) in offers.iter().enumerate() {
            if let Some(offer) = offer {
                bids[group] = Some(tick_to_bid(
                    fair_mask,
                    group as u8,
                    now,
                    offer.due_ms,
                    offer.latest_start_ms,
                ));
            }
        }
        fairness::choose(&bids)
    }

    pub(crate) fn commit_probe_choice(&mut self, arb: ProbeArbitration, committed: bool) {
        if !committed {
            return;
        }
        if arb.is_recovery {
            self.recovery_probe_fair_mask = fair_commit_mask(
                self.recovery_probe_fair_mask,
                Some(arb.choice.winner),
                arb.choice.reset_mask,
                true,
            );
        } else {
            self.foreground_probe_fair_mask = fair_commit_mask(
                self.foreground_probe_fair_mask,
                Some(arb.choice.winner),
                arb.choice.reset_mask,
                true,
            );
        }
        self.probe_pool_next_recovery = !arb.is_recovery;
        if !arb.is_recovery {
            self.record_foreground_source_served(arb.choice.winner, arb.source);
        }
    }

    pub(crate) fn oldest_foreground_source(
        &self,
        group: u8,
        eligible_sources_mask: u8,
    ) -> Option<u8> {
        let order = self.foreground_source_order.get(usize::from(group))?;
        order
            .iter()
            .copied()
            .find(|&src| (eligible_sources_mask & (1u8 << src)) != 0)
    }

    pub(crate) fn record_foreground_source_served(&mut self, group: u8, source: u8) {
        let Some(order) = self.foreground_source_order.get_mut(usize::from(group)) else {
            return;
        };
        if let Some(pos) = order.iter().position(|&s| s == source) {
            let last = order.len() - 1;
            for i in pos..last {
                order[i] = order[i + 1];
            }
            order[last] = source;
        }
    }

    pub(crate) fn ephemeral_traversal_mut(
        &mut self,
        group: u8,
        blocked_mask: u8,
        pressure_generation: u64,
    ) -> &mut EphemeralPartialTraversal {
        let idx = usize::from(group.min(MAX_GROUPS - 1));
        let entry = &mut self.ephemeral_traversals[idx];
        entry.sync_pressure(blocked_mask, pressure_generation);
        entry
    }

    pub(crate) fn reset_ephemeral_traversals(&mut self) {
        for entry in &mut self.ephemeral_traversals {
            entry.reset();
        }
    }

    pub(crate) fn reset_for_generation(&mut self) {
        self.pending_drift = false;
        self.recovery_fair_mask = 0;
        self.foreground_probe_fair_mask = 0;
        self.recovery_probe_fair_mask = 0;
        self.probe_pool_next_recovery = false;
        self.foreground_source_order = [[0, 1, 2]; MAX_GROUPS as usize];
        self.reset_ephemeral_traversals();
    }

    #[cfg(test)]
    pub(crate) fn recovery_fair_mask(&self) -> u8 {
        self.recovery_fair_mask
    }

    #[cfg(test)]
    pub(crate) fn is_valid_class(class: u8) -> bool {
        class < crate::decision::read_demand::MAX_CLASSES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::read_demand::Urgency;

    #[test]
    fn sampled_clock_converts_ceiling_unix_detects_drift_and_guards_u64_max() {
        let mut clock = PlannerClock::new();
        let s1 = clock.sample_raw(10_000, 1_700_000_000_250);
        assert!(!s1.drift_detected);
        assert_eq!(s1.tick_to_unix_s(10_000), 1_700_000_001);
        assert_eq!(s1.tick_to_unix_s(10_750), 1_700_000_001);
        assert_eq!(s1.tick_to_unix_s(10_751), 1_700_000_002);
        assert_eq!(s1.unix_s_to_tick(1_700_000_001), 10_750);
        assert_eq!(s1.unix_ms_to_tick(1_700_000_001_250), 11_000);
        assert_eq!(s1.unix_s_to_tick(1_700_000_000), 10_000);
        let mut planner = ReadPlanner::new();
        assert_eq!(
            planner.sample_clock_raw(2_000, 1_700_000_000_000).now_tick,
            2_000
        );

        let s2 = clock.sample_raw(11_000, 1_700_000_001_250);
        assert!(!s2.drift_detected);

        let s3 = clock.sample_raw(12_000, 1_700_000_005_000);
        assert!(s3.drift_detected);

        let s4 = clock.sample_raw(13_000, 1_700_000_004_999);
        assert!(s4.drift_detected);

        let s_max = clock.sample_raw(u64::MAX, 1_700_000_010_000);
        assert!(s_max.at_max_tick());
        assert_eq!(s_max.reconsider_at(None), u64::MAX);
    }

    #[test]
    fn all_open_single_probe_two_pool_alternation_and_ten_commit_bound() {
        let mut planner = ReadPlanner::new();
        let mut fg_wins = [0u8; 3];
        let mut rec_wins = [0u8; 3];
        let mut pool_seq = Vec::new();

        for step in 0..10u64 {
            let now = step * 1_000;
            let fg = [
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 50_000,
                    source: 2,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 100,
                    source: 1,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 200,
                    source: 0,
                }),
            ];
            let rec = [
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 60_000,
                    source: 0,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 100,
                    source: 0,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 200,
                    source: 0,
                }),
            ];
            let arb = planner.choose_probe(now, &fg, &rec).unwrap();
            pool_seq.push(arb.is_recovery);
            if arb.is_recovery {
                rec_wins[usize::from(arb.choice.winner)] += 1;
            } else {
                fg_wins[usize::from(arb.choice.winner)] += 1;
            }
            planner.commit_probe_choice(arb, false);
            assert_eq!(planner.choose_probe(now, &fg, &rec), Some(arb));
            planner.commit_probe_choice(arb, true);
        }

        assert_eq!(
            pool_seq,
            vec![
                false, true, false, true, false, true, false, true, false, true
            ]
        );
        for g in 0..3 {
            assert!(
                fg_wins[g] >= 1,
                "foreground group {g} must win within 10 committed probes (fg_wins={fg_wins:?})"
            );
            assert!(
                rec_wins[g] >= 1,
                "recovery group {g} must win within 10 committed probes (rec_wins={rec_wins:?})"
            );
        }
    }

    #[test]
    fn asymmetric_foreground_and_recovery_probe_cohorts_do_not_starve() {
        let mut planner = ReadPlanner::new();
        let mut fg_wins = [0u8; 3];
        let mut rec_wins = [0u8; 3];

        // Foreground offers {0, 1} while recovery offers {1, 2}. With a shared probe
        // fairness mask, alternating pools reset the mask before recovery group 2 or
        // foreground group 1 ever wins. Independent per-pool masks eliminate the cycle.
        for step in 0..12u64 {
            let now = step * 1_000;
            let fg = [
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 500,
                    source: 0,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 500,
                    source: 0,
                }),
                None,
            ];
            let rec = [
                None,
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 500,
                    source: 0,
                }),
                Some(GroupOffer {
                    due_ms: now,
                    latest_start_ms: now + 500,
                    source: 0,
                }),
            ];
            let arb = planner.choose_probe(now, &fg, &rec).unwrap();
            if arb.is_recovery {
                rec_wins[usize::from(arb.choice.winner)] += 1;
            } else {
                fg_wins[usize::from(arb.choice.winner)] += 1;
            }
            planner.commit_probe_choice(arb, true);
        }

        assert!(fg_wins[0] >= 1 && fg_wins[1] >= 1, "fg_wins={fg_wins:?}");
        assert!(
            rec_wins[1] >= 1 && rec_wins[2] >= 1,
            "rec_wins={rec_wins:?}"
        );
    }

    #[test]
    fn intra_group_foreground_sources_alternate_oldest_last_served() {
        let mut planner = ReadPlanner::new();
        let all = 0b111;
        assert_eq!(planner.oldest_foreground_source(0, all), Some(0));
        planner.record_foreground_source_served(0, 0);
        assert_eq!(planner.oldest_foreground_source(0, all), Some(1));
        planner.record_foreground_source_served(0, 1);
        assert_eq!(planner.oldest_foreground_source(0, all), Some(2));
        planner.record_foreground_source_served(0, 2);
        assert_eq!(planner.oldest_foreground_source(0, all), Some(0));
    }

    #[test]
    fn opaque_non_domain_group_and_class_admission_and_denied_fairness_preserve_mask() {
        let mut planner = ReadPlanner::new();
        assert!(ReadPlanner::is_valid_class(5));
        assert!(!ReadPlanner::is_valid_class(6));
        let demand = ReadDemand {
            floor: 1_000,
            service_at: 1_000,
            latest_start: 2_000,
            valid_before: Some(3_000),
            urgency: Urgency::Targeted,
            group: 2,
            class: 4,
        };
        let admission = Admission {
            current: true,
            joinable: false,
            slot_free: true,
            pressure_until: 0,
            probe_required: false,
            probe_free: false,
            reconsider_at: 2_000,
        };
        assert_eq!(planner.admit(1_500, demand, admission), Plan::Dispatch);

        let offers = [
            Some(GroupOffer {
                due_ms: 1_000,
                latest_start_ms: 1_100,
                source: 0,
            }),
            Some(GroupOffer {
                due_ms: 1_000,
                latest_start_ms: 1_500,
                source: 0,
            }),
            None,
        ];
        let c1 = planner.choose_recovery_group(1_000, &offers).unwrap();
        assert_eq!(c1.winner, 0);
        planner.commit_recovery_choice(Some(c1.winner), c1.reset_mask, false);
        assert_eq!(planner.recovery_fair_mask(), 0);
        planner.commit_recovery_choice(Some(c1.winner), c1.reset_mask, true);
        assert_eq!(planner.recovery_fair_mask(), 0b001);
        let c2 = planner.choose_recovery_group(1_000, &offers).unwrap();
        assert_eq!(c2.winner, 1);
    }
}
