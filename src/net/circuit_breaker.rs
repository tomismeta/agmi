#![forbid(unsafe_code)]

use crate::decision::circuit_breaker::{
    AIMD_MAX_LIMIT, Breaker, ConcurrencyWindow, Event, MAX_OPEN_SECONDS, MAX_STAGGER_SECONDS,
    ObservationKind, SCOPE_AGGREGATE, SCOPE_CLASS, SCOPE_ORIGIN, State, Tick, apply_event,
    claim_scopes, filtered_attempt_budget, is_correlated_aggregate_open, keep_candidate,
    release_probe, route_observation_scope, update_window,
};
use crate::net::traffic::PressureView;
use crate::runtime::read_planner::ClassPressureState;
use std::time::Instant;

pub const CLASS_COUNT: usize = 6;
pub const MAX_ORIGINS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveDecision {
    Normal {
        candidates: [usize; MAX_ORIGINS],
        active_count: usize,
        budget: u8,
        breaker_generation: u64,
        start_seq: u64,
    },
    Probe {
        origin_index: usize,
        owner: u64,
        acquired_mask: u8,
        breaker_generation: u64,
        start_seq: u64,
        budget: u8,
    },
    Denied,
}

#[derive(Debug)]
pub struct CircuitBreakerSet {
    epoch_origin: Instant,
    origin_count: usize,
    aggregate: Breaker,
    origins: [Breaker; MAX_ORIGINS],
    classes: [Breaker; CLASS_COUNT],
    window: ConcurrencyWindow,
    next_start_seq: u64,
    next_probe_owner: u64,
    last_probed_origin_idx: Option<usize>,
    pressure_generation: u64,
    breaker_generation: u64,
}

impl CircuitBreakerSet {
    pub fn new(origin_count: usize, epoch_origin: Instant) -> Self {
        Self {
            epoch_origin,
            origin_count: origin_count.clamp(1, MAX_ORIGINS),
            aggregate: Breaker::new(),
            origins: [Breaker::new(); MAX_ORIGINS],
            classes: [Breaker::new(); CLASS_COUNT],
            window: ConcurrencyWindow::new(),
            next_start_seq: 1,
            next_probe_owner: 1,
            last_probed_origin_idx: None,
            pressure_generation: 1,
            breaker_generation: 1,
        }
    }

    pub fn tick_at(&self, now: Instant) -> Tick {
        now.saturating_duration_since(self.epoch_origin)
            .as_millis()
            .min(u64::MAX as u128) as Tick
    }

    pub fn pressure_generation(&self) -> u64 {
        self.pressure_generation
    }

    pub fn aimd_limit(&self) -> u8 {
        self.window.limit
    }

    pub fn set_pressure_generation(&mut self, generation: u64) {
        self.pressure_generation = generation.max(1);
    }

    pub fn reset_for_reload(&mut self, origin_count: usize, now: Instant) {
        self.origin_count = origin_count.clamp(1, MAX_ORIGINS);
        self.epoch_origin = now;
        self.retire_and_reset();
    }

    #[cfg(test)]
    pub fn aggregate_breaker(&self) -> Breaker {
        self.aggregate
    }

    #[cfg(test)]
    pub fn origin_breaker(&self, index: usize) -> Option<Breaker> {
        (index < self.origin_count).then(|| self.origins[index])
    }

    #[cfg(test)]
    pub fn class_breaker(&self, class_id: usize) -> Option<Breaker> {
        self.classes.get(class_id).copied()
    }

    fn allocate_start_seq(&mut self) -> (u64, u64) {
        if self.next_start_seq == u64::MAX {
            self.retire_and_reset();
        }
        let seq = self.next_start_seq;
        self.next_start_seq = self.next_start_seq.saturating_add(1);
        (self.breaker_generation, seq)
    }

    fn allocate_probe_owner(&mut self) -> u64 {
        if self.next_probe_owner == u64::MAX {
            self.retire_and_reset();
        }
        let owner = self.next_probe_owner;
        self.next_probe_owner = self.next_probe_owner.saturating_add(1);
        owner
    }

    fn retire_and_reset(&mut self) {
        self.breaker_generation = self.breaker_generation.saturating_add(1).max(1);
        self.aggregate = Breaker::new();
        self.origins = [Breaker::new(); MAX_ORIGINS];
        self.classes = [Breaker::new(); CLASS_COUNT];
        self.window = ConcurrencyWindow::new();
        self.next_start_seq = 1;
        self.next_probe_owner = 1;
        self.last_probed_origin_idx = None;
        self.pressure_generation = self.pressure_generation.saturating_add(1);
    }

    fn state_signature(&self) -> (State, [State; MAX_ORIGINS], [State; CLASS_COUNT], u8) {
        let mut os = [State::Closed; MAX_ORIGINS];
        for (dst, src) in os.iter_mut().zip(self.origins.iter()) {
            *dst = src.state;
        }
        let mut cs = [State::Closed; CLASS_COUNT];
        for (dst, src) in cs.iter_mut().zip(self.classes.iter()) {
            *dst = src.state;
        }
        (self.aggregate.state, os, cs, self.window.limit)
    }

    fn deterministic_stagger(breaker_gen: u64, seq: u64, scope_tag: u64) -> u8 {
        let mixed = breaker_gen
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(seq.wrapping_mul(0xBF58_476D_1CE4_E5B9))
            .wrapping_add(scope_tag.wrapping_mul(0x94D0_49BB_1331_11EB));
        ((mixed >> 32) % (u64::from(MAX_STAGGER_SECONDS) + 1)) as u8
    }

    fn origin_eligible_for_probe(&self, idx: usize, now_tick: Tick) -> bool {
        if idx >= self.origin_count {
            return false;
        }
        let b = self.origins[idx];
        match b.state {
            State::Closed | State::Suspect => true,
            State::Open => b.owner.is_none() && now_tick >= b.until,
            State::HalfOpen => false,
        }
    }

    fn next_aggregate_probe_origin(&self, now_tick: Tick) -> Option<usize> {
        let start = self
            .last_probed_origin_idx
            .map_or(0, |last| (last + 1) % self.origin_count);
        for step in 0..self.origin_count {
            let idx = (start + step) % self.origin_count;
            if self.origin_eligible_for_probe(idx, now_tick) {
                return Some(idx);
            }
        }
        None
    }

    fn min_open_origin_remaining_ms(&self, now_tick: Tick) -> u64 {
        (0..self.origin_count)
            .filter_map(|i| {
                let o = self.origins[i];
                (o.state == State::Open && o.owner.is_none())
                    .then(|| o.until.saturating_sub(now_tick))
            })
            .min()
            .unwrap_or(0)
            .min(MAX_OPEN_SECONDS * 1_000)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_acquire_probe(
        &mut self,
        orig_idx: usize,
        class_id: usize,
        now_tick: Tick,
        original_count: u8,
        original_max: u8,
        record_last_probed: bool,
    ) -> Option<ReserveDecision> {
        let owner = self.allocate_probe_owner();
        let claimed = claim_scopes(
            self.aggregate,
            self.origins[orig_idx],
            self.classes[class_id],
            now_tick,
            owner,
        );
        if !claimed.won {
            return None;
        }
        self.aggregate = claimed.aggregate;
        self.origins[orig_idx] = claimed.origin;
        self.classes[class_id] = claimed.class;
        if record_last_probed {
            self.last_probed_origin_idx = Some(orig_idx);
        }
        let (breaker_generation, start_seq) = self.allocate_start_seq();
        Some(ReserveDecision::Probe {
            origin_index: orig_idx,
            owner,
            acquired_mask: claimed.acquired_mask,
            breaker_generation,
            start_seq,
            budget: filtered_attempt_budget(original_count, original_max, 1, true),
        })
    }

    pub fn reserve_read_plan(
        &mut self,
        now: Instant,
        base_candidates: &[usize],
        original_count: u8,
        original_max: u8,
        class_id: usize,
    ) -> ReserveDecision {
        let now_tick = self.tick_at(now);
        if class_id >= CLASS_COUNT || base_candidates.is_empty() {
            let mut cands = [0usize; MAX_ORIGINS];
            let count = base_candidates.len().min(MAX_ORIGINS);
            cands[..count].copy_from_slice(&base_candidates[..count]);
            let (breaker_generation, start_seq) = self.allocate_start_seq();
            return ReserveDecision::Normal {
                candidates: cands,
                active_count: count,
                budget: filtered_attempt_budget(
                    original_count,
                    original_max,
                    u8::try_from(count).unwrap_or(1),
                    false,
                ),
                breaker_generation,
                start_seq,
            };
        }

        let agg = self.aggregate;
        let cls = self.classes[class_id];

        if agg.state == State::HalfOpen || cls.state == State::HalfOpen {
            return ReserveDecision::Denied;
        }

        if agg.state == State::Open {
            if now_tick < agg.until || agg.owner.is_some() {
                return ReserveDecision::Denied;
            }
            let Some(orig_idx) = self.next_aggregate_probe_origin(now_tick) else {
                return ReserveDecision::Denied;
            };
            return self
                .try_acquire_probe(
                    orig_idx,
                    class_id,
                    now_tick,
                    original_count,
                    original_max,
                    true,
                )
                .unwrap_or(ReserveDecision::Denied);
        }

        if cls.state == State::Open {
            if now_tick < cls.until || cls.owner.is_some() {
                return ReserveDecision::Denied;
            }
            let probe_orig = base_candidates
                .iter()
                .copied()
                .find(|&idx| {
                    idx < self.origin_count
                        && matches!(self.origins[idx].state, State::Closed | State::Suspect)
                })
                .or_else(|| {
                    base_candidates
                        .iter()
                        .copied()
                        .find(|&idx| self.origin_eligible_for_probe(idx, now_tick))
                });
            let Some(orig_idx) = probe_orig else {
                return ReserveDecision::Denied;
            };
            return self
                .try_acquire_probe(
                    orig_idx,
                    class_id,
                    now_tick,
                    original_count,
                    original_max,
                    false,
                )
                .unwrap_or(ReserveDecision::Denied);
        }

        if base_candidates[0] == 0
            && self.origins[0].state == State::Open
            && self.origins[0].owner.is_none()
            && now_tick >= self.origins[0].until
            && let Some(probe) =
                self.try_acquire_probe(0, class_id, now_tick, original_count, original_max, false)
        {
            return probe;
        }

        let mut active = [0usize; MAX_ORIGINS];
        let mut active_count = 0usize;
        let mut first_fail: Option<Tick> = None;
        for &idx in base_candidates {
            if idx >= self.origin_count {
                continue;
            }
            let ob = self.origins[idx];
            if matches!(ob.state, State::Open | State::HalfOpen) {
                continue;
            }
            if active_count == 0 {
                first_fail = ob.last_failure;
                active[0] = idx;
                active_count = 1;
            } else if keep_candidate(false, false, now_tick, first_fail, ob.last_failure) {
                active[active_count] = idx;
                active_count += 1;
            }
        }

        if active_count > 0 {
            let (breaker_generation, start_seq) = self.allocate_start_seq();
            return ReserveDecision::Normal {
                candidates: active,
                active_count,
                budget: filtered_attempt_budget(
                    original_count,
                    original_max,
                    u8::try_from(active_count).unwrap_or(1),
                    false,
                ),
                breaker_generation,
                start_seq,
            };
        }

        for &idx in base_candidates {
            if self.origin_eligible_for_probe(idx, now_tick)
                && let Some(probe) = self.try_acquire_probe(
                    idx,
                    class_id,
                    now_tick,
                    original_count,
                    original_max,
                    false,
                )
            {
                return probe;
            }
        }

        ReserveDecision::Denied
    }

    pub fn record_intermediate_origin_outage(
        &mut self,
        now: Instant,
        breaker_gen: u64,
        start_seq: u64,
        origin_index: usize,
    ) {
        if breaker_gen != self.breaker_generation || origin_index >= self.origin_count {
            return;
        }
        let before = self.state_signature();
        let now_tick = self.tick_at(now);
        let stagger = Self::deterministic_stagger(breaker_gen, start_seq, origin_index as u64 + 1);
        self.origins[origin_index] = apply_event(
            self.origins[origin_index],
            Event::Outage,
            now_tick,
            start_seq,
            None,
            true,
            false,
            stagger,
        );
        if self.state_signature() != before {
            self.pressure_generation = self.pressure_generation.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_transport_outcome(
        &mut self,
        now: Instant,
        breaker_gen: u64,
        start_seq: u64,
        probe_owner: Option<u64>,
        acquired_mask: u8,
        origin_index: usize,
        class_id: usize,
        kind: ObservationKind,
        restricted: bool,
        had_prior_transport_loss: bool,
    ) -> u8 {
        if breaker_gen != self.breaker_generation {
            return 0;
        }
        let before = self.state_signature();
        let now_tick = self.tick_at(now);
        let scoped = route_observation_scope(kind, restricted);

        if origin_index < self.origin_count {
            if let Some(ev) = scoped.origin_event {
                let stagger =
                    Self::deterministic_stagger(breaker_gen, start_seq, origin_index as u64 + 1);
                self.origins[origin_index] = apply_event(
                    self.origins[origin_index],
                    ev,
                    now_tick,
                    start_seq,
                    probe_owner,
                    true,
                    false,
                    stagger,
                );
            } else if (acquired_mask & SCOPE_ORIGIN) != 0
                && let Some(owner) = probe_owner
            {
                self.origins[origin_index] =
                    release_probe(self.origins[origin_index], owner, true, true, now_tick);
            }
        }

        let agg_acquired = (acquired_mask & SCOPE_AGGREGATE) != 0;
        match scoped.origin_event {
            Some(Event::Success) => {
                self.aggregate = apply_event(
                    self.aggregate,
                    Event::Success,
                    now_tick,
                    start_seq,
                    probe_owner,
                    true,
                    false,
                    0,
                );
            }
            Some(Event::Outage) => {
                let correlated =
                    is_correlated_aggregate_open(&self.origins[..self.origin_count], now_tick);
                if agg_acquired || correlated {
                    let stagger = Self::deterministic_stagger(breaker_gen, start_seq, 0);
                    self.aggregate = apply_event(
                        self.aggregate,
                        Event::Outage,
                        now_tick,
                        start_seq,
                        probe_owner,
                        true,
                        !agg_acquired && correlated,
                        stagger,
                    );
                }
            }
            _ => {
                if agg_acquired && let Some(owner) = probe_owner {
                    self.aggregate = release_probe(self.aggregate, owner, true, true, now_tick);
                }
            }
        }

        let mut remaining_mask = 0u8;
        if class_id < CLASS_COUNT {
            if !restricted && kind == ObservationKind::Http2xxUnresolved {
                remaining_mask = acquired_mask & SCOPE_CLASS;
            } else if let Some(ev) = scoped.class_event {
                let stagger =
                    Self::deterministic_stagger(breaker_gen, start_seq, 100 + class_id as u64);
                self.classes[class_id] = apply_event(
                    self.classes[class_id],
                    ev,
                    now_tick,
                    start_seq,
                    probe_owner,
                    true,
                    false,
                    stagger,
                );
            } else if (acquired_mask & SCOPE_CLASS) != 0
                && let Some(owner) = probe_owner
            {
                self.classes[class_id] =
                    release_probe(self.classes[class_id], owner, true, true, now_tick);
            }
        }

        let effective_win_event = if had_prior_transport_loss {
            Event::Outage
        } else {
            scoped.window_event
        };
        let agg_open = matches!(self.aggregate.state, State::Open | State::HalfOpen);
        self.window = update_window(self.window, now_tick, effective_win_event, agg_open);

        if self.state_signature() != before {
            self.pressure_generation = self.pressure_generation.saturating_add(1);
        }
        remaining_mask
    }

    pub fn settle_class_semantic_valid(
        &mut self,
        now: Instant,
        breaker_gen: u64,
        start_seq: u64,
        probe_owner: Option<u64>,
        class_id: usize,
    ) {
        if breaker_gen != self.breaker_generation || class_id >= CLASS_COUNT {
            return;
        }
        let before = self.state_signature();
        let now_tick = self.tick_at(now);
        let scoped = route_observation_scope(ObservationKind::Http2xxValid, false);
        if let Some(ev) = scoped.class_event {
            self.classes[class_id] = apply_event(
                self.classes[class_id],
                ev,
                now_tick,
                start_seq,
                probe_owner,
                true,
                false,
                0,
            );
        }
        if self.state_signature() != before {
            self.pressure_generation = self.pressure_generation.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn release_acquired_scopes(
        &mut self,
        now: Instant,
        breaker_gen: u64,
        owner: u64,
        acquired_mask: u8,
        origin_index: usize,
        class_id: usize,
        sent: bool,
    ) {
        if breaker_gen != self.breaker_generation || acquired_mask == 0 {
            return;
        }
        let before = self.state_signature();
        let now_tick = self.tick_at(now);
        if (acquired_mask & SCOPE_AGGREGATE) != 0 {
            self.aggregate = release_probe(self.aggregate, owner, true, sent, now_tick);
        }
        if (acquired_mask & SCOPE_ORIGIN) != 0 && origin_index < self.origin_count {
            self.origins[origin_index] =
                release_probe(self.origins[origin_index], owner, true, sent, now_tick);
        }
        if (acquired_mask & SCOPE_CLASS) != 0 && class_id < CLASS_COUNT {
            self.classes[class_id] =
                release_probe(self.classes[class_id], owner, true, sent, now_tick);
        }
        if sent && self.state_signature() != before {
            self.pressure_generation = self.pressure_generation.saturating_add(1);
        }
    }

    pub fn aggregate_probe_needed(&self, now: Instant) -> bool {
        self.aggregate.state == State::Open
            && self.aggregate.owner.is_none()
            && self.tick_at(now) >= self.aggregate.until
    }

    #[cfg(test)]
    pub fn open_aggregate_probe_ready_for_test(&mut self, now: Instant) {
        let tick = self.tick_at(now);
        self.aggregate.state = State::Open;
        self.aggregate.owner = None;
        self.aggregate.strikes = 2;
        self.aggregate.until = tick;
        self.pressure_generation = self.pressure_generation.saturating_add(1);
    }

    pub fn blocked_classes_mask(&self, now: Instant) -> u8 {
        let now_tick = self.tick_at(now);
        let mut mask = 0u8;

        let agg_blocked = match self.aggregate.state {
            State::HalfOpen => true,
            State::Open => {
                now_tick < self.aggregate.until
                    || self.aggregate.owner.is_some()
                    || self.next_aggregate_probe_origin(now_tick).is_none()
            }
            State::Closed | State::Suspect => {
                (0..self.origin_count).all(|i| !self.origin_eligible_for_probe(i, now_tick))
            }
        };
        if agg_blocked {
            mask |= 1 << 7;
        }

        for (class_id, cb) in self.classes.iter().enumerate() {
            let class_blocked = match cb.state {
                State::HalfOpen => true,
                State::Open => now_tick < cb.until || cb.owner.is_some(),
                State::Closed | State::Suspect => false,
            };
            if class_blocked {
                mask |= 1 << class_id;
            }
        }
        mask
    }

    pub fn class_pressure_state(
        &self,
        class_id: usize,
        now: Instant,
        planner_now_tick: u64,
    ) -> ClassPressureState {
        if class_id >= CLASS_COUNT {
            return ClassPressureState::default();
        }
        let now_tick = self.tick_at(now);
        let agg = self.aggregate;
        let cls = self.classes[class_id];

        let mut probe_required = false;
        let mut probe_free = true;
        let mut max_rem_ms = 0u64;

        match agg.state {
            State::HalfOpen => {
                probe_required = true;
                probe_free = false;
            }
            State::Open => {
                probe_required = true;
                if agg.owner.is_some() {
                    probe_free = false;
                } else if now_tick < agg.until {
                    probe_free = false;
                    max_rem_ms = max_rem_ms.max(agg.until.saturating_sub(now_tick));
                } else if self.next_aggregate_probe_origin(now_tick).is_none() {
                    probe_free = false;
                    max_rem_ms = max_rem_ms.max(self.min_open_origin_remaining_ms(now_tick));
                }
            }
            State::Closed | State::Suspect => {}
        }

        match cls.state {
            State::HalfOpen => {
                probe_required = true;
                probe_free = false;
            }
            State::Open => {
                probe_required = true;
                if cls.owner.is_some() {
                    probe_free = false;
                } else if now_tick < cls.until {
                    probe_free = false;
                    max_rem_ms = max_rem_ms.max(cls.until.saturating_sub(now_tick));
                }
            }
            State::Closed | State::Suspect => {}
        }

        if matches!(agg.state, State::Closed | State::Suspect) {
            let any_healthy = (0..self.origin_count)
                .any(|i| matches!(self.origins[i].state, State::Closed | State::Suspect));
            if !any_healthy {
                probe_required = true;
                let any_probeable =
                    (0..self.origin_count).any(|i| self.origin_eligible_for_probe(i, now_tick));
                if !any_probeable {
                    probe_free = false;
                    max_rem_ms = max_rem_ms.max(self.min_open_origin_remaining_ms(now_tick));
                }
            }
        }

        if !probe_required {
            ClassPressureState {
                pressure_until: 0,
                probe_required: false,
                probe_free: false,
            }
        } else {
            ClassPressureState {
                pressure_until: planner_now_tick.saturating_add(max_rem_ms),
                probe_required: true,
                probe_free: probe_free && max_rem_ms == 0,
            }
        }
    }

    pub fn pressure_view(
        &self,
        now: Instant,
        wall_now: i64,
        background_in_flight: u8,
        class_names: &[&str; CLASS_COUNT],
    ) -> PressureView {
        let now_tick = self.tick_at(now);
        let aggregate_open = matches!(self.aggregate.state, State::Open | State::HalfOpen);
        let mut probe_in_flight = self.aggregate.owner.is_some();
        let mut min_rem_ms: Option<u64> = None;
        let mut consider = |b: Breaker| {
            if b.owner.is_some() {
                probe_in_flight = true;
            }
            if b.state == State::Open {
                let rem = b.until.saturating_sub(now_tick);
                min_rem_ms = Some(min_rem_ms.map_or(rem, |cur| cur.min(rem)));
            }
        };
        consider(self.aggregate);
        for orig in &self.origins[..self.origin_count] {
            consider(*orig);
        }
        let mut open_classes = Vec::new();
        for (idx, cb) in self.classes.iter().enumerate() {
            consider(*cb);
            if matches!(cb.state, State::Open | State::HalfOpen) {
                open_classes.push(class_names[idx].to_owned());
            }
        }
        open_classes.sort();
        open_classes.dedup();
        let next_probe_at = min_rem_ms.map(|rem_ms| {
            let secs = rem_ms.div_ceil(1_000).min(i64::MAX as u64) as i64;
            wall_now.saturating_add(secs).max(0)
        });
        PressureView {
            background_limit: self.window.limit.clamp(1, AIMD_MAX_LIMIT),
            background_in_flight: background_in_flight.min(AIMD_MAX_LIMIT),
            aggregate_open,
            probe_in_flight,
            next_probe_at,
            open_classes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn isolated_primary_outage_preserves_failover_while_correlated_1_plus_1_opens_aggregate() {
        let t0 = Instant::now();
        let mut set = CircuitBreakerSet::new(2, t0);

        let r1 = set.reserve_read_plan(t0, &[0, 1], 2, 3, 1);
        let ReserveDecision::Normal {
            breaker_generation: g,
            start_seq: s1,
            ..
        } = r1
        else {
            panic!("expected normal");
        };
        set.record_intermediate_origin_outage(t0, g, s1, 0);
        set.settle_transport_outcome(
            t0,
            g,
            s1,
            None,
            0,
            1,
            1,
            ObservationKind::Http2xxValid,
            false,
            true,
        );
        assert_eq!(set.origin_breaker(0).unwrap().state, State::Suspect);
        assert_eq!(set.aggregate_breaker().state, State::Closed);
        assert_eq!(set.aimd_limit(), 3);

        let t1 = t0 + Duration::from_secs(5);
        let ReserveDecision::Normal {
            breaker_generation: g,
            start_seq: s2,
            ..
        } = set.reserve_read_plan(t1, &[0, 1], 2, 3, 1)
        else {
            panic!("expected normal");
        };
        set.record_intermediate_origin_outage(t1, g, s2, 0);
        set.settle_transport_outcome(
            t1,
            g,
            s2,
            None,
            0,
            1,
            1,
            ObservationKind::Http2xxValid,
            false,
            true,
        );
        assert_eq!(set.origin_breaker(0).unwrap().state, State::Open);
        assert_eq!(
            set.aggregate_breaker().state,
            State::Closed,
            "isolated 2-strike on origin[0] must NOT open aggregate while origin[1] is healthy"
        );

        let r3 = set.reserve_read_plan(t1, &[0, 1], 2, 3, 1);
        match r3 {
            ReserveDecision::Normal {
                candidates,
                active_count,
                budget,
                ..
            } => {
                assert_eq!(active_count, 1);
                assert_eq!(candidates[0], 1);
                assert_eq!(budget, 2);
            }
            other => panic!("expected filtered normal on mirror, got {other:?}"),
        }

        let mut corr = CircuitBreakerSet::new(2, t0);
        let ReserveDecision::Normal {
            breaker_generation: g,
            start_seq: s1,
            ..
        } = corr.reserve_read_plan(t0, &[0, 1], 2, 3, 1)
        else {
            panic!("expected normal");
        };
        corr.record_intermediate_origin_outage(t0, g, s1, 0);
        corr.settle_transport_outcome(
            t0 + Duration::from_secs(2),
            g,
            s1,
            None,
            0,
            1,
            1,
            ObservationKind::TransportOutage,
            false,
            true,
        );
        assert_eq!(corr.origin_breaker(0).unwrap().state, State::Suspect);
        assert_eq!(corr.origin_breaker(1).unwrap().state, State::Suspect);
        assert_eq!(corr.aggregate_breaker().state, State::Open);
        assert_eq!(corr.aggregate_breaker().strikes, 2);
        assert_ne!(
            corr.blocked_classes_mask(t0 + Duration::from_secs(3)) & (1 << 7),
            0
        );
    }

    #[test]
    fn aggregate_probe_structured_503_closes_origin_and_aggregate_and_localizes_class() {
        let t0 = Instant::now();
        let mut set = CircuitBreakerSet::new(2, t0);
        let ReserveDecision::Normal {
            breaker_generation: g,
            start_seq: s1,
            ..
        } = set.reserve_read_plan(t0, &[0, 1], 2, 3, 5)
        else {
            panic!("expected normal");
        };
        set.record_intermediate_origin_outage(t0, g, s1, 0);
        set.settle_transport_outcome(
            t0 + Duration::from_secs(1),
            g,
            s1,
            None,
            0,
            1,
            5,
            ObservationKind::TransportOutage,
            false,
            true,
        );
        assert_eq!(set.aggregate_breaker().state, State::Open);
        let limit_before = set.aimd_limit();

        let t_probe = t0 + Duration::from_secs(25);
        let probe = set.reserve_read_plan(t_probe, &[0, 1], 2, 3, 5);
        let ReserveDecision::Probe {
            origin_index,
            owner,
            acquired_mask,
            breaker_generation: gp,
            start_seq: sp,
            budget,
        } = probe
        else {
            panic!("expected aggregate probe");
        };
        assert_eq!(origin_index, 0);
        assert_eq!(budget, 1);
        assert_eq!(acquired_mask, SCOPE_AGGREGATE);

        let rem = set.settle_transport_outcome(
            t_probe,
            gp,
            sp,
            Some(owner),
            acquired_mask,
            origin_index,
            5,
            ObservationKind::Structured503,
            false,
            false,
        );
        assert_eq!(rem, 0);
        assert_eq!(set.aggregate_breaker().state, State::Closed);
        assert_eq!(set.origin_breaker(0).unwrap().state, State::Closed);
        assert_eq!(set.origin_breaker(1).unwrap().state, State::Suspect);
        assert_eq!(set.class_breaker(5).unwrap().state, State::Suspect);
        assert_eq!(set.aimd_limit(), limit_before);
    }

    #[test]
    fn saturated_all_open_900s_half_open_bounds_probes_to_11() {
        let t0 = Instant::now();
        let mut set = CircuitBreakerSet::new(1, t0);
        let mut now = t0;
        for _ in 0..2 {
            let ReserveDecision::Normal {
                breaker_generation: g,
                start_seq: s,
                ..
            } = set.reserve_read_plan(now, &[0], 1, 2, 1)
            else {
                panic!("expected normal");
            };
            set.settle_transport_outcome(
                now,
                g,
                s,
                None,
                0,
                0,
                1,
                ObservationKind::TransportOutage,
                false,
                false,
            );
            now += Duration::from_secs(1);
        }
        for _ in 0..3 {
            now += Duration::from_secs(95);
            let ReserveDecision::Probe {
                origin_index,
                owner,
                acquired_mask,
                breaker_generation: g,
                start_seq: s,
                ..
            } = set.reserve_read_plan(now, &[0], 1, 2, 1)
            else {
                panic!("expected probe");
            };
            set.settle_transport_outcome(
                now,
                g,
                s,
                Some(owner),
                acquired_mask,
                origin_index,
                1,
                ObservationKind::TransportOutage,
                false,
                false,
            );
        }
        assert_eq!(set.aggregate_breaker().strikes, 5);
        assert_eq!(set.origin_breaker(0).unwrap().strikes, 5);

        let window_start = now + Duration::from_secs(90);
        let mut probes = 0u64;
        for sec in 0..900 {
            let ts = window_start + Duration::from_secs(sec);
            if let ReserveDecision::Probe {
                origin_index,
                owner,
                acquired_mask,
                breaker_generation: g,
                start_seq: s,
                ..
            } = set.reserve_read_plan(ts, &[0], 1, 2, 1)
            {
                probes += 1;
                set.settle_transport_outcome(
                    ts,
                    g,
                    s,
                    Some(owner),
                    acquired_mask,
                    origin_index,
                    1,
                    ObservationKind::TransportOutage,
                    false,
                    false,
                );
            }
        }
        assert!(
            probes <= 11,
            "saturated 900s half-open window launched {probes} probes (> 11)"
        );
        assert!(
            probes >= 10,
            "expected steady-state 90s probing, got {probes}"
        );
    }
}
