//! Stateful, domain-free, brand-neutral circuit-breaker and AIMD coordinator held
//! under the origin router mutex (Section 5, C3).
//!
//! All pure state transitions delegate to [`crate::decision::circuit_breaker`].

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

/// Decision produced synchronously before SQLite reservation when checking circuit breakers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveDecision {
    /// Normal (non-probe) read with filtered candidate origins and preserved budget.
    Normal {
        candidates: [usize; MAX_ORIGINS],
        active_count: usize,
        budget: u8,
        breaker_generation: u64,
        start_seq: u64,
    },
    /// Sealed singleton `HalfOpen` probe holding an explicit `acquired_mask` under `owner`.
    Probe {
        origin_index: usize,
        owner: u64,
        acquired_mask: u8,
        breaker_generation: u64,
        start_seq: u64,
        budget: u8,
    },
    /// Preclaim pressure deferral: all eligible paths are blocked or already being probed.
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

    /// Allocate the next monotonic non-zero start sequence.
    /// If saturated at `u64::MAX`, retire/recreate only the breaker generation so old
    /// leases are invalidated cleanly without wrapping equality (Section 5).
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

    /// Single atomic probe acquirer shared across aggregate, class, isolated-primary recovery,
    /// and all-origins-open cases (A6). Does NOT bump `pressure_generation` on pre-send probe
    /// claim so an unsent SQLite-ineligible probe rollback (`sent == false`) cannot churn
    /// ephemeral partial-class cursors (R1-10); `blocked_classes_mask` already reflects `HalfOpen`.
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

    /// Synchronously filter routes and/or acquire atomic multi-scope probe leases.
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

        // Case A / B: An aggregate or class probe is already in flight.
        if agg.state == State::HalfOpen || cls.state == State::HalfOpen {
            return ReserveDecision::Denied;
        }

        // Case C: Aggregate is Open.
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

        // Case D: Aggregate is Closed/Suspect, Class is Open.
        if cls.state == State::Open {
            if now_tick < cls.until || cls.owner.is_some() {
                return ReserveDecision::Denied;
            }
            // Prefer healthy/suspect origin in sticky order; fallback to elapsed unowned Open origin.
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

        // Case E: Aggregate and Class are Closed/Suspect.
        // R1-04: When primary (`0`) is first in sticky/preferred order and its isolated Open
        // cooldown has elapsed (unowned), claim a single HalfOpen recovery probe on primary so
        // an isolated primary outage can recover even while a fallback origin stays healthy.
        if base_candidates[0] == 0
            && self.origins[0].state == State::Open
            && self.origins[0].owner.is_none()
            && now_tick >= self.origins[0].until
            && let Some(probe) =
                self.try_acquire_probe(0, class_id, now_tick, original_count, original_max, false)
        {
            return probe;
        }

        // Filter remaining healthy/suspect origins under begin_at.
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

        // All origins are Open or HalfOpen while aggregate is still Closed/Suspect:
        // claim an elapsed unowned Open origin probe rather than fabricating an empty route.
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

    /// Record an intermediate transport outage on one origin before failover continues
    /// to another origin in the same logical flight. Does NOT mutate `aggregate` or AIMD
    /// (both settle once at flight finalization).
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

    /// Settle a sealed read flight at transport completion.
    ///
    /// Returns the subset of `acquired_mask` that remains unsettled (only `SCOPE_CLASS` when
    /// an unrestricted `2xx` defers class validation to runtime semantic verification).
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

        // 1. Origin breaker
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

        // 2. Aggregate breaker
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

        // 3. Class breaker
        let mut remaining_mask = 0u8;
        if class_id < CLASS_COUNT {
            if !restricted && kind == ObservationKind::Http2xxUnresolved {
                // Defer class settlement to semantic validation in runtime; preserve
                // SCOPE_CLASS ownership on ClassSettlement so Drop releases if unresolved.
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

        // 4. AIMD ConcurrencyWindow: once per sealed eligible flight; any transport loss dominates.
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

    /// Settle a semantically validated unrestricted 2xx response for its endpoint class.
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

    /// Release all acquired probe scopes on cancellation, drop, no-evidence, or panic.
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
        // R1-10: Only bump `pressure_generation` when a sent probe was rearmed (`sent == true`);
        // rolling back an unsent SQLite-ineligible probe leaves prior open/blocked state intact.
        if sent && self.state_signature() != before {
            self.pressure_generation = self.pressure_generation.saturating_add(1);
        }
    }

    /// True when the aggregate breaker is `Open`, unowned, and its cooldown has elapsed
    /// so the next turn must arbitrate a single scarce recovery probe across pools.
    pub fn aggregate_probe_needed(&self, now: Instant) -> bool {
        self.aggregate.state == State::Open
            && self.aggregate.owner.is_none()
            && self.tick_at(now) >= self.aggregate.until
    }

    /// Pre-selection blocked-class mask for SQLite reconciliation (H1 + H3).
    /// Bit `7` = aggregate unavailable; bits `0..=5` = endpoint class unavailable.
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
                // Also blocked at aggregate level if EVERY origin is unavailable (unelapsed Open or HalfOpen).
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

    /// Planner-facing pressure state for one dense endpoint class (`0..=5`), mapped onto
    /// `planner_now_tick` without mixing clock epochs.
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
                    // Section 5: if all authorized origins have origin.until > aggregate.until,
                    // defer to min(origin.until) (<= now + 90s).
                    probe_free = false;
                    let min_origin_rem = (0..self.origin_count)
                        .filter_map(|i| {
                            let o = self.origins[i];
                            (o.state == State::Open && o.owner.is_none())
                                .then(|| o.until.saturating_sub(now_tick))
                        })
                        .min()
                        .unwrap_or(0)
                        .min(MAX_OPEN_SECONDS * 1_000);
                    max_rem_ms = max_rem_ms.max(min_origin_rem);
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

        // Check origin availability when aggregate isn't already dictating the probe.
        if matches!(agg.state, State::Closed | State::Suspect) {
            let any_healthy = (0..self.origin_count)
                .any(|i| matches!(self.origins[i].state, State::Closed | State::Suspect));
            if !any_healthy {
                probe_required = true;
                let any_probeable =
                    (0..self.origin_count).any(|i| self.origin_eligible_for_probe(i, now_tick));
                if !any_probeable {
                    probe_free = false;
                    let min_origin_rem = (0..self.origin_count)
                        .filter_map(|i| {
                            let o = self.origins[i];
                            (o.state == State::Open && o.owner.is_none())
                                .then(|| o.until.saturating_sub(now_tick))
                        })
                        .min()
                        .unwrap_or(0)
                        .min(MAX_OPEN_SECONDS * 1_000);
                    max_rem_ms = max_rem_ms.max(min_origin_rem);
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

    /// Build bounded telemetry `PressureView` for `request_activity` snapshots (Section 3).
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

        // Isolated primary outage twice while mirror is healthy -> origin[0] opens, aggregate stays Closed!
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
        assert_eq!(set.aimd_limit(), 3); // transport loss dominated fallback success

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

        // Next read filters out Open origin[0], routing directly to origin[1] with A=1 and preserved spare!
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
                assert_eq!(budget, 2); // A=1 + spare=1
            }
            other => panic!("expected filtered normal on mirror, got {other:?}"),
        }

        // Now fresh set: correlated 1+1 <90s opens aggregate immediately at strikes=2, base=15s.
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
        // Trigger correlated open on both origins.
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

        // Advance past aggregate cooldown -> claim probe on origin[0].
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

        // Structured 503 proves origin[0] + aggregate reachability, marks class[5] Suspect, leaves AIMD unchanged.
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
        assert_eq!(set.origin_breaker(1).unwrap().state, State::Suspect); // untouched!
        assert_eq!(set.class_breaker(5).unwrap().state, State::Suspect);
        assert_eq!(set.aimd_limit(), limit_before);
    }

    #[test]
    fn saturated_all_open_900s_half_open_bounds_probes_to_11() {
        let t0 = Instant::now();
        let mut set = CircuitBreakerSet::new(1, t0);
        // Push singleton origin + aggregate up to strikes=5 (90s backoff).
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
        // Fail 3 probes (30s, 60s, 90s) to reach steady-state 90s saturation.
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

        // Over a 900s half-open window [start, start + 900s), poll every 1s: must be <= 1 + floor(900/90) = 11.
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
