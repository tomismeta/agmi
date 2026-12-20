//! Pure, domain-free, inference-free circuit breaker, scoped outage classification,
//! AIMD concurrency window, and route-filtering decision kernel (C3).

#![forbid(unsafe_code)]

pub type Tick = u64;

pub const SUSPECT_WINDOW_MS: u64 = 90_000;
pub const BASE_OPEN_SECONDS: u64 = 15;
pub const MAX_OPEN_SECONDS: u64 = 90;
pub const MAX_STAGGER_SECONDS: u8 = 5;
pub const MAX_STRIKES: u8 = 5;
pub const SENT_NEUTRAL_REARM_MS: u64 = 15_000;
pub const AIMD_MIN_LIMIT: u8 = 1;
pub const AIMD_MAX_LIMIT: u8 = 6;
pub const AIMD_CUT_SUPPRESS_MS: u64 = 15_000;
pub const MAX_BUDGET_CAP: u8 = 5;

/// Acquired-scope mask bits returned by [`claim_scopes`].
pub const SCOPE_AGGREGATE: u8 = 1 << 0;
pub const SCOPE_ORIGIN: u8 = 1 << 1;
pub const SCOPE_CLASS: u8 = 1 << 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Closed = 0,
    Suspect = 1,
    Open = 2,
    HalfOpen = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    Success = 0,
    Outage = 1,
    ServiceUnavailable = 2,
    Neutral = 3,
    #[cfg(any(test, kani))]
    Cancelled = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObservationKind {
    TransportOutage = 0,
    Structured503 = 1,
    Http2xxValid = 2,
    Http2xxUnresolved = 3,
    Other = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breaker {
    pub state: State,
    pub strikes: u8,
    pub last_failure: Option<Tick>,
    pub until: Tick,
    pub owner: Option<u64>,
    pub last_applied_start_seq: u64,
}

impl Breaker {
    pub const fn new() -> Self {
        Self {
            state: State::Closed,
            strikes: 0,
            last_failure: None,
            until: 0,
            owner: None,
            last_applied_start_seq: 0,
        }
    }
}

impl Default for Breaker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConcurrencyWindow {
    pub limit: u8,
    pub good: u8,
    pub last_cut: Option<Tick>,
}

impl ConcurrencyWindow {
    pub const fn new() -> Self {
        Self {
            limit: AIMD_MAX_LIMIT,
            good: 0,
            last_cut: None,
        }
    }

    #[cfg(any(test, kani))]
    pub const fn valid(&self) -> bool {
        self.limit >= AIMD_MIN_LIMIT && self.limit <= AIMD_MAX_LIMIT && self.good < self.limit
    }
}

impl Default for ConcurrencyWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeEvents {
    pub origin_event: Option<Event>,
    pub class_event: Option<Event>,
    pub window_event: Event,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimOutcome {
    pub breaker: Breaker,
    pub won: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeClaimOutcome {
    pub aggregate: Breaker,
    pub origin: Breaker,
    pub class: Breaker,
    pub acquired_mask: u8,
    pub won: bool,
}

fn open_delay_ms(base_seconds: u64, stagger_seconds: u8) -> u64 {
    let clamped_base = base_seconds.min(MAX_OPEN_SECONDS);
    let max_stagger = u64::from(MAX_STAGGER_SECONDS).min(MAX_OPEN_SECONDS - clamped_base);
    let stagger = u64::from(stagger_seconds).min(max_stagger);
    clamped_base.saturating_add(stagger).saturating_mul(1_000)
}

/// Total circuit-breaker transition kernel (`C.event`).
///
/// - Rejects stale generation, `seq == 0`, duplicate/older `seq <= last_applied_start_seq`.
/// - `Neutral` and `Cancelled` are no-ops here (`HalfOpen` settlement uses only [`release_probe`]).
/// - `HalfOpen` requires an exact `Some(owner)` match (`None` never matches `None`).
/// - `open_immediately` opens from `Closed | Suspect` at `strikes=2, base=15s` (aggregate correlated path).
/// - `HalfOpen` failed probe normalizes `strikes` (`0/1/2->3:30s`, `3->4:60s`, `4/5/255->5:90s`).
#[allow(clippy::too_many_arguments)]
pub fn apply_event(
    breaker: Breaker,
    event: Event,
    now: Tick,
    seq: u64,
    owner_opt: Option<u64>,
    generation_matches: bool,
    open_immediately: bool,
    stagger_seconds: u8,
) -> Breaker {
    if !generation_matches || seq == 0 || seq <= breaker.last_applied_start_seq {
        return breaker;
    }
    match event {
        Event::Neutral => return breaker,
        #[cfg(any(test, kani))]
        Event::Cancelled => return breaker,
        _ => {}
    }
    if breaker.state == State::HalfOpen {
        match (owner_opt, breaker.owner) {
            (Some(provided), Some(current)) if provided == current => {}
            _ => return breaker,
        }
    }

    match event {
        Event::Success => Breaker {
            state: State::Closed,
            strikes: 0,
            last_failure: None,
            until: 0,
            owner: None,
            last_applied_start_seq: seq,
        },
        Event::Outage | Event::ServiceUnavailable => match breaker.state {
            State::Closed | State::Suspect => {
                let within_window = breaker.state == State::Suspect
                    && breaker.last_failure.is_some_and(|prev| {
                        prev <= now && now.saturating_sub(prev) < SUSPECT_WINDOW_MS
                    });
                if open_immediately || within_window {
                    Breaker {
                        state: State::Open,
                        strikes: 2,
                        last_failure: Some(now),
                        until: now
                            .saturating_add(open_delay_ms(BASE_OPEN_SECONDS, stagger_seconds)),
                        owner: None,
                        last_applied_start_seq: seq,
                    }
                } else {
                    Breaker {
                        state: State::Suspect,
                        strikes: 1,
                        last_failure: Some(now),
                        until: 0,
                        owner: None,
                        last_applied_start_seq: seq,
                    }
                }
            }
            State::Open => Breaker {
                last_applied_start_seq: seq,
                ..breaker
            },
            State::HalfOpen => {
                let next_strikes = if breaker.strikes < 2 {
                    3
                } else {
                    breaker.strikes.saturating_add(1).min(MAX_STRIKES)
                };
                let shift = u32::from(next_strikes - 2);
                let base = (BASE_OPEN_SECONDS << shift).min(MAX_OPEN_SECONDS);
                Breaker {
                    state: State::Open,
                    strikes: next_strikes,
                    last_failure: Some(now),
                    until: now.saturating_add(open_delay_ms(base, stagger_seconds)),
                    owner: None,
                    last_applied_start_seq: seq,
                }
            }
        },
        Event::Neutral => breaker,
        #[cfg(any(test, kani))]
        Event::Cancelled => breaker,
    }
}

/// Claim a single elapsed, unowned `Open` breaker into `HalfOpen` (`C.claim`).
pub fn claim_probe(breaker: Breaker, now: Tick, owner: u64) -> ClaimOutcome {
    if breaker.state == State::Open && breaker.owner.is_none() && now >= breaker.until {
        ClaimOutcome {
            breaker: Breaker {
                state: State::HalfOpen,
                owner: Some(owner),
                ..breaker
            },
            won: true,
        }
    } else {
        ClaimOutcome {
            breaker,
            won: false,
        }
    }
}

/// Atomic all-or-none multi-scope probe acquisition across `(aggregate, origin, class)` (`C.claim_scopes`).
///
/// - `Closed | Suspect` pass through unacquired (unchanged, bit unset in `acquired_mask`).
/// - Every `Open` scope must be unowned and elapsed (`now >= until`) or the whole claim fails.
/// - Any `HalfOpen` scope fails the whole claim.
/// - If zero scopes require claiming (`acquired_mask == 0`), rejects cleanly (`won = false`).
pub fn claim_scopes(
    aggregate: Breaker,
    origin: Breaker,
    class: Breaker,
    now: Tick,
    owner: u64,
) -> ScopeClaimOutcome {
    let mut mask = 0u8;
    let next_agg = match aggregate.state {
        State::Closed | State::Suspect => aggregate,
        State::Open => {
            let claimed = claim_probe(aggregate, now, owner);
            if !claimed.won {
                return ScopeClaimOutcome {
                    aggregate,
                    origin,
                    class,
                    acquired_mask: 0,
                    won: false,
                };
            }
            mask |= SCOPE_AGGREGATE;
            claimed.breaker
        }
        State::HalfOpen => {
            return ScopeClaimOutcome {
                aggregate,
                origin,
                class,
                acquired_mask: 0,
                won: false,
            };
        }
    };
    let next_origin = match origin.state {
        State::Closed | State::Suspect => origin,
        State::Open => {
            let claimed = claim_probe(origin, now, owner);
            if !claimed.won {
                return ScopeClaimOutcome {
                    aggregate,
                    origin,
                    class,
                    acquired_mask: 0,
                    won: false,
                };
            }
            mask |= SCOPE_ORIGIN;
            claimed.breaker
        }
        State::HalfOpen => {
            return ScopeClaimOutcome {
                aggregate,
                origin,
                class,
                acquired_mask: 0,
                won: false,
            };
        }
    };
    let next_class = match class.state {
        State::Closed | State::Suspect => class,
        State::Open => {
            let claimed = claim_probe(class, now, owner);
            if !claimed.won {
                return ScopeClaimOutcome {
                    aggregate,
                    origin,
                    class,
                    acquired_mask: 0,
                    won: false,
                };
            }
            mask |= SCOPE_CLASS;
            claimed.breaker
        }
        State::HalfOpen => {
            return ScopeClaimOutcome {
                aggregate,
                origin,
                class,
                acquired_mask: 0,
                won: false,
            };
        }
    };

    if mask == 0 {
        return ScopeClaimOutcome {
            aggregate,
            origin,
            class,
            acquired_mask: 0,
            won: false,
        };
    }

    ScopeClaimOutcome {
        aggregate: next_agg,
        origin: next_origin,
        class: next_class,
        acquired_mask: mask,
        won: true,
    }
}

/// Sent-aware probe release for neutral, no-evidence, cancelled, or dropped leases (`C.release`).
///
/// Requires `generation_matches && state == HalfOpen && breaker.owner == Some(owner)`.
/// Unsent preserves existing elapsed `until`; sent rearms `Open` for `15s`.
pub fn release_probe(
    breaker: Breaker,
    owner: u64,
    generation_matches: bool,
    sent: bool,
    now: Tick,
) -> Breaker {
    if !generation_matches || breaker.state != State::HalfOpen || breaker.owner != Some(owner) {
        return breaker;
    }
    let until = if sent {
        now.saturating_add(SENT_NEUTRAL_REARM_MS)
    } else {
        breaker.until
    };
    Breaker {
        state: State::Open,
        owner: None,
        until,
        ..breaker
    }
}

/// Pure observation-to-scope event router (`C.scope`).
///
/// - Any restricted response yields `(None, None, Neutral)`.
/// - `Structured503` proves origin reachability (`Success`), localizes loss to class
///   (`ServiceUnavailable`), and leaves AIMD `ConcurrencyWindow` strictly `Neutral`.
pub fn route_observation_scope(kind: ObservationKind, restricted: bool) -> ScopeEvents {
    if restricted {
        return ScopeEvents {
            origin_event: None,
            class_event: None,
            window_event: Event::Neutral,
        };
    }
    match kind {
        ObservationKind::TransportOutage => ScopeEvents {
            origin_event: Some(Event::Outage),
            class_event: None,
            window_event: Event::Outage,
        },
        ObservationKind::Structured503 => ScopeEvents {
            origin_event: Some(Event::Success),
            class_event: Some(Event::ServiceUnavailable),
            window_event: Event::Neutral,
        },
        ObservationKind::Http2xxValid => ScopeEvents {
            origin_event: Some(Event::Success),
            class_event: Some(Event::Success),
            window_event: Event::Success,
        },
        ObservationKind::Http2xxUnresolved => ScopeEvents {
            origin_event: Some(Event::Success),
            class_event: None,
            window_event: Event::Success,
        },
        ObservationKind::Other => ScopeEvents {
            origin_event: None,
            class_event: None,
            window_event: Event::Neutral,
        },
    }
}

/// Elective AIMD concurrency window transition (`C.window`).
///
/// Inductive invariant: `1 <= limit <= 6 && good < limit`.
pub fn update_window(
    window: ConcurrencyWindow,
    now: Tick,
    window_event: Event,
    aggregate_open: bool,
) -> ConcurrencyWindow {
    match window_event {
        Event::Outage => {
            let can_cut = window
                .last_cut
                .is_none_or(|t| now.saturating_sub(t) >= AIMD_CUT_SUPPRESS_MS);
            if can_cut {
                ConcurrencyWindow {
                    limit: (window.limit / 2).max(AIMD_MIN_LIMIT),
                    good: 0,
                    last_cut: Some(now),
                }
            } else {
                ConcurrencyWindow {
                    limit: window.limit,
                    good: 0,
                    last_cut: window.last_cut,
                }
            }
        }
        Event::Success => {
            if aggregate_open {
                return window;
            }
            if window.limit >= AIMD_MAX_LIMIT {
                return ConcurrencyWindow {
                    limit: AIMD_MAX_LIMIT,
                    good: 0,
                    last_cut: window.last_cut,
                };
            }
            let next_good = window.good.saturating_add(1);
            if next_good >= window.limit {
                ConcurrencyWindow {
                    limit: window.limit.saturating_add(1).min(AIMD_MAX_LIMIT),
                    good: 0,
                    last_cut: window.last_cut,
                }
            } else {
                ConcurrencyWindow {
                    limit: window.limit,
                    good: next_good,
                    last_cut: window.last_cut,
                }
            }
        }
        Event::ServiceUnavailable | Event::Neutral => window,
        #[cfg(any(test, kani))]
        Event::Cancelled => window,
    }
}

/// Filtered attempt budget calculation preserving `N` vs `N+1` stale-socket spare (`C.budget`).
pub fn filtered_attempt_budget(
    original_count: u8,
    original_max: u8,
    active_count: u8,
    is_probe: bool,
) -> u8 {
    if is_probe {
        return 1;
    }
    if active_count == 0 {
        return 0;
    }
    let spare = original_max.saturating_sub(original_count);
    active_count.saturating_add(spare).min(MAX_BUDGET_CAP)
}

/// Pairwise recent-overlap read candidate filter (`C.keep`).
///
/// Effects and the first eligible candidate are always kept. A non-first read alternate is
/// suppressed iff BOTH the first candidate and the alternate have a valid nonfuture uncleared
/// outage younger than `90s`.
pub fn keep_candidate(
    is_effect: bool,
    is_first: bool,
    now: Tick,
    first_last_failure: Option<Tick>,
    candidate_last_failure: Option<Tick>,
) -> bool {
    if is_effect || is_first {
        return true;
    }
    let first_recent =
        first_last_failure.is_some_and(|t| t <= now && now.saturating_sub(t) < SUSPECT_WINDOW_MS);
    let cand_recent = candidate_last_failure
        .is_some_and(|t| t <= now && now.saturating_sub(t) < SUSPECT_WINDOW_MS);
    !(first_recent && cand_recent)
}

/// Correlated aggregate opening predicate across all configured origins (Section 5 H2).
///
/// - Multi-origin (`len >= 2`): true iff EVERY configured origin has a valid nonfuture uncleared
///   failure strictly younger than `90s`.
/// - Singleton (`len == 1`): requires the sole origin to have reached `Open` (2nd ordinary failure).
pub fn is_correlated_aggregate_open(origin_breakers: &[Breaker], now: Tick) -> bool {
    match origin_breakers.len() {
        0 => false,
        1 => origin_breakers[0].state == State::Open,
        _ => origin_breakers.iter().all(|b| {
            b.last_failure
                .is_some_and(|t| t <= now && now.saturating_sub(t) < SUSPECT_WINDOW_MS)
        }),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_state() -> State {
        match kani::any::<u8>() % 4 {
            0 => State::Closed,
            1 => State::Suspect,
            2 => State::Open,
            _ => State::HalfOpen,
        }
    }

    fn any_event() -> Event {
        match kani::any::<u8>() % 5 {
            0 => Event::Success,
            1 => Event::Outage,
            2 => Event::ServiceUnavailable,
            3 => Event::Neutral,
            _ => Event::Cancelled,
        }
    }

    fn any_observation_kind() -> ObservationKind {
        match kani::any::<u8>() % 5 {
            0 => ObservationKind::TransportOutage,
            1 => ObservationKind::Structured503,
            2 => ObservationKind::Http2xxValid,
            3 => ObservationKind::Http2xxUnresolved,
            _ => ObservationKind::Other,
        }
    }

    fn any_breaker() -> Breaker {
        let last_failure = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };
        let owner = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };
        Breaker {
            state: any_state(),
            strikes: kani::any::<u8>(),
            last_failure,
            until: kani::any::<u64>(),
            owner,
            last_applied_start_seq: kani::any::<u64>(),
        }
    }

    #[kani::proof]
    fn c_open() {
        let breaker = any_breaker();
        let event = any_event();
        let now: Tick = kani::any();
        let seq: u64 = kani::any();
        let owner_opt = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };
        let gen_ok: bool = kani::any();
        let open_imm: bool = kani::any();
        let stagger: u8 = kani::any();

        let next = apply_event(
            breaker, event, now, seq, owner_opt, gen_ok, open_imm, stagger,
        );

        // Stale gen, seq == 0, duplicate/older seq, Neutral/Cancelled never mutate.
        if !gen_ok
            || seq == 0
            || seq <= breaker.last_applied_start_seq
            || matches!(event, Event::Neutral | Event::Cancelled)
        {
            assert_eq!(next, breaker);
        }

        // Open transitions are always bounded within [15s, 90s] (before saturating add).
        if next.state == State::Open && breaker.state != State::Open {
            assert!(next.until >= now.saturating_add(15_000));
            assert!(next.until <= now.saturating_add(90_000));
            assert!(next.owner.is_none());
            assert!(next.strikes >= 2 && next.strikes <= MAX_STRIKES);
        }

        // Correlated aggregate open predicate checks: 1+1 <90s opens; 2-on-one-origin denied.
        let o0 = any_breaker();
        let o1 = any_breaker();
        let corr = is_correlated_aggregate_open(&[o0, o1], now);
        if o1.last_failure.is_none() {
            assert!(!corr);
        }

        // Required covers
        kani::cover!(
            breaker.state == State::Closed
                && !open_imm
                && next.state == State::Suspect
                && next.strikes == 1,
            "first suspect"
        );
        kani::cover!(
            breaker.state == State::Suspect && !open_imm && next.state == State::Open,
            "second opens"
        );
        kani::cover!(
            breaker.state == State::Suspect
                && !open_imm
                && breaker
                    .last_failure
                    .is_some_and(|p| p <= now && now.saturating_sub(p) >= SUSPECT_WINDOW_MS)
                && next.state == State::Suspect
                && next.strikes == 1,
            "suspect expires"
        );
        kani::cover!(
            corr && o0.state == State::Suspect && o1.state == State::Suspect,
            "correlated immediate aggregate open (1+1 <90s)"
        );
        kani::cover!(
            !corr && o0.state == State::Open && o1.state == State::Closed,
            "non-correlated 2-on-one-origin denied"
        );
        kani::cover!(
            breaker.state == State::HalfOpen
                && matches!(event, Event::Outage | Event::ServiceUnavailable)
                && next.state == State::Open
                && breaker.strikes == 2
                && next.strikes == 3,
            "failed probe at strikes 2"
        );
        kani::cover!(
            breaker.state == State::HalfOpen
                && matches!(event, Event::Outage | Event::ServiceUnavailable)
                && next.state == State::Open
                && breaker.strikes == 3
                && next.strikes == 4,
            "failed probe at strikes 3"
        );
        kani::cover!(
            breaker.state == State::HalfOpen
                && matches!(event, Event::Outage | Event::ServiceUnavailable)
                && next.state == State::Open
                && breaker.strikes == 4
                && next.strikes == 5,
            "failed probe at strikes 4"
        );
        kani::cover!(
            breaker.state == State::HalfOpen
                && matches!(event, Event::Outage | Event::ServiceUnavailable)
                && next.state == State::Open
                && breaker.strikes == 5
                && next.strikes == 5,
            "failed probe at strikes 5"
        );
        kani::cover!(
            breaker.state == State::HalfOpen
                && matches!(event, Event::Outage | Event::ServiceUnavailable)
                && next.state == State::Open
                && breaker.strikes == 255
                && next.strikes == 5,
            "failed probe at strikes 255"
        );
        kani::cover!(
            now == u64::MAX && next.state == State::Open && next.until == u64::MAX,
            "saturating now"
        );
    }

    #[kani::proof]
    fn c_owner() {
        let agg = any_breaker();
        let origin = any_breaker();
        let class = any_breaker();
        let now: Tick = kani::any();
        let owner: u64 = kani::any();
        let other_owner: u64 = kani::any();
        let gen_ok: bool = kani::any();
        let sent: bool = kani::any();

        let scoped = claim_scopes(agg, origin, class, now, owner);
        if scoped.won {
            assert!(scoped.acquired_mask != 0);
            // Competing claim before release must fail.
            let retry = claim_scopes(
                scoped.aggregate,
                scoped.origin,
                scoped.class,
                now,
                other_owner,
            );
            assert!(!retry.won);

            // Releasing every acquired scope with matching owner clears HalfOpen back to Open.
            let r_agg = if (scoped.acquired_mask & SCOPE_AGGREGATE) != 0 {
                release_probe(scoped.aggregate, owner, true, sent, now)
            } else {
                scoped.aggregate
            };
            let r_origin = if (scoped.acquired_mask & SCOPE_ORIGIN) != 0 {
                release_probe(scoped.origin, owner, true, sent, now)
            } else {
                scoped.origin
            };
            let r_class = if (scoped.acquired_mask & SCOPE_CLASS) != 0 {
                release_probe(scoped.class, owner, true, sent, now)
            } else {
                scoped.class
            };
            if (scoped.acquired_mask & SCOPE_AGGREGATE) != 0 {
                assert_eq!(r_agg.state, State::Open);
                assert!(r_agg.owner.is_none());
            } else {
                assert_eq!(r_agg, agg);
                assert_ne!(r_agg.state, State::HalfOpen);
            }
            if (scoped.acquired_mask & SCOPE_ORIGIN) != 0 {
                assert_eq!(r_origin.state, State::Open);
                assert!(r_origin.owner.is_none());
            } else {
                assert_eq!(r_origin, origin);
                assert_ne!(r_origin.state, State::HalfOpen);
            }
            if (scoped.acquired_mask & SCOPE_CLASS) != 0 {
                assert_eq!(r_class.state, State::Open);
                assert!(r_class.owner.is_none());
            } else {
                assert_eq!(r_class, class);
                assert_ne!(r_class.state, State::HalfOpen);
            }
        } else {
            assert_eq!(scoped.acquired_mask, 0);
            assert_eq!(scoped.aggregate, agg);
            assert_eq!(scoped.origin, origin);
            assert_eq!(scoped.class, class);
        }

        // Release and HalfOpen event ownership invariants.
        let b = any_breaker();
        let rel = release_probe(b, owner, gen_ok, sent, now);
        if !gen_ok || b.state != State::HalfOpen || b.owner != Some(owner) {
            assert_eq!(rel, b);
        } else {
            assert_eq!(rel.state, State::Open);
            assert!(rel.owner.is_none());
            if sent {
                assert_eq!(rel.until, now.saturating_add(SENT_NEUTRAL_REARM_MS));
            } else {
                assert_eq!(rel.until, b.until);
            }
        }

        // None never matches None on HalfOpen.
        let none_half = Breaker {
            state: State::HalfOpen,
            owner: None,
            ..b
        };
        let seq = b.last_applied_start_seq.saturating_add(1).max(1);
        assert_eq!(
            apply_event(none_half, Event::Success, now, seq, None, true, false, 0),
            none_half
        );

        // Matching owner Success closes HalfOpen.
        let owned_half = Breaker {
            state: State::HalfOpen,
            owner: Some(owner),
            last_applied_start_seq: 0,
            ..b
        };
        let closed = apply_event(
            owned_half,
            Event::Success,
            now,
            1,
            Some(owner),
            true,
            false,
            0,
        );
        assert_eq!(closed.state, State::Closed);
        assert!(closed.owner.is_none());

        kani::cover!(
            scoped.won
                && (scoped.acquired_mask & SCOPE_AGGREGATE) == 0
                && (scoped.acquired_mask & SCOPE_ORIGIN) != 0,
            "multi-scope pass-through + required"
        );
        kani::cover!(
            !scoped.won
                && agg.state == State::Open
                && agg.owner.is_none()
                && now >= agg.until
                && origin.state == State::Open
                && now < origin.until,
            "partial deny rollback"
        );
        kani::cover!(
            !scoped.won
                && matches!(agg.state, State::Closed | State::Suspect)
                && matches!(origin.state, State::Closed | State::Suspect)
                && matches!(class.state, State::Closed | State::Suspect),
            "empty required reject"
        );
        kani::cover!(
            scoped.won && scoped.acquired_mask == (SCOPE_AGGREGATE | SCOPE_ORIGIN | SCOPE_CLASS),
            "all three scopes acquired and released"
        );
        kani::cover!(
            !gen_ok && b.state == State::HalfOpen && b.owner == Some(owner),
            "wrong-gen ignored"
        );
        kani::cover!(
            gen_ok && b.state == State::HalfOpen && b.owner == Some(owner) && !sent,
            "unsent release preserves until"
        );
        kani::cover!(
            gen_ok && b.state == State::HalfOpen && b.owner == Some(owner) && sent,
            "sent release rearms 15s"
        );
    }

    #[kani::proof]
    fn c_isolation() {
        let kind = any_observation_kind();
        let restricted: bool = kani::any();
        let routed = route_observation_scope(kind, restricted);

        if restricted {
            assert_eq!(routed.origin_event, None);
            assert_eq!(routed.class_event, None);
            assert_eq!(routed.window_event, Event::Neutral);
        } else if kind == ObservationKind::Structured503 {
            assert_eq!(routed.origin_event, Some(Event::Success));
            assert_eq!(routed.class_event, Some(Event::ServiceUnavailable));
            assert_eq!(routed.window_event, Event::Neutral);
            // Structured 503 with limit=1 must leave window at limit=1 (neither cut nor credit).
            let w1 = ConcurrencyWindow {
                limit: 1,
                good: 0,
                last_cut: Some(1_000),
            };
            let w1_next = update_window(w1, 20_000, routed.window_event, false);
            assert_eq!(w1_next, w1);
        }

        // Stale sequence never mutates origin or unrelated origin.
        let b = any_breaker();
        let seq: u64 = kani::any();
        if seq == 0 || seq <= b.last_applied_start_seq {
            assert_eq!(
                apply_event(b, Event::Outage, 50_000, seq, None, true, false, 0),
                b
            );
        }

        kani::cover!(
            !restricted && kind == ObservationKind::Structured503,
            "structured class-only 503"
        );
        kani::cover!(
            !restricted && kind == ObservationKind::Http2xxValid,
            "2xx valid"
        );
        kani::cover!(
            !restricted && kind == ObservationKind::Http2xxUnresolved,
            "2xx unresolved"
        );
        kani::cover!(
            !restricted && kind == ObservationKind::TransportOutage,
            "eligible outage"
        );
        kani::cover!(restricted, "neutral restriction");
        kani::cover!(
            seq > 0 && seq <= b.last_applied_start_seq,
            "stale sequence ignored"
        );
    }

    #[kani::proof]
    fn c_window() {
        let limit: u8 = kani::any();
        let good: u8 = kani::any();
        kani::assume((AIMD_MIN_LIMIT..=AIMD_MAX_LIMIT).contains(&limit));
        kani::assume(good < limit);
        let last_cut = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };
        let window = ConcurrencyWindow {
            limit,
            good,
            last_cut,
        };
        let now: Tick = kani::any();
        let ev = any_event();
        let agg_open: bool = kani::any();

        let next = update_window(window, now, ev, agg_open);
        assert!(next.valid());

        if matches!(
            ev,
            Event::Neutral | Event::ServiceUnavailable | Event::Cancelled
        ) {
            assert_eq!(next, window);
        }
        if ev == Event::Success && agg_open {
            assert_eq!(next, window);
        }
        if ev == Event::Outage {
            assert_eq!(next.good, 0);
            if let Some(t) = last_cut {
                if now.saturating_sub(t) < AIMD_CUT_SUPPRESS_MS {
                    assert_eq!(next.limit, window.limit);
                }
            }
        }

        kani::cover!(limit == 6 && ev == Event::Outage && next.limit == 3, "6->3");
        kani::cover!(limit == 3 && ev == Event::Outage && next.limit == 1, "3->1");
        kani::cover!(
            limit == 1 && ev == Event::Outage && last_cut.is_none() && next.limit == 1,
            "1->1"
        );
        kani::cover!(
            limit == 4
                && good == 2
                && ev == Event::Outage
                && last_cut.is_some_and(|t| now.saturating_sub(t) < AIMD_CUT_SUPPRESS_MS)
                && next.limit == 4
                && next.good == 0,
            "within-epoch second loss clears good without cutting"
        );
        kani::cover!(
            limit == 1 && good == 0 && ev == Event::Neutral && next.limit == 1,
            "limit=1 + good=0 stays 1 on Neutral"
        );
        kani::cover!(
            limit == 3 && good == 1 && ev == Event::Neutral && next.good == 1,
            "neutral preserves good"
        );
        kani::cover!(
            limit < AIMD_MAX_LIMIT && !agg_open && ev == Event::Success && next.limit == limit + 1,
            "additive recovery while !aggregate_open"
        );
        kani::cover!(
            limit == AIMD_MAX_LIMIT
                && !agg_open
                && ev == Event::Success
                && next.limit == 6
                && next.good == 0,
            "ceiling 6"
        );
    }

    #[kani::proof]
    fn c_budget() {
        let n: u8 = kani::any();
        let max: u8 = kani::any();
        let a: u8 = kani::any();
        let probe: bool = kani::any();
        kani::assume((1..=4).contains(&n));
        kani::assume(max == n || max == n + 1);
        kani::assume((1..=n).contains(&a));

        let budget = filtered_attempt_budget(n, max, a, probe);
        if probe {
            assert_eq!(budget, 1);
        } else {
            assert!(budget >= a);
            assert!(budget <= MAX_BUDGET_CAP);
            if max == n {
                assert_eq!(budget, a);
            } else {
                assert_eq!(budget, (a + 1).min(MAX_BUDGET_CAP));
            }
        }

        kani::cover!(!probe && max == n && a == n, "N ordinary");
        kani::cover!(!probe && max == n + 1 && a == n, "N+1 ordinary");
        kani::cover!(!probe && max == n && a == 1, "A=1 without spare");
        kani::cover!(!probe && max == n + 1 && a == 1, "A=1 with spare");
        kani::cover!(!probe && n == 3 && a == 2, "sparse original indices [0,2]");
        kani::cover!(probe && a == 1, "probe A=1");
    }

    #[kani::proof]
    fn c_filter() {
        let is_effect: bool = kani::any();
        let is_first: bool = kani::any();
        let now: Tick = kani::any();
        let first_fail = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };
        let cand_fail = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };

        let keep = keep_candidate(is_effect, is_first, now, first_fail, cand_fail);
        if is_effect || is_first {
            assert!(keep);
        }
        if first_fail.is_none() || cand_fail.is_none() {
            assert!(keep);
        }

        kani::cover!(
            is_effect && !is_first && !keep == false,
            "effects unchanged"
        );
        kani::cover!(!is_effect && !is_first && !keep, "recent pair suppressed");
        kani::cover!(
            !is_effect && is_first && first_fail.is_some() && keep,
            "first retained"
        );
        kani::cover!(
            !is_effect
                && !is_first
                && first_fail
                    .is_some_and(|t| t <= now && now.saturating_sub(t) < SUSPECT_WINDOW_MS)
                && cand_fail
                    .is_some_and(|t| t <= now && now.saturating_sub(t) >= SUSPECT_WINDOW_MS)
                && keep,
            "expired alternate eligible"
        );
        kani::cover!(
            !is_effect && !is_first && first_fail.is_some() && cand_fail.is_none() && keep,
            "success clears failure -> eligible"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_and_neutral_events_preserve_breaker_and_window() {
        let breaker = Breaker {
            state: State::Suspect,
            strikes: 1,
            last_failure: Some(1_000),
            until: 0,
            owner: None,
            last_applied_start_seq: 1,
        };
        let window = ConcurrencyWindow {
            limit: 4,
            good: 2,
            last_cut: Some(500),
        };
        assert_eq!(
            apply_event(breaker, Event::Cancelled, 2_000, 2, None, true, false, 0),
            breaker
        );
        assert_eq!(
            update_window(window, 2_000, Event::Cancelled, false),
            window
        );
    }

    #[test]
    fn breaker_open_ladder_and_correlated_aggregate_opening() {
        let b0 = Breaker::new();
        // Strike 1 at t=0 -> Suspect
        let b1 = apply_event(b0, Event::Outage, 0, 1, None, true, false, 0);
        assert_eq!(b1.state, State::Suspect);
        assert_eq!(b1.strikes, 1);
        assert_eq!(b1.last_failure, Some(0));

        // Strike 2 at t=89_000 -> Open until 104_000 (15s)
        let b2 = apply_event(b1, Event::Outage, 89_000, 2, None, true, false, 0);
        assert_eq!(b2.state, State::Open);
        assert_eq!(b2.strikes, 2);
        assert_eq!(b2.until, 104_000);

        // Expiry boundary: t=90_000 stays Suspect(1)
        let expired = apply_event(b1, Event::Outage, 90_000, 2, None, true, false, 0);
        assert_eq!(expired.state, State::Suspect);
        assert_eq!(expired.strikes, 1);
        assert_eq!(expired.last_failure, Some(90_000));

        // Failed probe ladder: 2->3(30s), 3->4(60s), 4->5(90s), 5->5(90s), 255->5(90s)
        for (start_strikes, exp_strikes, exp_base_ms) in [
            (0u8, 3u8, 30_000u64),
            (1, 3, 30_000),
            (2, 3, 30_000),
            (3, 4, 60_000),
            (4, 5, 90_000),
            (5, 5, 90_000),
            (255, 5, 90_000),
        ] {
            let probe = Breaker {
                state: State::HalfOpen,
                strikes: start_strikes,
                last_failure: Some(1_000),
                until: 10_000,
                owner: Some(77),
                last_applied_start_seq: 1,
            };
            let failed = apply_event(probe, Event::Outage, 20_000, 2, Some(77), true, false, 0);
            assert_eq!(failed.state, State::Open);
            assert_eq!(failed.strikes, exp_strikes);
            assert_eq!(failed.until, 20_000 + exp_base_ms);
            assert!(failed.owner.is_none());
        }

        // Correlated 1+1 <90s vs isolated 2-on-one-origin
        let o0_suspect = apply_event(
            Breaker::new(),
            Event::Outage,
            1_000,
            1,
            None,
            true,
            false,
            0,
        );
        let o0_open = apply_event(o0_suspect, Event::Outage, 5_000, 2, None, true, false, 0);
        let o1_healthy = Breaker::new();
        assert!(!is_correlated_aggregate_open(&[o0_open, o1_healthy], 5_000));

        let o1_suspect = apply_event(
            Breaker::new(),
            Event::Outage,
            10_000,
            1,
            None,
            true,
            false,
            0,
        );
        assert!(is_correlated_aggregate_open(
            &[o0_suspect, o1_suspect],
            10_000
        ));
        assert!(!is_correlated_aggregate_open(
            &[o0_suspect, o1_suspect],
            91_000
        ));
    }

    #[test]
    fn structured_503_routing_and_aimd_inductive_window() {
        let scoped = route_observation_scope(ObservationKind::Structured503, false);
        assert_eq!(scoped.origin_event, Some(Event::Success));
        assert_eq!(scoped.class_event, Some(Event::ServiceUnavailable));
        assert_eq!(scoped.window_event, Event::Neutral);

        let w = ConcurrencyWindow::new();
        assert!(w.valid());
        let w = update_window(w, 10_000, Event::Outage, false);
        assert_eq!((w.limit, w.good, w.last_cut), (3, 0, Some(10_000)));
        // Success inside window increments good
        let w = update_window(w, 11_000, Event::Success, false);
        assert_eq!((w.limit, w.good), (3, 1));
        // Second outage within 15s clears good without cutting limit
        let w = update_window(w, 24_999, Event::Outage, false);
        assert_eq!((w.limit, w.good, w.last_cut), (3, 0, Some(10_000)));
        // Outage at +15s cuts 3->1
        let w = update_window(w, 25_000, Event::Outage, false);
        assert_eq!((w.limit, w.good, w.last_cut), (1, 0, Some(25_000)));
        // Structured 503 (Neutral) at limit=1 stays limit=1
        let w = update_window(w, 26_000, scoped.window_event, false);
        assert_eq!((w.limit, w.good), (1, 0));
        // Success while aggregate_open stays 1
        let w = update_window(w, 27_000, Event::Success, true);
        assert_eq!((w.limit, w.good), (1, 0));
        // Success when !aggregate_open increments 1->2
        let w = update_window(w, 28_000, Event::Success, false);
        assert_eq!((w.limit, w.good), (2, 0));
    }

    #[test]
    fn claim_scopes_atomic_all_or_none_and_sent_aware_release() {
        let closed = Breaker::new();
        let open_due = Breaker {
            state: State::Open,
            strikes: 2,
            last_failure: Some(1_000),
            until: 16_000,
            owner: None,
            last_applied_start_seq: 2,
        };
        let open_future = Breaker {
            until: 30_000,
            ..open_due
        };

        // All closed/suspect -> rejected (empty required set)
        let empty = claim_scopes(closed, closed, closed, 20_000, 1);
        assert!(!empty.won);
        assert_eq!(empty.acquired_mask, 0);

        // Partial unavailable -> atomic rollback
        let denied = claim_scopes(open_due, open_future, closed, 20_000, 1);
        assert!(!denied.won);
        assert_eq!(denied.aggregate, open_due);
        assert_eq!(denied.origin, open_future);

        // Eligible pair + pass-through class -> acquires exact mask
        let won = claim_scopes(open_due, open_due, closed, 20_000, 42);
        assert!(won.won);
        assert_eq!(won.acquired_mask, SCOPE_AGGREGATE | SCOPE_ORIGIN);
        assert_eq!(won.aggregate.state, State::HalfOpen);
        assert_eq!(won.aggregate.owner, Some(42));
        assert_eq!(won.class.state, State::Closed);

        // Unsent release preserves elapsed until; sent release rearms +15s
        let unsent = release_probe(won.aggregate, 42, true, false, 20_000);
        assert_eq!(unsent.state, State::Open);
        assert_eq!(unsent.until, 16_000);
        assert!(unsent.owner.is_none());

        let sent = release_probe(won.origin, 42, true, true, 20_000);
        assert_eq!(sent.state, State::Open);
        assert_eq!(sent.until, 35_000);
        assert!(sent.owner.is_none());
    }
}
