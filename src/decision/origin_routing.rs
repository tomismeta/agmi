#![forbid(unsafe_code)]

pub(crate) const MAX_ORIGINS: u8 = 4;
pub(crate) const MAX_ATTEMPTS_CAP: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestKind {
    ReadGet,
    ReadNonGet,
    Effect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptOutcome {
    PreConnectFailure,
    ReadConnectOrHeaderTimeout,
    StalePooledSocket,
    EdgeOutageHttp,
    RestrictionOrTerminalHttp,
    PostSendOrBodyFailure,
    Success,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    Complete,
    RetryStaleSocket,
    AdvanceOrigin,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttemptBudget {
    pub origin_count: u8,
    pub max_attempts: u8,
    pub visited_origins: u8,
    pub attempts_used: u8,
    pub stale_retry_used: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepGuard {
    pub fence_allows_secondary: bool,
    pub deadline_remaining: bool,
    pub effect_cutoff_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StickyState {
    pub origin_count: u8,
    pub preferred: u8,
    pub sticky_active: bool,
    pub sticky_expired: bool,
    pub probe_in_flight: bool,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BeginRoute {
    pub state: StickyState,
    pub start_origin: u8,
    pub claimed_probe: bool,
}

pub(crate) const fn valid_budget_bounds(origin_count: u8, max_attempts: u8) -> bool {
    if origin_count < 1 || origin_count > MAX_ORIGINS {
        return false;
    }
    let plus_one = origin_count.saturating_add(1);
    let upper = if plus_one < MAX_ATTEMPTS_CAP {
        plus_one
    } else {
        MAX_ATTEMPTS_CAP
    };
    max_attempts >= origin_count && max_attempts <= upper
}

pub(crate) const fn unvisited_distinct(b: AttemptBudget) -> u8 {
    b.origin_count.saturating_sub(b.visited_origins)
}

pub(crate) const fn can_take_next_origin(b: AttemptBudget) -> bool {
    b.visited_origins < b.origin_count && b.attempts_used < b.max_attempts
}

pub(crate) const fn take_next_origin(b: AttemptBudget) -> Option<AttemptBudget> {
    if !can_take_next_origin(b) {
        return None;
    }
    Some(AttemptBudget {
        origin_count: b.origin_count,
        max_attempts: b.max_attempts,
        visited_origins: b.visited_origins.saturating_add(1),
        attempts_used: b.attempts_used.saturating_add(1),
        stale_retry_used: b.stale_retry_used,
    })
}

pub(crate) const fn can_claim_stale_socket_retry(b: AttemptBudget) -> bool {
    if b.stale_retry_used || b.attempts_used >= b.max_attempts {
        return false;
    }
    let remaining_attempts = b.max_attempts - b.attempts_used;
    remaining_attempts > unvisited_distinct(b)
}

pub(crate) const fn claim_stale_socket_retry(b: AttemptBudget) -> Option<AttemptBudget> {
    if !can_claim_stale_socket_retry(b) {
        return None;
    }
    Some(AttemptBudget {
        origin_count: b.origin_count,
        max_attempts: b.max_attempts,
        visited_origins: b.visited_origins,
        attempts_used: b.attempts_used.saturating_add(1),
        stale_retry_used: true,
    })
}

pub(crate) const fn decide_step(
    kind: RequestKind,
    outcome: AttemptOutcome,
    guard: StepGuard,
    budget: AttemptBudget,
) -> Disposition {
    match outcome {
        AttemptOutcome::Success => Disposition::Complete,
        AttemptOutcome::RestrictionOrTerminalHttp | AttemptOutcome::PostSendOrBodyFailure => {
            Disposition::Stop
        }
        AttemptOutcome::PreConnectFailure => match kind {
            RequestKind::Effect => {
                if guard.fence_allows_secondary
                    && guard.deadline_remaining
                    && guard.effect_cutoff_valid
                    && can_take_next_origin(budget)
                {
                    Disposition::AdvanceOrigin
                } else {
                    Disposition::Stop
                }
            }
            RequestKind::ReadGet | RequestKind::ReadNonGet => {
                if guard.fence_allows_secondary
                    && guard.deadline_remaining
                    && can_take_next_origin(budget)
                {
                    Disposition::AdvanceOrigin
                } else {
                    Disposition::Stop
                }
            }
        },
        AttemptOutcome::ReadConnectOrHeaderTimeout => match kind {
            RequestKind::Effect => Disposition::Stop,
            RequestKind::ReadGet | RequestKind::ReadNonGet => {
                if guard.fence_allows_secondary
                    && guard.deadline_remaining
                    && can_take_next_origin(budget)
                {
                    Disposition::AdvanceOrigin
                } else {
                    Disposition::Stop
                }
            }
        },
        AttemptOutcome::StalePooledSocket => match kind {
            RequestKind::ReadGet => {
                if guard.fence_allows_secondary
                    && guard.deadline_remaining
                    && can_claim_stale_socket_retry(budget)
                {
                    Disposition::RetryStaleSocket
                } else {
                    Disposition::Stop
                }
            }
            RequestKind::ReadNonGet | RequestKind::Effect => Disposition::Stop,
        },
        AttemptOutcome::EdgeOutageHttp => match kind {
            RequestKind::ReadGet => {
                if guard.fence_allows_secondary
                    && guard.deadline_remaining
                    && can_take_next_origin(budget)
                {
                    Disposition::AdvanceOrigin
                } else {
                    Disposition::Stop
                }
            }
            RequestKind::ReadNonGet | RequestKind::Effect => Disposition::Stop,
        },
    }
}

pub(crate) const fn fence_capture(current_gen: u64, pending_restrictions: u64) -> (u64, bool) {
    (
        current_gen,
        pending_restrictions == 0 && current_gen < u64::MAX,
    )
}

pub(crate) const fn fence_allows(
    token_gen: u64,
    token_eligible: bool,
    current_gen: u64,
    pending_restrictions: u64,
) -> bool {
    token_eligible
        && pending_restrictions == 0
        && current_gen < u64::MAX
        && token_gen == current_gen
}

pub(crate) const fn fence_note_restriction(
    current_gen: u64,
    pending_restrictions: u64,
) -> (u64, u64) {
    (
        current_gen.saturating_add(1),
        pending_restrictions.saturating_add(1),
    )
}

pub(crate) const fn fence_revoke_authority(
    current_gen: u64,
    pending_restrictions: u64,
) -> (u64, u64) {
    (current_gen.saturating_add(1), pending_restrictions)
}

pub(crate) const fn fence_ack_drain(current_gen: u64, pending_restrictions: u64) -> (u64, u64) {
    (current_gen, pending_restrictions.saturating_sub(1))
}

pub(crate) const fn begin_route(s: StickyState, allow_probe: bool) -> BeginRoute {
    if s.origin_count <= 1 {
        return BeginRoute {
            state: s,
            start_origin: 0,
            claimed_probe: false,
        };
    }
    let last = s.origin_count - 1;
    let pref = if s.preferred < last {
        s.preferred
    } else {
        last
    };
    if pref != 0 && s.sticky_expired && allow_probe && !s.probe_in_flight && s.generation < u64::MAX
    {
        BeginRoute {
            state: StickyState {
                probe_in_flight: true,
                ..s
            },
            start_origin: 0,
            claimed_probe: true,
        }
    } else if pref != 0 && !s.sticky_active && !s.sticky_expired {
        BeginRoute {
            state: s,
            start_origin: 0,
            claimed_probe: false,
        }
    } else {
        BeginRoute {
            state: s,
            start_origin: pref,
            claimed_probe: false,
        }
    }
}

pub(crate) const fn release_cancelled_probe(s: StickyState, start_gen: u64) -> StickyState {
    if start_gen == s.generation {
        StickyState {
            probe_in_flight: false,
            ..s
        }
    } else {
        s
    }
}

pub(crate) const fn complete_route(
    s: StickyState,
    start_gen: u64,
    was_probe: bool,
    chosen_origin: u8,
    failed_over: bool,
    sticky_enabled: bool,
) -> StickyState {
    if s.origin_count <= 1
        || chosen_origin >= s.origin_count
        || start_gen < s.generation
        || s.generation == u64::MAX
    {
        return s;
    }
    if was_probe && chosen_origin == 0 {
        return StickyState {
            origin_count: s.origin_count,
            preferred: 0,
            sticky_active: false,
            sticky_expired: false,
            probe_in_flight: false,
            generation: s.generation.saturating_add(1),
        };
    }
    if was_probe && chosen_origin != 0 && failed_over {
        let next_pref = if sticky_enabled { chosen_origin } else { 0 };
        return StickyState {
            origin_count: s.origin_count,
            preferred: next_pref,
            sticky_active: sticky_enabled,
            sticky_expired: false,
            probe_in_flight: false,
            generation: s.generation.saturating_add(1),
        };
    }
    if failed_over {
        let next_pref = if sticky_enabled { chosen_origin } else { 0 };
        if next_pref != s.preferred {
            return StickyState {
                origin_count: s.origin_count,
                preferred: next_pref,
                sticky_active: sticky_enabled && next_pref != 0,
                sticky_expired: false,
                probe_in_flight: false,
                generation: s.generation.saturating_add(1),
            };
        }
    }
    if was_probe && start_gen == s.generation {
        return StickyState {
            probe_in_flight: false,
            ..s
        };
    }
    s
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        AttemptBudget, AttemptOutcome, Disposition, MAX_ATTEMPTS_CAP, MAX_ORIGINS, RequestKind,
        StepGuard, StickyState, begin_route, can_take_next_origin, claim_stale_socket_retry,
        complete_route, decide_step, fence_ack_drain, fence_allows, fence_capture,
        fence_note_restriction, fence_revoke_authority, release_cancelled_probe, take_next_origin,
        unvisited_distinct, valid_budget_bounds,
    };

    fn any_kind() -> RequestKind {
        match kani::any::<u8>() % 3 {
            0 => RequestKind::ReadGet,
            1 => RequestKind::ReadNonGet,
            _ => RequestKind::Effect,
        }
    }

    fn any_outcome() -> AttemptOutcome {
        match kani::any::<u8>() % 7 {
            0 => AttemptOutcome::PreConnectFailure,
            1 => AttemptOutcome::ReadConnectOrHeaderTimeout,
            2 => AttemptOutcome::StalePooledSocket,
            3 => AttemptOutcome::EdgeOutageHttp,
            4 => AttemptOutcome::RestrictionOrTerminalHttp,
            5 => AttemptOutcome::PostSendOrBodyFailure,
            _ => AttemptOutcome::Success,
        }
    }

    fn any_guard() -> StepGuard {
        StepGuard {
            fence_allows_secondary: kani::any(),
            deadline_remaining: kani::any(),
            effect_cutoff_valid: kani::any(),
        }
    }

    fn any_valid_budget() -> AttemptBudget {
        let origin_count: u8 = kani::any();
        let max_attempts: u8 = kani::any();
        kani::assume(valid_budget_bounds(origin_count, max_attempts));
        let visited_origins: u8 = kani::any();
        let attempts_used: u8 = kani::any();
        kani::assume(visited_origins <= origin_count);
        kani::assume(attempts_used <= max_attempts);
        AttemptBudget {
            origin_count,
            max_attempts,
            visited_origins,
            attempts_used,
            stale_retry_used: kani::any(),
        }
    }

    fn any_sticky_state() -> StickyState {
        let origin_count: u8 = kani::any();
        kani::assume(origin_count >= 1 && origin_count <= MAX_ORIGINS);
        let preferred: u8 = kani::any();
        kani::assume(preferred < origin_count);
        StickyState {
            origin_count,
            preferred,
            sticky_active: kani::any(),
            sticky_expired: kani::any(),
            probe_in_flight: kani::any(),
            generation: kani::any(),
        }
    }

    #[kani::proof]
    fn or_effect_conservation() {
        let outcome = any_outcome();
        let guard = any_guard();
        let budget = any_valid_budget();
        let d = decide_step(RequestKind::Effect, outcome, guard, budget);
        assert!(d != Disposition::RetryStaleSocket);
        if matches!(
            outcome,
            AttemptOutcome::ReadConnectOrHeaderTimeout
                | AttemptOutcome::StalePooledSocket
                | AttemptOutcome::EdgeOutageHttp
                | AttemptOutcome::RestrictionOrTerminalHttp
                | AttemptOutcome::PostSendOrBodyFailure
        ) {
            assert_eq!(d, Disposition::Stop);
        }
        if d == Disposition::AdvanceOrigin {
            assert_eq!(outcome, AttemptOutcome::PreConnectFailure);
            assert!(guard.fence_allows_secondary);
            assert!(guard.deadline_remaining);
            assert!(guard.effect_cutoff_valid);
            assert!(can_take_next_origin(budget));
        }
        kani::cover!(d == Disposition::AdvanceOrigin);
        kani::cover!(d == Disposition::Stop);
    }

    #[kani::proof]
    fn or_terminal_restriction() {
        let kind = any_kind();
        let guard = any_guard();
        let budget = any_valid_budget();
        assert_eq!(
            decide_step(
                kind,
                AttemptOutcome::RestrictionOrTerminalHttp,
                guard,
                budget
            ),
            Disposition::Stop
        );
        assert_eq!(
            decide_step(kind, AttemptOutcome::PostSendOrBodyFailure, guard, budget),
            Disposition::Stop
        );
        kani::cover!(kind == RequestKind::ReadGet);
        kani::cover!(kind == RequestKind::ReadNonGet);
        kani::cover!(kind == RequestKind::Effect);
    }

    #[kani::proof]
    fn or_budget_bounds() {
        let b = any_valid_budget();
        let next = take_next_origin(b);
        if let Some(next) = next {
            assert!(next.visited_origins <= next.origin_count);
            assert!(next.attempts_used <= next.max_attempts);
            assert!(next.max_attempts <= MAX_ATTEMPTS_CAP);
        }
        let after_stale = claim_stale_socket_retry(b);
        if let Some(after_stale) = after_stale {
            assert!(after_stale.stale_retry_used);
            assert!(after_stale.attempts_used <= after_stale.max_attempts);
            assert!(
                after_stale.max_attempts - after_stale.attempts_used
                    >= unvisited_distinct(after_stale)
            );
            // Second stale retry in the same logical request is always refused.
            assert!(claim_stale_socket_retry(after_stale).is_none());
        }
        kani::cover!(next.is_some());
        kani::cover!(after_stale.is_some());
    }

    #[kani::proof]
    fn or_fence_monotone() {
        let token_gen: u64 = kani::any();
        let token_eligible: bool = kani::any();
        let current_gen: u64 = kani::any();
        let pending: u64 = kani::any();
        kani::assume(token_gen <= current_gen);
        kani::cover!(fence_allows(
            token_gen,
            token_eligible,
            current_gen,
            pending
        ));
        kani::cover!(current_gen == u64::MAX);

        // Full u64 domain (including u64::MAX - 1 and u64::MAX): note + ack vetoes prior token.
        let (g1, p1) = fence_note_restriction(current_gen, pending);
        assert!(p1 > 0);
        assert!(!fence_allows(token_gen, token_eligible, g1, p1));
        let any_tok: u64 = kani::any();
        let any_elig: bool = kani::any();
        assert!(!fence_allows(any_tok, any_elig, g1, p1));

        // Token captured while pending > 0 stays permanently ineligible even after drain.
        let (cap_g, cap_e) = fence_capture(g1, p1);
        assert!(!cap_e);
        let (g2, p2) = fence_ack_drain(g1, p1);
        assert!(!fence_allows(token_gen, token_eligible, g2, p2));
        assert!(!fence_allows(cap_g, cap_e, g2, p2));
        let future_g: u64 = kani::any();
        let future_p: u64 = kani::any();
        assert!(!fence_allows(cap_g, cap_e, future_g, future_p));

        // Authority revocation unconditionally invalidates prior tokens across full u64 domain.
        let (rg, rp) = fence_revoke_authority(current_gen, pending);
        assert!(!fence_allows(token_gen, token_eligible, rg, rp));
    }

    #[kani::proof]
    fn or_single_flight_probe() {
        let s = any_sticky_state();
        let eff = begin_route(s, false);
        assert!(!eff.claimed_probe);

        let r1 = begin_route(s, true);
        if r1.claimed_probe {
            assert_eq!(r1.start_origin, 0);
            assert!(r1.state.probe_in_flight);
            let r2 = begin_route(r1.state, true);
            assert!(!r2.claimed_probe);
            assert_eq!(r2.start_origin, s.preferred);

            let released = release_cancelled_probe(r1.state, s.generation);
            assert!(!released.probe_in_flight);

            let restored = complete_route(r1.state, s.generation, true, 0, false, true);
            assert_eq!(restored.preferred, 0);
            assert!(!restored.probe_in_flight);
        }
        kani::cover!(r1.claimed_probe);
        kani::cover!(!r1.claimed_probe);
    }

    #[kani::proof]
    fn or_stale_and_ordinary_invariance() {
        let s = any_sticky_state();
        let chosen: u8 = kani::any();
        let failed_over: bool = kani::any();
        let sticky_enabled: bool = kani::any();
        let was_probe: bool = kani::any();

        // Stale generation update is always ignored.
        if s.generation > 0 {
            let stale_gen: u64 = kani::any();
            kani::assume(stale_gen < s.generation);
            assert_eq!(
                complete_route(s, stale_gen, was_probe, chosen, failed_over, sticky_enabled),
                s
            );
        }

        // Ordinary non-probe success without failover never modifies state or extends TTL.
        assert_eq!(
            complete_route(s, s.generation, false, chosen, false, sticky_enabled),
            s
        );

        // When stickiness is disabled from primary preference, failover never stores nonzero preferred
        // or activates stickiness.
        if s.preferred == 0 && !s.sticky_active {
            let no_sticky = complete_route(s, s.generation, was_probe, chosen, true, false);
            assert_eq!(no_sticky.preferred, 0);
            assert!(!no_sticky.sticky_active);
        }
        kani::cover!(s.generation > 0);
        kani::cover!(s.preferred == 0 && !s.sticky_active);
    }
}
