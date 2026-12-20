use crate::decision::circuit_breaker::{
    Breaker, ConcurrencyWindow, Event, ObservationKind, State, apply_event, claim_probe,
    claim_scopes, filtered_attempt_budget, is_correlated_aggregate_open, keep_candidate,
    release_probe, route_observation_scope, update_window,
};
use crate::{Rng, VectorSink, encode_opt_u8, encode_opt_u64, encode_u8, encode_u64};
use serde_json::{Value, json};

const EVENTS: [Event; 5] = [
    Event::Success,
    Event::Outage,
    Event::ServiceUnavailable,
    Event::Neutral,
    Event::Cancelled,
];
const KINDS: [ObservationKind; 5] = [
    ObservationKind::TransportOutage,
    ObservationKind::Structured503,
    ObservationKind::Http2xxValid,
    ObservationKind::Http2xxUnresolved,
    ObservationKind::Other,
];

#[derive(Default)]
pub(crate) struct Coverage {
    event: [usize; 13],
    claim: [usize; 5],
    claim_scopes: [usize; 10],
    release: [usize; 5],
    scope: [usize; 10],
    window: [usize; 8],
    budget: [usize; 5],
    keep: [usize; 5],
}

impl Coverage {
    fn branches(&self) -> [&[usize]; 8] {
        [
            &self.event,
            &self.claim,
            &self.claim_scopes,
            &self.release,
            &self.scope,
            &self.window,
            &self.budget,
            &self.keep,
        ]
    }

    pub(crate) fn assert_complete(&self) {
        for counts in self.branches() {
            assert!(!counts.contains(&0), "missing breaker branch: {counts:?}");
        }
    }

    pub(crate) fn total(&self) -> usize {
        self.branches().into_iter().flatten().sum()
    }
}

fn encode_breaker(b: Breaker) -> Value {
    json!([
        encode_u8(b.state as u8),
        encode_u8(b.strikes),
        encode_opt_u64(b.last_failure),
        encode_u64(b.until),
        encode_opt_u64(b.owner),
        encode_u64(b.last_applied_start_seq)
    ])
}

fn encode_window(w: ConcurrencyWindow) -> Value {
    json!([
        encode_u8(w.limit),
        encode_u8(w.good),
        encode_opt_u64(w.last_cut)
    ])
}

fn random_breaker(rng: &mut Rng) -> Breaker {
    Breaker {
        state: [State::Closed, State::Suspect, State::Open, State::HalfOpen]
            [(rng.next_u64() % 4) as usize],
        strikes: rng.next_u64() as u8,
        last_failure: rng.next_bool().then(|| rng.next_u64()),
        until: rng.next_u64(),
        owner: rng.next_bool().then(|| rng.next_u64()),
        last_applied_start_seq: rng.next_u64(),
    }
}

fn random_event(rng: &mut Rng) -> Event {
    EVENTS[(rng.next_u64() % 5) as usize]
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut seq = 0usize;
    let mut push = |op: &str, args: Value, expected: Value| {
        let id = format!("{op}.{seq}");
        seq += 1;
        let req = serde_json::to_string(&(1, &id, op, args)).unwrap();
        sink.push(id, req, expected);
    };
    let mut event = |b: Breaker, e: Event, now, start, owner, current, immediate, stagger| {
        let next = apply_event(b, e, now, start, owner, current, immediate, stagger);
        let branch = match (b.state, e) {
            _ if !current => 0,
            _ if start == 0 => 1,
            _ if start <= b.last_applied_start_seq => 2,
            (_, Event::Neutral) => 3,
            (_, Event::Cancelled) => 4,
            (State::HalfOpen, _) if next == b => 5,
            (_, Event::Success) => 6,
            (State::Open, _) => 7,
            (State::HalfOpen, _) => 8,
            _ if immediate => 9,
            (State::Closed, _) => 10,
            (State::Suspect, _) if next.state == State::Open => 11,
            (State::Suspect, _) => 12,
        };
        cov.event[branch] += 1;
        push(
            "C.event",
            json!([
                encode_breaker(b),
                encode_u8(e as u8),
                encode_u64(now),
                encode_u64(start),
                encode_opt_u64(owner),
                current,
                immediate,
                encode_u8(stagger)
            ]),
            encode_breaker(next),
        );
        next
    };

    let closed = Breaker::new();
    let suspect = event(closed, Event::Outage, 0, 1, None, true, false, 0);
    let open = event(suspect, Event::Outage, 89_000, 2, None, true, false, 0);
    for now in [89_999, 90_000, 90_001] {
        event(suspect, Event::Outage, now, 2, None, true, false, 0);
    }
    for last_failure in [None, Some(89_001)] {
        event(
            Breaker {
                last_failure,
                ..suspect
            },
            Event::Outage,
            89_000,
            2,
            None,
            true,
            false,
            0,
        );
    }
    // Two distinct origins with one loss each versus a healthy alternate.
    let alternate = event(closed, Event::Outage, 89_000, 2, None, true, false, 0);
    for origins in [[suspect, alternate], [open, closed]] {
        let correlated = is_correlated_aggregate_open(&origins, 89_000);
        event(closed, Event::Outage, 89_000, 2, None, true, correlated, 0);
    }
    let saturated = event(
        closed,
        Event::Outage,
        u64::MAX - 19_999,
        u64::MAX,
        None,
        true,
        true,
        u8::MAX,
    );
    event(
        saturated,
        Event::Success,
        u64::MAX,
        u64::MAX,
        None,
        true,
        false,
        0,
    );
    let half = claim_probe(open, open.until, 77).breaker;
    for b in [closed, suspect, open, half] {
        for e in EVENTS {
            for immediate in [false, true] {
                for (start, current) in [(0, true), (1, true), (2, true), (3, false), (3, true)] {
                    event(b, e, 104_001, start, Some(77), current, immediate, 5);
                }
            }
        }
    }
    for e in EVENTS {
        for owner in [None, Some(77), Some(78)] {
            for provided in [None, Some(77)] {
                event(
                    Breaker { owner, ..half },
                    e,
                    105_000,
                    3,
                    provided,
                    true,
                    false,
                    0,
                );
            }
        }
    }
    for strikes in [0, 1, 2, 3, 4, 5, u8::MAX] {
        for stagger in [0, 4, 5, 6, u8::MAX] {
            for now in [105_000, u64::MAX - 30_000, u64::MAX] {
                event(
                    Breaker { strikes, ..half },
                    Event::Outage,
                    now,
                    u64::MAX,
                    Some(77),
                    true,
                    false,
                    stagger,
                );
            }
        }
    }
    for _ in 0..256 {
        let b = random_breaker(rng);
        let owner = if rng.next_bool() {
            b.owner
        } else {
            Some(rng.next_u64())
        };
        event(
            b,
            random_event(rng),
            rng.next_u64(),
            rng.next_u64(),
            owner,
            rng.next_bool(),
            rng.next_bool(),
            rng.next_u64() as u8,
        );
    }

    let mut claim = |b: Breaker, now, owner| {
        let res = claim_probe(b, now, owner);
        let branch = match b.state {
            State::Closed | State::Suspect => 0,
            State::HalfOpen => 1,
            State::Open if res.won => 2,
            State::Open if b.owner.is_some() => 3,
            State::Open => 4,
        };
        cov.claim[branch] += 1;
        push(
            "C.claim",
            json!([encode_breaker(b), encode_u64(now), encode_u64(owner)]),
            json!([encode_breaker(res.breaker), res.won]),
        );
    };
    claim(saturated, u64::MAX - 1, 0);
    claim(saturated, u64::MAX, u64::MAX);
    let owned = Breaker {
        owner: Some(0),
        ..open
    };
    let missing = Breaker {
        owner: None,
        ..half
    };
    let future = Breaker {
        until: open.until + 1,
        ..open
    };
    let scopes = [closed, suspect, open, owned, future, half, missing];
    for b in scopes {
        for now in [open.until - 1, open.until, open.until + 1, u64::MAX] {
            claim(b, now, 0);
        }
    }
    for _ in 0..256 {
        claim(random_breaker(rng), rng.next_u64(), rng.next_u64());
    }

    let mut acquire = |a: Breaker, o: Breaker, c: Breaker, now, owner| {
        let res = claim_scopes(a, o, c, now, owner);
        let branch = if res.won {
            assert_ne!(res.acquired_mask, 0);
            usize::from(res.acquired_mask)
        } else {
            assert_eq!(
                (res.aggregate, res.origin, res.class, res.acquired_mask),
                (a, o, c, 0)
            );
            if [a, o, c]
                .iter()
                .all(|b| matches!(b.state, State::Closed | State::Suspect))
            {
                0
            } else if claim_probe(a, now, owner).won {
                8 // A later denial must roll back the aggregate claim.
            } else {
                9
            }
        };
        cov.claim_scopes[branch] += 1;
        push(
            "C.claim_scopes",
            json!([
                encode_breaker(a),
                encode_breaker(o),
                encode_breaker(c),
                encode_u64(now),
                encode_u64(owner)
            ]),
            json!([
                encode_breaker(res.aggregate),
                encode_breaker(res.origin),
                encode_breaker(res.class),
                encode_u8(res.acquired_mask),
                res.won
            ]),
        );
    };
    for a in scopes {
        for o in scopes {
            for c in scopes {
                acquire(a, o, c, open.until, u64::MAX);
            }
        }
    }
    for _ in 0..256 {
        acquire(
            random_breaker(rng),
            random_breaker(rng),
            random_breaker(rng),
            rng.next_u64(),
            rng.next_u64(),
        );
    }

    let mut release = |b: Breaker, owner, current, sent, now| {
        let next = release_probe(b, owner, current, sent, now);
        let branch = match b.state {
            _ if !current => 0,
            State::HalfOpen if b.owner != Some(owner) => 1,
            State::HalfOpen if sent => 2,
            State::HalfOpen => 3,
            _ => 4,
        };
        cov.release[branch] += 1;
        push(
            "C.release",
            json!([
                encode_breaker(b),
                encode_u64(owner),
                current,
                sent,
                encode_u64(now)
            ]),
            encode_breaker(next),
        );
    };
    for b in scopes {
        for owner in [77, 78] {
            for current in [false, true] {
                for sent in [false, true] {
                    for now in [105_000, u64::MAX - 14_999, u64::MAX] {
                        release(b, owner, current, sent, now);
                    }
                }
            }
        }
    }
    for _ in 0..256 {
        let b = random_breaker(rng);
        let owner = b.owner.unwrap_or_else(|| rng.next_u64());
        release(b, owner, rng.next_bool(), rng.next_bool(), rng.next_u64());
    }

    let mut scope = |kind: ObservationKind, restricted| {
        let res = route_observation_scope(kind, restricted);
        cov.scope[kind as usize * 2 + usize::from(restricted)] += 1;
        push(
            "C.scope",
            json!([encode_u8(kind as u8), restricted]),
            json!([
                encode_opt_u8(res.origin_event.map(|e| e as u8)),
                encode_opt_u8(res.class_event.map(|e| e as u8)),
                encode_u8(res.window_event as u8)
            ]),
        );
    };
    for kind in KINDS {
        scope(kind, false);
        scope(kind, true);
    }
    for _ in 0..256 {
        scope(KINDS[(rng.next_u64() % 5) as usize], rng.next_bool());
    }

    let mut window = |w: ConcurrencyWindow, now, e: Event, aggregate_open| {
        let next = update_window(w, now, e, aggregate_open);
        assert!(w.valid() && next.valid());
        let branch = match e {
            Event::Outage if next.last_cut == w.last_cut => 0,
            Event::Outage if next.limit == w.limit => 1,
            Event::Outage => 2,
            Event::Success if aggregate_open => 3,
            Event::Success if w.limit == 6 => 4,
            Event::Success if next.limit > w.limit => 5,
            Event::Success => 6,
            Event::ServiceUnavailable | Event::Neutral | Event::Cancelled => 7,
        };
        cov.window[branch] += 1;
        push(
            "C.window",
            json!([
                encode_window(w),
                encode_u64(now),
                encode_u8(e as u8),
                aggregate_open
            ]),
            encode_window(next),
        );
    };
    for limit in 1..=6 {
        for good in 0..limit {
            for (now, last_cut) in [
                (0, None),
                (14_999, Some(0)),
                (15_000, Some(0)),
                (0, Some(1)),
            ] {
                let w = ConcurrencyWindow {
                    limit,
                    good,
                    last_cut,
                };
                for e in EVENTS {
                    window(w, now, e, false);
                    window(w, now, e, true);
                }
            }
        }
    }
    for _ in 0..256 {
        let limit = (rng.next_u64() % 6) as u8 + 1;
        let w = ConcurrencyWindow {
            limit,
            good: rng.next_u64() as u8 % limit,
            last_cut: rng.next_bool().then(|| rng.next_u64()),
        };
        window(w, rng.next_u64(), random_event(rng), rng.next_bool());
    }

    let mut budget = |n, max, active, probe| {
        let res = filtered_attempt_budget(n, max, active, probe);
        let branch = match (probe, active) {
            (true, _) => 0,
            (false, 0) => 1,
            _ if res < active || res - active < max.saturating_sub(n) => 2,
            _ if max == n => 3,
            _ => 4,
        };
        cov.budget[branch] += 1;
        push(
            "C.budget",
            json!([encode_u8(n), encode_u8(max), encode_u8(active), probe]),
            encode_u8(res),
        );
    };
    for n in [0, 1, 2, 3, 4, u8::MAX] {
        for max in [0, 1, 2, 3, 4, 5, u8::MAX] {
            for active in [0, 1, 2, 3, 4, 5, u8::MAX] {
                budget(n, max, active, false);
                budget(n, max, active, true);
            }
        }
    }
    for _ in 0..256 {
        budget(
            rng.next_u64() as u8,
            rng.next_u64() as u8,
            rng.next_u64() as u8,
            rng.next_bool(),
        );
    }

    let mut keep = |effect, first, now, start: Option<u64>, alt: Option<u64>| {
        let res = keep_candidate(effect, first, now, start, alt);
        let branch = match (effect, first, start, alt) {
            (true, ..) => 0,
            (_, true, ..) => 1,
            (_, _, None, _) | (_, _, _, None) => 2,
            _ if res => 3,
            _ => 4,
        };
        cov.keep[branch] += 1;
        push(
            "C.keep",
            json!([
                effect,
                first,
                encode_u64(now),
                encode_opt_u64(start),
                encode_opt_u64(alt)
            ]),
            json!(res),
        );
    };
    for now in [90_001u64, u64::MAX] {
        let failures = [
            None,
            Some(now - 90_001),
            Some(now - 90_000),
            Some(now - 89_999),
            Some(now),
            Some(now.checked_add(1).unwrap_or(now - 1)),
        ];
        for start in failures {
            for alt in failures {
                for effect in [false, true] {
                    keep(effect, false, now, start, alt);
                    keep(effect, true, now, start, alt);
                }
            }
        }
    }
    for _ in 0..256 {
        let now = rng.next_u64();
        let mut failure = || match rng.next_u64() % 3 {
            0 => None,
            1 => Some(now.saturating_sub(rng.next_u64() % 90_000)),
            _ => Some(rng.next_u64()),
        };
        let start = failure();
        let alt = failure();
        keep(rng.next_bool(), rng.next_bool(), now, start, alt);
    }
}
