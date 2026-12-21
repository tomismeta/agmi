use crate::decision::spool_arbiter::{
    Arbiter, ClaimAction, ClaimBinding, CleanupAction, CleanupOutcome, CleanupPhase, Event,
    IoOutcome, Observation, ProtocolState, Publication, RecoveryAction, ReplayRelation,
    ResponseObs, Terminal, TimeBand, TimeoutPolicy, Waiter, claim_action, classify_publish,
    cleanup_step, collect_action, not_started, progress_rank, recovery_action, replay_action,
    step_transition, supported_state, terminal_fence, time_band, withdraw_action,
};
use crate::{Rng, VectorSink, encode_opt_u8, encode_u8, encode_u64};
use serde_json::{Value, json};

const IO: [IoOutcome; 5] = [
    IoOutcome::Durable,
    IoOutcome::NotCreated,
    IoOutcome::VisibleUncertain,
    IoOutcome::AlreadyExists,
    IoOutcome::FailedUnknown,
];
const ARBITERS: [Arbiter; 5] = [
    Arbiter::Missing,
    Arbiter::Void,
    Arbiter::Claim,
    Arbiter::Corrupt,
    Arbiter::Unreadable,
];
const BINDINGS: [ClaimBinding; 3] = [
    ClaimBinding::Matching,
    ClaimBinding::Foreign,
    ClaimBinding::Unknown,
];
const WAITERS: [Waiter; 3] = [Waiter::Alive, Waiter::Dead, Waiter::Unknown];
const RESPONSES: [ResponseObs; 6] = [
    ResponseObs::Missing,
    ResponseObs::BoundOnTime,
    ResponseObs::BoundLate,
    ResponseObs::Malformed,
    ResponseObs::Unbound,
    ResponseObs::Unreadable,
];
const TERMINALS: [Terminal; 6] = [
    Terminal::None,
    Terminal::Done,
    Terminal::Late,
    Terminal::Void,
    Terminal::Abandoned,
    Terminal::Corrupt,
];
const POLICIES: [TimeoutPolicy; 2] = [TimeoutPolicy::Free, TimeoutPolicy::Hold];
const PHASES: [CleanupPhase; 6] = [
    CleanupPhase::Live,
    CleanupPhase::TombstoneDurable,
    CleanupPhase::LiveEntriesRemoved,
    CleanupPhase::DependenciesRemoved,
    CleanupPhase::DependenciesSynced,
    CleanupPhase::TombstoneRemoved,
];
const CLEANUP: [CleanupOutcome; 5] = [
    CleanupOutcome::Unlinked,
    CleanupOutcome::AlreadyAbsent,
    CleanupOutcome::Synced,
    CleanupOutcome::Failed,
    CleanupOutcome::Uncertain,
];
const LIVE: Observation = Observation {
    publication: Publication::VisibleDurable,
    arbiter: Arbiter::Missing,
    binding: ClaimBinding::Matching,
    waiter: Waiter::Alive,
    response: ResponseObs::Missing,
    terminal: Terminal::None,
    replay: ReplayRelation::Identical,
    time: TimeBand::Claimable,
    policy: TimeoutPolicy::Free,
    root_matches: true,
    request_matches: true,
    index_readable: true,
};
const FRESH: ProtocolState = ProtocolState {
    obs: Observation {
        publication: Publication::Absent,
        ..LIVE
    },
    phase: CleanupPhase::Live,
    ever_claimed: false,
    ever_visible: false,
};

#[derive(Default)]
pub(crate) struct Coverage {
    publish: [usize; 3],
    claim: [usize; 8],
    withdraw: [usize; 3],
    collect: [usize; 4],
    replay: [usize; 5],
    recover: [usize; 8],
    cleanup: [usize; 6],
    meta: [usize; 10],
}

impl Coverage {
    fn branches(&self) -> [&[usize]; 8] {
        [
            &self.publish,
            &self.claim,
            &self.withdraw,
            &self.collect,
            &self.replay,
            &self.recover,
            &self.cleanup,
            &self.meta,
        ]
    }

    pub(crate) fn assert_complete(&self) {
        for counts in self.branches() {
            assert!(!counts.contains(&0), "missing spool branch: {counts:?}");
        }
    }

    pub(crate) fn total(&self) -> usize {
        self.branches().into_iter().flatten().sum()
    }
}

fn encode_obs_at(o: Observation, time: Value) -> Value {
    json!([
        encode_u8(o.publication as u8),
        encode_u8(o.arbiter as u8),
        encode_u8(o.binding as u8),
        encode_u8(o.waiter as u8),
        encode_u8(o.response as u8),
        encode_u8(o.terminal as u8),
        encode_u8(o.replay as u8),
        time,
        encode_u8(o.policy as u8),
        o.root_matches,
        o.request_matches,
        o.index_readable
    ])
}

fn encode_obs(o: Observation) -> Value {
    encode_obs_at(o, encode_u8(o.time as u8))
}

fn encode_state(s: ProtocolState) -> Value {
    json!([
        encode_obs(s.obs),
        encode_u8(s.phase as u8),
        s.ever_claimed,
        s.ever_visible
    ])
}

struct Cases<'a> {
    sink: &'a mut VectorSink,
    cov: &'a mut Coverage,
    seq: usize,
}

impl Cases<'_> {
    fn push(&mut self, op: &str, args: Value, expected: Value) {
        let id = format!("{op}.{}", self.seq);
        self.seq += 1;
        let req = serde_json::to_string(&(1, &id, op, args)).unwrap();
        self.sink.push(id, req, expected);
    }

    fn claim(&mut self, mut o: Observation, deadline: [u64; 5]) {
        let [now, cutoff, expires, minimum, remaining] = deadline;
        o.time = time_band(now, cutoff, expires, minimum, remaining);
        let action = claim_action(o);
        let branch = match action {
            ClaimAction::TooLate if o.time == TimeBand::Expired => 7,
            _ => action as usize,
        };
        self.cov.claim[branch] += 1;
        self.push(
            "SP.claim",
            json!([encode_obs_at(o, json!(deadline.map(encode_u64)))]),
            json!([encode_u8(o.time as u8), encode_u8(action as u8)]),
        );
    }

    fn withdraw(&mut self, o: Observation, outcome: IoOutcome) {
        let action = withdraw_action(o, outcome);
        self.cov.withdraw[action as usize] += 1;
        self.push(
            "SP.withdraw",
            json!([encode_obs(o), encode_u8(outcome as u8)]),
            encode_u8(action as u8),
        );
    }

    fn collect(&mut self, o: Observation) {
        let action = collect_action(o);
        self.cov.collect[action as usize] += 1;
        self.push(
            "SP.collect",
            json!([encode_obs(o)]),
            encode_u8(action as u8),
        );
    }

    fn replay(&mut self, o: Observation) {
        let action = replay_action(o);
        self.cov.replay[action as usize] += 1;
        self.push("SP.replay", json!([encode_obs(o)]), encode_u8(action as u8));
    }

    fn recover(&mut self, o: Observation, confirmed: bool) {
        let action = recovery_action(o, confirmed);
        let held = o.time == TimeBand::Expired && o.policy == TimeoutPolicy::Hold;
        let branch = match action {
            RecoveryAction::AbandonExpired if confirmed => 6,
            RecoveryAction::Retain if held => 7,
            _ => action as usize,
        };
        self.cov.recover[branch] += 1;
        self.push(
            "SP.recover",
            json!([encode_obs(o), confirmed]),
            encode_u8(action as u8),
        );
    }

    fn step(&mut self, state: ProtocolState, event: Event) -> ProtocolState {
        let (code, input) = match event {
            Event::Publish(io, occupied, capacity) => (
                0,
                json!([
                    encode_u8(0),
                    encode_u8(io as u8),
                    encode_u8(occupied),
                    encode_u8(capacity)
                ]),
            ),
            Event::Claim(io) => (1, json!([encode_u8(1), encode_u8(io as u8)])),
            Event::Withdraw(io) => (2, json!([encode_u8(2), encode_u8(io as u8)])),
            Event::Respond => (3, json!([encode_u8(3)])),
            Event::Collect => (4, json!([encode_u8(4)])),
            Event::Crash => (5, json!([encode_u8(5)])),
            Event::Timeout => (6, json!([encode_u8(6)])),
            Event::Recover(confirmed) => (7, json!([encode_u8(7), confirmed])),
            Event::Cleanup(outcome) => (8, json!([encode_u8(8), encode_u8(outcome as u8)])),
        };
        let next = step_transition(state, event);
        let supported = supported_state(next);
        if supported_state(state) {
            assert!(supported, "{state:?} {event:?} -> {next:?}");
            self.cov.meta[code] += 1;
        } else {
            assert_eq!(next, state);
            self.cov.meta[9] += 1;
        }
        self.push(
            "SP.meta",
            json!([encode_state(state), input]),
            json!([
                encode_state(next),
                supported,
                not_started(next),
                terminal_fence(next.obs),
                encode_u8(progress_rank(next.phase))
            ]),
        );
        next
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut cases = Cases { sink, cov, seq: 0 };
    for outcome in IO {
        let action = classify_publish(outcome);
        cases.cov.publish[action as usize] += 1;
        cases.push(
            "SP.publish",
            json!([encode_u8(outcome as u8)]),
            encode_u8(action as u8),
        );
    }
    for arbiter in ARBITERS {
        for response in RESPONSES {
            let obs = Observation {
                arbiter,
                response,
                ..LIVE
            };
            for outcome in IO {
                cases.withdraw(obs, outcome);
            }
            for binding in BINDINGS {
                for waiter in WAITERS {
                    let o = Observation {
                        binding,
                        waiter,
                        ..obs
                    };
                    cases.collect(o);
                    for now in [9, 10, 11] {
                        cases.claim(o, [now, 10, 11, 1, 2]);
                    }
                }
                for time in [
                    TimeBand::Claimable,
                    TimeBand::PastClaimCutoff,
                    TimeBand::Expired,
                ] {
                    for policy in POLICIES {
                        for confirmed in [false, true] {
                            cases.recover(
                                Observation {
                                    waiter: Waiter::Dead,
                                    binding,
                                    time,
                                    policy,
                                    ..obs
                                },
                                confirmed,
                            );
                        }
                    }
                }
            }
            for terminal in TERMINALS {
                for replay in [
                    ReplayRelation::Identical,
                    ReplayRelation::Different,
                    ReplayRelation::Unknown,
                ] {
                    cases.replay(Observation {
                        terminal,
                        replay,
                        ..obs
                    });
                }
            }
        }
    }
    for publication in [
        Publication::Absent,
        Publication::IndexOnly,
        Publication::VisibleUncertain,
        Publication::VisibleDurable,
        Publication::Retired,
    ] {
        for terminal in TERMINALS {
            for mask in 0..8 {
                let o = Observation {
                    publication,
                    terminal,
                    root_matches: mask & 1 != 0,
                    request_matches: mask & 2 != 0,
                    index_readable: mask & 4 != 0,
                    ..LIVE
                };
                cases.claim(o, [0, 1, 2, 1, 2]);
                cases.withdraw(o, IoOutcome::Durable);
                let claimed = Observation {
                    arbiter: Arbiter::Claim,
                    ..o
                };
                cases.replay(claimed);
                cases.collect(Observation {
                    response: ResponseObs::BoundOnTime,
                    ..claimed
                });
                cases.recover(
                    Observation {
                        waiter: Waiter::Dead,
                        time: TimeBand::Expired,
                        ..claimed
                    },
                    true,
                );
            }
        }
    }
    for waiter in WAITERS {
        for binding in BINDINGS {
            let o = Observation {
                waiter,
                binding,
                arbiter: Arbiter::Claim,
                time: TimeBand::Expired,
                ..LIVE
            };
            cases.recover(o, false);
            cases.recover(o, true);
            cases.replay(o);
            cases.replay(Observation {
                response: ResponseObs::BoundOnTime,
                ..o
            });
        }
    }
    for now in [0, 100, u64::MAX - 3] {
        for cutoff in [now.saturating_sub(1), now, now + 1] {
            for expires in [now.saturating_sub(1), now, now + 1, now + 2, now + 3] {
                for remaining in [0, 1, 2, 3, u64::MAX] {
                    cases.claim(LIVE, [now, cutoff, expires, 2, remaining]);
                }
            }
        }
    }
    for minimum in [0, 1, u64::MAX - 1, u64::MAX] {
        for now in [0, 1, u64::MAX - 1, u64::MAX] {
            cases.claim(LIVE, [now, u64::MAX, u64::MAX, minimum, u64::MAX]);
        }
    }
    for phase in PHASES {
        for outcome in CLEANUP {
            let (branch, code, next) = match cleanup_step(phase, outcome) {
                CleanupAction::Advance(next) => (next as usize, 0, Some(next as u8)),
                CleanupAction::RetrySamePhase => (0, 1, None),
                CleanupAction::StopUncertain => (1, 2, None),
            };
            cases.cov.cleanup[branch] += 1;
            cases.push(
                "SP.cleanup",
                json!([encode_u8(phase as u8), encode_u8(outcome as u8)]),
                json!([encode_u8(code), encode_opt_u8(next)]),
            );
        }
    }
    push_traces(&mut cases, rng);
}

fn push_traces(cases: &mut Cases<'_>, rng: &mut Rng) {
    use Event::*;
    use IoOutcome::Durable;

    let publish = Publish(Durable, 0, 1);
    for outcome in IO {
        for (occupied, capacity) in [(0, 0), (0, 1), (254, 255), (255, 254), (255, 255)] {
            cases.step(FRESH, Publish(outcome, occupied, capacity));
        }
    }
    for phase in PHASES {
        for ever_visible in [false, true] {
            for ever_claimed in [false, true] {
                cases.step(
                    ProtocolState {
                        phase,
                        ever_visible,
                        ever_claimed,
                        ..FRESH
                    },
                    publish,
                );
            }
        }
    }
    for mask in 0..7 {
        let mut state = FRESH;
        state.obs.root_matches = mask & 1 != 0;
        state.obs.request_matches = mask & 2 != 0;
        state.obs.index_readable = mask & 4 != 0;
        cases.step(state, publish);
    }
    let pending = cases.step(FRESH, publish);
    for outcome in IO {
        let claimed = cases.step(pending, Claim(outcome));
        cases.step(claimed, Withdraw(Durable));
        let withdrawn = cases.step(pending, Withdraw(outcome));
        cases.step(withdrawn, Claim(Durable));
    }
    for policy in POLICIES {
        for events in [
            &[Withdraw(Durable)][..],
            &[Claim(Durable), Respond, Collect],
            &[Claim(Durable), Timeout, Respond, Collect],
            &[Claim(Durable), Respond, Crash, Recover(false)],
            &[
                Claim(Durable),
                Crash,
                Timeout,
                Recover(false),
                Recover(true),
            ],
            &[Crash, Recover(false)],
        ] {
            let mut state = pending;
            state.obs.policy = policy;
            for &event in events {
                state = cases.step(state, event);
            }
            for outcome in [
                CleanupOutcome::Unlinked,
                CleanupOutcome::AlreadyAbsent,
                CleanupOutcome::Synced,
                CleanupOutcome::Unlinked,
            ] {
                state = cases.step(state, Cleanup(CleanupOutcome::Failed));
                state = cases.step(state, Cleanup(CleanupOutcome::Uncertain));
                state = cases.step(state, Cleanup(outcome));
            }
            cases.step(state, publish);
        }
    }
    for _ in 0..128 {
        let mut state = FRESH;
        state.obs.policy = POLICIES[usize::from(rng.next_bool())];
        state = cases.step(state, publish);
        let attempt = if rng.next_bool() {
            Durable
        } else {
            IoOutcome::NotCreated
        };
        state = cases.step(state, Claim(attempt));
        for _ in 0..12 {
            let event = match rng.next_u64() % 9 {
                0 => Publish(random_io(rng), rng.next_u64() as u8, rng.next_u64() as u8),
                1 => Claim(random_io(rng)),
                2 => Withdraw(random_io(rng)),
                3 => Respond,
                4 => Collect,
                5 => Crash,
                6 => Timeout,
                7 => Recover(rng.next_bool()),
                _ => Cleanup(CLEANUP[(rng.next_u64() % CLEANUP.len() as u64) as usize]),
            };
            state = cases.step(state, event);
        }
    }
}

fn random_io(rng: &mut Rng) -> IoOutcome {
    IO[(rng.next_u64() % IO.len() as u64) as usize]
}
