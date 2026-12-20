use crate::decision::pacing::{
    BaseCadence, DurableDeadlineInput, ExtensionCapInput, ReadPurpose, base_cadence,
    clamp_durable_deadline, discovery_failure_base, optional_extension_cap,
};
use crate::{Rng, VectorSink, encode_i64, encode_opt_u64, encode_u8, encode_u32, encode_u64};
use serde_json::{Value, json};

#[derive(Default)]
pub(crate) struct Coverage {
    base_ordinary_zero_win: usize,
    base_ordinary_pos_win: usize,
    base_ordinary_clipped_stagger: usize,
    base_targeted_in_bounds: usize,
    base_targeted_clipped_stagger: usize,
    failure_targeted: usize,
    failure_ordinary_configured: usize,
    failure_ordinary_raised: usize,
    failure_ordinary_tiny_age: usize,
    clamp_failure_backoff: usize,
    clamp_failure_server: usize,
    clamp_healthy_none: usize,
    clamp_healthy_clamped: usize,
    clamp_healthy_unclamped: usize,
    clamp_healthy_server_wins: usize,
    clamp_healthy_backoff_wins: usize,
    ext_ineligible_zero: usize,
    ext_zero_cap: usize,
    ext_full_hard_cap: usize,
    ext_headroom_clamped: usize,
    ext_participation_clamped: usize,
}

impl Coverage {
    pub(crate) fn assert_complete(&self) {
        assert!(self.base_ordinary_zero_win > 0);
        assert!(self.base_ordinary_pos_win > 0);
        assert!(self.base_ordinary_clipped_stagger > 0);
        assert!(self.base_targeted_in_bounds > 0);
        assert!(self.base_targeted_clipped_stagger > 0);
        assert!(self.failure_targeted > 0);
        assert!(self.failure_ordinary_configured > 0);
        assert!(self.failure_ordinary_raised > 0);
        assert!(self.failure_ordinary_tiny_age > 0);
        assert!(self.clamp_failure_backoff > 0);
        assert!(self.clamp_failure_server > 0);
        assert!(self.clamp_healthy_none > 0);
        assert!(self.clamp_healthy_clamped > 0);
        assert!(self.clamp_healthy_unclamped > 0);
        assert!(self.clamp_healthy_server_wins > 0);
        assert!(self.clamp_healthy_backoff_wins > 0);
        assert!(self.ext_ineligible_zero > 0);
        assert!(self.ext_zero_cap > 0);
        assert!(self.ext_full_hard_cap > 0);
        assert!(self.ext_headroom_clamped > 0);
        assert!(self.ext_participation_clamped > 0);
    }

    pub(crate) fn total(&self) -> usize {
        self.base_ordinary_zero_win
            + self.base_ordinary_pos_win
            + self.base_ordinary_clipped_stagger
            + self.base_targeted_in_bounds
            + self.base_targeted_clipped_stagger
            + self.failure_targeted
            + self.failure_ordinary_configured
            + self.failure_ordinary_raised
            + self.failure_ordinary_tiny_age
            + self.clamp_failure_backoff
            + self.clamp_failure_server
            + self.clamp_healthy_none
            + self.clamp_healthy_clamped
            + self.clamp_healthy_unclamped
            + self.clamp_healthy_server_wins
            + self.clamp_healthy_backoff_wins
            + self.ext_ineligible_zero
            + self.ext_zero_cap
            + self.ext_full_hard_cap
            + self.ext_headroom_clamped
            + self.ext_participation_clamped
    }
}

fn enc_base(res: BaseCadence) -> Value {
    json!([
        encode_u64(res.delay),
        encode_u64(res.max_delay),
        encode_u64(res.spread_window)
    ])
}

fn enc_opt_i64(opt: Option<i64>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_i64(v)]),
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut seq = 0usize;
    let mut push_base =
        |poll: u64, max_age: u64, jitter: u64, purpose: ReadPurpose, raw_stagger: u64| {
            let res = base_cadence(poll, max_age, jitter, purpose, raw_stagger);
            match purpose {
                ReadPurpose::Ordinary => {
                    if res.spread_window == 0 {
                        cov.base_ordinary_zero_win += 1;
                    } else if raw_stagger > res.spread_window {
                        cov.base_ordinary_clipped_stagger += 1;
                    } else {
                        cov.base_ordinary_pos_win += 1;
                    }
                }
                ReadPurpose::Targeted => {
                    if raw_stagger > jitter {
                        cov.base_targeted_clipped_stagger += 1;
                    } else {
                        cov.base_targeted_in_bounds += 1;
                    }
                }
            }
            let p_ord = match purpose {
                ReadPurpose::Ordinary => 0u8,
                ReadPurpose::Targeted => 1u8,
            };
            let id = format!("P.base.{seq}");
            seq += 1;
            let req = json!([
                1,
                id,
                "P.base_cadence",
                [
                    encode_u64(poll),
                    encode_u64(max_age),
                    encode_u64(jitter),
                    encode_u8(p_ord),
                    encode_u64(raw_stagger)
                ]
            ])
            .to_string();
            sink.push(id, req, enc_base(res));
        };

    // Deterministic edge & real-world vectors (including default 120/120/30, tiny ages, overflow edges)
    let edge_vals: [u64; 10] = [0, 1, 2, 3, 10, 30, 60, 120, 300, u64::MAX];
    for &poll in &[0u64, 1, 30, 120, 300, u64::MAX] {
        for &max_age in &[0u64, 1, 2, 3, 10, 120, 300, u64::MAX] {
            for &jitter in &[0u64, 1, 30, 90, u64::MAX] {
                for purpose in [ReadPurpose::Ordinary, ReadPurpose::Targeted] {
                    for &raw_stagger in &[0u64, 1, 15, 30, 95, u64::MAX] {
                        push_base(poll, max_age, jitter, purpose, raw_stagger);
                    }
                }
            }
        }
    }
    for _ in 0..400 {
        let poll = if rng.next_bool() {
            edge_vals[(rng.next_u64() as usize) % edge_vals.len()]
        } else {
            rng.next_u64() % 1000
        };
        let max_age = if rng.next_bool() {
            edge_vals[(rng.next_u64() as usize) % edge_vals.len()]
        } else {
            rng.next_u64() % 1000
        };
        let jitter = if rng.next_bool() {
            edge_vals[(rng.next_u64() as usize) % edge_vals.len()]
        } else {
            rng.next_u64() % 200
        };
        let purpose = if rng.next_bool() {
            ReadPurpose::Ordinary
        } else {
            ReadPurpose::Targeted
        };
        let raw_stagger = if rng.next_bool() {
            rng.next_u64()
        } else {
            rng.next_u64() % 200
        };
        push_base(poll, max_age, jitter, purpose, raw_stagger);
    }

    let mut push_clamp = |input: DurableDeadlineInput| {
        let out = clamp_durable_deadline(input);
        if input.backoff_failures > 0 {
            if input.server_not_before > input.backoff_next_at {
                cov.clamp_failure_server += 1;
            } else {
                cov.clamp_failure_backoff += 1;
            }
        } else if let Some(at) = input.last_success_at {
            let ceiling = crate::decision::pacing::sat_i64(input.max_ceiling_seconds);
            let bound = at.saturating_add(ceiling).saturating_add(1);
            let clamped = input.persisted_next_at.min(bound);
            if input.server_not_before > clamped.max(input.backoff_next_at) {
                cov.clamp_healthy_server_wins += 1;
            } else if input.backoff_next_at > clamped {
                cov.clamp_healthy_backoff_wins += 1;
            } else if bound < input.persisted_next_at {
                cov.clamp_healthy_clamped += 1;
            } else {
                cov.clamp_healthy_unclamped += 1;
            }
        } else {
            cov.clamp_healthy_none += 1;
        }
        let id = format!("P.clamp.{seq}");
        seq += 1;
        let req = json!([
            1,
            id,
            "P.clamp_deadline",
            [
                encode_i64(input.persisted_next_at),
                enc_opt_i64(input.last_success_at),
                encode_u32(input.backoff_failures),
                encode_i64(input.backoff_next_at),
                encode_i64(input.server_not_before),
                encode_u64(input.max_ceiling_seconds)
            ]
        ])
        .to_string();
        sink.push(id, req, encode_i64(out));
    };

    let ts_vals: [i64; 7] = [
        i64::MIN,
        i64::MIN + 5,
        -100,
        0,
        1_000,
        i64::MAX - 5,
        i64::MAX,
    ];
    let ceil_vals: [u64; 5] = [0, 60, 90, i64::MAX as u64, u64::MAX];
    for &persisted in &[0i64, 1_050, 1_200, i64::MIN, i64::MAX] {
        for &last_success in &[None, Some(i64::MIN), Some(1_000), Some(i64::MAX - 5)] {
            for &failures in &[0u32, 1, u32::MAX] {
                for &backoff in &[i64::MIN, 0, 1_080, 1_300, i64::MAX] {
                    for &server in &[i64::MIN, 0, 1_150, 1_400, i64::MAX] {
                        for &ceiling in &[0u64, 90, u64::MAX] {
                            push_clamp(DurableDeadlineInput {
                                persisted_next_at: persisted,
                                last_success_at: last_success,
                                backoff_failures: failures,
                                backoff_next_at: backoff,
                                server_not_before: server,
                                max_ceiling_seconds: ceiling,
                            });
                        }
                    }
                }
            }
        }
    }
    for _ in 0..400 {
        let pick_ts = |r: &mut Rng| {
            if r.next_bool() {
                ts_vals[(r.next_u64() as usize) % ts_vals.len()]
            } else {
                (r.next_u64() % 10_000) as i64
            }
        };
        let persisted = pick_ts(rng);
        let last_success = if rng.next_bool() {
            Some(pick_ts(rng))
        } else {
            None
        };
        let failures = if rng.next_bool() {
            0
        } else {
            (rng.next_u64() as u32).max(1)
        };
        let backoff = pick_ts(rng);
        let server = pick_ts(rng);
        let ceiling = if rng.next_bool() {
            ceil_vals[(rng.next_u64() as usize) % ceil_vals.len()]
        } else {
            rng.next_u64() % 500
        };
        push_clamp(DurableDeadlineInput {
            persisted_next_at: persisted,
            last_success_at: last_success,
            backoff_failures: failures,
            backoff_next_at: backoff,
            server_not_before: server,
            max_ceiling_seconds: ceiling,
        });
    }

    let mut push_ext = |input: ExtensionCapInput| {
        let out = optional_extension_cap(input);
        if !input.eligible {
            cov.ext_ineligible_zero += 1;
        } else if input.configured_cap == 0 {
            cov.ext_zero_cap += 1;
        } else if out == crate::decision::pacing::MAX_IDLE_EXTENSION_SECONDS {
            cov.ext_full_hard_cap += 1;
        } else if input.participation_remaining.is_some()
            && out
                == input
                    .participation_remaining
                    .unwrap()
                    .saturating_sub(1)
                    .saturating_sub(input.base_delay)
        {
            cov.ext_participation_clamped += 1;
        } else {
            cov.ext_headroom_clamped += 1;
        }
        let id = format!("P.ext.{seq}");
        seq += 1;
        let req = json!([
            1,
            id,
            "P.extension_cap",
            [
                encode_u64(input.poll),
                encode_u64(input.max_age),
                encode_u64(input.jitter),
                encode_u64(input.configured_cap),
                encode_u64(input.base_delay),
                encode_u64(input.cycle_floor_cap),
                encode_opt_u64(input.participation_remaining),
                input.eligible
            ]
        ])
        .to_string();
        sink.push(id, req, encode_u64(out));
    };

    for &poll in &[0u64, 60, 120, u64::MAX] {
        for &max_age in &[0u64, 10, 30, 120, 300, u64::MAX] {
            for &configured_cap in &[0u64, 5, 15, 30] {
                for &base_delay in &[0u64, 60, 90, 110] {
                    for &participation in &[None, Some(66u64), Some(200u64)] {
                        for eligible in [false, true] {
                            push_ext(ExtensionCapInput {
                                poll,
                                max_age,
                                jitter: 30,
                                configured_cap,
                                base_delay,
                                cycle_floor_cap: 271,
                                participation_remaining: participation,
                                eligible,
                            });
                        }
                    }
                }
            }
        }
    }
    for _ in 0..300 {
        let poll = rng.next_u64() % 400;
        let max_age = rng.next_u64() % 400;
        let jitter = rng.next_u64() % 100;
        let configured_cap = rng.next_u64() % 25;
        let base_delay = rng.next_u64() % 150;
        let cycle_floor_cap = rng.next_u64() % 400;
        let participation = if rng.next_bool() {
            Some(rng.next_u64() % 200)
        } else {
            None
        };
        let eligible = rng.next_bool();
        push_ext(ExtensionCapInput {
            poll,
            max_age,
            jitter,
            configured_cap,
            base_delay,
            cycle_floor_cap,
            participation_remaining: participation,
            eligible,
        });
    }

    let mut push_failure = |configured: u64, poll: u64, max_age: u64, ordinary: bool| {
        let out = discovery_failure_base(configured, poll, max_age, ordinary);
        if !ordinary {
            cov.failure_targeted += 1;
        } else if max_age <= 1 && poll > 0 {
            cov.failure_ordinary_tiny_age += 1;
        } else if out > configured {
            cov.failure_ordinary_raised += 1;
        } else {
            cov.failure_ordinary_configured += 1;
        }
        let id = format!("P.failure.{seq}");
        seq += 1;
        let req = json!([
            1,
            id,
            "P.failure_base",
            [
                encode_u64(configured),
                encode_u64(poll),
                encode_u64(max_age),
                ordinary
            ]
        ])
        .to_string();
        sink.push(id, req, encode_u64(out));
        out
    };
    for (configured, poll, max_age, ordinary, expected) in [
        (30, 120, 120, true, 60),
        (30, 120, 120, false, 30),
        (180, 120, 120, true, 180),
        (60, 120, 120, true, 60),
        (0, 1, 1, true, 1),
        (0, 1, 0, true, 1),
        (0, 0, 1, true, 0),
        (1, 0, 0, true, 1),
        (0, 0, 120, true, 0),
        (0, 1, 1, false, 0),
        (0, 30, 121, true, 30),
        (0, 120, 121, true, 60),
        (0, u64::MAX, u64::MAX, true, u64::MAX / 2),
        (u64::MAX, u64::MAX, u64::MAX, true, u64::MAX),
    ] {
        assert_eq!(push_failure(configured, poll, max_age, ordinary), expected);
    }
    for _ in 0..256 {
        push_failure(
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_bool(),
        );
    }
}
