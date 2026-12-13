use crate::decision::origin_routing::{
    AttemptBudget, AttemptOutcome, BeginRoute, Disposition, RequestKind, StepGuard, StickyState,
    begin_route, claim_stale_socket_retry, complete_route, decide_step, fence_ack_drain,
    fence_allows, fence_capture, fence_note_restriction, fence_revoke_authority,
    release_cancelled_probe, take_next_origin, valid_budget_bounds,
};
use crate::{Rng, VectorSink, encode_u8, encode_u64};
use serde_json::{Value, json};

#[derive(Default)]
pub(crate) struct Coverage {
    decide_complete: usize,
    decide_retry_stale: usize,
    decide_advance: usize,
    decide_stop: usize,
    budget_next_some: usize,
    budget_next_none: usize,
    budget_stale_some: usize,
    budget_stale_none: usize,
    fence_true: usize,
    fence_false: usize,
    fence_ops: usize,
    begin_probe: usize,
    begin_non_probe: usize,
    complete_cases: usize,
    release_cases: usize,
}

impl Coverage {
    pub(crate) fn assert_complete(&self) {
        assert!(self.decide_complete > 0);
        assert!(self.decide_retry_stale > 0);
        assert!(self.decide_advance > 0);
        assert!(self.decide_stop > 0);
        assert!(self.budget_next_some > 0);
        assert!(self.budget_next_none > 0);
        assert!(self.budget_stale_some > 0);
        assert!(self.budget_stale_none > 0);
        assert!(self.fence_true > 0);
        assert!(self.fence_false > 0);
        assert!(self.fence_ops > 0);
        assert!(self.begin_probe > 0);
        assert!(self.begin_non_probe > 0);
        assert!(self.complete_cases > 0);
        assert!(self.release_cases > 0);
    }

    pub(crate) fn total(&self) -> usize {
        self.decide_complete
            + self.decide_retry_stale
            + self.decide_advance
            + self.decide_stop
            + self.budget_next_some
            + self.budget_next_none
            + self.budget_stale_some
            + self.budget_stale_none
            + self.fence_true
            + self.fence_false
            + self.fence_ops
            + self.begin_probe
            + self.begin_non_probe
            + self.complete_cases
            + self.release_cases
    }
}

fn enc_kind(k: RequestKind) -> Value {
    let ord = match k {
        RequestKind::ReadGet => 0,
        RequestKind::ReadNonGet => 1,
        RequestKind::Effect => 2,
    };
    json!([ord])
}

fn enc_outcome(o: AttemptOutcome) -> Value {
    let ord = match o {
        AttemptOutcome::PreConnectFailure => 0,
        AttemptOutcome::ReadConnectOrHeaderTimeout => 1,
        AttemptOutcome::StalePooledSocket => 2,
        AttemptOutcome::EdgeOutageHttp => 3,
        AttemptOutcome::RestrictionOrTerminalHttp => 4,
        AttemptOutcome::PostSendOrBodyFailure => 5,
        AttemptOutcome::Success => 6,
    };
    json!([ord])
}

fn enc_disposition(d: Disposition) -> Value {
    let ord = match d {
        Disposition::Complete => 0,
        Disposition::RetryStaleSocket => 1,
        Disposition::AdvanceOrigin => 2,
        Disposition::Stop => 3,
    };
    json!([ord])
}

fn enc_guard(g: StepGuard) -> Value {
    json!([
        g.fence_allows_secondary,
        g.deadline_remaining,
        g.effect_cutoff_valid
    ])
}

fn enc_budget(b: AttemptBudget) -> Value {
    json!([
        encode_u8(b.origin_count),
        encode_u8(b.max_attempts),
        encode_u8(b.visited_origins),
        encode_u8(b.attempts_used),
        b.stale_retry_used
    ])
}

fn enc_opt_budget(opt: Option<AttemptBudget>) -> Value {
    match opt {
        None => json!([]),
        Some(b) => json!([enc_budget(b)]),
    }
}

fn enc_sticky(s: StickyState) -> Value {
    json!([
        encode_u8(s.origin_count),
        encode_u8(s.preferred),
        s.sticky_active,
        s.sticky_expired,
        s.probe_in_flight,
        encode_u64(s.generation)
    ])
}

fn enc_begin(r: BeginRoute) -> Value {
    json!([
        enc_sticky(r.state),
        encode_u8(r.start_origin),
        r.claimed_probe
    ])
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let kinds = [
        RequestKind::ReadGet,
        RequestKind::ReadNonGet,
        RequestKind::Effect,
    ];
    let outcomes = [
        AttemptOutcome::PreConnectFailure,
        AttemptOutcome::ReadConnectOrHeaderTimeout,
        AttemptOutcome::StalePooledSocket,
        AttemptOutcome::EdgeOutageHttp,
        AttemptOutcome::RestrictionOrTerminalHttp,
        AttemptOutcome::PostSendOrBodyFailure,
        AttemptOutcome::Success,
    ];

    // 1. Exhaustive decide_step matrix across all kinds, outcomes, guards, and representative budgets.
    let budgets = [
        AttemptBudget {
            origin_count: 1,
            max_attempts: 2,
            visited_origins: 1,
            attempts_used: 1,
            stale_retry_used: false,
        },
        AttemptBudget {
            origin_count: 2,
            max_attempts: 3,
            visited_origins: 1,
            attempts_used: 1,
            stale_retry_used: false,
        },
        AttemptBudget {
            origin_count: 2,
            max_attempts: 2,
            visited_origins: 1,
            attempts_used: 1,
            stale_retry_used: false,
        },
        AttemptBudget {
            origin_count: 2,
            max_attempts: 3,
            visited_origins: 2,
            attempts_used: 3,
            stale_retry_used: true,
        },
        AttemptBudget {
            origin_count: 4,
            max_attempts: 5,
            visited_origins: 2,
            attempts_used: 2,
            stale_retry_used: false,
        },
    ];
    let mut idx = 0usize;
    for &k in &kinds {
        for &o in &outcomes {
            for f in [false, true] {
                for dl in [false, true] {
                    for cut in [false, true] {
                        for &b in &budgets {
                            let g = StepGuard {
                                fence_allows_secondary: f,
                                deadline_remaining: dl,
                                effect_cutoff_valid: cut,
                            };
                            let res = decide_step(k, o, g, b);
                            match res {
                                Disposition::Complete => cov.decide_complete += 1,
                                Disposition::RetryStaleSocket => cov.decide_retry_stale += 1,
                                Disposition::AdvanceOrigin => cov.decide_advance += 1,
                                Disposition::Stop => cov.decide_stop += 1,
                            }
                            let id = format!("OR.decide.{idx}");
                            let req = json!([
                                1,
                                id,
                                "OR.decide",
                                [enc_kind(k), enc_outcome(o), enc_guard(g), enc_budget(b)]
                            ])
                            .to_string();
                            sink.push(id, req, enc_disposition(res));
                            idx += 1;
                        }
                    }
                }
            }
        }
    }

    // 2. Exhaustive valid budget transitions (take_next_origin & claim_stale_socket_retry).
    let mut b_idx = 0usize;
    for origin_count in 1u8..=4 {
        for max_attempts in origin_count..=5 {
            if !valid_budget_bounds(origin_count, max_attempts) {
                continue;
            }
            for visited in 0..=origin_count {
                for used in visited..=max_attempts {
                    for stale in [false, true] {
                        let b = AttemptBudget {
                            origin_count,
                            max_attempts,
                            visited_origins: visited,
                            attempts_used: used,
                            stale_retry_used: stale,
                        };
                        let next = take_next_origin(b);
                        if next.is_some() {
                            cov.budget_next_some += 1;
                        } else {
                            cov.budget_next_none += 1;
                        }
                        let id_n = format!("OR.budget_next.{b_idx}");
                        let req_n = json!([1, id_n, "OR.budget_next", [enc_budget(b)]]).to_string();
                        sink.push(id_n, req_n, enc_opt_budget(next));

                        let st = claim_stale_socket_retry(b);
                        if st.is_some() {
                            cov.budget_stale_some += 1;
                        } else {
                            cov.budget_stale_none += 1;
                        }
                        let id_s = format!("OR.budget_stale.{b_idx}");
                        let req_s =
                            json!([1, id_s, "OR.budget_stale", [enc_budget(b)]]).to_string();
                        sink.push(id_s, req_s, enc_opt_budget(st));
                        b_idx += 1;
                    }
                }
            }
        }
    }

    // 3. Fence vectors (including u64::MAX - 1, u64::MAX, capture-while-pending, and revoke).
    let boundary_gens = [0u64, 1, 2, u64::MAX - 2, u64::MAX - 1, u64::MAX];
    let boundary_pends = [0u64, 1, u64::MAX - 1, u64::MAX];
    let mut f_idx = 0usize;
    for &cur in &boundary_gens {
        for &pend in &boundary_pends {
            let (cap_g, cap_e) = fence_capture(cur, pend);
            cov.fence_ops += 1;
            let id_cap = format!("OR.fence_capture.{f_idx}");
            let req_cap = json!([
                1,
                id_cap,
                "OR.fence_capture",
                [encode_u64(cur), encode_u64(pend)]
            ])
            .to_string();
            sink.push(id_cap, req_cap, json!([encode_u64(cap_g), cap_e]));

            let allows_cap = fence_allows(cap_g, cap_e, cur, pend);
            if allows_cap {
                cov.fence_true += 1;
            } else {
                cov.fence_false += 1;
            }
            let id_a0 = format!("OR.fence.{f_idx}.cap");
            let req_a0 = json!([
                1,
                id_a0,
                "OR.fence_allows",
                [encode_u64(cap_g), cap_e, encode_u64(cur), encode_u64(pend)]
            ])
            .to_string();
            sink.push(id_a0, req_a0, json!(allows_cap));

            let (g1, p1) = fence_note_restriction(cur, pend);
            cov.fence_ops += 1;
            let id_n = format!("OR.fence_note.{f_idx}");
            let req_n = json!([
                1,
                id_n,
                "OR.fence_note",
                [encode_u64(cur), encode_u64(pend)]
            ])
            .to_string();
            sink.push(id_n, req_n, json!([encode_u64(g1), encode_u64(p1)]));

            let (g2, p2) = fence_ack_drain(g1, p1);
            cov.fence_ops += 1;
            let id_ack = format!("OR.fence_ack.{f_idx}");
            let req_ack =
                json!([1, id_ack, "OR.fence_ack", [encode_u64(g1), encode_u64(p1)]]).to_string();
            sink.push(id_ack, req_ack, json!([encode_u64(g2), encode_u64(p2)]));

            // Capture while pending > 0 must remain false even after ack drain.
            let (during_g, during_e) = fence_capture(g1, p1);
            let allows_after_drain = fence_allows(during_g, during_e, g2, p2);
            if allows_after_drain {
                cov.fence_true += 1;
            } else {
                cov.fence_false += 1;
            }
            let id_d = format!("OR.fence.{f_idx}.drain");
            let req_d = json!([
                1,
                id_d,
                "OR.fence_allows",
                [
                    encode_u64(during_g),
                    during_e,
                    encode_u64(g2),
                    encode_u64(p2)
                ]
            ])
            .to_string();
            sink.push(id_d, req_d, json!(allows_after_drain));

            let (rg, rp) = fence_revoke_authority(cur, pend);
            cov.fence_ops += 1;
            let id_r = format!("OR.fence_revoke.{f_idx}");
            let req_r = json!([
                1,
                id_r,
                "OR.fence_revoke",
                [encode_u64(cur), encode_u64(pend)]
            ])
            .to_string();
            sink.push(id_r, req_r, json!([encode_u64(rg), encode_u64(rp)]));

            let allows_revoked = fence_allows(cap_g, cap_e, rg, rp);
            if allows_revoked {
                cov.fence_true += 1;
            } else {
                cov.fence_false += 1;
            }
            let id_rv = format!("OR.fence.{f_idx}.revoked");
            let req_rv = json!([
                1,
                id_rv,
                "OR.fence_allows",
                [encode_u64(cap_g), cap_e, encode_u64(rg), encode_u64(rp)]
            ])
            .to_string();
            sink.push(id_rv, req_rv, json!(allows_revoked));
            f_idx += 1;
        }
    }
    for _ in 0..48usize {
        let cur = rng.next_u64() % 10;
        let tok = if f_idx.is_multiple_of(2) {
            cur
        } else {
            rng.next_u64() % 10
        };
        let elig = !f_idx.is_multiple_of(5);
        let pend = if f_idx.is_multiple_of(3) {
            0
        } else {
            (rng.next_u64() % 4) + 1
        };
        let res = fence_allows(tok, elig, cur, pend);
        if res {
            cov.fence_true += 1;
        } else {
            cov.fence_false += 1;
        }
        let id = format!("OR.fence.{f_idx}");
        let req = json!([
            1,
            id,
            "OR.fence_allows",
            [encode_u64(tok), elig, encode_u64(cur), encode_u64(pend)]
        ])
        .to_string();
        sink.push(id, req, json!(res));
        f_idx += 1;
    }

    // 4. Sticky & single-flight probe transitions (including u64::MAX - 1 and u64::MAX saturation).
    for s_idx in 0..256usize {
        let origin_count = ((rng.next_u64() % 4) + 1) as u8;
        let preferred = (rng.next_u64() % u64::from(origin_count)) as u8;
        let generation = match s_idx {
            0..=7 => u64::MAX - 1,
            8..=15 => u64::MAX,
            _ => rng.next_u64() % 8,
        };
        let s = StickyState {
            origin_count,
            preferred,
            sticky_active: rng.next_bool(),
            sticky_expired: rng.next_bool(),
            probe_in_flight: rng.next_bool(),
            generation,
        };
        let allow_probe = rng.next_bool();
        let begun = begin_route(s, allow_probe);
        if begun.claimed_probe {
            cov.begin_probe += 1;
        } else {
            cov.begin_non_probe += 1;
        }
        let id_b = format!("OR.begin.{s_idx}");
        let req_b = json!([1, id_b, "OR.begin", [enc_sticky(s), allow_probe]]).to_string();
        sink.push(id_b, req_b, enc_begin(begun));

        let start_gen = if rng.next_bool() {
            s.generation
        } else {
            s.generation.saturating_sub(1)
        };
        let was_probe = rng.next_bool();
        let chosen = (rng.next_u64() % u64::from(origin_count + 1)) as u8;
        let failed_over = rng.next_bool();
        let sticky_enabled = rng.next_bool();
        let completed =
            complete_route(s, start_gen, was_probe, chosen, failed_over, sticky_enabled);
        cov.complete_cases += 1;
        let id_c = format!("OR.complete.{s_idx}");
        let req_c = json!([
            1,
            id_c,
            "OR.complete",
            [
                enc_sticky(s),
                encode_u64(start_gen),
                was_probe,
                encode_u8(chosen),
                failed_over,
                sticky_enabled
            ]
        ])
        .to_string();
        sink.push(id_c, req_c, enc_sticky(completed));

        let released = release_cancelled_probe(begun.state, start_gen);
        cov.release_cases += 1;
        let id_r = format!("OR.release.{s_idx}");
        let req_r = json!([
            1,
            id_r,
            "OR.release",
            [enc_sticky(begun.state), encode_u64(start_gen)]
        ])
        .to_string();
        sink.push(id_r, req_r, enc_sticky(released));
    }
}
