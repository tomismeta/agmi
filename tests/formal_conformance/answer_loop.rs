use crate::decision::answer_loop::{
    Allowance, Directive as ADirective, Exec as AExec, Exposure as AExposure, Order as AOrder,
    Pick as APick, Progress as AProgress, Reason as AReason, Ruling as ARuling, Stage as AStage,
    Stop as AStop, Verdict as AVerdict, approve, charged as a_charged, clamp as a_clamp, debit,
    eligible as a_eligible, next_directive as a_next_directive, remaining as a_remaining,
    resolve_verdict as a_resolve_verdict,
};
use crate::{Rng, VectorSink, encode_opt_u64, encode_u8, encode_u64};
use serde_json::{Value, json};

fn a_stage_ord(s: AStage) -> usize {
    match s {
        AStage::Pitch => 0,
        AStage::Sharpen => 1,
        AStage::Select => 2,
    }
}

fn a_exec_ord(e: AExec) -> usize {
    match e {
        AExec::Reserved => 0,
        AExec::NotStarted => 1,
        AExec::Completed => 2,
        AExec::Unknown => 3,
    }
}

fn a_order_ord(o: AOrder) -> usize {
    match o {
        AOrder::IncumbentFirst => 0,
        AOrder::ChallengerFirst => 1,
    }
}

fn a_pick_ord(p: APick) -> usize {
    match p {
        APick::A => 0,
        APick::B => 1,
        APick::Tie => 2,
    }
}

fn a_reason_ord(r: AReason) -> usize {
    match r {
        AReason::StrongerMechanism => 0,
        AReason::BetterConstraintFit => 1,
        AReason::HigherOriginality => 2,
        AReason::ClearerPrecision => 3,
        AReason::TieEquivalent => 4,
        AReason::ChallengerRegression => 5,
        AReason::InsufficientEvidence => 6,
    }
}

fn a_stop_ord(s: AStop) -> usize {
    match s {
        AStop::PlanCompleted => 0,
        AStop::BudgetHeadroomExhausted => 1,
        AStop::DeadlineReachedWithIncumbent => 2,
        AStop::IncumbentKeptAfterSlotUnknown => 3,
        AStop::PrelaunchStoppedSelect => 4,
        AStop::PrelaunchStoppedAdditionalPitches => 5,
        AStop::PrelaunchStoppedSharpen => 6,
        AStop::NoValidCandidate => 7,
        AStop::AbortedBudget => 8,
        AStop::AbortedDeadline => 9,
        AStop::AbortedUnknown => 10,
        AStop::AbortedPrelaunch => 11,
    }
}

fn encode_a_verdict(v: AVerdict) -> Value {
    json!([
        [a_order_ord(v.order)],
        [a_pick_ord(v.pick)],
        [a_reason_ord(v.reason)],
        encode_u8(v.grade_a),
        encode_u8(v.grade_b),
        v.rules_a,
        v.rules_b,
        v.strict
    ])
}

fn encode_a_ruling(r: ARuling) -> Value {
    match r {
        ARuling::Promote(reason) => json!([0, [a_reason_ord(reason)]]),
        ARuling::Disqualify => json!([1]),
        ARuling::Keep(reason) => json!([2, [a_reason_ord(reason)]]),
        ARuling::Tie => json!([3]),
        ARuling::Contradictory => json!([4]),
        ARuling::Rules => json!([5]),
        ARuling::NoImprovement => json!([6]),
        ARuling::Lower => json!([7]),
    }
}

fn encode_a_exposure(x: AExposure) -> Value {
    json!([
        encode_u64(x.run_cap),
        encode_u64(x.work_cap),
        encode_u64(x.run_used),
        encode_u64(x.work_used)
    ])
}

fn encode_a_progress(p: &AProgress) -> Value {
    json!([
        p.reserved,
        p.unknown,
        p.expired,
        p.incumbent,
        p.challenger,
        p.select_not_started,
        p.pitch_not_started,
        p.sharpen_not_started,
        encode_u8(p.pitches),
        encode_u8(p.pitch_limit),
        encode_u8(p.sharpens),
        encode_u8(p.sharpen_limit),
        encode_a_exposure(p.exposure)
    ])
}

fn encode_a_directive(d: ADirective) -> Value {
    match d {
        ADirective::Wait => json!([0]),
        ADirective::Run(st) => json!([1, [a_stage_ord(st)]]),
        ADirective::Commit(stop) => json!([2, [a_stop_ord(stop)]]),
        ADirective::Close(stop) => json!([3, [a_stop_ord(stop)]]),
    }
}

fn swap_a_verdict(v: AVerdict) -> AVerdict {
    AVerdict {
        order: match v.order {
            AOrder::IncumbentFirst => AOrder::ChallengerFirst,
            AOrder::ChallengerFirst => AOrder::IncumbentFirst,
        },
        pick: match v.pick {
            APick::A => APick::B,
            APick::B => APick::A,
            APick::Tie => APick::Tie,
        },
        reason: v.reason,
        grade_a: v.grade_b,
        grade_b: v.grade_a,
        rules_a: v.rules_b,
        rules_b: v.rules_a,
        strict: v.strict,
    }
}

fn encode_allowance(a: Allowance) -> Value {
    json!([encode_u64(a.approved), encode_u64(a.spent)])
}

fn encode_option_allowance(opt: Option<Allowance>) -> Value {
    match opt {
        None => json!([]),
        Some(a) => json!([encode_allowance(a)]),
    }
}

#[derive(Default)]
pub(crate) struct Coverage {
    approve_ok_no_cmp: usize,
    approve_ok_cmp: usize,
    approve_err_spent_gt_approved: usize,
    approve_err_planned_overflow: usize,
    approve_err_exceeds_remaining: usize,
    debit_some: usize,
    debit_none_eq: usize,
    debit_none_gt: usize,
    a_verdict_rulings: [usize; 8],
    a_eligible_counts: [usize; 2],
    a_charged_counts: [usize; 2],
    a_remaining_zero: usize,
    a_remaining_run_min: usize,
    a_remaining_work_min: usize,
    a_remaining_tie_pos: usize,
    a_dir_wait: usize,
    a_dir_run: [usize; 3],
    a_dir_commit: [usize; 12],
    a_dir_close: [usize; 12],
    a_clamp_none: usize,
    a_clamp_some: usize,
    a_remaining_wide: usize,
    a_directive_wide: usize,
    a_clamp_wide: usize,
}

impl Coverage {
    fn record_approve(&mut self, a: Allowance, loop_max: u64, comparison: bool, res: bool) {
        if res {
            if comparison {
                self.approve_ok_cmp += 1;
            } else {
                self.approve_ok_no_cmp += 1;
            }
        } else if loop_max.checked_add(u64::from(comparison)).is_none() {
            self.approve_err_planned_overflow += 1;
        } else if a.approved.checked_sub(a.spent).is_none() {
            self.approve_err_spent_gt_approved += 1;
        } else {
            self.approve_err_exceeds_remaining += 1;
        }
    }

    fn record_debit(&mut self, a: Allowance, res: Option<Allowance>) {
        if res.is_some() {
            self.debit_some += 1;
        } else if a.spent == a.approved {
            self.debit_none_eq += 1;
        } else {
            self.debit_none_gt += 1;
        }
    }

    fn record_a_verdict(&mut self, r: ARuling) {
        let idx = match r {
            ARuling::Promote(_) => 0,
            ARuling::Disqualify => 1,
            ARuling::Keep(_) => 2,
            ARuling::Tie => 3,
            ARuling::Contradictory => 4,
            ARuling::Rules => 5,
            ARuling::NoImprovement => 6,
            ARuling::Lower => 7,
        };
        self.a_verdict_rulings[idx] += 1;
    }

    fn record_a_eligible(&mut self, res: bool) {
        self.a_eligible_counts[usize::from(res)] += 1;
    }

    fn record_a_charged(&mut self, res: bool) {
        self.a_charged_counts[usize::from(res)] += 1;
    }

    fn record_a_remaining(&mut self, x: AExposure, res: u64) {
        let rr = x.run_cap.saturating_sub(x.run_used);
        let wr = x.work_cap.saturating_sub(x.work_used);
        if res == 0 {
            self.a_remaining_zero += 1;
        } else if rr < wr {
            self.a_remaining_run_min += 1;
        } else if wr < rr {
            self.a_remaining_work_min += 1;
        } else {
            self.a_remaining_tie_pos += 1;
        }
    }

    fn record_a_directive(&mut self, d: ADirective) {
        match d {
            ADirective::Wait => self.a_dir_wait += 1,
            ADirective::Run(st) => self.a_dir_run[a_stage_ord(st)] += 1,
            ADirective::Commit(stop) => self.a_dir_commit[a_stop_ord(stop)] += 1,
            ADirective::Close(stop) => self.a_dir_close[a_stop_ord(stop)] += 1,
        }
    }

    fn record_a_clamp(&mut self, res: Option<u64>) {
        if res.is_some() {
            self.a_clamp_some += 1;
        } else {
            self.a_clamp_none += 1;
        }
    }

    pub(crate) fn assert_complete(&self) {
        assert!(self.approve_ok_no_cmp > 0);
        assert!(self.approve_ok_cmp > 0);
        assert!(self.approve_err_spent_gt_approved > 0);
        assert!(self.approve_err_planned_overflow > 0);
        assert!(self.approve_err_exceeds_remaining > 0);
        assert!(self.debit_some > 0);
        assert!(self.debit_none_eq > 0);
        assert!(self.debit_none_gt > 0);

        for (i, &cnt) in self.a_verdict_rulings.iter().enumerate() {
            assert!(cnt > 0, "A.resolve_verdict missing ruling ordinal {i}");
        }
        assert!(self.a_eligible_counts[0] > 0 && self.a_eligible_counts[1] > 0);
        assert!(self.a_charged_counts[0] > 0 && self.a_charged_counts[1] > 0);
        assert!(self.a_remaining_zero > 0);
        assert!(self.a_remaining_run_min > 0);
        assert!(self.a_remaining_work_min > 0);
        assert!(self.a_remaining_tie_pos > 0);
        assert!(self.a_dir_wait > 0);
        for (i, &cnt) in self.a_dir_run.iter().enumerate() {
            assert!(cnt > 0, "A.next_directive missing Run stage ordinal {i}");
        }
        for stop in [
            AStop::PlanCompleted,
            AStop::BudgetHeadroomExhausted,
            AStop::DeadlineReachedWithIncumbent,
            AStop::IncumbentKeptAfterSlotUnknown,
            AStop::PrelaunchStoppedSelect,
            AStop::PrelaunchStoppedAdditionalPitches,
            AStop::PrelaunchStoppedSharpen,
        ] {
            assert!(
                self.a_dir_commit[a_stop_ord(stop)] > 0,
                "A.next_directive missing Commit({stop:?})"
            );
        }
        for stop in [
            AStop::NoValidCandidate,
            AStop::AbortedBudget,
            AStop::AbortedDeadline,
            AStop::AbortedUnknown,
            AStop::AbortedPrelaunch,
        ] {
            assert!(
                self.a_dir_close[a_stop_ord(stop)] > 0,
                "A.next_directive missing Close({stop:?})"
            );
        }
        assert!(self.a_clamp_none > 0 && self.a_clamp_some > 0);
        assert!(self.a_remaining_wide >= 4096);
        assert!(self.a_directive_wide >= 4096);
        assert!(self.a_clamp_wide >= 4096);
    }

    pub(crate) fn total(&self) -> usize {
        let a_verdict_sum: usize = self.a_verdict_rulings.iter().sum();
        let a_dir_sum: usize = self.a_dir_wait
            + self.a_dir_run.iter().sum::<usize>()
            + self.a_dir_commit.iter().sum::<usize>()
            + self.a_dir_close.iter().sum::<usize>();
        self.approve_ok_no_cmp
            + self.approve_ok_cmp
            + self.approve_err_spent_gt_approved
            + self.approve_err_planned_overflow
            + self.approve_err_exceeds_remaining
            + self.debit_some
            + self.debit_none_eq
            + self.debit_none_gt
            + a_verdict_sum
            + self.a_eligible_counts[0]
            + self.a_eligible_counts[1]
            + self.a_charged_counts[0]
            + self.a_charged_counts[1]
            + self.a_remaining_zero
            + self.a_remaining_run_min
            + self.a_remaining_work_min
            + self.a_remaining_tie_pos
            + a_dir_sum
            + self.a_clamp_none
            + self.a_clamp_some
    }
}

pub(crate) fn push_allowance_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let boundaries: [u64; 14] = [
        0,
        1,
        2,
        3,
        6,
        8,
        32,
        33,
        63,
        64,
        65,
        300,
        u64::MAX - 1,
        u64::MAX,
    ];

    let mut seq = 0usize;
    for &approved in &boundaries {
        for &spent in &boundaries {
            let a = Allowance { approved, spent };
            for &loop_max in &[0u64, 1, 2, 3, 32, 33, u64::MAX - 1, u64::MAX] {
                for comparison in [false, true] {
                    seq += 1;
                    let id = format!("a.approve.b.{seq}");
                    let res = approve(a, loop_max, comparison);
                    cov.record_approve(a, loop_max, comparison, res);
                    let req = json!([
                        1,
                        id,
                        "A.approve",
                        [encode_allowance(a), encode_u64(loop_max), comparison]
                    ])
                    .to_string();
                    sink.push(id, req, json!(res));
                }
            }
            seq += 1;
            let id = format!("a.debit.b.{seq}");
            let res = debit(a);
            cov.record_debit(a, res);
            let req = json!([1, id, "A.debit", [encode_allowance(a)]]).to_string();
            sink.push(id, req, encode_option_allowance(res));
        }
    }

    for i in 0..4096usize {
        let approved = match i % 4 {
            0 => rng.next_u64() % 64,
            1 => rng.next_u64(),
            2 => u64::MAX - (rng.next_u64() % 64),
            _ => rng.next_u64() % 1024,
        };
        let spent = match i % 5 {
            0 => approved.saturating_sub(rng.next_u64() % 8),
            1 => approved.saturating_add(rng.next_u64() % 8),
            2 => rng.next_u64() % 64,
            3 => rng.next_u64(),
            _ => 0,
        };
        let loop_max = match i % 4 {
            0 => rng.next_u64() % 40,
            1 => approved.saturating_sub(spent),
            2 => u64::MAX - (rng.next_u64() % 4),
            _ => rng.next_u64(),
        };
        let comparison = rng.next_bool();
        let a = Allowance { approved, spent };

        let id = format!("a.approve.r.{i}");
        let res = approve(a, loop_max, comparison);
        cov.record_approve(a, loop_max, comparison, res);
        let req = json!([
            1,
            id,
            "A.approve",
            [encode_allowance(a), encode_u64(loop_max), comparison]
        ])
        .to_string();
        sink.push(id, req, json!(res));

        let did = format!("a.debit.r.{i}");
        let dres = debit(a);
        cov.record_debit(a, dres);
        let dreq = json!([1, did, "A.debit", [encode_allowance(a)]]).to_string();
        sink.push(did, dreq, encode_option_allowance(dres));
    }
}

pub(crate) fn push_loop_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let all_a_orders = [AOrder::IncumbentFirst, AOrder::ChallengerFirst];
    let all_a_picks = [APick::A, APick::B, APick::Tie];
    let all_a_reasons = [
        AReason::StrongerMechanism,
        AReason::BetterConstraintFit,
        AReason::HigherOriginality,
        AReason::ClearerPrecision,
        AReason::TieEquivalent,
        AReason::ChallengerRegression,
        AReason::InsufficientEvidence,
    ];
    let mut av_seq = 0usize;
    for order in all_a_orders {
        for pick in all_a_picks {
            for reason in all_a_reasons {
                for grade_a in 0u8..=3 {
                    for grade_b in 0u8..=3 {
                        for rules_a in [false, true] {
                            for rules_b in [false, true] {
                                for strict in [false, true] {
                                    let v = AVerdict {
                                        order,
                                        pick,
                                        reason,
                                        grade_a,
                                        grade_b,
                                        rules_a,
                                        rules_b,
                                        strict,
                                    };
                                    let res = a_resolve_verdict(v);
                                    assert_eq!(res, a_resolve_verdict(swap_a_verdict(v)));
                                    av_seq += 1;
                                    let id = format!("a.verdict.e.{av_seq}");
                                    cov.record_a_verdict(res);
                                    let req =
                                        json!([1, id, "A.resolve_verdict", [encode_a_verdict(v)]])
                                            .to_string();
                                    sink.push(id, req, encode_a_ruling(res));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for (idx, (ga, gb)) in [(0u8, 255u8), (255, 0), (255, 255), (4, 4), (2, 255)]
        .into_iter()
        .enumerate()
    {
        for strict in [false, true] {
            let v = AVerdict {
                order: AOrder::IncumbentFirst,
                pick: APick::B,
                reason: AReason::StrongerMechanism,
                grade_a: ga,
                grade_b: gb,
                rules_a: true,
                rules_b: true,
                strict,
            };
            let sw = swap_a_verdict(v);
            for (tag, cand) in [("f", v), ("s", sw)] {
                let res = a_resolve_verdict(cand);
                let id = format!("a.verdict.b.{idx}.{strict}.{tag}");
                cov.record_a_verdict(res);
                let req = json!([1, id, "A.resolve_verdict", [encode_a_verdict(cand)]]).to_string();
                sink.push(id, req, encode_a_ruling(res));
            }
        }
    }

    let mut ae_seq = 0usize;
    for valid in [false, true] {
        for slot_veto in [false, true] {
            for digest_veto in [false, true] {
                ae_seq += 1;
                let id = format!("a.eligible.{ae_seq}");
                let res = a_eligible(valid, slot_veto, digest_veto);
                cov.record_a_eligible(res);
                let req = json!([1, id, "A.eligible", [valid, slot_veto, digest_veto]]).to_string();
                sink.push(id, req, json!(res));
            }
        }
    }

    let mut ac_seq = 0usize;
    for exec in [
        AExec::Reserved,
        AExec::NotStarted,
        AExec::Completed,
        AExec::Unknown,
    ] {
        for launched in [false, true] {
            ac_seq += 1;
            let id = format!("a.charged.{ac_seq}");
            let res = a_charged(exec, launched);
            cov.record_a_charged(res);
            let req = json!([1, id, "A.charged", [[a_exec_ord(exec)], launched]]).to_string();
            sink.push(id, req, json!(res));
        }
    }

    let wide_u64 = |rng: &mut Rng| -> u64 {
        match rng.next_u64() % 7 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => u64::MAX - 1,
            4 => u64::MAX,
            5 => rng.next_u64() % 64,
            _ => rng.next_u64(),
        }
    };

    let rem_vals = [0u64, 1, 2, 32, u64::MAX - 1, u64::MAX];
    let mut ar_seq = 0usize;
    for &rc in &rem_vals {
        for &ru in &[0u64, 1, rc.saturating_sub(1), rc, rc.saturating_add(1)] {
            for &wc in &[0u64, 1, 2, u64::MAX] {
                for &wu in &[0u64, 1, wc] {
                    let x = AExposure {
                        run_cap: rc,
                        work_cap: wc,
                        run_used: ru,
                        work_used: wu,
                    };
                    ar_seq += 1;
                    let id = format!("a.remaining.{ar_seq}");
                    let res = a_remaining(x);
                    cov.record_a_remaining(x, res);
                    let req = json!([1, id, "A.remaining", [encode_a_exposure(x)]]).to_string();
                    sink.push(id, req, encode_u64(res));
                }
            }
        }
    }
    for i in 0..4096usize {
        let rc = wide_u64(rng);
        let ru = match rng.next_u64() % 4 {
            0 => rc.saturating_sub(rng.next_u64() % 4),
            1 => rc.saturating_add(rng.next_u64() % 4),
            _ => wide_u64(rng),
        };
        let wc = wide_u64(rng);
        let wu = match rng.next_u64() % 4 {
            0 => wc.saturating_sub(rng.next_u64() % 4),
            1 => wc.saturating_add(rng.next_u64() % 4),
            _ => wide_u64(rng),
        };
        let x = AExposure {
            run_cap: rc,
            work_cap: wc,
            run_used: ru,
            work_used: wu,
        };
        let id = format!("a.remaining.r.{i}");
        let res = a_remaining(x);
        cov.record_a_remaining(x, res);
        cov.a_remaining_wide += 1;
        let req = json!([1, id, "A.remaining", [encode_a_exposure(x)]]).to_string();
        sink.push(id, req, encode_u64(res));
    }

    let mut ad_seq = 0usize;
    let base_progress = |rem: u64| AProgress {
        reserved: false,
        unknown: false,
        expired: false,
        incumbent: false,
        challenger: false,
        select_not_started: false,
        pitch_not_started: false,
        sharpen_not_started: false,
        pitches: 0,
        pitch_limit: 2,
        sharpens: 0,
        sharpen_limit: 2,
        exposure: AExposure {
            run_cap: rem,
            work_cap: rem,
            run_used: 0,
            work_used: 0,
        },
    };
    let mut dir_cases: Vec<AProgress> = Vec::new();
    for reserved in [false, true] {
        for unknown in [false, true] {
            for expired in [false, true] {
                for incumbent in [false, true] {
                    for challenger in [false, true] {
                        for select_not_started in [false, true] {
                            for rem in [0u64, 1, 2] {
                                let mut p = base_progress(rem);
                                p.reserved = reserved;
                                p.unknown = unknown;
                                p.expired = expired;
                                p.incumbent = incumbent;
                                p.challenger = challenger;
                                p.select_not_started = select_not_started;
                                dir_cases.push(p);
                            }
                        }
                    }
                }
            }
        }
    }
    for incumbent in [false, true] {
        for pitch_not_started in [false, true] {
            for sharpen_not_started in [false, true] {
                for (pitches, pitch_limit) in [(0u8, 0u8), (0, 2), (1, 2), (2, 2), (255, 255)] {
                    for (sharpens, sharpen_limit) in [(0u8, 0u8), (0, 2), (1, 2), (2, 2)] {
                        for rem in [0u64, 1, 2, 10] {
                            let mut p = base_progress(rem);
                            p.incumbent = incumbent;
                            p.pitch_not_started = pitch_not_started;
                            p.sharpen_not_started = sharpen_not_started;
                            p.pitches = pitches;
                            p.pitch_limit = pitch_limit;
                            p.sharpens = sharpens;
                            p.sharpen_limit = sharpen_limit;
                            dir_cases.push(p);
                        }
                    }
                }
            }
        }
    }
    for p in dir_cases {
        ad_seq += 1;
        let id = format!("a.directive.{ad_seq}");
        let res = a_next_directive(&p);
        cov.record_a_directive(res);
        let req = json!([1, id, "A.next_directive", [encode_a_progress(&p)]]).to_string();
        sink.push(id, req, encode_a_directive(res));
    }
    for i in 0..4096usize {
        let rc = wide_u64(rng);
        let ru = if rng.next_bool() {
            rc.saturating_sub(rng.next_u64() % 4)
        } else {
            wide_u64(rng)
        };
        let wc = wide_u64(rng);
        let wu = if rng.next_bool() {
            wc.saturating_sub(rng.next_u64() % 4)
        } else {
            wide_u64(rng)
        };
        let p = AProgress {
            reserved: (rng.next_u64() & 7) == 0,
            unknown: (rng.next_u64() & 7) == 0,
            expired: (rng.next_u64() & 7) == 0,
            incumbent: rng.next_bool(),
            challenger: rng.next_bool(),
            select_not_started: (rng.next_u64() & 7) == 0,
            pitch_not_started: (rng.next_u64() & 7) == 0,
            sharpen_not_started: (rng.next_u64() & 7) == 0,
            pitches: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            pitch_limit: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            sharpens: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            sharpen_limit: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            exposure: AExposure {
                run_cap: rc,
                work_cap: wc,
                run_used: ru,
                work_used: wu,
            },
        };
        let id = format!("a.directive.r.{i}");
        let res = a_next_directive(&p);
        cov.record_a_directive(res);
        cov.a_directive_wide += 1;
        let req = json!([1, id, "A.next_directive", [encode_a_progress(&p)]]).to_string();
        sink.push(id, req, encode_a_directive(res));
    }

    let clamp_vals = [0u64, 1, 2, 1_000, u64::MAX - 1, u64::MAX];
    let mut acl_seq = 0usize;
    for &s in &clamp_vals {
        for &w in &clamp_vals {
            for &m in &clamp_vals {
                acl_seq += 1;
                let id = format!("a.clamp.{acl_seq}");
                let res = a_clamp(s, w, m);
                cov.record_a_clamp(res);
                let req = json!([
                    1,
                    id,
                    "A.clamp",
                    [encode_u64(s), encode_u64(w), encode_u64(m)]
                ])
                .to_string();
                sink.push(id, req, encode_opt_u64(res));
            }
        }
    }
    for i in 0..4096usize {
        let s = wide_u64(rng);
        let w = if (rng.next_u64() & 7) == 0 {
            s
        } else {
            wide_u64(rng)
        };
        let m = if (rng.next_u64() & 7) == 0 {
            w
        } else {
            wide_u64(rng)
        };
        let id = format!("a.clamp.r.{i}");
        let res = a_clamp(s, w, m);
        cov.record_a_clamp(res);
        cov.a_clamp_wide += 1;
        let req = json!([
            1,
            id,
            "A.clamp",
            [encode_u64(s), encode_u64(w), encode_u64(m)]
        ])
        .to_string();
        sink.push(id, req, encode_opt_u64(res));
    }
}
