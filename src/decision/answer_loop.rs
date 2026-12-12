#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Pitch,
    Sharpen,
    Select,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exec {
    Reserved,
    NotStarted,
    Completed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Order {
    IncumbentFirst,
    ChallengerFirst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    A,
    B,
    Tie,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    StrongerMechanism,
    BetterConstraintFit,
    HigherOriginality,
    ClearerPrecision,
    TieEquivalent,
    ChallengerRegression,
    InsufficientEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub order: Order,
    pub pick: Pick,
    pub reason: Reason,
    pub grade_a: u8,
    pub grade_b: u8,
    pub rules_a: bool,
    pub rules_b: bool,
    pub strict: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ruling {
    Promote(Reason),
    Disqualify,
    Keep(Reason),
    Tie,
    Contradictory,
    Rules,
    NoImprovement,
    Lower,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exposure {
    pub run_cap: u64,
    pub work_cap: u64,
    pub run_used: u64,
    pub work_used: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    pub reserved: bool,
    pub unknown: bool,
    pub expired: bool,
    pub incumbent: bool,
    pub challenger: bool,
    pub select_not_started: bool,
    pub pitch_not_started: bool,
    pub sharpen_not_started: bool,
    pub pitches: u8,
    pub pitch_limit: u8,
    pub sharpens: u8,
    pub sharpen_limit: u8,
    pub exposure: Exposure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    PlanCompleted,
    BudgetHeadroomExhausted,
    DeadlineReachedWithIncumbent,
    IncumbentKeptAfterSlotUnknown,
    PrelaunchStoppedSelect,
    PrelaunchStoppedAdditionalPitches,
    PrelaunchStoppedSharpen,
    NoValidCandidate,
    AbortedBudget,
    AbortedDeadline,
    AbortedUnknown,
    AbortedPrelaunch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Directive {
    Wait,
    Run(Stage),
    Commit(Stop),
    Close(Stop),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Allowance {
    pub approved: u64,
    pub spent: u64,
}

pub(crate) fn resolve_verdict(v: Verdict) -> Ruling {
    let reason_is_tie = matches!(
        v.reason,
        Reason::TieEquivalent | Reason::InsufficientEvidence
    );
    let (incumbent_grade, challenger_grade, incumbent_rules, challenger_rules) = match v.order {
        Order::IncumbentFirst => (v.grade_a, v.grade_b, v.rules_a, v.rules_b),
        Order::ChallengerFirst => (v.grade_b, v.grade_a, v.rules_b, v.rules_a),
    };
    let picks_challenger = matches!(
        (v.order, v.pick),
        (Order::IncumbentFirst, Pick::B) | (Order::ChallengerFirst, Pick::A)
    );

    if !incumbent_rules {
        if picks_challenger && !reason_is_tie && challenger_rules {
            return Ruling::Promote(v.reason);
        }
        return Ruling::Disqualify;
    }

    if v.pick == Pick::Tie {
        return Ruling::Tie;
    }
    if reason_is_tie {
        return Ruling::Contradictory;
    }
    if !picks_challenger {
        return Ruling::Keep(v.reason);
    }
    if !challenger_rules {
        return Ruling::Rules;
    }
    if v.strict
        && challenger_grade <= incumbent_grade
        && !(incumbent_grade >= 2 && challenger_grade == incumbent_grade)
    {
        return Ruling::NoImprovement;
    }
    if challenger_grade < incumbent_grade {
        return Ruling::Lower;
    }
    Ruling::Promote(v.reason)
}

pub(crate) fn eligible(valid: bool, slot_veto: bool, digest_veto: bool) -> bool {
    valid && !slot_veto && !digest_veto
}

pub(crate) fn charged(exec: Exec, launched: bool) -> bool {
    matches!(exec, Exec::Completed | Exec::Unknown) || (exec == Exec::Reserved && launched)
}

pub(crate) fn remaining(x: Exposure) -> u64 {
    x.run_cap
        .saturating_sub(x.run_used)
        .min(x.work_cap.saturating_sub(x.work_used))
}

pub(crate) fn next_directive(p: &Progress) -> Directive {
    if p.reserved {
        return Directive::Wait;
    }
    let rem = remaining(p.exposure);
    if p.unknown {
        return if p.incumbent {
            Directive::Commit(Stop::IncumbentKeptAfterSlotUnknown)
        } else {
            Directive::Close(Stop::AbortedUnknown)
        };
    }
    if p.expired {
        return if p.incumbent {
            Directive::Commit(Stop::DeadlineReachedWithIncumbent)
        } else {
            Directive::Close(Stop::AbortedDeadline)
        };
    }
    if p.select_not_started {
        return if p.incumbent {
            Directive::Commit(Stop::PrelaunchStoppedSelect)
        } else {
            Directive::Close(Stop::AbortedPrelaunch)
        };
    }
    if p.incumbent && p.challenger {
        return if rem >= 1 {
            Directive::Run(Stage::Select)
        } else {
            Directive::Commit(Stop::BudgetHeadroomExhausted)
        };
    }
    if p.pitches < p.pitch_limit {
        if p.pitch_not_started {
            return if p.incumbent {
                Directive::Commit(Stop::PrelaunchStoppedAdditionalPitches)
            } else {
                Directive::Close(Stop::AbortedPrelaunch)
            };
        }
        if p.incumbent {
            if rem < 2 {
                return Directive::Commit(Stop::BudgetHeadroomExhausted);
            }
        } else if rem < 1 {
            return Directive::Close(Stop::AbortedBudget);
        }
        return Directive::Run(Stage::Pitch);
    }
    if !p.incumbent {
        return Directive::Close(Stop::NoValidCandidate);
    }
    if p.sharpens < p.sharpen_limit {
        if p.sharpen_not_started {
            return Directive::Commit(Stop::PrelaunchStoppedSharpen);
        }
        if rem < 2 {
            return Directive::Commit(Stop::BudgetHeadroomExhausted);
        }
        return Directive::Run(Stage::Sharpen);
    }
    Directive::Commit(Stop::PlanCompleted)
}

pub(crate) fn clamp(slot_ns: u64, wall_ns: u64, mono_ns: u64) -> Option<u64> {
    let m = slot_ns.min(wall_ns).min(mono_ns);
    if m == 0 { None } else { Some(m) }
}

pub(crate) fn approve(a: Allowance, loop_max: u64, comparison: bool) -> bool {
    let Some(planned) = loop_max.checked_add(u64::from(comparison)) else {
        return false;
    };
    let Some(remaining) = a.approved.checked_sub(a.spent) else {
        return false;
    };
    planned <= remaining
}

pub(crate) fn debit(a: Allowance) -> Option<Allowance> {
    if a.spent < a.approved {
        Some(Allowance {
            approved: a.approved,
            spent: a.spent + 1,
        })
    } else {
        None
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Allowance, Directive, Exec, Exposure, Order, Pick, Progress, Reason, Ruling, Stage, Stop,
        Verdict, approve, charged, clamp, debit, eligible, next_directive, remaining,
        resolve_verdict,
    };

    fn any_exec() -> Exec {
        match kani::any::<u8>() & 3 {
            0 => Exec::Reserved,
            1 => Exec::NotStarted,
            2 => Exec::Completed,
            _ => Exec::Unknown,
        }
    }

    fn any_order() -> Order {
        if kani::any() {
            Order::IncumbentFirst
        } else {
            Order::ChallengerFirst
        }
    }

    fn any_pick() -> Pick {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Pick::A,
            1 => Pick::B,
            _ => Pick::Tie,
        }
    }

    fn any_reason() -> Reason {
        let v: u8 = kani::any();
        kani::assume(v < 7);
        match v {
            0 => Reason::StrongerMechanism,
            1 => Reason::BetterConstraintFit,
            2 => Reason::HigherOriginality,
            3 => Reason::ClearerPrecision,
            4 => Reason::TieEquivalent,
            5 => Reason::ChallengerRegression,
            _ => Reason::InsufficientEvidence,
        }
    }

    fn any_verdict() -> Verdict {
        Verdict {
            order: any_order(),
            pick: any_pick(),
            reason: any_reason(),
            grade_a: kani::any(),
            grade_b: kani::any(),
            rules_a: kani::any(),
            rules_b: kani::any(),
            strict: kani::any(),
        }
    }

    fn swap_verdict(v: Verdict) -> Verdict {
        Verdict {
            order: match v.order {
                Order::IncumbentFirst => Order::ChallengerFirst,
                Order::ChallengerFirst => Order::IncumbentFirst,
            },
            pick: match v.pick {
                Pick::A => Pick::B,
                Pick::B => Pick::A,
                Pick::Tie => Pick::Tie,
            },
            reason: v.reason,
            grade_a: v.grade_b,
            grade_b: v.grade_a,
            rules_a: v.rules_b,
            rules_b: v.rules_a,
            strict: v.strict,
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_verdict() {
        let v = any_verdict();
        let r = resolve_verdict(v);
        let reason_is_tie = matches!(
            v.reason,
            Reason::TieEquivalent | Reason::InsufficientEvidence
        );
        let (inc_g, chal_g, inc_r, chal_r) = match v.order {
            Order::IncumbentFirst => (v.grade_a, v.grade_b, v.rules_a, v.rules_b),
            Order::ChallengerFirst => (v.grade_b, v.grade_a, v.rules_b, v.rules_a),
        };
        let picks_chal = matches!(
            (v.order, v.pick),
            (Order::IncumbentFirst, Pick::B) | (Order::ChallengerFirst, Pick::A)
        );

        if !inc_r {
            if picks_chal && !reason_is_tie && chal_r {
                assert_eq!(r, Ruling::Promote(v.reason));
            } else {
                assert_eq!(r, Ruling::Disqualify);
            }
        } else {
            if chal_g < inc_g {
                assert!(!matches!(r, Ruling::Promote(_)));
            }
            if picks_chal && !reason_is_tie && chal_r && chal_g == inc_g && inc_g >= 2 {
                assert_eq!(r, Ruling::Promote(v.reason));
            }
            if v.strict && picks_chal && !reason_is_tie && chal_r && chal_g == inc_g && inc_g < 2 {
                assert_eq!(r, Ruling::NoImprovement);
            }
            if !v.strict && picks_chal && !reason_is_tie && chal_r && chal_g < inc_g {
                assert_eq!(r, Ruling::Lower);
            }
        }

        kani::cover!(matches!(r, Ruling::Promote(_)));
        kani::cover!(r == Ruling::Disqualify);
        kani::cover!(matches!(r, Ruling::Keep(_)));
        kani::cover!(r == Ruling::Tie);
        kani::cover!(r == Ruling::Contradictory);
        kani::cover!(r == Ruling::Rules);
        kani::cover!(r == Ruling::NoImprovement);
        kani::cover!(r == Ruling::Lower);
        kani::cover!(!inc_r && matches!(r, Ruling::Promote(_)) && chal_g < inc_g);
        kani::cover!(
            inc_r && v.strict && chal_g == inc_g && inc_g >= 2 && matches!(r, Ruling::Promote(_))
        );
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_swap() {
        let v = any_verdict();
        let s = swap_verdict(v);
        assert_eq!(resolve_verdict(v), resolve_verdict(s));
        assert_eq!(swap_verdict(s), v);
        kani::cover!(
            v.order == Order::IncumbentFirst && matches!(resolve_verdict(v), Ruling::Promote(_))
        );
        kani::cover!(v.order == Order::ChallengerFirst && resolve_verdict(v) == Ruling::Disqualify);
        kani::cover!(v.pick == Pick::Tie && resolve_verdict(v) == Ruling::Tie);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_eligible() {
        let valid: bool = kani::any();
        let slot_veto: bool = kani::any();
        let digest_veto: bool = kani::any();
        let ok = eligible(valid, slot_veto, digest_veto);
        assert_eq!(ok, valid && !slot_veto && !digest_veto);
        if slot_veto || digest_veto || !valid {
            assert!(!ok);
        }
        kani::cover!(ok);
        kani::cover!(!ok && slot_veto);
        kani::cover!(!ok && digest_veto);
        kani::cover!(!ok && !valid);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_charge() {
        let exec = any_exec();
        let launched: bool = kani::any();
        let c = charged(exec, launched);
        match exec {
            Exec::Completed | Exec::Unknown => {
                assert!(c);
            }
            Exec::NotStarted => {
                assert!(!c);
            }
            Exec::Reserved => {
                assert_eq!(c, launched);
            }
        }
        assert_eq!(charged(Exec::Reserved, true), charged(Exec::Unknown, true));
        assert_eq!(
            charged(Exec::Reserved, true),
            charged(Exec::Completed, true)
        );
        assert_eq!(
            charged(Exec::Reserved, false),
            charged(Exec::NotStarted, false)
        );
        kani::cover!(c && exec == Exec::Reserved);
        kani::cover!(!c && exec == Exec::Reserved);
        kani::cover!(c && exec == Exec::Unknown);
        kani::cover!(!c && exec == Exec::NotStarted);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_directive() {
        let p = Progress {
            reserved: kani::any(),
            unknown: kani::any(),
            expired: kani::any(),
            incumbent: kani::any(),
            challenger: kani::any(),
            select_not_started: kani::any(),
            pitch_not_started: kani::any(),
            sharpen_not_started: kani::any(),
            pitches: kani::any(),
            pitch_limit: kani::any(),
            sharpens: kani::any(),
            sharpen_limit: kani::any(),
            exposure: Exposure {
                run_cap: kani::any(),
                work_cap: kani::any(),
                run_used: kani::any(),
                work_used: kani::any(),
            },
        };
        let rem = remaining(p.exposure);
        let d = next_directive(&p);

        if p.reserved {
            assert_eq!(d, Directive::Wait);
        }
        if rem == 0 || p.unknown || p.expired {
            assert!(!matches!(d, Directive::Run(_)));
        }
        if !p.reserved && p.unknown {
            if p.incumbent {
                assert_eq!(d, Directive::Commit(Stop::IncumbentKeptAfterSlotUnknown));
            } else {
                assert_eq!(d, Directive::Close(Stop::AbortedUnknown));
            }
        }
        match d {
            Directive::Wait => {
                assert!(p.reserved);
            }
            Directive::Run(Stage::Select) => {
                assert!(!p.reserved && !p.unknown && !p.expired && !p.select_not_started);
                assert!(p.incumbent && p.challenger && rem >= 1);
            }
            Directive::Run(Stage::Pitch) => {
                assert!(!p.reserved && !p.unknown && !p.expired && !p.pitch_not_started);
                assert!(p.pitches < p.pitch_limit);
                if p.incumbent {
                    assert!(rem >= 2);
                } else {
                    assert!(rem >= 1);
                }
            }
            Directive::Run(Stage::Sharpen) => {
                assert!(!p.reserved && !p.unknown && !p.expired && !p.sharpen_not_started);
                assert!(p.incumbent && p.sharpens < p.sharpen_limit && rem >= 2);
            }
            Directive::Commit(_) => {
                assert!(!p.reserved && p.incumbent);
            }
            Directive::Close(_) => {
                assert!(!p.reserved && !p.incumbent);
            }
        }

        kani::cover!(d == Directive::Wait);
        kani::cover!(d == Directive::Run(Stage::Pitch));
        kani::cover!(d == Directive::Run(Stage::Sharpen));
        kani::cover!(d == Directive::Run(Stage::Select));
        kani::cover!(d == Directive::Commit(Stop::PlanCompleted));
        kani::cover!(d == Directive::Commit(Stop::BudgetHeadroomExhausted));
        kani::cover!(d == Directive::Commit(Stop::IncumbentKeptAfterSlotUnknown));
        kani::cover!(d == Directive::Close(Stop::NoValidCandidate));
        kani::cover!(d == Directive::Close(Stop::AbortedUnknown));
        kani::cover!(d == Directive::Close(Stop::AbortedDeadline));
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_clamp() {
        let slot_ns: u64 = kani::any();
        let wall_ns: u64 = kani::any();
        let mono_ns: u64 = kani::any();
        let out = clamp(slot_ns, wall_ns, mono_ns);
        match out {
            None => {
                assert!(slot_ns == 0 || wall_ns == 0 || mono_ns == 0);
            }
            Some(m) => {
                assert!(m > 0);
                assert!(m <= slot_ns && m <= wall_ns && m <= mono_ns);
                assert!(m == slot_ns || m == wall_ns || m == mono_ns);
            }
        }
        kani::cover!(out.is_none() && slot_ns == 0);
        kani::cover!(out.is_none() && wall_ns == 0);
        kani::cover!(out.is_none() && mono_ns == 0);
        kani::cover!(out == Some(slot_ns) && slot_ns < wall_ns && slot_ns < mono_ns);
        kani::cover!(out == Some(wall_ns) && wall_ns < slot_ns && wall_ns < mono_ns);
        kani::cover!(out == Some(mono_ns) && mono_ns < slot_ns && mono_ns < wall_ns);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_approve() {
        let a = Allowance {
            approved: kani::any(),
            spent: kani::any(),
        };
        let loop_max: u64 = kani::any();
        let comparison: bool = kani::any();
        let ok = approve(a, loop_max, comparison);
        kani::cover!(ok);
        kani::cover!(!ok);
        if ok {
            assert!(a.spent <= a.approved);
            let planned = loop_max.checked_add(u64::from(comparison));
            assert!(planned.is_some());
            assert!(planned.unwrap() <= a.approved - a.spent);
        }
        if a.spent > a.approved {
            assert!(!ok);
        }
        if comparison && loop_max == u64::MAX {
            assert!(!ok);
        }
        if comparison && ok {
            assert!(approve(a, loop_max, false));
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn a_debit() {
        let a = Allowance {
            approved: kani::any(),
            spent: kani::any(),
        };
        let next = debit(a);
        kani::cover!(next.is_some());
        kani::cover!(next.is_none());
        match next {
            Some(b) => {
                assert!(a.spent < a.approved);
                assert_eq!(b.approved, a.approved);
                assert_eq!(b.spent, a.spent + 1);
                assert!(b.spent <= b.approved);
            }
            None => {
                assert!(a.spent >= a.approved);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(33)]
    fn a_run32() {
        let run_cap: u8 = kani::any();
        kani::assume(run_cap <= 32);
        let work_cap: u64 = kani::any();
        let work_used_init: u64 = kani::any();
        kani::assume(work_used_init <= work_cap);
        let pitch_limit: u8 = kani::any();
        kani::assume(pitch_limit <= 32);
        let sharpen_limit: u8 = kani::any();
        kani::assume(sharpen_limit <= 32);
        let max_steps: u8 = kani::any();
        kani::assume(max_steps <= 32);

        let mut unknown = false;
        let mut expired = false;
        let mut incumbent = false;
        let mut challenger = false;
        let mut select_not_started = false;
        let mut pitch_not_started = false;
        let mut sharpen_not_started = false;
        let work_rem_init = work_cap - work_used_init;
        let mut pitches: u8 = 0;
        let mut sharpens: u8 = 0;
        let mut run_used: u8 = 0;
        let mut completed_paid: u8 = 0;
        let mut saw_unknown_commit = false;
        let mut saw_plan_completed = false;
        let mut saw_not_started = false;
        let mut saw_budget_stop = false;

        let mut step: u8 = 0;
        while step < max_steps {
            let work_used = work_used_init + u64::from(run_used);
            let p = Progress {
                reserved: false,
                unknown,
                expired,
                incumbent,
                challenger,
                select_not_started,
                pitch_not_started,
                sharpen_not_started,
                pitches,
                pitch_limit,
                sharpens,
                sharpen_limit,
                exposure: Exposure {
                    run_cap: u64::from(run_cap),
                    work_cap,
                    run_used: u64::from(run_used),
                    work_used,
                },
            };
            let rem_before = remaining(p.exposure);
            let d = next_directive(&p);
            if unknown || rem_before == 0 {
                assert!(!matches!(d, Directive::Run(_)));
            }
            match d {
                Directive::Wait => {
                    assert!(false);
                }
                Directive::Run(st) => {
                    assert!(!unknown && !expired && rem_before >= 1);
                    let p_reserved = Progress {
                        reserved: true,
                        ..p
                    };
                    assert!(next_directive(&p_reserved) == Directive::Wait);

                    let do_launch: bool = kani::any();
                    if !do_launch {
                        assert!(!charged(Exec::Reserved, false));
                        assert!(!charged(Exec::NotStarted, false));
                        saw_not_started = true;
                        match st {
                            Stage::Select => select_not_started = true,
                            Stage::Pitch => {
                                pitch_not_started = true;
                                pitches += 1;
                            }
                            Stage::Sharpen => {
                                sharpen_not_started = true;
                                sharpens += 1;
                            }
                        }
                    } else {
                        assert!(!charged(Exec::Reserved, false));
                        assert!(charged(Exec::Reserved, true));
                        assert!(u64::from(run_used) < work_rem_init);
                        run_used += 1;
                        assert!(run_used <= run_cap);
                        let next_work_used = work_used_init + u64::from(run_used);
                        assert!(next_work_used <= work_cap);
                        assert!(next_work_used - work_used_init == u64::from(run_used));

                        let goes_unknown: bool = kani::any();
                        if goes_unknown {
                            assert!(charged(Exec::Reserved, true) == charged(Exec::Unknown, true));
                            unknown = true;
                        } else {
                            assert!(
                                charged(Exec::Reserved, true) == charged(Exec::Completed, true)
                            );
                            completed_paid += 1;
                            match st {
                                Stage::Pitch => {
                                    pitches += 1;
                                    let valid: bool = kani::any();
                                    if valid {
                                        if incumbent {
                                            challenger = true;
                                        } else {
                                            incumbent = true;
                                        }
                                    }
                                }
                                Stage::Sharpen => {
                                    sharpens += 1;
                                    let valid: bool = kani::any();
                                    if valid {
                                        challenger = true;
                                    }
                                }
                                Stage::Select => {
                                    let disq: bool = kani::any();
                                    challenger = false;
                                    if disq {
                                        incumbent = false;
                                    }
                                }
                            }
                        }
                    }
                }
                Directive::Commit(stop) => {
                    assert!(incumbent);
                    if stop == Stop::IncumbentKeptAfterSlotUnknown {
                        saw_unknown_commit = true;
                    }
                    if stop == Stop::PlanCompleted {
                        saw_plan_completed = true;
                    }
                    if stop == Stop::BudgetHeadroomExhausted {
                        saw_budget_stop = true;
                    }
                    break;
                }
                Directive::Close(stop) => {
                    assert!(!incumbent);
                    if stop == Stop::AbortedBudget {
                        saw_budget_stop = true;
                    }
                    break;
                }
            }
            assert!(run_used <= run_cap);
            assert!(u64::from(run_used) <= work_rem_init);
            assert!(run_used == completed_paid + u8::from(unknown));
            if !expired && kani::any() {
                expired = true;
            }
            step += 1;
        }
        let final_work_used = work_used_init + u64::from(run_used);
        assert!(final_work_used <= work_cap);
        assert!(final_work_used - work_used_init == u64::from(run_used));
        assert!(run_used == completed_paid + u8::from(unknown));
        if unknown {
            let p_end = Progress {
                reserved: false,
                unknown: true,
                expired,
                incumbent,
                challenger,
                select_not_started,
                pitch_not_started,
                sharpen_not_started,
                pitches,
                pitch_limit,
                sharpens,
                sharpen_limit,
                exposure: Exposure {
                    run_cap: u64::from(run_cap),
                    work_cap,
                    run_used: u64::from(run_used),
                    work_used: final_work_used,
                },
            };
            assert!(!matches!(next_directive(&p_end), Directive::Run(_)));
        }
        kani::cover!(saw_plan_completed);
        kani::cover!(saw_unknown_commit);
        kani::cover!(saw_not_started);
        kani::cover!(saw_budget_stop);
        kani::cover!(completed_paid >= 12);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn a_comparison33() {
        let initial_approved: u64 = kani::any();
        let initial_spent: u64 = kani::any();
        let slot_count: u8 = kani::any();
        kani::assume(slot_count <= 32);
        let comparison: bool = kani::any();
        let start = Allowance {
            approved: initial_approved,
            spent: initial_spent,
        };
        let admitted = approve(start, u64::from(slot_count), comparison);
        kani::cover!(admitted && comparison && slot_count > 0);
        kani::cover!(!admitted);
        if !admitted {
            return;
        }
        let mut cur = start;
        let mut saw_unknown = false;
        let mut idx: u8 = 0;
        while idx < slot_count {
            if saw_unknown {
                break;
            }
            let next = debit(cur);
            assert!(next.is_some());
            let debited = next.unwrap();
            let not_started: bool = kani::any();
            let unknown: bool = kani::any();
            if not_started && !unknown {
                cur = Allowance {
                    approved: debited.approved,
                    spent: debited.spent - 1,
                };
            } else {
                cur = debited;
                if unknown {
                    saw_unknown = true;
                }
            }
            assert!(cur.spent <= cur.approved);
            idx += 1;
        }
        if comparison && !saw_unknown {
            let next = debit(cur);
            assert!(next.is_some());
            let debited = next.unwrap();
            let not_started: bool = kani::any();
            let unknown: bool = kani::any();
            if not_started && !unknown {
                cur = Allowance {
                    approved: debited.approved,
                    spent: debited.spent - 1,
                };
            } else {
                cur = debited;
            }
        }
        assert_eq!(cur.approved, initial_approved);
        assert!(cur.spent <= cur.approved);
        assert!(cur.spent >= initial_spent);
        assert!(cur.spent - initial_spent <= u64::from(slot_count) + u64::from(comparison));
        kani::cover!(admitted && comparison && slot_count == 32 && cur.spent - initial_spent == 33);
        kani::cover!(admitted && comparison && saw_unknown);
    }
}
