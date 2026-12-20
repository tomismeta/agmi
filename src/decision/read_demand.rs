#![forbid(unsafe_code)]

use crate::decision::fairness::Bid;

pub(crate) type Tick = u64;

pub(crate) const MAX_GROUPS: u8 = 3;
pub(crate) const MAX_CLASSES: u8 = 6;

pub(crate) const HISTORY_TIER1_SECONDS: i64 = 300;
pub(crate) const HISTORY_TIER2_SECONDS: i64 = 900;
pub(crate) const HISTORY_TIER3_SECONDS: i64 = 1_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdlePollInput {
    pub now: Tick,
    pub base: Tick,
    pub grant_until: Tick,
    pub evidence_until: Tick,
    pub current: bool,
    pub eligible: bool,
    pub invalidated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdlePollView {
    pub due: Tick,
    pub scheduled: bool,
    pub expired: bool,
}

pub(crate) const fn eval_idle_poll(input: IdlePollInput) -> IdlePollView {
    let scheduled = input.current
        && input.eligible
        && !input.invalidated
        && input.grant_until > input.now
        && input.grant_until > input.base;
    let due = if scheduled {
        input.grant_until
    } else {
        input.base
    };
    let expired = input.now >= input.evidence_until;
    IdlePollView {
        due,
        scheduled,
        expired,
    }
}

pub(crate) const fn apply_causal_wake(floor: Tick, due: Tick, wake: Tick) -> Tick {
    let shortened = if wake < due { wake } else { due };
    if floor > shortened { floor } else { shortened }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoryInput {
    pub observed_open: bool,
    pub settlement_open: bool,
    pub historical: bool,
    pub nonblocking: bool,
    pub capacity: bool,
    pub trusted: bool,
    pub binding_current: bool,
    pub automatic: bool,
    pub last_success_s: i64,
    pub now_s: i64,
    pub repeats: u8,
}

pub(crate) const fn history_elective_deadline(input: HistoryInput) -> Option<i64> {
    if !input.observed_open
        || !input.settlement_open
        || !input.historical
        || !input.nonblocking
        || !input.capacity
        || !input.trusted
        || !input.binding_current
        || !input.automatic
        || input.last_success_s < 0
        || input.last_success_s > input.now_s
        || input.repeats == 0
    {
        return None;
    }
    let interval = match input.repeats {
        1 => HISTORY_TIER1_SECONDS,
        2 => HISTORY_TIER2_SECONDS,
        _ => HISTORY_TIER3_SECONDS,
    };
    Some(
        input
            .last_success_s
            .saturating_add(interval)
            .saturating_add(1),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Urgency {
    Blocking = 0,
    Targeted = 1,
    Discovery = 2,
    Background = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadDemand {
    pub floor: Tick,
    pub service_at: Tick,
    pub latest_start: Tick,
    pub valid_before: Option<Tick>,
    pub urgency: Urgency,
    pub group: u8,
    pub class: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub current: bool,
    pub joinable: bool,
    pub slot_free: bool,
    pub pressure_until: Tick,
    pub probe_required: bool,
    pub probe_free: bool,
    pub reconsider_at: Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    Dispatch,
    Join,
    DeferUntil(Tick),
    Probe,
}

pub(crate) fn admit_read(now: Tick, demand: ReadDemand, admission: Admission) -> Plan {
    if !admission.current
        || demand.group >= MAX_GROUPS
        || demand.class >= MAX_CLASSES
        || demand.valid_before.is_some_and(|cutoff| now >= cutoff)
    {
        return Plan::DeferUntil(admission.reconsider_at);
    }

    let due = if demand.floor >= demand.service_at {
        demand.floor
    } else {
        demand.service_at
    };
    if due > now {
        return Plan::DeferUntil(due);
    }

    if admission.joinable {
        return Plan::Join;
    }

    if admission.pressure_until > now {
        return Plan::DeferUntil(admission.pressure_until);
    }

    if !admission.slot_free || (admission.probe_required && !admission.probe_free) {
        return Plan::DeferUntil(admission.reconsider_at);
    }

    if admission.probe_required {
        Plan::Probe
    } else {
        Plan::Dispatch
    }
}

pub(crate) fn fair_commit_mask(
    mask: u8,
    winner: Option<u8>,
    reset_mask: u8,
    committed: bool,
) -> u8 {
    if !committed {
        return mask;
    }
    match winner {
        Some(w) if w < MAX_GROUPS => (mask & !(reset_mask & 0x07)) | (1u8 << w),
        _ => mask,
    }
}

pub(crate) fn tick_to_bid(
    mask: u8,
    group: u8,
    now: Tick,
    due_ms: Tick,
    latest_start_ms: Tick,
) -> Bid {
    let served = group < MAX_GROUPS && ((mask & (1u8 << group)) != 0);
    let slack_ms = latest_start_ms.saturating_sub(now);
    let remaining_s = slack_ms / 1_000;
    let subsec_ns = ((slack_ms % 1_000) as u32) * 1_000_000;
    let due_at = i64::try_from(due_ms).unwrap_or(i64::MAX);
    Bid {
        served,
        remaining_s,
        subsec_ns,
        due_at,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Admission, HISTORY_TIER1_SECONDS, HISTORY_TIER2_SECONDS, HISTORY_TIER3_SECONDS,
        HistoryInput, IdlePollInput, MAX_CLASSES, MAX_GROUPS, Plan, ReadDemand, Tick, Urgency,
        admit_read, apply_causal_wake, eval_idle_poll, fair_commit_mask, history_elective_deadline,
    };

    fn any_urgency() -> Urgency {
        match kani::any::<u8>() % 4 {
            0 => Urgency::Blocking,
            1 => Urgency::Targeted,
            2 => Urgency::Discovery,
            _ => Urgency::Background,
        }
    }

    fn any_demand() -> ReadDemand {
        let valid_before = if kani::any() { Some(kani::any()) } else { None };
        ReadDemand {
            floor: kani::any(),
            service_at: kani::any(),
            latest_start: kani::any(),
            valid_before,
            urgency: any_urgency(),
            group: kani::any(),
            class: kani::any(),
        }
    }

    fn any_admission() -> Admission {
        Admission {
            current: kani::any(),
            joinable: kani::any(),
            slot_free: kani::any(),
            pressure_until: kani::any(),
            probe_required: kani::any(),
            probe_free: kani::any(),
            reconsider_at: kani::any(),
        }
    }

    #[kani::proof]
    fn d_admission() {
        let now: Tick = kani::any();
        let demand = any_demand();
        let admission = any_admission();
        let plan = admit_read(now, demand, admission);
        let due = if demand.floor >= demand.service_at {
            demand.floor
        } else {
            demand.service_at
        };
        let expired_cutoff = demand.valid_before.is_some_and(|c| now >= c);
        let invalid = !admission.current
            || demand.group >= MAX_GROUPS
            || demand.class >= MAX_CLASSES
            || expired_cutoff;

        match plan {
            Plan::Dispatch | Plan::Join | Plan::Probe => {
                assert!(!invalid);
                assert!(now >= demand.floor);
                assert!(now >= demand.service_at);
            }
            Plan::DeferUntil(until) => {
                if invalid {
                    assert_eq!(until, admission.reconsider_at);
                } else if due > now {
                    assert_eq!(until, due);
                } else if !admission.joinable && admission.pressure_until > now {
                    assert_eq!(until, admission.pressure_until);
                } else {
                    assert_eq!(until, admission.reconsider_at);
                }
            }
        }
        if plan == Plan::Dispatch {
            assert!(!admission.joinable);
            assert!(admission.slot_free);
            assert!(!admission.probe_required);
            assert!(admission.pressure_until <= now);
        }

        kani::cover!(plan == Plan::Dispatch);
        kani::cover!(
            admission.current
                && demand.group < MAX_GROUPS
                && demand.class < MAX_CLASSES
                && expired_cutoff
                && plan == Plan::DeferUntil(admission.reconsider_at)
        );
        kani::cover!(
            !invalid
                && demand.floor > now
                && demand.floor >= demand.service_at
                && plan == Plan::DeferUntil(demand.floor)
        );
        kani::cover!(
            !invalid
                && demand.floor <= now
                && demand.service_at > now
                && plan == Plan::DeferUntil(demand.service_at)
        );
        kani::cover!(!admission.current && plan == Plan::DeferUntil(admission.reconsider_at));
    }

    #[kani::proof]
    fn d_join_probe() {
        let now: Tick = kani::any();
        let demand = any_demand();
        let admission = any_admission();
        let plan = admit_read(now, demand, admission);
        let due = if demand.floor >= demand.service_at {
            demand.floor
        } else {
            demand.service_at
        };
        let valid = admission.current
            && demand.group < MAX_GROUPS
            && demand.class < MAX_CLASSES
            && !demand.valid_before.is_some_and(|c| now >= c);

        assert_eq!(
            plan == Plan::Join,
            valid && due <= now && admission.joinable
        );
        assert_eq!(
            plan == Plan::Probe,
            valid
                && due <= now
                && !admission.joinable
                && admission.pressure_until <= now
                && admission.slot_free
                && admission.probe_required
                && admission.probe_free
        );

        kani::cover!(plan == Plan::Join && !admission.slot_free);
        kani::cover!(
            valid && admission.joinable && demand.floor > now && plan == Plan::DeferUntil(due)
        );
        kani::cover!(plan == Plan::Probe);
        kani::cover!(
            valid
                && due <= now
                && !admission.joinable
                && admission.pressure_until <= now
                && admission.slot_free
                && admission.probe_required
                && !admission.probe_free
                && plan == Plan::DeferUntil(admission.reconsider_at)
        );
    }

    #[kani::proof]
    fn d_fair_commit() {
        let mask: u8 = kani::any();
        kani::assume(mask <= 0x07);
        let reset_mask: u8 = kani::any();
        kani::assume(reset_mask <= 0x07);
        let winner: Option<u8> = if kani::any() { Some(kani::any()) } else { None };
        let committed: bool = kani::any();

        let next = fair_commit_mask(mask, winner, reset_mask, committed);
        assert!(next <= 0x07);

        if !committed {
            assert_eq!(next, mask);
        } else if let Some(w) = winner {
            if w < MAX_GROUPS {
                let wbit = 1u8 << w;
                assert_ne!(next & wbit, 0);
                let kept = 0x07 & !reset_mask & !wbit;
                assert_eq!(next & kept, mask & kept);
                let cleared = reset_mask & !wbit;
                assert_eq!(next & cleared, 0);
            } else {
                assert_eq!(next, mask);
            }
        } else {
            assert_eq!(next, mask);
        }

        kani::cover!(committed && winner.is_none() && next == mask);
        kani::cover!(!committed && winner.is_some() && next == mask && mask != 0);
        kani::cover!(
            committed
                && matches!(winner, Some(0))
                && reset_mask == 0b011
                && mask == 0b111
                && next == 0b101
        );
        kani::cover!(
            committed
                && matches!(winner, Some(1))
                && reset_mask == 0b111
                && mask == 0b111
                && next == 0b010
        );
        kani::cover!(committed && matches!(winner, Some(2)) && (next & 0b100) != 0);
    }

    #[kani::proof]
    fn d_history() {
        let input = HistoryInput {
            observed_open: kani::any(),
            settlement_open: kani::any(),
            historical: kani::any(),
            nonblocking: kani::any(),
            capacity: kani::any(),
            trusted: kani::any(),
            binding_current: kani::any(),
            automatic: kani::any(),
            last_success_s: kani::any(),
            now_s: kani::any(),
            repeats: kani::any(),
        };
        let out = history_elective_deadline(input);
        let all_guards = input.observed_open
            && input.settlement_open
            && input.historical
            && input.nonblocking
            && input.capacity
            && input.trusted
            && input.binding_current
            && input.automatic;
        let ordered = input.last_success_s >= 0 && input.last_success_s <= input.now_s;

        if all_guards && ordered && input.repeats > 0 {
            let expected_tier = match input.repeats {
                1 => HISTORY_TIER1_SECONDS,
                2 => HISTORY_TIER2_SECONDS,
                _ => HISTORY_TIER3_SECONDS,
            };
            let expected = input
                .last_success_s
                .saturating_add(expected_tier)
                .saturating_add(1);
            assert_eq!(out, Some(expected));
            assert!(expected >= input.last_success_s);
        } else {
            assert_eq!(out, None);
        }

        kani::cover!(out.is_some() && input.repeats == 1);
        kani::cover!(out.is_some() && input.repeats == 2);
        kani::cover!(out.is_some() && input.repeats >= 3);
        kani::cover!(out == Some(i64::MAX));
        kani::cover!(
            all_guards
                && input.last_success_s >= 0
                && input.last_success_s > input.now_s
                && out.is_none()
        );
        kani::cover!(
            input.observed_open
                && input.settlement_open
                && input.historical
                && !input.nonblocking
                && input.capacity
                && input.trusted
                && input.binding_current
                && input.automatic
                && ordered
                && input.repeats > 0
                && out.is_none()
        );
        kani::cover!(
            input.observed_open
                && input.settlement_open
                && input.historical
                && input.nonblocking
                && input.capacity
                && input.trusted
                && !input.binding_current
                && input.automatic
                && ordered
                && input.repeats > 0
                && out.is_none()
        );
    }

    #[kani::proof]
    fn d_idle_wake() {
        let input = IdlePollInput {
            now: kani::any(),
            base: kani::any(),
            grant_until: kani::any(),
            evidence_until: kani::any(),
            current: kani::any(),
            eligible: kani::any(),
            invalidated: kani::any(),
        };
        let view = eval_idle_poll(input);
        let expected_scheduled = input.current
            && input.eligible
            && !input.invalidated
            && input.grant_until > input.now
            && input.grant_until > input.base;
        assert_eq!(view.scheduled, expected_scheduled);
        assert_eq!(view.expired, input.now >= input.evidence_until);
        assert_eq!(
            view.due,
            if expected_scheduled {
                input.grant_until
            } else {
                input.base
            }
        );

        let floor: Tick = kani::any();
        let due: Tick = kani::any();
        let wake: Tick = kani::any();
        let woken = apply_causal_wake(floor, due, wake);
        let pre_wake = floor.max(due);
        assert!(woken >= floor);
        assert!(woken <= pre_wake);
        assert_eq!(woken, floor.max(due.min(wake)));

        kani::cover!(view.scheduled && !view.expired);
        kani::cover!(view.scheduled && view.expired);
        kani::cover!(
            input.current
                && input.eligible
                && !input.invalidated
                && input.grant_until == input.now
                && input.grant_until > input.base
                && !view.scheduled
        );
        kani::cover!(
            input.current
                && input.eligible
                && input.invalidated
                && input.grant_until > input.now
                && input.grant_until > input.base
                && !view.scheduled
        );
        kani::cover!(wake < floor && woken == floor && floor > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::fairness;

    #[test]
    fn tick_to_bid_saturates_due_and_splits_subsecond_slack() {
        let b1 = tick_to_bid(0b010, 1, 10_000, u64::MAX, 15_345);
        assert!(b1.served);
        assert_eq!(b1.remaining_s, 5);
        assert_eq!(b1.subsec_ns, 345_000_000);
        assert_eq!(b1.due_at, i64::MAX);

        let b2 = tick_to_bid(0b010, 0, 20_000, (i64::MAX as u64) + 1, 19_999);
        assert!(!b2.served);
        assert_eq!(b2.remaining_s, 0);
        assert_eq!(b2.subsec_ns, 0);
        assert_eq!(b2.due_at, i64::MAX);

        let b3 = tick_to_bid(0b111, 2, 1_000, 2_500, 1_999);
        assert!(b3.served);
        assert_eq!(b3.remaining_s, 0);
        assert_eq!(b3.subsec_ns, 999_000_000);
        assert_eq!(b3.due_at, 2_500);

        let b4 = tick_to_bid(0b111, 3, 0, 10, 10);
        assert!(!b4.served);
    }

    #[test]
    fn fairness_round_trip_and_five_commit_bound_with_tick_to_bid() {
        let mut mask = 0u8;
        let mut group0_wins = 0;
        for step in 0..5u64 {
            let now = step * 1_000;
            let bids = [
                Some(tick_to_bid(mask, 0, now, now, now + 60_000)),
                Some(tick_to_bid(mask, 1, now, now, now + 100)),
                Some(tick_to_bid(mask, 2, now, now, now + 200)),
            ];
            let choice = fairness::choose(&bids).unwrap();
            if choice.winner == 0 {
                group0_wins += 1;
            }
            assert_eq!(
                fair_commit_mask(mask, Some(choice.winner), choice.reset_mask, false),
                mask
            );
            mask = fair_commit_mask(mask, Some(choice.winner), choice.reset_mask, true);
        }
        assert!(group0_wins >= 1, "group 0 must win within 5 commits");
    }

    #[test]
    fn admit_read_exact_precedence_and_bounds() {
        let base_demand = ReadDemand {
            floor: 100,
            service_at: 200,
            latest_start: 200,
            valid_before: Some(500),
            urgency: Urgency::Discovery,
            group: 0,
            class: 1,
        };
        let base_adm = Admission {
            current: true,
            joinable: false,
            slot_free: true,
            pressure_until: 0,
            probe_required: false,
            probe_free: false,
            reconsider_at: 999,
        };

        let mut d = base_demand;
        d.floor = 1_000;
        let mut a = base_adm;
        a.joinable = true;
        assert_eq!(admit_read(500, d, a), Plan::DeferUntil(999));

        assert_eq!(admit_read(150, base_demand, a), Plan::DeferUntil(200));

        let mut a_join = base_adm;
        a_join.joinable = true;
        a_join.slot_free = false;
        a_join.pressure_until = 400;
        assert_eq!(admit_read(200, base_demand, a_join), Plan::Join);

        let mut a_press = base_adm;
        a_press.slot_free = false;
        a_press.pressure_until = 350;
        assert_eq!(admit_read(200, base_demand, a_press), Plan::DeferUntil(350));

        let mut a_probe = base_adm;
        a_probe.probe_required = true;
        a_probe.probe_free = false;
        assert_eq!(admit_read(200, base_demand, a_probe), Plan::DeferUntil(999));
        a_probe.probe_free = true;
        assert_eq!(admit_read(200, base_demand, a_probe), Plan::Probe);
        assert_eq!(admit_read(200, base_demand, base_adm), Plan::Dispatch);
    }

    #[test]
    fn history_elective_deadline_exact_tiers_and_guards() {
        let base = HistoryInput {
            observed_open: true,
            settlement_open: true,
            historical: true,
            nonblocking: true,
            capacity: true,
            trusted: true,
            binding_current: true,
            automatic: true,
            last_success_s: 100,
            now_s: 110,
            repeats: 1,
        };
        assert_eq!(
            history_elective_deadline(HistoryInput { repeats: 0, ..base }),
            None
        );
        assert_eq!(history_elective_deadline(base), Some(401));
        assert_eq!(
            history_elective_deadline(HistoryInput { repeats: 2, ..base }),
            Some(1_001)
        );
        assert_eq!(
            history_elective_deadline(HistoryInput { repeats: 3, ..base }),
            Some(1_901)
        );
        assert_eq!(
            history_elective_deadline(HistoryInput {
                repeats: 255,
                ..base
            }),
            Some(1_901)
        );
        assert_eq!(
            history_elective_deadline(HistoryInput {
                last_success_s: i64::MAX - 1,
                now_s: i64::MAX,
                repeats: 1,
                ..base
            }),
            Some(i64::MAX)
        );
        assert_eq!(
            history_elective_deadline(HistoryInput {
                last_success_s: -1,
                ..base
            }),
            None
        );
        assert_eq!(
            history_elective_deadline(HistoryInput {
                last_success_s: 111,
                now_s: 110,
                ..base
            }),
            None
        );
        for denied in [
            HistoryInput {
                observed_open: false,
                ..base
            },
            HistoryInput {
                settlement_open: false,
                ..base
            },
            HistoryInput {
                historical: false,
                ..base
            },
            HistoryInput {
                nonblocking: false,
                ..base
            },
            HistoryInput {
                capacity: false,
                ..base
            },
            HistoryInput {
                trusted: false,
                ..base
            },
            HistoryInput {
                binding_current: false,
                ..base
            },
            HistoryInput {
                automatic: false,
                ..base
            },
        ] {
            assert_eq!(history_elective_deadline(denied), None);
        }
    }

    #[test]
    fn eval_idle_poll_and_apply_causal_wake_exact_boundaries() {
        let fresh = eval_idle_poll(IdlePollInput {
            now: 100,
            base: 150,
            grant_until: 210,
            evidence_until: 180,
            current: true,
            eligible: true,
            invalidated: false,
        });
        assert_eq!(
            fresh,
            IdlePollView {
                due: 210,
                scheduled: true,
                expired: false,
            }
        );
        let expired = eval_idle_poll(IdlePollInput {
            now: 180,
            base: 150,
            grant_until: 210,
            evidence_until: 180,
            current: true,
            eligible: true,
            invalidated: false,
        });
        assert_eq!(
            expired,
            IdlePollView {
                due: 210,
                scheduled: true,
                expired: true,
            }
        );
        let at_wake = eval_idle_poll(IdlePollInput {
            now: 210,
            base: 150,
            grant_until: 210,
            evidence_until: 180,
            current: true,
            eligible: true,
            invalidated: false,
        });
        assert_eq!(
            at_wake,
            IdlePollView {
                due: 150,
                scheduled: false,
                expired: true,
            }
        );
        let inv = eval_idle_poll(IdlePollInput {
            now: 100,
            base: 150,
            grant_until: 210,
            evidence_until: 180,
            current: true,
            eligible: true,
            invalidated: true,
        });
        assert_eq!(
            inv,
            IdlePollView {
                due: 150,
                scheduled: false,
                expired: false,
            }
        );
        assert_eq!(apply_causal_wake(100, 200, 50), 100);
        assert_eq!(apply_causal_wake(100, 200, 140), 140);
        assert_eq!(apply_causal_wake(100, 200, 260), 200);
        assert_eq!(apply_causal_wake(u64::MAX, 200, 50), u64::MAX);
    }
}
