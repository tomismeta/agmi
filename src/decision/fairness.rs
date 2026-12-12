#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bid {
    pub served: bool,
    pub remaining_s: u64,
    pub subsec_ns: u32,
    pub due_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Choice {
    pub winner: u8,
    pub reset_mask: u8,
}

pub(crate) fn choose(bids: &[Option<Bid>; 3]) -> Option<Choice> {
    let mut eligible: u8 = 0;
    let mut served: u8 = 0;
    let mut i: usize = 0;
    while i < 3 {
        if let Some(bid) = bids[i] {
            let bit = 1u8 << i;
            eligible |= bit;
            if bid.served {
                served |= bit;
            }
        }
        i += 1;
    }
    if eligible == 0 {
        return None;
    }
    let unserved = eligible & !served;
    let (pool, reset_mask) = if unserved != 0 {
        (unserved, 0)
    } else {
        (eligible, eligible)
    };
    let mut best: Option<(u8, Bid)> = None;
    let mut j: usize = 0;
    while j < 3 {
        if (pool & (1u8 << j)) != 0
            && let Some(bid) = bids[j]
        {
            let take = match best {
                None => true,
                Some((_, cur)) => {
                    (bid.remaining_s, bid.subsec_ns, bid.due_at)
                        < (cur.remaining_s, cur.subsec_ns, cur.due_at)
                }
            };
            if take {
                best = Some((j as u8, bid));
            }
        }
        j += 1;
    }
    best.map(|(winner, _)| Choice { winner, reset_mask })
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Bid, choose};

    fn any_opt_bid() -> Option<Bid> {
        if kani::any() {
            Some(Bid {
                served: kani::any(),
                remaining_s: kani::any(),
                subsec_ns: kani::any(),
                due_at: kani::any(),
            })
        } else {
            None
        }
    }

    fn any_bids() -> [Option<Bid>; 3] {
        [any_opt_bid(), any_opt_bid(), any_opt_bid()]
    }

    fn eligible_mask(bids: &[Option<Bid>; 3]) -> u8 {
        let mut e = 0u8;
        let mut i = 0usize;
        while i < 3 {
            if bids[i].is_some() {
                e |= 1u8 << i;
            }
            i += 1;
        }
        e
    }

    fn rank(mask: u8, target: u8) -> u8 {
        let self_part = if (mask & (1u8 << target)) != 0 { 2 } else { 0 };
        let mut other_unserved = 0u8;
        let mut i = 0u8;
        while i < 3 {
            if i != target && (mask & (1u8 << i)) == 0 {
                other_unserved += 1;
            }
            i += 1;
        }
        self_part + other_unserved
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn f_choice() {
        let bids = any_bids();
        let e = eligible_mask(&bids);
        let out = choose(&bids);
        match out {
            None => assert_eq!(e, 0),
            Some(c) => {
                assert_ne!(e, 0);
                assert!(c.winner < 3);
                assert!(bids[usize::from(c.winner)].is_some());
            }
        }
        kani::cover!(out.is_none());
        kani::cover!(matches!(out, Some(c) if c.winner == 0));
        kani::cover!(matches!(out, Some(c) if c.winner == 1));
        kani::cover!(matches!(out, Some(c) if c.winner == 2));
        kani::cover!(e.count_ones() == 1 && out.is_some());
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn f_priority() {
        let bids = any_bids();
        let out = choose(&bids);
        let Some(c) = out else {
            return;
        };
        let w = usize::from(c.winner);
        let wb = bids[w].unwrap();
        let mut has_unserved = false;
        let mut i = 0usize;
        while i < 3 {
            if let Some(b) = bids[i]
                && !b.served
            {
                has_unserved = true;
            }
            i += 1;
        }
        if has_unserved {
            assert!(!wb.served);
        }
        let mut j = 0usize;
        while j < 3 {
            if let Some(bj) = bids[j]
                && (!has_unserved || !bj.served)
            {
                assert!(
                    (wb.remaining_s, wb.subsec_ns, wb.due_at, w)
                        <= (bj.remaining_s, bj.subsec_ns, bj.due_at, j)
                );
            }
            j += 1;
        }
        let mut served_earlier_lost = false;
        let mut ns_tie_broken = false;
        let mut lane_tie_broken = false;
        let mut k = 0usize;
        while k < 3 {
            if k != w
                && let Some(bk) = bids[k]
            {
                if bk.served && !wb.served && bk.remaining_s < wb.remaining_s {
                    served_earlier_lost = true;
                }
                if bk.served == wb.served
                    && bk.remaining_s == wb.remaining_s
                    && wb.subsec_ns < bk.subsec_ns
                {
                    ns_tie_broken = true;
                }
                if bk.served == wb.served
                    && bk.remaining_s == wb.remaining_s
                    && bk.subsec_ns == wb.subsec_ns
                    && bk.due_at == wb.due_at
                    && w < k
                {
                    lane_tie_broken = true;
                }
            }
            k += 1;
        }
        kani::cover!(served_earlier_lost);
        kani::cover!(ns_tie_broken);
        kani::cover!(lane_tie_broken);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn f_reset() {
        let mask: u8 = kani::any();
        kani::assume(mask < 8);
        let mut bids: [Option<Bid>; 3] = [None, None, None];
        let mut i = 0usize;
        while i < 3 {
            if kani::any() {
                bids[i] = Some(Bid {
                    served: (mask & (1u8 << i)) != 0,
                    remaining_s: kani::any(),
                    subsec_ns: kani::any(),
                    due_at: kani::any(),
                });
            }
            i += 1;
        }
        let e = eligible_mask(&bids);
        let Some(c) = choose(&bids) else {
            assert_eq!(e, 0);
            return;
        };
        let all_eligible_served = (e & !mask) == 0;
        if all_eligible_served {
            assert_eq!(c.reset_mask, e);
        } else {
            assert_eq!(c.reset_mask, 0);
        }
        assert_eq!(c.reset_mask & !e, 0);
        assert!(c.reset_mask < 8);
        let next_mask = (mask & !c.reset_mask) | (1u8 << c.winner);
        assert_eq!(next_mask & !e, mask & !e);
        assert_ne!(next_mask & (1u8 << c.winner), 0);
        kani::cover!(c.reset_mask == 7);
        kani::cover!(c.reset_mask != 0 && c.reset_mask != 7 && (mask & !e) != 0);
        kani::cover!(c.reset_mask == 0);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn f_rank() {
        let mask: u8 = kani::any();
        kani::assume(mask < 8);
        let target: u8 = kani::any();
        kani::assume(target < 3);
        let mut bids: [Option<Bid>; 3] = [None, None, None];
        let mut i = 0u8;
        while i < 3 {
            let present = if i == target { true } else { kani::any() };
            if present {
                bids[usize::from(i)] = Some(Bid {
                    served: (mask & (1u8 << i)) != 0,
                    remaining_s: kani::any(),
                    subsec_ns: kani::any(),
                    due_at: kani::any(),
                });
            }
            i += 1;
        }
        let c = choose(&bids).unwrap();
        let next_mask = (mask & !c.reset_mask) | (1u8 << c.winner);
        if c.winner != target {
            assert!(rank(next_mask, target) < rank(mask, target));
        }
        kani::cover!(c.winner != target && c.reset_mask != 0);
        kani::cover!(c.winner != target && c.reset_mask == 0);
        kani::cover!(c.winner == target);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn f_bound5() {
        let init_mask: u8 = kani::any();
        kani::assume(init_mask < 8);
        let target: u8 = kani::any();
        kani::assume(target < 3);
        let init_unserved = (init_mask & (1u8 << target)) == 0;

        let mut mask = init_mask;
        let mut first_win: u8 = 5;
        let mut first_elig: u8 = 0;
        let mut subset_changed = false;

        let mut step: u8 = 0;
        while step < 5 {
            let mut bids: [Option<Bid>; 3] = [None, None, None];
            let mut elig: u8 = 0;
            let mut i: u8 = 0;
            while i < 3 {
                let present = if i == target { true } else { kani::any() };
                if present {
                    elig |= 1u8 << i;
                    let rem_r: u8 = kani::any();
                    kani::assume(rem_r < 3);
                    let ns_r: u8 = kani::any();
                    kani::assume(ns_r < 3);
                    let due_r: i8 = kani::any();
                    kani::assume((-1..=1).contains(&due_r));
                    bids[usize::from(i)] = Some(Bid {
                        served: (mask & (1u8 << i)) != 0,
                        remaining_s: u64::from(rem_r),
                        subsec_ns: u32::from(ns_r),
                        due_at: i64::from(due_r),
                    });
                }
                i += 1;
            }
            if step == 0 {
                first_elig = elig;
            } else if elig != first_elig {
                subset_changed = true;
            }
            let c = choose(&bids).unwrap();
            if c.winner == target && first_win == 5 {
                first_win = step;
            }
            mask = (mask & !c.reset_mask) | (1u8 << c.winner);
            step += 1;
        }
        assert!(first_win < 5);
        if init_unserved {
            assert!(first_win < 3);
        }
        kani::cover!(first_win == 4);
        kani::cover!(init_unserved && first_win == 2);
        kani::cover!(subset_changed && first_win < 5);
    }
}
