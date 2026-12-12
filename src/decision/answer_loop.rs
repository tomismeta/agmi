#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Allowance {
    pub approved: u64,
    pub spent: u64,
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
    use super::{Allowance, approve, debit};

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
