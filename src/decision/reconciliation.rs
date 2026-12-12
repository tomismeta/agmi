#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    None,
    Pending,
    Prepared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Page {
    None,
    Found,
    CompleteAbsent,
    Partial,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JudgeAction {
    Idle,
    Consume,
    ConfirmAbsent,
    Pace,
    Refresh,
}

pub(crate) fn child_depth(depth: u8, complete: bool, cycle: bool) -> Option<u8> {
    if complete && !cycle && depth < 64 {
        Some(depth + 1)
    } else {
        None
    }
}

pub(crate) fn judge(target: Target, page: Page, current: bool, due: bool) -> JudgeAction {
    match target {
        Target::None => {
            if due {
                JudgeAction::Refresh
            } else {
                JudgeAction::Idle
            }
        }
        Target::Pending | Target::Prepared => {
            if current {
                match page {
                    Page::Found => JudgeAction::Consume,
                    Page::CompleteAbsent => JudgeAction::ConfirmAbsent,
                    Page::Partial | Page::Invalid => {
                        if due {
                            JudgeAction::Refresh
                        } else {
                            JudgeAction::Pace
                        }
                    }
                    Page::None => {
                        if due {
                            JudgeAction::Refresh
                        } else {
                            JudgeAction::Idle
                        }
                    }
                }
            } else if due {
                JudgeAction::Refresh
            } else {
                JudgeAction::Idle
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{JudgeAction, Page, Target, child_depth, judge};

    fn any_target() -> Target {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Target::None,
            1 => Target::Pending,
            _ => Target::Prepared,
        }
    }

    fn any_page() -> Page {
        let v: u8 = kani::any();
        kani::assume(v < 5);
        match v {
            0 => Page::None,
            1 => Page::Found,
            2 => Page::CompleteAbsent,
            3 => Page::Partial,
            _ => Page::Invalid,
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_child() {
        let depth: u8 = kani::any();
        let complete: bool = kani::any();
        let cycle: bool = kani::any();
        let out = child_depth(depth, complete, cycle);
        match out {
            Some(next) => {
                assert!(complete && !cycle && depth < 64);
                assert_eq!(next, depth + 1);
                assert!(next <= 64);
            }
            None => {
                assert!(!complete || cycle || depth >= 64);
            }
        }
        kani::cover!(out == Some(64));
        kani::cover!(out.is_none() && depth == 64);
        kani::cover!(out.is_none() && cycle);
        kani::cover!(out.is_none() && !complete);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_target() {
        let target = any_target();
        let page = any_page();
        let current: bool = kani::any();
        let due: bool = kani::any();
        let action = judge(target, page, current, due);

        if target != Target::None && current {
            if page == Page::Found {
                assert_eq!(action, JudgeAction::Consume);
            }
            if page == Page::CompleteAbsent {
                assert_eq!(action, JudgeAction::ConfirmAbsent);
            }
        }
        if matches!(page, Page::Partial | Page::Invalid) {
            assert_ne!(action, JudgeAction::ConfirmAbsent);
        }
        if target == Target::None || !current || page == Page::None {
            if due {
                assert_eq!(action, JudgeAction::Refresh);
            } else {
                assert_eq!(action, JudgeAction::Idle);
            }
        }

        kani::cover!(action == JudgeAction::Idle);
        kani::cover!(action == JudgeAction::Consume && due);
        kani::cover!(action == JudgeAction::ConfirmAbsent && due);
        kani::cover!(action == JudgeAction::Pace && page == Page::Partial);
        kani::cover!(action == JudgeAction::Pace && page == Page::Invalid);
        kani::cover!(action == JudgeAction::Refresh);
    }
}
