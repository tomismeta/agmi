#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Streak {
    Zero,
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Missing404,
    Other404,
    Server5xx,
    Transport,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Observation {
    pub response: Response,
    pub complete: bool,
    pub cancelled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Job {
    pub pending_job: bool,
    pub no_tx: bool,
    pub revision_match: bool,
    pub authority_match: bool,
    pub trusted_clock: bool,
    pub current_evidence: bool,
    pub historical: bool,
    pub nonblocking: bool,
    pub open_capacity: bool,
    pub in_flight: bool,
    pub active_sequence: bool,
    pub obs_preserves: bool,
    pub read_preserves: bool,
    pub streak: Streak,
    pub bound_since: Option<i64>,
    pub first: i64,
    pub last_result: i64,
    pub started: i64,
    pub now: i64,
    pub last_job_ok: Option<i64>,
    pub last_origin_ok: Option<i64>,
    pub jitter: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decay {
    Ordinary,
    Paced(i64, i64),
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Settlement {
    pub confirmed: bool,
    pub tx: bool,
    pub epoch: Option<u64>,
    pub latest: Option<u64>,
    pub updated: i64,
    pub now: i64,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Dispatch {
    pub authority: bool,
    pub account: bool,
    pub lane: bool,
    pub generation: bool,
    pub revision: bool,
    pub work_current: bool,
    pub enabled: bool,
    pub permit: bool,
    pub deadline: bool,
    pub cadence: bool,
    pub floor: bool,
    pub capacity: bool,
    pub risk: bool,
    pub committed: bool,
    pub witness: bool,
}

pub(crate) fn streak(before: Streak, o: Observation) -> Streak {
    if o.complete && !o.cancelled && o.response == Response::Missing404 {
        match before {
            Streak::Zero => Streak::One,
            Streak::One | Streak::Two => Streak::Two,
        }
    } else if before == Streak::Two
        && (o.cancelled || matches!(o.response, Response::Server5xx | Response::Transport))
    {
        Streak::Two
    } else {
        Streak::Zero
    }
}

pub(crate) fn decay(j: &Job) -> Decay {
    if !(j.pending_job
        && j.no_tx
        && j.revision_match
        && j.authority_match
        && j.trusted_clock
        && j.current_evidence
        && j.historical
        && j.nonblocking
        && j.open_capacity
        && !j.in_flight
        && !j.active_sequence
        && j.obs_preserves
        && j.read_preserves
        && j.streak == Streak::Two)
    {
        return Decay::Ordinary;
    }
    let since = j.bound_since.unwrap_or(j.first);
    if since < 0
        || since > j.now
        || j.first < since
        || j.first > j.now
        || j.last_result < 0
        || j.last_result > j.now
        || j.started < 0
        || j.started > j.now
    {
        return Decay::Ordinary;
    }
    let age = j.now.saturating_sub(since);
    if age < 86_400 {
        return Decay::Ordinary;
    }
    let recent_origin_ok = j
        .last_origin_ok
        .is_some_and(|ok| ok >= 0 && ok <= j.now && j.now.saturating_sub(ok) <= 86_400);
    let job_not_recently_ok = j
        .last_job_ok
        .is_none_or(|ok| ok >= 0 && ok <= j.now && j.now.saturating_sub(ok) >= 7 * 86_400);
    if age >= 14 * 86_400 && recent_origin_ok && job_not_recently_ok {
        return Decay::Retired;
    }
    let cadence = if age >= 7 * 86_400 { 86_400 } else { 21_600 };
    let jitter = i64::from(j.jitter.min(300));
    let due_at = j.started.saturating_add(cadence).saturating_add(jitter);
    Decay::Paced(cadence, due_at)
}

pub(crate) fn closed(s: Settlement) -> bool {
    if !(s.confirmed && s.tx) {
        return false;
    }
    let (Some(epoch), Some(latest)) = (s.epoch, s.latest) else {
        return false;
    };
    latest >= epoch.saturating_add(4) && s.now.saturating_sub(s.updated) >= 21_600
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

pub(crate) fn admit(d: &Dispatch) -> bool {
    d.authority
        && d.account
        && d.lane
        && d.generation
        && d.revision
        && d.work_current
        && d.enabled
        && d.permit
        && d.deadline
        && d.cadence
        && d.floor
        && d.capacity
        && d.risk
}

pub(crate) fn send(d: &Dispatch) -> bool {
    admit(d) && d.committed && d.witness
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Decay, Dispatch, Job, JudgeAction, Observation, Page, Response, Settlement, Streak, Target,
        admit, child_depth, closed, decay, judge, send, streak,
    };

    fn any_streak() -> Streak {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => Streak::Zero,
            1 => Streak::One,
            _ => Streak::Two,
        }
    }

    fn any_response() -> Response {
        let v: u8 = kani::any();
        kani::assume(v < 5);
        match v {
            0 => Response::Missing404,
            1 => Response::Other404,
            2 => Response::Server5xx,
            3 => Response::Transport,
            _ => Response::Other,
        }
    }

    fn any_observation() -> Observation {
        Observation {
            response: any_response(),
            complete: kani::any(),
            cancelled: kani::any(),
        }
    }

    fn any_opt_i64() -> Option<i64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_opt_u64() -> Option<u64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_job() -> Job {
        Job {
            pending_job: kani::any(),
            no_tx: kani::any(),
            revision_match: kani::any(),
            authority_match: kani::any(),
            trusted_clock: kani::any(),
            current_evidence: kani::any(),
            historical: kani::any(),
            nonblocking: kani::any(),
            open_capacity: kani::any(),
            in_flight: kani::any(),
            active_sequence: kani::any(),
            obs_preserves: kani::any(),
            read_preserves: kani::any(),
            streak: any_streak(),
            bound_since: any_opt_i64(),
            first: kani::any(),
            last_result: kani::any(),
            started: kani::any(),
            now: kani::any(),
            last_job_ok: any_opt_i64(),
            last_origin_ok: any_opt_i64(),
            jitter: kani::any(),
        }
    }

    fn any_settlement() -> Settlement {
        Settlement {
            confirmed: kani::any(),
            tx: kani::any(),
            epoch: any_opt_u64(),
            latest: any_opt_u64(),
            updated: kani::any(),
            now: kani::any(),
        }
    }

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

    fn any_dispatch() -> Dispatch {
        Dispatch {
            authority: kani::any(),
            account: kani::any(),
            lane: kani::any(),
            generation: kani::any(),
            revision: kani::any(),
            work_current: kani::any(),
            enabled: kani::any(),
            permit: kani::any(),
            deadline: kani::any(),
            cadence: kani::any(),
            floor: kani::any(),
            capacity: kani::any(),
            risk: kani::any(),
            committed: kani::any(),
            witness: kani::any(),
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_streak() {
        let before = any_streak();
        let o = any_observation();
        let next = streak(before, o);
        if o.complete && !o.cancelled && o.response == Response::Missing404 {
            match before {
                Streak::Zero => assert_eq!(next, Streak::One),
                Streak::One | Streak::Two => assert_eq!(next, Streak::Two),
            }
        } else if o.cancelled || matches!(o.response, Response::Server5xx | Response::Transport) {
            if before == Streak::Two {
                assert_eq!(next, Streak::Two);
            } else {
                assert_eq!(next, Streak::Zero);
            }
        } else {
            assert_eq!(next, Streak::Zero);
        }
        kani::cover!(before == Streak::Zero && next == Streak::One);
        kani::cover!(before == Streak::One && next == Streak::Two);
        kani::cover!(before == Streak::Two && next == Streak::Two && o.cancelled);
        kani::cover!(
            before == Streak::Two && next == Streak::Two && o.response == Response::Server5xx
        );
        kani::cover!(
            before == Streak::Two && next == Streak::Two && o.response == Response::Transport
        );
        kani::cover!(before == Streak::One && next == Streak::Zero && o.cancelled);
        kani::cover!(
            before == Streak::Two && next == Streak::Zero && o.response == Response::Other404
        );
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_retired() {
        let j = any_job();
        let out = decay(&j);
        if out == Decay::Retired {
            assert!(j.pending_job);
            assert!(j.no_tx);
            assert!(j.revision_match);
            assert!(j.authority_match);
            assert!(j.trusted_clock);
            assert!(j.current_evidence);
            assert!(j.historical);
            assert!(j.nonblocking);
            assert!(j.open_capacity);
            assert!(!j.in_flight);
            assert!(!j.active_sequence);
            assert!(j.obs_preserves);
            assert!(j.read_preserves);
            assert_eq!(j.streak, Streak::Two);
            let since = j.bound_since.unwrap_or(j.first);
            assert!(since >= 0 && since <= j.now);
            assert!(j.first >= since && j.first <= j.now);
            assert!(j.last_result >= 0 && j.last_result <= j.now);
            assert!(j.started >= 0 && j.started <= j.now);
            assert!(j.now - since >= 14 * 86_400);
            let origin_ok = j.last_origin_ok.unwrap();
            assert!(origin_ok >= 0 && origin_ok <= j.now && j.now - origin_ok <= 86_400);
            if let Some(job_ok) = j.last_job_ok {
                assert!(job_ok >= 0 && job_ok <= j.now && j.now - job_ok >= 7 * 86_400);
            }
        }
        if !j.nonblocking || !j.open_capacity || !j.pending_job || !j.no_tx || j.in_flight {
            assert_eq!(out, Decay::Ordinary);
        }
        kani::cover!(out == Decay::Retired && j.last_job_ok.is_none());
        kani::cover!(out == Decay::Retired && j.last_job_ok.is_some());
        kani::cover!(matches!(out, Decay::Paced(21_600, _)));
        kani::cover!(matches!(out, Decay::Paced(86_400, _)));
        kani::cover!(out == Decay::Ordinary && j.now < 0);
        kani::cover!(matches!(out, Decay::Paced(86_400, _)) && j.last_origin_ok.is_none());
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_cadence() {
        let j1 = any_job();
        let now2: i64 = kani::any();
        kani::assume(now2 >= j1.now);
        let j2 = Job { now: now2, ..j1 };
        let d1 = decay(&j1);
        let d2 = decay(&j2);
        if let Decay::Paced(c1, due1) = d1 {
            assert!(c1 == 21_600 || c1 == 86_400);
            assert!(due1 >= j1.started.saturating_add(c1));
            assert!(due1 <= j1.started.saturating_add(c1).saturating_add(300));
            if let Decay::Paced(c2, due2) = d2 {
                assert!(c1 <= c2);
                assert!(due1 <= due2);
            }
        }
        kani::cover!(
            matches!(d1, Decay::Paced(21_600, _)) && matches!(d2, Decay::Paced(86_400, _))
        );
        kani::cover!(
            matches!(d1, Decay::Paced(21_600, _)) && matches!(d2, Decay::Paced(21_600, _))
        );
        kani::cover!(
            matches!(d1, Decay::Paced(86_400, _)) && matches!(d2, Decay::Paced(86_400, _))
        );
        kani::cover!(matches!(d1, Decay::Paced(_, i64::MAX)));
        kani::cover!(matches!(d1, Decay::Paced(_, _)) && j1.jitter > 300);
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_settlement() {
        let s = any_settlement();
        let out = closed(s);
        let expected = s.confirmed
            && s.tx
            && match (s.epoch, s.latest) {
                (Some(epoch), Some(latest)) => {
                    let epoch_ok = if epoch <= u64::MAX - 4 {
                        latest >= epoch && latest - epoch >= 4
                    } else {
                        latest == u64::MAX
                    };
                    let time_ok = i128::from(s.now) - i128::from(s.updated) >= 21_600;
                    epoch_ok && time_ok
                }
                _ => false,
            };
        assert_eq!(out, expected);
        if out {
            assert!(s.confirmed && s.tx);
            let epoch = s.epoch.unwrap();
            let latest = s.latest.unwrap();
            assert!(latest >= epoch.saturating_add(4));
            assert!(s.now >= s.updated && s.now.saturating_sub(s.updated) >= 21_600);
        }
        if !s.confirmed || !s.tx || s.epoch.is_none() || s.latest.is_none() || s.now < s.updated {
            assert!(!out);
        }
        kani::cover!(out);
        kani::cover!(out && s.epoch == Some(u64::MAX) && s.latest == Some(u64::MAX));
        kani::cover!(
            !out && s.confirmed && s.tx && s.epoch == Some(u64::MAX) && s.latest == Some(u64::MAX)
        );
        kani::cover!(
            !out && s.confirmed
                && s.tx
                && s.epoch == Some(u64::MAX)
                && s.latest == Some(u64::MAX - 1)
                && s.now.saturating_sub(s.updated) >= 21_600
        );
        kani::cover!(out && s.updated < 0);
        kani::cover!(out && s.updated == i64::MIN && s.now == 0);
        kani::cover!(!out && s.confirmed && s.tx && s.updated < 0);
        kani::cover!(!out && s.confirmed && s.tx && s.now < s.updated);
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

    #[kani::proof]
    #[kani::unwind(1)]
    fn r_send() {
        let d = any_dispatch();
        let admitted = admit(&d);
        let sent = send(&d);
        assert_eq!(
            admitted,
            d.authority
                && d.account
                && d.lane
                && d.generation
                && d.revision
                && d.work_current
                && d.enabled
                && d.permit
                && d.deadline
                && d.cadence
                && d.floor
                && d.capacity
                && d.risk
        );
        assert_eq!(sent, admitted && d.committed && d.witness);
        if sent {
            assert!(admitted);
        }
        kani::cover!(sent);
        kani::cover!(admitted && !sent && !d.committed);
        kani::cover!(admitted && !sent && !d.witness);
        kani::cover!(!admitted && d.committed && d.witness);
    }
}
