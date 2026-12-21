#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    #[allow(dead_code)]
    Absent,
    #[allow(dead_code)]
    IndexOnly,
    #[allow(dead_code)]
    VisibleUncertain,
    VisibleDurable,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arbiter {
    Missing,
    Void,
    Claim,
    Corrupt,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimBinding {
    Matching,
    Foreign,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Waiter {
    Alive,
    Dead,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseObs {
    Missing,
    BoundOnTime,
    BoundLate,
    Malformed,
    Unbound,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Terminal {
    None,
    Done,
    Late,
    Void,
    Abandoned,
    Corrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplayRelation {
    Identical,
    Different,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeBand {
    Claimable,
    PastClaimCutoff,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeoutPolicy {
    Free,
    Hold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IoOutcome {
    Durable,
    NotCreated,
    VisibleUncertain,
    AlreadyExists,
    FailedUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CleanupPhase {
    #[allow(dead_code)]
    Live,
    TombstoneDurable,
    LiveEntriesRemoved,
    DependenciesRemoved,
    DependenciesSynced,
    TombstoneRemoved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CleanupOutcome {
    Unlinked,
    AlreadyAbsent,
    Synced,
    #[allow(dead_code)]
    Failed,
    #[allow(dead_code)]
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Observation {
    pub publication: Publication,
    pub arbiter: Arbiter,
    pub binding: ClaimBinding,
    pub waiter: Waiter,
    pub response: ResponseObs,
    pub terminal: Terminal,
    pub replay: ReplayRelation,
    pub time: TimeBand,
    pub policy: TimeoutPolicy,
    pub root_matches: bool,
    pub request_matches: bool,
    pub index_readable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishAction {
    NotStarted,
    Await,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimAction {
    Publish,
    ConfirmOwner,
    TooLate,
    Gone,
    Lost,
    Conflict,
    Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WithdrawAction {
    ProvenVoid,
    ClaimedOrUncertain,
    Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CollectAction {
    Wait,
    RecordDone,
    RecordLate,
    RejectUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplayAction {
    Acknowledge,
    Conflict,
    Void,
    Fault,
    Publish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoveryAction {
    Retain,
    VoidDead,
    TerminalizeLate,
    AbandonExpired,
    Quarantine,
    Refuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CleanupAction {
    Advance(CleanupPhase),
    RetrySamePhase,
    StopUncertain,
}

pub(crate) fn time_band(
    now: u64,
    cutoff: u64,
    expires: u64,
    min_claim: u64,
    monotonic_remaining: u64,
) -> TimeBand {
    let wall_remaining = expires.saturating_sub(now);
    if wall_remaining == 0 || monotonic_remaining == 0 {
        TimeBand::Expired
    } else if now >= cutoff || wall_remaining < min_claim || monotonic_remaining <= min_claim {
        TimeBand::PastClaimCutoff
    } else {
        TimeBand::Claimable
    }
}

fn identified(o: Observation) -> bool {
    o.root_matches && o.request_matches && o.index_readable
}

fn faulty(o: Observation) -> bool {
    !identified(o)
        || matches!(o.arbiter, Arbiter::Corrupt | Arbiter::Unreadable)
        || o.terminal == Terminal::Corrupt
        || matches!(
            o.response,
            ResponseObs::Malformed | ResponseObs::Unbound | ResponseObs::Unreadable
        )
}

fn live(o: Observation) -> bool {
    o.publication == Publication::VisibleDurable && o.terminal == Terminal::None
}

pub(crate) fn classify_publish(outcome: IoOutcome) -> PublishAction {
    match outcome {
        IoOutcome::NotCreated => PublishAction::NotStarted,
        IoOutcome::Durable => PublishAction::Await,
        _ => PublishAction::Unknown,
    }
}

pub(crate) fn claim_action(o: Observation) -> ClaimAction {
    if faulty(o) || o.binding == ClaimBinding::Unknown {
        ClaimAction::Fault
    } else if !live(o) || o.arbiter == Arbiter::Void {
        ClaimAction::Gone
    } else if o.arbiter == Arbiter::Claim {
        if o.binding == ClaimBinding::Matching {
            ClaimAction::ConfirmOwner
        } else {
            ClaimAction::Lost
        }
    } else if o.binding == ClaimBinding::Foreign || o.response != ResponseObs::Missing {
        ClaimAction::Conflict
    } else if o.waiter != Waiter::Alive {
        ClaimAction::Gone
    } else if o.time != TimeBand::Claimable {
        ClaimAction::TooLate
    } else {
        ClaimAction::Publish
    }
}

pub(crate) fn withdraw_action(o: Observation, publish_result: IoOutcome) -> WithdrawAction {
    if faulty(o) || !live(o) {
        WithdrawAction::Fault
    } else if o.arbiter == Arbiter::Claim
        || o.response != ResponseObs::Missing
        || publish_result != IoOutcome::Durable
    {
        WithdrawAction::ClaimedOrUncertain
    } else {
        WithdrawAction::ProvenVoid
    }
}

pub(crate) fn collect_action(o: Observation) -> CollectAction {
    if faulty(o)
        || !live(o)
        || o.waiter != Waiter::Alive
        || o.arbiter == Arbiter::Void
        || (o.arbiter == Arbiter::Claim && o.binding != ClaimBinding::Matching)
    {
        CollectAction::RejectUnknown
    } else if o.response == ResponseObs::Missing {
        CollectAction::Wait
    } else if o.arbiter != Arbiter::Claim {
        CollectAction::RejectUnknown
    } else if o.response == ResponseObs::BoundOnTime {
        CollectAction::RecordDone
    } else {
        CollectAction::RecordLate
    }
}

pub(crate) fn replay_action(o: Observation) -> ReplayAction {
    if faulty(o) {
        ReplayAction::Fault
    } else if matches!(o.terminal, Terminal::Void | Terminal::Abandoned)
        || o.arbiter == Arbiter::Void
    {
        ReplayAction::Void
    } else if o.arbiter != Arbiter::Claim || o.binding != ClaimBinding::Matching {
        ReplayAction::Fault
    } else if o.response != ResponseObs::Missing || o.terminal != Terminal::None {
        match o.replay {
            ReplayRelation::Identical => ReplayAction::Acknowledge,
            ReplayRelation::Different => ReplayAction::Conflict,
            ReplayRelation::Unknown => ReplayAction::Fault,
        }
    } else if live(o) {
        ReplayAction::Publish
    } else {
        ReplayAction::Void
    }
}

pub(crate) fn recovery_action(o: Observation, operator_confirmed: bool) -> RecoveryAction {
    if !identified(o) || o.terminal == Terminal::Corrupt || o.arbiter == Arbiter::Unreadable {
        RecoveryAction::Quarantine
    } else if !live(o) || o.waiter != Waiter::Dead {
        if operator_confirmed {
            RecoveryAction::Refuse
        } else {
            RecoveryAction::Retain
        }
    } else if faulty(o) {
        if operator_confirmed
            && o.time == TimeBand::Expired
            && matches!(o.arbiter, Arbiter::Claim | Arbiter::Corrupt)
        {
            RecoveryAction::AbandonExpired
        } else {
            RecoveryAction::Quarantine
        }
    } else if o.arbiter != Arbiter::Claim {
        if o.response == ResponseObs::Missing {
            RecoveryAction::VoidDead
        } else {
            RecoveryAction::Quarantine
        }
    } else if o.binding != ClaimBinding::Matching {
        RecoveryAction::Quarantine
    } else if o.response != ResponseObs::Missing {
        RecoveryAction::TerminalizeLate
    } else if o.time == TimeBand::Expired && (o.policy == TimeoutPolicy::Free || operator_confirmed)
    {
        RecoveryAction::AbandonExpired
    } else if operator_confirmed {
        RecoveryAction::Refuse
    } else {
        RecoveryAction::Retain
    }
}

pub(crate) fn cleanup_step(phase: CleanupPhase, outcome: CleanupOutcome) -> CleanupAction {
    use CleanupAction::{Advance, RetrySamePhase, StopUncertain};
    use CleanupOutcome::{AlreadyAbsent, Failed, Synced, Unlinked};
    use CleanupPhase::*;
    match (phase, outcome) {
        (Live | TombstoneRemoved, _) => StopUncertain,
        (TombstoneDurable, Unlinked | AlreadyAbsent) => Advance(LiveEntriesRemoved),
        (LiveEntriesRemoved, Unlinked | AlreadyAbsent) => Advance(DependenciesRemoved),
        (DependenciesRemoved, Synced) => Advance(DependenciesSynced),
        (DependenciesSynced, Unlinked | AlreadyAbsent) => Advance(TombstoneRemoved),
        (_, Failed) => RetrySamePhase,
        _ => StopUncertain,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct ProtocolState {
    pub obs: Observation,
    pub phase: CleanupPhase,
    pub ever_claimed: bool,
    pub ever_visible: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Event {
    Publish(IoOutcome, u8, u8),
    Claim(IoOutcome),
    Withdraw(IoOutcome),
    Respond,
    Collect,
    Crash,
    Timeout,
    Recover(bool),
    Cleanup(CleanupOutcome),
}

#[allow(dead_code)]
pub(crate) fn terminal_fence(o: Observation) -> bool {
    o.terminal != Terminal::None || o.publication == Publication::Retired
}

#[allow(dead_code)]
pub(crate) fn supported_state(s: ProtocolState) -> bool {
    use CleanupPhase::*;
    let o = s.obs;
    if !s.ever_visible {
        return !s.ever_claimed
            && matches!(o.publication, Publication::Absent | Publication::IndexOnly)
            && s.phase == Live
            && o.terminal == Terminal::None
            && o.arbiter == Arbiter::Missing
            && o.response == ResponseObs::Missing;
    }
    if matches!(
        s.phase,
        DependenciesRemoved | DependenciesSynced | TombstoneRemoved
    ) {
        return o.publication == Publication::Retired
            && o.arbiter == Arbiter::Missing
            && o.response == ResponseObs::Missing
            && match s.phase {
                TombstoneRemoved => o.terminal == Terminal::None,
                _ => match o.terminal {
                    Terminal::Done | Terminal::Late => s.ever_claimed,
                    Terminal::Void => !s.ever_claimed,
                    Terminal::Abandoned => true,
                    _ => false,
                },
            };
    }
    if (o.arbiter == Arbiter::Claim) != s.ever_claimed {
        return false;
    }
    if s.phase == Live {
        return matches!(
            o.publication,
            Publication::VisibleDurable | Publication::VisibleUncertain
        ) && o.terminal == Terminal::None;
    }
    let publication = if s.phase == TombstoneDurable {
        Publication::VisibleDurable
    } else {
        Publication::Retired
    };
    o.publication == publication
        && match o.terminal {
            Terminal::Done => {
                s.ever_claimed
                    && o.binding == ClaimBinding::Matching
                    && o.response == ResponseObs::BoundOnTime
            }
            Terminal::Late => {
                s.ever_claimed
                    && o.binding == ClaimBinding::Matching
                    && matches!(
                        o.response,
                        ResponseObs::BoundOnTime | ResponseObs::BoundLate
                    )
            }
            Terminal::Void => o.arbiter == Arbiter::Void && o.response == ResponseObs::Missing,
            Terminal::Abandoned => {
                matches!(o.arbiter, Arbiter::Claim | Arbiter::Corrupt)
                    && o.waiter == Waiter::Dead
                    && o.time == TimeBand::Expired
            }
            _ => false,
        }
}

#[allow(dead_code)]
pub(crate) fn not_started(s: ProtocolState) -> bool {
    supported_state(s)
        && identified(s.obs)
        && !s.ever_claimed
        && (!s.ever_visible || (s.obs.arbiter == Arbiter::Void && s.obs.terminal == Terminal::Void))
}

pub(crate) const fn progress_rank(phase: CleanupPhase) -> u8 {
    match phase {
        CleanupPhase::Live => 5,
        CleanupPhase::TombstoneDurable => 4,
        CleanupPhase::LiveEntriesRemoved => 3,
        CleanupPhase::DependenciesRemoved => 2,
        CleanupPhase::DependenciesSynced => 1,
        CleanupPhase::TombstoneRemoved => 0,
    }
}

#[allow(dead_code)]
fn terminalize(s: &mut ProtocolState, terminal: Terminal) {
    s.obs.terminal = terminal;
    s.phase = CleanupPhase::TombstoneDurable;
    if terminal == Terminal::Void {
        s.obs.arbiter = Arbiter::Void;
    }
}

#[allow(dead_code)]
pub(crate) fn step_transition(mut s: ProtocolState, event: Event) -> ProtocolState {
    let o = s.obs;
    if !supported_state(s) || !identified(o) {
        return s;
    }
    match event {
        Event::Publish(outcome, occupied, capacity)
            if !s.ever_visible && occupied < capacity && o.waiter == Waiter::Alive =>
        {
            s.obs.publication = match classify_publish(outcome) {
                PublishAction::NotStarted => Publication::IndexOnly,
                PublishAction::Await => Publication::VisibleDurable,
                PublishAction::Unknown => Publication::VisibleUncertain,
            };
            s.ever_visible = s.obs.publication != Publication::IndexOnly;
        }
        Event::Claim(outcome) if claim_action(o) == ClaimAction::Publish => match outcome {
            IoOutcome::Durable | IoOutcome::VisibleUncertain => {
                s.obs.arbiter = Arbiter::Claim;
                s.ever_claimed = true;
                if outcome == IoOutcome::VisibleUncertain {
                    s.obs.binding = ClaimBinding::Unknown;
                }
            }
            IoOutcome::AlreadyExists | IoOutcome::FailedUnknown => {
                s.obs.arbiter = Arbiter::Unreadable
            }
            IoOutcome::NotCreated => {}
        },
        Event::Withdraw(outcome) => {
            if withdraw_action(o, outcome) == WithdrawAction::ProvenVoid {
                terminalize(&mut s, Terminal::Void);
            } else if live(o)
                && o.arbiter == Arbiter::Missing
                && o.response == ResponseObs::Missing
                && !matches!(outcome, IoOutcome::Durable | IoOutcome::NotCreated)
            {
                s.obs.arbiter = Arbiter::Unreadable;
            }
        }
        Event::Respond if replay_action(o) == ReplayAction::Publish => {
            s.obs.response = if o.time == TimeBand::Expired {
                ResponseObs::BoundLate
            } else {
                ResponseObs::BoundOnTime
            };
        }
        Event::Collect => match collect_action(o) {
            CollectAction::RecordDone => terminalize(&mut s, Terminal::Done),
            CollectAction::RecordLate => terminalize(&mut s, Terminal::Late),
            _ => {}
        },
        Event::Crash => s.obs.waiter = Waiter::Dead,
        Event::Timeout => s.obs.time = TimeBand::Expired,
        Event::Recover(confirmed) => match recovery_action(o, confirmed) {
            RecoveryAction::VoidDead => terminalize(&mut s, Terminal::Void),
            RecoveryAction::TerminalizeLate => terminalize(&mut s, Terminal::Late),
            RecoveryAction::AbandonExpired => terminalize(&mut s, Terminal::Abandoned),
            _ => {}
        },
        Event::Cleanup(outcome) => {
            if let CleanupAction::Advance(next) = cleanup_step(s.phase, outcome) {
                s.phase = next;
                match next {
                    CleanupPhase::LiveEntriesRemoved => s.obs.publication = Publication::Retired,
                    CleanupPhase::DependenciesRemoved => {
                        s.obs.arbiter = Arbiter::Missing;
                        s.obs.response = ResponseObs::Missing;
                    }
                    CleanupPhase::TombstoneRemoved => s.obs.terminal = Terminal::None,
                    _ => {}
                }
            }
        }
        _ => {}
    }
    s
}

#[cfg(any(test, kani))]
fn fresh() -> ProtocolState {
    ProtocolState {
        obs: Observation {
            publication: Publication::Absent,
            arbiter: Arbiter::Missing,
            binding: ClaimBinding::Matching,
            waiter: Waiter::Alive,
            response: ResponseObs::Missing,
            terminal: Terminal::None,
            replay: ReplayRelation::Unknown,
            time: TimeBand::Claimable,
            policy: TimeoutPolicy::Free,
            root_matches: true,
            request_matches: true,
            index_readable: true,
        },
        phase: CleanupPhase::Live,
        ever_claimed: false,
        ever_visible: false,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn pick<T: Copy, const N: usize>(choices: [T; N]) -> T {
        choices[usize::from(kani::any::<u8>()) % N]
    }

    fn any_io() -> IoOutcome {
        use IoOutcome::*;
        pick([
            Durable,
            NotCreated,
            VisibleUncertain,
            AlreadyExists,
            FailedUnknown,
        ])
    }

    fn any_cleanup() -> CleanupOutcome {
        use CleanupOutcome::*;
        pick([Unlinked, AlreadyAbsent, Synced, Failed, Uncertain])
    }

    fn any_obs() -> Observation {
        Observation {
            publication: pick([
                Publication::Absent,
                Publication::IndexOnly,
                Publication::VisibleUncertain,
                Publication::VisibleDurable,
                Publication::Retired,
            ]),
            arbiter: pick([
                Arbiter::Missing,
                Arbiter::Void,
                Arbiter::Claim,
                Arbiter::Corrupt,
                Arbiter::Unreadable,
            ]),
            binding: pick([
                ClaimBinding::Matching,
                ClaimBinding::Foreign,
                ClaimBinding::Unknown,
            ]),
            waiter: pick([Waiter::Alive, Waiter::Dead, Waiter::Unknown]),
            response: pick([
                ResponseObs::Missing,
                ResponseObs::BoundOnTime,
                ResponseObs::BoundLate,
                ResponseObs::Malformed,
                ResponseObs::Unbound,
                ResponseObs::Unreadable,
            ]),
            terminal: pick([
                Terminal::None,
                Terminal::Done,
                Terminal::Late,
                Terminal::Void,
                Terminal::Abandoned,
                Terminal::Corrupt,
            ]),
            replay: pick([
                ReplayRelation::Identical,
                ReplayRelation::Different,
                ReplayRelation::Unknown,
            ]),
            time: pick([
                TimeBand::Claimable,
                TimeBand::PastClaimCutoff,
                TimeBand::Expired,
            ]),
            policy: pick([TimeoutPolicy::Free, TimeoutPolicy::Hold]),
            root_matches: kani::any(),
            request_matches: kani::any(),
            index_readable: kani::any(),
        }
    }

    #[kani::proof]
    fn sp_publish_conservation() {
        let io = any_io();
        let action = classify_publish(io);
        let s = step_transition(fresh(), Event::Publish(io, 0, 1));
        assert_eq!(
            action == PublishAction::NotStarted,
            io == IoOutcome::NotCreated
        );
        assert_eq!(not_started(s), action == PublishAction::NotStarted);
        assert_eq!(s.ever_visible, io != IoOutcome::NotCreated);
        kani::cover!(action == PublishAction::NotStarted);
        kani::cover!(io == IoOutcome::VisibleUncertain && action == PublishAction::Unknown);
        kani::cover!(io == IoOutcome::FailedUnknown && action == PublishAction::Unknown);
        kani::cover!(action == PublishAction::Await);
    }

    #[kani::proof]
    fn sp_claim_void_race() {
        let mut s = step_transition(fresh(), Event::Publish(IoOutcome::Durable, 0, 1));
        if kani::any() {
            s.obs.arbiter = Arbiter::Corrupt;
        }
        let claim = any_io();
        let void = any_io();
        let first: bool = kani::any();
        let (a, b) = if first {
            (Event::Claim(claim), Event::Withdraw(void))
        } else {
            (Event::Withdraw(void), Event::Claim(claim))
        };
        let mid = step_transition(s, a);
        let end = step_transition(mid, b);
        assert!(supported_state(end));
        if mid.obs.arbiter == Arbiter::Claim || mid.obs.arbiter == Arbiter::Void {
            assert_eq!(end, mid);
        }
        if end.ever_claimed || void != IoOutcome::Durable {
            assert!(!not_started(end));
        }
        kani::cover!(first && end.obs.arbiter == Arbiter::Claim && claim == IoOutcome::Durable);
        kani::cover!(!first && not_started(end));
        kani::cover!(
            first && claim == IoOutcome::AlreadyExists && end.obs.arbiter == Arbiter::Unreadable
        );
        kani::cover!(
            !first && void == IoOutcome::VisibleUncertain && end.obs.arbiter == Arbiter::Unreadable
        );
        kani::cover!(s.obs.arbiter == Arbiter::Corrupt && end == s);
    }

    #[kani::proof]
    fn sp_ownership_and_capacity() {
        let o = any_obs();
        let action = claim_action(o);
        if matches!(action, ClaimAction::Publish | ClaimAction::ConfirmOwner) {
            assert!(identified(o) && live(o));
            assert_eq!(o.binding, ClaimBinding::Matching);
        }
        if action == ClaimAction::Publish {
            assert_eq!(o.arbiter, Arbiter::Missing);
            assert_eq!(o.response, ResponseObs::Missing);
            assert_eq!(o.waiter, Waiter::Alive);
        }
        let mut s = fresh();
        s.obs.root_matches = o.root_matches;
        let occupied: u8 = kani::any();
        let capacity: u8 = kani::any();
        let next = step_transition(s, Event::Publish(IoOutcome::Durable, occupied, capacity));
        assert_eq!(next.ever_visible, o.root_matches && occupied < capacity);
        kani::cover!(o.root_matches && action == ClaimAction::Publish);
        kani::cover!(!o.root_matches && next == s && occupied < capacity);
        kani::cover!(o.binding == ClaimBinding::Foreign && action == ClaimAction::Conflict);
        kani::cover!(o.binding == ClaimBinding::Unknown && action == ClaimAction::Fault);
        kani::cover!(next.ever_visible && capacity - occupied == 1);
        kani::cover!(o.root_matches && occupied == capacity && next == s);
    }

    #[kani::proof]
    fn sp_deadline_edges() {
        let now: u64 = kani::any();
        let cutoff: u64 = kani::any();
        let expires: u64 = kani::any();
        let floor: u64 = kani::any();
        let mono: u64 = kani::any();
        let mut o = step_transition(fresh(), Event::Publish(IoOutcome::Durable, 0, 1)).obs;
        o.time = time_band(now, cutoff, expires, floor, mono);
        let allowed = claim_action(o) == ClaimAction::Publish;
        assert_eq!(
            allowed,
            now < cutoff && now < expires && expires - now >= floor && mono > floor
        );
        kani::cover!(allowed && cutoff - now == 1);
        kani::cover!(now == cutoff && o.time == TimeBand::PastClaimCutoff);
        kani::cover!(now > cutoff && now - cutoff == 1 && o.time == TimeBand::PastClaimCutoff);
        kani::cover!(
            now < cutoff && expires > now && expires - now < floor && mono > floor && !allowed
        );
        kani::cover!(now < cutoff && now < expires && mono == 0 && o.time == TimeBand::Expired);
        kani::cover!(now == u64::MAX && expires < now && !allowed);
    }

    #[kani::proof]
    fn sp_response_binding() {
        let o = any_obs();
        let result = collect_action(o);
        if matches!(
            result,
            CollectAction::RecordDone | CollectAction::RecordLate
        ) {
            assert!(identified(o) && live(o));
            assert_eq!(o.waiter, Waiter::Alive);
            assert_eq!(o.arbiter, Arbiter::Claim);
            assert_eq!(o.binding, ClaimBinding::Matching);
            assert_eq!(
                o.response,
                if result == CollectAction::RecordDone {
                    ResponseObs::BoundOnTime
                } else {
                    ResponseObs::BoundLate
                }
            );
        }
        let rejected = live(o)
            && o.waiter == Waiter::Alive
            && o.root_matches
            && o.index_readable
            && o.binding == ClaimBinding::Matching
            && result == CollectAction::RejectUnknown;
        let claimed = o.arbiter == Arbiter::Claim && rejected;
        kani::cover!(result == CollectAction::RecordDone);
        kani::cover!(claimed && !o.request_matches && o.response == ResponseObs::BoundOnTime);
        kani::cover!(claimed && o.request_matches && o.response == ResponseObs::Unbound);
        kani::cover!(claimed && o.request_matches && o.response == ResponseObs::Malformed);
        kani::cover!(
            rejected
                && o.request_matches
                && o.arbiter == Arbiter::Missing
                && o.response == ResponseObs::BoundOnTime
        );
        kani::cover!(result == CollectAction::RecordLate);
    }

    #[kani::proof]
    fn sp_replay_and_retirement() {
        let o = any_obs();
        let action = replay_action(o);
        if matches!(action, ReplayAction::Acknowledge | ReplayAction::Publish) {
            assert!(identified(o));
            assert_eq!(o.arbiter, Arbiter::Claim);
            assert_eq!(o.binding, ClaimBinding::Matching);
        }
        if action == ReplayAction::Acknowledge {
            assert_eq!(o.replay, ReplayRelation::Identical);
            assert!(o.response != ResponseObs::Missing || o.terminal != Terminal::None);
        }
        if action == ReplayAction::Publish {
            assert!(live(o));
            assert_eq!(o.response, ResponseObs::Missing);
        }
        let mut retired = o;
        retired.publication = Publication::Retired;
        retired.arbiter = Arbiter::Missing;
        assert!(!matches!(
            replay_action(retired),
            ReplayAction::Publish | ReplayAction::Acknowledge
        ));
        kani::cover!(action == ReplayAction::Acknowledge && live(o));
        kani::cover!(action == ReplayAction::Conflict);
        kani::cover!(action == ReplayAction::Acknowledge && o.terminal == Terminal::Late);
        kani::cover!(
            action == ReplayAction::Publish && replay_action(retired) == ReplayAction::Fault
        );
    }

    #[kani::proof]
    fn sp_recovery_policy() {
        let o = any_obs();
        let confirmed: bool = kani::any();
        let action = recovery_action(o, confirmed);
        if matches!(
            action,
            RecoveryAction::VoidDead
                | RecoveryAction::TerminalizeLate
                | RecoveryAction::AbandonExpired
        ) {
            assert!(identified(o) && live(o));
            assert_eq!(o.waiter, Waiter::Dead);
            let s = ProtocolState {
                obs: o,
                phase: CleanupPhase::Live,
                ever_claimed: o.arbiter == Arbiter::Claim,
                ever_visible: true,
            };
            let next = step_transition(s, Event::Recover(confirmed));
            assert!(supported_state(next));
            assert!(progress_rank(next.phase) < progress_rank(s.phase));
        }
        if action == RecoveryAction::AbandonExpired {
            assert_eq!(o.time, TimeBand::Expired);
            assert!(confirmed || o.policy == TimeoutPolicy::Free);
        }
        if action == RecoveryAction::VoidDead {
            assert!(matches!(o.arbiter, Arbiter::Void | Arbiter::Missing));
            assert_eq!(o.response, ResponseObs::Missing);
        }
        let expired = live(o)
            && o.arbiter == Arbiter::Claim
            && o.waiter == Waiter::Dead
            && o.time == TimeBand::Expired
            && o.response == ResponseObs::Missing
            && !confirmed;
        kani::cover!(o.arbiter == Arbiter::Missing && action == RecoveryAction::VoidDead);
        kani::cover!(
            expired && o.policy == TimeoutPolicy::Free && action == RecoveryAction::AbandonExpired
        );
        kani::cover!(
            expired && o.policy == TimeoutPolicy::Hold && action == RecoveryAction::Retain
        );
        kani::cover!(
            live(o) && o.waiter == Waiter::Alive && confirmed && action == RecoveryAction::Refuse
        );
        kani::cover!(!o.index_readable && action == RecoveryAction::Quarantine);
        kani::cover!(action == RecoveryAction::TerminalizeLate);
    }

    #[kani::proof]
    fn sp_reverse_cleanup() {
        use CleanupPhase::*;
        let phase = pick([
            Live,
            TombstoneDurable,
            LiveEntriesRemoved,
            DependenciesRemoved,
            DependenciesSynced,
            TombstoneRemoved,
        ]);
        let outcome = any_cleanup();
        let result = cleanup_step(phase, outcome);
        if let CleanupAction::Advance(next) = result {
            assert_eq!(progress_rank(next) + 1, progress_rank(phase));
            assert_ne!(phase, Live);
            if next == DependenciesSynced {
                assert_eq!(outcome, CleanupOutcome::Synced);
            } else {
                assert!(matches!(
                    outcome,
                    CleanupOutcome::Unlinked | CleanupOutcome::AlreadyAbsent
                ));
            }
            if next == TombstoneRemoved {
                assert_eq!(phase, DependenciesSynced);
            }
        }
        let interrupted =
            outcome == CleanupOutcome::Uncertain && result == CleanupAction::StopUncertain;
        kani::cover!(result == CleanupAction::Advance(TombstoneRemoved));
        kani::cover!(phase == TombstoneDurable && interrupted);
        kani::cover!(phase == LiveEntriesRemoved && interrupted);
        kani::cover!(phase == DependenciesRemoved && interrupted);
        kani::cover!(phase == DependenciesSynced && interrupted);
        kani::cover!(
            outcome == CleanupOutcome::AlreadyAbsent
                && result == CleanupAction::Advance(DependenciesRemoved)
        );
        kani::cover!(
            phase == LiveEntriesRemoved
                && outcome == CleanupOutcome::Failed
                && result == CleanupAction::RetrySamePhase
        );
        kani::cover!(
            phase == DependenciesRemoved
                && outcome == CleanupOutcome::Failed
                && result == CleanupAction::RetrySamePhase
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn sp_bounded_trace() {
        let mut s = fresh();
        s.obs.policy = pick([TimeoutPolicy::Free, TimeoutPolicy::Hold]);
        let mut competed = false;
        let mut crashed_after_response = false;
        for _ in 0..5 {
            let event = pick([
                Event::Publish(any_io(), 0, 1),
                Event::Claim(any_io()),
                Event::Withdraw(any_io()),
                Event::Respond,
                Event::Collect,
                Event::Crash,
                Event::Timeout,
                Event::Recover(kani::any()),
                Event::Cleanup(any_cleanup()),
            ]);
            let next = step_transition(s, event);
            assert!(supported_state(next));
            if s.ever_claimed {
                assert!(next.ever_claimed && !not_started(next));
            }
            if s.ever_visible {
                assert!(next.ever_visible);
            }
            if terminal_fence(s.obs) {
                assert!(terminal_fence(next.obs));
            }
            if next.phase != s.phase {
                assert!(progress_rank(next.phase) < progress_rank(s.phase));
            }
            if event == Event::Withdraw(IoOutcome::Durable) && s.ever_claimed {
                assert_eq!(next, s);
                competed = true;
            }
            if event == Event::Crash && s.obs.response == ResponseObs::BoundOnTime {
                crashed_after_response = true;
            }
            s = next;
        }
        kani::cover!(crashed_after_response && s.obs.terminal == Terminal::Late);
        kani::cover!(s.ever_visible && not_started(s));
        kani::cover!(competed && !not_started(s));
        kani::cover!(s.obs.terminal == Terminal::Late && s.obs.response == ResponseObs::BoundLate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> ProtocolState {
        step_transition(fresh(), Event::Publish(IoOutcome::Durable, 0, 1))
    }

    #[test]
    fn proof_identity_is_not_a_replacement_lease() {
        let mut o = pending().obs;
        o.binding = ClaimBinding::Foreign;
        assert_eq!(claim_action(o), ClaimAction::Conflict);
        o.arbiter = Arbiter::Claim;
        assert_eq!(claim_action(o), ClaimAction::Lost);
        o.binding = ClaimBinding::Unknown;
        assert_eq!(claim_action(o), ClaimAction::Fault);
        o.binding = ClaimBinding::Matching;
        o.time = TimeBand::Expired;
        assert_eq!(claim_action(o), ClaimAction::ConfirmOwner);
    }

    #[test]
    fn hold_expiry_requires_dead_waiter_and_confirmation() {
        let mut s = step_transition(pending(), Event::Claim(IoOutcome::Durable));
        s.obs.policy = TimeoutPolicy::Hold;
        s = step_transition(s, Event::Timeout);
        assert_eq!(step_transition(s, Event::Recover(true)), s);
        s = step_transition(s, Event::Crash);
        assert_eq!(step_transition(s, Event::Recover(false)), s);
        let end = step_transition(s, Event::Recover(true));
        assert_eq!(end.obs.terminal, Terminal::Abandoned);
        assert!(!not_started(end));
    }

    #[test]
    fn unreadable_index_cannot_prove_absence() {
        let mut o = pending().obs;
        o.index_readable = false;
        assert_eq!(
            withdraw_action(o, IoOutcome::Durable),
            WithdrawAction::Fault
        );
        assert_eq!(claim_action(o), ClaimAction::Fault);
        o.waiter = Waiter::Dead;
        assert_eq!(recovery_action(o, false), RecoveryAction::Quarantine);
    }

    #[test]
    fn stale_authorization_does_not_survive_reverse_gc() {
        let mut s = step_transition(pending(), Event::Claim(IoOutcome::Durable));
        assert_eq!(replay_action(s.obs), ReplayAction::Publish);
        s = step_transition(s, Event::Timeout);
        s = step_transition(s, Event::Crash);
        s = step_transition(s, Event::Recover(false));
        s = step_transition(s, Event::Cleanup(CleanupOutcome::Unlinked));
        assert_eq!(
            step_transition(s, Event::Cleanup(CleanupOutcome::Failed)),
            s
        );
        s = step_transition(s, Event::Cleanup(CleanupOutcome::AlreadyAbsent));
        assert_eq!(s.phase, CleanupPhase::DependenciesRemoved);
        assert_eq!(
            step_transition(s, Event::Cleanup(CleanupOutcome::Unlinked)),
            s
        );
        s = step_transition(s, Event::Cleanup(CleanupOutcome::Synced));
        s = step_transition(s, Event::Cleanup(CleanupOutcome::Unlinked));
        assert_eq!(s.phase, CleanupPhase::TombstoneRemoved);
        assert!(terminal_fence(s.obs));
        assert!(!not_started(s));
        assert_eq!(step_transition(s, Event::Respond), s);
        s.obs.arbiter = Arbiter::Claim;
        assert_eq!(replay_action(s.obs), ReplayAction::Void);
    }

    #[test]
    fn done_needs_bound_response_and_committed_claim() {
        let mut o = pending().obs;
        o.response = ResponseObs::BoundOnTime;
        assert_eq!(collect_action(o), CollectAction::RejectUnknown);
        o.arbiter = Arbiter::Claim;
        assert_eq!(collect_action(o), CollectAction::RecordDone);
        o.response = ResponseObs::Unbound;
        assert_eq!(collect_action(o), CollectAction::RejectUnknown);
        o.response = ResponseObs::BoundLate;
        assert_eq!(collect_action(o), CollectAction::RecordLate);
        o.terminal = Terminal::Late;
        o.response = ResponseObs::BoundOnTime;
        assert_eq!(collect_action(o), CollectAction::RejectUnknown);
    }

    #[test]
    fn cutoff_and_monotonic_budget_are_both_strict() {
        assert_eq!(time_band(9, 10, 15, 5, 6), TimeBand::Claimable);
        assert_eq!(time_band(10, 10, 15, 5, 6), TimeBand::PastClaimCutoff);
        assert_eq!(time_band(9, 10, 15, 5, 5), TimeBand::PastClaimCutoff);
        assert_eq!(time_band(9, 10, 15, 5, 0), TimeBand::Expired);
        assert_eq!(time_band(u64::MAX, 10, 15, 5, 6), TimeBand::Expired);
    }
}
