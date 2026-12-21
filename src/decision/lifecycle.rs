#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    None,
    Prepared,
    Quiescing,
    Converting,
    RuntimeReady,
    Restoring,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Selection {
    Source,
    Target,
    Same,
    Foreign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Conversion {
    Compatible,
    Needed,
    Decision,
    Approved,
    JournalReady,
    ConfigCommitted,
    SealedComplete,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shift {
    Exact,
    Uniform,
    PartialRefresh,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Init {
    Fresh,
    PrivateReady,
    Published,
    Bound,
    Established,
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
    Inspect,
    Rejected,
    Validated,
    Inherited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Hold,
    AwaitDecision,
    AdoptAndRepreview,
    Quiesce,
    Pause,
    Switch,
    Convert,
    Resume,
    FinishShift,
    MarkReady,
    Restore,
    VerifyComplete,
    ClearSource,
    ClearTarget,
    ClearComplete,
    Initialize,
    Publish,
    Bind,
    MarkEstablished,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct State {
    pub phase: Phase,
    pub selected: Selection,
    pub conversion: Conversion,
    pub shift: Shift,
    pub init: Init,
    pub cancelled: bool,
    pub pause_pending: bool,
    pub decision: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub lease: bool,
    pub nonce: bool,
    pub pins: bool,
    pub compatible: bool,
    pub authority: bool,
    pub approved: bool,
    pub stopped: bool,
    pub inputs: bool,
    pub definitions: bool,
    pub loaded: bool,
    pub ready: bool,
    pub owned_pause: bool,
    pub source_unchanged: bool,
    pub no_seal: bool,
    pub exact_destination: bool,
    pub shift_proven: bool,
    pub explicit_resume: bool,
    pub absent_binding: bool,
    pub empty_marker: bool,
    pub absent_final: bool,
    pub active_intent_current: bool,
}

fn is_committed(conversion: Conversion) -> bool {
    matches!(
        conversion,
        Conversion::JournalReady | Conversion::ConfigCommitted | Conversion::SealedComplete
    )
}

pub(crate) fn cancel(old: bool, command: Mutation, lease: bool, nonce: bool) -> bool {
    old || (matches!(command, Mutation::Validated) && lease && nonce)
}

pub(crate) fn startup(s: State, e: &Evidence) -> bool {
    match s.phase {
        Phase::None => e.pins && e.compatible && e.authority && e.loaded && e.ready,
        Phase::RuntimeReady | Phase::Restoring | Phase::Complete => {
            matches!(s.selected, Selection::Target | Selection::Same)
                && e.pins
                && e.compatible
                && e.authority
                && e.definitions
                && e.loaded
                && e.ready
        }
        Phase::Prepared | Phase::Quiescing | Phase::Converting => false,
    }
}

pub(crate) fn initialize(s: State, e: &Evidence) -> Step {
    match s.init {
        Init::Fresh => {
            if e.stopped && e.absent_final && e.absent_binding && e.empty_marker && e.no_seal {
                Step::Initialize
            } else {
                Step::Hold
            }
        }
        Init::PrivateReady => {
            if e.stopped && e.absent_final && e.absent_binding && e.empty_marker {
                Step::Publish
            } else {
                Step::Hold
            }
        }
        Init::Published => {
            if e.stopped && e.absent_binding && e.empty_marker && e.authority {
                Step::Bind
            } else {
                Step::Hold
            }
        }
        Init::Bound => {
            if e.stopped && e.authority && e.exact_destination {
                Step::MarkEstablished
            } else {
                Step::Hold
            }
        }
        Init::Established => {
            if e.authority && e.exact_destination {
                Step::Ready
            } else {
                Step::Hold
            }
        }
        Init::Broken => Step::Hold,
    }
}

pub(crate) fn migration(s: State, e: &Evidence) -> Step {
    match s.conversion {
        Conversion::Compatible => {
            if e.authority && e.exact_destination && e.no_seal && s.shift == Shift::Exact {
                Step::Ready
            } else if s.shift == Shift::Uniform && e.shift_proven && e.no_seal && e.stopped {
                Step::AdoptAndRepreview
            } else {
                Step::Hold
            }
        }
        Conversion::Needed | Conversion::Decision => {
            if !e.no_seal {
                Step::Hold
            } else if s.shift == Shift::Uniform && e.shift_proven && e.stopped {
                Step::AdoptAndRepreview
            } else if e.stopped && e.authority && e.exact_destination && s.shift == Shift::Exact {
                Step::AwaitDecision
            } else {
                Step::Hold
            }
        }
        Conversion::Approved => {
            if !e.no_seal {
                Step::Hold
            } else if e.stopped
                && e.approved
                && e.authority
                && e.exact_destination
                && s.shift == Shift::Exact
            {
                Step::Convert
            } else if e.stopped && s.shift == Shift::Uniform && e.shift_proven {
                Step::AdoptAndRepreview
            } else {
                Step::Hold
            }
        }
        Conversion::JournalReady | Conversion::ConfigCommitted => {
            if e.stopped
                && e.approved
                && e.authority
                && e.explicit_resume
                && ((s.shift == Shift::Exact && e.exact_destination)
                    || (s.shift == Shift::Uniform && e.shift_proven))
            {
                Step::Resume
            } else {
                Step::Hold
            }
        }
        Conversion::SealedComplete => {
            if e.stopped
                && e.approved
                && e.authority
                && matches!(s.shift, Shift::Uniform | Shift::PartialRefresh)
                && e.shift_proven
            {
                Step::FinishShift
            } else if e.authority && e.exact_destination && s.shift == Shift::Exact {
                Step::Ready
            } else {
                Step::Hold
            }
        }
        Conversion::Conflict => Step::Hold,
    }
}

pub(crate) fn advance(s: State, e: &Evidence) -> Step {
    if !e.lease
        || !e.nonce
        || !e.pins
        || !e.authority
        || s.selected == Selection::Foreign
        || s.shift == Shift::Unsupported
    {
        return Step::Hold;
    }

    match s.phase {
        Phase::None => {
            if s.init != Init::Established {
                initialize(s, e)
            } else {
                migration(s, e)
            }
        }
        Phase::Prepared => {
            if !matches!(s.selected, Selection::Source | Selection::Same) {
                return Step::Hold;
            }
            if s.cancelled {
                if !is_committed(s.conversion) && e.no_seal && e.source_unchanged {
                    Step::ClearSource
                } else {
                    Step::Hold
                }
            } else if is_committed(s.conversion)
                || s.conversion == Conversion::Conflict
                || !e.inputs
                || !e.no_seal
            {
                Step::Hold
            } else if s.shift == Shift::Uniform && e.shift_proven && e.stopped {
                Step::AdoptAndRepreview
            } else if s.shift == Shift::Exact && e.exact_destination {
                Step::Quiesce
            } else {
                Step::Hold
            }
        }
        Phase::Quiescing => {
            if !matches!(s.selected, Selection::Source | Selection::Same) {
                return Step::Hold;
            }
            if s.cancelled {
                if !is_committed(s.conversion) && e.no_seal && e.source_unchanged {
                    Step::ClearSource
                } else {
                    Step::Hold
                }
            } else if is_committed(s.conversion)
                || s.conversion == Conversion::Conflict
                || !e.inputs
                || !e.no_seal
            {
                Step::Hold
            } else if !e.stopped {
                Step::Quiesce
            } else if s.shift == Shift::Uniform && e.shift_proven {
                Step::AdoptAndRepreview
            } else if s.shift != Shift::Exact || !e.exact_destination {
                Step::Hold
            } else if s.pause_pending && !e.owned_pause {
                Step::Pause
            } else {
                Step::Switch
            }
        }
        Phase::Converting => {
            if s.selected == Selection::Source {
                if s.cancelled {
                    if !is_committed(s.conversion) && e.no_seal && e.source_unchanged {
                        Step::ClearSource
                    } else {
                        Step::Hold
                    }
                } else if is_committed(s.conversion)
                    || s.conversion == Conversion::Conflict
                    || !e.inputs
                    || !e.no_seal
                    || !e.stopped
                {
                    Step::Hold
                } else if s.shift == Shift::Uniform && e.shift_proven {
                    Step::AdoptAndRepreview
                } else if s.shift == Shift::Exact && e.exact_destination {
                    Step::Switch
                } else {
                    Step::Hold
                }
            } else if s.cancelled {
                match s.conversion {
                    Conversion::Compatible => {
                        if e.no_seal
                            && e.compatible
                            && e.stopped
                            && s.shift == Shift::Exact
                            && e.exact_destination
                        {
                            if s.decision {
                                if e.source_unchanged {
                                    Step::ClearSource
                                } else {
                                    Step::Hold
                                }
                            } else if e.definitions && e.loaded {
                                Step::ClearTarget
                            } else {
                                Step::Switch
                            }
                        } else if e.no_seal
                            && s.shift == Shift::Uniform
                            && e.shift_proven
                            && e.stopped
                        {
                            Step::AdoptAndRepreview
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::Needed | Conversion::Decision => {
                        if !e.no_seal || !e.stopped {
                            Step::Hold
                        } else if s.decision && e.source_unchanged {
                            Step::ClearSource
                        } else if s.shift == Shift::Uniform && e.shift_proven {
                            Step::AdoptAndRepreview
                        } else if s.shift == Shift::Exact && e.exact_destination {
                            Step::AwaitDecision
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::Approved => {
                        if !e.no_seal || !e.stopped {
                            Step::Hold
                        } else if e.approved && s.shift == Shift::Exact && e.exact_destination {
                            Step::Convert
                        } else if s.decision && e.source_unchanged {
                            Step::ClearSource
                        } else if s.shift == Shift::Uniform && e.shift_proven {
                            Step::AdoptAndRepreview
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::JournalReady | Conversion::ConfigCommitted => migration(s, e),
                    Conversion::SealedComplete => {
                        if e.stopped
                            && e.approved
                            && matches!(s.shift, Shift::Uniform | Shift::PartialRefresh)
                            && e.shift_proven
                        {
                            Step::FinishShift
                        } else if !e.compatible
                            && e.approved
                            && e.explicit_resume
                            && e.stopped
                            && s.shift == Shift::Exact
                            && e.exact_destination
                        {
                            Step::Resume
                        } else if e.compatible && s.shift == Shift::Exact && e.exact_destination {
                            if e.definitions && e.loaded {
                                Step::ClearTarget
                            } else if e.stopped {
                                Step::Switch
                            } else {
                                Step::Hold
                            }
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::Conflict => Step::Hold,
                }
            } else {
                match s.conversion {
                    Conversion::Compatible => {
                        if e.no_seal
                            && e.stopped
                            && e.inputs
                            && e.compatible
                            && s.shift == Shift::Exact
                            && e.exact_destination
                        {
                            if e.definitions && e.loaded {
                                Step::MarkReady
                            } else {
                                Step::Switch
                            }
                        } else if e.no_seal
                            && e.stopped
                            && s.shift == Shift::Uniform
                            && e.shift_proven
                        {
                            Step::AdoptAndRepreview
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::Needed
                    | Conversion::Decision
                    | Conversion::Approved
                    | Conversion::JournalReady
                    | Conversion::ConfigCommitted => {
                        if !e.inputs {
                            Step::Hold
                        } else {
                            migration(s, e)
                        }
                    }
                    Conversion::SealedComplete => {
                        if e.stopped
                            && e.approved
                            && matches!(s.shift, Shift::Uniform | Shift::PartialRefresh)
                            && e.shift_proven
                        {
                            Step::FinishShift
                        } else if e.stopped
                            && e.inputs
                            && e.compatible
                            && s.shift == Shift::Exact
                            && e.exact_destination
                        {
                            if e.definitions && e.loaded {
                                Step::MarkReady
                            } else {
                                Step::Switch
                            }
                        } else {
                            Step::Hold
                        }
                    }
                    Conversion::Conflict => Step::Hold,
                }
            }
        }
        Phase::RuntimeReady => {
            if !matches!(s.selected, Selection::Target | Selection::Same)
                || !e.compatible
                || !e.definitions
                || !e.loaded
                || s.shift != Shift::Exact
                || !e.exact_destination
            {
                return Step::Hold;
            }
            if s.cancelled {
                Step::ClearTarget
            } else if !e.inputs {
                Step::Hold
            } else if e.active_intent_current {
                Step::Restore
            } else {
                Step::VerifyComplete
            }
        }
        Phase::Restoring => {
            if !matches!(s.selected, Selection::Target | Selection::Same)
                || !e.compatible
                || !e.definitions
                || !e.loaded
                || s.shift != Shift::Exact
                || !e.exact_destination
            {
                return Step::Hold;
            }
            if s.cancelled {
                Step::ClearTarget
            } else if !e.inputs {
                Step::Hold
            } else if e.ready {
                Step::VerifyComplete
            } else if e.active_intent_current {
                Step::Restore
            } else {
                Step::VerifyComplete
            }
        }
        Phase::Complete => {
            if !matches!(s.selected, Selection::Target | Selection::Same)
                || !e.compatible
                || !e.definitions
                || !e.loaded
                || s.shift != Shift::Exact
                || !e.exact_destination
            {
                return Step::Hold;
            }
            if s.cancelled {
                Step::ClearTarget
            } else {
                Step::ClearComplete
            }
        }
    }
}

#[test]
fn cancelled_target_respects_reselection_and_historical_authority() {
    let mut state = State {
        phase: Phase::Converting,
        selected: Selection::Target,
        conversion: Conversion::Compatible,
        shift: Shift::Exact,
        init: Init::Established,
        cancelled: true,
        pause_pending: false,
        decision: true,
    };
    let mut evidence = Evidence {
        lease: true,
        nonce: true,
        pins: true,
        compatible: true,
        authority: true,
        approved: false,
        stopped: true,
        inputs: true,
        definitions: true,
        loaded: true,
        ready: false,
        owned_pause: false,
        source_unchanged: true,
        no_seal: true,
        exact_destination: true,
        shift_proven: false,
        explicit_resume: false,
        absent_binding: false,
        empty_marker: false,
        absent_final: false,
        active_intent_current: false,
    };
    for loaded in [false, true] {
        evidence.loaded = loaded;
        evidence.source_unchanged = true;
        assert_eq!(advance(state, &evidence), Step::ClearSource);
        evidence.source_unchanged = false;
        assert_eq!(advance(state, &evidence), Step::Hold);
    }
    state.decision = false;
    state.conversion = Conversion::SealedComplete;
    evidence.compatible = false;
    evidence.no_seal = false;
    evidence.approved = true;
    evidence.explicit_resume = true;
    assert_eq!(advance(state, &evidence), Step::Resume);
    evidence.stopped = false;
    assert_eq!(advance(state, &evidence), Step::Hold);
    evidence.stopped = true;
    evidence.approved = false;
    assert_eq!(advance(state, &evidence), Step::Hold);
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Conversion, Evidence, Init, Mutation, Phase, Selection, Shift, State, Step, advance,
        cancel, initialize, is_committed, migration, startup,
    };

    fn any_phase() -> Phase {
        let v: u8 = kani::any();
        kani::assume(v < 7);
        match v {
            0 => Phase::None,
            1 => Phase::Prepared,
            2 => Phase::Quiescing,
            3 => Phase::Converting,
            4 => Phase::RuntimeReady,
            5 => Phase::Restoring,
            _ => Phase::Complete,
        }
    }

    fn any_selection() -> Selection {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => Selection::Source,
            1 => Selection::Target,
            2 => Selection::Same,
            _ => Selection::Foreign,
        }
    }

    fn any_conversion() -> Conversion {
        let v: u8 = kani::any();
        kani::assume(v < 8);
        match v {
            0 => Conversion::Compatible,
            1 => Conversion::Needed,
            2 => Conversion::Decision,
            3 => Conversion::Approved,
            4 => Conversion::JournalReady,
            5 => Conversion::ConfigCommitted,
            6 => Conversion::SealedComplete,
            _ => Conversion::Conflict,
        }
    }

    fn any_shift() -> Shift {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => Shift::Exact,
            1 => Shift::Uniform,
            2 => Shift::PartialRefresh,
            _ => Shift::Unsupported,
        }
    }

    fn any_init() -> Init {
        let v: u8 = kani::any();
        kani::assume(v < 6);
        match v {
            0 => Init::Fresh,
            1 => Init::PrivateReady,
            2 => Init::Published,
            3 => Init::Bound,
            4 => Init::Established,
            _ => Init::Broken,
        }
    }

    fn any_mutation() -> Mutation {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => Mutation::Inspect,
            1 => Mutation::Rejected,
            2 => Mutation::Validated,
            _ => Mutation::Inherited,
        }
    }

    fn any_state() -> State {
        State {
            phase: any_phase(),
            selected: any_selection(),
            conversion: any_conversion(),
            shift: any_shift(),
            init: any_init(),
            cancelled: kani::any(),
            pause_pending: kani::any(),
            decision: kani::any(),
        }
    }

    fn any_evidence() -> Evidence {
        Evidence {
            lease: kani::any(),
            nonce: kani::any(),
            pins: kani::any(),
            compatible: kani::any(),
            authority: kani::any(),
            approved: kani::any(),
            stopped: kani::any(),
            inputs: kani::any(),
            definitions: kani::any(),
            loaded: kani::any(),
            ready: kani::any(),
            owned_pause: kani::any(),
            source_unchanged: kani::any(),
            no_seal: kani::any(),
            exact_destination: kani::any(),
            shift_proven: kani::any(),
            explicit_resume: kani::any(),
            absent_binding: kani::any(),
            empty_marker: kani::any(),
            absent_final: kani::any(),
            active_intent_current: kani::any(),
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_cancel() {
        let old: bool = kani::any();
        let command = any_mutation();
        let lease: bool = kani::any();
        let nonce: bool = kani::any();
        let next = cancel(old, command, lease, nonce);
        kani::cover!(next);
        kani::cover!(!next);
        kani::cover!(!old && next);
        if old {
            assert!(next);
        }
        if matches!(
            command,
            Mutation::Inspect | Mutation::Rejected | Mutation::Inherited
        ) {
            assert_eq!(next, old);
        }
        if !lease || !nonce {
            assert_eq!(next, old);
        }
        if !old && next {
            assert_eq!(command, Mutation::Validated);
            assert!(lease && nonce);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_startup() {
        let s = any_state();
        let e = any_evidence();
        let ok = startup(s, &e);
        kani::cover!(ok && s.phase == Phase::None);
        kani::cover!(ok && s.phase != Phase::None);
        kani::cover!(!ok);
        if ok {
            assert!(e.pins && e.compatible && e.authority && e.loaded && e.ready);
            if s.phase != Phase::None {
                assert!(matches!(
                    s.phase,
                    Phase::RuntimeReady | Phase::Restoring | Phase::Complete
                ));
                assert!(matches!(s.selected, Selection::Target | Selection::Same));
                assert!(e.definitions);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_terminal() {
        let s = any_state();
        let e = any_evidence();
        let step = advance(s, &e);
        kani::cover!(step == Step::Restore);
        kani::cover!(step == Step::ClearSource);
        kani::cover!(step == Step::ClearTarget);
        kani::cover!(step == Step::ClearComplete);
        kani::cover!(step == Step::Hold);
        if s.cancelled {
            assert_ne!(step, Step::Restore);
            assert_ne!(step, Step::ClearComplete);
        }
        if !e.active_intent_current {
            assert_ne!(step, Step::Restore);
        }
        if step == Step::ClearSource {
            assert!(s.cancelled);
            assert!(!is_committed(s.conversion));
            assert!(e.no_seal && e.source_unchanged);
        }
        if !e.lease || !e.nonce || !e.pins || !e.authority || s.selected == Selection::Foreign {
            assert_eq!(step, Step::Hold);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_migration() {
        let s = any_state();
        let e = any_evidence();
        let step = migration(s, &e);
        kani::cover!(step == Step::Convert);
        kani::cover!(step == Step::Resume);
        kani::cover!(step == Step::FinishShift);
        kani::cover!(step == Step::AdoptAndRepreview);
        kani::cover!(step == Step::AwaitDecision);
        kani::cover!(step == Step::Ready);
        kani::cover!(step == Step::Hold);
        if matches!(step, Step::Convert | Step::Resume | Step::FinishShift) {
            assert!(e.approved && e.authority && e.stopped);
        }
        if step == Step::Convert {
            assert_eq!(s.conversion, Conversion::Approved);
            assert_eq!(s.shift, Shift::Exact);
            assert!(e.exact_destination && e.no_seal);
        }
        if step == Step::Resume {
            assert!(matches!(
                s.conversion,
                Conversion::JournalReady | Conversion::ConfigCommitted
            ));
            assert!(e.explicit_resume);
            assert!(
                (s.shift == Shift::Exact && e.exact_destination)
                    || (s.shift == Shift::Uniform && e.shift_proven)
            );
        }
        if step == Step::FinishShift {
            assert_eq!(s.conversion, Conversion::SealedComplete);
            assert!(matches!(s.shift, Shift::Uniform | Shift::PartialRefresh));
            assert!(e.shift_proven);
        }
        if s.shift == Shift::Unsupported || s.conversion == Conversion::Conflict {
            assert_eq!(step, Step::Hold);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_fresh() {
        let s = any_state();
        let e = any_evidence();
        let step = initialize(s, &e);
        kani::cover!(step == Step::Initialize);
        kani::cover!(step == Step::Publish);
        kani::cover!(step == Step::Bind);
        kani::cover!(step == Step::MarkEstablished);
        kani::cover!(step == Step::Ready);
        kani::cover!(step == Step::Hold);
        if s.init == Init::Established {
            assert!(matches!(step, Step::Ready | Step::Hold));
        }
        if s.init == Init::Broken {
            assert_eq!(step, Step::Hold);
        }
        if step == Step::Initialize {
            assert_eq!(s.init, Init::Fresh);
            assert!(e.stopped && e.absent_final && e.absent_binding && e.empty_marker && e.no_seal);
        }
        if step == Step::Publish {
            assert_eq!(s.init, Init::PrivateReady);
            assert!(e.stopped && e.absent_final && e.absent_binding && e.empty_marker);
        }
        if step == Step::Bind {
            assert_eq!(s.init, Init::Published);
            assert!(e.stopped && e.absent_binding && e.empty_marker && e.authority);
        }
        if step == Step::MarkEstablished {
            assert_eq!(s.init, Init::Bound);
            assert!(e.stopped && e.authority && e.exact_destination);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn l_progress_action() {
        let s = any_state();
        let e = any_evidence();
        let base_ok = e.lease && e.nonce && e.pins && e.authority;
        let supported_init = s.phase == Phase::None
            && s.selected != Selection::Foreign
            && s.shift == Shift::Exact
            && matches!(
                s.init,
                Init::Fresh | Init::PrivateReady | Init::Published | Init::Bound
            )
            && match s.init {
                Init::Fresh => {
                    e.stopped && e.absent_final && e.absent_binding && e.empty_marker && e.no_seal
                }
                Init::PrivateReady => {
                    e.stopped && e.absent_final && e.absent_binding && e.empty_marker
                }
                Init::Published => e.stopped && e.absent_binding && e.empty_marker,
                Init::Bound => e.stopped && e.exact_destination,
                Init::Established | Init::Broken => false,
            };
        let supported_standalone_migration = s.phase == Phase::None
            && s.selected != Selection::Foreign
            && s.init == Init::Established
            && match s.conversion {
                Conversion::Compatible => {
                    e.no_seal
                        && ((s.shift == Shift::Exact && e.exact_destination)
                            || (s.shift == Shift::Uniform && e.shift_proven && e.stopped))
                }
                Conversion::Needed | Conversion::Decision => {
                    e.no_seal
                        && e.stopped
                        && ((s.shift == Shift::Exact && e.exact_destination)
                            || (s.shift == Shift::Uniform && e.shift_proven))
                }
                Conversion::Approved => {
                    e.no_seal
                        && e.stopped
                        && ((s.shift == Shift::Exact && e.exact_destination && e.approved)
                            || (s.shift == Shift::Uniform && e.shift_proven))
                }
                Conversion::JournalReady | Conversion::ConfigCommitted => {
                    e.stopped
                        && e.approved
                        && e.explicit_resume
                        && ((s.shift == Shift::Exact && e.exact_destination)
                            || (s.shift == Shift::Uniform && e.shift_proven))
                }
                Conversion::SealedComplete => {
                    (s.shift == Shift::Exact && e.exact_destination)
                        || (matches!(s.shift, Shift::Uniform | Shift::PartialRefresh)
                            && e.stopped
                            && e.approved
                            && e.shift_proven)
                }
                Conversion::Conflict => false,
            };
        let supported_update = s.init == Init::Established
            && match s.phase {
                Phase::None => false,
                Phase::Prepared => {
                    matches!(s.selected, Selection::Source | Selection::Same)
                        && !is_committed(s.conversion)
                        && s.conversion != Conversion::Conflict
                        && e.no_seal
                        && if s.cancelled {
                            e.source_unchanged && s.shift != Shift::Unsupported
                        } else {
                            e.inputs
                                && ((s.shift == Shift::Exact && e.exact_destination)
                                    || (s.shift == Shift::Uniform && e.shift_proven && e.stopped))
                        }
                }
                Phase::Quiescing => {
                    matches!(s.selected, Selection::Source | Selection::Same)
                        && !is_committed(s.conversion)
                        && s.conversion != Conversion::Conflict
                        && e.no_seal
                        && if s.cancelled {
                            e.source_unchanged && s.shift != Shift::Unsupported
                        } else {
                            e.inputs
                                && ((s.shift == Shift::Exact && e.exact_destination)
                                    || (s.shift == Shift::Uniform && e.shift_proven && e.stopped))
                        }
                }
                Phase::Converting => {
                    if s.selected == Selection::Source {
                        !is_committed(s.conversion)
                            && s.conversion != Conversion::Conflict
                            && e.no_seal
                            && if s.cancelled {
                                e.source_unchanged && s.shift != Shift::Unsupported
                            } else {
                                e.inputs
                                    && e.stopped
                                    && ((s.shift == Shift::Exact && e.exact_destination)
                                        || (s.shift == Shift::Uniform && e.shift_proven))
                            }
                    } else if matches!(s.selected, Selection::Target | Selection::Same) {
                        match s.conversion {
                            Conversion::Compatible => {
                                e.no_seal
                                    && e.stopped
                                    && ((s.shift == Shift::Exact
                                        && e.exact_destination
                                        && e.compatible
                                        && if s.cancelled {
                                            !s.decision || e.source_unchanged
                                        } else {
                                            e.inputs
                                        })
                                        || (s.shift == Shift::Uniform && e.shift_proven))
                            }
                            Conversion::Needed | Conversion::Decision => {
                                e.no_seal
                                    && e.stopped
                                    && (s.cancelled || e.inputs)
                                    && ((s.cancelled
                                        && s.decision
                                        && e.source_unchanged
                                        && s.shift != Shift::Unsupported)
                                        || (s.shift == Shift::Exact && e.exact_destination)
                                        || (s.shift == Shift::Uniform && e.shift_proven))
                            }
                            Conversion::Approved => {
                                e.no_seal
                                    && e.stopped
                                    && (s.cancelled || e.inputs)
                                    && ((e.approved
                                        && s.shift == Shift::Exact
                                        && e.exact_destination)
                                        || (s.cancelled
                                            && s.decision
                                            && e.source_unchanged
                                            && s.shift != Shift::Unsupported)
                                        || (s.shift == Shift::Uniform && e.shift_proven))
                            }
                            Conversion::JournalReady | Conversion::ConfigCommitted => {
                                e.stopped
                                    && e.approved
                                    && e.explicit_resume
                                    && (s.cancelled || e.inputs)
                                    && ((s.shift == Shift::Exact && e.exact_destination)
                                        || (s.shift == Shift::Uniform && e.shift_proven))
                            }
                            Conversion::SealedComplete => {
                                (e.stopped
                                    && e.approved
                                    && matches!(s.shift, Shift::Uniform | Shift::PartialRefresh)
                                    && e.shift_proven)
                                    || (s.shift == Shift::Exact
                                        && e.exact_destination
                                        && e.compatible
                                        && if s.cancelled {
                                            (e.definitions && e.loaded) || e.stopped
                                        } else {
                                            e.stopped && e.inputs
                                        })
                            }
                            Conversion::Conflict => false,
                        }
                    } else {
                        false
                    }
                }
                Phase::RuntimeReady | Phase::Restoring => {
                    matches!(s.selected, Selection::Target | Selection::Same)
                        && e.compatible
                        && e.definitions
                        && e.loaded
                        && s.shift == Shift::Exact
                        && e.exact_destination
                        && (s.cancelled || e.inputs)
                }
                Phase::Complete => {
                    matches!(s.selected, Selection::Target | Selection::Same)
                        && e.compatible
                        && e.definitions
                        && e.loaded
                        && s.shift == Shift::Exact
                        && e.exact_destination
                }
            };
        let step = advance(s, &e);
        kani::cover!(base_ok && supported_init && step != Step::Hold);
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.conversion == Conversion::Compatible
                && step != Step::Hold
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && matches!(s.conversion, Conversion::Needed | Conversion::Decision)
                && step == Step::AwaitDecision
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.conversion == Conversion::Approved
                && step == Step::Convert
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.conversion == Conversion::JournalReady
                && step == Step::Resume
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.conversion == Conversion::ConfigCommitted
                && e.no_seal
                && step == Step::Resume
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.conversion == Conversion::SealedComplete
                && s.shift == Shift::PartialRefresh
                && step == Step::FinishShift
        );
        kani::cover!(
            base_ok
                && supported_standalone_migration
                && s.shift == Shift::Uniform
                && step == Step::AdoptAndRepreview
        );
        kani::cover!(base_ok && supported_update && !s.cancelled && step != Step::Hold);
        kani::cover!(base_ok && supported_update && s.cancelled && step != Step::Hold);
        kani::cover!(
            base_ok
                && supported_update
                && s.phase == Phase::Converting
                && !e.loaded
                && !s.cancelled
                && step == Step::Switch
        );
        kani::cover!(
            base_ok
                && supported_update
                && s.phase == Phase::Converting
                && !e.loaded
                && s.cancelled
                && step == Step::Switch
        );
        kani::cover!(step == Step::Hold);
        if base_ok && (supported_init || supported_standalone_migration || supported_update) {
            assert_ne!(step, Step::Hold);
        }
    }
}
