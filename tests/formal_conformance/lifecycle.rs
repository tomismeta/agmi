use crate::decision::lifecycle::{
    Conversion, Evidence, Init, Mutation, Phase, Selection, Shift, State, Step, advance, cancel,
    initialize, migration, startup,
};
use crate::{Rng, VectorSink};
use serde_json::{Value, json};
use std::collections::HashSet;

fn phase_ord(p: Phase) -> usize {
    match p {
        Phase::None => 0,
        Phase::Prepared => 1,
        Phase::Quiescing => 2,
        Phase::Converting => 3,
        Phase::RuntimeReady => 4,
        Phase::Restoring => 5,
        Phase::Complete => 6,
    }
}

fn selection_ord(s: Selection) -> usize {
    match s {
        Selection::Source => 0,
        Selection::Target => 1,
        Selection::Same => 2,
        Selection::Foreign => 3,
    }
}

fn conversion_ord(c: Conversion) -> usize {
    match c {
        Conversion::Compatible => 0,
        Conversion::Needed => 1,
        Conversion::Decision => 2,
        Conversion::Approved => 3,
        Conversion::JournalReady => 4,
        Conversion::ConfigCommitted => 5,
        Conversion::SealedComplete => 6,
        Conversion::Conflict => 7,
    }
}

fn shift_ord(s: Shift) -> usize {
    match s {
        Shift::Exact => 0,
        Shift::Uniform => 1,
        Shift::PartialRefresh => 2,
        Shift::Unsupported => 3,
    }
}

fn init_ord(i: Init) -> usize {
    match i {
        Init::Fresh => 0,
        Init::PrivateReady => 1,
        Init::Published => 2,
        Init::Bound => 3,
        Init::Established => 4,
        Init::Broken => 5,
    }
}

fn mutation_ord(m: Mutation) -> usize {
    match m {
        Mutation::Inspect => 0,
        Mutation::Rejected => 1,
        Mutation::Validated => 2,
        Mutation::Inherited => 3,
    }
}

fn step_ord(s: Step) -> usize {
    match s {
        Step::Hold => 0,
        Step::AwaitDecision => 1,
        Step::AdoptAndRepreview => 2,
        Step::Quiesce => 3,
        Step::Pause => 4,
        Step::Switch => 5,
        Step::Convert => 6,
        Step::Resume => 7,
        Step::FinishShift => 8,
        Step::MarkReady => 9,
        Step::Restore => 10,
        Step::VerifyComplete => 11,
        Step::ClearSource => 12,
        Step::ClearTarget => 13,
        Step::ClearComplete => 14,
        Step::Initialize => 15,
        Step::Publish => 16,
        Step::Bind => 17,
        Step::MarkEstablished => 18,
        Step::Ready => 19,
    }
}

fn encode_state(s: State) -> Value {
    json!([
        [phase_ord(s.phase)],
        [selection_ord(s.selected)],
        [conversion_ord(s.conversion)],
        [shift_ord(s.shift)],
        [init_ord(s.init)],
        s.cancelled,
        s.pause_pending,
        s.decision
    ])
}

fn encode_evidence(e: &Evidence) -> Value {
    json!([
        e.lease,
        e.nonce,
        e.pins,
        e.compatible,
        e.authority,
        e.approved,
        e.stopped,
        e.inputs,
        e.definitions,
        e.loaded,
        e.ready,
        e.owned_pause,
        e.source_unchanged,
        e.no_seal,
        e.exact_destination,
        e.shift_proven,
        e.explicit_resume,
        e.absent_binding,
        e.empty_marker,
        e.absent_final,
        e.active_intent_current
    ])
}

fn encode_step(st: Step) -> Value {
    json!([step_ord(st)])
}

fn all_phases() -> [Phase; 7] {
    [
        Phase::None,
        Phase::Prepared,
        Phase::Quiescing,
        Phase::Converting,
        Phase::RuntimeReady,
        Phase::Restoring,
        Phase::Complete,
    ]
}

fn all_selections() -> [Selection; 4] {
    [
        Selection::Source,
        Selection::Target,
        Selection::Same,
        Selection::Foreign,
    ]
}

fn all_conversions() -> [Conversion; 8] {
    [
        Conversion::Compatible,
        Conversion::Needed,
        Conversion::Decision,
        Conversion::Approved,
        Conversion::JournalReady,
        Conversion::ConfigCommitted,
        Conversion::SealedComplete,
        Conversion::Conflict,
    ]
}

fn all_shifts() -> [Shift; 4] {
    [
        Shift::Exact,
        Shift::Uniform,
        Shift::PartialRefresh,
        Shift::Unsupported,
    ]
}

fn all_inits() -> [Init; 6] {
    [
        Init::Fresh,
        Init::PrivateReady,
        Init::Published,
        Init::Bound,
        Init::Established,
        Init::Broken,
    ]
}

fn all_mutations() -> [Mutation; 4] {
    [
        Mutation::Inspect,
        Mutation::Rejected,
        Mutation::Validated,
        Mutation::Inherited,
    ]
}

fn base_evidence() -> Evidence {
    Evidence {
        lease: true,
        nonce: true,
        pins: true,
        compatible: true,
        authority: true,
        approved: true,
        stopped: true,
        inputs: true,
        definitions: true,
        loaded: true,
        ready: true,
        owned_pause: true,
        source_unchanged: true,
        no_seal: true,
        exact_destination: true,
        shift_proven: true,
        explicit_resume: true,
        absent_binding: true,
        empty_marker: true,
        absent_final: true,
        active_intent_current: true,
    }
}

fn base_state() -> State {
    State {
        phase: Phase::None,
        selected: Selection::Target,
        conversion: Conversion::Compatible,
        shift: Shift::Exact,
        init: Init::Established,
        cancelled: false,
        pause_pending: false,
        decision: false,
    }
}

fn flip_evidence_bit(e: Evidence, idx: usize) -> Evidence {
    let mut out = e;
    match idx {
        0 => out.lease = !out.lease,
        1 => out.nonce = !out.nonce,
        2 => out.pins = !out.pins,
        3 => out.compatible = !out.compatible,
        4 => out.authority = !out.authority,
        5 => out.approved = !out.approved,
        6 => out.stopped = !out.stopped,
        7 => out.inputs = !out.inputs,
        8 => out.definitions = !out.definitions,
        9 => out.loaded = !out.loaded,
        10 => out.ready = !out.ready,
        11 => out.owned_pause = !out.owned_pause,
        12 => out.source_unchanged = !out.source_unchanged,
        13 => out.no_seal = !out.no_seal,
        14 => out.exact_destination = !out.exact_destination,
        15 => out.shift_proven = !out.shift_proven,
        16 => out.explicit_resume = !out.explicit_resume,
        17 => out.absent_binding = !out.absent_binding,
        18 => out.empty_marker = !out.empty_marker,
        19 => out.absent_final = !out.absent_final,
        _ => out.active_intent_current = !out.active_intent_current,
    }
    out
}

fn rand_state(rng: &mut Rng) -> State {
    State {
        phase: all_phases()[(rng.next_u64() as usize) % 7],
        selected: all_selections()[(rng.next_u64() as usize) % 4],
        conversion: all_conversions()[(rng.next_u64() as usize) % 8],
        shift: all_shifts()[(rng.next_u64() as usize) % 4],
        init: all_inits()[(rng.next_u64() as usize) % 6],
        cancelled: rng.next_bool(),
        pause_pending: rng.next_bool(),
        decision: rng.next_bool(),
    }
}

fn rand_evidence(rng: &mut Rng, bias_true: bool) -> Evidence {
    let bit = |r: &mut Rng| {
        if bias_true {
            !r.next_u64().is_multiple_of(4)
        } else {
            r.next_bool()
        }
    };
    Evidence {
        lease: bit(rng),
        nonce: bit(rng),
        pins: bit(rng),
        compatible: bit(rng),
        authority: bit(rng),
        approved: bit(rng),
        stopped: bit(rng),
        inputs: bit(rng),
        definitions: bit(rng),
        loaded: bit(rng),
        ready: bit(rng),
        owned_pause: bit(rng),
        source_unchanged: bit(rng),
        no_seal: bit(rng),
        exact_destination: bit(rng),
        shift_proven: bit(rng),
        explicit_resume: bit(rng),
        absent_binding: bit(rng),
        empty_marker: bit(rng),
        absent_final: bit(rng),
        active_intent_current: bit(rng),
    }
}

type CancelBranchKey = (bool, usize, bool, bool, bool);
type StartupBranchKey = (usize, usize, bool);
type InitBranchKey = (usize, usize);
type MigrationBranchKey = (usize, usize, usize);
type AdvanceBranchKey = (usize, usize, usize, bool, bool, bool, usize);

fn adv_key(
    phase: Phase,
    selected: Selection,
    conversion: Conversion,
    cancelled: bool,
    pause_pending: bool,
    decision: bool,
    step: Step,
) -> AdvanceBranchKey {
    (
        phase_ord(phase),
        selection_ord(selected),
        conversion_ord(conversion),
        cancelled,
        pause_pending,
        decision,
        step_ord(step),
    )
}

#[derive(Default)]
pub(crate) struct Coverage {
    l_cancel_count: usize,
    l_cancel_branches: HashSet<CancelBranchKey>,
    l_startup_count: usize,
    l_startup_branches: HashSet<StartupBranchKey>,
    l_init_steps: [usize; 20],
    l_init_branches: HashSet<InitBranchKey>,
    l_mig_steps: [usize; 20],
    l_mig_branches: HashSet<MigrationBranchKey>,
    l_adv_steps: [usize; 20],
    l_adv_branches: HashSet<AdvanceBranchKey>,
    l_adv_pair_keys: HashSet<(usize, usize, usize)>,
    l_adv_witness_count: usize,
}

impl Coverage {
    fn record_l_cancel(
        &mut self,
        old: bool,
        command: Mutation,
        lease: bool,
        nonce: bool,
        res: bool,
    ) {
        self.l_cancel_count += 1;
        self.l_cancel_branches
            .insert((old, mutation_ord(command), lease, nonce, res));
    }

    fn record_l_startup(&mut self, s: State, res: bool) {
        self.l_startup_count += 1;
        self.l_startup_branches
            .insert((phase_ord(s.phase), selection_ord(s.selected), res));
    }

    fn record_l_init(&mut self, s: State, st: Step) {
        self.l_init_steps[step_ord(st)] += 1;
        self.l_init_branches
            .insert((init_ord(s.init), step_ord(st)));
    }

    fn record_l_mig(&mut self, s: State, st: Step) {
        self.l_mig_steps[step_ord(st)] += 1;
        self.l_mig_branches.insert((
            conversion_ord(s.conversion),
            shift_ord(s.shift),
            step_ord(st),
        ));
    }

    fn record_l_adv(&mut self, s: State, st: Step) {
        self.l_adv_steps[step_ord(st)] += 1;
        self.l_adv_branches.insert(adv_key(
            s.phase,
            s.selected,
            s.conversion,
            s.cancelled,
            s.pause_pending,
            s.decision,
            st,
        ));
    }

    pub(crate) fn assert_complete(&self) {
        for old in [false, true] {
            for command in all_mutations() {
                for lease in [false, true] {
                    for nonce in [false, true] {
                        let expected = cancel(old, command, lease, nonce);
                        assert!(
                            self.l_cancel_branches.contains(&(
                                old,
                                mutation_ord(command),
                                lease,
                                nonce,
                                expected
                            )),
                            "L.cancel missing branch ({old}, {command:?}, {lease}, {nonce}, {expected})"
                        );
                    }
                }
            }
        }

        for sel in all_selections() {
            assert!(self.l_startup_branches.contains(&(
                phase_ord(Phase::None),
                selection_ord(sel),
                true
            )));
            assert!(self.l_startup_branches.contains(&(
                phase_ord(Phase::None),
                selection_ord(sel),
                false
            )));
        }
        for phase in [Phase::RuntimeReady, Phase::Restoring, Phase::Complete] {
            for sel in [Selection::Target, Selection::Same] {
                assert!(self.l_startup_branches.contains(&(
                    phase_ord(phase),
                    selection_ord(sel),
                    true
                )));
                assert!(self.l_startup_branches.contains(&(
                    phase_ord(phase),
                    selection_ord(sel),
                    false
                )));
            }
            for sel in [Selection::Source, Selection::Foreign] {
                assert!(self.l_startup_branches.contains(&(
                    phase_ord(phase),
                    selection_ord(sel),
                    false
                )));
            }
        }
        for phase in [Phase::Prepared, Phase::Quiescing, Phase::Converting] {
            for sel in all_selections() {
                assert!(self.l_startup_branches.contains(&(
                    phase_ord(phase),
                    selection_ord(sel),
                    false
                )));
            }
        }

        let required_init_branches: &[(Init, Step)] = &[
            (Init::Fresh, Step::Initialize),
            (Init::Fresh, Step::Hold),
            (Init::PrivateReady, Step::Publish),
            (Init::PrivateReady, Step::Hold),
            (Init::Published, Step::Bind),
            (Init::Published, Step::Hold),
            (Init::Bound, Step::MarkEstablished),
            (Init::Bound, Step::Hold),
            (Init::Established, Step::Ready),
            (Init::Established, Step::Hold),
            (Init::Broken, Step::Hold),
        ];
        for &(init, st) in required_init_branches {
            assert!(
                self.l_init_branches
                    .contains(&(init_ord(init), step_ord(st))),
                "L.initialize missing decision branch ({init:?}, {st:?})"
            );
        }

        let required_mig_branches: &[(Conversion, Shift, Step)] = &[
            (Conversion::Compatible, Shift::Exact, Step::Ready),
            (Conversion::Compatible, Shift::Exact, Step::Hold),
            (
                Conversion::Compatible,
                Shift::Uniform,
                Step::AdoptAndRepreview,
            ),
            (Conversion::Compatible, Shift::Uniform, Step::Hold),
            (Conversion::Needed, Shift::Exact, Step::AwaitDecision),
            (Conversion::Needed, Shift::Exact, Step::Hold),
            (Conversion::Needed, Shift::Uniform, Step::AdoptAndRepreview),
            (Conversion::Needed, Shift::Uniform, Step::Hold),
            (Conversion::Decision, Shift::Exact, Step::AwaitDecision),
            (Conversion::Decision, Shift::Exact, Step::Hold),
            (
                Conversion::Decision,
                Shift::Uniform,
                Step::AdoptAndRepreview,
            ),
            (Conversion::Decision, Shift::Uniform, Step::Hold),
            (Conversion::Approved, Shift::Exact, Step::Convert),
            (Conversion::Approved, Shift::Exact, Step::Hold),
            (
                Conversion::Approved,
                Shift::Uniform,
                Step::AdoptAndRepreview,
            ),
            (Conversion::Approved, Shift::Uniform, Step::Hold),
            (Conversion::JournalReady, Shift::Exact, Step::Resume),
            (Conversion::JournalReady, Shift::Exact, Step::Hold),
            (Conversion::JournalReady, Shift::Uniform, Step::Resume),
            (Conversion::JournalReady, Shift::Uniform, Step::Hold),
            (Conversion::ConfigCommitted, Shift::Exact, Step::Resume),
            (Conversion::ConfigCommitted, Shift::Exact, Step::Hold),
            (Conversion::ConfigCommitted, Shift::Uniform, Step::Resume),
            (Conversion::ConfigCommitted, Shift::Uniform, Step::Hold),
            (Conversion::SealedComplete, Shift::Exact, Step::Ready),
            (Conversion::SealedComplete, Shift::Exact, Step::Hold),
            (
                Conversion::SealedComplete,
                Shift::Uniform,
                Step::FinishShift,
            ),
            (Conversion::SealedComplete, Shift::Uniform, Step::Hold),
            (
                Conversion::SealedComplete,
                Shift::PartialRefresh,
                Step::FinishShift,
            ),
            (
                Conversion::SealedComplete,
                Shift::PartialRefresh,
                Step::Hold,
            ),
            (Conversion::Conflict, Shift::Exact, Step::Hold),
            (Conversion::Compatible, Shift::Unsupported, Step::Hold),
        ];
        for &(conv, sh, st) in required_mig_branches {
            assert!(
                self.l_mig_branches
                    .contains(&(conversion_ord(conv), shift_ord(sh), step_ord(st))),
                "L.migration missing decision branch ({conv:?}, {sh:?}, {st:?})"
            );
        }

        let required_adv_branches: &[AdvanceBranchKey] = &[
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Initialize,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Publish,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Bind,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::MarkEstablished,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Ready,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Needed,
                false,
                false,
                false,
                Step::AwaitDecision,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Needed,
                false,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::Approved,
                false,
                false,
                false,
                Step::Convert,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::JournalReady,
                false,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::ConfigCommitted,
                false,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::SealedComplete,
                false,
                false,
                false,
                Step::FinishShift,
            ),
            adv_key(
                Phase::None,
                Selection::Target,
                Conversion::SealedComplete,
                false,
                false,
                false,
                Step::Ready,
            ),
            adv_key(
                Phase::Prepared,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Quiesce,
            ),
            adv_key(
                Phase::Prepared,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::Prepared,
                Selection::Source,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Prepared,
                Selection::Same,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Prepared,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Hold,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Quiesce,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                false,
                true,
                false,
                Step::Pause,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                false,
                true,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Source,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Quiescing,
                Selection::Same,
                Conversion::Compatible,
                true,
                true,
                false,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Converting,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Converting,
                Selection::Source,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::Converting,
                Selection::Source,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::MarkReady,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearTarget,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::AdoptAndRepreview,
            ),
            adv_key(
                Phase::Converting,
                Selection::Same,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Needed,
                false,
                false,
                false,
                Step::AwaitDecision,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Needed,
                true,
                false,
                false,
                Step::AwaitDecision,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Needed,
                true,
                false,
                true,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Decision,
                true,
                false,
                true,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Decision,
                true,
                false,
                false,
                Step::AwaitDecision,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Approved,
                false,
                false,
                false,
                Step::Convert,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Approved,
                true,
                false,
                false,
                Step::Convert,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::Approved,
                true,
                false,
                true,
                Step::ClearSource,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::JournalReady,
                false,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::JournalReady,
                true,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::ConfigCommitted,
                false,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::ConfigCommitted,
                true,
                false,
                false,
                Step::Resume,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                false,
                false,
                false,
                Step::FinishShift,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                false,
                false,
                false,
                Step::MarkReady,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                false,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                true,
                false,
                false,
                Step::FinishShift,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                true,
                false,
                false,
                Step::ClearTarget,
            ),
            adv_key(
                Phase::Converting,
                Selection::Target,
                Conversion::SealedComplete,
                true,
                false,
                false,
                Step::Switch,
            ),
            adv_key(
                Phase::RuntimeReady,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Restore,
            ),
            adv_key(
                Phase::RuntimeReady,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::VerifyComplete,
            ),
            adv_key(
                Phase::RuntimeReady,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearTarget,
            ),
            adv_key(
                Phase::Restoring,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Restore,
            ),
            adv_key(
                Phase::Restoring,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::VerifyComplete,
            ),
            adv_key(
                Phase::Restoring,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearTarget,
            ),
            adv_key(
                Phase::Complete,
                Selection::Target,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::ClearComplete,
            ),
            adv_key(
                Phase::Complete,
                Selection::Target,
                Conversion::Compatible,
                true,
                false,
                false,
                Step::ClearTarget,
            ),
            adv_key(
                Phase::Converting,
                Selection::Foreign,
                Conversion::Compatible,
                false,
                false,
                false,
                Step::Hold,
            ),
        ];
        for key in required_adv_branches {
            assert!(
                self.l_adv_branches.contains(key),
                "L.advance missing decision branch key {key:?}"
            );
        }

        for ord in 0..20usize {
            assert!(
                self.l_adv_steps[ord] > 0,
                "L.advance missing Step ordinal {ord}"
            );
        }
        assert!(
            self.l_adv_witness_count >= 25,
            "L.advance expected at least 25 canonical witnesses"
        );
        for w in 0..self.l_adv_witness_count {
            for b1 in 0..21usize {
                for b2 in (b1 + 1)..21usize {
                    assert!(
                        self.l_adv_pair_keys.contains(&(w, b1, b2)),
                        "L.advance missing pairwise guard key ({w}, {b1}, {b2})"
                    );
                }
            }
        }
    }

    pub(crate) fn total(&self) -> usize {
        let init_sum: usize = self.l_init_steps.iter().sum();
        let mig_sum: usize = self.l_mig_steps.iter().sum();
        let adv_sum: usize = self.l_adv_steps.iter().sum();
        self.l_cancel_count + self.l_startup_count + init_sum + mig_sum + adv_sum
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    let mut lc_seq = 0usize;
    for old in [false, true] {
        for command in all_mutations() {
            for lease in [false, true] {
                for nonce in [false, true] {
                    lc_seq += 1;
                    let id = format!("l.cancel.e.{lc_seq}");
                    let res = cancel(old, command, lease, nonce);
                    cov.record_l_cancel(old, command, lease, nonce, res);
                    let req = json!([
                        1,
                        id,
                        "L.cancel",
                        [old, [mutation_ord(command)], lease, nonce]
                    ])
                    .to_string();
                    sink.push(id, req, json!(res));
                }
            }
        }
    }

    let mut ls_seq = 0usize;
    let startup_bits: [usize; 6] = [2, 3, 4, 8, 9, 10];
    for phase in all_phases() {
        for selected in all_selections() {
            let s = State {
                phase,
                selected,
                ..base_state()
            };
            let e = base_evidence();
            ls_seq += 1;
            let id = format!("l.startup.w.{ls_seq}");
            let res = startup(s, &e);
            cov.record_l_startup(s, res);
            let req =
                json!([1, id, "L.startup", [encode_state(s), encode_evidence(&e)]]).to_string();
            sink.push(id, req, json!(res));

            for &bit in &startup_bits {
                let ef = flip_evidence_bit(e, bit);
                ls_seq += 1;
                let fid = format!("l.startup.f.{ls_seq}");
                let fres = startup(s, &ef);
                cov.record_l_startup(s, fres);
                let freq = json!([1, fid, "L.startup", [encode_state(s), encode_evidence(&ef)]])
                    .to_string();
                sink.push(fid, freq, json!(fres));
            }
            for i in 0..startup_bits.len() {
                for j in (i + 1)..startup_bits.len() {
                    let ef =
                        flip_evidence_bit(flip_evidence_bit(e, startup_bits[i]), startup_bits[j]);
                    ls_seq += 1;
                    let pid = format!("l.startup.p.{ls_seq}");
                    let pres = startup(s, &ef);
                    cov.record_l_startup(s, pres);
                    let preq =
                        json!([1, pid, "L.startup", [encode_state(s), encode_evidence(&ef)]])
                            .to_string();
                    sink.push(pid, preq, json!(pres));
                }
            }
        }
    }

    let mut li_seq = 0usize;
    for init in all_inits() {
        let s = State {
            init,
            ..base_state()
        };
        let e = base_evidence();
        li_seq += 1;
        let id = format!("l.init.w.{li_seq}");
        let res = initialize(s, &e);
        cov.record_l_init(s, res);
        let req = json!([
            1,
            id,
            "L.initialize",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        sink.push(id, req, encode_step(res));

        for bit in 0..21usize {
            let ef = flip_evidence_bit(e, bit);
            li_seq += 1;
            let fid = format!("l.init.f.{li_seq}");
            let fres = initialize(s, &ef);
            cov.record_l_init(s, fres);
            let freq = json!([
                1,
                fid,
                "L.initialize",
                [encode_state(s), encode_evidence(&ef)]
            ])
            .to_string();
            sink.push(fid, freq, encode_step(fres));
        }
        let init_guard_bits: [usize; 7] = [4, 6, 13, 14, 17, 18, 19];
        for i in 0..init_guard_bits.len() {
            for j in (i + 1)..init_guard_bits.len() {
                let ef =
                    flip_evidence_bit(flip_evidence_bit(e, init_guard_bits[i]), init_guard_bits[j]);
                li_seq += 1;
                let pid = format!("l.init.p.{li_seq}");
                let pres = initialize(s, &ef);
                cov.record_l_init(s, pres);
                let preq = json!([
                    1,
                    pid,
                    "L.initialize",
                    [encode_state(s), encode_evidence(&ef)]
                ])
                .to_string();
                sink.push(pid, preq, encode_step(pres));
            }
        }
    }

    let mut lm_seq = 0usize;
    let mig_bits: [usize; 7] = [4, 5, 6, 13, 14, 15, 16];
    for conversion in all_conversions() {
        for shift in all_shifts() {
            let s = State {
                conversion,
                shift,
                ..base_state()
            };
            let e = base_evidence();
            lm_seq += 1;
            let id = format!("l.mig.w.{lm_seq}");
            let res = migration(s, &e);
            cov.record_l_mig(s, res);
            let req =
                json!([1, id, "L.migration", [encode_state(s), encode_evidence(&e)]]).to_string();
            sink.push(id, req, encode_step(res));

            for &bit in &mig_bits {
                let ef = flip_evidence_bit(e, bit);
                lm_seq += 1;
                let fid = format!("l.mig.f.{lm_seq}");
                let fres = migration(s, &ef);
                cov.record_l_mig(s, fres);
                let freq = json!([
                    1,
                    fid,
                    "L.migration",
                    [encode_state(s), encode_evidence(&ef)]
                ])
                .to_string();
                sink.push(fid, freq, encode_step(fres));
            }
            for i in 0..mig_bits.len() {
                for j in (i + 1)..mig_bits.len() {
                    let ef = flip_evidence_bit(flip_evidence_bit(e, mig_bits[i]), mig_bits[j]);
                    lm_seq += 1;
                    let pid = format!("l.mig.p.{lm_seq}");
                    let pres = migration(s, &ef);
                    cov.record_l_mig(s, pres);
                    let preq = json!([
                        1,
                        pid,
                        "L.migration",
                        [encode_state(s), encode_evidence(&ef)]
                    ])
                    .to_string();
                    sink.push(pid, preq, encode_step(pres));
                }
            }
        }
    }

    let canonical_adv: Vec<(State, Evidence)> = vec![
        (
            State {
                phase: Phase::None,
                init: Init::Fresh,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::PrivateReady,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Published,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Bound,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::Compatible,
                shift: Shift::Exact,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::Needed,
                shift: Shift::Exact,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::Needed,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::Approved,
                shift: Shift::Exact,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::ConfigCommitted,
                shift: Shift::Exact,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::None,
                init: Init::Established,
                conversion: Conversion::SealedComplete,
                shift: Shift::PartialRefresh,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Prepared,
                selected: Selection::Source,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Prepared,
                selected: Selection::Source,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Quiescing,
                selected: Selection::Source,
                ..base_state()
            },
            Evidence {
                stopped: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Quiescing,
                selected: Selection::Source,
                pause_pending: true,
                ..base_state()
            },
            Evidence {
                owned_pause: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Quiescing,
                selected: Selection::Source,
                pause_pending: false,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Quiescing,
                selected: Selection::Source,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Source,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Source,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Compatible,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Compatible,
                ..base_state()
            },
            Evidence {
                loaded: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Compatible,
                cancelled: true,
                ..base_state()
            },
            Evidence {
                loaded: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Compatible,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Compatible,
                shift: Shift::Uniform,
                cancelled: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Needed,
                cancelled: true,
                decision: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Approved,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::Approved,
                cancelled: true,
                decision: true,
                ..base_state()
            },
            Evidence {
                approved: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::JournalReady,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::ConfigCommitted,
                cancelled: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::SealedComplete,
                shift: Shift::Uniform,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::SealedComplete,
                shift: Shift::PartialRefresh,
                cancelled: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::SealedComplete,
                ..base_state()
            },
            Evidence {
                loaded: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Target,
                conversion: Conversion::SealedComplete,
                cancelled: true,
                ..base_state()
            },
            Evidence {
                loaded: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::RuntimeReady,
                selected: Selection::Target,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::RuntimeReady,
                selected: Selection::Target,
                ..base_state()
            },
            Evidence {
                active_intent_current: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Restoring,
                selected: Selection::Target,
                ..base_state()
            },
            Evidence {
                ready: false,
                ..base_evidence()
            },
        ),
        (
            State {
                phase: Phase::Restoring,
                selected: Selection::Target,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Prepared,
                selected: Selection::Source,
                cancelled: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Complete,
                selected: Selection::Target,
                cancelled: true,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Complete,
                selected: Selection::Target,
                cancelled: false,
                ..base_state()
            },
            base_evidence(),
        ),
        (
            State {
                phase: Phase::Converting,
                selected: Selection::Foreign,
                ..base_state()
            },
            base_evidence(),
        ),
    ];

    let mut la_seq = 0usize;
    cov.l_adv_witness_count = canonical_adv.len();
    for (w_idx, (s, e)) in canonical_adv.into_iter().enumerate() {
        la_seq += 1;
        let id = format!("l.adv.w.{la_seq}");
        let res = advance(s, &e);
        cov.record_l_adv(s, res);
        let req = json!([1, id, "L.advance", [encode_state(s), encode_evidence(&e)]]).to_string();
        sink.push(id, req, encode_step(res));

        for bit in 0..21usize {
            let ef = flip_evidence_bit(e, bit);
            la_seq += 1;
            let fid = format!("l.adv.f.{la_seq}");
            let fres = advance(s, &ef);
            cov.record_l_adv(s, fres);
            let freq =
                json!([1, fid, "L.advance", [encode_state(s), encode_evidence(&ef)]]).to_string();
            sink.push(fid, freq, encode_step(fres));
        }

        for b1 in 0..21usize {
            for b2 in (b1 + 1)..21usize {
                let ef = flip_evidence_bit(flip_evidence_bit(e, b1), b2);
                la_seq += 1;
                let pid = format!("l.adv.pair.{la_seq}");
                let pres = advance(s, &ef);
                cov.record_l_adv(s, pres);
                cov.l_adv_pair_keys.insert((w_idx, b1, b2));
                let preq = json!([1, pid, "L.advance", [encode_state(s), encode_evidence(&ef)]])
                    .to_string();
                sink.push(pid, preq, encode_step(pres));
            }
        }
    }

    for phase in all_phases() {
        for selected in all_selections() {
            for conversion in all_conversions() {
                for cancelled in [false, true] {
                    for pause_pending in [false, true] {
                        for decision in [false, true] {
                            let s = State {
                                phase,
                                selected,
                                conversion,
                                cancelled,
                                pause_pending,
                                decision,
                                ..base_state()
                            };
                            let e = base_evidence();
                            la_seq += 1;
                            let id = format!("l.adv.p.{la_seq}");
                            let res = advance(s, &e);
                            cov.record_l_adv(s, res);
                            let req =
                                json!([1, id, "L.advance", [encode_state(s), encode_evidence(&e)]])
                                    .to_string();
                            sink.push(id, req, encode_step(res));
                        }
                    }
                }
            }
        }
    }

    let focused_evidences: [Evidence; 3] = [
        Evidence {
            owned_pause: false,
            ..base_evidence()
        },
        Evidence {
            loaded: false,
            ..base_evidence()
        },
        Evidence {
            definitions: false,
            ..base_evidence()
        },
    ];
    for e in focused_evidences {
        for phase in [Phase::Quiescing, Phase::Converting] {
            for selected in all_selections() {
                for conversion in [
                    Conversion::Compatible,
                    Conversion::ConfigCommitted,
                    Conversion::SealedComplete,
                ] {
                    for cancelled in [false, true] {
                        for pause_pending in [false, true] {
                            for decision in [false, true] {
                                let s = State {
                                    phase,
                                    selected,
                                    conversion,
                                    cancelled,
                                    pause_pending,
                                    decision,
                                    ..base_state()
                                };
                                la_seq += 1;
                                let id = format!("l.adv.q.{la_seq}");
                                let res = advance(s, &e);
                                cov.record_l_adv(s, res);
                                let req = json!([
                                    1,
                                    id,
                                    "L.advance",
                                    [encode_state(s), encode_evidence(&e)]
                                ])
                                .to_string();
                                sink.push(id, req, encode_step(res));
                            }
                        }
                    }
                }
            }
        }
    }

    for i in 0..4096usize {
        let bias = (i % 3) != 0;
        let s = rand_state(rng);
        let e = rand_evidence(rng, bias);

        let sid = format!("l.startup.r.{i}");
        let sres = startup(s, &e);
        cov.record_l_startup(s, sres);
        let sreq = json!([1, sid, "L.startup", [encode_state(s), encode_evidence(&e)]]).to_string();
        sink.push(sid, sreq, json!(sres));

        let iid = format!("l.init.r.{i}");
        let ires = initialize(s, &e);
        cov.record_l_init(s, ires);
        let ireq = json!([
            1,
            iid,
            "L.initialize",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        sink.push(iid, ireq, encode_step(ires));

        let mid = format!("l.mig.r.{i}");
        let mres = migration(s, &e);
        cov.record_l_mig(s, mres);
        let mreq = json!([
            1,
            mid,
            "L.migration",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        sink.push(mid, mreq, encode_step(mres));

        let aid = format!("l.adv.r.{i}");
        let ares = advance(s, &e);
        cov.record_l_adv(s, ares);
        let areq = json!([1, aid, "L.advance", [encode_state(s), encode_evidence(&e)]]).to_string();
        sink.push(aid, areq, encode_step(ares));
    }
}
