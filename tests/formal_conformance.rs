#[path = "../src/decision/mod.rs"]
mod decision;

use decision::answer_loop::{Allowance, approve, debit};
use decision::lifecycle::{
    Conversion, Evidence, Init, Mutation, Phase, Selection, Shift, State, Step, advance, cancel,
    initialize, migration, startup,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_REPLY_BYTES: usize = 16_384;
const ORACLE_TIMEOUT: Duration = Duration::from_secs(60);

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn encode_u64(v: u64) -> Value {
    json!(v.to_string())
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

struct BranchCoverage {
    approve_ok_no_cmp: usize,
    approve_ok_cmp: usize,
    approve_err_spent_gt_approved: usize,
    approve_err_planned_overflow: usize,
    approve_err_exceeds_remaining: usize,
    debit_some: usize,
    debit_none_eq: usize,
    debit_none_gt: usize,
    l_cancel_true: usize,
    l_cancel_false: usize,
    l_startup_none_true: usize,
    l_startup_none_false: usize,
    l_startup_rec_true: usize,
    l_startup_rec_false: usize,
    l_init_steps: [usize; 20],
    l_mig_steps: [usize; 20],
    l_adv_steps: [usize; 20],
}

impl BranchCoverage {
    fn new() -> Self {
        Self {
            approve_ok_no_cmp: 0,
            approve_ok_cmp: 0,
            approve_err_spent_gt_approved: 0,
            approve_err_planned_overflow: 0,
            approve_err_exceeds_remaining: 0,
            debit_some: 0,
            debit_none_eq: 0,
            debit_none_gt: 0,
            l_cancel_true: 0,
            l_cancel_false: 0,
            l_startup_none_true: 0,
            l_startup_none_false: 0,
            l_startup_rec_true: 0,
            l_startup_rec_false: 0,
            l_init_steps: [0; 20],
            l_mig_steps: [0; 20],
            l_adv_steps: [0; 20],
        }
    }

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

    fn record_l_cancel(&mut self, res: bool) {
        if res {
            self.l_cancel_true += 1;
        } else {
            self.l_cancel_false += 1;
        }
    }

    fn record_l_startup(&mut self, s: State, res: bool) {
        match (s.phase == Phase::None, res) {
            (true, true) => self.l_startup_none_true += 1,
            (true, false) => self.l_startup_none_false += 1,
            (false, true) => self.l_startup_rec_true += 1,
            (false, false) => self.l_startup_rec_false += 1,
        }
    }

    fn record_l_init(&mut self, st: Step) {
        self.l_init_steps[step_ord(st)] += 1;
    }

    fn record_l_mig(&mut self, st: Step) {
        self.l_mig_steps[step_ord(st)] += 1;
    }

    fn record_l_adv(&mut self, st: Step) {
        self.l_adv_steps[step_ord(st)] += 1;
    }

    fn assert_complete(&self) {
        assert!(self.approve_ok_no_cmp > 0);
        assert!(self.approve_ok_cmp > 0);
        assert!(self.approve_err_spent_gt_approved > 0);
        assert!(self.approve_err_planned_overflow > 0);
        assert!(self.approve_err_exceeds_remaining > 0);
        assert!(self.debit_some > 0);
        assert!(self.debit_none_eq > 0);
        assert!(self.debit_none_gt > 0);

        assert!(self.l_cancel_true > 0);
        assert!(self.l_cancel_false > 0);
        assert!(self.l_startup_none_true > 0);
        assert!(self.l_startup_none_false > 0);
        assert!(self.l_startup_rec_true > 0);
        assert!(self.l_startup_rec_false > 0);

        for st in [
            Step::Hold,
            Step::Initialize,
            Step::Publish,
            Step::Bind,
            Step::MarkEstablished,
            Step::Ready,
        ] {
            assert!(
                self.l_init_steps[step_ord(st)] > 0,
                "L.initialize missing branch {st:?}"
            );
        }

        for st in [
            Step::Hold,
            Step::AwaitDecision,
            Step::AdoptAndRepreview,
            Step::Convert,
            Step::Resume,
            Step::FinishShift,
            Step::Ready,
        ] {
            assert!(
                self.l_mig_steps[step_ord(st)] > 0,
                "L.migration missing branch {st:?}"
            );
        }

        for ord in 0..20usize {
            assert!(
                self.l_adv_steps[ord] > 0,
                "L.advance missing Step ordinal {ord}"
            );
        }
    }

    fn total(&self) -> usize {
        let init_sum: usize = self.l_init_steps.iter().sum();
        let mig_sum: usize = self.l_mig_steps.iter().sum();
        let adv_sum: usize = self.l_adv_steps.iter().sum();
        self.approve_ok_no_cmp
            + self.approve_ok_cmp
            + self.approve_err_spent_gt_approved
            + self.approve_err_planned_overflow
            + self.approve_err_exceeds_remaining
            + self.debit_some
            + self.debit_none_eq
            + self.debit_none_gt
            + self.l_cancel_true
            + self.l_cancel_false
            + self.l_startup_none_true
            + self.l_startup_none_false
            + self.l_startup_rec_true
            + self.l_startup_rec_false
            + init_sum
            + mig_sum
            + adv_sum
    }
}

fn build_vectors() -> (Vec<(String, String, Value)>, BranchCoverage) {
    let mut vectors: Vec<(String, String, Value)> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut cov = BranchCoverage::new();
    let mut push = |id: String, req: String, expected: Value| {
        assert!(seen_ids.insert(id.clone()), "duplicate case id {id}");
        vectors.push((id, req, expected));
    };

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
                    push(id, req, json!(res));
                }
            }
            seq += 1;
            let id = format!("a.debit.b.{seq}");
            let res = debit(a);
            cov.record_debit(a, res);
            let req = json!([1, id, "A.debit", [encode_allowance(a)]]).to_string();
            push(id, req, encode_option_allowance(res));
        }
    }

    let mut rng = Rng::new(0x5a17d1ff);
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
        push(id, req, json!(res));

        let did = format!("a.debit.r.{i}");
        let dres = debit(a);
        cov.record_debit(a, dres);
        let dreq = json!([1, did, "A.debit", [encode_allowance(a)]]).to_string();
        push(did, dreq, encode_option_allowance(dres));
    }

    let mut lc_seq = 0usize;
    for old in [false, true] {
        for command in all_mutations() {
            for lease in [false, true] {
                for nonce in [false, true] {
                    lc_seq += 1;
                    let id = format!("l.cancel.e.{lc_seq}");
                    let res = cancel(old, command, lease, nonce);
                    cov.record_l_cancel(res);
                    let req = json!([
                        1,
                        id,
                        "L.cancel",
                        [old, [mutation_ord(command)], lease, nonce]
                    ])
                    .to_string();
                    push(id, req, json!(res));
                }
            }
        }
    }

    let mut ls_seq = 0usize;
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
            push(id, req, json!(res));

            for bit in [2usize, 3, 4, 8, 9, 10] {
                let ef = flip_evidence_bit(e, bit);
                ls_seq += 1;
                let fid = format!("l.startup.f.{ls_seq}");
                let fres = startup(s, &ef);
                cov.record_l_startup(s, fres);
                let freq = json!([1, fid, "L.startup", [encode_state(s), encode_evidence(&ef)]])
                    .to_string();
                push(fid, freq, json!(fres));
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
        cov.record_l_init(res);
        let req = json!([
            1,
            id,
            "L.initialize",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        push(id, req, encode_step(res));

        for bit in 0..21usize {
            let ef = flip_evidence_bit(e, bit);
            li_seq += 1;
            let fid = format!("l.init.f.{li_seq}");
            let fres = initialize(s, &ef);
            cov.record_l_init(fres);
            let freq = json!([
                1,
                fid,
                "L.initialize",
                [encode_state(s), encode_evidence(&ef)]
            ])
            .to_string();
            push(fid, freq, encode_step(fres));
        }
    }

    let mut lm_seq = 0usize;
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
            cov.record_l_mig(res);
            let req =
                json!([1, id, "L.migration", [encode_state(s), encode_evidence(&e)]]).to_string();
            push(id, req, encode_step(res));

            for bit in [4usize, 5, 6, 13, 14, 15, 16] {
                let ef = flip_evidence_bit(e, bit);
                lm_seq += 1;
                let fid = format!("l.mig.f.{lm_seq}");
                let fres = migration(s, &ef);
                cov.record_l_mig(fres);
                let freq = json!([
                    1,
                    fid,
                    "L.migration",
                    [encode_state(s), encode_evidence(&ef)]
                ])
                .to_string();
                push(fid, freq, encode_step(fres));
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
                phase: Phase::Prepared,
                selected: Selection::Source,
                ..base_state()
            },
            base_evidence(),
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
                conversion: Conversion::JournalReady,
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
                conversion: Conversion::Compatible,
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
    for (s, e) in canonical_adv {
        la_seq += 1;
        let id = format!("l.adv.w.{la_seq}");
        let res = advance(s, &e);
        cov.record_l_adv(res);
        let req = json!([1, id, "L.advance", [encode_state(s), encode_evidence(&e)]]).to_string();
        push(id, req, encode_step(res));

        for bit in 0..21usize {
            let ef = flip_evidence_bit(e, bit);
            la_seq += 1;
            let fid = format!("l.adv.f.{la_seq}");
            let fres = advance(s, &ef);
            cov.record_l_adv(fres);
            let freq =
                json!([1, fid, "L.advance", [encode_state(s), encode_evidence(&ef)]]).to_string();
            push(fid, freq, encode_step(fres));
        }
    }

    for phase in all_phases() {
        for selected in all_selections() {
            for conversion in all_conversions() {
                for cancelled in [false, true] {
                    let s = State {
                        phase,
                        selected,
                        conversion,
                        cancelled,
                        ..base_state()
                    };
                    let e = base_evidence();
                    la_seq += 1;
                    let id = format!("l.adv.p.{la_seq}");
                    let res = advance(s, &e);
                    cov.record_l_adv(res);
                    let req = json!([1, id, "L.advance", [encode_state(s), encode_evidence(&e)]])
                        .to_string();
                    push(id, req, encode_step(res));
                }
            }
        }
    }

    for i in 0..4096usize {
        let bias = (i % 3) != 0;
        let s = rand_state(&mut rng);
        let e = rand_evidence(&mut rng, bias);

        let sid = format!("l.startup.r.{i}");
        let sres = startup(s, &e);
        cov.record_l_startup(s, sres);
        let sreq = json!([1, sid, "L.startup", [encode_state(s), encode_evidence(&e)]]).to_string();
        push(sid, sreq, json!(sres));

        let iid = format!("l.init.r.{i}");
        let ires = initialize(s, &e);
        cov.record_l_init(ires);
        let ireq = json!([
            1,
            iid,
            "L.initialize",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        push(iid, ireq, encode_step(ires));

        let mid = format!("l.mig.r.{i}");
        let mres = migration(s, &e);
        cov.record_l_mig(mres);
        let mreq = json!([
            1,
            mid,
            "L.migration",
            [encode_state(s), encode_evidence(&e)]
        ])
        .to_string();
        push(mid, mreq, encode_step(mres));

        let aid = format!("l.adv.r.{i}");
        let ares = advance(s, &e);
        cov.record_l_adv(ares);
        let areq = json!([1, aid, "L.advance", [encode_state(s), encode_evidence(&e)]]).to_string();
        push(aid, areq, encode_step(ares));
    }

    cov.assert_complete();
    (vectors, cov)
}

#[test]
fn vector_manifest_covers_all_branches() {
    let (vectors, cov) = build_vectors();
    cov.assert_complete();
    assert_eq!(vectors.len(), cov.total());
    assert!(vectors.len() >= 25_000);
}

#[test]
#[ignore = "requires Lean toolchain"]
fn lockstep() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let oracle = manifest_dir.join("formal/lean/.lake/build/bin/agmi-oracle");
    assert!(
        oracle.is_file(),
        "missing built Lean oracle at {}",
        oracle.display()
    );

    let (vectors, cov) = build_vectors();
    cov.assert_complete();

    let mut child = Command::new(&oracle)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agmi-oracle");

    let mut stdin = child.stdin.take().expect("oracle stdin");
    let stdout = child.stdout.take().expect("oracle stdout");
    let stderr = child.stderr.take().expect("oracle stderr");

    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(MAX_REPLY_BYTES as u64).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let (tx, rx) = mpsc::channel::<Result<Option<String>, String>>();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut raw = Vec::new();
            let mut limited = (&mut reader).take((MAX_REPLY_BYTES + 2) as u64);
            match limited.read_until(b'\n', &mut raw) {
                Ok(0) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Ok(_) => {
                    if raw.len() > MAX_REPLY_BYTES + 1 {
                        let _ = tx.send(Err("oracle reply exceeded 16384 bytes".into()));
                        break;
                    }
                    if !raw.ends_with(b"\n") {
                        let _ = tx.send(Err("oracle reply missing LF".into()));
                        break;
                    }
                    match String::from_utf8(raw) {
                        Ok(s) => {
                            if tx.send(Ok(Some(s))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(format!("invalid UTF-8 reply: {e}")));
                            break;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("stdout read error: {e}")));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + ORACLE_TIMEOUT;
    let mut failure: Option<String> = None;
    for (expected_id, req, expected_val) in &vectors {
        if let Err(e) = writeln!(stdin, "{req}").and_then(|()| stdin.flush()) {
            failure = Some(format!("write failed on {expected_id}: {e}"));
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            failure = Some(format!("oracle timeout before reply for {expected_id}"));
            break;
        }
        match rx.recv_timeout(rem) {
            Ok(Ok(Some(line))) => {
                let parsed: Value = match serde_json::from_str(line.trim_end_matches('\n')) {
                    Ok(v) => v,
                    Err(e) => {
                        failure = Some(format!("invalid JSON for {expected_id}: {e}: {line}"));
                        break;
                    }
                };
                let Some(arr) = parsed.as_array() else {
                    failure = Some(format!("non-array reply for {expected_id}: {parsed}"));
                    break;
                };
                if arr.len() != 3 || arr[0] != json!(1) || arr[1] != json!(expected_id) {
                    failure = Some(format!("envelope mismatch for {expected_id}: {parsed}"));
                    break;
                }
                let Some(res_arr) = arr[2].as_array() else {
                    failure = Some(format!("result not array for {expected_id}: {parsed}"));
                    break;
                };
                if res_arr.len() != 1 || &res_arr[0] != expected_val {
                    failure = Some(format!(
                        "Lean/Rust divergence on {expected_id} req={req} expected={expected_val} got={parsed}"
                    ));
                    break;
                }
            }
            Ok(Ok(None)) => {
                failure = Some(format!("unexpected EOF before {expected_id}"));
                break;
            }
            Ok(Err(e)) => {
                failure = Some(format!("reader error on {expected_id}: {e}"));
                break;
            }
            Err(_) => {
                failure = Some(format!("timeout waiting for {expected_id}"));
                break;
            }
        }
    }

    drop(stdin);
    if failure.is_none() {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(extra))) => failure = Some(format!("trailing output: {extra}")),
            Ok(Err(e)) => failure = Some(e),
            Err(_) => failure = Some("timeout waiting for oracle EOF".into()),
        }
    }

    if failure.is_some() {
        let _ = child.kill();
    }
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait agmi-oracle") {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            if failure.is_none() {
                failure = Some("timeout waiting for agmi-oracle process exit".into());
            }
            break child.wait().expect("wait killed agmi-oracle");
        }
        thread::sleep(Duration::from_millis(5));
    };
    let _ = reader_handle.join();
    let err_out = stderr_handle.join().unwrap_or_default();

    if let Some(msg) = failure {
        panic!("{msg}; status={status}; stderr={err_out}");
    }
    assert!(
        status.success(),
        "agmi-oracle exited with {status}; stderr={err_out}"
    );
    assert!(err_out.is_empty(), "unexpected oracle stderr: {err_out}");
}
