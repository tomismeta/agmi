#[path = "../src/decision/mod.rs"]
mod decision;

use decision::answer_loop::{Allowance, approve, debit};
use decision::lifecycle::{
    Conversion, Evidence, Init, Mutation, Phase, Selection, Shift, State, Step, advance, cancel,
    initialize, migration, startup,
};
use decision::outcome::{
    Binding as OBinding, Code as OCode, Decision as ODecision, Decode as ODecode, Facts as OFacts,
    Flag as OFlag, Http as OHttp, Lane as OLane, ResultFacts as OResultFacts, Scope as OScope,
    Source as OSource, State as OState, Status as OStatus, Tx as OTx, decide as o_decide,
    minimum as o_minimum, pending as o_pending, registration_floor as o_registration_floor,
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

fn encode_opt_u64(opt: Option<u64>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_u64(v)]),
    }
}

fn o_lane_ord(v: OLane) -> usize {
    match v {
        OLane::Answer => 0,
        OLane::Judge => 1,
        OLane::Mine => 2,
    }
}

fn o_source_ord(v: OSource) -> usize {
    match v {
        OSource::Submit => 0,
        OSource::Bound => 1,
        OSource::Receipt => 2,
        OSource::Registration => 3,
    }
}

fn o_http_ord(v: OHttp) -> usize {
    match v {
        OHttp::H200 => 0,
        OHttp::H202 => 1,
        OHttp::H400 => 2,
        OHttp::H403 => 3,
        OHttp::H408 => 4,
        OHttp::H409 => 5,
        OHttp::H429 => 6,
        OHttp::H503 => 7,
        OHttp::Other => 8,
    }
}

fn o_decode_ord(v: ODecode) -> usize {
    match v {
        ODecode::Object => 0,
        ODecode::Bad => 1,
        ODecode::ExpiryOpposition => 2,
    }
}

fn o_flag_ord(v: OFlag) -> usize {
    match v {
        OFlag::Absent => 0,
        OFlag::No => 1,
        OFlag::Yes => 2,
        OFlag::Invalid => 3,
    }
}

fn o_binding_ord(v: OBinding) -> usize {
    match v {
        OBinding::Absent => 0,
        OBinding::NewSafe => 1,
        OBinding::Exact => 2,
        OBinding::Mismatch => 3,
        OBinding::Invalid => 4,
    }
}

fn o_tx_ord(v: OTx) -> usize {
    match v {
        OTx::None => 0,
        OTx::Answer => 1,
        OTx::Judge => 2,
        OTx::ExactReceipt => 3,
        OTx::Other => 4,
    }
}

fn o_state_ord(v: OState) -> usize {
    match v {
        OState::Absent => 0,
        OState::Queued => 1,
        OState::Running => 2,
        OState::Processing => 3,
        OState::Done => 4,
        OState::Expired => 5,
        OState::Other => 6,
    }
}

fn o_status_ord(v: OStatus) -> usize {
    match v {
        OStatus::Absent => 0,
        OStatus::Pending => 1,
        OStatus::Processing => 2,
        OStatus::Included => 3,
        OStatus::Rejected => 4,
        OStatus::Expired => 5,
        OStatus::Refused => 6,
        OStatus::Other => 7,
    }
}

fn o_code_ord(v: OCode) -> usize {
    match v {
        OCode::None => 0,
        OCode::DuplicateFlight => 1,
        OCode::Closing => 2,
        OCode::ExactHalt => 3,
        OCode::Expired => 4,
        OCode::AnswerDuplicate => 5,
        OCode::JudgeDenied => 6,
        OCode::StaleSeed => 7,
        OCode::Length => 8,
        OCode::SealedGrade => 9,
        OCode::Other => 10,
        OCode::Conflict => 11,
    }
}

fn o_decision_ord(v: ODecision) -> usize {
    match v {
        ODecision::Unknown => 0,
        ODecision::Conflict => 1,
        ODecision::Mismatch => 2,
        ODecision::PendingBound => 3,
        ODecision::Queue => 4,
        ODecision::Include => 5,
        ODecision::Reject => 6,
        ODecision::Processed => 7,
        ODecision::ProcessedUncertain => 8,
        ODecision::Retry(_) => 9,
        ODecision::Expire => 10,
        ODecision::Mined => 11,
        ODecision::ReceiptOpen => 12,
        ODecision::ReceiptFinal => 13,
        ODecision::ReceiptRejected => 14,
        ODecision::Registered => 15,
        ODecision::RegistrationRejected(_) => 16,
    }
}

fn o_scope_ord(v: OScope) -> usize {
    match v {
        OScope::None => 0,
        OScope::Account => 1,
        OScope::Resource => 2,
        OScope::AnswerJudgeEffects => 3,
    }
}

fn encode_o_facts(f: &OFacts) -> Value {
    json!([
        [o_lane_ord(f.lane)],
        [o_source_ord(f.source)],
        [o_http_ord(f.http)],
        [o_decode_ord(f.decode)],
        [o_binding_ord(f.job)],
        [o_tx_ord(f.tx)],
        [o_state_ord(f.state)],
        [o_status_ord(f.status)],
        [o_code_ord(f.code)],
        [o_flag_ord(f.ok)],
        [o_flag_ord(f.success)],
        [o_flag_ord(f.accepted)],
        [o_flag_ord(f.queued)],
        [o_flag_ord(f.processed)],
        [o_flag_ord(f.halted)],
        encode_opt_u64(f.nonce),
        encode_opt_u64(f.attested),
        f.nonce_bad,
        f.attested_bad,
        f.nested_opposition,
        f.has_error,
        f.expiry_flat,
        f.bound_current,
        f.disputed,
        f.address_matches,
        f.credential_fields,
        f.valid_credentials,
        f.proof_fields,
        f.bad_delay,
        [o_flag_ord(f.checkpoint)],
        [o_flag_ord(f.window)],
        encode_opt_u64(f.header),
        encode_opt_u64(f.body)
    ])
}

fn encode_o_decision(d: ODecision) -> Value {
    match d {
        ODecision::Retry(after) => json!([9, encode_u64(after)]),
        ODecision::RegistrationRejected(delay) => json!([16, encode_u64(delay)]),
        other => json!([o_decision_ord(other)]),
    }
}

fn encode_o_result_facts(r: OResultFacts) -> Value {
    json!([
        encode_o_decision(r.decision),
        [o_scope_ord(r.scope)],
        encode_opt_u64(r.minimum),
        r.usable
    ])
}

fn base_o_facts() -> OFacts {
    OFacts {
        lane: OLane::Answer,
        source: OSource::Submit,
        http: OHttp::H200,
        decode: ODecode::Object,
        job: OBinding::Absent,
        tx: OTx::None,
        state: OState::Absent,
        status: OStatus::Absent,
        code: OCode::None,
        ok: OFlag::Absent,
        success: OFlag::Absent,
        accepted: OFlag::Absent,
        queued: OFlag::Absent,
        processed: OFlag::Absent,
        halted: OFlag::Absent,
        nonce: None,
        attested: None,
        nonce_bad: false,
        attested_bad: false,
        nested_opposition: false,
        has_error: false,
        expiry_flat: true,
        bound_current: true,
        disputed: false,
        address_matches: true,
        credential_fields: false,
        valid_credentials: false,
        proof_fields: false,
        bad_delay: false,
        checkpoint: OFlag::Absent,
        window: OFlag::Absent,
        header: None,
        body: None,
    }
}

fn flip_o_bool(f: OFacts, idx: usize) -> OFacts {
    let mut out = f;
    match idx {
        0 => out.nonce_bad = !out.nonce_bad,
        1 => out.attested_bad = !out.attested_bad,
        2 => out.nested_opposition = !out.nested_opposition,
        3 => out.has_error = !out.has_error,
        4 => out.expiry_flat = !out.expiry_flat,
        5 => out.bound_current = !out.bound_current,
        6 => out.disputed = !out.disputed,
        7 => out.address_matches = !out.address_matches,
        8 => out.credential_fields = !out.credential_fields,
        9 => out.valid_credentials = !out.valid_credentials,
        10 => out.proof_fields = !out.proof_fields,
        _ => out.bad_delay = !out.bad_delay,
    }
    out
}

fn rand_o_flag(rng: &mut Rng, bias_clean: bool) -> OFlag {
    if bias_clean {
        match rng.next_u64() % 6 {
            0..=2 => OFlag::Absent,
            3 => OFlag::No,
            4 => OFlag::Yes,
            _ => OFlag::Invalid,
        }
    } else {
        match rng.next_u64() % 4 {
            0 => OFlag::Absent,
            1 => OFlag::No,
            2 => OFlag::Yes,
            _ => OFlag::Invalid,
        }
    }
}

fn rand_o_opt_u64(rng: &mut Rng) -> Option<u64> {
    match rng.next_u64() % 6 {
        0..=2 => None,
        3 => Some(0),
        4 => Some((rng.next_u64() % 64) + 1),
        _ => Some(u64::MAX),
    }
}

fn rand_o_facts(rng: &mut Rng, bias_clean: bool) -> OFacts {
    let lanes = [OLane::Answer, OLane::Judge, OLane::Mine];
    let sources = [
        OSource::Submit,
        OSource::Bound,
        OSource::Receipt,
        OSource::Registration,
    ];
    let https = [
        OHttp::H200,
        OHttp::H202,
        OHttp::H400,
        OHttp::H403,
        OHttp::H408,
        OHttp::H409,
        OHttp::H429,
        OHttp::H503,
        OHttp::Other,
    ];
    let decodes = [ODecode::Object, ODecode::Bad, ODecode::ExpiryOpposition];
    let bindings = [
        OBinding::Absent,
        OBinding::NewSafe,
        OBinding::Exact,
        OBinding::Mismatch,
        OBinding::Invalid,
    ];
    let txs = [
        OTx::None,
        OTx::Answer,
        OTx::Judge,
        OTx::ExactReceipt,
        OTx::Other,
    ];
    let states = [
        OState::Absent,
        OState::Queued,
        OState::Running,
        OState::Processing,
        OState::Done,
        OState::Expired,
        OState::Other,
    ];
    let statuses = [
        OStatus::Absent,
        OStatus::Pending,
        OStatus::Processing,
        OStatus::Included,
        OStatus::Rejected,
        OStatus::Expired,
        OStatus::Refused,
        OStatus::Other,
    ];
    let codes = [
        OCode::None,
        OCode::DuplicateFlight,
        OCode::Closing,
        OCode::ExactHalt,
        OCode::Expired,
        OCode::AnswerDuplicate,
        OCode::JudgeDenied,
        OCode::StaleSeed,
        OCode::Length,
        OCode::SealedGrade,
        OCode::Other,
        OCode::Conflict,
    ];
    let rare_true = |r: &mut Rng| {
        if bias_clean {
            r.next_u64().is_multiple_of(8)
        } else {
            r.next_bool()
        }
    };
    let likely_true = |r: &mut Rng| {
        if bias_clean {
            !r.next_u64().is_multiple_of(5)
        } else {
            r.next_bool()
        }
    };
    OFacts {
        lane: lanes[(rng.next_u64() as usize) % 3],
        source: sources[(rng.next_u64() as usize) % 4],
        http: https[(rng.next_u64() as usize) % 9],
        decode: if bias_clean && !rng.next_u64().is_multiple_of(6) {
            ODecode::Object
        } else {
            decodes[(rng.next_u64() as usize) % 3]
        },
        job: bindings[(rng.next_u64() as usize) % 5],
        tx: txs[(rng.next_u64() as usize) % 5],
        state: states[(rng.next_u64() as usize) % 7],
        status: statuses[(rng.next_u64() as usize) % 8],
        code: codes[(rng.next_u64() as usize) % 12],
        ok: rand_o_flag(rng, bias_clean),
        success: rand_o_flag(rng, bias_clean),
        accepted: rand_o_flag(rng, bias_clean),
        queued: rand_o_flag(rng, bias_clean),
        processed: rand_o_flag(rng, bias_clean),
        halted: rand_o_flag(rng, bias_clean),
        nonce: rand_o_opt_u64(rng),
        attested: rand_o_opt_u64(rng),
        nonce_bad: rare_true(rng),
        attested_bad: rare_true(rng),
        nested_opposition: rare_true(rng),
        has_error: rare_true(rng),
        expiry_flat: likely_true(rng),
        bound_current: likely_true(rng),
        disputed: rare_true(rng),
        address_matches: likely_true(rng),
        credential_fields: rare_true(rng),
        valid_credentials: rng.next_bool(),
        proof_fields: rng.next_bool(),
        bad_delay: rare_true(rng),
        checkpoint: rand_o_flag(rng, bias_clean),
        window: rand_o_flag(rng, bias_clean),
        header: rand_o_opt_u64(rng),
        body: rand_o_opt_u64(rng),
    }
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

struct BranchCoverage {
    approve_ok_no_cmp: usize,
    approve_ok_cmp: usize,
    approve_err_spent_gt_approved: usize,
    approve_err_planned_overflow: usize,
    approve_err_exceeds_remaining: usize,
    debit_some: usize,
    debit_none_eq: usize,
    debit_none_gt: usize,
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
    o_min_none_none: usize,
    o_min_some_none: usize,
    o_min_none_some: usize,
    o_min_some_gt: usize,
    o_min_some_lt: usize,
    o_min_some_eq: usize,
    o_floor_zero: usize,
    o_floor_exact: usize,
    o_floor_sat_add: usize,
    o_floor_sat_extra: usize,
    o_pending_true: usize,
    o_pending_false: usize,
    o_pending_branches: HashSet<(usize, usize, usize, bool)>,
    o_decide_decisions: [usize; 17],
    o_decide_scopes: [usize; 4],
    o_decide_usable: [usize; 2],
    o_decide_branches: HashSet<(usize, usize, usize, bool)>,
    o_decide_pair_keys: HashSet<(usize, usize, usize)>,
    o_decide_witness_count: usize,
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
            l_cancel_count: 0,
            l_cancel_branches: HashSet::new(),
            l_startup_count: 0,
            l_startup_branches: HashSet::new(),
            l_init_steps: [0; 20],
            l_init_branches: HashSet::new(),
            l_mig_steps: [0; 20],
            l_mig_branches: HashSet::new(),
            l_adv_steps: [0; 20],
            l_adv_branches: HashSet::new(),
            l_adv_pair_keys: HashSet::new(),
            l_adv_witness_count: 0,
            o_min_none_none: 0,
            o_min_some_none: 0,
            o_min_none_some: 0,
            o_min_some_gt: 0,
            o_min_some_lt: 0,
            o_min_some_eq: 0,
            o_floor_zero: 0,
            o_floor_exact: 0,
            o_floor_sat_add: 0,
            o_floor_sat_extra: 0,
            o_pending_true: 0,
            o_pending_false: 0,
            o_pending_branches: HashSet::new(),
            o_decide_decisions: [0; 17],
            o_decide_scopes: [0; 4],
            o_decide_usable: [0; 2],
            o_decide_branches: HashSet::new(),
            o_decide_pair_keys: HashSet::new(),
            o_decide_witness_count: 0,
        }
    }

    fn record_o_min(&mut self, a: Option<u64>, b: Option<u64>) {
        match (a, b) {
            (None, None) => self.o_min_none_none += 1,
            (Some(_), None) => self.o_min_some_none += 1,
            (None, Some(_)) => self.o_min_none_some += 1,
            (Some(x), Some(y)) if x > y => self.o_min_some_gt += 1,
            (Some(x), Some(y)) if x < y => self.o_min_some_lt += 1,
            (Some(_), Some(_)) => self.o_min_some_eq += 1,
        }
    }

    fn record_o_floor(&mut self, received: u64, delay: u64) {
        if delay == 0 {
            self.o_floor_zero += 1;
        } else {
            match received.checked_add(delay) {
                None => self.o_floor_sat_add += 1,
                Some(sum) => {
                    if sum.checked_add(1).is_none() {
                        self.o_floor_sat_extra += 1;
                    } else {
                        self.o_floor_exact += 1;
                    }
                }
            }
        }
    }

    fn record_o_pending(&mut self, f: &OFacts, res: bool) {
        if res {
            self.o_pending_true += 1;
        } else {
            self.o_pending_false += 1;
        }
        self.o_pending_branches.insert((
            o_source_ord(f.source),
            o_http_ord(f.http),
            o_binding_ord(f.job),
            res,
        ));
    }

    fn record_o_decide(&mut self, f: &OFacts, res: OResultFacts) {
        let d_ord = o_decision_ord(res.decision);
        let sc_ord = o_scope_ord(res.scope);
        self.o_decide_decisions[d_ord] += 1;
        self.o_decide_scopes[sc_ord] += 1;
        self.o_decide_usable[usize::from(res.usable)] += 1;
        self.o_decide_branches
            .insert((o_source_ord(f.source), d_ord, sc_ord, res.usable));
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

    fn assert_complete(&self) {
        assert!(self.approve_ok_no_cmp > 0);
        assert!(self.approve_ok_cmp > 0);
        assert!(self.approve_err_spent_gt_approved > 0);
        assert!(self.approve_err_planned_overflow > 0);
        assert!(self.approve_err_exceeds_remaining > 0);
        assert!(self.debit_some > 0);
        assert!(self.debit_none_eq > 0);
        assert!(self.debit_none_gt > 0);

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

        assert!(self.o_min_none_none > 0);
        assert!(self.o_min_some_none > 0);
        assert!(self.o_min_none_some > 0);
        assert!(self.o_min_some_gt > 0);
        assert!(self.o_min_some_lt > 0);
        assert!(self.o_min_some_eq > 0);
        assert!(self.o_floor_zero > 0);
        assert!(self.o_floor_exact > 0);
        assert!(self.o_floor_sat_add > 0);
        assert!(self.o_floor_sat_extra > 0);
        assert!(self.o_pending_true > 0);
        assert!(self.o_pending_false > 0);

        for req_p in [
            (
                o_source_ord(OSource::Submit),
                o_http_ord(OHttp::H202),
                o_binding_ord(OBinding::NewSafe),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_http_ord(OHttp::H409),
                o_binding_ord(OBinding::NewSafe),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_http_ord(OHttp::H429),
                o_binding_ord(OBinding::NewSafe),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_http_ord(OHttp::H202),
                o_binding_ord(OBinding::Exact),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_http_ord(OHttp::H202),
                o_binding_ord(OBinding::Absent),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_http_ord(OHttp::H409),
                o_binding_ord(OBinding::Exact),
                true,
            ),
            (
                o_source_ord(OSource::Receipt),
                o_http_ord(OHttp::H202),
                o_binding_ord(OBinding::NewSafe),
                false,
            ),
            (
                o_source_ord(OSource::Registration),
                o_http_ord(OHttp::H202),
                o_binding_ord(OBinding::NewSafe),
                false,
            ),
        ] {
            assert!(
                self.o_pending_branches.contains(&req_p),
                "O.pending missing branch key {req_p:?}"
            );
        }

        for ord in 0..17usize {
            assert!(
                self.o_decide_decisions[ord] > 0,
                "O.decide missing Decision ordinal {ord}"
            );
        }
        for ord in 0..4usize {
            assert!(
                self.o_decide_scopes[ord] > 0,
                "O.decide missing Scope ordinal {ord}"
            );
        }
        assert!(self.o_decide_usable[0] > 0);
        assert!(self.o_decide_usable[1] > 0);

        for req_d in [
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Retry(1)),
                o_scope_ord(OScope::Account),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Retry(1)),
                o_scope_ord(OScope::AnswerJudgeEffects),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Queue),
                o_scope_ord(OScope::Resource),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Queue),
                o_scope_ord(OScope::Account),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::PendingBound),
                o_scope_ord(OScope::Resource),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::Expire),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::Conflict),
                o_scope_ord(OScope::None),
                false,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::Mismatch),
                o_scope_ord(OScope::None),
                false,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::Processed),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Bound),
                o_decision_ord(ODecision::ProcessedUncertain),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Include),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Mined),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Submit),
                o_decision_ord(ODecision::Reject),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Receipt),
                o_decision_ord(ODecision::ReceiptFinal),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Receipt),
                o_decision_ord(ODecision::ReceiptOpen),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Receipt),
                o_decision_ord(ODecision::ReceiptRejected),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Registration),
                o_decision_ord(ODecision::Registered),
                o_scope_ord(OScope::None),
                true,
            ),
            (
                o_source_ord(OSource::Registration),
                o_decision_ord(ODecision::RegistrationRejected(0)),
                o_scope_ord(OScope::None),
                true,
            ),
        ] {
            assert!(
                self.o_decide_branches.contains(&req_d),
                "O.decide missing branch key {req_d:?}"
            );
        }

        assert!(
            self.o_decide_witness_count >= 20,
            "O.decide expected at least 20 canonical witnesses"
        );
        for w in 0..self.o_decide_witness_count {
            for b1 in 0..12usize {
                for b2 in (b1 + 1)..12usize {
                    assert!(
                        self.o_decide_pair_keys.contains(&(w, b1, b2)),
                        "O.decide missing pairwise guard key ({w}, {b1}, {b2})"
                    );
                }
            }
        }
    }

    fn total(&self) -> usize {
        let init_sum: usize = self.l_init_steps.iter().sum();
        let mig_sum: usize = self.l_mig_steps.iter().sum();
        let adv_sum: usize = self.l_adv_steps.iter().sum();
        let o_dec_sum: usize = self.o_decide_decisions.iter().sum();
        self.approve_ok_no_cmp
            + self.approve_ok_cmp
            + self.approve_err_spent_gt_approved
            + self.approve_err_planned_overflow
            + self.approve_err_exceeds_remaining
            + self.debit_some
            + self.debit_none_eq
            + self.debit_none_gt
            + self.l_cancel_count
            + self.l_startup_count
            + init_sum
            + mig_sum
            + adv_sum
            + self.o_min_none_none
            + self.o_min_some_none
            + self.o_min_none_some
            + self.o_min_some_gt
            + self.o_min_some_lt
            + self.o_min_some_eq
            + self.o_floor_zero
            + self.o_floor_exact
            + self.o_floor_sat_add
            + self.o_floor_sat_extra
            + self.o_pending_true
            + self.o_pending_false
            + o_dec_sum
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
                    cov.record_l_cancel(old, command, lease, nonce, res);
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
            push(id, req, json!(res));

            for &bit in &startup_bits {
                let ef = flip_evidence_bit(e, bit);
                ls_seq += 1;
                let fid = format!("l.startup.f.{ls_seq}");
                let fres = startup(s, &ef);
                cov.record_l_startup(s, fres);
                let freq = json!([1, fid, "L.startup", [encode_state(s), encode_evidence(&ef)]])
                    .to_string();
                push(fid, freq, json!(fres));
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
                    push(pid, preq, json!(pres));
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
        push(id, req, encode_step(res));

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
            push(fid, freq, encode_step(fres));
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
                push(pid, preq, encode_step(pres));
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
            push(id, req, encode_step(res));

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
                push(fid, freq, encode_step(fres));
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
                    push(pid, preq, encode_step(pres));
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
        push(id, req, encode_step(res));

        for bit in 0..21usize {
            let ef = flip_evidence_bit(e, bit);
            la_seq += 1;
            let fid = format!("l.adv.f.{la_seq}");
            let fres = advance(s, &ef);
            cov.record_l_adv(s, fres);
            let freq =
                json!([1, fid, "L.advance", [encode_state(s), encode_evidence(&ef)]]).to_string();
            push(fid, freq, encode_step(fres));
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
                push(pid, preq, encode_step(pres));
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
                            push(id, req, encode_step(res));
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
                                push(id, req, encode_step(res));
                            }
                        }
                    }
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
        cov.record_l_init(s, ires);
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
        cov.record_l_mig(s, mres);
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
        cov.record_l_adv(s, ares);
        let areq = json!([1, aid, "L.advance", [encode_state(s), encode_evidence(&e)]]).to_string();
        push(aid, areq, encode_step(ares));
    }

    let min_vals: [Option<u64>; 6] = [
        None,
        Some(0),
        Some(1),
        Some(5),
        Some(u64::MAX - 1),
        Some(u64::MAX),
    ];
    let mut om_seq = 0usize;
    for a in min_vals {
        for b in min_vals {
            om_seq += 1;
            let id = format!("o.min.{om_seq}");
            let res = o_minimum(a, b);
            cov.record_o_min(a, b);
            let req =
                json!([1, id, "O.minimum", [encode_opt_u64(a), encode_opt_u64(b)]]).to_string();
            push(id, req, encode_opt_u64(res));
        }
    }

    let floor_rec: [u64; 6] = [0, 1, 100, u64::MAX - 2, u64::MAX - 1, u64::MAX];
    let floor_del: [u64; 6] = [0, 1, 2, 20, u64::MAX - 1, u64::MAX];
    let mut of_seq = 0usize;
    for r in floor_rec {
        for d in floor_del {
            of_seq += 1;
            let id = format!("o.floor.{of_seq}");
            let res = o_registration_floor(r, d);
            cov.record_o_floor(r, d);
            let req = json!([
                1,
                id,
                "O.registration_floor",
                [encode_u64(r), encode_u64(d)]
            ])
            .to_string();
            push(id, req, encode_u64(res));
        }
    }

    let o_witnesses: [OFacts; 24] = [
        OFacts {
            source: OSource::Submit,
            http: OHttp::H429,
            status: OStatus::Refused,
            header: Some(12),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Submit,
            http: OHttp::H429,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H503,
            code: OCode::ExactHalt,
            header: Some(45),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Judge,
            source: OSource::Submit,
            http: OHttp::H503,
            code: OCode::Closing,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Submit,
            http: OHttp::H202,
            job: OBinding::NewSafe,
            state: OState::Queued,
            header: Some(3),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Submit,
            http: OHttp::H409,
            job: OBinding::NewSafe,
            code: OCode::DuplicateFlight,
            has_error: true,
            header: Some(8),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Submit,
            http: OHttp::H429,
            job: OBinding::NewSafe,
            code: OCode::DuplicateFlight,
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Bound,
            http: OHttp::H202,
            job: OBinding::Exact,
            state: OState::Running,
            header: Some(4),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Bound,
            http: OHttp::H202,
            job: OBinding::Absent,
            state: OState::Processing,
            header: Some(6),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Bound,
            http: OHttp::H409,
            job: OBinding::Exact,
            code: OCode::DuplicateFlight,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H200,
            ok: OFlag::Yes,
            tx: OTx::Answer,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Judge,
            source: OSource::Bound,
            http: OHttp::H200,
            state: OState::Done,
            success: OFlag::Yes,
            tx: OTx::Judge,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Mine,
            source: OSource::Submit,
            http: OHttp::H200,
            ok: OFlag::Yes,
            attested: Some(2),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H409,
            code: OCode::AnswerDuplicate,
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Judge,
            source: OSource::Bound,
            http: OHttp::H403,
            state: OState::Done,
            code: OCode::JudgeDenied,
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H200,
            state: OState::Done,
            code: OCode::StaleSeed,
            nonce: Some(9),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Judge,
            source: OSource::Bound,
            http: OHttp::H400,
            state: OState::Done,
            code: OCode::SealedGrade,
            nonce: Some(0),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H408,
            state: OState::Expired,
            status: OStatus::Expired,
            code: OCode::Expired,
            processed: OFlag::No,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(5),
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(5),
            window: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Rejected,
            nonce: Some(5),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Registration,
            http: OHttp::H200,
            ok: OFlag::Yes,
            valid_credentials: true,
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Registration,
            http: OHttp::H403,
            ok: OFlag::No,
            proof_fields: true,
            header: Some(7),
            ..base_o_facts()
        },
        OFacts {
            source: OSource::Registration,
            http: OHttp::H429,
            ok: OFlag::No,
            header: Some(5),
            body: Some(30),
            ..base_o_facts()
        },
    ];
    cov.o_decide_witness_count = o_witnesses.len();
    let mut od_seq = 0usize;
    let mut op_seq = 0usize;
    for (w_idx, w) in o_witnesses.iter().copied().enumerate() {
        od_seq += 1;
        let id = format!("o.dec.w.{od_seq}");
        let res = o_decide(&w);
        cov.record_o_decide(&w, res);
        let req = json!([1, id, "O.decide", [encode_o_facts(&w)]]).to_string();
        push(id, req, encode_o_result_facts(res));

        op_seq += 1;
        let pid = format!("o.pend.w.{op_seq}");
        let pres = o_pending(&w);
        cov.record_o_pending(&w, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&w)]]).to_string();
        push(pid, preq, json!(pres));

        for bit in 0..12usize {
            let wf = flip_o_bool(w, bit);
            od_seq += 1;
            let fid = format!("o.dec.f.{od_seq}");
            let fres = o_decide(&wf);
            cov.record_o_decide(&wf, fres);
            let freq = json!([1, fid, "O.decide", [encode_o_facts(&wf)]]).to_string();
            push(fid, freq, encode_o_result_facts(fres));
        }

        for b1 in 0..12usize {
            for b2 in (b1 + 1)..12usize {
                let wf = flip_o_bool(flip_o_bool(w, b1), b2);
                od_seq += 1;
                let pair_id = format!("o.dec.pair.{od_seq}");
                let pair_res = o_decide(&wf);
                cov.record_o_decide(&wf, pair_res);
                cov.o_decide_pair_keys.insert((w_idx, b1, b2));
                let pair_req = json!([1, pair_id, "O.decide", [encode_o_facts(&wf)]]).to_string();
                push(pair_id, pair_req, encode_o_result_facts(pair_res));
            }
        }
    }

    for extra_src in [OSource::Receipt, OSource::Registration] {
        let f = OFacts {
            source: extra_src,
            http: OHttp::H202,
            job: OBinding::NewSafe,
            state: OState::Queued,
            ..base_o_facts()
        };
        op_seq += 1;
        let pid = format!("o.pend.nr.{op_seq}");
        let pres = o_pending(&f);
        cov.record_o_pending(&f, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&f)]]).to_string();
        push(pid, preq, json!(pres));
    }

    for i in 0..4096usize {
        let bias = (i % 3) != 0;
        let f = rand_o_facts(&mut rng, bias);

        let pid = format!("o.pend.r.{i}");
        let pres = o_pending(&f);
        cov.record_o_pending(&f, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&f)]]).to_string();
        push(pid, preq, json!(pres));

        let did = format!("o.dec.r.{i}");
        let dres = o_decide(&f);
        cov.record_o_decide(&f, dres);
        let dreq = json!([1, did, "O.decide", [encode_o_facts(&f)]]).to_string();
        push(did, dreq, encode_o_result_facts(dres));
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
