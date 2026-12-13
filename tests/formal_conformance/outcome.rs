use crate::decision::outcome::{
    Binding as OBinding, Code as OCode, Decision as ODecision, Decode as ODecode, Facts as OFacts,
    Flag as OFlag, Http as OHttp, Lane as OLane, ResultFacts as OResultFacts, Scope as OScope,
    Source as OSource, State as OState, Status as OStatus, Tx as OTx, decide as o_decide,
    minimum as o_minimum, pending as o_pending, registration_floor as o_registration_floor,
};
use crate::{Rng, VectorSink, encode_opt_u64, encode_u64};
use serde_json::{Value, json};
use std::collections::HashSet;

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

const O_GUARD_DIM_COUNT: usize = 28;

fn o_opt_u64_class(v: Option<u64>) -> u8 {
    match v {
        None => 0,
        Some(0) => 1,
        Some(_) => 2,
    }
}

fn o_guard_class_count(dim: usize) -> u8 {
    match dim {
        0..=11 => 2,
        12..=19 => 4,
        20 => 3,
        21 => 5,
        22 => 5,
        23 => 7,
        24 => 8,
        25 => 12,
        26..=27 => 3,
        _ => 1,
    }
}

fn o_guard_signature(f: &OFacts) -> [u8; O_GUARD_DIM_COUNT] {
    [
        u8::from(f.nonce_bad),
        u8::from(f.attested_bad),
        u8::from(f.nested_opposition),
        u8::from(f.has_error),
        u8::from(f.expiry_flat),
        u8::from(f.bound_current),
        u8::from(f.disputed),
        u8::from(f.address_matches),
        u8::from(f.credential_fields),
        u8::from(f.valid_credentials),
        u8::from(f.proof_fields),
        u8::from(f.bad_delay),
        o_flag_ord(f.ok) as u8,
        o_flag_ord(f.success) as u8,
        o_flag_ord(f.accepted) as u8,
        o_flag_ord(f.queued) as u8,
        o_flag_ord(f.processed) as u8,
        o_flag_ord(f.halted) as u8,
        o_flag_ord(f.checkpoint) as u8,
        o_flag_ord(f.window) as u8,
        o_decode_ord(f.decode) as u8,
        o_binding_ord(f.job) as u8,
        o_tx_ord(f.tx) as u8,
        o_state_ord(f.state) as u8,
        o_status_ord(f.status) as u8,
        o_code_ord(f.code) as u8,
        o_opt_u64_class(f.nonce),
        o_opt_u64_class(f.attested),
    ]
}

fn flag_from_ord(v: u8) -> OFlag {
    match v {
        0 => OFlag::Absent,
        1 => OFlag::No,
        2 => OFlag::Yes,
        _ => OFlag::Invalid,
    }
}

fn set_o_guard_class(f: OFacts, dim: usize, class: u8) -> OFacts {
    let mut out = f;
    let b = class != 0;
    match dim {
        0 => out.nonce_bad = b,
        1 => out.attested_bad = b,
        2 => out.nested_opposition = b,
        3 => out.has_error = b,
        4 => out.expiry_flat = b,
        5 => out.bound_current = b,
        6 => out.disputed = b,
        7 => out.address_matches = b,
        8 => out.credential_fields = b,
        9 => out.valid_credentials = b,
        10 => out.proof_fields = b,
        11 => out.bad_delay = b,
        12 => out.ok = flag_from_ord(class),
        13 => out.success = flag_from_ord(class),
        14 => out.accepted = flag_from_ord(class),
        15 => out.queued = flag_from_ord(class),
        16 => out.processed = flag_from_ord(class),
        17 => out.halted = flag_from_ord(class),
        18 => out.checkpoint = flag_from_ord(class),
        19 => out.window = flag_from_ord(class),
        20 => {
            out.decode = match class {
                0 => ODecode::Object,
                1 => ODecode::Bad,
                _ => ODecode::ExpiryOpposition,
            }
        }
        21 => {
            out.job = match class {
                0 => OBinding::Absent,
                1 => OBinding::NewSafe,
                2 => OBinding::Exact,
                3 => OBinding::Mismatch,
                _ => OBinding::Invalid,
            }
        }
        22 => {
            out.tx = match class {
                0 => OTx::None,
                1 => OTx::Answer,
                2 => OTx::Judge,
                3 => OTx::ExactReceipt,
                _ => OTx::Other,
            }
        }
        23 => {
            out.state = match class {
                0 => OState::Absent,
                1 => OState::Queued,
                2 => OState::Running,
                3 => OState::Processing,
                4 => OState::Done,
                5 => OState::Expired,
                _ => OState::Other,
            }
        }
        24 => {
            out.status = match class {
                0 => OStatus::Absent,
                1 => OStatus::Pending,
                2 => OStatus::Processing,
                3 => OStatus::Included,
                4 => OStatus::Rejected,
                5 => OStatus::Expired,
                6 => OStatus::Refused,
                _ => OStatus::Other,
            }
        }
        25 => {
            out.code = match class {
                0 => OCode::None,
                1 => OCode::DuplicateFlight,
                2 => OCode::Closing,
                3 => OCode::ExactHalt,
                4 => OCode::Expired,
                5 => OCode::AnswerDuplicate,
                6 => OCode::JudgeDenied,
                7 => OCode::StaleSeed,
                8 => OCode::Length,
                9 => OCode::SealedGrade,
                10 => OCode::Other,
                _ => OCode::Conflict,
            }
        }
        26 => {
            out.nonce = match class {
                0 => None,
                1 => Some(0),
                _ => Some(7),
            }
        }
        27 => {
            out.attested = match class {
                0 => None,
                1 => Some(0),
                _ => Some(2),
            }
        }
        _ => {}
    }
    out
}

fn alt_o_guard_class(cur: u8, dim: usize) -> u8 {
    match dim {
        0..=11 => 1 - cur,
        12..=19 => {
            if cur == 2 {
                1
            } else {
                2
            }
        }
        20 => {
            if cur == 0 {
                2
            } else {
                0
            }
        }
        21 => {
            if cur == 0 {
                3
            } else {
                0
            }
        }
        22 => {
            if cur == 0 {
                4
            } else {
                0
            }
        }
        23 => {
            if cur == 3 {
                5
            } else {
                3
            }
        }
        24 => {
            if cur == 3 {
                7
            } else {
                3
            }
        }
        25 => {
            if cur == 1 {
                11
            } else {
                1
            }
        }
        26 | 27 => {
            if cur == 2 {
                0
            } else {
                2
            }
        }
        _ => 0,
    }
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

#[derive(Default)]
pub(crate) struct Coverage {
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
    o_pending_lane_branches: HashSet<(usize, usize, usize, usize, bool)>,
    o_pending_single_invals: HashSet<(usize, usize, u8)>,
    o_pending_pair_keys: HashSet<(usize, usize, usize)>,
    o_pending_semantic: HashSet<&'static str>,
    o_decide_decisions: [usize; 17],
    o_decide_scopes: [usize; 4],
    o_decide_usable: [usize; 2],
    o_decide_branches: HashSet<(usize, usize, usize, bool)>,
    o_decide_lane_http_branches: HashSet<(usize, usize, usize, usize)>,
    o_decide_guard_classes: HashSet<(usize, u8)>,
    o_decide_single_invals: HashSet<(usize, usize, u8)>,
    o_decide_pair_keys: HashSet<(usize, usize, usize)>,
    o_decide_semantic: HashSet<&'static str>,
    o_witness_sigs: Vec<(usize, usize, usize, [u8; O_GUARD_DIM_COUNT])>,
    o_pending_witness_indices: Vec<usize>,
    o_decide_witness_count: usize,
}

impl Coverage {
    fn register_o_witnesses(&mut self, witnesses: &[OFacts]) {
        self.o_decide_witness_count = witnesses.len();
        self.o_witness_sigs.clear();
        self.o_pending_witness_indices.clear();
        for (idx, w) in witnesses.iter().enumerate() {
            self.o_witness_sigs.push((
                o_lane_ord(w.lane),
                o_source_ord(w.source),
                o_http_ord(w.http),
                o_guard_signature(w),
            ));
            if o_pending(w) {
                self.o_pending_witness_indices.push(idx);
            }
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
        let lane = o_lane_ord(f.lane);
        let src = o_source_ord(f.source);
        let http = o_http_ord(f.http);
        self.o_pending_branches
            .insert((src, http, o_binding_ord(f.job), res));
        self.o_pending_lane_branches
            .insert((lane, src, http, o_binding_ord(f.job), res));
        let sig = o_guard_signature(f);
        for (w_idx, &(wl, ws, wh, wsig)) in self.o_witness_sigs.iter().enumerate() {
            if wl != lane || ws != src || wh != http {
                continue;
            }
            let mut count = 0usize;
            let mut d1 = 0usize;
            let mut d2 = 0usize;
            for dim in 0..O_GUARD_DIM_COUNT {
                if sig[dim] != wsig[dim] {
                    if count == 0 {
                        d1 = dim;
                    } else if count == 1 {
                        d2 = dim;
                    }
                    count += 1;
                    if count > 2 {
                        break;
                    }
                }
            }
            if count == 1 {
                self.o_pending_single_invals.insert((w_idx, d1, sig[d1]));
            } else if count == 2 {
                self.o_pending_pair_keys.insert((w_idx, d1, d2));
            }
        }
        if matches!(f.source, OSource::Submit | OSource::Bound)
            && f.http == OHttp::H202
            && f.checkpoint == OFlag::Yes
            && !res
        {
            self.o_pending_semantic.insert("pos_checkpoint_pending");
        }
        if matches!(f.source, OSource::Submit | OSource::Bound)
            && f.http == OHttp::H202
            && f.window == OFlag::Yes
            && !res
        {
            self.o_pending_semantic.insert("pos_window_pending");
        }
    }

    fn record_o_decide(&mut self, f: &OFacts, res: OResultFacts) {
        let lane = o_lane_ord(f.lane);
        let src = o_source_ord(f.source);
        let http = o_http_ord(f.http);
        let d_ord = o_decision_ord(res.decision);
        let sc_ord = o_scope_ord(res.scope);
        if matches!(
            res.decision,
            ODecision::Unknown | ODecision::Conflict | ODecision::Mismatch
        ) {
            assert!(!res.usable);
        }
        self.o_decide_decisions[d_ord] += 1;
        self.o_decide_scopes[sc_ord] += 1;
        self.o_decide_usable[usize::from(res.usable)] += 1;
        self.o_decide_branches
            .insert((src, d_ord, sc_ord, res.usable));
        self.o_decide_lane_http_branches
            .insert((lane, src, http, d_ord));
        let sig = o_guard_signature(f);
        for (dim, &val) in sig.iter().enumerate() {
            self.o_decide_guard_classes.insert((dim, val));
        }
        for (w_idx, &(wl, ws, wh, wsig)) in self.o_witness_sigs.iter().enumerate() {
            if wl != lane || ws != src || wh != http {
                continue;
            }
            let mut count = 0usize;
            let mut d1 = 0usize;
            let mut d2 = 0usize;
            for dim in 0..O_GUARD_DIM_COUNT {
                if sig[dim] != wsig[dim] {
                    if count == 0 {
                        d1 = dim;
                    } else if count == 1 {
                        d2 = dim;
                    }
                    count += 1;
                    if count > 2 {
                        break;
                    }
                }
            }
            if count == 1 {
                self.o_decide_single_invals.insert((w_idx, d1, sig[d1]));
            } else if count == 2 {
                self.o_decide_pair_keys.insert((w_idx, d1, d2));
            }
        }
        if matches!(f.source, OSource::Submit | OSource::Bound)
            && f.http == OHttp::H202
            && f.checkpoint == OFlag::Yes
            && f.header.is_some()
            && res.decision == ODecision::Conflict
            && res.scope == OScope::Account
            && !res.usable
        {
            self.o_decide_semantic.insert("pos_checkpoint_pending");
        }
        if matches!(f.source, OSource::Submit | OSource::Bound)
            && f.http == OHttp::H202
            && f.window == OFlag::Yes
            && f.header.is_some()
            && res.decision == ODecision::Conflict
            && res.scope == OScope::Account
            && !res.usable
        {
            self.o_decide_semantic.insert("pos_window_pending");
        }
        if f.source == OSource::Bound
            && f.http == OHttp::H408
            && f.state == OState::Expired
            && f.code == OCode::Expired
            && f.checkpoint == OFlag::Yes
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("pos_checkpoint_expiry");
        }
        if f.source == OSource::Bound
            && f.http == OHttp::H408
            && f.state == OState::Expired
            && f.code == OCode::Expired
            && f.window == OFlag::Yes
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("pos_window_expiry");
        }
        if f.source == OSource::Submit
            && f.http == OHttp::H429
            && f.checkpoint == OFlag::Yes
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("pos_checkpoint_refusal");
        }
        if f.source == OSource::Receipt
            && f.http == OHttp::H200
            && f.status == OStatus::Included
            && f.checkpoint == OFlag::Yes
            && f.accepted == OFlag::No
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("neg_accepted_final_receipt");
        }
        if f.source == OSource::Receipt
            && f.http == OHttp::H200
            && f.status == OStatus::Included
            && f.checkpoint == OFlag::Yes
            && f.processed == OFlag::No
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("neg_processed_final_receipt");
        }
        if f.source == OSource::Receipt
            && f.http == OHttp::H200
            && f.status == OStatus::Included
            && f.checkpoint == OFlag::Yes
            && f.state == OState::Processing
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("bad_state_final_receipt");
        }
        if f.source == OSource::Receipt
            && f.http == OHttp::H200
            && f.status == OStatus::Other
            && f.nonce.is_some_and(|n| n > 0)
            && res.decision == ODecision::Unknown
            && !res.usable
        {
            self.o_decide_semantic.insert("malformed_receipt_unusable");
        }
        if f.source == OSource::Receipt
            && f.http == OHttp::H200
            && f.status == OStatus::Included
            && f.checkpoint == OFlag::Absent
            && f.window == OFlag::Absent
            && res.decision == ODecision::Unknown
            && !res.usable
        {
            self.o_decide_semantic.insert("incomplete_receipt_unusable");
        }
        if f.source == OSource::Submit
            && f.http == OHttp::H429
            && f.code == OCode::DuplicateFlight
            && f.job == OBinding::Absent
            && f.state == OState::Processing
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("dup_flight_conflict");
        }
        if f.lane == OLane::Answer
            && f.source == OSource::Submit
            && f.http == OHttp::H409
            && f.code == OCode::AnswerDuplicate
            && f.status == OStatus::Included
            && f.nonce.is_some()
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic
                .insert("reject_409_acceptance_conflict");
        }
        if f.lane == OLane::Answer
            && f.source == OSource::Bound
            && f.http == OHttp::H400
            && f.state == OState::Done
            && f.code == OCode::StaleSeed
            && f.processed == OFlag::Yes
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic
                .insert("done_stale_processed_conflict");
        }
        if f.lane == OLane::Answer
            && f.source == OSource::Bound
            && f.http == OHttp::H400
            && f.state == OState::Done
            && f.code == OCode::StaleSeed
            && f.status == OStatus::Included
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic.insert("done_stale_status_conflict");
        }
        if f.source == OSource::Registration
            && f.http == OHttp::H429
            && f.body.is_some()
            && f.state == OState::Processing
            && f.status == OStatus::Included
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic
                .insert("registration_state_status_conflict");
        }
        if f.source == OSource::Registration
            && f.http == OHttp::H403
            && f.proof_fields
            && f.checkpoint == OFlag::Yes
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic
                .insert("registration_checkpoint_conflict");
        }
        if f.source == OSource::Registration
            && f.http == OHttp::H429
            && f.body.is_some()
            && f.code == OCode::DuplicateFlight
            && res.decision == ODecision::Conflict
            && !res.usable
        {
            self.o_decide_semantic
                .insert("registration_dup_flight_conflict");
        }
    }

    pub(crate) fn assert_complete(&self) {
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

        for (lane, src, http, dec) in [
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H429,
                ODecision::Retry(1),
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H429,
                ODecision::Retry(1),
            ),
            (
                OLane::Mine,
                OSource::Submit,
                OHttp::H429,
                ODecision::Retry(1),
            ),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H503,
                ODecision::Retry(1),
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H503,
                ODecision::Retry(1),
            ),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H202,
                ODecision::Queue,
            ),
            (OLane::Judge, OSource::Submit, OHttp::H202, ODecision::Queue),
            (OLane::Mine, OSource::Submit, OHttp::H202, ODecision::Queue),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H409,
                ODecision::Queue,
            ),
            (OLane::Judge, OSource::Submit, OHttp::H409, ODecision::Queue),
            (OLane::Mine, OSource::Submit, OHttp::H409, ODecision::Queue),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H429,
                ODecision::Queue,
            ),
            (OLane::Judge, OSource::Submit, OHttp::H429, ODecision::Queue),
            (OLane::Mine, OSource::Submit, OHttp::H429, ODecision::Queue),
            (OLane::Answer, OSource::Bound, OHttp::H202, ODecision::Queue),
            (OLane::Judge, OSource::Bound, OHttp::H202, ODecision::Queue),
            (OLane::Mine, OSource::Bound, OHttp::H202, ODecision::Queue),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H202,
                ODecision::PendingBound,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H202,
                ODecision::PendingBound,
            ),
            (
                OLane::Mine,
                OSource::Bound,
                OHttp::H202,
                ODecision::PendingBound,
            ),
            (OLane::Answer, OSource::Bound, OHttp::H409, ODecision::Queue),
            (OLane::Judge, OSource::Bound, OHttp::H409, ODecision::Queue),
            (OLane::Mine, OSource::Bound, OHttp::H409, ODecision::Queue),
            (OLane::Answer, OSource::Bound, OHttp::H429, ODecision::Queue),
            (OLane::Judge, OSource::Bound, OHttp::H429, ODecision::Queue),
            (OLane::Mine, OSource::Bound, OHttp::H429, ODecision::Queue),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H200,
                ODecision::Include,
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H200,
                ODecision::Include,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H200,
                ODecision::Include,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H200,
                ODecision::Include,
            ),
            (OLane::Mine, OSource::Submit, OHttp::H200, ODecision::Mined),
            (OLane::Mine, OSource::Bound, OHttp::H200, ODecision::Mined),
            (
                OLane::Answer,
                OSource::Submit,
                OHttp::H409,
                ODecision::Reject,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H409,
                ODecision::Reject,
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H400,
                ODecision::Reject,
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H403,
                ODecision::Reject,
            ),
            (
                OLane::Judge,
                OSource::Submit,
                OHttp::H409,
                ODecision::Reject,
            ),
            (OLane::Judge, OSource::Bound, OHttp::H400, ODecision::Reject),
            (OLane::Judge, OSource::Bound, OHttp::H403, ODecision::Reject),
            (OLane::Judge, OSource::Bound, OHttp::H409, ODecision::Reject),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H200,
                ODecision::Processed,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H400,
                ODecision::Processed,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H200,
                ODecision::Processed,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H400,
                ODecision::Processed,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H200,
                ODecision::ProcessedUncertain,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H400,
                ODecision::ProcessedUncertain,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H200,
                ODecision::ProcessedUncertain,
            ),
            (
                OLane::Judge,
                OSource::Bound,
                OHttp::H400,
                ODecision::ProcessedUncertain,
            ),
            (
                OLane::Answer,
                OSource::Bound,
                OHttp::H408,
                ODecision::Expire,
            ),
            (OLane::Judge, OSource::Bound, OHttp::H408, ODecision::Expire),
            (
                OLane::Answer,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptFinal,
            ),
            (
                OLane::Judge,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptFinal,
            ),
            (
                OLane::Mine,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptFinal,
            ),
            (
                OLane::Answer,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptOpen,
            ),
            (
                OLane::Judge,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptOpen,
            ),
            (
                OLane::Mine,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptOpen,
            ),
            (
                OLane::Answer,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptRejected,
            ),
            (
                OLane::Judge,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptRejected,
            ),
            (
                OLane::Mine,
                OSource::Receipt,
                OHttp::H200,
                ODecision::ReceiptRejected,
            ),
            (
                OLane::Answer,
                OSource::Registration,
                OHttp::H200,
                ODecision::Registered,
            ),
            (
                OLane::Answer,
                OSource::Registration,
                OHttp::H403,
                ODecision::RegistrationRejected(0),
            ),
            (
                OLane::Answer,
                OSource::Registration,
                OHttp::H429,
                ODecision::RegistrationRejected(0),
            ),
        ] {
            let key = (
                o_lane_ord(lane),
                o_source_ord(src),
                o_http_ord(http),
                o_decision_ord(dec),
            );
            assert!(
                self.o_decide_lane_http_branches.contains(&key),
                "O.decide missing (lane, source, http, decision) product ({lane:?}, {src:?}, {http:?}, {dec:?})"
            );
        }

        for dim in 0..O_GUARD_DIM_COUNT {
            for cls in 0..o_guard_class_count(dim) {
                assert!(
                    self.o_decide_guard_classes.contains(&(dim, cls)),
                    "O.decide missing guard equivalence class (dim={dim}, class={cls})"
                );
            }
        }

        assert!(
            self.o_decide_witness_count >= 20,
            "O.decide expected at least 20 canonical witnesses"
        );
        for w in 0..self.o_decide_witness_count {
            let wsig = self.o_witness_sigs[w].3;
            for (dim, &wcls) in wsig.iter().enumerate() {
                for cls in 0..o_guard_class_count(dim) {
                    if cls == wcls {
                        continue;
                    }
                    assert!(
                        self.o_decide_single_invals.contains(&(w, dim, cls)),
                        "O.decide missing single-guard invalidation (w={w}, dim={dim}, cls={cls})"
                    );
                    assert!(
                        self.o_pending_single_invals.contains(&(w, dim, cls)),
                        "O.pending missing single-guard invalidation (w={w}, dim={dim}, cls={cls})"
                    );
                }
            }
            for d1 in 0..O_GUARD_DIM_COUNT {
                for d2 in (d1 + 1)..O_GUARD_DIM_COUNT {
                    assert!(
                        self.o_decide_pair_keys.contains(&(w, d1, d2)),
                        "O.decide missing pairwise guard key ({w}, {d1}, {d2})"
                    );
                }
            }
        }
        for &w in &self.o_pending_witness_indices {
            for d1 in 0..O_GUARD_DIM_COUNT {
                for d2 in (d1 + 1)..O_GUARD_DIM_COUNT {
                    assert!(
                        self.o_pending_pair_keys.contains(&(w, d1, d2)),
                        "O.pending missing pairwise guard key ({w}, {d1}, {d2})"
                    );
                }
            }
        }

        for key in ["pos_checkpoint_pending", "pos_window_pending"] {
            assert!(
                self.o_pending_semantic.contains(key),
                "O.pending missing semantic coverage key {key}"
            );
        }
        for key in [
            "pos_checkpoint_pending",
            "pos_window_pending",
            "pos_checkpoint_expiry",
            "pos_window_expiry",
            "pos_checkpoint_refusal",
            "neg_accepted_final_receipt",
            "neg_processed_final_receipt",
            "bad_state_final_receipt",
            "malformed_receipt_unusable",
            "incomplete_receipt_unusable",
            "dup_flight_conflict",
            "reject_409_acceptance_conflict",
            "done_stale_processed_conflict",
            "done_stale_status_conflict",
            "registration_state_status_conflict",
            "registration_checkpoint_conflict",
            "registration_dup_flight_conflict",
        ] {
            assert!(
                self.o_decide_semantic.contains(key),
                "O.decide missing semantic coverage key {key}"
            );
        }
    }

    pub(crate) fn total(&self) -> usize {
        let o_dec_sum: usize = self.o_decide_decisions.iter().sum();
        self.o_min_none_none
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

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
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
            sink.push(id, req, encode_opt_u64(res));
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
            sink.push(id, req, encode_u64(res));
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
    cov.register_o_witnesses(&o_witnesses);
    let mut od_seq = 0usize;
    let mut op_seq = 0usize;
    for w in o_witnesses {
        od_seq += 1;
        let id = format!("o.dec.w.{od_seq}");
        let res = o_decide(&w);
        cov.record_o_decide(&w, res);
        let req = json!([1, id, "O.decide", [encode_o_facts(&w)]]).to_string();
        sink.push(id, req, encode_o_result_facts(res));

        op_seq += 1;
        let pid = format!("o.pend.w.{op_seq}");
        let pres = o_pending(&w);
        cov.record_o_pending(&w, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&w)]]).to_string();
        sink.push(pid, preq, json!(pres));

        let wsig = o_guard_signature(&w);
        for (dim, &wcls) in wsig.iter().enumerate() {
            for cls in 0..o_guard_class_count(dim) {
                if cls == wcls {
                    continue;
                }
                let wf = set_o_guard_class(w, dim, cls);
                od_seq += 1;
                let fid = format!("o.dec.f.{od_seq}");
                let fres = o_decide(&wf);
                cov.record_o_decide(&wf, fres);
                let freq = json!([1, fid, "O.decide", [encode_o_facts(&wf)]]).to_string();
                sink.push(fid, freq, encode_o_result_facts(fres));

                op_seq += 1;
                let pfid = format!("o.pend.f.{op_seq}");
                let pfres = o_pending(&wf);
                cov.record_o_pending(&wf, pfres);
                let pfreq = json!([1, pfid, "O.pending", [encode_o_facts(&wf)]]).to_string();
                sink.push(pfid, pfreq, json!(pfres));
            }
        }

        for (d1, &wcls1) in wsig.iter().enumerate() {
            let c1 = alt_o_guard_class(wcls1, d1);
            let w1 = set_o_guard_class(w, d1, c1);
            for (d2, &wcls2) in wsig.iter().enumerate().skip(d1 + 1) {
                let c2 = alt_o_guard_class(wcls2, d2);
                let wf = set_o_guard_class(w1, d2, c2);
                od_seq += 1;
                let pair_id = format!("o.dec.pair.{od_seq}");
                let pair_res = o_decide(&wf);
                cov.record_o_decide(&wf, pair_res);
                let pair_req = json!([1, pair_id, "O.decide", [encode_o_facts(&wf)]]).to_string();
                sink.push(pair_id, pair_req, encode_o_result_facts(pair_res));

                if pres {
                    op_seq += 1;
                    let ppid = format!("o.pend.pair.{op_seq}");
                    let ppres = o_pending(&wf);
                    cov.record_o_pending(&wf, ppres);
                    let ppreq = json!([1, ppid, "O.pending", [encode_o_facts(&wf)]]).to_string();
                    sink.push(ppid, ppreq, json!(ppres));
                }
            }
        }
    }

    let mut extra_o_cases: Vec<OFacts> = Vec::new();
    for lane in [OLane::Answer, OLane::Judge, OLane::Mine] {
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Submit,
            http: OHttp::H429,
            status: OStatus::Refused,
            header: Some(12),
            ..base_o_facts()
        });
        for http in [OHttp::H202, OHttp::H409, OHttp::H429] {
            let dup = http != OHttp::H202;
            extra_o_cases.push(OFacts {
                lane,
                source: OSource::Submit,
                http,
                job: OBinding::NewSafe,
                state: if dup { OState::Absent } else { OState::Queued },
                code: if dup {
                    OCode::DuplicateFlight
                } else {
                    OCode::None
                },
                has_error: dup,
                header: Some(5),
                ..base_o_facts()
            });
            extra_o_cases.push(OFacts {
                lane,
                source: OSource::Bound,
                http,
                job: OBinding::Exact,
                state: if dup { OState::Absent } else { OState::Running },
                code: if dup {
                    OCode::DuplicateFlight
                } else {
                    OCode::None
                },
                has_error: dup,
                header: Some(5),
                ..base_o_facts()
            });
        }
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Bound,
            http: OHttp::H202,
            job: OBinding::Absent,
            state: OState::Processing,
            header: Some(6),
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(5),
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(5),
            window: OFlag::Yes,
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Rejected,
            nonce: Some(5),
            ..base_o_facts()
        });
    }
    for lane in [OLane::Answer, OLane::Judge] {
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Submit,
            http: OHttp::H503,
            code: OCode::ExactHalt,
            header: Some(30),
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Submit,
            http: OHttp::H200,
            ok: OFlag::Yes,
            tx: if lane == OLane::Answer {
                OTx::Answer
            } else {
                OTx::Judge
            },
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Bound,
            http: OHttp::H200,
            state: OState::Done,
            success: OFlag::Yes,
            tx: if lane == OLane::Answer {
                OTx::Answer
            } else {
                OTx::Judge
            },
            ..base_o_facts()
        });
        extra_o_cases.push(OFacts {
            lane,
            source: OSource::Bound,
            http: OHttp::H408,
            state: OState::Expired,
            status: OStatus::Expired,
            code: OCode::Expired,
            processed: OFlag::No,
            ..base_o_facts()
        });
        for http in [OHttp::H200, OHttp::H400] {
            let code = if lane == OLane::Answer {
                OCode::StaleSeed
            } else {
                OCode::SealedGrade
            };
            extra_o_cases.push(OFacts {
                lane,
                source: OSource::Bound,
                http,
                state: OState::Done,
                code,
                nonce: Some(7),
                ..base_o_facts()
            });
            extra_o_cases.push(OFacts {
                lane,
                source: OSource::Bound,
                http,
                state: OState::Done,
                code,
                nonce: None,
                ..base_o_facts()
            });
        }
    }
    extra_o_cases.push(OFacts {
        lane: OLane::Mine,
        source: OSource::Bound,
        http: OHttp::H200,
        state: OState::Done,
        ok: OFlag::Yes,
        attested: Some(3),
        ..base_o_facts()
    });
    extra_o_cases.push(OFacts {
        lane: OLane::Answer,
        source: OSource::Bound,
        http: OHttp::H409,
        state: OState::Done,
        code: OCode::AnswerDuplicate,
        has_error: true,
        ..base_o_facts()
    });
    for source in [OSource::Submit, OSource::Bound] {
        let state = if source == OSource::Bound {
            OState::Done
        } else {
            OState::Absent
        };
        for http in [OHttp::H400, OHttp::H403, OHttp::H409] {
            extra_o_cases.push(OFacts {
                lane: OLane::Judge,
                source,
                http,
                state,
                code: OCode::JudgeDenied,
                has_error: true,
                ..base_o_facts()
            });
        }
    }
    extra_o_cases.extend([
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H202,
            job: OBinding::NewSafe,
            checkpoint: OFlag::Yes,
            header: Some(10),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H202,
            job: OBinding::NewSafe,
            window: OFlag::Yes,
            header: Some(10),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H408,
            state: OState::Expired,
            code: OCode::Expired,
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H408,
            state: OState::Expired,
            code: OCode::Expired,
            window: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H429,
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(4),
            checkpoint: OFlag::Yes,
            accepted: OFlag::No,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(4),
            checkpoint: OFlag::Yes,
            processed: OFlag::No,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            state: OState::Processing,
            nonce: Some(4),
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Other,
            nonce: Some(4),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Receipt,
            http: OHttp::H200,
            tx: OTx::ExactReceipt,
            status: OStatus::Included,
            nonce: Some(4),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H429,
            code: OCode::DuplicateFlight,
            state: OState::Processing,
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Submit,
            http: OHttp::H409,
            code: OCode::AnswerDuplicate,
            status: OStatus::Included,
            nonce: Some(7),
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H400,
            state: OState::Done,
            code: OCode::StaleSeed,
            processed: OFlag::Yes,
            nonce: Some(7),
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Bound,
            http: OHttp::H400,
            state: OState::Done,
            code: OCode::StaleSeed,
            status: OStatus::Included,
            nonce: Some(7),
            has_error: true,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Registration,
            http: OHttp::H429,
            ok: OFlag::No,
            state: OState::Processing,
            status: OStatus::Included,
            body: Some(0),
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Registration,
            http: OHttp::H403,
            ok: OFlag::No,
            proof_fields: true,
            checkpoint: OFlag::Yes,
            ..base_o_facts()
        },
        OFacts {
            lane: OLane::Answer,
            source: OSource::Registration,
            http: OHttp::H429,
            ok: OFlag::No,
            code: OCode::DuplicateFlight,
            body: Some(10),
            ..base_o_facts()
        },
    ]);
    for f in extra_o_cases {
        od_seq += 1;
        let id = format!("o.dec.x.{od_seq}");
        let res = o_decide(&f);
        cov.record_o_decide(&f, res);
        let req = json!([1, id, "O.decide", [encode_o_facts(&f)]]).to_string();
        sink.push(id, req, encode_o_result_facts(res));

        op_seq += 1;
        let pid = format!("o.pend.x.{op_seq}");
        let pres = o_pending(&f);
        cov.record_o_pending(&f, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&f)]]).to_string();
        sink.push(pid, preq, json!(pres));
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
        sink.push(pid, preq, json!(pres));
    }

    for i in 0..4096usize {
        let bias = (i % 3) != 0;
        let f = rand_o_facts(rng, bias);

        let pid = format!("o.pend.r.{i}");
        let pres = o_pending(&f);
        cov.record_o_pending(&f, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&f)]]).to_string();
        sink.push(pid, preq, json!(pres));

        let did = format!("o.dec.r.{i}");
        let dres = o_decide(&f);
        cov.record_o_decide(&f, dres);
        let dreq = json!([1, did, "O.decide", [encode_o_facts(&f)]]).to_string();
        sink.push(did, dreq, encode_o_result_facts(dres));
    }
}
