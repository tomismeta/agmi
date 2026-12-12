#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    Answer,
    Judge,
    Mine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Submit,
    Bound,
    Receipt,
    Registration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Http {
    H200,
    H202,
    H400,
    H403,
    H408,
    H409,
    H429,
    H503,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decode {
    Object,
    Bad,
    ExpiryOpposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flag {
    Absent,
    No,
    Yes,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    Absent,
    NewSafe,
    Exact,
    Mismatch,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tx {
    None,
    Answer,
    Judge,
    ExactReceipt,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Absent,
    Queued,
    Running,
    Processing,
    Done,
    Expired,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Absent,
    Pending,
    Processing,
    Included,
    Rejected,
    Expired,
    Refused,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    None,
    DuplicateFlight,
    Closing,
    ExactHalt,
    Expired,
    AnswerDuplicate,
    JudgeDenied,
    StaleSeed,
    Length,
    SealedGrade,
    Other,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    pub lane: Lane,
    pub source: Source,
    pub http: Http,
    pub decode: Decode,
    pub job: Binding,
    pub tx: Tx,
    pub state: State,
    pub status: Status,
    pub code: Code,
    pub ok: Flag,
    pub success: Flag,
    pub accepted: Flag,
    pub queued: Flag,
    pub processed: Flag,
    pub halted: Flag,
    pub nonce: Option<u64>,
    pub attested: Option<u64>,
    pub nonce_bad: bool,
    pub attested_bad: bool,
    pub nested_opposition: bool,
    pub has_error: bool,
    pub expiry_flat: bool,
    pub bound_current: bool,
    pub disputed: bool,
    pub address_matches: bool,
    pub credential_fields: bool,
    pub valid_credentials: bool,
    pub proof_fields: bool,
    pub bad_delay: bool,
    pub checkpoint: Flag,
    pub window: Flag,
    pub header: Option<u64>,
    pub body: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Unknown,
    Conflict,
    Mismatch,
    PendingBound,
    Queue,
    Include,
    Reject,
    Processed,
    ProcessedUncertain,
    Retry(u64),
    Expire,
    Mined,
    ReceiptOpen,
    ReceiptFinal,
    ReceiptRejected,
    Registered,
    RegistrationRejected(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    None,
    Account,
    Resource,
    AnswerJudgeEffects,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResultFacts {
    pub decision: Decision,
    pub scope: Scope,
    pub minimum: Option<u64>,
    pub usable: bool,
}

pub(crate) fn minimum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x >= y { x } else { y }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(crate) fn registration_floor(received: u64, delay: u64) -> u64 {
    received
        .saturating_add(delay)
        .saturating_add(u64::from(delay != 0))
}

fn any_flag_invalid(f: &Facts) -> bool {
    f.ok == Flag::Invalid
        || f.success == Flag::Invalid
        || f.accepted == Flag::Invalid
        || f.queued == Flag::Invalid
        || f.processed == Flag::Invalid
        || f.halted == Flag::Invalid
        || f.checkpoint == Flag::Invalid
        || f.window == Flag::Invalid
}

fn pending_common(f: &Facts) -> bool {
    f.decode == Decode::Object
        && matches!(f.source, Source::Submit | Source::Bound)
        && matches!(
            f.state,
            State::Absent | State::Queued | State::Running | State::Processing
        )
        && matches!(
            f.status,
            Status::Absent | Status::Pending | Status::Processing
        )
        && f.tx == Tx::None
        && !f.nested_opposition
        && !any_flag_invalid(f)
        && !f.nonce_bad
        && !f.attested_bad
        && f.nonce.is_none()
        && f.attested.is_none()
        && matches!(f.ok, Flag::Absent | Flag::Yes)
        && matches!(f.success, Flag::Absent | Flag::Yes)
        && matches!(f.accepted, Flag::Absent | Flag::Yes)
        && matches!(f.queued, Flag::Absent | Flag::Yes)
        && matches!(f.processed, Flag::Absent | Flag::No)
        && matches!(f.halted, Flag::Absent | Flag::No)
        && matches!(f.checkpoint, Flag::Absent | Flag::No)
        && matches!(f.window, Flag::Absent | Flag::No)
}

fn pending_job_compatible(f: &Facts) -> bool {
    match f.source {
        Source::Submit => f.job == Binding::NewSafe,
        Source::Bound => {
            f.bound_current
                && (f.job == Binding::Exact
                    || (f.job == Binding::Absent
                        && f.http == Http::H202
                        && f.code == Code::None
                        && !f.has_error
                        && matches!(f.state, State::Queued | State::Running | State::Processing)))
        }
        Source::Receipt | Source::Registration => false,
    }
}

pub(crate) fn pending(f: &Facts) -> bool {
    if !pending_common(f) || !pending_job_compatible(f) {
        return false;
    }
    match f.http {
        Http::H202 => (f.code == Code::None && !f.has_error) || f.code == Code::DuplicateFlight,
        Http::H409 | Http::H429 => f.code == Code::DuplicateFlight && f.job != Binding::Absent,
        _ => false,
    }
}

fn expiry_opposes(f: &Facts) -> bool {
    f.nested_opposition
        || f.job != Binding::Absent
        || f.tx != Tx::None
        || !matches!(f.state, State::Absent | State::Expired)
        || !matches!(f.status, Status::Absent | Status::Expired)
        || f.code == Code::DuplicateFlight
        || f.code == Code::Conflict
        || any_flag_invalid(f)
        || !matches!(f.ok, Flag::Absent | Flag::No)
        || !matches!(f.success, Flag::Absent | Flag::No)
        || !matches!(f.accepted, Flag::Absent | Flag::No)
        || !matches!(f.queued, Flag::Absent | Flag::No)
        || !matches!(f.processed, Flag::Absent | Flag::No)
        || !matches!(f.checkpoint, Flag::Absent | Flag::No)
        || !matches!(f.window, Flag::Absent | Flag::No)
        || f.halted == Flag::Yes
        || f.nonce.is_some()
        || f.nonce_bad
        || f.attested.is_some()
        || f.attested_bad
}

fn clean_refusal_body(f: &Facts) -> bool {
    f.job == Binding::Absent
        && f.tx == Tx::None
        && f.state == State::Absent
        && matches!(f.status, Status::Absent | Status::Refused)
        && matches!(f.ok, Flag::Absent | Flag::No)
        && matches!(f.success, Flag::Absent | Flag::No)
        && matches!(f.accepted, Flag::Absent | Flag::No)
        && matches!(f.queued, Flag::Absent | Flag::No)
        && matches!(f.processed, Flag::Absent | Flag::No)
        && matches!(f.checkpoint, Flag::Absent | Flag::No)
        && matches!(f.window, Flag::Absent | Flag::No)
        && !any_flag_invalid(f)
        && !f.nested_opposition
        && f.nonce.is_none()
        && !f.nonce_bad
        && f.attested.is_none()
        && !f.attested_bad
        && f.code != Code::Conflict
        && f.code != Code::DuplicateFlight
}

fn decide_receipt(f: &Facts) -> (Decision, bool) {
    if f.decode == Decode::ExpiryOpposition {
        return (Decision::Conflict, false);
    }
    if f.decode != Decode::Object {
        return (Decision::Unknown, false);
    }
    if !f.bound_current
        || !f.address_matches
        || f.job == Binding::Mismatch
        || f.job == Binding::Invalid
        || f.tx == Tx::Other
        || f.tx == Tx::Answer
        || f.tx == Tx::Judge
    {
        return (Decision::Mismatch, false);
    }
    if f.http != Http::H200 {
        if f.nested_opposition || f.code == Code::Conflict || any_flag_invalid(f) {
            return (Decision::Conflict, false);
        }
        return (Decision::Unknown, false);
    }
    if f.tx != Tx::ExactReceipt {
        return (Decision::Mismatch, false);
    }
    if f.nested_opposition
        || f.code != Code::None
        || f.has_error
        || f.nonce_bad
        || any_flag_invalid(f)
        || f.ok == Flag::No
        || f.success == Flag::No
        || f.accepted == Flag::No
        || f.processed == Flag::No
        || f.queued == Flag::Yes
        || f.halted == Flag::Yes
        || !matches!(f.state, State::Absent | State::Done)
    {
        return (Decision::Conflict, false);
    }
    let positive_nonce = f.nonce.is_some_and(|n| n > 0);
    if !positive_nonce {
        return (Decision::Unknown, false);
    }
    match f.status {
        Status::Rejected => {
            if f.checkpoint == Flag::Yes || f.window == Flag::Yes {
                (Decision::Conflict, false)
            } else {
                (Decision::ReceiptRejected, true)
            }
        }
        Status::Included => {
            if f.checkpoint == Flag::Yes {
                (Decision::ReceiptFinal, true)
            } else if f.window == Flag::Yes {
                (Decision::ReceiptOpen, true)
            } else {
                (Decision::Unknown, false)
            }
        }
        _ => (Decision::Unknown, false),
    }
}

fn decide_registration(f: &Facts, min: Option<u64>) -> (Decision, bool) {
    if f.decode == Decode::ExpiryOpposition {
        return (Decision::Conflict, false);
    }
    if f.decode != Decode::Object {
        return (Decision::Unknown, false);
    }
    if f.nested_opposition || f.code == Code::Conflict || any_flag_invalid(f) {
        return (Decision::Conflict, false);
    }
    if f.http == Http::H200 && f.ok == Flag::Yes {
        if !f.valid_credentials {
            return (Decision::Unknown, false);
        }
        if f.has_error || f.code != Code::None || f.success == Flag::No || f.halted == Flag::Yes {
            return (Decision::Conflict, false);
        }
        return (Decision::Registered, true);
    }
    if f.credential_fields {
        return (Decision::Conflict, false);
    }
    if !matches!(f.ok, Flag::Absent | Flag::No)
        || !matches!(f.success, Flag::Absent | Flag::No)
        || !matches!(f.accepted, Flag::Absent | Flag::No)
        || !matches!(f.queued, Flag::Absent | Flag::No)
        || !matches!(f.processed, Flag::Absent | Flag::No)
        || !matches!(f.checkpoint, Flag::Absent | Flag::No)
        || !matches!(f.window, Flag::Absent | Flag::No)
        || f.halted == Flag::Yes
        || f.state != State::Absent
        || !matches!(
            f.status,
            Status::Absent | Status::Rejected | Status::Refused
        )
        || f.code == Code::DuplicateFlight
        || f.tx != Tx::None
        || f.job != Binding::Absent
        || f.nonce.is_some()
        || f.nonce_bad
        || f.attested.is_some()
        || f.attested_bad
    {
        return (Decision::Conflict, false);
    }
    if f.bad_delay {
        return (Decision::Unknown, false);
    }
    if (f.http == Http::H403 && f.proof_fields) || (f.http == Http::H429 && f.body.is_some()) {
        return (Decision::RegistrationRejected(min.unwrap_or(0)), true);
    }
    (Decision::Unknown, false)
}

fn decide_wallet(f: &Facts, min: Option<u64>) -> (Decision, bool) {
    if f.source == Source::Bound && !f.bound_current {
        return (Decision::Mismatch, false);
    }
    let bound_expiry_candidate =
        f.source == Source::Bound && f.lane != Lane::Mine && f.http == Http::H408;
    if bound_expiry_candidate {
        if f.decode == Decode::ExpiryOpposition {
            return (Decision::Conflict, false);
        }
        if f.decode != Decode::Object {
            return (Decision::Unknown, false);
        }
        if f.state == State::Expired || f.code == Code::Expired {
            if expiry_opposes(f) || f.disputed {
                return (Decision::Conflict, false);
            }
            if f.state == State::Expired && f.code == Code::Expired && f.expiry_flat {
                return (Decision::Expire, true);
            }
            return (Decision::Unknown, false);
        }
    }
    if f.source == Source::Bound && (f.job == Binding::Mismatch || f.job == Binding::Invalid) {
        return (Decision::Mismatch, false);
    }
    if f.decode == Decode::ExpiryOpposition {
        return (Decision::Conflict, false);
    }
    if f.decode != Decode::Object {
        return (Decision::Unknown, false);
    }
    if f.code == Code::Conflict || f.nested_opposition || any_flag_invalid(f) {
        return (Decision::Conflict, false);
    }
    if pending(f) {
        if f.source == Source::Bound && f.job == Binding::Absent {
            return (Decision::PendingBound, true);
        }
        return (Decision::Queue, true);
    }
    if f.http == Http::H202 || f.code == Code::DuplicateFlight {
        if f.code == Code::DuplicateFlight
            || f.tx != Tx::None
            || f.ok == Flag::No
            || f.success == Flag::No
            || f.accepted == Flag::No
            || f.queued == Flag::No
            || f.processed == Flag::Yes
            || f.halted == Flag::Yes
            || f.checkpoint == Flag::Yes
            || f.window == Flag::Yes
            || f.nonce.is_some()
            || f.nonce_bad
            || f.attested.is_some()
            || f.attested_bad
            || (f.http == Http::H202 && (f.has_error || f.code != Code::None))
            || f.job == Binding::Invalid
            || f.job == Binding::Mismatch
        {
            return (Decision::Conflict, false);
        }
        return (Decision::Unknown, false);
    }
    if f.source == Source::Bound && f.state != State::Done {
        return (Decision::Unknown, false);
    }
    let refused_submit = f.source == Source::Submit
        && (f.http == Http::H429
            || (f.lane != Lane::Mine
                && f.http == Http::H503
                && matches!(f.code, Code::Closing | Code::ExactHalt)));
    if refused_submit {
        if clean_refusal_body(f) {
            let fallback = if f.http == Http::H429 { 5 } else { 30 };
            let delay = min.unwrap_or(fallback);
            let after = if delay == 0 { 1 } else { delay };
            return (Decision::Retry(after), true);
        }
        return (Decision::Conflict, false);
    }
    if f.job != Binding::Absent
        || f.accepted == Flag::Yes
        || f.queued == Flag::Yes
        || matches!(f.state, State::Queued | State::Running | State::Processing)
    {
        return (Decision::Conflict, false);
    }
    if (f.code != Code::None || f.has_error)
        && (f.ok == Flag::Yes
            || f.success == Flag::Yes
            || f.processed == Flag::Yes
            || f.checkpoint == Flag::Yes
            || f.window == Flag::Yes
            || f.tx != Tx::None
            || f.attested.is_some()
            || f.attested_bad
            || f.nonce_bad
            || matches!(
                f.status,
                Status::Included | Status::Pending | Status::Processing
            ))
    {
        return (Decision::Conflict, false);
    }
    if f.lane != Lane::Mine
        && f.tx == Tx::None
        && !f.nonce_bad
        && !f.attested_bad
        && f.attested.is_none()
        && f.ok != Flag::Yes
        && f.success != Flag::Yes
        && matches!(f.processed, Flag::Absent | Flag::No)
        && f.checkpoint != Flag::Yes
        && f.window != Flag::Yes
        && (f.state == State::Absent || (f.source == Source::Bound && f.state == State::Done))
    {
        let rejected = match f.lane {
            Lane::Answer => f.http == Http::H409 && f.code == Code::AnswerDuplicate,
            Lane::Judge => {
                matches!(f.http, Http::H400 | Http::H403 | Http::H409)
                    && f.code == Code::JudgeDenied
            }
            Lane::Mine => false,
        };
        if rejected {
            if f.nonce.is_some()
                || f.halted == Flag::Yes
                || !matches!(
                    f.status,
                    Status::Absent | Status::Rejected | Status::Refused
                )
            {
                return (Decision::Conflict, false);
            }
            return (Decision::Reject, true);
        }
        if f.source == Source::Bound
            && f.state == State::Done
            && matches!(f.http, Http::H200 | Http::H400)
        {
            let terminal = match f.lane {
                Lane::Answer => matches!(f.code, Code::StaleSeed | Code::Length),
                Lane::Judge => f.code == Code::SealedGrade,
                Lane::Mine => false,
            };
            if terminal {
                if f.halted == Flag::Yes
                    || !matches!(
                        f.status,
                        Status::Absent | Status::Rejected | Status::Refused
                    )
                {
                    return (Decision::Conflict, false);
                }
                if f.nonce.is_some_and(|n| n > 0) {
                    return (Decision::Processed, true);
                }
                return (Decision::ProcessedUncertain, true);
            }
        }
    }
    if f.http != Http::H200
        || f.has_error
        || f.code != Code::None
        || f.ok == Flag::No
        || f.success == Flag::No
        || f.halted == Flag::Yes
        || f.nonce_bad
        || f.attested_bad
        || !matches!(f.state, State::Absent | State::Done)
        || !matches!(f.status, Status::Absent | Status::Included)
        || (f.ok != Flag::Yes && f.success != Flag::Yes)
    {
        return (Decision::Unknown, false);
    }
    match f.lane {
        Lane::Mine => {
            if f.ok == Flag::Yes && f.attested.is_some() && f.tx == Tx::None {
                (Decision::Mined, true)
            } else {
                (Decision::Unknown, false)
            }
        }
        Lane::Answer => {
            if f.tx == Tx::Answer {
                (Decision::Include, true)
            } else {
                (Decision::Unknown, false)
            }
        }
        Lane::Judge => {
            if f.tx == Tx::Judge {
                (Decision::Include, true)
            } else {
                (Decision::Unknown, false)
            }
        }
    }
}

fn compute_scope(f: &Facts, decision: Decision, min: Option<u64>) -> Scope {
    if f.source == Source::Registration {
        return Scope::None;
    }
    if min.is_some() && f.http == Http::H202 && pending(f) {
        return Scope::Resource;
    }
    if min.is_some()
        && f.source == Source::Submit
        && f.http == Http::H503
        && matches!(f.lane, Lane::Answer | Lane::Judge)
        && f.code == Code::ExactHalt
        && matches!(decision, Decision::Retry(_))
    {
        return Scope::AnswerJudgeEffects;
    }
    if min.is_some() || f.http == Http::H429 {
        return Scope::Account;
    }
    Scope::None
}

pub(crate) fn decide(f: &Facts) -> ResultFacts {
    let min = minimum(f.header, f.body);
    let (decision, usable) = match f.source {
        Source::Receipt => decide_receipt(f),
        Source::Registration => decide_registration(f, min),
        Source::Submit | Source::Bound => decide_wallet(f, min),
    };
    let scope = compute_scope(f, decision, min);
    ResultFacts {
        decision,
        scope,
        minimum: min,
        usable,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Binding, Code, Decision, Decode, Facts, Flag, Http, Lane, Scope, Source, State, Status, Tx,
        any_flag_invalid, decide, minimum, pending, registration_floor,
    };

    fn any_lane() -> Lane {
        let v: u8 = kani::any();
        match v % 3 {
            0 => Lane::Answer,
            1 => Lane::Judge,
            _ => Lane::Mine,
        }
    }

    fn any_source() -> Source {
        let v: u8 = kani::any();
        match v % 4 {
            0 => Source::Submit,
            1 => Source::Bound,
            2 => Source::Receipt,
            _ => Source::Registration,
        }
    }

    fn any_http() -> Http {
        let v: u8 = kani::any();
        match v % 9 {
            0 => Http::H200,
            1 => Http::H202,
            2 => Http::H400,
            3 => Http::H403,
            4 => Http::H408,
            5 => Http::H409,
            6 => Http::H429,
            7 => Http::H503,
            _ => Http::Other,
        }
    }

    fn any_decode() -> Decode {
        let v: u8 = kani::any();
        match v % 3 {
            0 => Decode::Object,
            1 => Decode::Bad,
            _ => Decode::ExpiryOpposition,
        }
    }

    fn any_flag() -> Flag {
        let v: u8 = kani::any();
        match v % 4 {
            0 => Flag::Absent,
            1 => Flag::No,
            2 => Flag::Yes,
            _ => Flag::Invalid,
        }
    }

    fn any_binding() -> Binding {
        let v: u8 = kani::any();
        match v % 5 {
            0 => Binding::Absent,
            1 => Binding::NewSafe,
            2 => Binding::Exact,
            3 => Binding::Mismatch,
            _ => Binding::Invalid,
        }
    }

    fn any_tx() -> Tx {
        let v: u8 = kani::any();
        match v % 5 {
            0 => Tx::None,
            1 => Tx::Answer,
            2 => Tx::Judge,
            3 => Tx::ExactReceipt,
            _ => Tx::Other,
        }
    }

    fn any_state() -> State {
        let v: u8 = kani::any();
        match v % 7 {
            0 => State::Absent,
            1 => State::Queued,
            2 => State::Running,
            3 => State::Processing,
            4 => State::Done,
            5 => State::Expired,
            _ => State::Other,
        }
    }

    fn any_status() -> Status {
        let v: u8 = kani::any();
        match v % 8 {
            0 => Status::Absent,
            1 => Status::Pending,
            2 => Status::Processing,
            3 => Status::Included,
            4 => Status::Rejected,
            5 => Status::Expired,
            6 => Status::Refused,
            _ => Status::Other,
        }
    }

    fn any_code() -> Code {
        let v: u8 = kani::any();
        match v % 12 {
            0 => Code::None,
            1 => Code::DuplicateFlight,
            2 => Code::Closing,
            3 => Code::ExactHalt,
            4 => Code::Expired,
            5 => Code::AnswerDuplicate,
            6 => Code::JudgeDenied,
            7 => Code::StaleSeed,
            8 => Code::Length,
            9 => Code::SealedGrade,
            10 => Code::Other,
            _ => Code::Conflict,
        }
    }

    fn any_opt_u64() -> Option<u64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_facts() -> Facts {
        Facts {
            lane: any_lane(),
            source: any_source(),
            http: any_http(),
            decode: any_decode(),
            job: any_binding(),
            tx: any_tx(),
            state: any_state(),
            status: any_status(),
            code: any_code(),
            ok: any_flag(),
            success: any_flag(),
            accepted: any_flag(),
            queued: any_flag(),
            processed: any_flag(),
            halted: any_flag(),
            nonce: any_opt_u64(),
            attested: any_opt_u64(),
            nonce_bad: kani::any(),
            attested_bad: kani::any(),
            nested_opposition: kani::any(),
            has_error: kani::any(),
            expiry_flat: kani::any(),
            bound_current: kani::any(),
            disputed: kani::any(),
            address_matches: kani::any(),
            credential_fields: kani::any(),
            valid_credentials: kani::any(),
            proof_fields: kani::any(),
            bad_delay: kani::any(),
            checkpoint: any_flag(),
            window: any_flag(),
            header: any_opt_u64(),
            body: any_opt_u64(),
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_refusal() {
        let f = any_facts();
        let res = decide(&f);
        let p = pending(&f);
        let is_retry = matches!(res.decision, Decision::Retry(_));
        kani::cover!(is_retry && f.http == Http::H429);
        kani::cover!(is_retry && f.http == Http::H503 && res.scope == Scope::AnswerJudgeEffects);
        kani::cover!(
            !is_retry
                && f.source == Source::Submit
                && f.http == Http::H429
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Submit
                && f.http == Http::H429
                && f.checkpoint == Flag::Yes
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Submit
                && f.http == Http::H429
                && f.code == Code::DuplicateFlight
                && !p
                && res.decision == Decision::Conflict
        );
        kani::cover!(!is_retry && f.decode != Decode::Object);
        if f.decode != Decode::Object
            || f.nested_opposition
            || f.code == Code::Conflict
            || any_flag_invalid(&f)
        {
            assert!(!is_retry);
            assert!(!res.usable);
        }
        if f.checkpoint == Flag::Yes || f.window == Flag::Yes {
            assert!(!is_retry);
        }
        if matches!(f.source, Source::Submit | Source::Bound)
            && f.decode == Decode::Object
            && f.code == Code::DuplicateFlight
            && !p
        {
            assert!(matches!(
                res.decision,
                Decision::Conflict | Decision::Mismatch
            ));
            assert!(!res.usable);
        }
        if let Decision::Retry(after) = res.decision {
            assert!(after >= 1);
            assert!(res.usable);
            assert_eq!(f.source, Source::Submit);
            assert_eq!(f.decode, Decode::Object);
            assert_eq!(f.job, Binding::Absent);
            assert_eq!(f.tx, Tx::None);
            assert_eq!(f.state, State::Absent);
            assert!(matches!(f.status, Status::Absent | Status::Refused));
            assert!(matches!(f.checkpoint, Flag::Absent | Flag::No));
            assert!(matches!(f.window, Flag::Absent | Flag::No));
            assert!(!f.nested_opposition);
            assert!(f.nonce.is_none() && !f.nonce_bad);
            assert!(f.attested.is_none() && !f.attested_bad);
            assert!(
                f.http == Http::H429
                    || (f.lane != Lane::Mine
                        && f.http == Http::H503
                        && matches!(f.code, Code::Closing | Code::ExactHalt))
            );
            if let Some(m) = res.minimum {
                assert!(after >= m);
            }
        }
        if res.scope == Scope::AnswerJudgeEffects {
            assert!(is_retry);
            assert_eq!(f.source, Source::Submit);
            assert_eq!(f.http, Http::H503);
            assert!(matches!(f.lane, Lane::Answer | Lane::Judge));
            assert_eq!(f.code, Code::ExactHalt);
            assert!(res.minimum.is_some());
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_queue_scope() {
        let f = any_facts();
        let p = pending(&f);
        let res = decide(&f);
        kani::cover!(p && res.decision == Decision::Queue && res.scope == Scope::Resource);
        kani::cover!(p && res.decision == Decision::PendingBound && res.scope == Scope::Resource);
        kani::cover!(p && res.decision == Decision::Queue && res.scope == Scope::Account);
        kani::cover!(!p && f.http == Http::H202 && res.scope == Scope::Account);
        kani::cover!(
            f.source == Source::Submit
                && f.http == Http::H202
                && f.job == Binding::NewSafe
                && f.checkpoint == Flag::Yes
                && res.decision == Decision::Conflict
                && res.scope == Scope::Account
        );
        kani::cover!(
            f.source == Source::Bound
                && f.http == Http::H202
                && f.window == Flag::Yes
                && res.decision == Decision::Conflict
                && res.scope == Scope::Account
        );
        if f.checkpoint == Flag::Yes || f.window == Flag::Yes {
            assert!(!p);
            assert!(!matches!(
                res.decision,
                Decision::Queue | Decision::PendingBound
            ));
            assert_ne!(res.scope, Scope::Resource);
        }
        if matches!(res.decision, Decision::Queue | Decision::PendingBound) {
            assert!(p);
            assert!(res.usable);
        }
        if res.scope == Scope::Resource {
            assert!(p);
            assert_eq!(f.http, Http::H202);
            assert!(res.minimum.is_some());
            assert!(matches!(
                res.decision,
                Decision::Queue | Decision::PendingBound
            ));
        }
        if f.http == Http::H202
            && matches!(f.source, Source::Submit | Source::Bound)
            && res.minimum.is_some()
        {
            assert_eq!(res.scope == Scope::Resource, p);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_expiry() {
        let f = any_facts();
        let res = decide(&f);
        kani::cover!(res.decision == Decision::Expire);
        kani::cover!(
            f.source == Source::Bound
                && f.http == Http::H408
                && f.disputed
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Bound
                && f.http == Http::H408
                && f.state == State::Expired
                && f.code == Code::Expired
                && f.checkpoint == Flag::Yes
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Bound
                && f.http == Http::H408
                && f.state == State::Expired
                && f.code == Code::Expired
                && f.window == Flag::Yes
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Bound && f.http == Http::H408 && res.decision == Decision::Unknown
        );
        if res.decision == Decision::Expire {
            assert!(res.usable);
            assert_eq!(f.source, Source::Bound);
            assert_ne!(f.lane, Lane::Mine);
            assert_eq!(f.http, Http::H408);
            assert_eq!(f.decode, Decode::Object);
            assert!(f.bound_current);
            assert!(!f.disputed);
            assert!(f.expiry_flat);
            assert_eq!(f.state, State::Expired);
            assert_eq!(f.code, Code::Expired);
            assert_eq!(f.job, Binding::Absent);
            assert_eq!(f.tx, Tx::None);
            assert!(matches!(f.checkpoint, Flag::Absent | Flag::No));
            assert!(matches!(f.window, Flag::Absent | Flag::No));
            assert!(!f.nested_opposition);
        }
        if f.checkpoint == Flag::Yes || f.window == Flag::Yes {
            assert_ne!(res.decision, Decision::Expire);
        }
        if f.source == Source::Bound
            && f.lane != Lane::Mine
            && f.http == Http::H408
            && f.decode == Decode::Object
            && f.bound_current
            && (f.state == State::Expired || f.code == Code::Expired)
            && (f.checkpoint == Flag::Yes || f.window == Flag::Yes)
        {
            assert_eq!(res.decision, Decision::Conflict);
            assert!(!res.usable);
        }
        if f.disputed {
            assert_ne!(res.decision, Decision::Expire);
        }
        if res.decision == Decision::Mismatch {
            assert!(!res.usable);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_receipt() {
        let mut f = any_facts();
        f.source = Source::Receipt;
        let res = decide(&f);
        kani::cover!(res.decision == Decision::ReceiptFinal);
        kani::cover!(res.decision == Decision::ReceiptOpen);
        kani::cover!(res.decision == Decision::ReceiptRejected);
        kani::cover!(res.decision == Decision::Conflict);
        kani::cover!(res.decision == Decision::Mismatch);
        kani::cover!(res.decision == Decision::Unknown);
        kani::cover!(
            f.http == Http::H200
                && f.status == Status::Included
                && f.checkpoint == Flag::Yes
                && f.accepted == Flag::No
                && res.decision == Decision::Conflict
                && !res.usable
        );
        kani::cover!(
            f.http == Http::H200
                && f.status == Status::Included
                && f.checkpoint == Flag::Yes
                && f.processed == Flag::No
                && res.decision == Decision::Conflict
                && !res.usable
        );
        kani::cover!(
            f.http == Http::H200
                && f.status == Status::Included
                && f.checkpoint == Flag::Yes
                && f.state == State::Processing
                && res.decision == Decision::Conflict
                && !res.usable
        );
        kani::cover!(
            f.http == Http::H200
                && f.status == Status::Other
                && f.nonce.is_some_and(|n| n > 0)
                && res.decision == Decision::Unknown
                && !res.usable
        );
        assert!(matches!(
            res.decision,
            Decision::ReceiptFinal
                | Decision::ReceiptOpen
                | Decision::ReceiptRejected
                | Decision::Conflict
                | Decision::Mismatch
                | Decision::Unknown
        ));
        assert!(matches!(res.scope, Scope::None | Scope::Account));
        assert_eq!(
            res.usable,
            matches!(
                res.decision,
                Decision::ReceiptFinal | Decision::ReceiptOpen | Decision::ReceiptRejected
            )
        );
        if res.decision == Decision::ReceiptFinal {
            assert!(res.usable);
            assert_eq!(f.http, Http::H200);
            assert_eq!(f.decode, Decode::Object);
            assert!(f.bound_current);
            assert!(f.address_matches);
            assert_eq!(f.tx, Tx::ExactReceipt);
            assert_eq!(f.status, Status::Included);
            assert!(matches!(f.state, State::Absent | State::Done));
            assert_eq!(f.checkpoint, Flag::Yes);
            assert!(f.nonce.is_some_and(|n| n > 0));
            assert!(!f.nonce_bad);
            assert!(!f.has_error);
            assert!(!f.nested_opposition);
            assert_eq!(f.code, Code::None);
            assert_ne!(f.ok, Flag::No);
            assert_ne!(f.success, Flag::No);
            assert_ne!(f.accepted, Flag::No);
            assert_ne!(f.processed, Flag::No);
            assert_ne!(f.queued, Flag::Yes);
            assert_ne!(f.halted, Flag::Yes);
            assert!(!any_flag_invalid(&f));
        }
        if matches!(
            res.decision,
            Decision::Unknown | Decision::Conflict | Decision::Mismatch
        ) {
            assert!(!res.usable);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_registration() {
        let mut f = any_facts();
        f.source = Source::Registration;
        let res = decide(&f);
        kani::cover!(res.decision == Decision::Registered);
        kani::cover!(matches!(res.decision, Decision::RegistrationRejected(_)));
        kani::cover!(res.decision == Decision::Conflict);
        kani::cover!(res.decision == Decision::Unknown);
        kani::cover!(
            f.http == Http::H429
                && f.body.is_some()
                && f.state == State::Processing
                && f.status == Status::Included
                && res.decision == Decision::Conflict
                && !res.usable
        );
        kani::cover!(
            f.http == Http::H403
                && f.proof_fields
                && f.checkpoint == Flag::Yes
                && res.decision == Decision::Conflict
                && !res.usable
        );
        kani::cover!(
            f.http == Http::H429
                && f.body.is_some()
                && f.code == Code::DuplicateFlight
                && res.decision == Decision::Conflict
                && !res.usable
        );
        assert_eq!(res.scope, Scope::None);
        assert!(!matches!(res.decision, Decision::Retry(_)));
        assert!(matches!(
            res.decision,
            Decision::Registered
                | Decision::RegistrationRejected(_)
                | Decision::Conflict
                | Decision::Unknown
        ));
        if res.decision == Decision::Registered {
            assert!(res.usable);
            assert_eq!(f.decode, Decode::Object);
            assert_eq!(f.http, Http::H200);
            assert_eq!(f.ok, Flag::Yes);
            assert!(f.valid_credentials);
            assert!(!f.has_error);
            assert!(!f.nested_opposition);
            assert_eq!(f.code, Code::None);
        }
        if let Decision::RegistrationRejected(delay) = res.decision {
            assert!(res.usable);
            assert_eq!(f.decode, Decode::Object);
            assert_eq!(f.state, State::Absent);
            assert!(matches!(
                f.status,
                Status::Absent | Status::Rejected | Status::Refused
            ));
            assert!(matches!(f.checkpoint, Flag::Absent | Flag::No));
            assert!(matches!(f.window, Flag::Absent | Flag::No));
            assert_ne!(f.code, Code::DuplicateFlight);
            assert_ne!(f.code, Code::Conflict);
            assert!(matches!(f.ok, Flag::Absent | Flag::No));
            assert!(matches!(f.success, Flag::Absent | Flag::No));
            assert!(matches!(f.accepted, Flag::Absent | Flag::No));
            assert!(matches!(f.queued, Flag::Absent | Flag::No));
            assert!(matches!(f.processed, Flag::Absent | Flag::No));
            assert_ne!(f.halted, Flag::Yes);
            assert_eq!(f.tx, Tx::None);
            assert_eq!(f.job, Binding::Absent);
            assert!(f.nonce.is_none() && !f.nonce_bad);
            assert!(f.attested.is_none() && !f.attested_bad);
            assert!(!f.credential_fields);
            assert!(!f.bad_delay);
            assert!(!f.nested_opposition);
            assert!(!any_flag_invalid(&f));
            assert_eq!(delay, minimum(f.header, f.body).unwrap_or(0));
            assert!(
                (f.http == Http::H403 && f.proof_fields)
                    || (f.http == Http::H429 && f.body.is_some())
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_minima() {
        let a = any_opt_u64();
        let b = any_opt_u64();
        let m = minimum(a, b);
        kani::cover!(a.is_some() && b.is_some() && m == a && a != b);
        kani::cover!(a.is_some() && b.is_some() && m == b && a != b);
        kani::cover!(a.is_some() && b.is_none());
        kani::cover!(a.is_none() && b.is_some());
        kani::cover!(a.is_none() && b.is_none());
        match (a, b) {
            (Some(x), Some(y)) => {
                assert!(m.is_some());
                let v = m.unwrap();
                assert!(v >= x && v >= y);
                assert!(v == x || v == y);
            }
            (Some(x), None) => assert_eq!(m, Some(x)),
            (None, Some(y)) => assert_eq!(m, Some(y)),
            (None, None) => assert_eq!(m, None),
        }
        let received: u64 = kani::any();
        let delay: u64 = kani::any();
        let floor = registration_floor(received, delay);
        kani::cover!(delay == 0 && floor == received);
        kani::cover!(delay > 0 && floor < u64::MAX);
        kani::cover!(floor == u64::MAX && delay > 0);
        assert!(floor >= received);
        let extra = u64::from(delay != 0);
        match received
            .checked_add(delay)
            .and_then(|v| v.checked_add(extra))
        {
            Some(exact) => assert_eq!(floor, exact),
            None => assert_eq!(floor, u64::MAX),
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn o_processed() {
        let f = any_facts();
        let res = decide(&f);
        kani::cover!(res.decision == Decision::Reject);
        kani::cover!(res.decision == Decision::Processed);
        kani::cover!(res.decision == Decision::ProcessedUncertain);
        kani::cover!(
            f.lane == Lane::Answer
                && f.source == Source::Submit
                && f.http == Http::H409
                && f.code == Code::AnswerDuplicate
                && f.status == Status::Included
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.lane == Lane::Answer
                && f.source == Source::Bound
                && f.state == State::Done
                && f.code == Code::StaleSeed
                && f.processed == Flag::Yes
                && res.decision == Decision::Conflict
        );
        kani::cover!(
            f.source == Source::Bound
                && f.state == State::Done
                && !matches!(
                    res.decision,
                    Decision::Processed | Decision::ProcessedUncertain
                )
        );
        if res.decision == Decision::Reject {
            assert!(res.usable);
            assert_ne!(f.lane, Lane::Mine);
            assert_eq!(f.tx, Tx::None);
            assert!(matches!(
                f.status,
                Status::Absent | Status::Rejected | Status::Refused
            ));
            assert!(matches!(f.processed, Flag::Absent | Flag::No));
            assert_ne!(f.ok, Flag::Yes);
            assert_ne!(f.success, Flag::Yes);
            assert_ne!(f.accepted, Flag::Yes);
            assert_ne!(f.queued, Flag::Yes);
            assert_ne!(f.checkpoint, Flag::Yes);
            assert_ne!(f.window, Flag::Yes);
            assert_ne!(f.halted, Flag::Yes);
            assert!(f.nonce.is_none() && !f.nonce_bad);
            assert!(f.attested.is_none() && !f.attested_bad);
        }
        if matches!(
            res.decision,
            Decision::Processed | Decision::ProcessedUncertain
        ) {
            assert!(res.usable);
            assert_eq!(f.source, Source::Bound);
            assert_eq!(f.state, State::Done);
            assert!(matches!(f.http, Http::H200 | Http::H400));
            assert_ne!(f.lane, Lane::Mine);
            assert_eq!(f.tx, Tx::None);
            assert!(matches!(
                f.status,
                Status::Absent | Status::Rejected | Status::Refused
            ));
            assert!(matches!(f.processed, Flag::Absent | Flag::No));
            assert_ne!(f.ok, Flag::Yes);
            assert_ne!(f.success, Flag::Yes);
            assert_ne!(f.accepted, Flag::Yes);
            assert_ne!(f.queued, Flag::Yes);
            assert_ne!(f.checkpoint, Flag::Yes);
            assert_ne!(f.window, Flag::Yes);
            assert_ne!(f.halted, Flag::Yes);
            assert!(!f.nonce_bad && f.attested.is_none() && !f.attested_bad);
        }
        if res.decision == Decision::Processed {
            assert!(f.nonce.is_some_and(|n| n > 0));
        }
        if f.nonce.is_none() || f.nonce == Some(0) || f.nonce_bad {
            assert_ne!(res.decision, Decision::Processed);
        }
    }
}
