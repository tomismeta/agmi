#[path = "../src/decision/mod.rs"]
mod decision;

use decision::answer_loop::{
    Allowance, Directive as ADirective, Exec as AExec, Exposure as AExposure, Order as AOrder,
    Pick as APick, Progress as AProgress, Reason as AReason, Ruling as ARuling, Stage as AStage,
    Stop as AStop, Verdict as AVerdict, approve, charged as a_charged, clamp as a_clamp, debit,
    eligible as a_eligible, next_directive as a_next_directive, remaining as a_remaining,
    resolve_verdict as a_resolve_verdict,
};
use decision::fairness::{Bid as FBid, Choice as FChoice, choose as f_choose};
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
use decision::reconciliation::{
    Decay as RDecay, Dispatch as RDispatch, Job as RJob, JudgeAction as RJudgeAction,
    Observation as RObservation, Page as RPage, Response as RResponse, Settlement as RSettlement,
    Streak as RStreak, Target as RTarget, admit as r_admit, child_depth as r_child_depth,
    closed as r_closed, decay as r_decay, judge as r_judge, send as r_send, streak as r_streak,
};
use decision::update_policy::{
    Cache as UCache, Comparison as UComparison, Merge as UMerge, Notice as UNotice,
    Order as UOrder, Probe as UProbe, Scope as UScope, Status as UStatus, Version as UVersion,
    notice as u_notice, order as u_order,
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

fn encode_u32(v: u32) -> Value {
    json!(v.to_string())
}

fn encode_u16(v: u16) -> Value {
    json!(v.to_string())
}

fn encode_u8(v: u8) -> Value {
    json!(v.to_string())
}

fn encode_i64(v: i64) -> Value {
    json!(v.to_string())
}

fn encode_opt_i64(opt: Option<i64>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_i64(v)]),
    }
}

fn encode_opt_u8(opt: Option<u8>) -> Value {
    match opt {
        None => json!([]),
        Some(v) => json!([encode_u8(v)]),
    }
}

fn a_stage_ord(s: AStage) -> usize {
    match s {
        AStage::Pitch => 0,
        AStage::Sharpen => 1,
        AStage::Select => 2,
    }
}

fn a_exec_ord(e: AExec) -> usize {
    match e {
        AExec::Reserved => 0,
        AExec::NotStarted => 1,
        AExec::Completed => 2,
        AExec::Unknown => 3,
    }
}

fn a_order_ord(o: AOrder) -> usize {
    match o {
        AOrder::IncumbentFirst => 0,
        AOrder::ChallengerFirst => 1,
    }
}

fn a_pick_ord(p: APick) -> usize {
    match p {
        APick::A => 0,
        APick::B => 1,
        APick::Tie => 2,
    }
}

fn a_reason_ord(r: AReason) -> usize {
    match r {
        AReason::StrongerMechanism => 0,
        AReason::BetterConstraintFit => 1,
        AReason::HigherOriginality => 2,
        AReason::ClearerPrecision => 3,
        AReason::TieEquivalent => 4,
        AReason::ChallengerRegression => 5,
        AReason::InsufficientEvidence => 6,
    }
}

fn a_stop_ord(s: AStop) -> usize {
    match s {
        AStop::PlanCompleted => 0,
        AStop::BudgetHeadroomExhausted => 1,
        AStop::DeadlineReachedWithIncumbent => 2,
        AStop::IncumbentKeptAfterSlotUnknown => 3,
        AStop::PrelaunchStoppedSelect => 4,
        AStop::PrelaunchStoppedAdditionalPitches => 5,
        AStop::PrelaunchStoppedSharpen => 6,
        AStop::NoValidCandidate => 7,
        AStop::AbortedBudget => 8,
        AStop::AbortedDeadline => 9,
        AStop::AbortedUnknown => 10,
        AStop::AbortedPrelaunch => 11,
    }
}

fn encode_a_verdict(v: AVerdict) -> Value {
    json!([
        [a_order_ord(v.order)],
        [a_pick_ord(v.pick)],
        [a_reason_ord(v.reason)],
        encode_u8(v.grade_a),
        encode_u8(v.grade_b),
        v.rules_a,
        v.rules_b,
        v.strict
    ])
}

fn encode_a_ruling(r: ARuling) -> Value {
    match r {
        ARuling::Promote(reason) => json!([0, [a_reason_ord(reason)]]),
        ARuling::Disqualify => json!([1]),
        ARuling::Keep(reason) => json!([2, [a_reason_ord(reason)]]),
        ARuling::Tie => json!([3]),
        ARuling::Contradictory => json!([4]),
        ARuling::Rules => json!([5]),
        ARuling::NoImprovement => json!([6]),
        ARuling::Lower => json!([7]),
    }
}

fn encode_a_exposure(x: AExposure) -> Value {
    json!([
        encode_u64(x.run_cap),
        encode_u64(x.work_cap),
        encode_u64(x.run_used),
        encode_u64(x.work_used)
    ])
}

fn encode_a_progress(p: &AProgress) -> Value {
    json!([
        p.reserved,
        p.unknown,
        p.expired,
        p.incumbent,
        p.challenger,
        p.select_not_started,
        p.pitch_not_started,
        p.sharpen_not_started,
        encode_u8(p.pitches),
        encode_u8(p.pitch_limit),
        encode_u8(p.sharpens),
        encode_u8(p.sharpen_limit),
        encode_a_exposure(p.exposure)
    ])
}

fn encode_a_directive(d: ADirective) -> Value {
    match d {
        ADirective::Wait => json!([0]),
        ADirective::Run(st) => json!([1, [a_stage_ord(st)]]),
        ADirective::Commit(stop) => json!([2, [a_stop_ord(stop)]]),
        ADirective::Close(stop) => json!([3, [a_stop_ord(stop)]]),
    }
}

fn encode_f_bid(b: FBid) -> Value {
    json!([
        b.served,
        encode_u64(b.remaining_s),
        encode_u32(b.subsec_ns),
        encode_i64(b.due_at)
    ])
}

fn encode_f_bids(bids: &[Option<FBid>; 3]) -> Value {
    let enc = |ob: Option<FBid>| match ob {
        None => json!([]),
        Some(b) => json!([encode_f_bid(b)]),
    };
    json!([enc(bids[0]), enc(bids[1]), enc(bids[2])])
}

fn encode_f_opt_choice(c: Option<FChoice>) -> Value {
    match c {
        None => json!([]),
        Some(ch) => json!([[encode_u8(ch.winner), encode_u8(ch.reset_mask)]]),
    }
}

fn r_target_ord(t: RTarget) -> usize {
    match t {
        RTarget::None => 0,
        RTarget::Pending => 1,
        RTarget::Prepared => 2,
    }
}

fn r_page_ord(p: RPage) -> usize {
    match p {
        RPage::None => 0,
        RPage::Found => 1,
        RPage::CompleteAbsent => 2,
        RPage::Partial => 3,
        RPage::Invalid => 4,
    }
}

fn r_judge_action_ord(a: RJudgeAction) -> usize {
    match a {
        RJudgeAction::Idle => 0,
        RJudgeAction::Consume => 1,
        RJudgeAction::ConfirmAbsent => 2,
        RJudgeAction::Pace => 3,
        RJudgeAction::Refresh => 4,
    }
}

fn r_streak_ord(s: RStreak) -> usize {
    match s {
        RStreak::Zero => 0,
        RStreak::One => 1,
        RStreak::Two => 2,
    }
}

fn r_response_ord(r: RResponse) -> usize {
    match r {
        RResponse::Missing404 => 0,
        RResponse::Other404 => 1,
        RResponse::Server5xx => 2,
        RResponse::Transport => 3,
        RResponse::Other => 4,
    }
}

fn encode_r_obs(o: RObservation) -> Value {
    json!([[r_response_ord(o.response)], o.complete, o.cancelled])
}

fn encode_r_job(j: &RJob) -> Value {
    json!([
        j.pending_job,
        j.no_tx,
        j.revision_match,
        j.authority_match,
        j.trusted_clock,
        j.current_evidence,
        j.historical,
        j.nonblocking,
        j.open_capacity,
        j.in_flight,
        j.active_sequence,
        j.obs_preserves,
        j.read_preserves,
        [r_streak_ord(j.streak)],
        encode_opt_i64(j.bound_since),
        encode_i64(j.first),
        encode_i64(j.last_result),
        encode_i64(j.started),
        encode_i64(j.now),
        encode_opt_i64(j.last_job_ok),
        encode_opt_i64(j.last_origin_ok),
        encode_u16(j.jitter)
    ])
}

fn encode_r_decay(d: RDecay) -> Value {
    match d {
        RDecay::Ordinary => json!([0]),
        RDecay::Paced(cadence, due_at) => json!([1, encode_i64(cadence), encode_i64(due_at)]),
        RDecay::Retired => json!([2]),
    }
}

fn encode_r_settlement(s: RSettlement) -> Value {
    json!([
        s.confirmed,
        s.tx,
        encode_opt_u64(s.epoch),
        encode_opt_u64(s.latest),
        encode_i64(s.updated),
        encode_i64(s.now)
    ])
}

fn encode_r_dispatch(d: &RDispatch) -> Value {
    json!([
        d.authority,
        d.account,
        d.lane,
        d.generation,
        d.revision,
        d.work_current,
        d.enabled,
        d.permit,
        d.deadline,
        d.cadence,
        d.floor,
        d.capacity,
        d.risk,
        d.committed,
        d.witness
    ])
}

fn u_version_ord(v: UVersion) -> usize {
    match v {
        UVersion::Older => 0,
        UVersion::Equal => 1,
        UVersion::Newer => 2,
    }
}

fn u_status_ord(s: UStatus) -> usize {
    match s {
        UStatus::Ahead => 0,
        UStatus::Behind => 1,
        UStatus::Other => 2,
    }
}

fn u_merge_ord(m: UMerge) -> usize {
    match m {
        UMerge::Invalid => 0,
        UMerge::Installed => 1,
        UMerge::Published => 2,
        UMerge::Other => 3,
    }
}

fn u_order_ord(o: UOrder) -> usize {
    match o {
        UOrder::Unsupported => 0,
        UOrder::Identical => 1,
        UOrder::InstalledNewer => 2,
        UOrder::Dirty => 3,
        UOrder::Unreleased => 4,
        UOrder::Rebuilt => 5,
        UOrder::VersionConflict => 6,
        UOrder::Compare => 7,
        UOrder::BadBinding => 8,
        UOrder::Unverified => 9,
        UOrder::InstalledAhead => 10,
        UOrder::Available => 11,
    }
}

fn u_scope_ord(s: UScope) -> usize {
    match s {
        UScope::OtherPins => 0,
        UScope::ActiveDifferent => 1,
        UScope::ActiveExact => 2,
    }
}

fn u_notice_ord(n: UNotice) -> usize {
    match n {
        UNotice::Hidden => 0,
        UNotice::Stale => 1,
        UNotice::Current => 2,
        UNotice::Available => 3,
    }
}

fn encode_u_probe(p: UProbe) -> Value {
    json!([
        encode_u64(p.protocol),
        [u_version_ord(p.version)],
        p.same_digest,
        p.dirty,
        p.prerelease,
        p.metadata,
        p.same_commit
    ])
}

fn encode_u_comparison(c: UComparison) -> Value {
    json!([
        c.url_exact,
        c.base_exact,
        [u_status_ord(c.status)],
        [u_merge_ord(c.merge)],
        encode_opt_u64(c.ahead_by),
        encode_opt_u64(c.behind_by)
    ])
}

fn encode_u_opt_comparison(c: Option<UComparison>) -> Value {
    match c {
        None => json!([]),
        Some(cmp) => json!([encode_u_comparison(cmp)]),
    }
}

fn encode_u_order(o: UOrder) -> Value {
    json!([u_order_ord(o)])
}

fn encode_u_cache(c: &UCache) -> Value {
    json!([
        [u_scope_ord(c.scope)],
        c.attempt_active,
        c.selected_digest,
        c.success,
        c.available,
        encode_i64(c.checked),
        encode_opt_i64(c.finished),
        encode_i64(c.due),
        encode_i64(c.at)
    ])
}

fn encode_u_notice(n: UNotice) -> Value {
    json!([u_notice_ord(n)])
}

fn invalidate_u_probe_dim(mut p: UProbe, dim: usize) -> UProbe {
    match dim {
        0 => p.protocol = if p.protocol == 1 { 2 } else { 1 },
        1 => {
            p.version = match p.version {
                UVersion::Newer => UVersion::Equal,
                UVersion::Equal | UVersion::Older => UVersion::Newer,
            }
        }
        2 => p.same_digest = !p.same_digest,
        3 => p.dirty = !p.dirty,
        4 => p.prerelease = !p.prerelease,
        5 => p.metadata = !p.metadata,
        _ => p.same_commit = !p.same_commit,
    }
    p
}

fn invalidate_u_order_dim(
    mut p: UProbe,
    mut cmp: UComparison,
    dim: usize,
) -> (UProbe, UComparison) {
    match dim {
        0..=6 => p = invalidate_u_probe_dim(p, dim),
        7 => cmp.url_exact = !cmp.url_exact,
        8 => cmp.base_exact = !cmp.base_exact,
        9 => {
            cmp.status = match cmp.status {
                UStatus::Ahead | UStatus::Behind => UStatus::Other,
                UStatus::Other => UStatus::Ahead,
            }
        }
        10 => {
            cmp.merge = match cmp.merge {
                UMerge::Installed | UMerge::Published => UMerge::Other,
                UMerge::Other | UMerge::Invalid => UMerge::Invalid,
            }
        }
        11 => {
            cmp.ahead_by = if cmp.ahead_by == Some(0) {
                Some(1)
            } else {
                Some(0)
            }
        }
        _ => {
            cmp.behind_by = if cmp.behind_by == Some(0) {
                Some(1)
            } else {
                Some(0)
            }
        }
    }
    (p, cmp)
}

fn swap_a_verdict(v: AVerdict) -> AVerdict {
    AVerdict {
        order: match v.order {
            AOrder::IncumbentFirst => AOrder::ChallengerFirst,
            AOrder::ChallengerFirst => AOrder::IncumbentFirst,
        },
        pick: match v.pick {
            APick::A => APick::B,
            APick::B => APick::A,
            APick::Tie => APick::Tie,
        },
        reason: v.reason,
        grade_a: v.grade_b,
        grade_b: v.grade_a,
        rules_a: v.rules_b,
        rules_b: v.rules_a,
        strict: v.strict,
    }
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
    a_verdict_rulings: [usize; 8],
    a_eligible_counts: [usize; 2],
    a_charged_counts: [usize; 2],
    a_remaining_zero: usize,
    a_remaining_run_min: usize,
    a_remaining_work_min: usize,
    a_remaining_tie_pos: usize,
    a_dir_wait: usize,
    a_dir_run: [usize; 3],
    a_dir_commit: [usize; 12],
    a_dir_close: [usize; 12],
    a_clamp_none: usize,
    a_clamp_some: usize,
    f_choose_none: usize,
    f_choose_winners: [usize; 3],
    f_choose_resets: [usize; 8],
    a_remaining_wide: usize,
    a_directive_wide: usize,
    a_clamp_wide: usize,
    f_choose_wide: usize,
    r_child_some: usize,
    r_child_none: usize,
    r_judge_actions: [usize; 5],
    r_streak_counts: [usize; 3],
    r_decay_ordinary: usize,
    r_decay_paced_6h: usize,
    r_decay_paced_24h: usize,
    r_decay_retired: usize,
    r_decay_wide: usize,
    r_closed_true: usize,
    r_closed_false: usize,
    r_closed_wide: usize,
    r_admit_true: usize,
    r_admit_false: usize,
    r_admit_wide: usize,
    r_send_true: usize,
    r_send_false: usize,
    r_send_wide: usize,
    u_order_outcomes: [usize; 12],
    u_order_precedence: HashSet<&'static str>,
    u_order_wide: usize,
    u_notice_outcomes: [usize; 4],
    u_notice_branches: HashSet<&'static str>,
    u_notice_wide: usize,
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
            o_pending_lane_branches: HashSet::new(),
            o_pending_single_invals: HashSet::new(),
            o_pending_pair_keys: HashSet::new(),
            o_pending_semantic: HashSet::new(),
            o_decide_decisions: [0; 17],
            o_decide_scopes: [0; 4],
            o_decide_usable: [0; 2],
            o_decide_branches: HashSet::new(),
            o_decide_lane_http_branches: HashSet::new(),
            o_decide_guard_classes: HashSet::new(),
            o_decide_single_invals: HashSet::new(),
            o_decide_pair_keys: HashSet::new(),
            o_decide_semantic: HashSet::new(),
            o_witness_sigs: Vec::new(),
            o_pending_witness_indices: Vec::new(),
            o_decide_witness_count: 0,
            a_verdict_rulings: [0; 8],
            a_eligible_counts: [0; 2],
            a_charged_counts: [0; 2],
            a_remaining_zero: 0,
            a_remaining_run_min: 0,
            a_remaining_work_min: 0,
            a_remaining_tie_pos: 0,
            a_dir_wait: 0,
            a_dir_run: [0; 3],
            a_dir_commit: [0; 12],
            a_dir_close: [0; 12],
            a_clamp_none: 0,
            a_clamp_some: 0,
            f_choose_none: 0,
            f_choose_winners: [0; 3],
            f_choose_resets: [0; 8],
            a_remaining_wide: 0,
            a_directive_wide: 0,
            a_clamp_wide: 0,
            f_choose_wide: 0,
            r_child_some: 0,
            r_child_none: 0,
            r_judge_actions: [0; 5],
            r_streak_counts: [0; 3],
            r_decay_ordinary: 0,
            r_decay_paced_6h: 0,
            r_decay_paced_24h: 0,
            r_decay_retired: 0,
            r_decay_wide: 0,
            r_closed_true: 0,
            r_closed_false: 0,
            r_closed_wide: 0,
            r_admit_true: 0,
            r_admit_false: 0,
            r_admit_wide: 0,
            r_send_true: 0,
            r_send_false: 0,
            r_send_wide: 0,
            u_order_outcomes: [0; 12],
            u_order_precedence: HashSet::new(),
            u_order_wide: 0,
            u_notice_outcomes: [0; 4],
            u_notice_branches: HashSet::new(),
            u_notice_wide: 0,
        }
    }

    fn record_a_verdict(&mut self, r: ARuling) {
        let idx = match r {
            ARuling::Promote(_) => 0,
            ARuling::Disqualify => 1,
            ARuling::Keep(_) => 2,
            ARuling::Tie => 3,
            ARuling::Contradictory => 4,
            ARuling::Rules => 5,
            ARuling::NoImprovement => 6,
            ARuling::Lower => 7,
        };
        self.a_verdict_rulings[idx] += 1;
    }

    fn record_a_eligible(&mut self, res: bool) {
        self.a_eligible_counts[usize::from(res)] += 1;
    }

    fn record_a_charged(&mut self, res: bool) {
        self.a_charged_counts[usize::from(res)] += 1;
    }

    fn record_a_remaining(&mut self, x: AExposure, res: u64) {
        let rr = x.run_cap.saturating_sub(x.run_used);
        let wr = x.work_cap.saturating_sub(x.work_used);
        if res == 0 {
            self.a_remaining_zero += 1;
        } else if rr < wr {
            self.a_remaining_run_min += 1;
        } else if wr < rr {
            self.a_remaining_work_min += 1;
        } else {
            self.a_remaining_tie_pos += 1;
        }
    }

    fn record_a_directive(&mut self, d: ADirective) {
        match d {
            ADirective::Wait => self.a_dir_wait += 1,
            ADirective::Run(st) => self.a_dir_run[a_stage_ord(st)] += 1,
            ADirective::Commit(stop) => self.a_dir_commit[a_stop_ord(stop)] += 1,
            ADirective::Close(stop) => self.a_dir_close[a_stop_ord(stop)] += 1,
        }
    }

    fn record_a_clamp(&mut self, res: Option<u64>) {
        if res.is_some() {
            self.a_clamp_some += 1;
        } else {
            self.a_clamp_none += 1;
        }
    }

    fn record_f_choose(&mut self, res: Option<FChoice>) {
        match res {
            None => self.f_choose_none += 1,
            Some(c) => {
                self.f_choose_winners[usize::from(c.winner)] += 1;
                self.f_choose_resets[usize::from(c.reset_mask)] += 1;
            }
        }
    }

    fn record_r_child(&mut self, res: Option<u8>) {
        if res.is_some() {
            self.r_child_some += 1;
        } else {
            self.r_child_none += 1;
        }
    }

    fn record_r_judge(&mut self, res: RJudgeAction) {
        self.r_judge_actions[r_judge_action_ord(res)] += 1;
    }

    fn record_r_streak(&mut self, res: RStreak) {
        self.r_streak_counts[r_streak_ord(res)] += 1;
    }

    fn record_r_decay(&mut self, res: RDecay) {
        match res {
            RDecay::Ordinary => self.r_decay_ordinary += 1,
            RDecay::Paced(21_600, _) => self.r_decay_paced_6h += 1,
            RDecay::Paced(86_400, _) => self.r_decay_paced_24h += 1,
            RDecay::Paced(_, _) => unreachable!(),
            RDecay::Retired => self.r_decay_retired += 1,
        }
    }

    fn record_r_closed(&mut self, res: bool) {
        if res {
            self.r_closed_true += 1;
        } else {
            self.r_closed_false += 1;
        }
    }

    fn record_r_admit(&mut self, res: bool) {
        if res {
            self.r_admit_true += 1;
        } else {
            self.r_admit_false += 1;
        }
    }

    fn record_r_send(&mut self, res: bool) {
        if res {
            self.r_send_true += 1;
        } else {
            self.r_send_false += 1;
        }
    }

    fn record_u_order(&mut self, p: UProbe, c: Option<UComparison>, res: UOrder) {
        self.u_order_outcomes[u_order_ord(res)] += 1;
        match res {
            UOrder::Unsupported => {
                if p.same_digest {
                    self.u_order_precedence.insert("unsupported_with_digest");
                } else {
                    self.u_order_precedence.insert("unsupported_no_digest");
                }
            }
            UOrder::Identical => {
                if p.version == UVersion::Older {
                    self.u_order_precedence.insert("identical_over_older");
                }
            }
            UOrder::InstalledNewer => {
                if p.dirty {
                    self.u_order_precedence.insert("installed_newer_over_dirty");
                }
            }
            UOrder::Dirty => {
                if p.prerelease || p.metadata {
                    self.u_order_precedence.insert("dirty_over_unreleased");
                }
            }
            UOrder::Unreleased => {
                if p.prerelease && !p.metadata {
                    self.u_order_precedence.insert("unreleased_prerelease");
                } else if !p.prerelease && p.metadata {
                    self.u_order_precedence.insert("unreleased_metadata");
                }
            }
            UOrder::Rebuilt => {
                if p.version == UVersion::Equal {
                    self.u_order_precedence.insert("rebuilt_over_equal");
                } else if p.version == UVersion::Newer {
                    self.u_order_precedence.insert("rebuilt_newer");
                }
            }
            UOrder::VersionConflict => {
                self.u_order_precedence.insert("version_conflict");
            }
            UOrder::Compare => {
                self.u_order_precedence.insert("compare");
            }
            UOrder::BadBinding => {
                if let Some(cmp) = c {
                    if !cmp.url_exact {
                        self.u_order_precedence.insert("bad_binding_url");
                    } else if !cmp.base_exact {
                        self.u_order_precedence.insert("bad_binding_base");
                    } else if cmp.merge == UMerge::Invalid {
                        self.u_order_precedence.insert("bad_binding_merge");
                    }
                }
            }
            UOrder::Unverified => {
                if let Some(cmp) = c {
                    match cmp.status {
                        UStatus::Ahead => {
                            self.u_order_precedence.insert("unverified_ahead_conflict");
                        }
                        UStatus::Behind => {
                            self.u_order_precedence.insert("unverified_behind_conflict");
                        }
                        UStatus::Other => {
                            self.u_order_precedence.insert("unverified_other_status");
                        }
                    }
                }
            }
            UOrder::InstalledAhead => {
                self.u_order_precedence.insert("installed_ahead");
            }
            UOrder::Available => {
                self.u_order_precedence.insert("available");
            }
        }
    }

    fn record_u_notice(&mut self, c: &UCache, res: UNotice) {
        self.u_notice_outcomes[u_notice_ord(res)] += 1;
        match res {
            UNotice::Hidden => match c.scope {
                UScope::OtherPins => {
                    if c.selected_digest {
                        self.u_notice_branches.insert("hidden_other_pins_digest");
                    } else {
                        self.u_notice_branches.insert("hidden_other_pins_plain");
                    }
                }
                UScope::ActiveDifferent => {
                    self.u_notice_branches.insert("hidden_active_different");
                }
                UScope::ActiveExact => unreachable!(),
            },
            UNotice::Stale => {
                if !c.attempt_active {
                    self.u_notice_branches.insert("stale_inactive_attempt");
                } else if !c.success {
                    self.u_notice_branches.insert("stale_failed");
                } else if c.finished.is_none() {
                    self.u_notice_branches.insert("stale_missing_finish");
                } else if c.checked <= 0 {
                    self.u_notice_branches.insert("stale_checked_nonpos");
                } else if let Some(f) = c.finished {
                    if f < c.checked {
                        self.u_notice_branches.insert("stale_finish_before_checked");
                    } else if f > c.at {
                        self.u_notice_branches.insert("stale_future_finish");
                    } else if c.at == c.due {
                        self.u_notice_branches.insert("stale_due_exact");
                    } else if c.at > c.due {
                        self.u_notice_branches.insert("stale_due_past");
                    }
                }
            }
            UNotice::Current => {
                if c.scope == UScope::ActiveDifferent && c.selected_digest {
                    self.u_notice_branches
                        .insert("current_active_different_digest");
                } else if c.scope == UScope::ActiveExact && c.selected_digest {
                    self.u_notice_branches.insert("current_active_exact_digest");
                } else if c.scope == UScope::ActiveExact && !c.selected_digest && !c.available {
                    self.u_notice_branches
                        .insert("current_active_exact_not_available");
                }
            }
            UNotice::Available => {
                if c.scope == UScope::ActiveExact && !c.selected_digest && c.available {
                    self.u_notice_branches.insert("available_active_exact");
                }
            }
        }
    }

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

        for (i, &cnt) in self.a_verdict_rulings.iter().enumerate() {
            assert!(cnt > 0, "A.resolve_verdict missing ruling ordinal {i}");
        }
        assert!(self.a_eligible_counts[0] > 0 && self.a_eligible_counts[1] > 0);
        assert!(self.a_charged_counts[0] > 0 && self.a_charged_counts[1] > 0);
        assert!(self.a_remaining_zero > 0);
        assert!(self.a_remaining_run_min > 0);
        assert!(self.a_remaining_work_min > 0);
        assert!(self.a_remaining_tie_pos > 0);
        assert!(self.a_dir_wait > 0);
        for (i, &cnt) in self.a_dir_run.iter().enumerate() {
            assert!(cnt > 0, "A.next_directive missing Run stage ordinal {i}");
        }
        for stop in [
            AStop::PlanCompleted,
            AStop::BudgetHeadroomExhausted,
            AStop::DeadlineReachedWithIncumbent,
            AStop::IncumbentKeptAfterSlotUnknown,
            AStop::PrelaunchStoppedSelect,
            AStop::PrelaunchStoppedAdditionalPitches,
            AStop::PrelaunchStoppedSharpen,
        ] {
            assert!(
                self.a_dir_commit[a_stop_ord(stop)] > 0,
                "A.next_directive missing Commit({stop:?})"
            );
        }
        for stop in [
            AStop::NoValidCandidate,
            AStop::AbortedBudget,
            AStop::AbortedDeadline,
            AStop::AbortedUnknown,
            AStop::AbortedPrelaunch,
        ] {
            assert!(
                self.a_dir_close[a_stop_ord(stop)] > 0,
                "A.next_directive missing Close({stop:?})"
            );
        }
        assert!(self.a_clamp_none > 0 && self.a_clamp_some > 0);
        assert!(self.f_choose_none > 0);
        for (i, &cnt) in self.f_choose_winners.iter().enumerate() {
            assert!(cnt > 0, "F.choose missing winner {i}");
        }
        for (m, &cnt) in self.f_choose_resets.iter().enumerate() {
            assert!(cnt > 0, "F.choose missing reset_mask {m}");
        }
        assert!(self.a_remaining_wide >= 4096);
        assert!(self.a_directive_wide >= 4096);
        assert!(self.a_clamp_wide >= 4096);
        assert!(self.f_choose_wide >= 4096);
        assert!(self.r_child_some > 0 && self.r_child_none > 0);
        for (i, &cnt) in self.r_judge_actions.iter().enumerate() {
            assert!(cnt > 0, "R.judge missing action ordinal {i}");
        }
        for (i, &cnt) in self.r_streak_counts.iter().enumerate() {
            assert!(cnt > 0, "R.streak missing ordinal {i}");
        }
        assert!(self.r_decay_ordinary > 0);
        assert!(self.r_decay_paced_6h > 0);
        assert!(self.r_decay_paced_24h > 0);
        assert!(self.r_decay_retired > 0);
        assert!(self.r_decay_wide >= 4096);
        assert!(self.r_closed_true > 0 && self.r_closed_false > 0);
        assert!(self.r_closed_wide >= 4096);
        assert!(self.r_admit_true > 0 && self.r_admit_false > 0);
        assert!(self.r_admit_wide >= 4096);
        assert!(self.r_send_true > 0 && self.r_send_false > 0);
        assert!(self.r_send_wide >= 4096);
        for (i, &cnt) in self.u_order_outcomes.iter().enumerate() {
            assert!(cnt > 0, "U.order missing Order ordinal {i}");
        }
        for key in [
            "unsupported_with_digest",
            "unsupported_no_digest",
            "identical_over_older",
            "installed_newer_over_dirty",
            "dirty_over_unreleased",
            "unreleased_prerelease",
            "unreleased_metadata",
            "rebuilt_over_equal",
            "rebuilt_newer",
            "version_conflict",
            "compare",
            "bad_binding_url",
            "bad_binding_base",
            "bad_binding_merge",
            "available",
            "installed_ahead",
            "unverified_ahead_conflict",
            "unverified_behind_conflict",
            "unverified_other_status",
        ] {
            assert!(
                self.u_order_precedence.contains(key),
                "U.order missing precedence branch {key}"
            );
        }
        assert!(self.u_order_wide >= 4096);
        for (i, &cnt) in self.u_notice_outcomes.iter().enumerate() {
            assert!(cnt > 0, "U.notice missing Notice ordinal {i}");
        }
        for key in [
            "hidden_other_pins_digest",
            "hidden_other_pins_plain",
            "hidden_active_different",
            "stale_inactive_attempt",
            "stale_failed",
            "stale_missing_finish",
            "stale_checked_nonpos",
            "stale_finish_before_checked",
            "stale_future_finish",
            "stale_due_exact",
            "stale_due_past",
            "current_active_different_digest",
            "current_active_exact_digest",
            "current_active_exact_not_available",
            "available_active_exact",
        ] {
            assert!(
                self.u_notice_branches.contains(key),
                "U.notice missing branch {key}"
            );
        }
        assert!(self.u_notice_wide >= 4096);
    }

    fn total(&self) -> usize {
        let init_sum: usize = self.l_init_steps.iter().sum();
        let mig_sum: usize = self.l_mig_steps.iter().sum();
        let adv_sum: usize = self.l_adv_steps.iter().sum();
        let o_dec_sum: usize = self.o_decide_decisions.iter().sum();
        let a_verdict_sum: usize = self.a_verdict_rulings.iter().sum();
        let a_dir_sum: usize = self.a_dir_wait
            + self.a_dir_run.iter().sum::<usize>()
            + self.a_dir_commit.iter().sum::<usize>()
            + self.a_dir_close.iter().sum::<usize>();
        let f_sum: usize = self.f_choose_none + self.f_choose_winners.iter().sum::<usize>();
        let r_judge_sum: usize = self.r_judge_actions.iter().sum();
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
            + a_verdict_sum
            + self.a_eligible_counts[0]
            + self.a_eligible_counts[1]
            + self.a_charged_counts[0]
            + self.a_charged_counts[1]
            + self.a_remaining_zero
            + self.a_remaining_run_min
            + self.a_remaining_work_min
            + self.a_remaining_tie_pos
            + a_dir_sum
            + self.a_clamp_none
            + self.a_clamp_some
            + f_sum
            + self.r_child_some
            + self.r_child_none
            + r_judge_sum
            + self.r_streak_counts.iter().sum::<usize>()
            + self.r_decay_ordinary
            + self.r_decay_paced_6h
            + self.r_decay_paced_24h
            + self.r_decay_retired
            + self.r_closed_true
            + self.r_closed_false
            + self.r_admit_true
            + self.r_admit_false
            + self.r_send_true
            + self.r_send_false
            + self.u_order_outcomes.iter().sum::<usize>()
            + self.u_notice_outcomes.iter().sum::<usize>()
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
    cov.register_o_witnesses(&o_witnesses);
    let mut od_seq = 0usize;
    let mut op_seq = 0usize;
    for w in o_witnesses {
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
                push(fid, freq, encode_o_result_facts(fres));

                op_seq += 1;
                let pfid = format!("o.pend.f.{op_seq}");
                let pfres = o_pending(&wf);
                cov.record_o_pending(&wf, pfres);
                let pfreq = json!([1, pfid, "O.pending", [encode_o_facts(&wf)]]).to_string();
                push(pfid, pfreq, json!(pfres));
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
                push(pair_id, pair_req, encode_o_result_facts(pair_res));

                if pres {
                    op_seq += 1;
                    let ppid = format!("o.pend.pair.{op_seq}");
                    let ppres = o_pending(&wf);
                    cov.record_o_pending(&wf, ppres);
                    let ppreq = json!([1, ppid, "O.pending", [encode_o_facts(&wf)]]).to_string();
                    push(ppid, ppreq, json!(ppres));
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
        push(id, req, encode_o_result_facts(res));

        op_seq += 1;
        let pid = format!("o.pend.x.{op_seq}");
        let pres = o_pending(&f);
        cov.record_o_pending(&f, pres);
        let preq = json!([1, pid, "O.pending", [encode_o_facts(&f)]]).to_string();
        push(pid, preq, json!(pres));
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

    let all_a_orders = [AOrder::IncumbentFirst, AOrder::ChallengerFirst];
    let all_a_picks = [APick::A, APick::B, APick::Tie];
    let all_a_reasons = [
        AReason::StrongerMechanism,
        AReason::BetterConstraintFit,
        AReason::HigherOriginality,
        AReason::ClearerPrecision,
        AReason::TieEquivalent,
        AReason::ChallengerRegression,
        AReason::InsufficientEvidence,
    ];
    let mut av_seq = 0usize;
    for order in all_a_orders {
        for pick in all_a_picks {
            for reason in all_a_reasons {
                for grade_a in 0u8..=3 {
                    for grade_b in 0u8..=3 {
                        for rules_a in [false, true] {
                            for rules_b in [false, true] {
                                for strict in [false, true] {
                                    let v = AVerdict {
                                        order,
                                        pick,
                                        reason,
                                        grade_a,
                                        grade_b,
                                        rules_a,
                                        rules_b,
                                        strict,
                                    };
                                    let res = a_resolve_verdict(v);
                                    assert_eq!(res, a_resolve_verdict(swap_a_verdict(v)));
                                    av_seq += 1;
                                    let id = format!("a.verdict.e.{av_seq}");
                                    cov.record_a_verdict(res);
                                    let req =
                                        json!([1, id, "A.resolve_verdict", [encode_a_verdict(v)]])
                                            .to_string();
                                    push(id, req, encode_a_ruling(res));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for (idx, (ga, gb)) in [(0u8, 255u8), (255, 0), (255, 255), (4, 4), (2, 255)]
        .into_iter()
        .enumerate()
    {
        for strict in [false, true] {
            let v = AVerdict {
                order: AOrder::IncumbentFirst,
                pick: APick::B,
                reason: AReason::StrongerMechanism,
                grade_a: ga,
                grade_b: gb,
                rules_a: true,
                rules_b: true,
                strict,
            };
            let sw = swap_a_verdict(v);
            for (tag, cand) in [("f", v), ("s", sw)] {
                let res = a_resolve_verdict(cand);
                let id = format!("a.verdict.b.{idx}.{strict}.{tag}");
                cov.record_a_verdict(res);
                let req = json!([1, id, "A.resolve_verdict", [encode_a_verdict(cand)]]).to_string();
                push(id, req, encode_a_ruling(res));
            }
        }
    }

    let mut ae_seq = 0usize;
    for valid in [false, true] {
        for slot_veto in [false, true] {
            for digest_veto in [false, true] {
                ae_seq += 1;
                let id = format!("a.eligible.{ae_seq}");
                let res = a_eligible(valid, slot_veto, digest_veto);
                cov.record_a_eligible(res);
                let req = json!([1, id, "A.eligible", [valid, slot_veto, digest_veto]]).to_string();
                push(id, req, json!(res));
            }
        }
    }

    let mut ac_seq = 0usize;
    for exec in [
        AExec::Reserved,
        AExec::NotStarted,
        AExec::Completed,
        AExec::Unknown,
    ] {
        for launched in [false, true] {
            ac_seq += 1;
            let id = format!("a.charged.{ac_seq}");
            let res = a_charged(exec, launched);
            cov.record_a_charged(res);
            let req = json!([1, id, "A.charged", [[a_exec_ord(exec)], launched]]).to_string();
            push(id, req, json!(res));
        }
    }

    let wide_u64 = |rng: &mut Rng| -> u64 {
        match rng.next_u64() % 7 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => u64::MAX - 1,
            4 => u64::MAX,
            5 => rng.next_u64() % 64,
            _ => rng.next_u64(),
        }
    };

    let rem_vals = [0u64, 1, 2, 32, u64::MAX - 1, u64::MAX];
    let mut ar_seq = 0usize;
    for &rc in &rem_vals {
        for &ru in &[0u64, 1, rc.saturating_sub(1), rc, rc.saturating_add(1)] {
            for &wc in &[0u64, 1, 2, u64::MAX] {
                for &wu in &[0u64, 1, wc] {
                    let x = AExposure {
                        run_cap: rc,
                        work_cap: wc,
                        run_used: ru,
                        work_used: wu,
                    };
                    ar_seq += 1;
                    let id = format!("a.remaining.{ar_seq}");
                    let res = a_remaining(x);
                    cov.record_a_remaining(x, res);
                    let req = json!([1, id, "A.remaining", [encode_a_exposure(x)]]).to_string();
                    push(id, req, encode_u64(res));
                }
            }
        }
    }
    for i in 0..4096usize {
        let rc = wide_u64(&mut rng);
        let ru = match rng.next_u64() % 4 {
            0 => rc.saturating_sub(rng.next_u64() % 4),
            1 => rc.saturating_add(rng.next_u64() % 4),
            _ => wide_u64(&mut rng),
        };
        let wc = wide_u64(&mut rng);
        let wu = match rng.next_u64() % 4 {
            0 => wc.saturating_sub(rng.next_u64() % 4),
            1 => wc.saturating_add(rng.next_u64() % 4),
            _ => wide_u64(&mut rng),
        };
        let x = AExposure {
            run_cap: rc,
            work_cap: wc,
            run_used: ru,
            work_used: wu,
        };
        let id = format!("a.remaining.r.{i}");
        let res = a_remaining(x);
        cov.record_a_remaining(x, res);
        cov.a_remaining_wide += 1;
        let req = json!([1, id, "A.remaining", [encode_a_exposure(x)]]).to_string();
        push(id, req, encode_u64(res));
    }

    let mut ad_seq = 0usize;
    let base_progress = |rem: u64| AProgress {
        reserved: false,
        unknown: false,
        expired: false,
        incumbent: false,
        challenger: false,
        select_not_started: false,
        pitch_not_started: false,
        sharpen_not_started: false,
        pitches: 0,
        pitch_limit: 2,
        sharpens: 0,
        sharpen_limit: 2,
        exposure: AExposure {
            run_cap: rem,
            work_cap: rem,
            run_used: 0,
            work_used: 0,
        },
    };
    let mut dir_cases: Vec<AProgress> = Vec::new();
    for reserved in [false, true] {
        for unknown in [false, true] {
            for expired in [false, true] {
                for incumbent in [false, true] {
                    for challenger in [false, true] {
                        for select_not_started in [false, true] {
                            for rem in [0u64, 1, 2] {
                                let mut p = base_progress(rem);
                                p.reserved = reserved;
                                p.unknown = unknown;
                                p.expired = expired;
                                p.incumbent = incumbent;
                                p.challenger = challenger;
                                p.select_not_started = select_not_started;
                                dir_cases.push(p);
                            }
                        }
                    }
                }
            }
        }
    }
    for incumbent in [false, true] {
        for pitch_not_started in [false, true] {
            for sharpen_not_started in [false, true] {
                for (pitches, pitch_limit) in [(0u8, 0u8), (0, 2), (1, 2), (2, 2), (255, 255)] {
                    for (sharpens, sharpen_limit) in [(0u8, 0u8), (0, 2), (1, 2), (2, 2)] {
                        for rem in [0u64, 1, 2, 10] {
                            let mut p = base_progress(rem);
                            p.incumbent = incumbent;
                            p.pitch_not_started = pitch_not_started;
                            p.sharpen_not_started = sharpen_not_started;
                            p.pitches = pitches;
                            p.pitch_limit = pitch_limit;
                            p.sharpens = sharpens;
                            p.sharpen_limit = sharpen_limit;
                            dir_cases.push(p);
                        }
                    }
                }
            }
        }
    }
    for p in dir_cases {
        ad_seq += 1;
        let id = format!("a.directive.{ad_seq}");
        let res = a_next_directive(&p);
        cov.record_a_directive(res);
        let req = json!([1, id, "A.next_directive", [encode_a_progress(&p)]]).to_string();
        push(id, req, encode_a_directive(res));
    }
    for i in 0..4096usize {
        let rc = wide_u64(&mut rng);
        let ru = if rng.next_bool() {
            rc.saturating_sub(rng.next_u64() % 4)
        } else {
            wide_u64(&mut rng)
        };
        let wc = wide_u64(&mut rng);
        let wu = if rng.next_bool() {
            wc.saturating_sub(rng.next_u64() % 4)
        } else {
            wide_u64(&mut rng)
        };
        let p = AProgress {
            reserved: (rng.next_u64() & 7) == 0,
            unknown: (rng.next_u64() & 7) == 0,
            expired: (rng.next_u64() & 7) == 0,
            incumbent: rng.next_bool(),
            challenger: rng.next_bool(),
            select_not_started: (rng.next_u64() & 7) == 0,
            pitch_not_started: (rng.next_u64() & 7) == 0,
            sharpen_not_started: (rng.next_u64() & 7) == 0,
            pitches: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            pitch_limit: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            sharpens: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            sharpen_limit: if rng.next_bool() {
                (rng.next_u64() % 8) as u8
            } else {
                rng.next_u64() as u8
            },
            exposure: AExposure {
                run_cap: rc,
                work_cap: wc,
                run_used: ru,
                work_used: wu,
            },
        };
        let id = format!("a.directive.r.{i}");
        let res = a_next_directive(&p);
        cov.record_a_directive(res);
        cov.a_directive_wide += 1;
        let req = json!([1, id, "A.next_directive", [encode_a_progress(&p)]]).to_string();
        push(id, req, encode_a_directive(res));
    }

    let clamp_vals = [0u64, 1, 2, 1_000, u64::MAX - 1, u64::MAX];
    let mut acl_seq = 0usize;
    for &s in &clamp_vals {
        for &w in &clamp_vals {
            for &m in &clamp_vals {
                acl_seq += 1;
                let id = format!("a.clamp.{acl_seq}");
                let res = a_clamp(s, w, m);
                cov.record_a_clamp(res);
                let req = json!([
                    1,
                    id,
                    "A.clamp",
                    [encode_u64(s), encode_u64(w), encode_u64(m)]
                ])
                .to_string();
                push(id, req, encode_opt_u64(res));
            }
        }
    }
    for i in 0..4096usize {
        let s = wide_u64(&mut rng);
        let w = if (rng.next_u64() & 7) == 0 {
            s
        } else {
            wide_u64(&mut rng)
        };
        let m = if (rng.next_u64() & 7) == 0 {
            w
        } else {
            wide_u64(&mut rng)
        };
        let id = format!("a.clamp.r.{i}");
        let res = a_clamp(s, w, m);
        cov.record_a_clamp(res);
        cov.a_clamp_wide += 1;
        let req = json!([
            1,
            id,
            "A.clamp",
            [encode_u64(s), encode_u64(w), encode_u64(m)]
        ])
        .to_string();
        push(id, req, encode_opt_u64(res));
    }

    let weak_orders: [[u8; 3]; 13] = [
        [0, 0, 0],
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
        [0, 0, 1],
        [0, 1, 0],
        [1, 0, 0],
        [0, 1, 1],
        [1, 0, 1],
        [1, 1, 0],
    ];
    let due_levels: [i64; 3] = [i64::MIN, 0, i64::MAX];
    let mut f_seq = 0usize;
    for cfg in 0usize..27 {
        let st = [cfg % 3, (cfg / 3) % 3, (cfg / 9) % 3];
        for (di, &d_ord) in weak_orders.iter().enumerate() {
            for (ti, &t_ord) in weak_orders.iter().enumerate() {
                let use_ns = ((cfg + di + ti) & 1) == 1;
                let mut bids: [Option<FBid>; 3] = [None, None, None];
                for lane in 0usize..3 {
                    if st[lane] != 0 {
                        let (rem_s, ns) = if use_ns {
                            (
                                10u64,
                                match d_ord[lane] {
                                    0 => 0u32,
                                    1 => 500_000_000u32,
                                    _ => 999_999_999u32,
                                },
                            )
                        } else {
                            (u64::from(d_ord[lane]), 0u32)
                        };
                        bids[lane] = Some(FBid {
                            served: st[lane] == 2,
                            remaining_s: rem_s,
                            subsec_ns: ns,
                            due_at: due_levels[usize::from(t_ord[lane])],
                        });
                    }
                }
                f_seq += 1;
                let id = format!("f.choose.g.{f_seq}");
                let res = f_choose(&bids);
                cov.record_f_choose(res);
                let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
                push(id, req, encode_f_opt_choice(res));
            }
        }
    }

    let edge_bids: [[Option<FBid>; 3]; 5] = [
        [
            Some(FBid {
                served: false,
                remaining_s: 1,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            Some(FBid {
                served: false,
                remaining_s: 2,
                subsec_ns: 0,
                due_at: i64::MIN,
            }),
            None,
        ],
        [
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MIN,
            }),
            Some(FBid {
                served: true,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: -1,
            }),
        ],
        [
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: false,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: 0,
            }),
        ],
        [
            Some(FBid {
                served: true,
                remaining_s: 0,
                subsec_ns: 0,
                due_at: i64::MIN,
            }),
            Some(FBid {
                served: false,
                remaining_s: u64::MAX,
                subsec_ns: 999_999_999,
                due_at: i64::MAX,
            }),
            None,
        ],
        [
            None,
            Some(FBid {
                served: true,
                remaining_s: 5,
                subsec_ns: 999_999_999,
                due_at: -1,
            }),
            Some(FBid {
                served: true,
                remaining_s: 5,
                subsec_ns: 0,
                due_at: 1,
            }),
        ],
    ];
    for (idx, bids) in edge_bids.iter().enumerate() {
        let id = format!("f.choose.edge.{idx}");
        let res = f_choose(bids);
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(bids)]]).to_string();
        push(id, req, encode_f_opt_choice(res));
    }

    let tight_rems: [[u64; 3]; 5] = [[10, 1, 2], [10, 10, 2], [10, 5, 1], [10, 1, 1], [10, 1, 1]];
    let tight_expected: [(u8, u8); 5] = [(1, 0), (2, 0), (2, 7), (1, 0), (0, 0)];
    let mut tight_mask: u8 = 1;
    for step in 0usize..5 {
        let bids = [
            Some(FBid {
                served: (tight_mask & 1) != 0,
                remaining_s: tight_rems[step][0],
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: (tight_mask & 2) != 0,
                remaining_s: tight_rems[step][1],
                subsec_ns: 0,
                due_at: 0,
            }),
            Some(FBid {
                served: (tight_mask & 4) != 0,
                remaining_s: tight_rems[step][2],
                subsec_ns: 0,
                due_at: 0,
            }),
        ];
        let res = f_choose(&bids);
        let ch = res.expect("tight trace choice");
        assert_eq!((ch.winner, ch.reset_mask), tight_expected[step]);
        tight_mask = (tight_mask & !ch.reset_mask) | (1u8 << ch.winner);
        let id = format!("f.choose.tight.{step}");
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        push(id, req, encode_f_opt_choice(res));
    }

    let mut sub_mask: u8 = 0b101;
    let sub_offers: [([bool; 3], [u64; 3]); 5] = [
        ([true, true, false], [5, 1, 9]),
        ([true, true, false], [5, 1, 9]),
        ([true, false, true], [5, 9, 1]),
        ([true, true, true], [5, 1, 2]),
        ([true, false, true], [5, 9, 1]),
    ];
    let mut answer_won_sub = false;
    for (step, (present, rems)) in sub_offers.iter().enumerate() {
        let mut bids: [Option<FBid>; 3] = [None, None, None];
        for lane in 0usize..3 {
            if present[lane] {
                bids[lane] = Some(FBid {
                    served: (sub_mask & (1u8 << lane)) != 0,
                    remaining_s: rems[lane],
                    subsec_ns: 0,
                    due_at: 0,
                });
            }
        }
        let res = f_choose(&bids);
        let ch = res.expect("changing subset trace choice");
        if ch.winner == 0 {
            answer_won_sub = true;
        }
        sub_mask = (sub_mask & !ch.reset_mask) | (1u8 << ch.winner);
        let id = format!("f.choose.subset.{step}");
        cov.record_f_choose(res);
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        push(id, req, encode_f_opt_choice(res));
    }
    assert!(answer_won_sub);

    for i in 0..4096usize {
        let mut bids: [Option<FBid>; 3] = [None, None, None];
        for slot in &mut bids {
            if !rng.next_u64().is_multiple_of(4) {
                let remaining_s = match rng.next_u64() % 5 {
                    0 => 0,
                    1 => 1,
                    2 => u64::MAX,
                    3 => rng.next_u64() % 16,
                    _ => rng.next_u64(),
                };
                let subsec_ns = match rng.next_u64() % 5 {
                    0 => 0,
                    1 => 999_999_999,
                    2 => u32::MAX,
                    3 => (rng.next_u64() % 16) as u32,
                    _ => (rng.next_u64() % 1_000_000_000) as u32,
                };
                let due_at = match rng.next_u64() % 6 {
                    0 => i64::MIN,
                    1 => i64::MAX,
                    2 => 0,
                    3 => -1,
                    4 => 1,
                    _ => rng.next_u64() as i64,
                };
                *slot = Some(FBid {
                    served: rng.next_bool(),
                    remaining_s,
                    subsec_ns,
                    due_at,
                });
            }
        }
        let id = format!("f.choose.r.{i}");
        let res = f_choose(&bids);
        cov.record_f_choose(res);
        cov.f_choose_wide += 1;
        let req = json!([1, id, "F.choose", [encode_f_bids(&bids)]]).to_string();
        push(id, req, encode_f_opt_choice(res));
    }

    let mut rc_seq = 0usize;
    for depth in 0u8..=255 {
        for complete in [false, true] {
            for cycle in [false, true] {
                rc_seq += 1;
                let id = format!("r.child.{rc_seq}");
                let res = r_child_depth(depth, complete, cycle);
                cov.record_r_child(res);
                let req = json!([1, id, "R.child_depth", [encode_u8(depth), complete, cycle]])
                    .to_string();
                push(id, req, encode_opt_u8(res));
            }
        }
    }

    let mut rj_seq = 0usize;
    for target in [RTarget::None, RTarget::Pending, RTarget::Prepared] {
        for page in [
            RPage::None,
            RPage::Found,
            RPage::CompleteAbsent,
            RPage::Partial,
            RPage::Invalid,
        ] {
            for current in [false, true] {
                for due in [false, true] {
                    rj_seq += 1;
                    let id = format!("r.judge.{rj_seq}");
                    let res = r_judge(target, page, current, due);
                    cov.record_r_judge(res);
                    let req = json!([
                        1,
                        id,
                        "R.judge",
                        [[r_target_ord(target)], [r_page_ord(page)], current, due]
                    ])
                    .to_string();
                    push(id, req, json!([r_judge_action_ord(res)]));
                }
            }
        }
    }

    let mut rs_seq = 0usize;
    for before in [RStreak::Zero, RStreak::One, RStreak::Two] {
        for response in [
            RResponse::Missing404,
            RResponse::Other404,
            RResponse::Server5xx,
            RResponse::Transport,
            RResponse::Other,
        ] {
            for complete in [false, true] {
                for cancelled in [false, true] {
                    rs_seq += 1;
                    let id = format!("r.streak.{rs_seq}");
                    let obs = RObservation {
                        response,
                        complete,
                        cancelled,
                    };
                    let res = r_streak(before, obs);
                    cov.record_r_streak(res);
                    let req = json!([
                        1,
                        id,
                        "R.streak",
                        [[r_streak_ord(before)], encode_r_obs(obs)]
                    ])
                    .to_string();
                    push(id, req, json!([r_streak_ord(res)]));
                }
            }
        }
    }

    let mut rd_seq = 0usize;
    let base_job = RJob {
        pending_job: true,
        no_tx: true,
        revision_match: true,
        authority_match: true,
        trusted_clock: true,
        current_evidence: true,
        historical: true,
        nonblocking: true,
        open_capacity: true,
        in_flight: false,
        active_sequence: false,
        obs_preserves: true,
        read_preserves: true,
        streak: RStreak::Two,
        bound_since: Some(50),
        first: 100,
        last_result: 200,
        started: 300,
        now: 2_600_000,
        last_job_ok: Some(100),
        last_origin_ok: Some(2_599_900),
        jitter: 150,
    };
    assert_eq!(r_decay(&base_job), RDecay::Retired);
    let paced_6h = RDecay::Paced(21_600, 300 + 21_600 + 150);
    let paced_24h = RDecay::Paced(86_400, 300 + 86_400 + 150);
    let canonical_decay_cases = vec![
        (base_job, RDecay::Retired),
        (
            RJob {
                pending_job: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                no_tx: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                revision_match: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                authority_match: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                trusted_clock: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                current_evidence: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                historical: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                nonblocking: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                open_capacity: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                in_flight: true,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                active_sequence: true,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                obs_preserves: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                read_preserves: false,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                streak: RStreak::One,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                streak: RStreak::Zero,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: None,
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                bound_since: Some(-1),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: Some(base_job.now + 1),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                bound_since: None,
                first: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: 49,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_result: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_result: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                started: -1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                started: base_job.now + 1,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                now: 50 + 86_399,
                last_origin_ok: Some(50 + 86_399 - 100),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                now: 50 + 86_400,
                last_origin_ok: Some(50 + 86_400 - 100),
                ..base_job
            },
            paced_6h,
        ),
        (
            RJob {
                now: 50 + 7 * 86_400 - 1,
                last_origin_ok: Some(50 + 7 * 86_400 - 101),
                ..base_job
            },
            paced_6h,
        ),
        (
            RJob {
                now: 50 + 7 * 86_400,
                last_origin_ok: Some(50 + 7 * 86_400 - 100),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                now: 50 + 14 * 86_400 - 1,
                last_origin_ok: Some(50 + 14 * 86_400 - 101),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                now: 50 + 14 * 86_400,
                last_origin_ok: Some(50 + 14 * 86_400 - 100),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_origin_ok: None,
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(-1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_401),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_400),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_job_ok: None,
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                last_job_ok: Some(-1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now - 7 * 86_400 + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_job_ok: Some(base_job.now - 7 * 86_400),
                ..base_job
            },
            RDecay::Retired,
        ),
        (
            RJob {
                nonblocking: false,
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                open_capacity: false,
                last_job_ok: None,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                in_flight: true,
                last_origin_ok: None,
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                first: 49,
                last_origin_ok: Some(base_job.now),
                ..base_job
            },
            RDecay::Ordinary,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now - 86_401),
                last_job_ok: Some(base_job.now - 7 * 86_400),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: Some(base_job.now),
                last_job_ok: Some(base_job.now - 7 * 86_400 + 1),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: None,
                last_job_ok: Some(base_job.now),
                ..base_job
            },
            paced_24h,
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 0,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 300,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: 301,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                last_origin_ok: None,
                jitter: u16::MAX,
                ..base_job
            },
            RDecay::Paced(86_400, 300 + 86_400 + 300),
        ),
        (
            RJob {
                bound_since: Some(0),
                first: 0,
                last_result: i64::MAX,
                started: i64::MAX - 10,
                now: i64::MAX,
                last_job_ok: None,
                last_origin_ok: None,
                jitter: 300,
                ..base_job
            },
            RDecay::Paced(86_400, i64::MAX),
        ),
        (
            RJob {
                bound_since: Some(i64::MIN),
                first: i64::MIN,
                last_result: i64::MIN,
                started: i64::MIN,
                now: i64::MIN,
                ..base_job
            },
            RDecay::Ordinary,
        ),
    ];
    let mut decay_cases = Vec::with_capacity(canonical_decay_cases.len() + 4096);
    for (idx, (job, expected)) in canonical_decay_cases.into_iter().enumerate() {
        assert_eq!(
            r_decay(&job),
            expected,
            "canonical decay vector {idx} diverged"
        );
        decay_cases.push(job);
    }
    let mut r_rng = Rng::new(0x52_44_45_43_41_59_00_01);
    for idx in 0..4096 {
        let mode = idx % 8;
        let pick_i64 = |rng: &mut Rng| -> i64 {
            match rng.next_u64() % 6 {
                0 => (rng.next_u64() % 2_000_000) as i64,
                1 => (rng.next_u64() % (20 * 86_400)) as i64,
                2 => -((rng.next_u64() % 100_000) as i64),
                3 => i64::MAX - (rng.next_u64() % 200_000) as i64,
                4 => i64::MIN + (rng.next_u64() % 200_000) as i64,
                _ => rng.next_u64() as i64,
            }
        };
        let job = if mode < 5 {
            let since = (r_rng.next_u64() % 5_000_000) as i64;
            let age = match mode {
                0 => (r_rng.next_u64() % 86_400) as i64,
                1 => (86_400 + r_rng.next_u64() % (6 * 86_400)) as i64,
                2 => (7 * 86_400 + r_rng.next_u64() % (7 * 86_400)) as i64,
                3 => (14 * 86_400 + r_rng.next_u64() % (30 * 86_400)) as i64,
                _ => (14 * 86_400 + r_rng.next_u64() % (30 * 86_400)) as i64,
            };
            let now = since + age;
            let first = since + (r_rng.next_u64() % (age as u64 + 1)) as i64;
            let last_result = (r_rng.next_u64() % (now as u64 + 1)) as i64;
            let started = (r_rng.next_u64() % (now as u64 + 1)) as i64;
            let bound_since = if r_rng.next_bool() { Some(since) } else { None };
            let first_adj = if bound_since.is_none() { since } else { first };
            let last_origin_ok = match r_rng.next_u64() % 4 {
                0 => None,
                1 => Some(now - (r_rng.next_u64() % 86_401) as i64),
                2 => Some(now - (86_401 + r_rng.next_u64() % 200_000) as i64),
                _ => Some(now + 10),
            };
            let last_job_ok = match r_rng.next_u64() % 4 {
                0 => None,
                1 => Some((now - (7 * 86_400 + r_rng.next_u64() % 200_000) as i64).max(0)),
                2 => Some(now - (r_rng.next_u64() % (7 * 86_400)) as i64),
                _ => Some(-5),
            };
            let mut j = RJob {
                pending_job: true,
                no_tx: true,
                revision_match: true,
                authority_match: true,
                trusted_clock: true,
                current_evidence: true,
                historical: true,
                nonblocking: true,
                open_capacity: true,
                in_flight: false,
                active_sequence: false,
                obs_preserves: true,
                read_preserves: true,
                streak: RStreak::Two,
                bound_since,
                first: first_adj,
                last_result,
                started,
                now,
                last_job_ok,
                last_origin_ok,
                jitter: (r_rng.next_u64() % 512) as u16,
            };
            if mode == 4 {
                match r_rng.next_u64() % 14 {
                    0 => j.pending_job = false,
                    1 => j.no_tx = false,
                    2 => j.revision_match = false,
                    3 => j.authority_match = false,
                    4 => j.trusted_clock = false,
                    5 => j.current_evidence = false,
                    6 => j.historical = false,
                    7 => j.nonblocking = false,
                    8 => j.open_capacity = false,
                    9 => j.in_flight = true,
                    10 => j.active_sequence = true,
                    11 => j.obs_preserves = false,
                    12 => j.read_preserves = false,
                    _ => j.streak = RStreak::One,
                }
            }
            j
        } else {
            let st = match r_rng.next_u64() % 3 {
                0 => RStreak::Zero,
                1 => RStreak::One,
                _ => RStreak::Two,
            };
            RJob {
                pending_job: r_rng.next_bool(),
                no_tx: r_rng.next_bool(),
                revision_match: r_rng.next_bool(),
                authority_match: r_rng.next_bool(),
                trusted_clock: r_rng.next_bool(),
                current_evidence: r_rng.next_bool(),
                historical: r_rng.next_bool(),
                nonblocking: r_rng.next_bool(),
                open_capacity: r_rng.next_bool(),
                in_flight: r_rng.next_bool(),
                active_sequence: r_rng.next_bool(),
                obs_preserves: r_rng.next_bool(),
                read_preserves: r_rng.next_bool(),
                streak: st,
                bound_since: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                first: pick_i64(&mut r_rng),
                last_result: pick_i64(&mut r_rng),
                started: pick_i64(&mut r_rng),
                now: pick_i64(&mut r_rng),
                last_job_ok: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                last_origin_ok: if r_rng.next_bool() {
                    Some(pick_i64(&mut r_rng))
                } else {
                    None
                },
                jitter: r_rng.next_u64() as u16,
            }
        };
        cov.r_decay_wide += 1;
        decay_cases.push(job);
    }
    for job in decay_cases {
        rd_seq += 1;
        let id = format!("r.decay.{rd_seq}");
        let res = r_decay(&job);
        cov.record_r_decay(res);
        let req = json!([1, id, "R.decay", [encode_r_job(&job)]]).to_string();
        push(id, req, encode_r_decay(res));
    }

    let mut rcl_seq = 0usize;
    let canonical_closed_cases = vec![
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: false,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: false,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: None,
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: None,
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(9),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(13),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(15),
                updated: 1_000,
                now: 1_000 + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(0),
                latest: Some(3),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(0),
                latest: Some(4),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 999,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(14),
                updated: 1_000,
                now: 1_000 + 21_601,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 3),
                latest: Some(u64::MAX),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 3),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 4),
                latest: Some(u64::MAX),
                updated: 0,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 4),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 5),
                latest: Some(u64::MAX - 1),
                updated: 0,
                now: 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(u64::MAX - 5),
                latest: Some(u64::MAX - 2),
                updated: 0,
                now: 21_600,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 21_598,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 21_599,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -1,
                now: 100_000,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -30_000,
                now: -8_401,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -30_000,
                now: -8_400,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: 0,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MIN + 21_599,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MIN + 21_600,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MIN,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX,
                now: i64::MIN,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX - 21_600,
                now: i64::MAX,
            },
            true,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: i64::MAX - 21_599,
                now: i64::MAX,
            },
            false,
        ),
        (
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(10),
                latest: Some(20),
                updated: -10,
                now: i64::MAX,
            },
            true,
        ),
    ];
    let mut closed_cases = Vec::with_capacity(canonical_closed_cases.len() + 4096);
    for (idx, (s, expected)) in canonical_closed_cases.into_iter().enumerate() {
        assert_eq!(
            r_closed(s),
            expected,
            "canonical closed vector {idx} diverged"
        );
        closed_cases.push(s);
    }
    let mut rc_rng = Rng::new(0x52_43_4C_4F_53_45_44_01);
    for idx in 0..4096 {
        let s = if idx % 2 == 0 {
            let ep = rc_rng.next_u64() % 1_000_000;
            let lag = rc_rng.next_u64() % 10;
            let upd = (rc_rng.next_u64() % 10_000_000) as i64;
            let age = (rc_rng.next_u64() % 50_000) as i64;
            RSettlement {
                confirmed: true,
                tx: true,
                epoch: Some(ep),
                latest: Some(ep + lag),
                updated: upd,
                now: upd + age,
            }
        } else {
            let pick_opt_u64 = |rng: &mut Rng| -> Option<u64> {
                match rng.next_u64() % 5 {
                    0 => None,
                    1 => Some(u64::MAX - (rng.next_u64() % 10)),
                    2 => Some(0),
                    _ => Some(rng.next_u64()),
                }
            };
            let pick_i64 = |rng: &mut Rng| -> i64 {
                match rng.next_u64() % 5 {
                    0 => i64::MIN + (rng.next_u64() % 100_000) as i64,
                    1 => i64::MAX - (rng.next_u64() % 100_000) as i64,
                    2 => -((rng.next_u64() % 50_000) as i64),
                    3 => (rng.next_u64() % 50_000) as i64,
                    _ => rng.next_u64() as i64,
                }
            };
            RSettlement {
                confirmed: rc_rng.next_bool(),
                tx: rc_rng.next_bool(),
                epoch: pick_opt_u64(&mut rc_rng),
                latest: pick_opt_u64(&mut rc_rng),
                updated: pick_i64(&mut rc_rng),
                now: pick_i64(&mut rc_rng),
            }
        };
        cov.r_closed_wide += 1;
        closed_cases.push(s);
    }
    for s in closed_cases {
        rcl_seq += 1;
        let id = format!("r.closed.{rcl_seq}");
        let res = r_closed(s);
        cov.record_r_closed(res);
        let req = json!([1, id, "R.closed", [encode_r_settlement(s)]]).to_string();
        push(id, req, json!(res));
    }

    let mut rad_seq = 0usize;
    let mut rsd_seq = 0usize;
    let all_true_dispatch = RDispatch {
        authority: true,
        account: true,
        lane: true,
        generation: true,
        revision: true,
        work_current: true,
        enabled: true,
        permit: true,
        deadline: true,
        cadence: true,
        floor: true,
        capacity: true,
        risk: true,
        committed: true,
        witness: true,
    };
    let mut dispatch_cases = vec![all_true_dispatch];
    for bit in 0..15 {
        let mut d = all_true_dispatch;
        match bit {
            0 => d.authority = false,
            1 => d.account = false,
            2 => d.lane = false,
            3 => d.generation = false,
            4 => d.revision = false,
            5 => d.work_current = false,
            6 => d.enabled = false,
            7 => d.permit = false,
            8 => d.deadline = false,
            9 => d.cadence = false,
            10 => d.floor = false,
            11 => d.capacity = false,
            12 => d.risk = false,
            13 => d.committed = false,
            _ => d.witness = false,
        }
        dispatch_cases.push(d);
    }
    let mut rd_rng = Rng::new(0x52_44_49_53_50_41_54_01);
    for idx in 0..4096 {
        let d = if idx % 16 == 0 {
            all_true_dispatch
        } else if idx % 16 == 1 {
            RDispatch {
                committed: false,
                ..all_true_dispatch
            }
        } else if idx % 16 == 2 {
            RDispatch {
                witness: false,
                ..all_true_dispatch
            }
        } else {
            let bits = rd_rng.next_u64();
            RDispatch {
                authority: (bits & (1 << 0)) != 0,
                account: (bits & (1 << 1)) != 0,
                lane: (bits & (1 << 2)) != 0,
                generation: (bits & (1 << 3)) != 0,
                revision: (bits & (1 << 4)) != 0,
                work_current: (bits & (1 << 5)) != 0,
                enabled: (bits & (1 << 6)) != 0,
                permit: (bits & (1 << 7)) != 0,
                deadline: (bits & (1 << 8)) != 0,
                cadence: (bits & (1 << 9)) != 0,
                floor: (bits & (1 << 10)) != 0,
                capacity: (bits & (1 << 11)) != 0,
                risk: (bits & (1 << 12)) != 0,
                committed: (bits & (1 << 13)) != 0,
                witness: (bits & (1 << 14)) != 0,
            }
        };
        cov.r_admit_wide += 1;
        cov.r_send_wide += 1;
        dispatch_cases.push(d);
    }
    for d in dispatch_cases {
        rad_seq += 1;
        let id = format!("r.admit.{rad_seq}");
        let res = r_admit(&d);
        cov.record_r_admit(res);
        let req = json!([1, id, "R.admit", [encode_r_dispatch(&d)]]).to_string();
        push(id, req, json!(res));

        rsd_seq += 1;
        let id = format!("r.send.{rsd_seq}");
        let res = r_send(&d);
        cov.record_r_send(res);
        let req = json!([1, id, "R.send", [encode_r_dispatch(&d)]]).to_string();
        push(id, req, json!(res));
    }

    let u_eligible = UProbe {
        protocol: 1,
        version: UVersion::Newer,
        same_digest: false,
        dirty: false,
        prerelease: false,
        metadata: false,
        same_commit: false,
    };
    let u_valid_forward = UComparison {
        url_exact: true,
        base_exact: true,
        status: UStatus::Ahead,
        merge: UMerge::Installed,
        ahead_by: Some(1),
        behind_by: Some(0),
    };
    let u_valid_inverse = UComparison {
        url_exact: true,
        base_exact: true,
        status: UStatus::Behind,
        merge: UMerge::Published,
        ahead_by: Some(0),
        behind_by: Some(1),
    };
    let mut u_order_cases: Vec<(UProbe, Option<UComparison>)> = Vec::new();
    for protocol in [0u64, 1, 2, u64::MAX] {
        for version in [UVersion::Older, UVersion::Equal, UVersion::Newer] {
            for mask in 0u8..32 {
                let p = UProbe {
                    protocol,
                    version,
                    same_digest: (mask & 1) != 0,
                    dirty: (mask & 2) != 0,
                    prerelease: (mask & 4) != 0,
                    metadata: (mask & 8) != 0,
                    same_commit: (mask & 16) != 0,
                };
                u_order_cases.push((p, None));
                u_order_cases.push((p, Some(u_valid_forward)));
            }
        }
    }
    let opt_u64_classes = [None, Some(0), Some(1), Some(u64::MAX)];
    for url_exact in [false, true] {
        for base_exact in [false, true] {
            for status in [UStatus::Ahead, UStatus::Behind, UStatus::Other] {
                for merge in [
                    UMerge::Invalid,
                    UMerge::Installed,
                    UMerge::Published,
                    UMerge::Other,
                ] {
                    for ahead_by in opt_u64_classes {
                        for behind_by in opt_u64_classes {
                            let cmp = UComparison {
                                url_exact,
                                base_exact,
                                status,
                                merge,
                                ahead_by,
                                behind_by,
                            };
                            u_order_cases.push((u_eligible, Some(cmp)));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(u_order(u_eligible, None), UOrder::Compare);
    assert_eq!(
        u_order(u_eligible, Some(u_valid_forward)),
        UOrder::Available
    );
    assert_eq!(
        u_order(u_eligible, Some(u_valid_inverse)),
        UOrder::InstalledAhead
    );
    for (witness_cmp, expected_order) in [
        (u_valid_forward, UOrder::Available),
        (u_valid_inverse, UOrder::InstalledAhead),
    ] {
        for d1 in 0..13usize {
            let (p1, c1) = invalidate_u_order_dim(u_eligible, witness_cmp, d1);
            assert_ne!(u_order(p1, Some(c1)), expected_order);
            u_order_cases.push((p1, Some(c1)));
            for d2 in (d1 + 1)..13usize {
                let (p2, c2) = invalidate_u_order_dim(p1, c1, d2);
                assert_ne!(u_order(p2, Some(c2)), expected_order);
                u_order_cases.push((p2, Some(c2)));
            }
        }
    }
    for d1 in 0..7usize {
        let p1 = invalidate_u_probe_dim(u_eligible, d1);
        assert_ne!(u_order(p1, None), UOrder::Compare);
        u_order_cases.push((p1, None));
        for d2 in (d1 + 1)..7usize {
            let p2 = invalidate_u_probe_dim(p1, d2);
            assert_ne!(u_order(p2, None), UOrder::Compare);
            u_order_cases.push((p2, None));
        }
    }
    let u_canonical_orders = [
        (
            UProbe {
                protocol: 0,
                same_digest: true,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::Unsupported,
        ),
        (
            UProbe {
                version: UVersion::Equal,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::VersionConflict,
        ),
        (
            UProbe {
                same_commit: true,
                ..u_eligible
            },
            Some(u_valid_forward),
            UOrder::Rebuilt,
        ),
        (
            u_eligible,
            Some(UComparison {
                ahead_by: Some(1),
                ..u_valid_inverse
            }),
            UOrder::Unverified,
        ),
    ];
    for (p, c, expected) in u_canonical_orders {
        assert_eq!(u_order(p, c), expected);
        u_order_cases.push((p, c));
    }
    let mut u_rng = Rng::new(0x5a17d1ff);
    let u_versions = [UVersion::Older, UVersion::Equal, UVersion::Newer];
    let u_statuses = [UStatus::Ahead, UStatus::Behind, UStatus::Other];
    let u_merges = [
        UMerge::Invalid,
        UMerge::Installed,
        UMerge::Published,
        UMerge::Other,
    ];
    let pick_u_opt_u64 = |rng: &mut Rng| -> Option<u64> {
        match rng.next_u64() % 7 {
            0 => None,
            1 => Some(0),
            2 => Some(1),
            3 => Some(u64::MAX - 1),
            4 => Some(u64::MAX),
            5 => Some((rng.next_u64() % 1024) + 1),
            _ => Some(rng.next_u64()),
        }
    };
    for idx in 0..4096usize {
        let p = if idx.is_multiple_of(2) {
            u_eligible
        } else {
            let protocol = match u_rng.next_u64() % 6 {
                0 => 0,
                1..=2 => 1,
                3 => 2,
                4 => u64::MAX,
                _ => u_rng.next_u64(),
            };
            UProbe {
                protocol,
                version: u_versions[(u_rng.next_u64() as usize) % 3],
                same_digest: u_rng.next_bool(),
                dirty: u_rng.next_bool(),
                prerelease: u_rng.next_bool(),
                metadata: u_rng.next_bool(),
                same_commit: u_rng.next_bool(),
            }
        };
        let c = if u_rng.next_u64().is_multiple_of(8) {
            None
        } else {
            Some(UComparison {
                url_exact: u_rng.next_bool(),
                base_exact: u_rng.next_bool(),
                status: u_statuses[(u_rng.next_u64() as usize) % 3],
                merge: u_merges[(u_rng.next_u64() as usize) % 4],
                ahead_by: pick_u_opt_u64(&mut u_rng),
                behind_by: pick_u_opt_u64(&mut u_rng),
            })
        };
        cov.u_order_wide += 1;
        u_order_cases.push((p, c));
    }
    let mut uo_seq = 0usize;
    for (p, c) in u_order_cases {
        uo_seq += 1;
        let id = format!("u.order.{uo_seq}");
        let res = u_order(p, c);
        cov.record_u_order(p, c, res);
        let req = json!([
            1,
            id,
            "U.order",
            [encode_u_probe(p), encode_u_opt_comparison(c)]
        ])
        .to_string();
        push(id, req, encode_u_order(res));
    }

    let u_chronologies: [(i64, Option<i64>, i64, i64); 23] = [
        (100, Some(150), 300, 200),
        (100, Some(100), 101, 100),
        (1, Some(1), 2, 1),
        (1, Some(1), i64::MAX, i64::MAX - 1),
        (i64::MAX - 2, Some(i64::MAX - 1), i64::MAX, i64::MAX - 1),
        (100, None, 300, 200),
        (0, Some(150), 300, 200),
        (0, Some(0), 300, 200),
        (-1, Some(150), 300, 200),
        (-100, Some(-50), 10, -10),
        (250, Some(250), 300, 200),
        (250, Some(150), 300, 200),
        (150, Some(100), 300, 200),
        (100, Some(250), 300, 200),
        (100, Some(350), 300, 200),
        (100, Some(150), 200, 200),
        (100, Some(150), 200, 201),
        (i64::MIN, Some(i64::MIN), i64::MAX, 0),
        (1, Some(1), i64::MAX, i64::MAX),
        (1, Some(1), i64::MIN, 1),
        (1, Some(i64::MIN), i64::MAX, 2),
        (1, Some(i64::MAX), i64::MAX, 2),
        (1, Some(1), i64::MAX, i64::MIN),
    ];
    let u_scopes = [
        UScope::OtherPins,
        UScope::ActiveDifferent,
        UScope::ActiveExact,
    ];
    let mut u_notice_cases: Vec<UCache> = Vec::new();
    for scope in u_scopes {
        for mask in 0u8..16 {
            let attempt_active = (mask & 1) != 0;
            let selected_digest = (mask & 2) != 0;
            let success = (mask & 4) != 0;
            let available = (mask & 8) != 0;
            for &(checked, finished, due, at) in &u_chronologies {
                u_notice_cases.push(UCache {
                    scope,
                    attempt_active,
                    selected_digest,
                    success,
                    available,
                    checked,
                    finished,
                    due,
                    at,
                });
            }
        }
    }
    let pick_u_i64 = |rng: &mut Rng| -> i64 {
        match rng.next_u64() % 9 {
            0 => i64::MIN,
            1 => i64::MIN + 1,
            2 => -1,
            3 => 0,
            4 => 1,
            5 => i64::MAX - 1,
            6 => i64::MAX,
            7 => (rng.next_u64() % 1_000_000) as i64,
            _ => rng.next_u64() as i64,
        }
    };
    for idx in 0..4096usize {
        let c = if idx.is_multiple_of(2) {
            let checked = ((u_rng.next_u64() % 1_000_000) + 1) as i64;
            let f_delta = (u_rng.next_u64() % 1_000) as i64;
            let finished = checked + f_delta;
            let at_delta = (u_rng.next_u64() % 1_000) as i64;
            let at = finished + at_delta;
            let due = match u_rng.next_u64() % 4 {
                0 => at,
                1 => at - 1,
                2 => at + 1,
                _ => at + ((u_rng.next_u64() % 10_000) + 1) as i64,
            };
            UCache {
                scope: u_scopes[(u_rng.next_u64() as usize) % 3],
                attempt_active: !u_rng.next_u64().is_multiple_of(5),
                selected_digest: u_rng.next_bool(),
                success: !u_rng.next_u64().is_multiple_of(5),
                available: u_rng.next_bool(),
                checked,
                finished: if u_rng.next_u64().is_multiple_of(8) {
                    None
                } else {
                    Some(finished)
                },
                due,
                at,
            }
        } else {
            UCache {
                scope: u_scopes[(u_rng.next_u64() as usize) % 3],
                attempt_active: u_rng.next_bool(),
                selected_digest: u_rng.next_bool(),
                success: u_rng.next_bool(),
                available: u_rng.next_bool(),
                checked: pick_u_i64(&mut u_rng),
                finished: if u_rng.next_u64().is_multiple_of(5) {
                    None
                } else {
                    Some(pick_u_i64(&mut u_rng))
                },
                due: pick_u_i64(&mut u_rng),
                at: pick_u_i64(&mut u_rng),
            }
        };
        cov.u_notice_wide += 1;
        u_notice_cases.push(c);
    }
    let mut un_seq = 0usize;
    for c in u_notice_cases {
        un_seq += 1;
        let id = format!("u.notice.{un_seq}");
        let res = u_notice(&c);
        cov.record_u_notice(&c, res);
        let req = json!([1, id, "U.notice", [encode_u_cache(&c)]]).to_string();
        push(id, req, encode_u_notice(res));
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
