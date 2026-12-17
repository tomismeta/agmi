use crate::decision::rebind::{
    AnchorState, BindingState, Classification, IntentState, LocationRelation, MAX_BINDING_BYTES,
    MAX_REBIND_BINDING_BYTES, ProtocolOutcome, ProtocolPhase, ProtocolState, RebindObservation,
    RebindStep, RefuseReason, classify, decide_step, ordinary_unpaused_writer_can_dispatch,
    progress_rank, protocol_step, supported_state,
};
use crate::{Rng, VectorSink, encode_u8, encode_u64};
use serde_json::{Value, json};

#[derive(Default)]
pub(crate) struct Coverage {
    cls_already_bound: usize,
    cls_adopt: usize,
    cls_refresh: usize,
    cls_relocation: usize,
    cls_inode_repair: usize,
    cls_combined: usize,
    cls_lane_repair: usize,
    cls_lost_witness: usize,
    cls_interrupted: usize,
    cls_refuse: usize,
    step_refuse: usize,
    step_noop: usize,
    step_delegated: usize,
    step_stage: usize,
    step_commit: usize,
    step_publish: usize,
    step_mark: usize,
    step_verify: usize,
    step_complete: usize,
    step_uncertain: usize,
    proto_advanced: usize,
    proto_refused: usize,
    proto_uncertain: usize,
    proto_meta: usize,
}

impl Coverage {
    pub(crate) fn assert_complete(&self) {
        assert!(self.cls_already_bound > 0);
        assert!(self.cls_adopt > 0);
        assert!(self.cls_refresh > 0);
        assert!(self.cls_relocation > 0);
        assert!(self.cls_inode_repair > 0);
        assert!(self.cls_combined > 0);
        assert!(self.cls_lane_repair > 0);
        assert!(self.cls_lost_witness > 0);
        assert!(self.cls_interrupted > 0);
        assert!(self.cls_refuse > 0);
        assert!(self.step_refuse > 0);
        assert!(self.step_noop > 0);
        assert!(self.step_delegated > 0);
        assert!(self.step_stage > 0);
        assert!(self.step_commit > 0);
        assert!(self.step_publish > 0);
        assert!(self.step_mark > 0);
        assert!(self.step_verify > 0);
        assert!(self.step_complete > 0);
        assert!(self.step_uncertain > 0);
        assert!(self.proto_advanced > 0);
        assert!(self.proto_refused > 0);
        assert!(self.proto_uncertain > 0);
        assert!(self.proto_meta > 0);
    }

    pub(crate) fn total(&self) -> usize {
        self.cls_already_bound
            + self.cls_adopt
            + self.cls_refresh
            + self.cls_relocation
            + self.cls_inode_repair
            + self.cls_combined
            + self.cls_lane_repair
            + self.cls_lost_witness
            + self.cls_interrupted
            + self.cls_refuse
            + self.step_refuse
            + self.step_noop
            + self.step_delegated
            + self.step_stage
            + self.step_commit
            + self.step_publish
            + self.step_mark
            + self.step_verify
            + self.step_complete
            + self.step_uncertain
            + self.proto_advanced
            + self.proto_refused
            + self.proto_uncertain
            + self.proto_meta
    }
}

fn enc_binding(b: BindingState) -> Value {
    let ord = match b {
        BindingState::Absent => 0,
        BindingState::AbsentWithEstablishedMarker => 1,
        BindingState::PresentValid => 2,
        BindingState::PresentLegacyUnanchored => 3,
        BindingState::PresentMismatchedIdentityOrDb => 4,
        BindingState::MalformedOrContradictory => 5,
    };
    json!([ord])
}

fn enc_anchor(a: AnchorState) -> Value {
    let ord = match a {
        AnchorState::AllExact => 0,
        AnchorState::UniformDeviceShift => 1,
        AnchorState::InodesChangedOrMissing => 2,
        AnchorState::LaneGatesOnlyChangedOrMissing => 3,
        AnchorState::InvalidOrUnsafe => 4,
    };
    json!([ord])
}

fn enc_location(l: LocationRelation) -> Value {
    let ord = match l {
        LocationRelation::Same => 0,
        LocationRelation::MovedOldAbsent => 1,
        LocationRelation::MovedOldPresentOrUncertain => 2,
    };
    json!([ord])
}

fn enc_intent(i: IntentState) -> Value {
    let ord = match i {
        IntentState::None => 0,
        IntentState::MatchingPreCommit => 1,
        IntentState::MatchingCommitted => 2,
        IntentState::MatchingPublishedUnmarked => 3,
        IntentState::MatchingFullyPublished => 4,
        IntentState::DivergentOrCorrupt => 5,
    };
    json!([ord])
}

fn enc_obs(o: RebindObservation) -> Value {
    json!([
        o.journal_valid,
        o.controller_stopped,
        o.pending_managed_update,
        encode_u64(o.journal_dispatch_seq),
        encode_u64(o.binding_dispatch_seq),
        enc_binding(o.binding),
        enc_anchor(o.anchors),
        enc_location(o.location),
        enc_intent(o.intent),
        o.intent_is_lost_witness,
        o.increments_safe,
        o.binding_size_safe
    ])
}

fn enc_refuse(r: RefuseReason) -> Value {
    let ord = match r {
        RefuseReason::JournalInvalidOrUnsupported => 0,
        RefuseReason::ControllerActiveOrPendingUpdate => 1,
        RefuseReason::WitnessAheadOfJournal => 2,
        RefuseReason::IdentityOrDatabaseMismatch => 3,
        RefuseReason::OldLocationNotAbsent => 4,
        RefuseReason::UnsafeOrCorruptAuthority => 5,
        RefuseReason::IntentDiverged => 6,
        RefuseReason::ApprovalMismatch => 7,
        RefuseReason::LostWitnessUnacknowledged => 8,
        RefuseReason::IntegerOverflow => 9,
        RefuseReason::BindingSizeExceeded => 10,
    };
    json!([ord])
}

fn enc_classification(c: Classification) -> Value {
    match c {
        Classification::AlreadyBound => json!([0]),
        Classification::UseExistingAdopt => json!([1]),
        Classification::UseExistingDeviceRefresh => json!([2]),
        Classification::Relocation => json!([3]),
        Classification::InodeRepair => json!([4]),
        Classification::CombinedRelocationAndRepair => json!([5]),
        Classification::LaneRepair => json!([6]),
        Classification::LostWitness => json!([7]),
        Classification::InterruptedRebind => json!([8]),
        Classification::Refuse(r) => json!([9, enc_refuse(r)]),
    }
}

fn enc_step(s: RebindStep) -> Value {
    match s {
        RebindStep::Refuse(r) => json!([0, enc_refuse(r)]),
        RebindStep::NoOpAlreadyBound => json!([1]),
        RebindStep::DelegatedToAdopt => json!([2]),
        RebindStep::DelegatedToDeviceRefresh => json!([3]),
        RebindStep::SyncAnchorsAndStageIntent => json!([4]),
        RebindStep::CommitJournal => json!([5]),
        RebindStep::PublishBinding => json!([6]),
        RebindStep::MarkWriter => json!([7]),
        RebindStep::VerifyAndClearIntent => json!([8]),
        RebindStep::Complete => json!([9]),
        RebindStep::OutcomeUncertain => json!([10]),
    }
}

fn enc_phase(p: ProtocolPhase) -> Value {
    let ord = match p {
        ProtocolPhase::ReadyToStage => 0,
        ProtocolPhase::IntentPreCommit => 1,
        ProtocolPhase::JournalCommitted => 2,
        ProtocolPhase::BindingPublished => 3,
        ProtocolPhase::WriterMarked => 4,
        ProtocolPhase::Complete => 5,
    };
    json!([ord])
}

fn enc_proto_state(s: ProtocolState) -> Value {
    json!([
        enc_phase(s.phase),
        s.journal_paused,
        s.journal_committed,
        s.anchors_durable,
        s.intent_durable,
        s.binding_published,
        s.writer_marked,
        s.verified,
        s.lost_witness
    ])
}

fn enc_proto_outcome(o: ProtocolOutcome) -> Value {
    match o {
        ProtocolOutcome::Advanced(s) => json!([0, enc_proto_state(s)]),
        ProtocolOutcome::Refused(r) => json!([1, enc_refuse(r)]),
        ProtocolOutcome::OutcomeUncertain => json!([2]),
    }
}

fn enc_opt_bool(opt: Option<bool>) -> Value {
    match opt {
        None => json!([]),
        Some(b) => json!([b]),
    }
}

pub(crate) fn push_vectors(sink: &mut VectorSink, rng: &mut Rng, cov: &mut Coverage) {
    const {
        assert!(MAX_BINDING_BYTES == 4096 && MAX_REBIND_BINDING_BYTES < MAX_BINDING_BYTES);
    }
    let bindings = [
        BindingState::Absent,
        BindingState::AbsentWithEstablishedMarker,
        BindingState::PresentValid,
        BindingState::PresentLegacyUnanchored,
        BindingState::PresentMismatchedIdentityOrDb,
        BindingState::MalformedOrContradictory,
    ];
    let anchors = [
        AnchorState::AllExact,
        AnchorState::UniformDeviceShift,
        AnchorState::InodesChangedOrMissing,
        AnchorState::LaneGatesOnlyChangedOrMissing,
        AnchorState::InvalidOrUnsafe,
    ];
    let locations = [
        LocationRelation::Same,
        LocationRelation::MovedOldAbsent,
        LocationRelation::MovedOldPresentOrUncertain,
    ];
    let intents = [
        IntentState::None,
        IntentState::MatchingPreCommit,
        IntentState::MatchingCommitted,
        IntentState::MatchingPublishedUnmarked,
        IntentState::MatchingFullyPublished,
        IntentState::DivergentOrCorrupt,
    ];

    // 1. Exhaustive classification grid across all (binding, anchor, location, intent) combinations
    // for valid stopped journals + boundary sequences and safety flags.
    let mut cidx = 0usize;
    for &binding in &bindings {
        for &anchor in &anchors {
            for &location in &locations {
                for &intent in &intents {
                    let obs = RebindObservation {
                        journal_valid: true,
                        controller_stopped: true,
                        pending_managed_update: false,
                        journal_dispatch_seq: 42,
                        binding_dispatch_seq: 41,
                        binding,
                        anchors: anchor,
                        location,
                        intent,
                        intent_is_lost_witness: binding == BindingState::Absent,
                        increments_safe: true,
                        binding_size_safe: true,
                    };
                    push_classify(sink, cov, format!("rb.cls.{cidx}"), obs);
                    cidx += 1;
                }
            }
        }
    }

    // Boundary refusals: invalid journal, active controller, pending update, witness ahead, overflow, size.
    let boundary_cases = [
        RebindObservation {
            journal_valid: false,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 10,
            binding_dispatch_seq: 10,
            binding: BindingState::Absent,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: false,
            pending_managed_update: false,
            journal_dispatch_seq: 10,
            binding_dispatch_seq: 10,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: true,
            journal_dispatch_seq: 10,
            binding_dispatch_seq: 10,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 41,
            binding_dispatch_seq: 42,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: u64::MAX,
            binding_dispatch_seq: u64::MAX,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: false,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 100,
            binding_dispatch_seq: 100,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: false,
        },
    ];
    for obs in boundary_cases {
        push_classify(sink, cov, format!("rb.cls.{cidx}"), obs);
        cidx += 1;
    }

    // 2. Exhaustive decide_step matrix across representative scenarios & all control/phase flags.
    let scenario_obs = [
        // AlreadyBound
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::AllExact,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // UseExistingAdopt
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentLegacyUnanchored,
            anchors: AnchorState::AllExact,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // UseExistingDeviceRefresh
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::UniformDeviceShift,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // LostWitness fresh
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 0,
            binding: BindingState::Absent,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // Relocation fresh
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 7,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::AllExact,
            location: LocationRelation::MovedOldAbsent,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // Interrupted PreCommit (lost_witness=true)
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 0,
            binding: BindingState::Absent,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::MatchingPreCommit,
            intent_is_lost_witness: true,
            increments_safe: true,
            binding_size_safe: true,
        },
        // Interrupted Committed
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::MatchingCommitted,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // Interrupted PublishedUnmarked
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::MatchingPublishedUnmarked,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        // Interrupted FullyPublished
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 5,
            binding_dispatch_seq: 5,
            binding: BindingState::PresentValid,
            anchors: AnchorState::AllExact,
            location: LocationRelation::Same,
            intent: IntentState::MatchingFullyPublished,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
    ];
    let mut didx = 0usize;
    for obs in scenario_obs {
        for approval in [false, true] {
            for acked in [false, true] {
                for anchors_synced in [false, true] {
                    for binding_matches in [false, true] {
                        for writer_marked in [false, true] {
                            for verify_ok in [None, Some(true), Some(false)] {
                                push_decide(
                                    sink,
                                    cov,
                                    format!("rb.dec.{didx}"),
                                    obs,
                                    DecideInput {
                                        approval,
                                        acked,
                                        anchors_synced,
                                        binding_matches,
                                        writer_marked,
                                        verify_ok,
                                    },
                                );
                                didx += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Exhaustive protocol_step & meta across all supported phases + random unsupported fuzz.
    let phases = [
        ProtocolPhase::ReadyToStage,
        ProtocolPhase::IntentPreCommit,
        ProtocolPhase::JournalCommitted,
        ProtocolPhase::BindingPublished,
        ProtocolPhase::WriterMarked,
        ProtocolPhase::Complete,
    ];
    let mut pidx = 0usize;
    for paused in [false, true] {
        for anchors_d in [false, true] {
            for lw in [false, true] {
                let supported_states = [
                    ProtocolState {
                        phase: ProtocolPhase::ReadyToStage,
                        journal_paused: paused,
                        journal_committed: false,
                        anchors_durable: anchors_d,
                        intent_durable: false,
                        binding_published: false,
                        writer_marked: false,
                        verified: false,
                        lost_witness: lw,
                    },
                    ProtocolState {
                        phase: ProtocolPhase::IntentPreCommit,
                        journal_paused: paused,
                        journal_committed: false,
                        anchors_durable: true,
                        intent_durable: true,
                        binding_published: false,
                        writer_marked: false,
                        verified: false,
                        lost_witness: lw,
                    },
                    ProtocolState {
                        phase: ProtocolPhase::JournalCommitted,
                        journal_paused: true,
                        journal_committed: true,
                        anchors_durable: true,
                        intent_durable: true,
                        binding_published: false,
                        writer_marked: false,
                        verified: false,
                        lost_witness: lw,
                    },
                    ProtocolState {
                        phase: ProtocolPhase::BindingPublished,
                        journal_paused: true,
                        journal_committed: true,
                        anchors_durable: true,
                        intent_durable: true,
                        binding_published: true,
                        writer_marked: false,
                        verified: false,
                        lost_witness: lw,
                    },
                    ProtocolState {
                        phase: ProtocolPhase::WriterMarked,
                        journal_paused: true,
                        journal_committed: true,
                        anchors_durable: true,
                        intent_durable: true,
                        binding_published: true,
                        writer_marked: true,
                        verified: false,
                        lost_witness: lw,
                    },
                    ProtocolState {
                        phase: ProtocolPhase::Complete,
                        journal_paused: true,
                        journal_committed: true,
                        anchors_durable: true,
                        intent_durable: false,
                        binding_published: true,
                        writer_marked: true,
                        verified: true,
                        lost_witness: lw,
                    },
                ];
                for st in supported_states {
                    push_meta(sink, cov, format!("rb.meta.{pidx}"), st);
                    for approval in [false, true] {
                        for acked in [false, true] {
                            for verify_ok in [false, true] {
                                push_proto_step(
                                    sink,
                                    cov,
                                    format!("rb.step.{pidx}.{approval}.{acked}.{verify_ok}"),
                                    st,
                                    approval,
                                    acked,
                                    verify_ok,
                                );
                            }
                        }
                    }
                    pidx += 1;
                }
            }
        }
    }

    // Explicit W5C-02 & W5C-13 counterexample vectors (committed relocation with old location
    // reappearing; contradictory absent binding with intent_is_lost_witness=false).
    let w5c_counterexamples = [
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 10,
            binding_dispatch_seq: 10,
            binding: BindingState::Absent,
            anchors: AnchorState::InodesChangedOrMissing,
            location: LocationRelation::Same,
            intent: IntentState::MatchingCommitted,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
        RebindObservation {
            journal_valid: true,
            controller_stopped: true,
            pending_managed_update: false,
            journal_dispatch_seq: 10,
            binding_dispatch_seq: 10,
            binding: BindingState::PresentValid,
            anchors: AnchorState::AllExact,
            location: LocationRelation::MovedOldPresentOrUncertain,
            intent: IntentState::MatchingCommitted,
            intent_is_lost_witness: false,
            increments_safe: true,
            binding_size_safe: true,
        },
    ];
    for (ci, obs) in w5c_counterexamples.into_iter().enumerate() {
        push_classify(sink, cov, format!("rb.cex.cls.{ci}"), obs);
        push_decide(
            sink,
            cov,
            format!("rb.cex.dec.{ci}"),
            obs,
            DecideInput {
                approval: true,
                acked: false,
                anchors_synced: true,
                binding_matches: false,
                writer_marked: false,
                verify_ok: None,
            },
        );
    }

    // Randomized coverage across arbitrary ProtocolState and RebindObservation tuples.
    for i in 0..250 {
        let robs = RebindObservation {
            journal_valid: rng.next_bool(),
            controller_stopped: rng.next_bool(),
            pending_managed_update: rng.next_bool(),
            journal_dispatch_seq: rng.next_u64() % 16,
            binding_dispatch_seq: rng.next_u64() % 16,
            binding: bindings[(rng.next_u64() as usize) % bindings.len()],
            anchors: anchors[(rng.next_u64() as usize) % anchors.len()],
            location: locations[(rng.next_u64() as usize) % locations.len()],
            intent: intents[(rng.next_u64() as usize) % intents.len()],
            intent_is_lost_witness: rng.next_bool(),
            increments_safe: rng.next_bool(),
            binding_size_safe: rng.next_bool(),
        };
        push_classify(sink, cov, format!("rb.rcls.{i}"), robs);
        push_decide(
            sink,
            cov,
            format!("rb.rdec.{i}"),
            robs,
            DecideInput {
                approval: rng.next_bool(),
                acked: rng.next_bool(),
                anchors_synced: rng.next_bool(),
                binding_matches: rng.next_bool(),
                writer_marked: rng.next_bool(),
                verify_ok: match rng.next_u64() % 3 {
                    0 => None,
                    1 => Some(true),
                    _ => Some(false),
                },
            },
        );
        let st = ProtocolState {
            phase: phases[(rng.next_u64() as usize) % phases.len()],
            journal_paused: rng.next_bool(),
            journal_committed: rng.next_bool(),
            anchors_durable: rng.next_bool(),
            intent_durable: rng.next_bool(),
            binding_published: rng.next_bool(),
            writer_marked: rng.next_bool(),
            verified: rng.next_bool(),
            lost_witness: rng.next_bool(),
        };
        push_meta(sink, cov, format!("rb.rmeta.{i}"), st);
        push_proto_step(
            sink,
            cov,
            format!("rb.rstep.{i}"),
            st,
            rng.next_bool(),
            rng.next_bool(),
            rng.next_bool(),
        );
    }
}

fn push_classify(sink: &mut VectorSink, cov: &mut Coverage, id: String, obs: RebindObservation) {
    let out = classify(obs);
    match out {
        Classification::AlreadyBound => cov.cls_already_bound += 1,
        Classification::UseExistingAdopt => cov.cls_adopt += 1,
        Classification::UseExistingDeviceRefresh => cov.cls_refresh += 1,
        Classification::Relocation => cov.cls_relocation += 1,
        Classification::InodeRepair => cov.cls_inode_repair += 1,
        Classification::CombinedRelocationAndRepair => cov.cls_combined += 1,
        Classification::LaneRepair => cov.cls_lane_repair += 1,
        Classification::LostWitness => cov.cls_lost_witness += 1,
        Classification::InterruptedRebind => cov.cls_interrupted += 1,
        Classification::Refuse(_) => cov.cls_refuse += 1,
    }
    let req = json!([1, id, "RB.classify", [enc_obs(obs)]]).to_string();
    sink.push(id, req, enc_classification(out));
}

struct DecideInput {
    approval: bool,
    acked: bool,
    anchors_synced: bool,
    binding_matches: bool,
    writer_marked: bool,
    verify_ok: Option<bool>,
}

fn push_decide(
    sink: &mut VectorSink,
    cov: &mut Coverage,
    id: String,
    obs: RebindObservation,
    input: DecideInput,
) {
    let out = decide_step(
        obs,
        input.approval,
        input.acked,
        input.anchors_synced,
        input.binding_matches,
        input.writer_marked,
        input.verify_ok,
    );
    match out {
        RebindStep::Refuse(_) => cov.step_refuse += 1,
        RebindStep::NoOpAlreadyBound => cov.step_noop += 1,
        RebindStep::DelegatedToAdopt | RebindStep::DelegatedToDeviceRefresh => {
            cov.step_delegated += 1
        }
        RebindStep::SyncAnchorsAndStageIntent => cov.step_stage += 1,
        RebindStep::CommitJournal => cov.step_commit += 1,
        RebindStep::PublishBinding => cov.step_publish += 1,
        RebindStep::MarkWriter => cov.step_mark += 1,
        RebindStep::VerifyAndClearIntent => cov.step_verify += 1,
        RebindStep::Complete => cov.step_complete += 1,
        RebindStep::OutcomeUncertain => cov.step_uncertain += 1,
    }
    let req = json!([
        1,
        id,
        "RB.decide",
        [
            enc_obs(obs),
            input.approval,
            input.acked,
            input.anchors_synced,
            input.binding_matches,
            input.writer_marked,
            enc_opt_bool(input.verify_ok)
        ]
    ])
    .to_string();
    sink.push(id, req, enc_step(out));
}

fn push_proto_step(
    sink: &mut VectorSink,
    cov: &mut Coverage,
    id: String,
    st: ProtocolState,
    approval: bool,
    acked: bool,
    verify_ok: bool,
) {
    let out = protocol_step(st, approval, acked, verify_ok);
    match out {
        ProtocolOutcome::Advanced(_) => cov.proto_advanced += 1,
        ProtocolOutcome::Refused(_) => cov.proto_refused += 1,
        ProtocolOutcome::OutcomeUncertain => cov.proto_uncertain += 1,
    }
    let req = json!([
        1,
        id,
        "RB.step",
        [enc_proto_state(st), approval, acked, verify_ok]
    ])
    .to_string();
    sink.push(id, req, enc_proto_outcome(out));
}

fn push_meta(sink: &mut VectorSink, cov: &mut Coverage, id: String, st: ProtocolState) {
    cov.proto_meta += 1;
    let expected = json!([
        supported_state(st),
        ordinary_unpaused_writer_can_dispatch(st),
        encode_u8(progress_rank(st.phase))
    ]);
    let req = json!([1, id, "RB.meta", [enc_proto_state(st)]]).to_string();
    sink.push(id, req, expected);
}
