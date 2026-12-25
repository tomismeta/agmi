#![forbid(unsafe_code)]

//! Kernel 8: Pure authority-rebind classification, explicit lost-witness risk gating,
//! and crash-recoverable publication state machine (`agmi recover rebind`).
//!
//! Mirrored 1-to-1 by `formal/lean/Agmi/Rebind.lean` and verified by Kani proofs
//! (`formal/kani/`) and Rust-vs-Lean lockstep conformance (`tests/formal_conformance/rebind.rs`).

/// Maximum serialized `.binding` size enforced by both N-1 and current readers.
pub(crate) const MAX_BINDING_BYTES: usize = 4096;

/// Reserve headroom (64 bytes) so future `dispatch_sequence` growth never pushes
/// a newly published `.binding` past `MAX_BINDING_BYTES`.
pub(crate) const MAX_REBIND_BINDING_BYTES: usize = 4032;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindingState {
    Absent,
    AbsentWithEstablishedMarker,
    PresentValid,
    PresentLegacyUnanchored,
    PresentMismatchedIdentityOrDb,
    MalformedOrContradictory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnchorState {
    AllExact,
    UniformDeviceShift,
    InodesChangedOrMissing,
    LaneGatesOnlyChangedOrMissing,
    InvalidOrUnsafe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocationRelation {
    Same,
    MovedOldAbsent,
    MovedOldPresentOrUncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntentState {
    None,
    MatchingPreCommit,
    MatchingCommitted,
    MatchingPublishedUnmarked,
    MatchingFullyPublished,
    DivergentOrCorrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefuseReason {
    JournalInvalidOrUnsupported,
    ControllerActiveOrPendingUpdate,
    WitnessAheadOfJournal,
    IdentityOrDatabaseMismatch,
    OldLocationNotAbsent,
    UnsafeOrCorruptAuthority,
    IntentDiverged,
    ApprovalMismatch,
    LostWitnessUnacknowledged,
    IntegerOverflow,
    BindingSizeExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Classification {
    AlreadyBound,
    UseExistingAdopt,
    UseExistingDeviceRefresh,
    Relocation,
    InodeRepair,
    CombinedRelocationAndRepair,
    LaneRepair,
    LostWitness,
    InterruptedRebind,
    Refuse(RefuseReason),
}

/// Complete pure observation of durable local state for `recover rebind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RebindObservation {
    pub(crate) journal_valid: bool,
    pub(crate) controller_stopped: bool,
    pub(crate) pending_managed_update: bool,
    pub(crate) journal_dispatch_seq: u64,
    pub(crate) binding_dispatch_seq: u64,
    pub(crate) binding: BindingState,
    pub(crate) anchors: AnchorState,
    pub(crate) location: LocationRelation,
    pub(crate) intent: IntentState,
    pub(crate) intent_is_lost_witness: bool,
    pub(crate) increments_safe: bool,
    pub(crate) binding_size_safe: bool,
}

/// Actionable step emitted by `decide_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RebindStep {
    Refuse(RefuseReason),
    NoOpAlreadyBound,
    DelegatedToAdopt,
    DelegatedToDeviceRefresh,
    SyncAnchorsAndStageIntent,
    CommitJournal,
    PublishBinding,
    MarkWriter,
    VerifyAndClearIntent,
    Complete,
    OutcomeUncertain,
}

/// Pure protocol phase for crash-recovery transition proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolPhase {
    ReadyToStage,
    IntentPreCommit,
    JournalCommitted,
    BindingPublished,
    WriterMarked,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolState {
    pub(crate) phase: ProtocolPhase,
    pub(crate) journal_paused: bool,
    pub(crate) journal_committed: bool,
    pub(crate) anchors_durable: bool,
    pub(crate) intent_durable: bool,
    pub(crate) binding_published: bool,
    pub(crate) writer_marked: bool,
    pub(crate) verified: bool,
    pub(crate) lost_witness: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolOutcome {
    Advanced(ProtocolState),
    Refused(RefuseReason),
    OutcomeUncertain,
}

pub(crate) fn classify(obs: RebindObservation) -> Classification {
    if !obs.journal_valid {
        return Classification::Refuse(RefuseReason::JournalInvalidOrUnsupported);
    }
    if !obs.controller_stopped || obs.pending_managed_update {
        return Classification::Refuse(RefuseReason::ControllerActiveOrPendingUpdate);
    }
    if obs.intent == IntentState::DivergentOrCorrupt {
        return Classification::Refuse(RefuseReason::IntentDiverged);
    }
    if obs.anchors == AnchorState::InvalidOrUnsafe {
        return Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority);
    }

    match obs.intent {
        IntentState::DivergentOrCorrupt => {
            return Classification::Refuse(RefuseReason::IntentDiverged);
        }
        IntentState::MatchingPreCommit => {
            match obs.binding {
                BindingState::AbsentWithEstablishedMarker
                | BindingState::MalformedOrContradictory => {
                    return Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority);
                }
                BindingState::PresentMismatchedIdentityOrDb => {
                    return Classification::Refuse(RefuseReason::IdentityOrDatabaseMismatch);
                }
                BindingState::PresentValid | BindingState::PresentLegacyUnanchored => {
                    if obs.journal_dispatch_seq < obs.binding_dispatch_seq {
                        return Classification::Refuse(RefuseReason::WitnessAheadOfJournal);
                    }
                    if obs.location == LocationRelation::MovedOldPresentOrUncertain {
                        return Classification::Refuse(RefuseReason::OldLocationNotAbsent);
                    }
                }
                BindingState::Absent => {
                    if !obs.intent_is_lost_witness {
                        return Classification::Refuse(RefuseReason::IntentDiverged);
                    }
                }
            }
            if !obs.increments_safe {
                return Classification::Refuse(RefuseReason::IntegerOverflow);
            }
            if !obs.binding_size_safe {
                return Classification::Refuse(RefuseReason::BindingSizeExceeded);
            }
            return Classification::InterruptedRebind;
        }
        IntentState::MatchingCommitted => {
            match obs.binding {
                BindingState::AbsentWithEstablishedMarker
                | BindingState::MalformedOrContradictory => {
                    return Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority);
                }
                BindingState::PresentMismatchedIdentityOrDb => {
                    return Classification::Refuse(RefuseReason::IdentityOrDatabaseMismatch);
                }
                BindingState::PresentValid | BindingState::PresentLegacyUnanchored => {
                    if obs.journal_dispatch_seq < obs.binding_dispatch_seq {
                        return Classification::Refuse(RefuseReason::WitnessAheadOfJournal);
                    }
                    if obs.location == LocationRelation::MovedOldPresentOrUncertain {
                        return Classification::Refuse(RefuseReason::OldLocationNotAbsent);
                    }
                }
                BindingState::Absent => {
                    if !obs.intent_is_lost_witness {
                        return Classification::Refuse(RefuseReason::IntentDiverged);
                    }
                }
            }
            if !obs.binding_size_safe {
                return Classification::Refuse(RefuseReason::BindingSizeExceeded);
            }
            return Classification::InterruptedRebind;
        }
        IntentState::MatchingPublishedUnmarked | IntentState::MatchingFullyPublished => {
            match obs.binding {
                BindingState::PresentValid => {
                    if obs.journal_dispatch_seq < obs.binding_dispatch_seq {
                        return Classification::Refuse(RefuseReason::WitnessAheadOfJournal);
                    }
                }
                BindingState::PresentMismatchedIdentityOrDb => {
                    return Classification::Refuse(RefuseReason::IdentityOrDatabaseMismatch);
                }
                BindingState::Absent
                | BindingState::AbsentWithEstablishedMarker
                | BindingState::PresentLegacyUnanchored
                | BindingState::MalformedOrContradictory => {
                    return Classification::Refuse(RefuseReason::IntentDiverged);
                }
            }
            if !obs.binding_size_safe {
                return Classification::Refuse(RefuseReason::BindingSizeExceeded);
            }
            return Classification::InterruptedRebind;
        }
        IntentState::None => {}
    }

    match obs.binding {
        BindingState::MalformedOrContradictory | BindingState::AbsentWithEstablishedMarker => {
            Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority)
        }
        BindingState::PresentMismatchedIdentityOrDb => {
            Classification::Refuse(RefuseReason::IdentityOrDatabaseMismatch)
        }
        BindingState::PresentLegacyUnanchored => {
            if obs.journal_dispatch_seq < obs.binding_dispatch_seq {
                return Classification::Refuse(RefuseReason::WitnessAheadOfJournal);
            }
            match obs.location {
                LocationRelation::Same => Classification::UseExistingAdopt,
                LocationRelation::MovedOldPresentOrUncertain => {
                    Classification::Refuse(RefuseReason::OldLocationNotAbsent)
                }
                LocationRelation::MovedOldAbsent => {
                    if !obs.increments_safe {
                        Classification::Refuse(RefuseReason::IntegerOverflow)
                    } else if !obs.binding_size_safe {
                        Classification::Refuse(RefuseReason::BindingSizeExceeded)
                    } else {
                        Classification::CombinedRelocationAndRepair
                    }
                }
            }
        }
        BindingState::Absent => {
            if matches!(
                obs.anchors,
                AnchorState::AllExact | AnchorState::UniformDeviceShift
            ) {
                return Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority);
            }
            if !obs.increments_safe {
                Classification::Refuse(RefuseReason::IntegerOverflow)
            } else if !obs.binding_size_safe {
                Classification::Refuse(RefuseReason::BindingSizeExceeded)
            } else {
                Classification::LostWitness
            }
        }
        BindingState::PresentValid => {
            if obs.journal_dispatch_seq < obs.binding_dispatch_seq {
                return Classification::Refuse(RefuseReason::WitnessAheadOfJournal);
            }
            match (obs.location, obs.anchors) {
                (LocationRelation::Same, AnchorState::AllExact) => Classification::AlreadyBound,
                (LocationRelation::Same, AnchorState::UniformDeviceShift) => {
                    Classification::UseExistingDeviceRefresh
                }
                (LocationRelation::MovedOldPresentOrUncertain, _) => {
                    Classification::Refuse(RefuseReason::OldLocationNotAbsent)
                }
                (LocationRelation::Same, AnchorState::LaneGatesOnlyChangedOrMissing) => {
                    if !obs.increments_safe {
                        Classification::Refuse(RefuseReason::IntegerOverflow)
                    } else if !obs.binding_size_safe {
                        Classification::Refuse(RefuseReason::BindingSizeExceeded)
                    } else {
                        Classification::LaneRepair
                    }
                }
                (LocationRelation::Same, AnchorState::InodesChangedOrMissing) => {
                    if !obs.increments_safe {
                        Classification::Refuse(RefuseReason::IntegerOverflow)
                    } else if !obs.binding_size_safe {
                        Classification::Refuse(RefuseReason::BindingSizeExceeded)
                    } else {
                        Classification::InodeRepair
                    }
                }
                (LocationRelation::MovedOldAbsent, AnchorState::AllExact) => {
                    if !obs.increments_safe {
                        Classification::Refuse(RefuseReason::IntegerOverflow)
                    } else if !obs.binding_size_safe {
                        Classification::Refuse(RefuseReason::BindingSizeExceeded)
                    } else {
                        Classification::Relocation
                    }
                }
                (
                    LocationRelation::MovedOldAbsent,
                    AnchorState::UniformDeviceShift
                    | AnchorState::InodesChangedOrMissing
                    | AnchorState::LaneGatesOnlyChangedOrMissing,
                ) => {
                    if !obs.increments_safe {
                        Classification::Refuse(RefuseReason::IntegerOverflow)
                    } else if !obs.binding_size_safe {
                        Classification::Refuse(RefuseReason::BindingSizeExceeded)
                    } else {
                        Classification::CombinedRelocationAndRepair
                    }
                }
                (_, AnchorState::InvalidOrUnsafe) => {
                    Classification::Refuse(RefuseReason::UnsafeOrCorruptAuthority)
                }
            }
        }
    }
}

pub(crate) fn requires_lost_witness_ack(obs: RebindObservation) -> bool {
    match classify(obs) {
        Classification::LostWitness => true,
        Classification::InterruptedRebind => obs.intent_is_lost_witness,
        _ => false,
    }
}

pub(crate) fn decide_step(
    obs: RebindObservation,
    approval_matches: bool,
    lost_witness_acked: bool,
    anchors_synced: bool,
    binding_matches_target: bool,
    writer_marked_target: bool,
    verify_ok: Option<bool>,
) -> RebindStep {
    let class = classify(obs);
    match class {
        Classification::Refuse(r) => return RebindStep::Refuse(r),
        Classification::AlreadyBound => return RebindStep::NoOpAlreadyBound,
        Classification::UseExistingAdopt => return RebindStep::DelegatedToAdopt,
        Classification::UseExistingDeviceRefresh => return RebindStep::DelegatedToDeviceRefresh,
        Classification::Relocation
        | Classification::InodeRepair
        | Classification::CombinedRelocationAndRepair
        | Classification::LaneRepair
        | Classification::LostWitness
        | Classification::InterruptedRebind => {}
    }

    if !approval_matches {
        return RebindStep::Refuse(RefuseReason::ApprovalMismatch);
    }

    if requires_lost_witness_ack(obs) && !lost_witness_acked {
        return RebindStep::Refuse(RefuseReason::LostWitnessUnacknowledged);
    }

    match obs.intent {
        IntentState::None => RebindStep::SyncAnchorsAndStageIntent,
        IntentState::MatchingPreCommit => {
            if !anchors_synced {
                RebindStep::Refuse(RefuseReason::IntentDiverged)
            } else {
                RebindStep::CommitJournal
            }
        }
        IntentState::MatchingCommitted => {
            if !binding_matches_target {
                RebindStep::PublishBinding
            } else if !writer_marked_target {
                RebindStep::MarkWriter
            } else {
                match verify_ok {
                    None => RebindStep::VerifyAndClearIntent,
                    Some(true) => RebindStep::Complete,
                    Some(false) => RebindStep::OutcomeUncertain,
                }
            }
        }
        IntentState::MatchingPublishedUnmarked => {
            if !binding_matches_target {
                RebindStep::Refuse(RefuseReason::IntentDiverged)
            } else if !writer_marked_target {
                RebindStep::MarkWriter
            } else {
                match verify_ok {
                    None => RebindStep::VerifyAndClearIntent,
                    Some(true) => RebindStep::Complete,
                    Some(false) => RebindStep::OutcomeUncertain,
                }
            }
        }
        IntentState::MatchingFullyPublished => {
            if !binding_matches_target || !writer_marked_target {
                RebindStep::Refuse(RefuseReason::IntentDiverged)
            } else {
                match verify_ok {
                    None => RebindStep::VerifyAndClearIntent,
                    Some(true) => RebindStep::Complete,
                    Some(false) => RebindStep::OutcomeUncertain,
                }
            }
        }
        IntentState::DivergentOrCorrupt => RebindStep::Refuse(RefuseReason::IntentDiverged),
    }
}

/// Progress rank of a supported protocol state; strictly decreases on every advancing step.
pub(crate) const fn progress_rank(phase: ProtocolPhase) -> u8 {
    match phase {
        ProtocolPhase::ReadyToStage => 5,
        ProtocolPhase::IntentPreCommit => 4,
        ProtocolPhase::JournalCommitted => 3,
        ProtocolPhase::BindingPublished => 2,
        ProtocolPhase::WriterMarked => 1,
        ProtocolPhase::Complete => 0,
    }
}

/// Whether a protocol state satisfies the crash-safety structural invariant.
pub(crate) const fn supported_state(s: ProtocolState) -> bool {
    match s.phase {
        ProtocolPhase::ReadyToStage => {
            !s.journal_committed
                && !s.intent_durable
                && !s.binding_published
                && !s.writer_marked
                && !s.verified
        }
        ProtocolPhase::IntentPreCommit => {
            !s.journal_committed
                && s.anchors_durable
                && s.intent_durable
                && !s.binding_published
                && !s.writer_marked
                && !s.verified
        }
        ProtocolPhase::JournalCommitted => {
            s.journal_paused
                && s.journal_committed
                && s.anchors_durable
                && s.intent_durable
                && !s.binding_published
                && !s.writer_marked
                && !s.verified
        }
        ProtocolPhase::BindingPublished => {
            s.journal_paused
                && s.journal_committed
                && s.anchors_durable
                && s.intent_durable
                && s.binding_published
                && !s.writer_marked
                && !s.verified
        }
        ProtocolPhase::WriterMarked => {
            s.journal_paused
                && s.journal_committed
                && s.anchors_durable
                && s.intent_durable
                && s.binding_published
                && s.writer_marked
                && !s.verified
        }
        ProtocolPhase::Complete => {
            s.journal_paused
                && s.journal_committed
                && s.anchors_durable
                && !s.intent_durable
                && s.binding_published
                && s.writer_marked
                && s.verified
        }
    }
}

/// Ordinary unpaused N-1 or current writers can dispatch ONLY when target authority is
/// completely established (`binding_published && writer_marked`) AND journal is NOT paused.
pub(crate) const fn ordinary_unpaused_writer_can_dispatch(s: ProtocolState) -> bool {
    s.binding_published && s.writer_marked && !s.journal_paused
}

/// Advance one durable protocol step under explicit authorization and verification result.
pub(crate) fn protocol_step(
    s: ProtocolState,
    approval_matches: bool,
    lost_witness_acked: bool,
    verify_ok: bool,
) -> ProtocolOutcome {
    if !supported_state(s) {
        return ProtocolOutcome::Refused(RefuseReason::IntentDiverged);
    }
    if s.phase == ProtocolPhase::Complete {
        return ProtocolOutcome::Advanced(s);
    }
    if !approval_matches {
        return ProtocolOutcome::Refused(RefuseReason::ApprovalMismatch);
    }
    if s.lost_witness && !lost_witness_acked {
        return ProtocolOutcome::Refused(RefuseReason::LostWitnessUnacknowledged);
    }

    match s.phase {
        ProtocolPhase::ReadyToStage => ProtocolOutcome::Advanced(ProtocolState {
            phase: ProtocolPhase::IntentPreCommit,
            anchors_durable: true,
            intent_durable: true,
            ..s
        }),
        ProtocolPhase::IntentPreCommit => ProtocolOutcome::Advanced(ProtocolState {
            phase: ProtocolPhase::JournalCommitted,
            journal_paused: true,
            journal_committed: true,
            ..s
        }),
        ProtocolPhase::JournalCommitted => ProtocolOutcome::Advanced(ProtocolState {
            phase: ProtocolPhase::BindingPublished,
            binding_published: true,
            ..s
        }),
        ProtocolPhase::BindingPublished => ProtocolOutcome::Advanced(ProtocolState {
            phase: ProtocolPhase::WriterMarked,
            writer_marked: true,
            ..s
        }),
        ProtocolPhase::WriterMarked => {
            if verify_ok {
                ProtocolOutcome::Advanced(ProtocolState {
                    phase: ProtocolPhase::Complete,
                    intent_durable: false,
                    verified: true,
                    ..s
                })
            } else {
                ProtocolOutcome::OutcomeUncertain
            }
        }
        ProtocolPhase::Complete => ProtocolOutcome::Advanced(s),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_binding() -> BindingState {
        match kani::any::<u8>() % 6 {
            0 => BindingState::Absent,
            1 => BindingState::AbsentWithEstablishedMarker,
            2 => BindingState::PresentValid,
            3 => BindingState::PresentLegacyUnanchored,
            4 => BindingState::PresentMismatchedIdentityOrDb,
            _ => BindingState::MalformedOrContradictory,
        }
    }

    fn any_anchor() -> AnchorState {
        match kani::any::<u8>() % 5 {
            0 => AnchorState::AllExact,
            1 => AnchorState::UniformDeviceShift,
            2 => AnchorState::InodesChangedOrMissing,
            3 => AnchorState::LaneGatesOnlyChangedOrMissing,
            _ => AnchorState::InvalidOrUnsafe,
        }
    }

    fn any_location() -> LocationRelation {
        match kani::any::<u8>() % 3 {
            0 => LocationRelation::Same,
            1 => LocationRelation::MovedOldAbsent,
            _ => LocationRelation::MovedOldPresentOrUncertain,
        }
    }

    fn any_intent() -> IntentState {
        match kani::any::<u8>() % 6 {
            0 => IntentState::None,
            1 => IntentState::MatchingPreCommit,
            2 => IntentState::MatchingCommitted,
            3 => IntentState::MatchingPublishedUnmarked,
            4 => IntentState::MatchingFullyPublished,
            _ => IntentState::DivergentOrCorrupt,
        }
    }

    fn any_obs() -> RebindObservation {
        RebindObservation {
            journal_valid: kani::any(),
            controller_stopped: kani::any(),
            pending_managed_update: kani::any(),
            journal_dispatch_seq: kani::any(),
            binding_dispatch_seq: kani::any(),
            binding: any_binding(),
            anchors: any_anchor(),
            location: any_location(),
            intent: any_intent(),
            intent_is_lost_witness: kani::any(),
            increments_safe: kani::any(),
            binding_size_safe: kani::any(),
        }
    }

    fn any_phase() -> ProtocolPhase {
        match kani::any::<u8>() % 6 {
            0 => ProtocolPhase::ReadyToStage,
            1 => ProtocolPhase::IntentPreCommit,
            2 => ProtocolPhase::JournalCommitted,
            3 => ProtocolPhase::BindingPublished,
            4 => ProtocolPhase::WriterMarked,
            _ => ProtocolPhase::Complete,
        }
    }

    fn any_protocol_state() -> ProtocolState {
        ProtocolState {
            phase: any_phase(),
            journal_paused: kani::any(),
            journal_committed: kani::any(),
            anchors_durable: kani::any(),
            intent_durable: kani::any(),
            binding_published: kani::any(),
            writer_marked: kani::any(),
            verified: kani::any(),
            lost_witness: kani::any(),
        }
    }

    fn is_mutating_step(step: RebindStep) -> bool {
        matches!(
            step,
            RebindStep::SyncAnchorsAndStageIntent
                | RebindStep::CommitJournal
                | RebindStep::PublishBinding
                | RebindStep::MarkWriter
                | RebindStep::VerifyAndClearIntent
                | RebindStep::Complete
        )
    }

    #[kani::proof]
    fn rb_lost_witness_and_approval_gates() {
        let obs = any_obs();
        let anchors_synced: bool = kani::any();
        let binding_matches: bool = kani::any();
        let writer_marked: bool = kani::any();
        let verify_ok: Option<bool> = match kani::any::<u8>() % 3 {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        };

        // Approval mismatch never mutates (including intent deletion on Complete).
        let unapproved = decide_step(
            obs,
            false,
            kani::any(),
            anchors_synced,
            binding_matches,
            writer_marked,
            verify_ok,
        );
        assert!(!is_mutating_step(unapproved));

        // Direct evidence gate (W5C-13): whenever `.binding` is absent, no mutating step
        // (including Complete) is permitted without explicit `--acknowledge-lost-witness`.
        if obs.binding == BindingState::Absent {
            let unacked_absent = decide_step(
                obs,
                kani::any(),
                false,
                anchors_synced,
                binding_matches,
                writer_marked,
                verify_ok,
            );
            assert!(!is_mutating_step(unacked_absent));
        }

        // Lost witness (fresh or interrupted) without explicit ack always refuses.
        if requires_lost_witness_ack(obs) {
            let unacked = decide_step(
                obs,
                true,
                false,
                anchors_synced,
                binding_matches,
                writer_marked,
                verify_ok,
            );
            assert_eq!(
                unacked,
                RebindStep::Refuse(RefuseReason::LostWitnessUnacknowledged)
            );
        }
        kani::cover!(obs.binding == BindingState::Absent);
        kani::cover!(requires_lost_witness_ack(obs));
    }

    #[kani::proof]
    fn rb_witness_sequence_and_identity_safety() {
        let obs = any_obs();
        let class = classify(obs);

        // Witness ahead of journal always refuses whenever existing valid/legacy binding applies.
        if matches!(
            obs.binding,
            BindingState::PresentValid | BindingState::PresentLegacyUnanchored
        ) && obs.journal_dispatch_seq < obs.binding_dispatch_seq
        {
            assert!(matches!(class, Classification::Refuse(_)));
        }

        // Established marker without binding always refuses.
        if obs.binding == BindingState::AbsentWithEstablishedMarker {
            assert!(matches!(class, Classification::Refuse(_)));
        }

        // Identity or DB mismatch always refuses.
        if obs.binding == BindingState::PresentMismatchedIdentityOrDb {
            assert!(matches!(class, Classification::Refuse(_)));
        }

        // Active controller or pending managed update always refuses.
        if !obs.controller_stopped || obs.pending_managed_update {
            assert!(matches!(class, Classification::Refuse(_)));
        }
        kani::cover!(
            matches!(
                obs.binding,
                BindingState::PresentValid | BindingState::PresentLegacyUnanchored
            ) && obs.journal_dispatch_seq < obs.binding_dispatch_seq
        );
        kani::cover!(obs.binding == BindingState::AbsentWithEstablishedMarker);
        kani::cover!(obs.binding == BindingState::PresentMismatchedIdentityOrDb);
        kani::cover!(!obs.controller_stopped || obs.pending_managed_update);
    }

    #[kani::proof]
    fn rb_relocation_and_delegation_boundaries() {
        let obs = any_obs();
        let class = classify(obs);

        if matches!(
            class,
            Classification::Relocation | Classification::CombinedRelocationAndRepair
        ) {
            assert_eq!(obs.location, LocationRelation::MovedOldAbsent);
            assert!(obs.increments_safe);
            assert!(obs.binding_size_safe);
        }

        // W5C-02: renewed presence/uncertainty at the old location refuses both
        // pre-commit AND committed interrupted relocations before binding publication.
        if matches!(
            obs.intent,
            IntentState::MatchingPreCommit | IntentState::MatchingCommitted
        ) && matches!(
            obs.binding,
            BindingState::PresentValid | BindingState::PresentLegacyUnanchored
        ) && obs.location == LocationRelation::MovedOldPresentOrUncertain
        {
            assert!(matches!(class, Classification::Refuse(_)));
        }

        if matches!(
            class,
            Classification::AlreadyBound
                | Classification::UseExistingAdopt
                | Classification::UseExistingDeviceRefresh
        ) {
            let step = decide_step(
                obs,
                kani::any(),
                kani::any(),
                kani::any(),
                kani::any(),
                kani::any(),
                None,
            );
            assert!(!is_mutating_step(step));
        }
        kani::cover!(matches!(class, Classification::Relocation));
        kani::cover!(matches!(class, Classification::AlreadyBound));
    }

    #[kani::proof]
    fn rb_ordering_and_exactly_once_commit() {
        let obs = any_obs();
        let approval: bool = kani::any();
        let acked: bool = kani::any();
        let anchors_synced: bool = kani::any();
        let binding_matches: bool = kani::any();
        let writer_marked: bool = kani::any();
        let verify_ok: Option<bool> = match kani::any::<u8>() % 3 {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        };
        let step = decide_step(
            obs,
            approval,
            acked,
            anchors_synced,
            binding_matches,
            writer_marked,
            verify_ok,
        );

        // CommitJournal requires MatchingPreCommit AND synced durable anchors.
        if step == RebindStep::CommitJournal {
            assert_eq!(obs.intent, IntentState::MatchingPreCommit);
            assert!(anchors_synced);
            assert!(obs.increments_safe);
        }

        // Once journal has committed, CommitJournal is NEVER emitted again.
        if matches!(
            obs.intent,
            IntentState::MatchingCommitted
                | IntentState::MatchingPublishedUnmarked
                | IntentState::MatchingFullyPublished
        ) {
            assert_ne!(step, RebindStep::CommitJournal);
        }

        // Binding ALWAYS precedes writer marker.
        if step == RebindStep::MarkWriter {
            assert!(binding_matches);
            assert!(matches!(
                obs.intent,
                IntentState::MatchingCommitted | IntentState::MatchingPublishedUnmarked
            ));
        }

        // Divergent intent ALWAYS refuses.
        if obs.intent == IntentState::DivergentOrCorrupt {
            assert!(matches!(step, RebindStep::Refuse(_)));
        }
        kani::cover!(step == RebindStep::CommitJournal);
        kani::cover!(step == RebindStep::MarkWriter);
    }

    #[kani::proof]
    fn rb_protocol_fencing_and_monotonic_progress() {
        let s = any_protocol_state();
        kani::assume(supported_state(s));

        // Ordinary unpaused writer can NEVER dispatch in any supported state.
        assert!(!ordinary_unpaused_writer_can_dispatch(s));

        // Any valid step preserves supported_state, fencing, and strictly decreases rank.
        let verify_ok: bool = kani::any();
        match protocol_step(s, true, true, verify_ok) {
            ProtocolOutcome::Advanced(next) => {
                assert!(supported_state(next));
                assert!(!ordinary_unpaused_writer_can_dispatch(next));
                if s.phase != ProtocolPhase::Complete {
                    assert!(progress_rank(next.phase) < progress_rank(s.phase));
                } else {
                    assert_eq!(next, s);
                }
            }
            ProtocolOutcome::OutcomeUncertain => {
                assert_eq!(s.phase, ProtocolPhase::WriterMarked);
                assert!(!verify_ok);
            }
            ProtocolOutcome::Refused(_) => {
                unreachable!("supported state with approval and ack cannot refuse");
            }
        }
        kani::cover!(s.phase == ProtocolPhase::ReadyToStage);
        kani::cover!(s.phase == ProtocolPhase::WriterMarked && !verify_ok);
    }

    #[kani::proof]
    fn rb_five_step_bounded_termination() {
        let initial = ProtocolState {
            phase: ProtocolPhase::ReadyToStage,
            journal_paused: kani::any(),
            journal_committed: false,
            anchors_durable: kani::any(),
            intent_durable: false,
            binding_published: false,
            writer_marked: false,
            verified: false,
            lost_witness: kani::any(),
        };
        assert!(supported_state(initial));
        let mut cur = initial;
        for _ in 0..5 {
            match protocol_step(cur, true, true, true) {
                ProtocolOutcome::Advanced(next) => {
                    assert!(supported_state(next));
                    assert!(!ordinary_unpaused_writer_can_dispatch(next));
                    cur = next;
                }
                _ => unreachable!("authorized verified run must reach Complete"),
            }
        }
        assert_eq!(cur.phase, ProtocolPhase::Complete);
        assert!(cur.journal_paused);
        assert!(cur.journal_committed);
        assert!(cur.binding_published);
        assert!(cur.writer_marked);
        assert!(cur.verified);
        assert!(!cur.intent_durable);
        kani::cover!(initial.lost_witness && !initial.journal_paused);
        kani::cover!(!initial.lost_witness && initial.journal_paused);
    }
}
