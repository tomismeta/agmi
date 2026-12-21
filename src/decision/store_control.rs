#![forbid(unsafe_code)]

use super::lifecycle::Shift;
use crate::journal::CURRENT_JOURNAL_FORMAT;

pub(crate) fn classify_anchor_shift(writer: Option<bool>, admission: Option<bool>) -> Shift {
    match (writer, admission) {
        (Some(true), Some(false)) | (Some(false), Some(true)) => Shift::PartialRefresh,
        (Some(true), _) | (_, Some(true)) => Shift::Uniform,
        _ => Shift::Exact,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneGate {
    pub device: i64,
    pub live_device: i64,
    pub inode_matches: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneShiftInput {
    pub gates: [LaneGate; 3],
    pub state_valid: bool,
    pub shift_permitted: bool,
    pub parent_matches: bool,
    pub binding_matches: bool,
    pub anchors_match: bool,
}

pub(crate) fn classify_lane_shift(input: &LaneShiftInput) -> Shift {
    if !input.state_valid || !input.gates.iter().all(|gate| gate.inode_matches) {
        return Shift::Unsupported;
    }
    if input
        .gates
        .iter()
        .all(|gate| gate.device == gate.live_device)
    {
        return Shift::Exact;
    }
    let first = input.gates[0];
    if first.device >= 0
        && first.live_device >= 0
        && input.shift_permitted
        && input.parent_matches
        && input.binding_matches
        && input.anchors_match
        && input
            .gates
            .iter()
            .all(|gate| gate.device == first.device && gate.live_device == first.live_device)
    {
        Shift::Uniform
    } else {
        Shift::Unsupported
    }
}

pub(crate) fn combine_source_shifts(lane_shift: Shift, anchor_shift: Shift, version: i64) -> Shift {
    if version < 4 {
        return anchor_shift;
    }
    match (lane_shift, anchor_shift) {
        (Shift::Unsupported, _) | (_, Shift::Unsupported) => Shift::Unsupported,
        (Shift::Exact, Shift::Exact) => Shift::Exact,
        (Shift::Uniform, Shift::Uniform) => Shift::Uniform,
        _ => Shift::PartialRefresh,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneCasInput {
    pub revision: i64,
    pub paused: bool,
    pub requested: bool,
    pub token_matches: bool,
    pub post_commit_verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaneCasOutcome {
    InvalidRevision,
    Stale,
    Noop,
    Overflow,
    Committed,
    CommitUncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneCasDecision {
    pub outcome: LaneCasOutcome,
    pub revision: i64,
    pub paused: bool,
}

pub(crate) fn decide_lane_cas(input: LaneCasInput) -> LaneCasDecision {
    use LaneCasOutcome::*;
    let unchanged = |outcome| LaneCasDecision {
        outcome,
        revision: input.revision,
        paused: input.paused,
    };
    if input.revision < 0 {
        return unchanged(InvalidRevision);
    }
    if !input.token_matches {
        return unchanged(Stale);
    }
    if input.paused == input.requested {
        return unchanged(if input.post_commit_verified {
            Noop
        } else {
            CommitUncertain
        });
    }
    let Some(revision) = input.revision.checked_add(1) else {
        return unchanged(Overflow);
    };
    LaneCasDecision {
        outcome: if input.post_commit_verified {
            Committed
        } else {
            CommitUncertain
        },
        revision,
        paused: input.requested,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealRecord {
    pub source: i64,
    pub target: Option<i64>,
    pub exact_keys: bool,
    pub evidence_valid: bool,
    pub token_matches: bool,
    pub complete: bool,
}

pub(crate) type SealObservation = Result<Option<SealRecord>, ()>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealAdmissibility {
    Absent,
    Unreadable,
    Invalid,
    TokenMismatch { complete: bool },
    Recoverable { target: i64 },
}

impl SealAdmissibility {
    pub(crate) fn blocks_cleanup(self) -> bool {
        !matches!(self, Self::Absent | Self::TokenMismatch { complete: true })
    }
}

pub(crate) fn classify_seal_admissibility(obs: SealObservation) -> SealAdmissibility {
    use SealAdmissibility::*;
    let seal = match obs {
        Err(()) => return Unreadable,
        Ok(None) => return Absent,
        Ok(Some(seal)) => seal,
    };
    if !seal.exact_keys || !seal.evidence_valid {
        return Invalid;
    }
    let target = match seal.target {
        None if matches!(seal.source, 1 | 2) => 3,
        Some(target @ (4 | CURRENT_JOURNAL_FORMAT))
            if matches!(seal.source, 1..=CURRENT_JOURNAL_FORMAT) =>
        {
            target
        }
        _ => return Invalid,
    };
    if seal.token_matches {
        Recoverable { target }
    } else {
        TokenMismatch {
            complete: seal.complete,
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_gate() -> LaneGate {
        LaneGate {
            device: kani::any(),
            live_device: kani::any(),
            inode_matches: kani::any(),
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn sc_device_shift() {
        let writer = kani::any::<bool>().then_some(kani::any());
        let admission = kani::any::<bool>().then_some(kani::any());
        let anchor = classify_anchor_shift(writer, admission);
        let input = LaneShiftInput {
            gates: [any_gate(), any_gate(), any_gate()],
            state_valid: kani::any(),
            shift_permitted: kani::any(),
            parent_matches: kani::any(),
            binding_matches: kani::any(),
            anchors_match: kani::any(),
        };
        let lane = classify_lane_shift(&input);
        let version: i64 = kani::any();
        let shift = combine_source_shifts(lane, anchor, version);
        kani::cover!(version >= 4 && shift == Shift::Exact);
        kani::cover!(version >= 4 && shift == Shift::Uniform);
        kani::cover!(version >= 4 && shift == Shift::PartialRefresh);
        kani::cover!(shift == Shift::Unsupported);
        kani::cover!(version < 4 && lane == Shift::Unsupported && shift == Shift::Uniform);
        kani::cover!(anchor == Shift::PartialRefresh && shift == Shift::PartialRefresh);
        let shifted = writer == Some(true) || admission == Some(true);
        let fixed = writer == Some(false) || admission == Some(false);
        assert_eq!(anchor == Shift::Exact, !shifted);
        assert_eq!(anchor == Shift::Uniform, shifted && !fixed);
        assert_eq!(anchor == Shift::PartialRefresh, shifted && fixed);
        let first = input.gates[0];
        if lane == Shift::Uniform {
            assert!(input.shift_permitted && input.parent_matches);
            assert!(input.binding_matches && input.anchors_match);
            assert!(first.device >= 0 && first.live_device >= 0);
            assert_ne!(first.device, first.live_device);
        }
        for gate in input.gates {
            if lane != Shift::Unsupported {
                assert!(input.state_valid && gate.inode_matches);
            }
            if lane == Shift::Exact {
                assert_eq!(gate.device, gate.live_device);
            }
            if lane == Shift::Uniform {
                assert_eq!(gate.device, first.device);
                assert_eq!(gate.live_device, first.live_device);
            }
        }
        if version < 4 {
            assert_eq!(shift, anchor);
        } else {
            assert_eq!(shift, combine_source_shifts(anchor, lane, version));
            assert_eq!(shift == Shift::Unsupported, lane == Shift::Unsupported);
            assert_eq!(
                shift == Shift::Exact,
                lane == Shift::Exact && anchor == lane
            );
            assert_eq!(
                shift == Shift::Uniform,
                lane == Shift::Uniform && anchor == lane
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn sc_lane_cas() {
        use LaneCasOutcome::*;
        let input = LaneCasInput {
            revision: kani::any(),
            paused: kani::any(),
            requested: kani::any(),
            token_matches: kani::any(),
            post_commit_verified: kani::any(),
        };
        let result = decide_lane_cas(input);
        let changed = input.paused != input.requested;
        kani::cover!(result.outcome == InvalidRevision);
        kani::cover!(result.outcome == Stale && !changed);
        kani::cover!(result.outcome == Noop && input.revision == i64::MAX);
        kani::cover!(result.outcome == Overflow);
        kani::cover!(result.outcome == Committed && result.revision == i64::MAX);
        kani::cover!(result.outcome == CommitUncertain && changed);
        kani::cover!(result.outcome == CommitUncertain && !changed);
        let valid = input.revision >= 0 && input.token_matches;
        let mutates = valid && changed && input.revision < i64::MAX;
        assert_eq!(
            result.outcome == Committed,
            mutates && input.post_commit_verified
        );
        assert_eq!(
            result.outcome == Noop,
            valid && !changed && input.post_commit_verified
        );
        assert_eq!(result.outcome == Overflow, valid && changed && !mutates);
        assert_eq!(
            result.outcome == Stale,
            input.revision >= 0 && !input.token_matches
        );
        assert_eq!(result.outcome == InvalidRevision, input.revision < 0);
        if result.outcome == CommitUncertain {
            assert!(valid && !input.post_commit_verified);
        }
        if mutates {
            assert_eq!(result.revision, input.revision + 1);
            assert_eq!(result.paused, input.requested);
        } else {
            assert_eq!(result.revision, input.revision);
            assert_eq!(result.paused, input.paused);
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn sc_seal_admissibility() {
        use SealAdmissibility::*;
        let seal = SealRecord {
            source: kani::any(),
            target: kani::any::<bool>().then_some(kani::any()),
            exact_keys: kani::any(),
            evidence_valid: kani::any(),
            token_matches: kani::any(),
            complete: kani::any(),
        };
        let obs = if kani::any() {
            Ok(kani::any::<bool>().then_some(seal))
        } else {
            Err(())
        };
        let result = classify_seal_admissibility(obs);
        kani::cover!(result == Absent);
        kani::cover!(result == Unreadable);
        kani::cover!(result == Invalid && seal.complete && !seal.token_matches);
        kani::cover!(matches!(result, TokenMismatch { complete: false }));
        kani::cover!(matches!(result, TokenMismatch { complete: true }));
        kani::cover!(matches!(result, Recoverable { target: 3 }));
        kani::cover!(matches!(result, Recoverable { target: 4 }));
        kani::cover!(matches!(
            result,
            Recoverable {
                target: CURRENT_JOURNAL_FORMAT
            }
        ));
        let historical = seal.target.is_none() && matches!(seal.source, 1 | 2);
        let current = matches!(seal.target, Some(4 | CURRENT_JOURNAL_FORMAT))
            && (1..=CURRENT_JOURNAL_FORMAT).contains(&seal.source);
        let valid = obs == Ok(Some(seal))
            && seal.exact_keys
            && seal.evidence_valid
            && (historical || current);
        assert_eq!(result == Absent, obs == Ok(None));
        assert_eq!(result == Unreadable, obs.is_err());
        assert_eq!(
            !result.blocks_cleanup(),
            obs == Ok(None) || (valid && seal.complete && !seal.token_matches)
        );
        assert_eq!(
            matches!(result, Recoverable { .. }),
            valid && seal.token_matches
        );
        if let Recoverable { target } = result {
            assert_eq!(target, seal.target.unwrap_or(3));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_anchors_and_source_format_determine_partial_refresh() {
        let shifted = classify_anchor_shift(None, Some(true));
        assert_eq!(shifted, Shift::Uniform);
        assert_eq!(classify_anchor_shift(None, None), Shift::Exact);
        assert_eq!(
            classify_anchor_shift(Some(false), Some(true)),
            Shift::PartialRefresh
        );
        assert_eq!(
            combine_source_shifts(Shift::Unsupported, shifted, 3),
            shifted
        );
        assert_eq!(
            combine_source_shifts(Shift::Unsupported, shifted, 4),
            Shift::Unsupported
        );
        assert_eq!(
            combine_source_shifts(Shift::Exact, shifted, 4),
            Shift::PartialRefresh
        );
    }

    #[test]
    fn all_gates_must_move_together_without_inode_replacement() {
        let gate = LaneGate {
            device: 7,
            live_device: 11,
            inode_matches: true,
        };
        let mut input = LaneShiftInput {
            gates: [gate; 3],
            state_valid: true,
            shift_permitted: true,
            parent_matches: true,
            binding_matches: true,
            anchors_match: true,
        };
        assert_eq!(classify_lane_shift(&input), Shift::Uniform);
        input.gates[2].device = 11;
        assert_eq!(classify_lane_shift(&input), Shift::Unsupported);
        input.gates = [input.gates[2]; 3];
        input.shift_permitted = false;
        assert_eq!(classify_lane_shift(&input), Shift::Exact);
        input.gates[1].inode_matches = false;
        assert_eq!(classify_lane_shift(&input), Shift::Unsupported);
    }

    #[test]
    fn stale_and_noop_precede_revision_exhaustion() {
        use LaneCasOutcome::*;
        let mut input = LaneCasInput {
            revision: i64::MAX,
            paused: true,
            requested: true,
            token_matches: false,
            post_commit_verified: true,
        };
        assert_eq!(decide_lane_cas(input).outcome, Stale);
        input.token_matches = true;
        assert_eq!(decide_lane_cas(input).outcome, Noop);
        input.requested = false;
        assert_eq!(decide_lane_cas(input).outcome, Overflow);
        input.revision -= 1;
        let committed = decide_lane_cas(input);
        assert_eq!(committed.outcome, Committed);
        assert_eq!(committed.revision, i64::MAX);
        assert!(!committed.paused);
        input.post_commit_verified = false;
        let uncertain = decide_lane_cas(input);
        assert_eq!(uncertain.outcome, CommitUncertain);
        assert_eq!(uncertain.revision, committed.revision);
    }

    #[test]
    fn only_absence_or_a_valid_completed_predecessor_clears_cleanup() {
        use SealAdmissibility::*;
        assert!(!classify_seal_admissibility(Ok(None)).blocks_cleanup());
        let unreadable = classify_seal_admissibility(Err(()));
        assert_eq!(unreadable, Unreadable);
        assert!(unreadable.blocks_cleanup());
        let mut seal = SealRecord {
            source: 2,
            target: None,
            exact_keys: true,
            evidence_valid: true,
            token_matches: true,
            complete: true,
        };
        let classify = |s| classify_seal_admissibility(Ok(Some(s)));
        assert_eq!(classify(seal), Recoverable { target: 3 });
        assert!(classify(seal).blocks_cleanup());
        seal.target = Some(3);
        assert_eq!(classify(seal), Invalid);
        seal.target = None;
        seal.source = 3;
        assert_eq!(classify(seal), Invalid);
        seal.target = Some(CURRENT_JOURNAL_FORMAT);
        seal.token_matches = false;
        assert!(!classify(seal).blocks_cleanup());
        seal.complete = false;
        assert!(classify(seal).blocks_cleanup());
        seal.complete = true;
        seal.evidence_valid = false;
        assert!(classify(seal).blocks_cleanup());
    }
}
