//! Closed, exhaustive operation state and ontological lifecycle phase vocabulary.
//!
//! Enforces the three-stage spine (`Preparation -> SealedCandidate -> Effect`)
//! in Rust types so terminal, pollable, preparing, and unresolved-model checks
//! cannot drift across store, runtime, and health projections.
use std::fmt;

/// Ontological lifecycle phase of an operation record (verified by unit tests).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OperationPhase {
    /// Local model preparation or pre-dispatch failure/abstention (zero remote effect).
    Preparation,
    /// Validated candidate artifact sealed in the journal, ready for remote submission.
    SealedCandidate,
    /// Dispatched remote MinePOA effect (in-flight, uncertain, or settled/terminal).
    Effect,
}

/// Closed set of persisted `operations.state` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OperationState {
    // Preparation phase (local model work & pre-effect outcomes)
    Generating,
    LoopActive,
    RetryModel,
    ModelUnknown,
    SupersededModelUnknown,
    AbandonedModel,
    PrelaunchFailed,
    LocallyRejected,
    Abstained,
    // Sealed candidate phase (ready to dispatch)
    Generated,
    Prepared,
    Retry,
    // Effect phase (dispatched or settled remote work)
    Dispatching,
    Queued,
    IncludedPending,
    Confirmed,
    Unknown,
    Completed,
    Final,
    Rejected,
    Refused,
    Expired,
    Stale,
    Discarded,
}

impl OperationState {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 24] = [
        Self::Generating,
        Self::LoopActive,
        Self::RetryModel,
        Self::ModelUnknown,
        Self::SupersededModelUnknown,
        Self::AbandonedModel,
        Self::PrelaunchFailed,
        Self::LocallyRejected,
        Self::Abstained,
        Self::Generated,
        Self::Prepared,
        Self::Retry,
        Self::Dispatching,
        Self::Queued,
        Self::IncludedPending,
        Self::Confirmed,
        Self::Unknown,
        Self::Completed,
        Self::Final,
        Self::Rejected,
        Self::Refused,
        Self::Expired,
        Self::Stale,
        Self::Discarded,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Generating => "generating",
            Self::LoopActive => "loop_active",
            Self::RetryModel => "retry_model",
            Self::ModelUnknown => "model_unknown",
            Self::SupersededModelUnknown => "superseded_model_unknown",
            Self::AbandonedModel => "abandoned_model",
            Self::PrelaunchFailed => "prelaunch_failed",
            Self::LocallyRejected => "locally_rejected",
            Self::Abstained => "abstained",
            Self::Generated => "generated",
            Self::Prepared => "prepared",
            Self::Retry => "retry",
            Self::Dispatching => "dispatching",
            Self::Queued => "queued",
            Self::IncludedPending => "included_pending",
            Self::Confirmed => "confirmed",
            Self::Unknown => "unknown",
            Self::Completed => "completed",
            Self::Final => "final",
            Self::Rejected => "rejected",
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::Stale => "stale",
            Self::Discarded => "discarded",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "generating" => Some(Self::Generating),
            "loop_active" => Some(Self::LoopActive),
            "retry_model" => Some(Self::RetryModel),
            "model_unknown" => Some(Self::ModelUnknown),
            "superseded_model_unknown" => Some(Self::SupersededModelUnknown),
            "abandoned_model" => Some(Self::AbandonedModel),
            "prelaunch_failed" => Some(Self::PrelaunchFailed),
            "locally_rejected" => Some(Self::LocallyRejected),
            "abstained" => Some(Self::Abstained),
            "generated" => Some(Self::Generated),
            "prepared" => Some(Self::Prepared),
            "retry" => Some(Self::Retry),
            "dispatching" => Some(Self::Dispatching),
            "queued" => Some(Self::Queued),
            "included_pending" => Some(Self::IncludedPending),
            "confirmed" => Some(Self::Confirmed),
            "unknown" => Some(Self::Unknown),
            "completed" => Some(Self::Completed),
            "final" => Some(Self::Final),
            "rejected" => Some(Self::Rejected),
            "refused" => Some(Self::Refused),
            "expired" => Some(Self::Expired),
            "stale" => Some(Self::Stale),
            "discarded" => Some(Self::Discarded),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn phase(self) -> OperationPhase {
        match self {
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained => OperationPhase::Preparation,
            Self::Generated | Self::Prepared | Self::Retry => OperationPhase::SealedCandidate,
            Self::Dispatching
            | Self::Queued
            | Self::IncludedPending
            | Self::Confirmed
            | Self::Unknown
            | Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => OperationPhase::Effect,
        }
    }

    /// Terminal states that require no further local preparation, submission, or polling.
    pub(crate) const fn is_terminal(self) -> bool {
        match self {
            Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded
            | Self::Abstained
            | Self::LocallyRejected
            | Self::PrelaunchFailed
            | Self::AbandonedModel
            | Self::SupersededModelUnknown => true,
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::ModelUnknown
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
            | Self::Queued
            | Self::IncludedPending
            | Self::Confirmed
            | Self::Unknown => false,
        }
    }

    /// States eligible for bound job/receipt reconciliation polling.
    pub(crate) const fn is_pollable(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Unknown | Self::IncludedPending | Self::Confirmed
        )
    }

    /// States where an operation is actively preparing a local model artifact.
    pub(crate) const fn is_preparing(self) -> bool {
        matches!(self, Self::Generating | Self::LoopActive)
    }

    /// States representing unresolved model execution uncertainty.
    pub(crate) const fn is_unresolved_model(self) -> bool {
        matches!(self, Self::ModelUnknown | Self::SupersededModelUnknown)
    }

    /// Active in-progress or unresolved remote work for health component evaluation.
    pub(crate) const fn is_current_remote_work(self) -> bool {
        matches!(self, Self::Unknown | Self::Queued | Self::IncludedPending)
    }

    /// Active work across preparation, sealed-candidate, or unsettled remote phases.
    pub(crate) const fn is_current_work(self) -> bool {
        matches!(
            self,
            Self::Unknown
                | Self::LoopActive
                | Self::Generating
                | Self::Generated
                | Self::Prepared
                | Self::Dispatching
                | Self::Retry
                | Self::Queued
                | Self::IncludedPending
        )
    }

    /// Judge model states whose assignment relevance remains unassessed.
    pub(crate) const fn is_judge_unassessed_model(self) -> bool {
        matches!(
            self,
            Self::ModelUnknown
                | Self::SupersededModelUnknown
                | Self::AbandonedModel
                | Self::RetryModel
                | Self::PrelaunchFailed
                | Self::Rejected
        )
    }

    /// States eligible for historical missing-job reconciliation cadence decay.
    pub(crate) const fn is_decay_candidate(self) -> bool {
        matches!(self, Self::Queued | Self::Unknown)
    }
}

impl fmt::Display for OperationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn operation_state_round_trips_uniquely_and_partitions_phases() {
        let mut names = HashSet::new();
        for state in OperationState::ALL {
            let raw = state.as_str();
            assert!(names.insert(raw), "duplicate state name {raw}");
            assert_eq!(OperationState::parse(raw), Some(state));
            assert_eq!(state.to_string(), raw);
            if state.is_terminal() {
                assert!(!state.is_preparing(), "{raw} cannot be terminal+preparing");
                assert!(!state.is_pollable(), "{raw} cannot be terminal+pollable");
                assert!(
                    !state.is_current_work(),
                    "{raw} cannot be terminal+current_work"
                );
            }
            if state.is_preparing() {
                assert_eq!(state.phase(), OperationPhase::Preparation);
            }
        }
        assert_eq!(OperationState::parse("failed"), None);
        assert_eq!(OperationState::parse(""), None);
    }
}
