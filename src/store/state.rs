//! Closed, exhaustive operation state vocabulary.
//!
//! Enforces consistent terminal, pollable, preparing, and unresolved-model checks
//! across store, runtime, and health projections.
#![deny(clippy::wildcard_enum_match_arm)]
use std::fmt;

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

    /// SQL `IN (...)` list of all non-terminal operation states (`!is_terminal()`),
    /// used by `operations list --outstanding` prior to cursor pagination.
    pub(crate) const NON_TERMINAL_SQL_IN_LIST: &'static str = "'generating','loop_active','retry_model','model_unknown','generated','prepared','retry','dispatching','queued','included_pending','confirmed','unknown'";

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
        match self {
            Self::Queued | Self::Unknown | Self::IncludedPending | Self::Confirmed => true,
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
            | Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => false,
        }
    }

    /// States where an operation is actively preparing a local model artifact.
    pub(crate) const fn is_preparing(self) -> bool {
        match self {
            Self::Generating | Self::LoopActive => true,
            Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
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
            | Self::Discarded => false,
        }
    }

    /// States representing unresolved model execution uncertainty.
    pub(crate) const fn is_unresolved_model(self) -> bool {
        match self {
            Self::ModelUnknown | Self::SupersededModelUnknown => true,
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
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
            | Self::Discarded => false,
        }
    }

    /// Active in-progress or unresolved remote work for health component evaluation.
    pub(crate) const fn is_current_remote_work(self) -> bool {
        match self {
            Self::Unknown | Self::Queued | Self::IncludedPending => true,
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
            | Self::Confirmed
            | Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => false,
        }
    }

    /// Active work across preparation, sealed-candidate, or unsettled remote phases.
    pub(crate) const fn is_current_work(self) -> bool {
        match self {
            Self::Unknown
            | Self::LoopActive
            | Self::Generating
            | Self::Generated
            | Self::Prepared
            | Self::Dispatching
            | Self::Retry
            | Self::Queued
            | Self::IncludedPending => true,
            Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Confirmed
            | Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => false,
        }
    }

    /// Judge model states whose assignment relevance remains unassessed.
    pub(crate) const fn is_judge_unassessed_model(self) -> bool {
        match self {
            Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::RetryModel
            | Self::PrelaunchFailed
            | Self::Rejected => true,
            Self::Generating
            | Self::LoopActive
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
            | Self::Queued
            | Self::IncludedPending
            | Self::Confirmed
            | Self::Unknown
            | Self::Completed
            | Self::Final
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => false,
        }
    }

    /// States eligible for historical missing-job reconciliation cadence decay.
    pub(crate) const fn is_decay_candidate(self) -> bool {
        match self {
            Self::Queued | Self::Unknown => true,
            Self::Generating
            | Self::LoopActive
            | Self::RetryModel
            | Self::ModelUnknown
            | Self::SupersededModelUnknown
            | Self::AbandonedModel
            | Self::PrelaunchFailed
            | Self::LocallyRejected
            | Self::Abstained
            | Self::Generated
            | Self::Prepared
            | Self::Retry
            | Self::Dispatching
            | Self::IncludedPending
            | Self::Confirmed
            | Self::Completed
            | Self::Final
            | Self::Rejected
            | Self::Refused
            | Self::Expired
            | Self::Stale
            | Self::Discarded => false,
        }
    }
}

impl fmt::Display for OperationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical breakdown of non-terminal uncertainty populations shared identically
/// across `status`, `health`, `health --summary`, and `recover triage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct UncertaintySummary {
    /// Operations in `dispatching | queued | unknown | included_pending`.
    pub unresolved_effects: u64,
    /// Operations in `model_unknown | superseded_model_unknown`.
    pub unresolved_model_attempts: u64,
    /// Operations in `confirmed` (awaiting checkpoint finality or past window).
    pub awaiting_checkpoint_finality: u64,
    /// Exact sum of the three disjoint populations above (matches `triage.total_unresolved`).
    pub total_tracked: u64,
}

impl UncertaintySummary {
    /// Preserve the aggregate confirmed count; only the open window is still waiting.
    pub(super) fn with_checkpoint_breakdown(&self, closed: u64) -> serde_json::Value {
        let mut summary = serde_json::json!(self);
        summary["active_awaiting_checkpoint"] = self
            .awaiting_checkpoint_finality
            .saturating_sub(closed)
            .into();
        summary["settlement_window_closed"] = closed.into();
        summary
    }

    pub(crate) fn add_state(&mut self, state: OperationState, count: u64) {
        match state {
            OperationState::Dispatching
            | OperationState::Queued
            | OperationState::Unknown
            | OperationState::IncludedPending => {
                self.unresolved_effects = self.unresolved_effects.saturating_add(count);
                self.total_tracked = self.total_tracked.saturating_add(count);
            }
            OperationState::ModelUnknown | OperationState::SupersededModelUnknown => {
                self.unresolved_model_attempts =
                    self.unresolved_model_attempts.saturating_add(count);
                self.total_tracked = self.total_tracked.saturating_add(count);
            }
            OperationState::Confirmed => {
                self.awaiting_checkpoint_finality =
                    self.awaiting_checkpoint_finality.saturating_add(count);
                self.total_tracked = self.total_tracked.saturating_add(count);
            }
            OperationState::Generating
            | OperationState::LoopActive
            | OperationState::RetryModel
            | OperationState::AbandonedModel
            | OperationState::PrelaunchFailed
            | OperationState::LocallyRejected
            | OperationState::Abstained
            | OperationState::Generated
            | OperationState::Prepared
            | OperationState::Retry
            | OperationState::Completed
            | OperationState::Final
            | OperationState::Rejected
            | OperationState::Refused
            | OperationState::Expired
            | OperationState::Stale
            | OperationState::Discarded => {}
        }
    }

    pub(crate) fn from_operation_counts(counts: &[serde_json::Value]) -> Self {
        let mut out = Self::default();
        for row in counts {
            if let (Some(state), Some(count)) = (
                row["state"].as_str().and_then(OperationState::parse),
                row["count"].as_u64(),
            ) {
                out.add_state(state, count);
            }
        }
        out
    }
}

/// Inputs needed to classify one tracked uncertainty row into the canonical disjoint
/// `OperationalDisposition` buckets identically across `status`, `reads`, and `recover triage`.
pub(crate) struct TrackedRowDispositionInput<'a> {
    pub(crate) state: &'a str,
    pub(crate) bound: bool,
    pub(crate) live_dispatching: bool,
    pub(crate) admission_blocker: bool,
    pub(crate) polling_retired: bool,
    pub(crate) settlement_closed: bool,
    pub(crate) historical_unbound_unknown: bool,
    pub(crate) acknowledged: bool,
    pub(crate) historical_model_unknown: bool,
}

/// Shared timing check determining whether a `dispatching` row is an active live in-flight
/// submission rather than an overdue/abandoned dispatch.
pub(crate) fn is_live_dispatching_row(
    controller_live: bool,
    http_deadline: Option<i64>,
    updated_at: i64,
    write_timeout: i64,
    at: i64,
) -> bool {
    if !controller_live {
        return false;
    }
    http_deadline.map_or_else(
        || updated_at <= at && at.saturating_sub(updated_at) <= write_timeout.max(1),
        |deadline| at <= deadline,
    )
}

/// Mutually exclusive operational disposition across the canonical tracked uncertainty
/// population (`UncertaintySummary::total_tracked`), shared identically across `status`,
/// `health`, `health --summary`, `doctor`, `reads`, and `recover triage`.
///
/// Precedence: `in_flight -> blocker -> auto_wait -> retained_risk -> unassessed`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OperationalDisposition {
    /// Active live submissions currently in flight (`live_dispatching`).
    pub in_flight: u64,
    /// Actionable items requiring operator review or currently blocking admission
    /// (overdue dispatching, admission-blocking unresolved work, current/unacknowledged unbound, current model_unknown).
    pub blocker: u64,
    /// Non-blocking bound operations actively eligible for automatic background or checkpoint polling.
    pub auto_wait: u64,
    /// Non-blocking retained historical uncertainty (polling-retired bindings,
    /// settlement-closed confirmations, acknowledged historical unknowns, superseded/historical model_unknown).
    pub retained_risk: u64,
    /// Tracked items whose operational disposition could not be assessed from available evidence.
    pub unassessed: u64,
    /// Exact sum of the five disjoint buckets above (matches `UncertaintySummary::total_tracked`).
    pub total: u64,
}

impl serde::Serialize for OperationalDisposition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("OperationalDisposition", 7)?;
        s.serialize_field("scope", "tracked_operations")?;
        s.serialize_field("in_flight", &self.in_flight)?;
        s.serialize_field("blocker", &self.blocker)?;
        s.serialize_field("auto_wait", &self.auto_wait)?;
        s.serialize_field("retained_risk", &self.retained_risk)?;
        s.serialize_field("unassessed", &self.unassessed)?;
        s.serialize_field("total", &self.total)?;
        s.end()
    }
}

impl OperationalDisposition {
    pub(crate) fn record_tracked(&mut self, row: TrackedRowDispositionInput<'_>) {
        match row.state {
            "confirmed" => {
                if row.settlement_closed {
                    self.retained_risk = self.retained_risk.saturating_add(1);
                } else {
                    self.auto_wait = self.auto_wait.saturating_add(1);
                }
            }
            "dispatching" => {
                if row.live_dispatching {
                    self.in_flight = self.in_flight.saturating_add(1);
                } else {
                    self.blocker = self.blocker.saturating_add(1);
                }
            }
            "superseded_model_unknown" => {
                self.retained_risk = self.retained_risk.saturating_add(1);
            }
            "model_unknown" => {
                if row.historical_model_unknown {
                    self.retained_risk = self.retained_risk.saturating_add(1);
                } else {
                    self.blocker = self.blocker.saturating_add(1);
                }
            }
            "queued" | "included_pending" | "unknown" => {
                if row.admission_blocker {
                    self.blocker = self.blocker.saturating_add(1);
                } else if row.bound {
                    if row.polling_retired {
                        self.retained_risk = self.retained_risk.saturating_add(1);
                    } else {
                        self.auto_wait = self.auto_wait.saturating_add(1);
                    }
                } else if row.state == "unknown"
                    && row.historical_unbound_unknown
                    && row.acknowledged
                {
                    self.retained_risk = self.retained_risk.saturating_add(1);
                } else {
                    self.blocker = self.blocker.saturating_add(1);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn recompute_total(&mut self) {
        self.total = self
            .in_flight
            .saturating_add(self.blocker)
            .saturating_add(self.auto_wait)
            .saturating_add(self.retained_risk)
            .saturating_add(self.unassessed);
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
        }
        assert_eq!(OperationState::parse("failed"), None);
        assert_eq!(OperationState::parse(""), None);
    }
}
