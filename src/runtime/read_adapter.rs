//! Adapter mapping concrete `agmi` lane, endpoint, and protocol facts onto the
//! domain-free `decision::read_demand` and `runtime::read_planner` contracts.

#![forbid(unsafe_code)]

use crate::capability::LaneId;
use crate::decision::read_demand::{Admission, ReadDemand, Tick, Urgency};
use crate::endpoints::Endpoint;
use crate::runtime::read_planner::{ClassPressureState, ClockSample};

/// Dense endpoint class ordinals (`0..=5`) aligned with `protocol::ACTIVITY_CLASS_NAMES`.
pub(crate) const CLASS_IDENTITY: u8 = 0;
pub(crate) const CLASS_CHALLENGE: u8 = 1;
pub(crate) const CLASS_INVENTORY: u8 = 2;
pub(crate) const CLASS_HYDRATION: u8 = 3;
pub(crate) const CLASS_JOB: u8 = 4;
pub(crate) const CLASS_RECEIPT: u8 = 5;

/// Fixed foreground source ordinals per group (Section 4.2(6)).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const SOURCE_IDENTITY: u8 = 0;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const SOURCE_TARGET: u8 = 1;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const SOURCE_ORDINARY: u8 = 2;

/// Map concrete lanes onto the fixed 3-way fairness group ordinals (`Answer=0, Judge=1, Mine=2`).
pub(crate) fn lane_group(lane: LaneId) -> u8 {
    match lane {
        LaneId::Answer => 0,
        LaneId::Judge => 1,
        LaneId::Mine => 2,
    }
}

/// Map a read `Endpoint` onto its dense endpoint class `0..=5` (`None` for write effects).
pub(crate) fn endpoint_class(endpoint: Endpoint) -> Option<u8> {
    match endpoint {
        Endpoint::Identity => Some(CLASS_IDENTITY),
        Endpoint::Challenge => Some(CLASS_CHALLENGE),
        Endpoint::Assignments => Some(CLASS_INVENTORY),
        Endpoint::ExplorerTx => Some(CLASS_HYDRATION),
        Endpoint::Job => Some(CLASS_JOB),
        Endpoint::Receipt => Some(CLASS_RECEIPT),
        Endpoint::Answer
        | Endpoint::Grade
        | Endpoint::Mine
        | Endpoint::Status
        | Endpoint::Networks
        | Endpoint::NetworkFacts
        | Endpoint::Epochs
        | Endpoint::AddressAssignments
        | Endpoint::ExplorerAddress
        | Endpoint::Established
        | Endpoint::JoinPow
        | Endpoint::Register => None,
    }
}

/// Adapter-owned compatible resource key used to certify multi-consumer read joining
/// (Section 4.2(3)). Equality requires identical authority, account, credential, origin
/// policy generation, endpoint/resource/page semantics, timeout class, causal barrier,
/// and restriction scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompatibleResourceKey {
    pub authority_instance: String,
    pub authority_epoch: u64,
    pub account_generation: i64,
    pub credential_instance: u64,
    pub credential_reference: String,
    pub origin_policy_revision: String,
    pub origin_delivery_generation: u64,
    pub read_semantics: ReadSemantics,
    pub endpoint: Endpoint,
    pub resource: Option<String>,
    pub page: Option<(u64, u64)>,
    pub timeout_seconds: u64,
    pub causal_barrier_epoch: Option<u64>,
    pub restriction_scope: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadSemantics {
    OrdinaryChallenge,
    #[cfg_attr(not(test), allow(dead_code))]
    TargetedChallenge,
    #[cfg_attr(not(test), allow(dead_code))]
    Identity,
    #[cfg_attr(not(test), allow(dead_code))]
    Inventory,
    #[cfg_attr(not(test), allow(dead_code))]
    Hydration,
    #[cfg_attr(not(test), allow(dead_code))]
    Recovery,
}

/// Build a `ReadDemand` for an ordinary or targeted discovery/hydration read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_discovery_demand(
    sample: &ClockSample,
    lane: LaneId,
    endpoint: Endpoint,
    floor_unix_s: i64,
    service_unix_s: i64,
    targeted: bool,
    valid_before_unix_s: Option<i64>,
    read_budget_s: u64,
) -> ReadDemand {
    let floor = sample.unix_s_to_tick(floor_unix_s);
    let service_at = sample.unix_s_to_tick(service_unix_s);
    let due = floor.max(service_at);
    let valid_before = valid_before_unix_s.map(|cutoff| sample.unix_s_to_tick(cutoff));
    let latest_start = if targeted {
        valid_before
            .map(|cutoff| cutoff.saturating_sub(read_budget_s.saturating_mul(1_000)))
            .unwrap_or(due)
    } else {
        due
    };
    ReadDemand {
        floor,
        service_at,
        latest_start,
        valid_before,
        urgency: if targeted {
            Urgency::Targeted
        } else {
            Urgency::Discovery
        },
        group: lane_group(lane),
        class: endpoint_class(endpoint).unwrap_or(u8::MAX),
    }
}

/// Build a `ReadDemand` for a reconciliation recovery read (Job or Receipt).
pub(crate) fn build_recovery_demand(
    sample: &ClockSample,
    lane: LaneId,
    endpoint: Endpoint,
    floor_unix_s: i64,
    service_unix_s: i64,
    blocking_current: bool,
) -> ReadDemand {
    let floor = sample.unix_s_to_tick(floor_unix_s);
    let service_at = sample.unix_s_to_tick(service_unix_s);
    let due = floor.max(service_at);
    ReadDemand {
        floor,
        service_at,
        latest_start: due,
        valid_before: None,
        urgency: if blocking_current {
            Urgency::Blocking
        } else {
            Urgency::Background
        },
        group: lane_group(lane),
        class: endpoint_class(endpoint).unwrap_or(u8::MAX),
    }
}

/// Build a `ReadDemand` for an authority identity read.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn build_identity_demand(
    sample: &ClockSample,
    lane: LaneId,
    floor_unix_s: i64,
    gates_ready_work: bool,
) -> ReadDemand {
    let floor = sample.unix_s_to_tick(floor_unix_s);
    ReadDemand {
        floor,
        service_at: floor,
        latest_start: floor,
        valid_before: None,
        urgency: if gates_ready_work {
            Urgency::Blocking
        } else {
            Urgency::Discovery
        },
        group: lane_group(lane),
        class: CLASS_IDENTITY,
    }
}

/// Build an `Admission` snapshot for `admit_read`.
pub(crate) fn build_admission(
    sample: &ClockSample,
    current: bool,
    joinable: bool,
    slot_free: bool,
    pressure: ClassPressureState,
    reconsider_hint: Option<Tick>,
) -> Admission {
    Admission {
        current,
        joinable,
        slot_free,
        pressure_until: pressure.pressure_until,
        probe_required: pressure.probe_required,
        probe_free: pressure.probe_free,
        reconsider_at: sample.reconsider_at(reconsider_hint),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::read_planner::PlannerClock;

    #[test]
    fn compatible_resource_key_rejects_mismatched_dimensions() {
        let base = CompatibleResourceKey {
            authority_instance: "inst-1".into(),
            authority_epoch: 1,
            account_generation: 2,
            credential_instance: 3,
            credential_reference: "key-a".into(),
            origin_policy_revision: "rev-1".into(),
            origin_delivery_generation: 4,
            read_semantics: ReadSemantics::OrdinaryChallenge,
            endpoint: Endpoint::Challenge,
            resource: None,
            page: None,
            timeout_seconds: 15,
            causal_barrier_epoch: Some(100),
            restriction_scope: "challenge",
        };
        assert_eq!(base, base.clone());

        let mut diff_cred = base.clone();
        diff_cred.credential_instance = 99;
        assert_ne!(base, diff_cred);

        let mut diff_timeout = base.clone();
        diff_timeout.timeout_seconds = 30;
        assert_ne!(base, diff_timeout);

        let mut diff_barrier = base.clone();
        diff_barrier.causal_barrier_epoch = Some(101);
        assert_ne!(base, diff_barrier);

        let mut diff_origin = base.clone();
        diff_origin.origin_delivery_generation = 5;
        assert_ne!(base, diff_origin);
    }

    #[test]
    fn lane_group_and_endpoint_class_mappings_match_spec() {
        assert_eq!(lane_group(LaneId::Answer), 0);
        assert_eq!(lane_group(LaneId::Judge), 1);
        assert_eq!(lane_group(LaneId::Mine), 2);
        assert_eq!(endpoint_class(Endpoint::Identity), Some(0));
        assert_eq!(endpoint_class(Endpoint::Challenge), Some(1));
        assert_eq!(endpoint_class(Endpoint::Assignments), Some(2));
        assert_eq!(endpoint_class(Endpoint::ExplorerTx), Some(3));
        assert_eq!(endpoint_class(Endpoint::Job), Some(4));
        assert_eq!(endpoint_class(Endpoint::Receipt), Some(5));
        assert_eq!(endpoint_class(Endpoint::Answer), None);
        assert_eq!(endpoint_class(Endpoint::Grade), None);
        assert_eq!(endpoint_class(Endpoint::Mine), None);

        let mut clock = PlannerClock::new();
        let sample = clock.sample_raw(5_000, 1_700_000_000_000);
        let d = build_discovery_demand(
            &sample,
            LaneId::Answer,
            Endpoint::Challenge,
            1_700_000_000,
            1_700_000_000,
            true,
            Some(1_700_000_020),
            15,
        );
        assert_eq!(d.valid_before, Some(25_000));
        assert_eq!(d.latest_start, 10_000);
        assert_eq!(d.urgency, Urgency::Targeted);
    }

    #[test]
    fn adapter_helpers_cover_identity_and_read_semantics_variants() {
        assert_eq!([SOURCE_IDENTITY, SOURCE_TARGET, SOURCE_ORDINARY], [0, 1, 2]);
        let variants = [
            ReadSemantics::OrdinaryChallenge,
            ReadSemantics::TargetedChallenge,
            ReadSemantics::Identity,
            ReadSemantics::Inventory,
            ReadSemantics::Hydration,
            ReadSemantics::Recovery,
        ];
        assert_eq!(variants.len(), 6);
        let mut clock = PlannerClock::new();
        let sample = clock.sample_raw(10_000, 1_700_000_000_000);
        let id_demand = build_identity_demand(&sample, LaneId::Answer, 1_700_000_000, true);
        assert_eq!(id_demand.class, CLASS_IDENTITY);
        assert_eq!(id_demand.urgency, Urgency::Blocking);
    }

    #[test]
    fn opaque_compatible_resource_key_rejects_any_boundary_mismatch() {
        let base = CompatibleResourceKey {
            authority_instance: "inst-a".to_owned(),
            authority_epoch: 10,
            account_generation: 3,
            credential_instance: 7,
            credential_reference: "cred-1".to_owned(),
            origin_policy_revision: "rev-1".to_owned(),
            origin_delivery_generation: 2,
            read_semantics: ReadSemantics::OrdinaryChallenge,
            endpoint: Endpoint::Challenge,
            resource: None,
            page: None,
            timeout_seconds: 15,
            causal_barrier_epoch: Some(200),
            restriction_scope: "scope-a",
        };
        assert_eq!(base, base.clone());
        let mut diff_epoch = base.clone();
        diff_epoch.authority_epoch = 11;
        assert_ne!(base, diff_epoch);
        let mut diff_cred = base.clone();
        diff_cred.credential_instance = 8;
        assert_ne!(base, diff_cred);
        let mut diff_timeout = base.clone();
        diff_timeout.timeout_seconds = 30;
        assert_ne!(base, diff_timeout);
        let mut diff_barrier = base.clone();
        diff_barrier.causal_barrier_epoch = Some(201);
        assert_ne!(base, diff_barrier);
        let mut diff_scope = base.clone();
        diff_scope.restriction_scope = "scope-b";
        assert_ne!(base, diff_scope);
    }
}
