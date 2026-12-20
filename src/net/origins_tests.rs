use super::*;
use reqwest::Url;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn url(value: &str) -> Url {
    Url::parse(value).unwrap()
}

#[test]
fn origin_plan_enforces_bounds_distinctness_and_scheme_safety() {
    let primary = url("https://minepoa.com");
    let mirror = url("https://minepoa.org");
    let plan = OriginPlan::validated(
        primary.clone(),
        vec![mirror.clone()],
        None,
        5,
        15,
        300,
        true,
    )
    .unwrap();
    assert_eq!(plan.origins().len(), 2);
    assert_eq!(plan.max_attempts(), 3);
    assert!(plan.has_fallbacks());

    // Duplicate default-port / slash spellings rejected.
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![url("https://minepoa.com:443/")],
            None,
            5,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone(), url("https://minepoa.org:443")],
            None,
            5,
            15,
            300,
            true
        )
        .is_err()
    );

    // HTTPS cannot downgrade to HTTP loopback.
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![url("http://127.0.0.1:8080")],
            None,
            5,
            15,
            300,
            true
        )
        .is_err()
    );

    // Loopback HTTP fixtures accept loopback HTTP fallbacks only.
    let loop_plan = OriginPlan::validated(
        url("http://127.0.0.1:8080"),
        vec![url("http://127.0.0.1:8081")],
        Some(2),
        2,
        5,
        10,
        true,
    )
    .unwrap();
    assert_eq!(loop_plan.max_attempts(), 2);
    assert!(
        OriginPlan::validated(
            url("http://127.0.0.1:8080"),
            vec![url("https://minepoa.org")],
            None,
            5,
            15,
            300,
            true
        )
        .is_err()
    );

    // Max fallback count (3), max_attempts bounds (N..=min(N+1,5)), timeout bounds.
    let four = OriginPlan::validated(
        primary.clone(),
        vec![
            mirror.clone(),
            url("https://alt2.example"),
            url("https://alt3.example"),
        ],
        None,
        5,
        15,
        300,
        true,
    )
    .unwrap();
    assert_eq!(four.max_attempts(), 5);
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![
                mirror.clone(),
                url("https://alt2.example"),
                url("https://alt3.example"),
                url("https://alt4.example"),
            ],
            None,
            5,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone()],
            Some(1),
            5,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone()],
            Some(4),
            5,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone()],
            None,
            0,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone()],
            None,
            16,
            15,
            300,
            true
        )
        .is_err()
    );
    assert!(
        OriginPlan::validated(primary.clone(), vec![mirror.clone()], None, 5, 0, 300, true)
            .is_err()
    );
    assert!(
        OriginPlan::validated(
            primary.clone(),
            vec![mirror.clone()],
            None,
            5,
            61,
            300,
            true
        )
        .is_err()
    );
    assert!(OriginPlan::validated(primary, vec![mirror], None, 5, 15, 3601, true).is_err());

    // Official report intersection drops non-official mirrors.
    let intersected = four.intersect_official_reports().unwrap();
    assert_eq!(intersected.origins().len(), 2);
    assert_eq!(
        intersected.origins()[1].origin().ascii_serialization(),
        "https://minepoa.org"
    );
}

#[test]
fn attempt_plan_reserves_budget_for_distinct_origins_and_splits_header_deadlines() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan3 = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        Some(3),
        5,
        15,
        300,
        true,
    )
    .unwrap();
    let router3 = OriginRouter::new(plan3, Arc::clone(&fence));
    let mut attempts = router3.begin(true);
    assert_eq!(attempts.take_next_origin(), Some(0));
    // Budget 3 -> 1 used, 1 unvisited distinct -> 1 stale retry allowed, leaving 1 for mirror.
    assert_eq!(
        attempts.read_header_budget(Duration::from_secs(120), Duration::from_secs(15)),
        Duration::from_secs(15)
    );
    assert_eq!(
        attempts.read_header_budget(Duration::from_secs(5), Duration::from_secs(15)),
        Duration::from_millis(2500)
    );
    assert!(attempts.try_claim_stale_socket_retry());
    assert!(!attempts.try_claim_stale_socket_retry());
    assert_eq!(attempts.take_next_origin(), Some(1));
    // Final origin gets the full remaining deadline.
    assert_eq!(
        attempts.read_header_budget(Duration::from_secs(40), Duration::from_secs(15)),
        Duration::from_secs(40)
    );
    assert_eq!(attempts.take_next_origin(), None);

    // With max_attempts = N (2), stale retry is denied so mirror is never starved.
    let plan2 = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        Some(2),
        5,
        15,
        300,
        true,
    )
    .unwrap();
    let router2 = OriginRouter::new(plan2, fence);
    let mut attempts2 = router2.begin(true);
    assert_eq!(attempts2.take_next_origin(), Some(0));
    assert!(!attempts2.try_claim_stale_socket_retry());
    assert_eq!(attempts2.take_next_origin(), Some(1));
    assert_eq!(attempts2.take_next_origin(), None);
}

#[test]
fn router_stickiness_single_flight_probe_drop_guard_and_reconfigure() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan.clone(), Arc::clone(&fence));
    let t0 = Instant::now();

    // Initial failover activates sticky mirror without resetting TTL on ordinary mirror success.
    let mut a1 = router.begin_at(t0, true);
    assert_eq!(a1.take_next_origin(), Some(0));
    assert_eq!(a1.take_next_origin(), Some(1));
    router.record_success_at(
        t0,
        1000,
        &mut a1,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    let snap = router.delivery_snapshot();
    assert_eq!(snap.preferred_index, 1);
    assert_eq!(snap.failover_count, 1);
    assert_eq!(snap.preference_until, Some(1060));

    // Ordinary read at t0+30s uses mirror and does NOT extend preference_until.
    let mut a2 = router.begin_at(t0 + Duration::from_secs(30), true);
    assert!(!a2.is_primary_probe());
    assert_eq!(a2.take_next_origin(), Some(1));
    router.record_success_at(t0 + Duration::from_secs(30), 1030, &mut a2, 1, false, None);
    assert_eq!(router.delivery_snapshot().preference_until, Some(1060));

    // After TTL expiry (t0+61s): mutations never probe; first eligible read claims single-flight probe;
    // concurrent read stays on mirror.
    let t_exp = t0 + Duration::from_secs(61);
    let mut effect_plan = router.begin_at(t_exp, false);
    assert!(!effect_plan.is_primary_probe());
    assert_eq!(effect_plan.take_next_origin(), Some(1));

    let mut probe = router.begin_at(t_exp, true);
    assert!(probe.is_primary_probe());
    assert_eq!(probe.take_next_origin(), Some(0));

    let mut concurrent = router.begin_at(t_exp, true);
    assert!(!concurrent.is_primary_probe());
    assert_eq!(concurrent.take_next_origin(), Some(1));

    // Dropping cancelled probe releases single-flight claim immediately.
    drop(probe);
    let mut probe2 = router.begin_at(t_exp, true);
    assert!(probe2.is_primary_probe());
    assert_eq!(probe2.take_next_origin(), Some(0));
    // Probe fails -> renews mirror preference.
    router.record_probe_outage_at(t_exp, 1061, &mut probe2, OriginFailure::Connect);
    assert_eq!(router.delivery_snapshot().preferred_index, 1);
    assert_eq!(router.delivery_snapshot().preference_until, Some(1121));

    // Stale generation update from `a2` is ignored.
    router.record_success_at(t_exp, 1062, &mut a2, 0, true, None);
    assert_eq!(router.delivery_snapshot().preferred_index, 1);

    // After renewed expiry, probe succeeds on primary -> failback to index 0.
    let t_exp2 = t_exp + Duration::from_secs(61);
    let mut probe3 = router.begin_at(t_exp2, true);
    assert!(probe3.is_primary_probe());
    assert_eq!(probe3.take_next_origin(), Some(0));
    router.record_success_at(t_exp2, 1122, &mut probe3, 0, false, None);
    assert_eq!(router.delivery_snapshot().preferred_index, 0);
    assert_eq!(router.delivery_snapshot().preference_until, None);

    // Reconfigure preserves fence always; membership change resets preference.
    let mut a3 = router.begin_at(t_exp2, true);
    router.record_success_at(t_exp2, 1123, &mut a3, 1, true, Some(OriginFailure::Connect));
    let same_member = router.reconfigure(plan, false);
    assert_eq!(same_member.delivery_snapshot().preferred_index, 1);
    let diff_plan = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://alt2.example"), url("https://minepoa.org")],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let changed = same_member.reconfigure(diff_plan, false);
    assert_eq!(changed.delivery_snapshot().preferred_index, 0);
    assert!(Arc::ptr_eq(changed.fence(), &fence));
}

#[test]
fn retry_admission_fence_vetoes_inflight_and_pending_secondary_attempts() {
    let fence = RetryAdmissionFence::new();
    let token_before = fence.capture_token();
    assert!(fence.secondary_attempt_allowed(token_before));

    fence.note_restriction_received();
    assert!(!fence.secondary_attempt_allowed(token_before));
    let token_during_pending = fence.capture_token();
    assert!(!fence.secondary_attempt_allowed(token_during_pending));

    fence.acknowledge_restriction_drained();
    // Stale token captured before restriction remains permanently vetoed.
    assert!(!fence.secondary_attempt_allowed(token_before));
    // F3: Token captured while a restriction was pending stays permanently ineligible after drain.
    assert!(!fence.secondary_attempt_allowed(token_during_pending));
    // Fresh token after drain is allowed again.
    let token_after = fence.capture_token();
    assert!(fence.secondary_attempt_allowed(token_after));

    // F1: Authority revocation immediately invalidates outstanding tokens without pending count.
    fence.revoke_authority();
    assert!(!fence.secondary_attempt_allowed(token_after));
    let token_post_revoke = fence.capture_token();
    assert!(fence.secondary_attempt_allowed(token_post_revoke));
}

#[test]
fn router_reconfigure_revokes_authority_and_invalidates_stale_ttl_updates() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan_300 = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        None,
        5,
        15,
        300,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan_300, Arc::clone(&fence));
    let t0 = Instant::now();

    // Start a request under sticky_seconds=300, then reload same membership with sticky_seconds=10.
    let mut inflight_old = router.begin_at(t0, true);
    let plan_10 = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        None,
        5,
        15,
        10,
        true,
    )
    .unwrap();
    let reloaded = router.reconfigure(plan_10, false);
    // F9: Obsolete plan from old router (begun before reload) must NOT apply old 300s TTL.
    router.record_success_at(
        t0,
        2000,
        &mut inflight_old,
        1,
        true,
        Some(OriginFailure::Connect),
    );
    assert_eq!(reloaded.delivery_snapshot().preferred_index, 0);
    assert_eq!(reloaded.delivery_snapshot().preference_until, None);

    // F9 (queued before first poll): an old-policy router calling `begin_at` AFTER reload
    // to sticky_seconds=0 must ALSO be isolated from re-installing its obsolete 300s preference.
    let plan_zero = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        None,
        5,
        15,
        0,
        true,
    )
    .unwrap();
    let reloaded_zero = reloaded.reconfigure(plan_zero, false);
    let mut queued_old = router.begin_at(t0, true);
    assert_eq!(queued_old.take_next_origin(), Some(0));
    assert_eq!(queued_old.take_next_origin(), Some(1));
    router.record_success_at(
        t0,
        2001,
        &mut queued_old,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    assert_eq!(reloaded_zero.delivery_snapshot().preferred_index, 0);
    assert_eq!(reloaded_zero.delivery_snapshot().preference_until, None);

    // F1: Downgrading to primary-only revokes outstanding fence tokens immediately.
    let token = reloaded_zero.fence().capture_token();
    assert!(reloaded_zero.fence().secondary_attempt_allowed(token));
    let primary_only = OriginPlan::primary_only(url("https://minepoa.com"));
    let _downgraded = reloaded_zero.reconfigure(primary_only, true);
    assert!(!reloaded_zero.fence().secondary_attempt_allowed(token));
}

#[test]
fn router_sticky_disabled_never_claims_nonzero_preferred_index() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        None,
        5,
        15,
        0,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, fence);
    let t0 = Instant::now();
    let mut attempt = router.begin_at(t0, true);
    assert_eq!(attempt.take_next_origin(), Some(0));
    assert_eq!(attempt.take_next_origin(), Some(1));
    router.record_success_at(
        t0,
        3000,
        &mut attempt,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    let snap = router.delivery_snapshot();
    assert_eq!(snap.preferred_index, 0);
    assert_eq!(snap.preference_until, None);
    assert_eq!(snap.failover_count, 1);
    assert_eq!(snap.last_failover_at, Some(3000));
    assert_eq!(snap.last_switch_at, Some(3000));
    let mut next = router.begin_at(t0 + Duration::from_secs(1), true);
    assert_eq!(next.take_next_origin(), Some(0));
}

#[test]
fn c1_fallback_accounting_invariants_and_generation_churn_control() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let t0 = Instant::now();

    // Primary-only router keeps origins empty, counters at zero, and generation steady.
    let primary_only = OriginRouter::new(
        OriginPlan::primary_only(url("https://minepoa.com")),
        Arc::clone(&fence),
    );
    let mut p_attempt = primary_only.begin_at(t0, true);
    assert_eq!(p_attempt.take_next_origin(), Some(0));
    primary_only.record_origin_failure_at(
        900,
        0,
        OriginFailure::Connect,
        OriginEndpointClass::Read,
    );
    primary_only.record_success_at(t0, 901, &mut p_attempt, 0, false, None);
    let p_snap = primary_only.delivery_snapshot();
    assert!(!p_snap.enabled);
    assert_eq!(p_snap.logical_requests_attempting_fallback, 0);
    assert_eq!(p_snap.usable_fallback_completions, 0);
    assert!(p_snap.origins.is_empty());
    assert_eq!(primary_only.delivery_generation(), 0);

    // Fallback-enabled router starts untouched with empty origins and generation 0.
    let plan = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        Some(3),
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, Arc::clone(&fence));
    let initial = router.delivery_snapshot();
    assert!(initial.enabled);
    assert!(initial.origins.is_empty());
    assert_eq!(initial.logical_requests_attempting_fallback, 0);
    assert_eq!(initial.usable_fallback_completions, 0);
    assert_eq!(initial.last_failover_at, None);
    assert_eq!(router.delivery_generation(), 0);

    // Healthy primary reads (including same-origin stale-socket retry) do NOT bump generation
    // or count as fallback attempts.
    for (offset, wall) in [(1, 910), (2, 920)] {
        let mut healthy = router.begin_at(t0 + Duration::from_secs(offset), true);
        assert_eq!(healthy.take_next_origin(), Some(0));
        if offset == 2 {
            assert!(healthy.try_claim_stale_socket_retry());
        }
        assert!(!healthy.attempted_fallback());
        router.record_success_at(
            t0 + Duration::from_secs(offset),
            wall,
            &mut healthy,
            0,
            false,
            None,
        );
    }
    assert_eq!(router.delivery_generation(), 0);
    let after_healthy = router.delivery_snapshot();
    assert_eq!(after_healthy.logical_requests_attempting_fallback, 0);
    assert_eq!(after_healthy.usable_fallback_completions, 0);
    assert_eq!(after_healthy.origins.len(), 2);
    assert_eq!(after_healthy.origins[0].usable_completions, 2);
    assert_eq!(after_healthy.origins[1].usable_completions, 0);

    // Primary fail -> fallback usable success increments both (1/1).
    let mut failover = router.begin_at(t0 + Duration::from_secs(10), true);
    assert_eq!(failover.take_next_origin(), Some(0));
    router.record_origin_failure_at(
        1000,
        0,
        OriginFailure::EdgeUnavailable,
        OriginEndpointClass::Read,
    );
    assert_eq!(failover.take_next_origin(), Some(1));
    assert!(failover.attempted_fallback());
    router.record_success_at(
        t0 + Duration::from_secs(10),
        1000,
        &mut failover,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    // Repeated completion calls on the same AttemptPlan must NEVER double-count.
    router.record_success_at(
        t0 + Duration::from_secs(10),
        1000,
        &mut failover,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    router.record_unusable_completion_at(t0 + Duration::from_secs(10), 1000, &mut failover, None);
    let after_failover = router.delivery_snapshot();
    assert_eq!(after_failover.preferred_index, 1);
    assert_eq!(after_failover.logical_requests_attempting_fallback, 1);
    assert_eq!(after_failover.usable_fallback_completions, 1);
    assert!(
        after_failover.usable_fallback_completions
            <= after_failover.logical_requests_attempting_fallback
    );
    let gen_after_failover = router.delivery_generation();
    assert!(gen_after_failover > 0);

    // Sticky-mirror single-attempt success (visited_origins == 1) does NOT increment
    // logical_requests_attempting_fallback or churn observation_generation.
    let mut sticky_read = router.begin_at(t0 + Duration::from_secs(20), true);
    assert_eq!(sticky_read.take_next_origin(), Some(1));
    assert!(!sticky_read.attempted_fallback());
    router.record_success_at(
        t0 + Duration::from_secs(20),
        1010,
        &mut sticky_read,
        1,
        false,
        None,
    );
    let after_sticky = router.delivery_snapshot();
    assert_eq!(after_sticky.logical_requests_attempting_fallback, 1);
    assert_eq!(after_sticky.usable_fallback_completions, 1);
    assert_eq!(after_sticky.origins[1].usable_completions, 2);
    assert_eq!(router.delivery_generation(), gen_after_failover);

    // Primary fail -> fallback fail increments denominator ONLY (0/1 on a fresh router).
    let no_sticky_plan = OriginPlan::validated(
        url("https://minepoa.com"),
        vec![url("https://minepoa.org")],
        Some(2),
        5,
        15,
        0,
        true,
    )
    .unwrap();
    let router_fail = OriginRouter::new(no_sticky_plan, fence);
    let mut both_fail = router_fail.begin_at(t0, true);
    assert_eq!(both_fail.take_next_origin(), Some(0));
    router_fail.record_origin_failure_at(
        2000,
        0,
        OriginFailure::Connect,
        OriginEndpointClass::Read,
    );
    assert_eq!(both_fail.take_next_origin(), Some(1));
    router_fail.record_origin_failure_at(
        2001,
        1,
        OriginFailure::HeaderTimeout,
        OriginEndpointClass::Read,
    );
    router_fail.record_unusable_completion_at(t0, 2001, &mut both_fail, None);
    // Repeated unusable call must not double-count.
    router_fail.record_unusable_completion_at(t0, 2001, &mut both_fail, None);
    let fail_snap = router_fail.delivery_snapshot();
    assert_eq!(fail_snap.logical_requests_attempting_fallback, 1);
    assert_eq!(fail_snap.usable_fallback_completions, 0);
    assert!(
        fail_snap.usable_fallback_completions <= fail_snap.logical_requests_attempting_fallback
    );
    assert_eq!(
        fail_snap.origins[0].last_failure_reason.as_deref(),
        Some("connect")
    );
    assert_eq!(
        fail_snap.origins[1].last_failure_reason.as_deref(),
        Some("header_timeout")
    );
    let gen_after_both_fail = router_fail.delivery_generation();
    assert!(gen_after_both_fail > 0);

    // Primary recovery bumps observation_generation once; subsequent healthy read does not churn.
    let mut recover = router_fail.begin_at(t0 + Duration::from_secs(5), true);
    assert_eq!(recover.take_next_origin(), Some(0));
    router_fail.record_success_at(
        t0 + Duration::from_secs(5),
        2005,
        &mut recover,
        0,
        false,
        None,
    );
    let gen_after_recover = router_fail.delivery_generation();
    assert!(gen_after_recover > gen_after_both_fail);

    let mut steady = router_fail.begin_at(t0 + Duration::from_secs(6), true);
    assert_eq!(steady.take_next_origin(), Some(0));
    router_fail.record_success_at(
        t0 + Duration::from_secs(6),
        2006,
        &mut steady,
        0,
        false,
        None,
    );
    assert_eq!(router_fail.delivery_generation(), gen_after_recover);
}

#[test]
fn c2_last_failover_at_survives_failback_and_origins_stay_bounded_and_url_free() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![
            url("https://mirror-one.example"),
            url("https://mirror-two.example"),
        ],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan.clone(), fence);
    let t0 = Instant::now();

    // Failover 0 -> 1 at t=1000.
    let mut a1 = router.begin_at(t0, true);
    assert_eq!(a1.take_next_origin(), Some(0));
    router.record_origin_failure_at(
        1000,
        0,
        OriginFailure::EdgeUnavailable,
        OriginEndpointClass::Read,
    );
    assert_eq!(a1.take_next_origin(), Some(1));
    router.record_success_at(
        t0,
        1000,
        &mut a1,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    let snap1 = router.delivery_snapshot();
    assert_eq!(snap1.preferred_index, 1);
    assert_eq!(snap1.failover_count, 1);
    assert_eq!(snap1.last_switch_at, Some(1000));
    assert_eq!(snap1.last_failover_at, Some(1000));

    // Sticky mirror read at t=1030 preserves both timestamps.
    let mut a2 = router.begin_at(t0 + Duration::from_secs(30), true);
    assert_eq!(a2.take_next_origin(), Some(1));
    router.record_success_at(t0 + Duration::from_secs(30), 1030, &mut a2, 1, false, None);
    assert_eq!(router.delivery_snapshot().last_failover_at, Some(1000));

    // Expired probe fails on primary at t=1061 -> renews mirror preference without altering last_failover_at.
    let t_exp = t0 + Duration::from_secs(61);
    let mut probe_fail = router.begin_at(t_exp, true);
    assert!(probe_fail.is_primary_probe());
    assert_eq!(probe_fail.take_next_origin(), Some(0));
    router.record_origin_failure_at(1061, 0, OriginFailure::Connect, OriginEndpointClass::Read);
    router.record_probe_outage_at(t_exp, 1061, &mut probe_fail, OriginFailure::Connect);
    let snap_renew = router.delivery_snapshot();
    assert_eq!(snap_renew.preferred_index, 1);
    assert_eq!(snap_renew.failover_count, 1);
    assert_eq!(snap_renew.last_failover_at, Some(1000));

    // Renewed expiry probe succeeds on primary at t=1122 -> failback updates last_switch_at
    // while last_failover_at retains the original failover timestamp!
    let t_exp2 = t_exp + Duration::from_secs(61);
    let mut probe_ok = router.begin_at(t_exp2, true);
    assert!(probe_ok.is_primary_probe());
    assert_eq!(probe_ok.take_next_origin(), Some(0));
    router.record_success_at(t_exp2, 1122, &mut probe_ok, 0, false, None);
    let snap_back = router.delivery_snapshot();
    assert_eq!(snap_back.preferred_index, 0);
    assert_eq!(snap_back.preference_until, None);
    assert_eq!(snap_back.last_switch_reason, None);
    assert_eq!(snap_back.last_switch_at, Some(1122));
    assert_eq!(snap_back.last_failover_at, Some(1000));
    assert_eq!(snap_back.failover_count, 1);

    // Bounded origins table, exact roles/fields, zero URLs, lossless JSON round-trip.
    assert_eq!(snap_back.origins.len(), plan.origins().len());
    assert!(snap_back.origins.len() <= MAX_CANDIDATE_ORIGINS);
    assert_eq!(snap_back.origins[0].index, 0);
    assert_eq!(snap_back.origins[0].role, OriginRole::Primary);
    assert_eq!(snap_back.origins[0].last_success_at, Some(1122));
    assert_eq!(snap_back.origins[0].last_failure_at, Some(1061));
    assert_eq!(
        snap_back.origins[0].last_failure_reason.as_deref(),
        Some("connect")
    );
    assert_eq!(
        snap_back.origins[0].last_endpoint_class,
        Some(OriginEndpointClass::Read)
    );
    assert_eq!(snap_back.origins[0].usable_completions, 1);
    assert_eq!(snap_back.origins[1].index, 1);
    assert_eq!(snap_back.origins[1].role, OriginRole::Fallback);
    assert_eq!(snap_back.origins[1].last_success_at, Some(1030));
    assert_eq!(snap_back.origins[1].last_failure_at, None);
    assert_eq!(snap_back.origins[1].usable_completions, 2);
    assert_eq!(snap_back.origins[2].index, 2);
    assert_eq!(snap_back.origins[2].role, OriginRole::Fallback);
    assert_eq!(snap_back.origins[2].usable_completions, 0);

    let json_text = serde_json::to_string(&snap_back).unwrap();
    for forbidden in [
        "primary.example",
        "mirror-one.example",
        "mirror-two.example",
        "https://",
        "http://",
    ] {
        assert!(
            !json_text.contains(forbidden),
            "OriginDeliverySnapshot JSON leaked forbidden URL fragment: {forbidden}"
        );
    }
    let json_val = serde_json::to_value(&snap_back).unwrap();
    let round_tripped: OriginDeliverySnapshot = serde_json::from_value(json_val.clone()).unwrap();
    assert_eq!(round_tripped, snap_back);
    assert_eq!(serde_json::to_value(&round_tripped).unwrap(), json_val);
}

#[test]
fn healthy_primary_and_sticky_mirror_traffic_advance_telemetry_revision_without_bumping_delivery_generation()
 {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![url("https://mirror-one.example")],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, fence);
    let t0 = Instant::now();

    assert_eq!(router.delivery_generation(), 0);
    assert_eq!(router.telemetry_revision(), 0);

    // Repeated healthy primary-only traffic advances telemetry_revision and per-origin counters
    // without bumping delivery_generation (avoiding per-request SQLite write churn).
    let mut p1 = router.begin_at(t0, true);
    assert_eq!(p1.take_next_origin(), Some(0));
    router.record_success_at(t0, 1000, &mut p1, 0, false, None);
    let mut p2 = router.begin_at(t0 + Duration::from_secs(5), true);
    assert_eq!(p2.take_next_origin(), Some(0));
    router.record_success_at(t0 + Duration::from_secs(5), 1005, &mut p2, 0, false, None);

    assert_eq!(router.delivery_generation(), 0);
    assert_eq!(router.telemetry_revision(), 2);
    let snap = router.delivery_snapshot();
    assert_eq!(snap.origins.len(), 2);
    assert_eq!(snap.origins[0].usable_completions, 2);
    assert_eq!(snap.origins[0].last_success_at, Some(1005));

    // Failover bumps both delivery_generation (for immediate persist) and telemetry_revision.
    let mut f1 = router.begin_at(t0 + Duration::from_secs(10), true);
    assert_eq!(f1.take_next_origin(), Some(0));
    router.record_origin_failure_at(
        1010,
        0,
        OriginFailure::EdgeUnavailable,
        OriginEndpointClass::Read,
    );
    assert_eq!(f1.take_next_origin(), Some(1));
    router.record_success_at(
        t0 + Duration::from_secs(10),
        1010,
        &mut f1,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    let gen_after_failover = router.delivery_generation();
    let rev_after_failover = router.telemetry_revision();
    assert!(gen_after_failover > 0);

    // Subsequent sticky-mirror traffic advances telemetry_revision and mirror counters
    // without bumping delivery_generation.
    let mut m2 = router.begin_at(t0 + Duration::from_secs(20), true);
    assert_eq!(m2.take_next_origin(), Some(1));
    router.record_success_at(t0 + Duration::from_secs(20), 1020, &mut m2, 1, false, None);

    assert_eq!(router.delivery_generation(), gen_after_failover);
    assert_eq!(router.telemetry_revision(), rev_after_failover + 1);
    let snap2 = router.delivery_snapshot();
    assert_eq!(snap2.origins[1].usable_completions, 2);
    assert_eq!(snap2.origins[1].last_success_at, Some(1020));
}

#[test]
fn wave3_rolling_15m_1h_windows_primary_only_aging_latency_and_preference_explanations() {
    // 1. Primary-only plan records rolling 15m/1h success/failure/latency buckets and explains preference.
    let fence = Arc::new(RetryAdmissionFence::new());
    let primary_only_plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![],
        None,
        5,
        15,
        60,
        false,
    )
    .unwrap();
    let po_router = OriginRouter::new(primary_only_plan, fence);
    let t0 = Instant::now();
    let base_unix = 1_700_000_000i64;
    assert_eq!(po_router.window_telemetry_revision(), 0);
    assert!(
        !po_router
            .delivery_windows_snapshot_at(t0, base_unix)
            .has_activity()
    );

    po_router.record_window_outcome_at(base_unix, 0, WindowOutcome::Success, Some(120));
    po_router.record_window_outcome_at(base_unix + 10, 0, WindowOutcome::Success, Some(800));
    po_router.record_window_outcome_at(
        base_unix + 20,
        0,
        WindowOutcome::Failure(WindowFailureReason::EdgeUnavailable),
        Some(2500),
    );
    po_router.record_window_outcome_at(
        base_unix + 30,
        0,
        WindowOutcome::Failure(WindowFailureReason::UnusableHttp),
        Some(9000),
    );
    po_router.record_window_outcome_at(
        base_unix + 40,
        0,
        WindowOutcome::Failure(WindowFailureReason::Connect),
        Some(15_000),
    );
    assert_eq!(po_router.delivery_generation(), 0);
    assert_eq!(po_router.window_telemetry_revision(), 5);

    let snap_now = po_router.delivery_windows_snapshot_at(t0, base_unix + 40);
    assert!(snap_now.has_activity());
    assert_eq!(snap_now.configured_origins, 1);
    assert_eq!(snap_now.preference_explanation, "primary_only_configured");
    assert_eq!(snap_now.window_15m.window_seconds, SHORT_WINDOW_SECONDS);
    assert_eq!(snap_now.window_1h.window_seconds, LONG_WINDOW_SECONDS);
    let ep15 = &snap_now.window_15m.origins[0];
    assert_eq!(ep15.index, 0);
    assert_eq!(ep15.role, OriginRole::Primary);
    assert_eq!(ep15.requests, 5);
    assert_eq!(ep15.successes, 2);
    assert_eq!(ep15.failures, 3);
    assert_eq!(ep15.failures_by_reason.get("edge_unavailable"), Some(&1));
    assert_eq!(ep15.failures_by_reason.get("unusable_http"), Some(&1));
    assert_eq!(ep15.failures_by_reason.get("connect"), Some(&1));
    let hist = ep15.latency_ms_histogram.as_ref().unwrap();
    assert_eq!(
        *hist,
        OriginLatencyHistogram {
            le_250: 1,
            le_1000: 1,
            le_3000: 1,
            le_10000: 1,
            gt_10000: 1,
        }
    );

    // Advance +16 minutes: old requests age out of 15m window, remain in 1h window.
    let snap_16m = po_router.delivery_windows_snapshot_at(t0, base_unix + 16 * 60);
    assert_eq!(snap_16m.window_15m.origins[0].requests, 0);
    assert_eq!(snap_16m.window_1h.origins[0].requests, 5);

    // Advance +61 minutes: aged out of both 15m and 1h windows.
    let snap_61m = po_router.delivery_windows_snapshot_at(t0, base_unix + 61 * 60);
    assert!(!snap_61m.has_activity());
    assert_eq!(snap_61m.window_1h.origins[0].requests, 0);

    // Ring buffer wrap-around (+125 minutes): recording into a reused bucket resets old counters.
    po_router.record_window_outcome_at(base_unix + 125 * 60, 0, WindowOutcome::Success, Some(50));
    let snap_wrap = po_router.delivery_windows_snapshot_at(t0, base_unix + 125 * 60);
    assert_eq!(snap_wrap.window_15m.origins[0].requests, 1);
    assert_eq!(snap_wrap.window_15m.origins[0].successes, 1);
    assert_eq!(snap_wrap.window_1h.origins[0].requests, 1);

    // 2. Multi-origin plan exercises all 4 preference_explanation states & zero URL leaks.
    let fence2 = Arc::new(RetryAdmissionFence::new());
    let multi_plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![url("https://mirror-one.example")],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let multi = OriginRouter::new(multi_plan, fence2);
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t0, base_unix)
            .preference_explanation,
        "primary_preferred"
    );

    // Failover -> sticky_fallback_active.
    let mut a1 = multi.begin_at(t0, true);
    assert_eq!(a1.take_next_origin(), Some(0));
    multi.record_origin_failure_at(
        base_unix,
        0,
        OriginFailure::EdgeUnavailable,
        OriginEndpointClass::Read,
    );
    multi.record_window_outcome_at(
        base_unix,
        0,
        WindowOutcome::Failure(WindowFailureReason::EdgeUnavailable),
        Some(400),
    );
    assert_eq!(a1.take_next_origin(), Some(1));
    multi.record_window_outcome_at(base_unix, 1, WindowOutcome::Success, Some(150));
    multi.record_success_at(
        t0,
        base_unix,
        &mut a1,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    let sticky_snap =
        multi.delivery_windows_snapshot_at(t0 + Duration::from_secs(10), base_unix + 10);
    assert_eq!(sticky_snap.preference_explanation, "sticky_fallback_active");
    assert_eq!(
        multi.current_preference_explanation_at(t0 + Duration::from_secs(10)),
        "sticky_fallback_active"
    );
    assert_eq!(sticky_snap.window_15m.origins[0].failures, 1);
    assert_eq!(sticky_snap.window_15m.origins[1].successes, 1);

    // After sticky expiry -> primary_reprobe_due (W3-08: detected via current_preference_explanation_at).
    let t_due = t0 + Duration::from_secs(61);
    assert_eq!(
        multi.current_preference_explanation_at(t_due),
        "primary_reprobe_due"
    );
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t_due, base_unix + 61)
            .preference_explanation,
        "primary_reprobe_due"
    );

    // W3-08: claiming and cancelling a primary probe both advance window_telemetry_revision.
    let rev_before_probe = multi.window_telemetry_revision();
    let cancelled_probe = multi.begin_at(t_due, true);
    assert!(cancelled_probe.is_primary_probe());
    assert_eq!(multi.window_telemetry_revision(), rev_before_probe + 1);
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t_due, base_unix + 61)
            .preference_explanation,
        "primary_probe_in_flight"
    );
    drop(cancelled_probe);
    assert_eq!(multi.window_telemetry_revision(), rev_before_probe + 2);
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t_due, base_unix + 61)
            .preference_explanation,
        "primary_reprobe_due"
    );

    // While primary probe is claimed -> primary_probe_in_flight, then succeeds -> primary_preferred.
    let mut probe = multi.begin_at(t_due, true);
    assert!(probe.is_primary_probe());
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t_due, base_unix + 61)
            .preference_explanation,
        "primary_probe_in_flight"
    );
    assert_eq!(probe.take_next_origin(), Some(0));
    multi.record_success_at(t_due, base_unix + 61, &mut probe, 0, false, None);
    assert_eq!(
        multi
            .delivery_windows_snapshot_at(t_due, base_unix + 61)
            .preference_explanation,
        "primary_preferred"
    );

    // W3-07: with stickiness disabled, primary failure + mirror success stays neutral primary_preferred.
    let fence3 = Arc::new(RetryAdmissionFence::new());
    let non_sticky_plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![url("https://mirror-one.example")],
        None,
        5,
        15,
        0,
        true,
    )
    .unwrap();
    let non_sticky = OriginRouter::new(non_sticky_plan, fence3);
    let mut ns = non_sticky.begin_at(t0, true);
    assert_eq!(ns.take_next_origin(), Some(0));
    non_sticky.record_origin_failure_at(
        base_unix,
        0,
        OriginFailure::Connect,
        OriginEndpointClass::Read,
    );
    assert_eq!(ns.take_next_origin(), Some(1));
    non_sticky.record_success_at(
        t0,
        base_unix,
        &mut ns,
        1,
        true,
        Some(OriginFailure::Connect),
    );
    assert_eq!(
        non_sticky
            .delivery_windows_snapshot_at(t0, base_unix)
            .preference_explanation,
        "primary_preferred"
    );

    // Zero URLs and lossless JSON round-trip.
    let json_text = serde_json::to_string(&sticky_snap).unwrap();
    for forbidden in [
        "primary.example",
        "mirror-one.example",
        "https://",
        "http://",
    ] {
        assert!(!json_text.contains(forbidden), "leaked {forbidden}");
    }
    let val = serde_json::to_value(&sticky_snap).unwrap();
    let rt: OriginDeliveryWindowsSnapshot = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(rt, sticky_snap);
}

#[test]
fn wave2_route_lease_monotonic_token_invalidates_single_origin_reconfigure() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan1 = OriginPlan::primary_only(url("https://primary.example"));
    let router1 = OriginRouter::new(plan1.clone(), Arc::clone(&fence));
    assert_ne!(router1.router_token(), 0);

    let lease1 = router1.reserve_read_lease(1).expect("lease reserved");
    assert_eq!(lease1.router_token(), router1.router_token());
    assert_eq!(lease1.endpoint_class_id(), 1);
    assert!(!lease1.is_primary_probe());
    assert!(router1.lease_is_current(&lease1));

    // Single-origin reconfigure must allocate a fresh monotonic router token (N-M4),
    // invalidating any pre-reconfigure lease on BOTH the new and old router instances.
    let router2 = router1.reconfigure(plan1, false);
    assert_ne!(router2.router_token(), 0);
    assert_ne!(router2.router_token(), router1.router_token());
    assert!(!router2.lease_is_current(&lease1));
    assert!(!router1.lease_is_current(&lease1));

    let lease2 = router2.reserve_read_lease(1).expect("new lease reserved");
    assert!(router2.lease_is_current(&lease2));
    assert!(!router1.lease_is_current(&lease2));
}

#[test]
fn wave3_single_origin_breaker_and_structured_503_isolation() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::primary_only(url("https://primary.example"));
    let router = OriginRouter::new(plan, Arc::clone(&fence));

    // Two structured class-only 503s on class 4 (`job`) open ONLY class 4,
    // leave AIMD limit untouched and leave class 5 (`receipt`) healthy.
    let initial_aimd = router.effective_aimd_limit();
    for _ in 0..2 {
        let lease = router.reserve_read_lease(4).expect("job lease");
        let (_plan, mut bl) = lease.into_parts();
        bl.as_mut().unwrap().mark_sent();
        let cs = router.settle_breaker_transport(
            bl.as_mut(),
            0,
            crate::decision::circuit_breaker::ObservationKind::Structured503,
            false,
        );
        assert!(cs.is_none());
    }
    assert_ne!(router.blocked_classes_mask() & (1 << 4), 0);
    assert_eq!(router.blocked_classes_mask() & (1 << 5), 0);
    assert_eq!(router.effective_aimd_limit(), initial_aimd);
    assert!(router.reserve_read_lease(4).is_none(), "open class denies");
    assert!(
        router.reserve_read_lease(5).is_some(),
        "sibling class stays open"
    );

    let pv = router.pressure_view(1_700_000_000, 1, &crate::protocol::ACTIVITY_CLASS_NAMES);
    assert!(!pv.aggregate_open);
    assert_eq!(pv.open_classes, vec!["job".to_owned()]);
    assert_eq!(pv.background_limit, initial_aimd);
    assert!(pv.next_probe_at.is_some());

    // Two transport outages on single origin open aggregate + origin and halve AIMD.
    for _ in 0..2 {
        let lease = router.reserve_read_lease(1).expect("challenge lease");
        let (_plan, mut bl) = lease.into_parts();
        bl.as_mut().unwrap().mark_sent();
        let _ = router.settle_breaker_transport(
            bl.as_mut(),
            0,
            crate::decision::circuit_breaker::ObservationKind::TransportOutage,
            false,
        );
    }
    assert!(
        router.reserve_read_lease(1).is_none(),
        "aggregate open denies"
    );
    assert!(router.effective_aimd_limit() < initial_aimd);
    let pv2 = router.pressure_view(1_700_000_000, 0, &crate::protocol::ACTIVITY_CLASS_NAMES);
    assert!(pv2.aggregate_open);
}

#[test]
fn wave3_isolated_failover_preserved_vs_correlated_aggregate_open() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![url("https://mirror-one.example")],
        Some(2),
        15,
        15,
        300,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, Arc::clone(&fence));

    // Flight 1: primary fails, mirror succeeds -> isolated failover preserved, aggregate stays closed.
    let lease1 = router.reserve_read_lease(1).expect("flight 1");
    let (mut ap1, mut bl1) = lease1.into_parts();
    assert_eq!(ap1.take_next_origin(), Some(0));
    bl1.as_mut().unwrap().mark_sent();
    router.record_breaker_intermediate_outage(bl1.as_mut().unwrap(), 0);
    assert_eq!(ap1.take_next_origin(), Some(1));
    let cs1 = router
        .settle_breaker_transport(
            bl1.as_mut(),
            1,
            crate::decision::circuit_breaker::ObservationKind::Http2xxUnresolved,
            false,
        )
        .expect("2xx returns class settlement");
    cs1.mark_valid();
    let pv1 = router.pressure_view(1_700_000_000, 0, &crate::protocol::ACTIVITY_CLASS_NAMES);
    assert!(
        !pv1.aggregate_open,
        "isolated primary loss must not open aggregate"
    );

    // Flight 2: mirror also suffers transport outage within 90s -> correlated 1+1 opens aggregate immediately.
    let lease2 = router.reserve_read_lease(1).expect("flight 2");
    let (_ap2, mut bl2) = lease2.into_parts();
    bl2.as_mut().unwrap().mark_sent();
    let _ = router.settle_breaker_transport(
        bl2.as_mut(),
        1,
        crate::decision::circuit_breaker::ObservationKind::TransportOutage,
        false,
    );
    let pv2 = router.pressure_view(1_700_000_000, 0, &crate::protocol::ACTIVITY_CLASS_NAMES);
    assert!(
        pv2.aggregate_open,
        "correlated 1+1 across 2 origins must open aggregate"
    );
    assert!(router.reserve_read_lease(1).is_none());
}

#[test]
fn wave3_poisoned_router_mutex_fails_open_for_breaker_gating() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::primary_only(url("https://primary.example"));
    let router = OriginRouter::new(plan, Arc::clone(&fence));
    let state = Arc::clone(&router.state);
    let _ = std::thread::spawn(move || {
        let _guard = state.lock().unwrap();
        panic!("intentional router mutex poison");
    })
    .join();

    // Must never panic and must fail open across all breaker/lease queries (Section 5).
    assert_eq!(router.blocked_classes_mask(), 0);
    assert_eq!(
        router.effective_aimd_limit(),
        crate::decision::circuit_breaker::AIMD_MAX_LIMIT
    );
    let lease = router
        .reserve_read_lease(1)
        .expect("poisoned mutex must fail open");
    assert!(router.lease_is_current(&lease));
    let pv = router.pressure_view(1_700_000_000, 2, &crate::protocol::ACTIVITY_CLASS_NAMES);
    assert!(!pv.aggregate_open);
    assert_eq!(pv.background_in_flight, 2);
}

#[test]
fn wave3_unvalidated_2xx_drop_does_not_credit_class_and_releases_probe() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::primary_only(url("https://primary.example"));
    let router = OriginRouter::new(plan, Arc::clone(&fence));
    let t0 = Instant::now();

    // Open class 1 via 2 structured 503s.
    for _ in 0..2 {
        let lease = router.reserve_read_lease_at(t0, 1).expect("open class");
        let (_ap, mut bl) = lease.into_parts();
        bl.as_mut().unwrap().mark_sent();
        let _ = router.settle_breaker_transport(
            bl.as_mut(),
            0,
            crate::decision::circuit_breaker::ObservationKind::Structured503,
            false,
        );
    }
    assert!(router.reserve_read_lease_at(t0, 1).is_none());

    // Advance past open window so class 1 becomes probe-eligible.
    let t_probe = t0 + Duration::from_secs(60);
    let lease = router
        .reserve_read_lease_at(t_probe, 1)
        .expect("class probe");
    let (_ap, mut bl) = lease.into_parts();
    bl.as_mut().unwrap().mark_sent();
    let cs = router
        .settle_breaker_transport(
            bl.as_mut(),
            0,
            crate::decision::circuit_breaker::ObservationKind::Http2xxUnresolved,
            false,
        )
        .expect("2xx returns ClassSettlement");

    // While ClassSettlement is held, class 1 is still HalfOpen -> second reserve denied.
    assert!(router.reserve_read_lease_at(t_probe, 1).is_none());

    // Drop ClassSettlement WITHOUT calling mark_valid() (simulates malformed 200 body).
    // Must release probe ownership (re-arming Open for 15s from drop) rather than closing or wedging HalfOpen!
    drop(cs);
    let t_dropped = Instant::now();
    assert!(
        router
            .reserve_read_lease_at(t_dropped + Duration::from_secs(10), 1)
            .is_none(),
        "unvalidated 2xx drop must re-arm Open for 15s, not close class"
    );
    assert!(
        router
            .reserve_read_lease_at(t_dropped + Duration::from_secs(16), 1)
            .is_some(),
        "re-armed class probe must become eligible again after 15s without wedging HalfOpen"
    );
}

#[test]
fn r1_04_isolated_open_primary_gets_recovery_probe_while_fallback_healthy() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        url("https://primary.example"),
        vec![url("https://fallback.example")],
        Some(2),
        15,
        15,
        300, // sticky fallback for 5 minutes
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, Arc::clone(&fence));
    let t0 = Instant::now();

    // Trip isolated primary (origin 0) to Open via 2 transport outages while fallback (origin 1) succeeds.
    for step in 0..2 {
        let at = t0 + Duration::from_secs(step);
        let lease = router.reserve_read_lease_at(at, 1).expect("lease");
        let (mut ap, mut bl) = lease.into_parts();
        bl.as_mut().unwrap().mark_sent();
        router.record_breaker_intermediate_outage(bl.as_mut().unwrap(), 0);
        let _ = router.settle_breaker_transport(
            bl.as_mut(),
            1,
            crate::decision::circuit_breaker::ObservationKind::Http2xxValid,
            false,
        );
        router.record_success(&mut ap, 1, true, Some(OriginFailure::Connect));
    }

    // Immediately after primary opens, fallback (origin 1) serves normal traffic.
    let during_open = router
        .reserve_read_lease_at(t0 + Duration::from_secs(2), 1)
        .expect("fallback serves traffic while primary is Open");
    assert_eq!(during_open.attempt_plan.candidates[0], 1);
    drop(during_open);

    // While sticky failover is active (< 300s), traffic continues using fallback origin 1.
    let mid_sticky = router
        .reserve_read_lease_at(t0 + Duration::from_secs(60), 1)
        .expect("fallback stays preferred during sticky window");
    assert_eq!(mid_sticky.attempt_plan.candidates[0], 1);
    drop(mid_sticky);

    // Once sticky failover elapses (and primary's Open cooldown has elapsed),
    // reserve_read_lease_at MUST probe elapsed primary (origin 0) rather than skipping it forever.
    let probe_at = t0 + Duration::from_secs(305);
    let probe_lease = router
        .reserve_read_lease_at(probe_at, 1)
        .expect("elapsed open primary must get recovery probe");
    assert_eq!(
        probe_lease.attempt_plan.candidates[0], 0,
        "R1-04: elapsed isolated Open primary must be probed once primary is preferred again"
    );
    let (mut ap, mut bl) = probe_lease.into_parts();
    bl.as_mut().unwrap().mark_sent();
    let _ = router.settle_breaker_transport(
        bl.as_mut(),
        0,
        crate::decision::circuit_breaker::ObservationKind::Http2xxValid,
        false,
    );
    router.record_success(&mut ap, 0, false, None);
    // Primary is now Closed again and immediately preferred over fallback.
    let after_close = router
        .reserve_read_lease_at(probe_at + Duration::from_secs(1), 1)
        .expect("recovered primary serves immediately");
    assert_eq!(after_close.attempt_plan.candidates[0], 0);
}

#[test]
fn r1_10_unsent_halfopen_probe_release_preserves_pressure_generation() {
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::primary_only(url("https://primary.example"));
    let router = OriginRouter::new(plan, Arc::clone(&fence));
    let t0 = Instant::now();

    // Open class 1 via 2 structured 503s.
    for _ in 0..2 {
        let lease = router.reserve_read_lease_at(t0, 1).expect("lease");
        let (_ap, mut bl) = lease.into_parts();
        bl.as_mut().unwrap().mark_sent();
        let _ = router.settle_breaker_transport(
            bl.as_mut(),
            0,
            crate::decision::circuit_breaker::ObservationKind::Structured503,
            false,
        );
    }

    let t_probe = t0 + Duration::from_secs(60);
    let gen_before = router.pressure_generation();
    let probe_lease = router
        .reserve_read_lease_at(t_probe, 1)
        .expect("eligible class probe");
    // Drop unsent (simulates SQLite refusing claim after lease acquisition).
    drop(probe_lease);
    assert_eq!(
        router.pressure_generation(),
        gen_before,
        "R1-10: unsent HalfOpen probe release must NOT bump pressure_generation"
    );
    // Probe remains immediately re-claimable because no wire attempt was sent.
    assert!(router.reserve_read_lease_at(t_probe, 1).is_some());
}
