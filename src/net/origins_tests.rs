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
    let mut next = router.begin_at(t0 + Duration::from_secs(1), true);
    assert_eq!(next.take_next_origin(), Some(0));
}
