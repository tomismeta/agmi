use super::*;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Barrier};

fn test_payload(id: &str, task: SpoolTask, ttl_ms: u64, claim_margin_ms: u64) -> RequestPayload {
    let now = now_unix_ms();
    let expires = now.saturating_add(ttl_ms);
    let claim_deadline = expires.saturating_sub(claim_margin_ms);
    RequestPayload {
        request_id: id.to_owned(),
        task,
        expires_unix_ms: expires,
        claim_deadline_unix_ms: claim_deadline,
        policy: "strict policy".to_owned(),
        prompt: "untrusted prompt body".to_owned(),
        output_schema: OutputSchemaPayload {
            name: "answer".to_owned(),
            schema: json!({"type": "object"}),
        },
    }
}

fn persistent_test_dir() -> tempfile::TempDir {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".cache"))
        .expect("HOME must be set for persistent spool tests");
    fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("agmi-spool-unit-")
        .tempdir_in(&base)
        .expect("create persistent spool test dir")
}

fn make_spool(preset: SpoolPreset) -> (tempfile::TempDir, SpoolDir) {
    let tmp = persistent_test_dir();
    let dir = tmp.path().join("spool");
    init_spool_for_test(&dir, preset.defaults()).unwrap();
    let spool = SpoolDir::open_for_test(&dir).unwrap();
    (tmp, spool)
}

#[test]
fn ephemeral_paths_and_malformed_uuids_are_rejected() {
    assert_eq!(
        reject_ephemeral_path(Path::new("/tmp/agmi-spool"), true)
            .unwrap_err()
            .exit,
        SpoolExit::Invalid
    );
    assert_eq!(
        reject_ephemeral_path(Path::new("/var/tmp/agmi-spool"), true)
            .unwrap_err()
            .exit,
        SpoolExit::Invalid
    );
    assert_eq!(
        reject_ephemeral_path(Path::new("/dev/shm/agmi-spool"), true)
            .unwrap_err()
            .exit,
        SpoolExit::Invalid
    );

    assert!(is_strict_uuid_v4(&new_uuid_v4().unwrap()));
    for bad in [
        "../../etc/passwd",
        "not-a-uuid",
        "550E8400-E29B-41D4-A716-446655440000", // uppercase
        "550e8400-e29b-11d4-a716-446655440000", // v1, not v4
        "550e8400-e29b-41d4-0716-446655440000", // invalid variant
    ] {
        assert!(!is_strict_uuid_v4(bad), "should reject {bad}");
    }
}

#[test]
fn init_is_idempotent_on_match_and_refuses_mismatch() {
    let tmp = persistent_test_dir();
    let dir = tmp.path().join("spool");
    let first = init_spool_for_test(&dir, SpoolPreset::Webhook.defaults()).unwrap();
    let second = init_spool_for_test(&dir, SpoolPreset::Webhook.defaults()).unwrap();
    assert_eq!(first, second);

    let err = init_spool_for_test(&dir, SpoolPreset::Polling.defaults()).unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
}

#[test]
fn full_happy_path_claim_file_show_needed_respond_and_idempotency() {
    let (tmp, spool) = make_spool(SpoolPreset::Webhook);
    let claim_file = tmp.path().join("worker/claim");

    // Idle poll returns exit 15.
    let (exit, report) = spool.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Idle);
    assert_eq!(report.action, "silent");
    assert_eq!(report.reason.as_deref(), Some("idle"));

    // Reserve slot, publish, verify slot released only after publish.
    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    let payload = test_payload(&id, SpoolTask::Judge, 300_000, 60_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();

    // Body-free list exposes task & remaining_ms without reading prompt body.
    let listed = spool.list().unwrap();
    assert_eq!(listed.active_claimed, 0);
    assert_eq!(listed.requests.len(), 1);
    assert_eq!(listed.requests[0].task, SpoolTask::Judge);
    assert_eq!(listed.requests[0].state, "unclaimed");

    // Poll wakes with exit 0.
    let (exit, wake) = spool.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Ok);
    assert_eq!(wake.action, "wake");
    assert_eq!(wake.request_id.as_deref(), Some(id.as_str()));

    // Show before claim fails with Conflict.
    assert_eq!(
        spool.show(&id, &claim_file).unwrap_err().exit,
        SpoolExit::Conflict
    );

    // Claim writes 0600 --claim-file before publishing claims/<id>.
    let claimed = spool
        .claim(
            ClaimSelector::Next {
                task: Some(SpoolTask::Judge),
            },
            &claim_file,
            "worker-a",
        )
        .unwrap();
    assert_eq!(claimed.request_id, id);
    let mode = fs::metadata(&claim_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Second claim gets Lost (10).
    let other_claim = tmp.path().join("worker/claim2");
    assert_eq!(
        spool
            .claim(ClaimSelector::Id(id.clone()), &other_claim, "worker-b")
            .unwrap_err()
            .exit,
        SpoolExit::Lost
    );
    assert!(!other_claim.exists());

    // Show succeeds with valid claim file and matches exact payload bytes.
    let shown = spool.show(&id, &claim_file).unwrap();
    let decoded: RequestPayload = serde_json::from_slice(&shown).unwrap();
    assert_eq!(decoded.prompt, "untrusted prompt body");

    // Needed returns Ok while waiter is alive.
    spool.needed(&id).unwrap();

    // Respond publishes response; replay with same artifact (different timestamp!) is idempotent (0).
    let first_resp = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    let replay_resp = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    assert_eq!(first_resp.response_sha256, replay_resp.response_sha256);

    // Conflicting replay returns Conflict (14).
    assert_eq!(
        spool
            .respond(&id, &claim_file, r#"{"score":0}"#.into(), false, None)
            .unwrap_err()
            .exit,
        SpoolExit::Conflict
    );

    // Waiter collects response and terminalizes Done (preserving response_sha256 in tombstone).
    let collected = spool
        .waiter_try_collect_response(&waiter, &index)
        .unwrap()
        .expect("response collected");
    assert_eq!(collected.artifact.as_deref(), Some(r#"{"score":3}"#));
    assert!(
        !spool
            .path()
            .join("requests")
            .join(format!("{id}.json"))
            .exists()
    );
    assert!(spool.path().join("tombstones").join(&id).exists());

    // Post-terminalization idempotent replay STILL returns Ok (0), NOT Void (12)!
    let post_tomb = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    assert_eq!(post_tomb.response_sha256, first_resp.response_sha256);

    // Different bytes post-terminalization return Conflict (14).
    assert_eq!(
        spool
            .respond(&id, &claim_file, r#"{"score":1}"#.into(), false, None)
            .unwrap_err()
            .exit,
        SpoolExit::Conflict
    );
    drop(waiter);
}

#[test]
fn sixteen_way_preflight_slot_race_never_exceeds_single_slot() {
    let (_tmp, spool) = make_spool(SpoolPreset::Polling);
    // Sharing `Arc<SpoolDir>` reuses only the read-only directory FDs while each
    // `preflight_reserve()` opens fresh independent `.lock` and `slots/0` file
    // descriptions for kernel `flock` contention (avoiding macOS 256-FD EMFILE).
    let spool = Arc::new(spool);
    let start_barrier = Arc::new(Barrier::new(16));
    let done_barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = Arc::clone(&spool);
        let start = Arc::clone(&start_barrier);
        let done = Arc::clone(&done_barrier);
        handles.push(std::thread::spawn(move || {
            start.wait();
            let guard = s.preflight_reserve();
            // Hold guard until all 16 contenders have completed their reservation attempt.
            done.wait();
            let won = guard.is_ok();
            drop(guard);
            won
        }));
    }
    let winners = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(winners, 1, "strictly 1 of 16 racers may reserve slot 0");
}

#[test]
fn dead_waiter_claim_writes_void_caller_gone_and_returns_exit_13() {
    let (tmp, spool) = make_spool(SpoolPreset::Webhook);
    let claim_file = tmp.path().join("worker/claim");
    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    let payload = test_payload(&id, SpoolTask::Answer, 300_000, 60_000);
    let (waiter, _idx) = spool.publish_request(slot, &payload).unwrap();

    // Simulate agmi SIGKILL by dropping WaiterGuard.
    drop(waiter);

    let err = spool
        .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Gone);
    assert!(!claim_file.exists());
    assert!(
        !spool
            .path()
            .join("requests")
            .join(format!("{id}.json"))
            .exists()
    );
    let arbiter: ArbiterRecord =
        serde_json::from_slice(&fs::read(spool.path().join("claims").join(&id)).unwrap()).unwrap();
    assert!(matches!(
        arbiter,
        ArbiterRecord::Void {
            reason: VoidReason::CallerGone,
            ..
        }
    ));
}

#[test]
fn respond_fsync_then_waiter_sigkill_pre_tombstone_frees_slot_under_both_policies() {
    for preset in [SpoolPreset::Webhook, SpoolPreset::Polling] {
        let (tmp, spool) = make_spool(preset);
        let claim_file = tmp.path().join("worker/claim");
        let slot = spool.preflight_reserve().unwrap();
        let id = new_uuid_v4().unwrap();
        let payload = test_payload(&id, SpoolTask::Answer, 1_800_000, 300_000);
        let (waiter, _idx) = spool.publish_request(slot, &payload).unwrap();

        spool
            .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
            .unwrap();
        // Respond while waiter is alive -> respond trusts waiter to write Done tombstone.
        spool
            .respond(&id, &claim_file, "valid answer".into(), false, None)
            .unwrap();
        assert!(
            spool
                .path()
                .join("requests")
                .join(format!("{id}.json"))
                .exists()
        );
        assert!(!spool.path().join("tombstones").join(&id).exists());

        // Waiter SIGKILLed BEFORE writing Done tombstone!
        drop(waiter);

        // Next preflight sweep MUST terminalize the orphan response and free the slot
        // under BOTH `free` and `hold` policies!
        let next_slot = spool.preflight_reserve().unwrap();
        drop(next_slot);
        assert!(
            !spool
                .path()
                .join("requests")
                .join(format!("{id}.json"))
                .exists()
        );
        let tomb: TombstoneRecord =
            serde_json::from_slice(&fs::read(spool.path().join("tombstones").join(&id)).unwrap())
                .unwrap();
        assert_eq!(tomb.status, TombstoneStatus::Late);
        assert!(tomb.response_sha256.is_some());
    }
}

#[test]
fn slot_on_timeout_free_vs_hold_and_corrupt_claim_abandon() {
    // 1. Webhook (`free`): expired claim with dead waiter is swept automatically.
    {
        let (tmp, spool) = make_spool(SpoolPreset::Webhook);
        let claim_file = tmp.path().join("worker/claim");
        let slot = spool.preflight_reserve().unwrap();
        let id = new_uuid_v4().unwrap();
        let payload = test_payload(&id, SpoolTask::Answer, 300_000, 60_000);
        let (waiter, _idx) = spool.publish_request(slot, &payload).unwrap();
        spool
            .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
            .unwrap();
        // Force index expiry into the past and kill waiter.
        let idx_path = spool.path().join("index").join(format!("{id}.json"));
        let mut idx: IndexEntry = serde_json::from_slice(&fs::read(&idx_path).unwrap()).unwrap();
        idx.expires_unix_ms = 1;
        fs::write(&idx_path, serde_json::to_vec(&idx).unwrap()).unwrap();
        drop(waiter);

        let next_slot = spool.preflight_reserve().unwrap();
        drop(next_slot);
        assert!(
            !spool
                .path()
                .join("requests")
                .join(format!("{id}.json"))
                .exists()
        );
    }

    // 2. Polling (`hold`): expired claim stays held, surfaces stuck_claims + wake_on_stuck,
    //    and clears cleanly via abandon --confirm (even if claim file is corrupted).
    {
        let (tmp, spool) = make_spool(SpoolPreset::Polling);
        let claim_file = tmp.path().join("worker/claim");
        let slot = spool.preflight_reserve().unwrap();
        let id = new_uuid_v4().unwrap();
        let payload = test_payload(&id, SpoolTask::Answer, 1_800_000, 300_000);
        let (waiter, _idx) = spool.publish_request(slot, &payload).unwrap();
        spool
            .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
            .unwrap();
        let idx_path = spool.path().join("index").join(format!("{id}.json"));
        let mut idx: IndexEntry = serde_json::from_slice(&fs::read(&idx_path).unwrap()).unwrap();
        idx.expires_unix_ms = 1;
        fs::write(&idx_path, serde_json::to_vec(&idx).unwrap()).unwrap();
        drop(waiter);

        assert_eq!(spool.preflight_reserve().unwrap_err().reason, "spool_busy");
        let (exit_silent, rep_silent) = spool.poll(false).unwrap();
        assert_eq!(exit_silent, SpoolExit::Idle);
        assert_eq!(rep_silent.reason.as_deref(), Some("stuck_claim"));
        assert_eq!(rep_silent.stuck_claims, 1);

        let (exit_wake, rep_wake) = spool.poll(true).unwrap();
        assert_eq!(exit_wake, SpoolExit::Ok);
        assert_eq!(rep_wake.action, "wake_stuck");

        // Corrupt the claim file and verify health reports corrupt_entries & abandon still works.
        fs::write(spool.path().join("claims").join(&id), b"{corrupt").unwrap();
        let h = spool.health().unwrap();
        assert_eq!(h.corrupt_entries, 1);
        assert_eq!(
            spool.abandon(&id, false).unwrap_err().exit,
            SpoolExit::Invalid
        );
        spool.abandon(&id, true).unwrap();
        let next_slot = spool.preflight_reserve().unwrap();
        drop(next_slot);
    }
}

#[test]
fn claim_cutoff_enforces_too_late_and_symlink_responses_are_rejected() {
    let (tmp, spool) = make_spool(SpoolPreset::Webhook);
    let claim_file = tmp.path().join("worker/claim");
    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    // Only 10s left (< 60s min_claim_seconds).
    let payload = test_payload(&id, SpoolTask::Answer, 10_000, 1_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();

    assert_eq!(
        spool
            .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
            .unwrap_err()
            .exit,
        SpoolExit::TooLate
    );

    // Waiter can cleanly Void the unclaimed request.
    assert!(
        spool
            .waiter_try_void(&waiter, &index, VoidReason::ExpiredUnclaimed)
            .unwrap()
    );
    drop(waiter);

    // Symlink placed in responses/ must be rejected via O_NOFOLLOW.
    let slot2 = spool.preflight_reserve().unwrap();
    let id2 = new_uuid_v4().unwrap();
    let payload2 = test_payload(&id2, SpoolTask::Answer, 300_000, 60_000);
    let (waiter2, index2) = spool.publish_request(slot2, &payload2).unwrap();
    let secret_target = tmp.path().join("secret.txt");
    fs::write(&secret_target, b"TOP_SECRET").unwrap();
    std::os::unix::fs::symlink(
        &secret_target,
        spool.path().join("responses").join(format!("{id2}.json")),
    )
    .unwrap();
    assert!(
        spool
            .waiter_try_collect_response(&waiter2, &index2)
            .is_err()
    );
    drop(waiter2);
}

#[test]
fn reverse_order_gc_and_active_scan_stays_fast_with_history() {
    let (_tmp, spool) = make_spool(SpoolPreset::Webhook);
    // Seed 50 old terminalized IDs with claims, responses, waiters, and old tombstones.
    let mut old_ids = Vec::new();
    for _ in 0..50 {
        let id = new_uuid_v4().unwrap();
        fs::write(spool.path().join("claims").join(&id), b"{}").unwrap();
        fs::write(
            spool.path().join("responses").join(format!("{id}.json")),
            b"{}",
        )
        .unwrap();
        fs::write(spool.path().join("waiters").join(format!("{id}.lock")), b"").unwrap();
        let tomb = TombstoneRecord {
            status: TombstoneStatus::Done,
            task: SpoolTask::Answer,
            payload_sha256: "0".repeat(64),
            response_sha256: Some("1".repeat(64)),
            created_at_ms: 1,
            terminalized_at_ms: 1,
        };
        fs::write(
            spool.path().join("tombstones").join(&id),
            serde_json::to_vec(&tomb).unwrap(),
        )
        .unwrap();
        old_ids.push(id);
    }

    // Active scan only touches requests/ (0 files -> sub-millisecond even with history).
    let start = std::time::Instant::now();
    let h = spool.health().unwrap();
    assert_eq!(h.active_requests, 0);
    assert!(start.elapsed() < std::time::Duration::from_millis(50));

    // GC retaining newest 10 prunes 40 old IDs completely across responses/claims/waiters/tombstones.
    let gc = spool.gc(30, 10, 3_600).unwrap();
    assert_eq!(gc.pruned_ids, 40);
    assert_eq!(gc.retained_tombstones, 10);

    // Remaining 40 pruned IDs have ZERO leftover claim/response/waiter/tombstone files.
    let leftover_claims = fs::read_dir(spool.path().join("claims")).unwrap().count();
    let leftover_resps = fs::read_dir(spool.path().join("responses"))
        .unwrap()
        .count();
    let leftover_tombs = fs::read_dir(spool.path().join("tombstones"))
        .unwrap()
        .count();
    assert_eq!(leftover_claims, 10);
    assert_eq!(leftover_resps, 10);
    assert_eq!(leftover_tombs, 10);
}

#[test]
fn w2_01_waiter_rejects_response_already_terminalized_as_late() {
    let tmp = persistent_test_dir();
    let dir = tmp.path().join("spool");
    let mut settings = SpoolPreset::Webhook.defaults();
    settings.min_budget_seconds = 3;
    settings.min_claim_seconds = 1;
    init_spool(&dir, settings).unwrap();
    let spool = SpoolDir::open(&dir).unwrap();
    let claim_file = tmp.path().join("worker/claim");

    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    let payload = test_payload(&id, SpoolTask::Answer, 1_500, 1_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();
    spool
        .claim(ClaimSelector::Id(id.clone()), &claim_file, "w1")
        .unwrap();

    // Sleep past request expiry while waiter stays alive, then respond (writes Late tombstone).
    let wait_ms = index.expires_unix_ms.saturating_sub(now_unix_ms()) + 20;
    std::thread::sleep(std::time::Duration::from_millis(wait_ms));
    spool
        .respond(&id, &claim_file, "late answer".into(), false, None)
        .unwrap();

    // Waiter must reject the late response with TooLate / spool_response_late, never Ok(Some(_)).
    let err = spool
        .waiter_try_collect_response(&waiter, &index)
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::TooLate);
    assert_eq!(err.reason, "spool_response_late");
    drop(waiter);
}

#[test]
fn w2_02_abandon_preserves_existing_response_idempotency() {
    let tmp = persistent_test_dir();
    let dir = tmp.path().join("spool");
    let mut settings = SpoolPreset::Polling.defaults();
    settings.min_budget_seconds = 3;
    settings.min_claim_seconds = 1;
    init_spool(&dir, settings).unwrap();
    let spool = SpoolDir::open(&dir).unwrap();
    let claim_file = tmp.path().join("worker/claim");

    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    let payload = test_payload(&id, SpoolTask::Answer, 1_500, 1_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();
    spool
        .claim(ClaimSelector::Id(id.clone()), &claim_file, "w1")
        .unwrap();

    // Worker writes response while waiter is alive, then waiter dies before tombstoning.
    let first = spool
        .respond(&id, &claim_file, "acknowledged answer".into(), false, None)
        .unwrap();
    drop(waiter);
    let wait_ms = index.expires_unix_ms.saturating_sub(now_unix_ms()) + 20;
    std::thread::sleep(std::time::Duration::from_millis(wait_ms));

    // Operator calls abandon --confirm instead of repair; response_sha256 must be preserved.
    let tomb = spool.abandon(&id, true).unwrap();
    assert_eq!(tomb.status, TombstoneStatus::Late);
    assert_eq!(
        tomb.response_sha256.as_deref(),
        Some(first.response_sha256.as_str())
    );

    // Identical response replay still exits 0 (idempotent)!
    let replay = spool
        .respond(&id, &claim_file, "acknowledged answer".into(), false, None)
        .unwrap();
    assert_eq!(replay.response_sha256, first.response_sha256);
}

#[test]
fn w2_03_second_claim_refuses_to_overwrite_live_claim_file() {
    let tmp = persistent_test_dir();
    let dir = tmp.path().join("spool");
    let mut settings = SpoolPreset::Polling.defaults();
    settings.slots = NonZeroU32::new(2).unwrap();
    settings.min_budget_seconds = 30;
    settings.min_claim_seconds = 10;
    init_spool(&dir, settings).unwrap();
    let spool = SpoolDir::open(&dir).unwrap();
    let shared_claim = tmp.path().join("worker/shared.claim");

    let id_a = new_uuid_v4().unwrap();
    let id_b = new_uuid_v4().unwrap();
    let (_waiter_a, _) = spool
        .publish_request(
            spool.preflight_reserve().unwrap(),
            &test_payload(&id_a, SpoolTask::Answer, 120_000, 10_000),
        )
        .unwrap();
    let (_waiter_b, _) = spool
        .publish_request(
            spool.preflight_reserve().unwrap(),
            &test_payload(&id_b, SpoolTask::Answer, 120_000, 10_000),
        )
        .unwrap();

    // First claim succeeds with shared_claim.
    let claimed_a = spool
        .claim(ClaimSelector::Id(id_a.clone()), &shared_claim, "worker-a")
        .unwrap();
    assert_eq!(claimed_a.request_id, id_a);

    // Second claim attempting to reuse shared_claim for B must fail with Conflict (14)
    // and leave A's claim proof completely intact.
    let err = spool
        .claim(
            ClaimSelector::Next {
                task: Some(SpoolTask::Answer),
            },
            &shared_claim,
            "worker-b",
        )
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
    assert_eq!(err.reason, "spool_claim_file_in_use");

    // A's proof still unlocks show() and respond().
    assert!(spool.show(&id_a, &shared_claim).is_ok());
}

#[test]
fn w4_01_init_creates_missing_parent_at_0700_without_touching_existing_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = persistent_test_dir();
    let existing_share = tmp.path().join("share");
    std::fs::create_dir(&existing_share).unwrap();
    std::fs::set_permissions(&existing_share, std::fs::Permissions::from_mode(0o755)).unwrap();

    let missing_agmi_parent = existing_share.join("agmi");
    let spool_dir = missing_agmi_parent.join("spool");
    init_spool_for_test(&spool_dir, SpoolPreset::Polling.defaults()).unwrap();

    // Existing ancestor keeps its original 0755 mode; newly created parent and spool are 0700.
    let share_mode = std::fs::symlink_metadata(&existing_share)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let agmi_mode = std::fs::symlink_metadata(&missing_agmi_parent)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let spool_mode = std::fs::symlink_metadata(&spool_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(share_mode, 0o755);
    assert_eq!(agmi_mode, 0o700);
    assert_eq!(spool_mode, 0o700);
}

#[test]
fn w5b_drain_probe_tracks_held_slot_and_live_request_without_double_counting() {
    let (dir, sp) = make_spool(SpoolPreset::Webhook);
    let idle = sp.drain_probe().unwrap();
    assert_eq!(idle.active_requests, 0);
    assert_eq!(idle.held_slots, 0);
    assert_eq!(idle.corrupt_entries, 0);

    // Preflight slot reservation holds slots/0 before request publication.
    let slot = sp.preflight_reserve().unwrap();
    let reserved = sp.drain_probe().unwrap();
    assert_eq!(reserved.active_requests, 0);
    assert_eq!(reserved.held_slots, 1);

    // Published and claimed request reports active_requests=1, held_slots=0 (no claim double-count).
    let req_id = new_uuid_v4().unwrap();
    let req = test_payload(&req_id, SpoolTask::Answer, 900_000, 60_000);
    let (waiter, idx) = sp.publish_request(slot, &req).unwrap();
    let claim_path = dir.path().join("claim.tmp");
    sp.claim(ClaimSelector::Id(req.request_id.clone()), &claim_path, "w1")
        .unwrap();
    let active = sp.drain_probe().unwrap();
    assert_eq!(active.active_requests, 1);
    assert_eq!(active.held_slots, 0);
    assert_eq!(active.corrupt_entries, 0);

    // Respond & collect clears request -> probe returns cleanly to zero.
    sp.respond(
        &req.request_id,
        &claim_path,
        "{\"ok\":true}".to_owned(),
        false,
        None,
    )
    .unwrap();
    assert!(
        sp.waiter_try_collect_response(&waiter, &idx)
            .unwrap()
            .is_some()
    );
    let done = sp.drain_probe().unwrap();
    assert_eq!(done.active_requests, 0);
    assert_eq!(done.held_slots, 0);
    assert_eq!(done.corrupt_entries, 0);
}

#[test]
fn w5e_r1_claim_refuses_protected_and_existing_non_claim_files_and_reuses_stale_claim() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, sp) = make_spool(SpoolPreset::Polling);
    let slot = sp.preflight_reserve().unwrap();
    let req_id = new_uuid_v4().unwrap();
    let req = test_payload(&req_id, SpoolTask::Answer, 900_000, 60_000);
    let (waiter, idx) = sp.publish_request(slot, &req).unwrap();

    // 1. Protected controller artifact (`config.toml`) is refused and preserved byte-for-byte.
    let cfg_path = dir.path().join("config.toml");
    let cfg_bytes = b"# precious controller config\nstate_dir = \"state\"\n";
    std::fs::write(&cfg_path, cfg_bytes).unwrap();
    let err = sp
        .claim(ClaimSelector::Next { task: None }, &cfg_path, "worker-a")
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
    assert_eq!(err.reason, "spool_claim_file_protected");
    assert_eq!(std::fs::read(&cfg_path).unwrap(), cfg_bytes);

    // 2. Arbitrary existing non-claim regular file (even 0600) is refused and preserved byte-for-byte.
    let notes_path = dir.path().join("notes.txt");
    let notes_bytes = b"not a 64-char hex claim secret\n";
    std::fs::write(&notes_path, notes_bytes).unwrap();
    std::fs::set_permissions(&notes_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = sp
        .claim(ClaimSelector::Next { task: None }, &notes_path, "worker-a")
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
    assert_eq!(err.reason, "spool_claim_file_exists");
    assert_eq!(std::fs::read(&notes_path).unwrap(), notes_bytes);

    // 3. Normal fresh claim succeeds, responds, terminalizes; stale valid 64-hex 0600 claim file is reusable.
    let claim_path = dir.path().join("worker.claim");
    let first = sp
        .claim(ClaimSelector::Id(req_id.clone()), &claim_path, "worker-a")
        .unwrap();
    assert_eq!(first.request_id, req_id);
    sp.respond(&req_id, &claim_path, "answer one".into(), false, None)
        .unwrap();
    assert!(
        sp.waiter_try_collect_response(&waiter, &idx)
            .unwrap()
            .is_some()
    );
    // Post-tombstone idempotent replay still succeeds with verify_claim + respond.
    assert!(sp.verify_claim(&req_id, &claim_path).is_ok());
    assert!(
        sp.respond(&req_id, &claim_path, "answer one".into(), false, None)
            .is_ok()
    );

    // Stale claim file can now be cleanly reused for a subsequent request.
    let slot2 = sp.preflight_reserve().unwrap();
    let req_id2 = new_uuid_v4().unwrap();
    let req2 = test_payload(&req_id2, SpoolTask::Answer, 900_000, 60_000);
    let (_waiter2, _idx2) = sp.publish_request(slot2, &req2).unwrap();
    let second = sp
        .claim(ClaimSelector::Id(req_id2.clone()), &claim_path, "worker-a")
        .unwrap();
    assert_eq!(second.request_id, req_id2);
}

#[test]
fn w5e_r1_reject_ephemeral_path_blocks_symlinks_and_parent_traversal_into_tmp() {
    use std::os::unix::fs::symlink;

    let persistent = persistent_test_dir();
    let tmp_target = tempfile::Builder::new()
        .prefix("agmi-w5e-ephemeral-target-")
        .tempdir_in("/tmp")
        .unwrap();
    let link_box = persistent.path().join("box-link");
    symlink(tmp_target.path(), &link_box).unwrap();

    let err = init_spool(&link_box.join("spool"), SpoolPreset::Polling.defaults()).unwrap_err();
    assert_eq!(err.exit, SpoolExit::Invalid);
    assert_eq!(err.reason, "spool_ephemeral_path");
    assert!(!tmp_target.path().join("spool").exists());

    // Parent traversal resolving into /tmp is also blocked.
    let dotdot = persistent
        .path()
        .join("../../../../../../tmp/agmi-w5e-dotdot-spool");
    let err2 = reject_ephemeral_path(&dotdot, false).unwrap_err();
    assert_eq!(err2.exit, SpoolExit::Invalid);
    assert_eq!(err2.reason, "spool_ephemeral_path");
}

#[test]
fn poll_and_claim_next_prioritize_answer_lane_over_judge_and_health_tracks_oldest_unclaimed_age() {
    let dir = persistent_test_dir();
    let spool_dir = dir.path().join("spool");
    let mut settings = SpoolPreset::Webhook.defaults();
    settings.slots = NonZeroU32::new(2).unwrap();
    init_spool(&spool_dir, settings).unwrap();
    let sp = SpoolDir::open(&spool_dir).unwrap();

    // Publish an older Judge request with an EARLIER claim deadline, then a newer Answer request.
    let slot_j = sp.preflight_reserve().unwrap();
    let judge_id = new_uuid_v4().unwrap();
    let judge_req = test_payload(&judge_id, SpoolTask::Judge, 300_000, 120_000);
    let (waiter_j, _idx_j) = sp.publish_request(slot_j, &judge_req).unwrap();

    // Backdate judge index `created_at_ms` by 75s to verify per-task oldest_unclaimed_age_s.
    let judge_index_path = spool_dir.join("index").join(format!("{judge_id}.json"));
    let mut judge_idx: IndexEntry =
        serde_json::from_slice(&std::fs::read(&judge_index_path).unwrap()).unwrap();
    judge_idx.created_at_ms = now_unix_ms().saturating_sub(75_000);
    std::fs::write(&judge_index_path, serde_json::to_vec(&judge_idx).unwrap()).unwrap();

    let slot_a = sp.preflight_reserve().unwrap();
    let answer_id = new_uuid_v4().unwrap();
    let answer_req = test_payload(&answer_id, SpoolTask::Answer, 600_000, 300_000);
    let (waiter_a, _idx_a) = sp.publish_request(slot_a, &answer_req).unwrap();
    let answer_index_path = spool_dir.join("index").join(format!("{answer_id}.json"));
    let mut answer_idx: IndexEntry =
        serde_json::from_slice(&std::fs::read(&answer_index_path).unwrap()).unwrap();
    answer_idx.created_at_ms = now_unix_ms().saturating_sub(15_000);
    std::fs::write(&answer_index_path, serde_json::to_vec(&answer_idx).unwrap()).unwrap();

    // 1. Health reports oldest_unclaimed_age_s per live claimable task.
    let health = sp.health().unwrap();
    assert!(
        health
            .oldest_unclaimed_age_s
            .get("judge")
            .copied()
            .unwrap_or(0)
            >= 70,
        "expected judge age >= 70s, got {:?}",
        health.oldest_unclaimed_age_s
    );
    let answer_age = health
        .oldest_unclaimed_age_s
        .get("answer")
        .copied()
        .unwrap_or(0);
    assert!(
        (10..60).contains(&answer_age),
        "expected answer age in 10..60s, got {:?}",
        health.oldest_unclaimed_age_s
    );

    // 2. `poll` selects Answer ahead of Judge even though Judge has an earlier claim deadline.
    let (exit, polled) = sp.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Ok);
    assert_eq!(polled.request_id.as_deref(), Some(answer_id.as_str()));
    assert_eq!(polled.task, Some(SpoolTask::Answer));

    // 3. `claim --next` also selects Answer ahead of Judge; claiming removes Answer from oldest_unclaimed_age_s.
    let claim_a = dir.path().join("claim-a.tok");
    let claimed = sp
        .claim(ClaimSelector::Next { task: None }, &claim_a, "worker-a")
        .unwrap();
    assert_eq!(claimed.request_id, answer_id);

    let health_after = sp.health().unwrap();
    assert!(!health_after.oldest_unclaimed_age_s.contains_key("answer"));
    assert!(health_after.oldest_unclaimed_age_s.contains_key("judge"));

    // 4. Next poll/claim selects Judge once Answer is claimed.
    let (exit2, polled2) = sp.poll(false).unwrap();
    assert_eq!(exit2, SpoolExit::Ok);
    assert_eq!(polled2.request_id.as_deref(), Some(judge_id.as_str()));
    assert_eq!(polled2.task, Some(SpoolTask::Judge));

    // 5. Dead waiter is excluded from oldest_unclaimed_age_s.
    drop(waiter_j);
    let health_dead_waiter = sp.health().unwrap();
    assert!(health_dead_waiter.oldest_unclaimed_age_s.is_empty());

    drop(waiter_a);
}
