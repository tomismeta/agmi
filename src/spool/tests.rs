use super::*;
use serde_json::{Value, json};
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

fn pending(spool: &SpoolDir) -> (WaiterGuard, IndexEntry) {
    let id = new_uuid_v4().unwrap();
    spool
        .publish_request(
            spool.preflight_reserve().unwrap(),
            &test_payload(&id, SpoolTask::Answer, 900_000, 60_000),
        )
        .unwrap()
}

fn claim_id(spool: &SpoolDir, id: &str, path: &Path) {
    spool
        .claim(ClaimSelector::Id(id.to_owned()), path, "worker")
        .unwrap();
}

#[test]
fn foreign_proofs_and_signing_secrets_cannot_be_replaced() {
    let (dir, a) = make_spool(SpoolPreset::Webhook);
    let (_other, b) = make_spool(SpoolPreset::Webhook);
    let (wa, _) = pending(&a);
    let (wb, _) = pending(&b);
    let proof = dir.path().join("worker.claim");
    claim_id(&a, wa.request_id(), &proof);
    let before = fs::read(&proof).unwrap();
    let secret = dir.path().join("spool-webhook.secret");
    fs::write(&secret, "a".repeat(64)).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    for (file, reason) in [
        (&proof, "spool_claim_file_exists"),
        (&secret, "spool_claim_file_protected"),
    ] {
        let err = b
            .claim(ClaimSelector::Next { task: None }, file, "worker-b")
            .unwrap_err();
        assert_eq!(err.reason, reason);
    }
    assert_eq!(fs::read(&proof).unwrap(), before);
    assert_eq!(fs::read_to_string(secret).unwrap(), "a".repeat(64));
    assert!(a.verify_claim(wa.request_id(), &proof).is_ok());
    assert!(!b.is_claimed(wb.request_id()).unwrap());
}

#[test]
fn corrupt_index_is_not_idle_or_claimable() {
    let (dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    let path = spool
        .path()
        .join("index")
        .join(format!("{}.json", idx.request_id));
    fs::write(&path, b"{").unwrap();
    for reason in ["spool_index_corrupt", "spool_index_read_failed"] {
        assert_eq!(spool.list().unwrap().corrupt_entries, 1);
        let (exit, poll) = spool.poll(false).unwrap();
        assert_eq!(exit, SpoolExit::Internal);
        assert_eq!(poll.corrupt_entries, 1);
        assert_eq!(poll.reason.as_deref(), Some("corrupt_entries"));
        assert_eq!(spool.health().unwrap().corrupt_entries, 1);
        assert_eq!(
            spool
                .claim(
                    ClaimSelector::Next { task: None },
                    &dir.path().join("claim"),
                    "worker"
                )
                .unwrap_err()
                .reason,
            reason
        );
        if reason == "spool_index_corrupt" {
            fs::remove_file(&path).unwrap();
        }
    }
    drop(waiter);
    assert_eq!(spool.repair().unwrap().corrupt_entries, 1);
    assert!(
        !spool
            .path()
            .join("tombstones")
            .join(&idx.request_id)
            .exists()
    );
}

#[test]
fn next_rejects_unsafe_proof_before_dead_waiter_cleanup() {
    let (dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    drop(waiter);
    let dest = dir.path().join("notes");
    fs::write(&dest, b"private notes").unwrap();
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
    let err = spool
        .claim(ClaimSelector::Next { task: None }, &dest, "worker")
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
    assert!(!spool.path().join("claims").join(&idx.request_id).exists());
    assert!(
        spool
            .path()
            .join("requests")
            .join(format!("{}.json", idx.request_id))
            .exists()
    );
    assert_eq!(spool.repair().unwrap().voided_unclaimed, 1);
}

#[test]
fn abandon_requires_real_expired_claim_and_dead_waiter() {
    let (dir, spool) = make_spool(SpoolPreset::Polling);
    let fabricated = new_uuid_v4().unwrap();
    assert_eq!(
        spool.abandon(&fabricated, true).unwrap_err().exit,
        SpoolExit::Gone
    );
    assert!(!spool.path().join("tombstones").join(fabricated).exists());
    let (waiter, mut idx) = pending(&spool);
    let id = &idx.request_id;
    let proof = dir.path().join("claim");
    claim_id(&spool, id, &proof);
    assert_eq!(
        spool.abandon(id, true).unwrap_err().exit,
        SpoolExit::Conflict
    );
    assert_eq!(spool.preflight_reserve().unwrap_err().reason, "spool_busy");
    drop(waiter);
    assert_eq!(
        spool.abandon(id, true).unwrap_err().exit,
        SpoolExit::Conflict
    );
    idx.expires_unix_ms = 1;
    fs::write(
        spool.path().join("index").join(format!("{id}.json")),
        serde_json::to_vec(&idx).unwrap(),
    )
    .unwrap();
    let receipt = spool.abandon(id, true).unwrap();
    assert_eq!(receipt.status, TombstoneStatus::Abandoned);
    assert_eq!(spool.abandon(id, true).unwrap(), receipt);
}

#[test]
fn collection_requires_bound_claim_digest_shape_and_consistent_receipt() {
    let (dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    let id = waiter.request_id();
    let proof = dir.path().join("claim");
    assert!(spool.needed(id).is_err());
    claim_id(&spool, id, &proof);
    let valid = spool
        .respond(id, &proof, "answer".into(), false, None)
        .unwrap();
    assert!(spool.needed(id).is_err());
    let response = spool.path().join("responses").join(format!("{id}.json"));
    let claim = spool.path().join("claims").join(id);
    let tomb = spool.path().join("tombstones").join(id);
    let claim_bytes = fs::read(&claim).unwrap();
    let mut unbound = valid.clone();
    unbound.request_id = new_uuid_v4().unwrap();
    let mut altered = valid.clone();
    altered.artifact = Some("tampered".into());
    let mut malformed = valid.clone();
    malformed.fail_reason = Some("inconsistent".into());
    malformed.response_sha256 = compute_response_sha256(&ResponseDigestInput {
        request_id: id,
        payload_sha256: &idx.payload_sha256,
        kind: ResponseKind::Ok,
        artifact: malformed.artifact.as_deref(),
        fail_reason: malformed.fail_reason.as_deref(),
        tools_used: false,
        fallback_used: false,
        run_id: None,
    });
    for bad in [unbound, altered, malformed] {
        fs::write(&response, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(spool.waiter_try_collect_response(&waiter, &idx).is_err());
        assert!(!tomb.exists());
    }
    fs::write(&response, serde_json::to_vec(&valid).unwrap()).unwrap();
    fs::remove_file(&claim).unwrap();
    assert!(spool.waiter_try_collect_response(&waiter, &idx).is_err());
    assert!(!tomb.exists());
    let mut mismatched: Value = serde_json::from_slice(&claim_bytes).unwrap();
    mismatched["payload_sha256"] = json!("f".repeat(64));
    fs::write(&claim, serde_json::to_vec(&mismatched).unwrap()).unwrap();
    assert!(spool.waiter_try_collect_response(&waiter, &idx).is_err());
    assert!(!tomb.exists());
    fs::write(&claim, claim_bytes).unwrap();
    fs::write(&tomb, b"{").unwrap();
    assert!(spool.waiter_try_collect_response(&waiter, &idx).is_err());
    assert_eq!(fs::read(&tomb).unwrap(), b"{");
    assert!(spool.show(id, &proof).is_ok());
}

#[test]
fn bad_response_quarantines_one_slot_and_allows_explicit_recovery() {
    for oversized in [false, true] {
        let dir = persistent_test_dir();
        let path = dir.path().join("spool");
        let mut settings = SpoolPreset::Webhook.defaults();
        settings.slots = NonZeroU32::new(2).unwrap();
        init_spool_for_test(&path, settings).unwrap();
        let spool = SpoolDir::open_for_test(&path).unwrap();
        let (bad, mut idx) = pending(&spool);
        let (good, other) = pending(&spool);
        let id = &idx.request_id;
        claim_id(&spool, id, &dir.path().join("worker"));
        let response = path.join("responses").join(format!("{id}.json"));
        if oversized {
            fs::File::create(&response)
                .unwrap()
                .set_len(MAX_RESPONSE_FILE_BYTES as u64 + 1)
                .unwrap();
        } else {
            fs::create_dir(&response).unwrap();
        }
        assert!(spool.waiter_try_collect_response(&bad, &idx).is_err());
        drop((bad, good));
        idx.expires_unix_ms = 1;
        fs::write(
            path.join("index").join(format!("{id}.json")),
            serde_json::to_vec(&idx).unwrap(),
        )
        .unwrap();
        let report = spool.repair().unwrap();
        assert_eq!(report.corrupt_entries, 1);
        assert_eq!(report.voided_unclaimed, 1);
        assert!(path.join("tombstones").join(other.request_id).exists());
        assert_eq!(spool.health().unwrap().corrupt_entries, 1);
        let slot = spool.preflight_reserve().unwrap();
        assert_eq!(spool.preflight_reserve().unwrap_err().reason, "spool_busy");
        assert_eq!(
            spool.abandon(id, true).unwrap().status,
            TombstoneStatus::Abandoned
        );
        drop(slot);
    }
}

#[test]
fn init_and_gc_leave_unrelated_files_and_modes_untouched() {
    let (dir, spool) = make_spool(SpoolPreset::Webhook);
    let unrelated = dir.path().join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(unrelated.join("notes"), b"keep").unwrap();
    assert_eq!(
        init_spool_for_test(&unrelated, SpoolPreset::Webhook.defaults())
            .unwrap_err()
            .exit,
        SpoolExit::Conflict
    );
    assert_eq!(
        fs::metadata(&unrelated).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(fs::read_dir(&unrelated).unwrap().count(), 1);
    let temp = spool.path().join(".tmp");
    let keep = temp.join(".unknown-12-3-0123456789abcdef.tmp");
    let staged = temp.join(".req-12-3-0123456789abcdef.tmp");
    fs::write(&keep, b"keep").unwrap();
    fs::write(&staged, b"stage").unwrap();
    fs::File::open(&staged)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    fs::File::open(&keep)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(spool.gc(0, 0, 60).unwrap().pruned_tmp, 1);
    assert!(!staged.exists());
    assert_eq!(fs::read(keep).unwrap(), b"keep");
}

#[test]
fn delayed_response_cannot_recreate_retired_evidence_after_gc() {
    let (dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    let id = &idx.request_id;
    let proof = dir.path().join("claim");
    claim_id(&spool, id, &proof);
    let record = spool
        .respond(id, &proof, "answer".into(), false, None)
        .unwrap();
    let hash = sha256_hex(fs::read_to_string(&proof).unwrap().trim().as_bytes());
    spool
        .waiter_try_collect_response(&waiter, &idx)
        .unwrap()
        .unwrap();
    drop(waiter);
    assert_eq!(spool.gc(0, 0, 0).unwrap().pruned_ids, 1);
    assert_eq!(
        spool.commit_response(record, &hash).unwrap_err().exit,
        SpoolExit::Conflict
    );
    assert!(
        !spool
            .path()
            .join("responses")
            .join(format!("{id}.json"))
            .exists()
    );
    assert!(!spool.path().join("tombstones").join(id).exists());
}

#[test]
fn gc_dependency_failure_preserves_terminal_fence_and_retries() {
    let (_dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    assert!(
        spool
            .waiter_try_void(&waiter, &idx, VoidReason::Withdrawn)
            .unwrap()
    );
    drop(waiter);
    let id = &idx.request_id;
    let tomb = spool.path().join("tombstones").join(id);
    let dep = spool.path().join("responses").join(format!("{id}.json"));
    let index = spool.path().join("index").join(format!("{id}.json"));
    fs::write(&index, serde_json::to_vec(&idx).unwrap()).unwrap();
    fs::create_dir(&dep).unwrap();
    assert_eq!(spool.gc(0, 0, 0).unwrap_err().reason, "spool_unlink_failed");
    assert!(tomb.exists());
    fs::remove_dir(dep).unwrap();
    assert_eq!(spool.gc(0, 0, 0).unwrap().pruned_ids, 1);
    assert!(!index.exists());
    assert!(!tomb.exists());
}

#[test]
fn webhook_health_never_projects_transport_details() {
    let (_dir, spool) = make_spool(SpoolPreset::Webhook);
    let path = spool.path().join(".last-webhook.json");
    let raw = json!({
        "request_id": new_uuid_v4().unwrap(), "attempt": 2, "ok": false, "at_ms": 123,
        "error": "request failed for /SECRET?token=SECRET", "details": "SECRET",
    });
    spool.record_webhook_status(raw.clone()).unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("SECRET"));
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let status = spool.health().unwrap().last_webhook_status.unwrap();
    assert!(!status.to_string().contains("SECRET"));
    assert_eq!(status["error"], "request_failed");
    assert_eq!(status["at_ms"], 123);
    fs::write(&path, b"{").unwrap();
    assert_eq!(
        spool.health().unwrap().last_webhook_status.unwrap()["error"],
        "corrupt"
    );
}

#[test]
fn publication_rechecks_cutoffs_and_cleans_previsibility_evidence() {
    let (_dir, spool) = make_spool(SpoolPreset::Webhook);
    let now = std::time::Instant::now();
    for (claim, admit, reason) in [
        (Some(now), None, "spool_request_expired"),
        (None, Some(now), "model_launch_no_longer_current"),
    ] {
        let id = new_uuid_v4().unwrap();
        let payload = test_payload(&id, SpoolTask::Answer, 900_000, 60_000);
        let err = spool
            .publish_request_before(spool.preflight_reserve().unwrap(), &payload, claim, admit)
            .unwrap_err();
        assert_eq!(err.reason, reason);
        for sub in [".tmp", "requests", "index", "waiters"] {
            assert_eq!(fs::read_dir(spool.path().join(sub)).unwrap().count(), 0);
        }
    }
}

#[test]
fn repair_only_removes_uncontested_dead_orphans() {
    let (_dir, spool) = make_spool(SpoolPreset::Polling);
    let (waiter, idx) = pending(&spool);
    let id = &idx.request_id;
    let name = format!("{id}.json");
    let index = spool.path().join("index").join(&name);
    let lock = spool.path().join("waiters").join(format!("{id}.lock"));
    let claim = spool.path().join("claims").join(id);
    fs::remove_file(spool.path().join("requests").join(&name)).unwrap();
    assert_eq!(spool.repair().unwrap().repaired_orphans, 0);
    assert!(index.exists() && lock.exists());
    drop(waiter);
    fs::write(&claim, b"{").unwrap();
    assert_eq!(spool.repair().unwrap().repaired_orphans, 0);
    assert!(index.exists() && lock.exists());
    fs::remove_file(claim).unwrap();
    assert_eq!(spool.repair().unwrap().repaired_orphans, 1);
    assert!(!index.exists() && !lock.exists());
}

#[test]
fn live_controller_refuses_busy_lock_without_fabricating_void() {
    let (_dir, spool) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&spool);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(spool.path().join(".lock"))
        .unwrap();
    assert!(crate::os::files::try_lock_exclusive(&lock).unwrap());
    assert_eq!(
        spool
            .waiter_try_void(&waiter, &idx, VoidReason::Withdrawn)
            .unwrap_err()
            .reason,
        "spool_busy"
    );
    assert!(!spool.path().join("claims").join(&idx.request_id).exists());
    drop(lock);
    assert!(
        spool
            .waiter_try_void(&waiter, &idx, VoidReason::Withdrawn)
            .unwrap()
    );
}

#[test]
fn malformed_identity_is_not_absent() {
    let (_dir, spool) = make_spool(SpoolPreset::Webhook);
    assert!(
        read_spool_identity_if_present(&spool.path().join("missing"))
            .unwrap()
            .is_none()
    );
    fs::write(spool.path().join("spool.json"), b"{").unwrap();
    assert_eq!(
        read_spool_identity_if_present(spool.path())
            .unwrap_err()
            .reason,
        "spool_meta_invalid"
    );
}

#[test]
fn foreign_guards_and_mismatched_indexes_cannot_mutate_another_request() {
    let (_dir_a, a) = make_spool(SpoolPreset::Webhook);
    let (_dir_b, b) = make_spool(SpoolPreset::Webhook);
    let (waiter, idx) = pending(&a);
    let payload = test_payload(&idx.request_id, SpoolTask::Answer, 900_000, 60_000);
    assert_eq!(
        a.publish_request(b.preflight_reserve().unwrap(), &payload)
            .unwrap_err()
            .reason,
        "spool_guard_mismatch"
    );
    assert_eq!(
        b.waiter_try_void(&waiter, &idx, VoidReason::Withdrawn)
            .unwrap_err()
            .reason,
        "spool_guard_mismatch"
    );
    let mut wrong = idx.clone();
    wrong.task = SpoolTask::Judge;
    assert_eq!(
        a.waiter_try_collect_response(&waiter, &wrong)
            .unwrap_err()
            .reason,
        "spool_guard_mismatch"
    );
    assert!(
        a.waiter_try_void(&waiter, &idx, VoidReason::Withdrawn)
            .unwrap()
    );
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
        "550E8400-E29B-41D4-A716-446655440000",
        "550e8400-e29b-11d4-a716-446655440000",
        "550e8400-e29b-41d4-0716-446655440000",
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

    let (exit, report) = spool.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Idle);
    assert_eq!(report.action, "silent");
    assert_eq!(report.reason.as_deref(), Some("idle"));

    let slot = spool.preflight_reserve().unwrap();
    let id = new_uuid_v4().unwrap();
    let payload = test_payload(&id, SpoolTask::Judge, 300_000, 60_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();

    let listed = spool.list().unwrap();
    assert_eq!(listed.active_claimed, 0);
    assert_eq!(listed.requests.len(), 1);
    assert_eq!(listed.requests[0].task, SpoolTask::Judge);
    assert_eq!(listed.requests[0].state, "unclaimed");

    let (exit, wake) = spool.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Ok);
    assert_eq!(wake.action, "wake");
    assert_eq!(wake.request_id.as_deref(), Some(id.as_str()));

    assert_eq!(
        spool.show(&id, &claim_file).unwrap_err().exit,
        SpoolExit::Conflict
    );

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

    let other_claim = tmp.path().join("worker/claim2");
    assert_eq!(
        spool
            .claim(ClaimSelector::Id(id.clone()), &other_claim, "worker-b")
            .unwrap_err()
            .exit,
        SpoolExit::Lost
    );
    assert!(!other_claim.exists());

    let shown = spool.show(&id, &claim_file).unwrap();
    let decoded: RequestPayload = serde_json::from_slice(&shown).unwrap();
    assert_eq!(decoded.prompt, "untrusted prompt body");

    spool.needed(&id).unwrap();

    let first_resp = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    let replay_resp = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    assert_eq!(first_resp.response_sha256, replay_resp.response_sha256);

    assert_eq!(
        spool
            .respond(&id, &claim_file, r#"{"score":0}"#.into(), false, None)
            .unwrap_err()
            .exit,
        SpoolExit::Conflict
    );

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

    let post_tomb = spool
        .respond(&id, &claim_file, r#"{"score":3}"#.into(), false, None)
        .unwrap();
    assert_eq!(post_tomb.response_sha256, first_resp.response_sha256);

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
        let tomb: TombstoneRecord =
            serde_json::from_slice(&fs::read(spool.path().join("tombstones").join(&id)).unwrap())
                .unwrap();
        assert_eq!(tomb.status, TombstoneStatus::Late);
        assert!(tomb.response_sha256.is_some());
    }
}

#[test]
fn slot_on_timeout_free_vs_hold_and_corrupt_claim_abandon() {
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
    let payload = test_payload(&id, SpoolTask::Answer, 10_000, 1_000);
    let (waiter, index) = spool.publish_request(slot, &payload).unwrap();

    assert_eq!(
        spool
            .claim(ClaimSelector::Id(id.clone()), &claim_file, "worker-a")
            .unwrap_err()
            .exit,
        SpoolExit::TooLate
    );

    assert!(
        spool
            .waiter_try_void(&waiter, &index, VoidReason::ExpiredUnclaimed)
            .unwrap()
    );
    drop(waiter);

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

    let start = std::time::Instant::now();
    let h = spool.health().unwrap();
    assert_eq!(h.active_requests, 0);
    assert!(start.elapsed() < std::time::Duration::from_millis(50));

    let gc = spool.gc(30, 10, 3_600).unwrap();
    assert_eq!(gc.pruned_ids, 40);
    assert_eq!(gc.retained_tombstones, 10);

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

    let wait_ms = index.expires_unix_ms.saturating_sub(now_unix_ms()) + 20;
    std::thread::sleep(std::time::Duration::from_millis(wait_ms));
    spool
        .respond(&id, &claim_file, "late answer".into(), false, None)
        .unwrap();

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

    let first = spool
        .respond(&id, &claim_file, "acknowledged answer".into(), false, None)
        .unwrap();
    drop(waiter);
    let wait_ms = index.expires_unix_ms.saturating_sub(now_unix_ms()) + 20;
    std::thread::sleep(std::time::Duration::from_millis(wait_ms));

    let tomb = spool.abandon(&id, true).unwrap();
    assert_eq!(tomb.status, TombstoneStatus::Late);
    assert_eq!(
        tomb.response_sha256.as_deref(),
        Some(first.response_sha256.as_str())
    );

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

    let claimed_a = spool
        .claim(ClaimSelector::Id(id_a.clone()), &shared_claim, "worker-a")
        .unwrap();
    assert_eq!(claimed_a.request_id, id_a);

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

    let slot = sp.preflight_reserve().unwrap();
    let reserved = sp.drain_probe().unwrap();
    assert_eq!(reserved.active_requests, 0);
    assert_eq!(reserved.held_slots, 1);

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

    let cfg_path = dir.path().join("config.toml");
    let cfg_bytes = b"# precious controller config\nstate_dir = \"state\"\n";
    std::fs::write(&cfg_path, cfg_bytes).unwrap();
    let err = sp
        .claim(ClaimSelector::Next { task: None }, &cfg_path, "worker-a")
        .unwrap_err();
    assert_eq!(err.exit, SpoolExit::Conflict);
    assert_eq!(err.reason, "spool_claim_file_protected");
    assert_eq!(std::fs::read(&cfg_path).unwrap(), cfg_bytes);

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
    assert!(sp.verify_claim(&req_id, &claim_path).is_ok());
    assert!(
        sp.respond(&req_id, &claim_path, "answer one".into(), false, None)
            .is_ok()
    );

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

    let slot_j = sp.preflight_reserve().unwrap();
    let judge_id = new_uuid_v4().unwrap();
    let judge_req = test_payload(&judge_id, SpoolTask::Judge, 300_000, 120_000);
    let (waiter_j, _idx_j) = sp.publish_request(slot_j, &judge_req).unwrap();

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

    let (exit, polled) = sp.poll(false).unwrap();
    assert_eq!(exit, SpoolExit::Ok);
    assert_eq!(polled.request_id.as_deref(), Some(answer_id.as_str()));
    assert_eq!(polled.task, Some(SpoolTask::Answer));

    let claim_a = dir.path().join("claim-a.tok");
    let claimed = sp
        .claim(ClaimSelector::Next { task: None }, &claim_a, "worker-a")
        .unwrap();
    assert_eq!(claimed.request_id, answer_id);

    let health_after = sp.health().unwrap();
    assert!(!health_after.oldest_unclaimed_age_s.contains_key("answer"));
    assert!(health_after.oldest_unclaimed_age_s.contains_key("judge"));

    let (exit2, polled2) = sp.poll(false).unwrap();
    assert_eq!(exit2, SpoolExit::Ok);
    assert_eq!(polled2.request_id.as_deref(), Some(judge_id.as_str()));
    assert_eq!(polled2.task, Some(SpoolTask::Judge));

    drop(waiter_j);
    let health_dead_waiter = sp.health().unwrap();
    assert!(health_dead_waiter.oldest_unclaimed_age_s.is_empty());

    drop(waiter_a);
}
