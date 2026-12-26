#![cfg(unix)]

use agmi::spool::{OutputSchemaPayload, RequestPayload, SpoolDir, SpoolTask, now_unix_ms};
use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn agmi_bin(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agmi"));
    cmd.env("HOME", home)
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_CONFIG_HOME", home.join("missing-config-dir"))
        .env("XDG_DATA_HOME", home.join("missing-data-dir"));
    cmd
}

fn run_spool(home: &Path, args: &[&str]) -> Output {
    agmi_bin(home)
        .args(args)
        .output()
        .expect("spawn agmi spool")
}

fn sample_request(id: &str, now_ms: u64, budget_ms: u64) -> RequestPayload {
    RequestPayload {
        request_id: id.to_owned(),
        task: SpoolTask::Answer,
        prompt: "Write a clear answer.".to_owned(),
        policy: "Stay concise and factual.".to_owned(),
        output_schema: OutputSchemaPayload {
            name: "answer".to_owned(),
            schema: serde_json::json!({"type": "object"}),
        },
        expires_unix_ms: now_ms + budget_ms,
        claim_deadline_unix_ms: now_ms + budget_ms - 10_000,
    }
}

fn persistent_test_dir() -> tempfile::TempDir {
    let base = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|h| h.join(".cache"))
        .expect("HOME must be set for persistent spool test");
    std::fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("agmi-spool-cli-test-")
        .tempdir_in(&base)
        .expect("create persistent test dir")
}

#[test]
fn spool_cli_end_to_end_exit_codes_stdin_and_zero_config_touch() {
    let temp = persistent_test_dir();
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let spool_dir = temp.path().join("spool-live");
    let spool_str = spool_dir.to_str().unwrap();

    // 0. Ephemeral /tmp spool path is rejected with exit 2.
    let out = run_spool(
        &home,
        &[
            "spool",
            "init",
            "--spool-dir",
            "/tmp/agmi-ephemeral-must-fail",
        ],
    );
    assert_eq!(out.status.code(), Some(2));

    // 1. init with polling preset (works without any config.toml or SQLite DB)
    let out = run_spool(
        &home,
        &[
            "--json",
            "spool",
            "init",
            "--spool-dir",
            spool_str,
            "--preset",
            "polling",
            "--min-budget-seconds",
            "30",
            "--min-claim-seconds",
            "10",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["type"], "spool_init");
    assert_eq!(init_json["data"]["meta"]["slot_on_timeout"], "hold");

    // Verify no config or SQLite state was created under HOME.
    assert!(!home.join("missing-config-dir").exists());
    assert!(!home.join("missing-data-dir").exists());

    // 2. poll on empty spool exits 15 (idle) silently in human mode
    let out = run_spool(&home, &["spool", "poll", "--spool-dir", spool_str]);
    assert_eq!(out.status.code(), Some(15));
    assert!(out.stdout.is_empty());

    // 3. Publish a request as the waiter process
    let spool = SpoolDir::open(&spool_dir).unwrap();
    let slot = spool.preflight_reserve().unwrap();
    let req_id = "11111111-1111-4111-8111-111111111111";
    let req = sample_request(req_id, now_unix_ms(), 120_000);
    let (waiter, index_entry) = spool.publish_request(slot, &req).unwrap();

    // 4. poll now exits 0 with one wake line
    let out = run_spool(&home, &["spool", "poll", "--spool-dir", spool_str]);
    assert_eq!(out.status.code(), Some(0));
    let wake_line = String::from_utf8(out.stdout).unwrap();
    assert!(wake_line.starts_with("wake "));
    assert!(wake_line.contains(req_id));
    assert!(wake_line.contains("task=answer"));

    // 5. list succeeds and never leaks prompt text
    let out = run_spool(
        &home,
        &["--json", "spool", "list", "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(0));
    let list_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(list_stdout.contains(req_id));
    assert!(!list_stdout.contains("Write a clear answer."));

    // 6. claim --next writes 0600 claim file and never prints secret to stdout
    let claim_file = temp.path().join("claim.tok");
    let claim_str = claim_file.to_str().unwrap();
    let out = run_spool(
        &home,
        &[
            "spool",
            "claim",
            "--next",
            "--task",
            "answer",
            "--claim-file",
            claim_str,
            "--worker",
            "cli-worker",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let claim_secret = std::fs::read_to_string(&claim_file).unwrap();
    let claim_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!claim_stdout.contains(claim_secret.trim()));

    // 7. Idempotent claim retry with same --claim-file exits 0; another worker exits 10 (lost)
    let out = run_spool(
        &home,
        &[
            "spool",
            "claim",
            req_id,
            "--claim-file",
            claim_str,
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(0));

    let other_claim = temp.path().join("other.tok");
    let out = run_spool(
        &home,
        &[
            "spool",
            "claim",
            req_id,
            "--claim-file",
            other_claim.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(10));

    // 8. needed exits 0 while waiter is live; show with wrong claim exits 14; show with right claim exits 0
    let out = run_spool(
        &home,
        &["spool", "needed", req_id, "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(0));

    let bad_claim = temp.path().join("bad.tok");
    std::fs::write(&bad_claim, "deadbeef\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_claim, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = run_spool(
        &home,
        &[
            "spool",
            "show",
            req_id,
            "--claim-file",
            bad_claim.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(14));

    let out = run_spool(
        &home,
        &[
            "spool",
            "show",
            req_id,
            "--claim-file",
            claim_str,
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(shown["prompt"], "Write a clear answer.");

    // 9. respond via stdin (`--response-file -`) succeeds, waiter collects & tombstones,
    //    and replaying identical response post-tombstone is idempotent (exit 0) while
    //    different artifact exits 14 (conflict)!
    let mut child = agmi_bin(&home)
        .args([
            "spool",
            "respond",
            req_id,
            "--claim-file",
            claim_str,
            "--response-file",
            "-",
            "--spool-dir",
            spool_str,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"Final concise answer.")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    let collected = spool
        .waiter_try_collect_response(&waiter, &index_entry)
        .unwrap()
        .unwrap();
    assert_eq!(collected.artifact.as_deref(), Some("Final concise answer."));
    drop(waiter);

    let replay_file = temp.path().join("replay.txt");
    std::fs::write(&replay_file, "Final concise answer.").unwrap();
    let out = run_spool(
        &home,
        &[
            "spool",
            "respond",
            req_id,
            "--claim-file",
            claim_str,
            "--response-file",
            replay_file.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(0));

    let conflict_file = temp.path().join("conflict.txt");
    std::fs::write(&conflict_file, "Different answer.").unwrap();
    let out = run_spool(
        &home,
        &[
            "spool",
            "respond",
            req_id,
            "--claim-file",
            claim_str,
            "--response-file",
            conflict_file.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(14));

    // 10. needed on terminal request exits 12 (void); invalid UUID exits 2
    let out = run_spool(
        &home,
        &["spool", "needed", req_id, "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(12));

    let out = run_spool(
        &home,
        &["spool", "needed", "../bad-id", "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(2));

    // 11. Dead waiter -> claim exits 13 (gone); expired cutoff -> claim exits 11 (too_late)
    let slot2 = spool.preflight_reserve().unwrap();
    let id_gone = "22222222-2222-4222-8222-222222222222";
    let waiter2 = spool
        .publish_request(slot2, &sample_request(id_gone, now_unix_ms(), 120_000))
        .unwrap();
    drop(waiter2); // waiter gone!
    let claim2 = temp.path().join("claim2.tok");
    let out = run_spool(
        &home,
        &[
            "spool",
            "claim",
            id_gone,
            "--claim-file",
            claim2.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(13));

    let slot3 = spool.preflight_reserve().unwrap();
    let id_late = "33333333-3333-4333-8333-333333333333";
    let mut late_req = sample_request(id_late, now_unix_ms(), 30_000);
    late_req.claim_deadline_unix_ms = now_unix_ms().saturating_add(200);
    let waiter3 = spool.publish_request(slot3, &late_req).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let claim3 = temp.path().join("claim3.tok");
    let out = run_spool(
        &home,
        &[
            "spool",
            "claim",
            id_late,
            "--claim-file",
            claim3.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(out.status.code(), Some(11));
    drop(waiter3);

    // 12. repair, gc, health all exit 0 and report cleanly
    let out = run_spool(
        &home,
        &["--json", "spool", "repair", "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(0));
    let out = run_spool(&home, &["--json", "spool", "gc", "--spool-dir", spool_str]);
    assert_eq!(out.status.code(), Some(0));
    let out = run_spool(
        &home,
        &["--json", "spool", "health", "--spool-dir", spool_str],
    );
    assert_eq!(out.status.code(), Some(0));
    let health: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(health["data"]["active_requests"], 0);
    assert_eq!(health["data"]["corrupt_entries"], 0);
    assert!(health["data"].get("oldest_unclaimed_age_s").is_none());
}

#[test]
fn w5e_r1_root_spool_claim_preserves_config_and_respond_verifies_claim_before_reading_file() {
    let cache_base = dirs::home_dir().unwrap().join(".cache");
    std::fs::create_dir_all(&cache_base).unwrap();
    let temp = tempfile::Builder::new()
        .prefix("agmi-spool-root-")
        .tempdir_in(&cache_base)
        .unwrap();
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let root = temp.path().join("box");
    let root_str = root.to_str().unwrap();

    // Initialize both config.toml and spool under `--root $R`.
    let out = run_spool(
        &home,
        &["--root", root_str, "config", "init", "--no-mirror"],
    );
    assert!(out.status.success(), "{out:?}");
    let cfg_path = root.join("config.toml");
    let orig_cfg = std::fs::read(&cfg_path).unwrap();

    let out = run_spool(
        &home,
        &["--root", root_str, "spool", "init", "--preset", "polling"],
    );
    assert!(out.status.success(), "{out:?}");

    // Publish one live request and retain waiter.
    let spool = SpoolDir::open(&root.join("spool")).unwrap();
    let slot = spool.preflight_reserve().unwrap();
    let req_id = "44444444-4444-4444-8444-444444444444";
    let (waiter, _idx) = spool
        .publish_request(slot, &sample_request(req_id, now_unix_ms(), 900_000))
        .unwrap();

    // 1. Exact W5E-02 repro: `agmi --root "$R" spool claim --next --claim-file "$R/config.toml"`
    //    MUST refuse (exit 14) and preserve `config.toml` byte-for-byte.
    let bad_claim = run_spool(
        &home,
        &[
            "--root",
            root_str,
            "--json",
            "spool",
            "claim",
            "--next",
            "--claim-file",
            cfg_path.to_str().unwrap(),
        ],
    );
    assert_eq!(bad_claim.status.code(), Some(14), "{bad_claim:?}");
    let bv: Value = serde_json::from_slice(&bad_claim.stderr).unwrap();
    assert_eq!(bv["error"]["code"], "spool_claim_file_protected");
    assert_eq!(std::fs::read(&cfg_path).unwrap(), orig_cfg);

    // 2. `respond` with bad claim file MUST fail claim validation (exit 14) BEFORE opening `--response-file`.
    let wrong_claim = temp.path().join("missing.claim");
    let missing_resp = temp.path().join("does-not-exist.txt");
    let bad_resp = run_spool(
        &home,
        &[
            "--root",
            root_str,
            "--json",
            "spool",
            "respond",
            req_id,
            "--claim-file",
            wrong_claim.to_str().unwrap(),
            "--response-file",
            missing_resp.to_str().unwrap(),
        ],
    );
    assert_eq!(bad_resp.status.code(), Some(14), "{bad_resp:?}");
    let brv: Value = serde_json::from_slice(&bad_resp.stderr).unwrap();
    assert_eq!(brv["error"]["code"], "spool_claim_file_unreadable");

    // 3. Even with a valid claim, passing `config.toml` as `--response-file` is refused (exit 14).
    let good_claim = temp.path().join("worker.claim");
    let ok_claim = run_spool(
        &home,
        &[
            "--root",
            root_str,
            "spool",
            "claim",
            req_id,
            "--claim-file",
            good_claim.to_str().unwrap(),
        ],
    );
    assert!(ok_claim.status.success(), "{ok_claim:?}");
    let protected_resp = run_spool(
        &home,
        &[
            "--root",
            root_str,
            "--json",
            "spool",
            "respond",
            req_id,
            "--claim-file",
            good_claim.to_str().unwrap(),
            "--response-file",
            cfg_path.to_str().unwrap(),
        ],
    );
    assert_eq!(protected_resp.status.code(), Some(14), "{protected_resp:?}");
    let prv: Value = serde_json::from_slice(&protected_resp.stderr).unwrap();
    assert_eq!(prv["error"]["code"], "spool_response_file_protected");

    drop(waiter);
}

#[test]
fn competing_claim_after_respond_or_fail_exits_lost_and_preserves_owner_response() {
    let temp = persistent_test_dir();
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let spool_dir = temp.path().join("spool-live");
    let spool_str = spool_dir.to_str().unwrap();

    let init = run_spool(
        &home,
        &[
            "--json",
            "spool",
            "init",
            "--spool-dir",
            spool_str,
            "--preset",
            "polling",
            "--min-budget-seconds",
            "30",
            "--min-claim-seconds",
            "10",
        ],
    );
    assert_eq!(init.status.code(), Some(0), "{init:?}");

    let spool = SpoolDir::open(&spool_dir).unwrap();

    // Case 1: Competing claim after `spool respond` (before waiter collection) exits 10 (Lost),
    // never 1 (spool_evidence_corrupt), and the owner's response stays collectible.
    let slot1 = spool.preflight_reserve().unwrap();
    let req1 = "55555555-5555-4555-8555-555555555501";
    let (waiter1, idx1) = spool
        .publish_request(slot1, &sample_request(req1, now_unix_ms(), 120_000))
        .unwrap();
    let claim1 = temp.path().join("w1.claim");
    let c1 = run_spool(
        &home,
        &[
            "spool",
            "claim",
            req1,
            "--claim-file",
            claim1.to_str().unwrap(),
            "--worker",
            "w1",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(c1.status.code(), Some(0), "{c1:?}");

    let resp_file = temp.path().join("resp1.json");
    std::fs::write(&resp_file, r#"{"answer":"valid response"}"#).unwrap();
    let r1 = run_spool(
        &home,
        &[
            "spool",
            "respond",
            req1,
            "--claim-file",
            claim1.to_str().unwrap(),
            "--response-file",
            resp_file.to_str().unwrap(),
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(r1.status.code(), Some(0), "{r1:?}");

    let claim2 = temp.path().join("w2.claim");
    let c2 = run_spool(
        &home,
        &[
            "--json",
            "spool",
            "claim",
            req1,
            "--claim-file",
            claim2.to_str().unwrap(),
            "--worker",
            "w2",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(
        c2.status.code(),
        Some(10),
        "competing claim after respond must exit 10 (Lost): {c2:?}"
    );
    let c2_err: Value = serde_json::from_slice(&c2.stderr).unwrap();
    assert_eq!(c2_err["error"]["code"], "spool_claim_lost");

    let collected1 = spool
        .waiter_try_collect_response(&waiter1, &idx1)
        .unwrap()
        .expect("owner response must remain collectible after competing claim");
    assert_eq!(
        collected1.artifact.as_deref(),
        Some(r#"{"answer":"valid response"}"#)
    );
    drop(waiter1);

    // Case 2: Competing claim after `spool fail` (before waiter collection) ALSO exits 10 (Lost),
    // never 1 (spool_evidence_corrupt), and the owner's typed failure stays collectible.
    let slot2 = spool.preflight_reserve().unwrap();
    let req2 = "55555555-5555-4555-8555-555555555502";
    let (waiter2, idx2) = spool
        .publish_request(slot2, &sample_request(req2, now_unix_ms(), 120_000))
        .unwrap();
    let claim3 = temp.path().join("w3.claim");
    let c3 = run_spool(
        &home,
        &[
            "spool",
            "claim",
            req2,
            "--claim-file",
            claim3.to_str().unwrap(),
            "--worker",
            "w3",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(c3.status.code(), Some(0), "{c3:?}");

    let f3 = run_spool(
        &home,
        &[
            "spool",
            "fail",
            req2,
            "--claim-file",
            claim3.to_str().unwrap(),
            "--reason",
            "model_failed",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(f3.status.code(), Some(0), "{f3:?}");

    let claim4 = temp.path().join("w4.claim");
    let c4 = run_spool(
        &home,
        &[
            "--json",
            "spool",
            "claim",
            req2,
            "--claim-file",
            claim4.to_str().unwrap(),
            "--worker",
            "w4",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(
        c4.status.code(),
        Some(10),
        "competing claim after fail must exit 10 (Lost): {c4:?}"
    );
    let c4_err: Value = serde_json::from_slice(&c4.stderr).unwrap();
    assert_eq!(c4_err["error"]["code"], "spool_claim_lost");

    let collected2 = spool
        .waiter_try_collect_response(&waiter2, &idx2)
        .unwrap()
        .expect("owner typed failure must remain collectible after competing claim");
    assert_eq!(collected2.fail_reason.as_deref(), Some("model_failed"));
    drop(waiter2);

    // Case 3: Genuine corrupt/malformed response still fails closed with exit 1.
    let slot3 = spool.preflight_reserve().unwrap();
    let req3 = "55555555-5555-4555-8555-555555555503";
    let (waiter3, _idx3) = spool
        .publish_request(slot3, &sample_request(req3, now_unix_ms(), 120_000))
        .unwrap();
    let claim5 = temp.path().join("w5.claim");
    let c5 = run_spool(
        &home,
        &[
            "spool",
            "claim",
            req3,
            "--claim-file",
            claim5.to_str().unwrap(),
            "--worker",
            "w5",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(c5.status.code(), Some(0), "{c5:?}");
    std::fs::write(
        spool_dir.join("responses").join(format!("{req3}.json")),
        b"{",
    )
    .unwrap();
    let claim6 = temp.path().join("w6.claim");
    let c6 = run_spool(
        &home,
        &[
            "--json",
            "spool",
            "claim",
            req3,
            "--claim-file",
            claim6.to_str().unwrap(),
            "--worker",
            "w6",
            "--spool-dir",
            spool_str,
        ],
    );
    assert_eq!(
        c6.status.code(),
        Some(1),
        "genuinely malformed response must still fail closed with exit 1: {c6:?}"
    );
    drop(waiter3);
}
