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
    #[cfg(unix)]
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
    late_req.claim_deadline_unix_ms = now_unix_ms().saturating_sub(1);
    let waiter3 = spool.publish_request(slot3, &late_req).unwrap();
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
}
