use super::*;

#[test]
fn canonical_check_report_actions_do_not_fall_back_to_doctor_or_repeat_check() {
    for (kind, argv, authorization) in [
        ("update", json!(["agmi", "update"]), true),
        ("check", json!(["agmi", "update", "--check"]), false),
        (
            "inspect_service",
            json!(["agmi", "service", "status"]),
            false,
        ),
    ] {
        let mut report = json!({
            "success":true, "discovery_success":true,
            "update":{"check":true,"status":"available","reason":"verified"},
            "release_advisory":{"availability":"available","freshness":"fresh",
                "next_action":{"kind":kind,"argv":argv},"installability":"not_assessed"}
        });
        update_actions(&mut report, None);
        assert_eq!(
            report["next_actions"],
            json!([cli_error::action(
                None,
                match kind {
                    "update" => &["update"][..],
                    "check" => &["update", "--check"][..],
                    _ => &["service", "status"][..],
                },
                authorization,
            )])
        );
        assert_eq!(report["next_actions"][0]["argv"], argv);
    }
    for kind in ["use_install_owner", "unavailable"] {
        let mut report = json!({"update":{"check":true,"status":"unknown"},
                "release_advisory":{"next_action":{"kind":kind}}});
        update_actions(&mut report, None);
        assert_eq!(report["next_actions"][0]["kind"], "instruction");
        assert_eq!(report["next_actions"][0]["authorization_required"], false);
        assert!(report["next_actions"][0]["argv"].is_null());
    }
}

#[test]
fn unavailable_update_repair_does_not_rebind_readiness_actions() {
    let readiness = json!({
        "checked_at":100,
        "intervention":{"status":"operator_required","next_action":"resume",
            "controller":{"owner":"managed","state":"running","run_mode":"continuous","ready":true}},
        "work":{"judge":{"intervention":{"status":"automatic_recovery","next_at":120}}}
    });
    let mut report = json!({"update":{"status":"updated"},
            "repair":{"receipt_status":"unavailable","outcome":"unknown"},
            "readiness":readiness});

    let mut complete = report.clone();
    complete["repair"]["receipt_status"] = json!("complete");
    update_actions(&mut complete, None);
    assert_eq!(
        complete["readiness"]["next_actions"][0]["argv"],
        json!(["agmi", "resume"])
    );
    assert_eq!(
        complete["readiness"]["work"]["judge"]["next_actions"][0]["kind"],
        "wait"
    );

    let config = Path::new("/etc/agmi/operator.toml");
    update_actions(&mut report, Some(config));
    assert_eq!(report["readiness"], readiness);
    let actions = report["next_actions"].as_array().unwrap();
    assert_eq!(actions[0]["kind"], "instruction");
    assert!(
        actions[0]["message"]
            .as_str()
            .unwrap()
            .contains("Repair receipt unavailable")
    );
    assert_eq!(
        actions[1],
        cli_error::action(Some(config), &["status"], false)
    );
    assert_eq!(
        actions[2],
        cli_error::action(Some(config), &["operations", "list"], false)
    );
    assert!(
        actions
            .iter()
            .all(|action| action["disposition"] == "inspect")
    );
}

#[test]
fn update_continuations_preserve_exact_approval_without_automatic_risk_consent() {
    for status in ["decision_required", "recovery_required"] {
        let release = format!("r-{}", "a".repeat(64));
        let token = format!("agmi.atomic-migration.v1:{}", "b".repeat(64));
        let mut report = json!({
            "update": {"status": status},
            "private": status == "decision_required",
            "preview": if status == "decision_required" { json!({"request": {}}) } else { Value::Null },
            "migration": {
                "phase": if status == "decision_required" { "prepared" } else { "recovery_required" },
                "release_id": release,
                "token": token,
                "risk_change_required": true,
                "pending": status == "recovery_required"
            }
        });
        update_actions(&mut report, None);
        let actions = report["next_actions"].as_array().unwrap();
        assert!(
            !actions
                .iter()
                .any(|action| action["kind"] == "command"
                    && action["authorization_required"] == true)
        );
        let instruction = actions
            .iter()
            .find(|action| {
                action["kind"] == "instruction" && action["authorization_required"] == true
            })
            .unwrap();
        let message = instruction["message"].as_str().unwrap();
        assert!(message.contains("Only after separate review and explicit approval"));
        assert!(message.contains(&format!("--release {release}")));
        assert!(message.contains(&format!("--expected-token {token}")));
        assert!(message.contains(&format!("--accept-risk-change {token}")));
        assert_eq!(
            message.contains("--proposal request.json"),
            status == "decision_required"
        );
    }
}

#[test]
fn expected_release_accepts_either_explicit_update_source() {
    let release = format!("r-{}", "a".repeat(64));
    for source in [
        vec!["--release", release.as_str()],
        vec!["--binary", "/candidate", "--sha256", &release[2..]],
    ] {
        let mut arguments = vec!["agmi", "update", "--expected-release", release.as_str()];
        arguments.extend(source);
        let cli = Cli::try_parse_from(arguments).unwrap();
        assert!(matches!(
            cli.command,
            Command::Update { expected_release: Some(expected), .. } if expected == release
        ));
    }
}

#[test]
fn completed_historical_recovery_never_repeats_old_approval_or_offers_activation() {
    let release = format!("r-{}", "a".repeat(64));
    let token = format!("agmi.atomic-migration.v1:{}", "b".repeat(64));
    for adoption in [false, true] {
        let mut report = json!({"update":{"status":"recovery_required"},
                "migration":{"phase":"complete","pending":false,"release_id":release,"token":token,
                    "target_journal_format":if adoption {4} else {3},
                    "further_migration_required":!adoption,
                    "recovery_prerequisite":if adoption {Some("authority_adoption")} else {None}}});
        update_actions(&mut report, None);
        assert!(!migration_can_offer_activation(&report));
        let actions = report["next_actions"].as_array().unwrap();
        assert!(
            !actions
                .iter()
                .filter_map(|action| action["argv"].as_array())
                .any(|argv| argv.contains(&json!("--expected-token")))
        );
        if adoption {
            assert!(
                actions
                    .iter()
                    .any(|action| action["argv"] == json!(["agmi", "recover", "adopt", "--help"]))
            );
        } else {
            assert!(actions.iter().any(
                    |action| action["argv"] == json!(["agmi", "update", "--release", release])
                ));
        }
    }
    let mut completed = json!({"migration":{"phase":"complete","pending":false,
            "target_journal_format":agmi::journal::CURRENT_JOURNAL_FORMAT,
            "further_migration_required":false,"recovery_prerequisite":null}});
    assert!(migration_can_offer_activation(&completed));
    let mut older_target = completed.clone();
    older_target["migration"]["target_journal_format"] = json!(4);
    assert!(!migration_can_offer_activation(&older_target));
    completed["migration"]
        .as_object_mut()
        .unwrap()
        .remove("recovery_prerequisite");
    assert!(!migration_can_offer_activation(&completed));
}

#[test]
fn compact_diagnostics_preserves_essentials_without_mutating_internal_evidence() {
    let full = json!({
        "last_reported_build":{"version":"fixture"},
        "writer_authority":{"state":"anchored","recovery_prerequisite":null},
        "effective_runtime":{"policy":{"capabilities":{"answer":{"preparation":{"max_attempts_per_work":"unbounded"}}}}},
        "observations":{"answer":{"epoch":7}},
        "work":{"answer":{"phase":"observing","admission":{"allowed":true,"own_count":2000,"own_limit":"unbounded","blocker_ids":[1,2],"historical_unknown_answers":[1,2]}}},
        "intervention":{"unattended":true},
        "pending_work":[{"model_attempt":{"producer":{"requested":{}}}}],
        "captured_work":[],
        "reads":[{},{}]
    });
    let mut compact = full.clone();
    health::compact_diagnostics(&mut compact);
    assert_eq!(compact["last_reported_build"]["version"], "fixture");
    assert_eq!(compact["writer_authority"]["state"], "anchored");
    assert!(compact["writer_authority"]["recovery_prerequisite"].is_null());
    assert_eq!(compact["observations"]["answer"]["epoch"], 7);
    assert_eq!(compact["intervention"]["unattended"], true);
    assert!(compact["effective_runtime"].get("policy").is_none());
    assert_eq!(compact["pending_work_count"], 1);
    assert_eq!(compact["reads_count"], 2);
    assert!(compact.get("pending_work").is_none());
    let admission = &compact["work"]["answer"]["admission"];
    assert_eq!(admission["blocker_ids"], json!([1, 2]));
    assert!(admission.get("historical_unknown_answers").is_none());
    assert_eq!(compact["work"]["answer"]["admission"]["own_count"], 2000);
    assert!(full["pending_work"][0]["model_attempt"].is_object());
}

#[test]
fn refusal_resolution_requires_explicit_preview_approval_and_excludes_bound_recovery() {
    for arguments in [
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
            "--dry-run",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
            "--apply",
            "token",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--job-id",
            "bound",
        ],
    ] {
        assert!(Cli::try_parse_from(arguments).is_ok());
    }
    for arguments in [
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--apply",
            "token",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--dry-run",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
            "--dry-run",
            "--apply",
            "token",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
            "--job-id",
            "bound",
        ],
        vec![
            "agmi",
            "recover",
            "resolve",
            "--operation",
            "1",
            "--refusal",
            "--txid",
            "bound",
        ],
    ] {
        assert!(Cli::try_parse_from(arguments).is_err());
    }
}

#[test]
fn operator_cli_flags_validate_bounds_and_conflicts() {
    // status --watch and --interval (both human and --json NDJSON mode)
    let cli = Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "5"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Status {
            watch: true,
            interval: 5,
            ..
        }
    ));
    let cli_before = Cli::try_parse_from(["agmi", "--json", "status", "--watch"]).unwrap();
    assert!(cli_before.json);
    assert!(matches!(
        cli_before.command,
        Command::Status { watch: true, .. }
    ));
    let cli_after = Cli::try_parse_from(["agmi", "status", "--watch", "--json"]).unwrap();
    assert!(cli_after.json);
    assert!(matches!(
        cli_after.command,
        Command::Status { watch: true, .. }
    ));
    // status --brief conflicts with --verbose and --watch
    let cli_brief = Cli::try_parse_from(["agmi", "status", "--brief"]).unwrap();
    assert!(matches!(
        cli_brief.command,
        Command::Status {
            brief: true,
            verbose: false,
            watch: false,
            ..
        }
    ));
    assert!(Cli::try_parse_from(["agmi", "status", "--brief", "--verbose"]).is_err());
    assert!(Cli::try_parse_from(["agmi", "status", "--brief", "--watch"]).is_err());

    // interval bounds
    assert!(Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "0"]).is_err());
    assert!(Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "301"]).is_err());

    // operations list --epoch, --since, --unacknowledged
    let cli = Cli::try_parse_from([
        "agmi",
        "operations",
        "list",
        "--epoch",
        "420",
        "--since",
        "6h",
        "--unacknowledged",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Command::Operations {
            command: OperationsCommand::List {
                epoch: Some(420),
                since: Some(_),
                unacknowledged: true,
                ..
            }
        }
    ));

    // releases list & prune bounds (--keep >= 2)
    assert!(Cli::try_parse_from(["agmi", "releases", "list"]).is_ok());
    assert!(Cli::try_parse_from(["agmi", "releases", "prune", "--keep", "1"]).is_err());
    let cli =
        Cli::try_parse_from(["agmi", "releases", "prune", "--keep", "3", "--dry-run"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Releases {
            command: ReleasesCommand::Prune {
                keep: 3,
                dry_run: true
            }
        }
    ));

    // simulate answer --operation vs --epochs mutual exclusion
    let cli = Cli::try_parse_from([
        "agmi",
        "simulate",
        "answer",
        "--operation",
        "7",
        "--user-guidance-file",
        "/tmp/voice.md",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Command::Simulate {
            command: SimulateCommand::Answer {
                operation: Some(7),
                epochs: None,
                user_guidance_file: Some(_),
                ..
            }
        }
    ));
    let cli = Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "150-160"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Simulate {
            command: SimulateCommand::Answer {
                operation: None,
                epochs: Some((150, 160)),
                ..
            }
        }
    ));
    let cli_cap = Cli::try_parse_from([
        "agmi",
        "simulate",
        "answer",
        "--operation",
        "7",
        "--max-total-calls",
        "12",
    ])
    .unwrap();
    assert!(matches!(
        cli_cap.command,
        Command::Simulate {
            command: SimulateCommand::Answer {
                operation: Some(7),
                max_total_calls: Some(12),
                ..
            }
        }
    ));
    assert!(
        Cli::try_parse_from([
            "agmi",
            "simulate",
            "answer",
            "--operation",
            "7",
            "--max-total-calls",
            "0",
        ])
        .is_err()
    );
    assert!(Cli::try_parse_from(["agmi", "simulate", "answer"]).is_err());
    assert!(
        Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "160-150"]).is_err(),
        "reversed --epochs range must fail at CLI parse (exit 2)"
    );
    assert!(
        Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "100-120"]).is_err(),
        "oversized --epochs range must fail at CLI parse (exit 2)"
    );
    assert!(
        Cli::try_parse_from(["agmi", "operations", "list", "--since", "bad"]).is_err(),
        "invalid --since syntax must fail at CLI parse (exit 2)"
    );
    assert!(
        Cli::try_parse_from([
            "agmi",
            "operations",
            "list",
            "--epoch",
            &u64::MAX.to_string(),
        ])
        .is_err(),
        "out-of-range --epoch must fail at CLI parse (exit 2)"
    );
    assert!(
        Cli::try_parse_from([
            "agmi",
            "recover",
            "ack",
            "--bucket",
            "historical_unbound_unacknowledged",
            "--older-than",
            "0h",
        ])
        .is_err(),
        "invalid --older-than must fail at CLI parse (exit 2)"
    );
    assert!(
        Cli::try_parse_from([
            "agmi",
            "simulate",
            "answer",
            "--operation",
            "7",
            "--epochs",
            "150-160",
        ])
        .is_err()
    );

    // recover ack (single-op vs strictly safe historical bulk bucket) & recover triage filters
    let cli = Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Recover {
            command: RecoveryCommand::Ack {
                operation: Some(9),
                bucket: None,
                dry_run: false,
                ..
            }
        }
    ));
    assert!(managed_control_mutation(&cli.command));
    let cli_dry = Cli::try_parse_from([
        "agmi",
        "recover",
        "ack",
        "--bucket",
        "historical_unbound_unacknowledged",
        "--lane",
        "judge",
        "--older-than",
        "6h",
        "--dry-run",
    ])
    .unwrap();
    assert!(!managed_control_mutation(&cli_dry.command));
    let cli_live = Cli::try_parse_from([
        "agmi",
        "recover",
        "ack",
        "--bucket",
        "historical_unbound_unacknowledged",
    ])
    .unwrap();
    // Live `--bucket` bulk ack acquires the managed mutation lease AFTER preselection so
    // sparse read-only scans never block managed pause/lane controls; single-op `--operation`
    // ack still takes the outer managed mutation lease.
    assert!(!managed_control_mutation(&cli_live.command));
    let cli_single_ack =
        Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9"]).unwrap();
    assert!(managed_control_mutation(&cli_single_ack.command));
    // Unsafe buckets and conflicting flags must be rejected by CLI parser
    assert!(Cli::try_parse_from(["agmi", "recover", "ack"]).is_err());
    assert!(
        Cli::try_parse_from(["agmi", "recover", "ack", "--bucket", "current_unbound"]).is_err()
    );
    assert!(
        Cli::try_parse_from(["agmi", "recover", "ack", "--bucket", "historical_bound"]).is_err()
    );
    assert!(
        Cli::try_parse_from([
            "agmi",
            "recover",
            "ack",
            "--operation",
            "9",
            "--bucket",
            "historical_unbound_unacknowledged",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9", "--dry-run"]).is_err()
    );
    let cli_triage = Cli::try_parse_from([
        "agmi",
        "recover",
        "triage",
        "--lane",
        "answer",
        "--epoch",
        "120",
        "--unacknowledged",
    ])
    .unwrap();
    assert!(matches!(
        cli_triage.command,
        Command::Recover {
            command: RecoveryCommand::Triage {
                lane: Some(_),
                epoch: Some(120),
                unacknowledged: true,
                hide_retired: false,
            }
        }
    ));
    assert!(Cli::try_parse_from(["agmi", "recover", "triage"]).is_ok());
    let cli_triage_hide =
        Cli::try_parse_from(["agmi", "recover", "triage", "--hide-retired"]).unwrap();
    assert!(matches!(
        cli_triage_hide.command,
        Command::Recover {
            command: RecoveryCommand::Triage {
                hide_retired: true,
                ..
            }
        }
    ));
    let cli_retired_ack = Cli::try_parse_from([
        "agmi",
        "recover",
        "ack",
        "--bucket",
        "retired_404",
        "--dry-run",
    ])
    .unwrap();
    assert!(!managed_control_mutation(&cli_retired_ack.command));
    assert!(Cli::try_parse_from(["agmi", "operations", "list", "--outstanding"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "agmi",
            "operations",
            "list",
            "--outstanding",
            "--state",
            "queued",
        ])
        .is_err()
    );
    assert!(Cli::try_parse_from(["agmi", "epoch", "--recent", "3"]).is_ok());
    assert!(Cli::try_parse_from(["agmi", "epoch", "--recent", "0"]).is_err());
    assert!(Cli::try_parse_from(["agmi", "epoch", "--recent", "21"]).is_err());
    assert!(Cli::try_parse_from(["agmi", "epoch", "--refresh"]).is_ok());
    assert!(Cli::try_parse_from(["agmi", "epoch", "--recent", "3", "--refresh"]).is_err());

    // health --summary conflicts with --verbose
    assert!(Cli::try_parse_from(["agmi", "health", "--summary"]).is_ok());
    assert!(Cli::try_parse_from(["agmi", "health", "--summary", "--verbose"]).is_err());

    // recover authorize --epoch enforces signed-SQLite epoch bound at CLI parse boundary (exit 2)
    assert!(
        Cli::try_parse_from([
            "agmi",
            "recover",
            "authorize",
            "--epoch",
            "120",
            "--kind",
            "answer"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "agmi",
            "recover",
            "authorize",
            "--epoch",
            "18446744073709551615",
            "--kind",
            "answer",
        ])
        .is_err()
    );
}

#[test]
fn status_watch_json_transition_key_deduplicates_clock_jitter_and_emits_ndjson() {
    let tick1 = json!({
        "paused": false,
        "checked_at": 1_700_000_000,
        "heartbeat_age_seconds": 3,
        "observation_age_seconds": 5,
        "operational": {"status": "clear", "issues": []},
        "components": {"controller": {"state": "ok", "age_seconds": 3}},
        "work": {"answer": {"phase": "idle", "answerloop": {"status": "active", "slots_executed": 1}}},
        "process_observation": {"state": "running", "inspected_at": 1_700_000_000}
    });
    let tick2_same_state = json!({
        "paused": false,
        "checked_at": 1_700_000_005,
        "heartbeat_age_seconds": 8,
        "observation_age_seconds": 10,
        "operational": {"status": "clear", "issues": []},
        "components": {"controller": {"state": "ok", "age_seconds": 8}},
        "work": {"answer": {"phase": "idle", "answerloop": {"status": "active", "slots_executed": 1}}},
        "process_observation": {"state": "running", "inspected_at": 1_700_000_005}
    });
    let mut tick3_slot_advanced = tick2_same_state.clone();
    tick3_slot_advanced["work"]["answer"]["answerloop"]["slots_executed"] = json!(2);

    assert_eq!(
        status_watch_transition_key(&tick1),
        status_watch_transition_key(&tick2_same_state),
        "idle wall-clock ticks must produce identical transition keys"
    );
    assert_ne!(
        status_watch_transition_key(&tick2_same_state),
        status_watch_transition_key(&tick3_slot_advanced),
        "meaningful state transitions must trigger a fresh NDJSON line"
    );
    let line = format_status_watch_ndjson(&tick3_slot_advanced).unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(line.matches('\n').count(), 1, "must be single-line NDJSON");
    assert!(
        !line.contains("\x1b["),
        "NDJSON must contain zero ANSI escapes"
    );
    let parsed: Value = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(parsed["schema"], SCHEMA);
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["type"], "status");
    assert_eq!(
        parsed["data"]["work"]["answer"]["answerloop"]["slots_executed"],
        2
    );
}

#[test]
fn status_watch_json_sanitizes_control_tokens_and_deduplicates_real_idle_journal() {
    let dir = tempfile::tempdir().unwrap();
    let cred_path = dir.path().join("cred.txt");
    std::fs::write(&cred_path, "dummy-secret").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let state_dir = dir.path().join("state");
    let addr = format!("poa1{}2", "1".repeat(31));
    let chain = format!(
        "watch-test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"state_dir = {state_dir:?}

[network]
chain = "{chain}"
address = "{addr}"
credential_file = {cred_path:?}

[capabilities.answer]
mode = "active"

[capabilities.judge]
mode = "off"

[capabilities.mine]
mode = "off"
"#
        ),
    )
    .unwrap();
    let cfg = Config::load_metadata(&cfg_path).unwrap();
    runtime::pause(&cfg).unwrap();

    // Pause the Answer lane so live diagnostics inject a real CAS `control_token`
    // AND `--expected-control <token>` mutation argv into `next_actions`.
    let show = agmi::store::lane_control_status(&cfg, LaneId::Answer).unwrap();
    let initial_token = show["desired"]["control_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    agmi::store::set_lane_paused(&cfg, LaneId::Answer, true, &initial_token, deadline).unwrap();
    let show_paused = agmi::store::lane_control_status(&cfg, LaneId::Answer).unwrap();
    let paused_token = show_paused["desired"]["control_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let capture_watch_snapshot = |verbose: bool| -> Value {
        let mut data = runtime::status(&cfg_path, &cfg).unwrap();
        cli_error::diagnostics(&mut data, Some(&cfg_path));
        if !verbose {
            health::compact_diagnostics(&mut data);
        }
        sanitize_status_watch_json(&data)
    };

    // Both compact AND verbose NDJSON streams must scrub the real CAS token and mutation argv.
    let compact_1 = capture_watch_snapshot(false);
    let verbose_1 = capture_watch_snapshot(true);
    let compact_line = format_status_watch_ndjson(&compact_1).unwrap();
    let verbose_line = format_status_watch_ndjson(&verbose_1).unwrap();
    assert!(
        !compact_line.contains(&paused_token) && !compact_line.contains("--expected-control"),
        "compact status --watch --json must never leak CAS control tokens:\n{compact_line}"
    );
    assert!(
        !verbose_line.contains(&paused_token) && !verbose_line.contains("--expected-control"),
        "verbose status --watch --json must never leak CAS control tokens:\n{verbose_line}"
    );

    // Seed a retained `queued` operation + durable transition events so `work.answer.wait`
    // actively computes advancing `queued_age_seconds` / `effect_age_seconds` from wall clock!
    {
        let conn = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            - 30;
        let control_gen: i64 = conn
            .query_row(
                "SELECT generation FROM control WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO runtime_policy(singleton,policy) VALUES (1,?1)",
            rusqlite::params![
                json!({
                    "capabilities": cfg.capabilities,
                    "identity": cfg.identity,
                    "runtime": cfg.runtime,
                    "lane_revisions": {
                        "answer": cfg.lane_revision(LaneId::Answer).unwrap(),
                        "judge": cfg.lane_revision(LaneId::Judge).unwrap(),
                        "mine": cfg.lane_revision(LaneId::Mine).unwrap(),
                    },
                })
                .to_string()
            ],
        )
        .unwrap();
        conn.execute(
                "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at,controller_stopped)
                 VALUES (1,?1,0,?2,?3,0)",
                rusqlite::params![
                    cfg.revision().unwrap(),
                    serde_json::to_string(&cfg.capabilities).unwrap(),
                    ts,
                ],
            )
            .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
            [],
        )
        .unwrap();
        conn.execute(
                "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('answer',1,?1,1,?2,?2,42,?2,0,'queued-watch','{\"epoch\":42,\"answered\":false}')",
                rusqlite::params![control_gen, ts],
            )
            .unwrap();
        conn.execute(
                "INSERT INTO operations(kind,work_key,state,job_id,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','42:queued-watch','queued','job-watch-1','{\"solver\":{\"epoch\":42}}',?1,?2,1,0,?3,?3)",
                rusqlite::params![cfg.lane_revision(LaneId::Answer).unwrap(), control_gen, ts],
            )
            .unwrap();
        let op_id = conn.last_insert_rowid();
        conn.execute(
                "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'submission_queued','answer',?2)",
                rusqlite::params![ts, op_id],
            )
            .unwrap();
    }

    // Advance real wall-clock time on the UNCHANGED journal WITH active queued wait ages;
    // BOTH compact AND verbose watch transition keys must stay identical!
    let compact_q1 = capture_watch_snapshot(false);
    let verbose_q1 = capture_watch_snapshot(true);
    assert!(
        verbose_q1["work"]["answer"]["wait"]["queued_age_seconds"]
            .as_u64()
            .is_some(),
        "test fixture must populate live wait.queued_age_seconds: work.answer={} pending_work={}",
        verbose_q1["work"]["answer"],
        verbose_q1["pending_work"],
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let compact_q2 = capture_watch_snapshot(false);
    let verbose_q2 = capture_watch_snapshot(true);
    assert_ne!(
        verbose_q1["work"]["answer"]["wait"]["queued_age_seconds"],
        verbose_q2["work"]["answer"]["wait"]["queued_age_seconds"],
        "wall-clock sleep must advance raw queued_age_seconds"
    );
    assert_eq!(
        status_watch_transition_key(&compact_q1),
        status_watch_transition_key(&compact_q2),
        "unchanged real journal with queued work must deduplicate compact watch ticks"
    );
    assert_eq!(
        status_watch_transition_key(&verbose_q1),
        status_watch_transition_key(&verbose_q2),
        "unchanged real journal with queued work must deduplicate verbose watch ticks"
    );

    // Derived `credential_age_seconds` clock ticks must not produce spurious watch emissions,
    // whereas a genuine credential status/validity change MUST emit a fresh transition.
    let cred_tick_1 = json!({
        "checked_at": 1000,
        "components": { "api": { "identity": { "status": "verified", "credential_age_seconds": 10 } } },
        "hosted_identity": { "status": "verified", "credential_age_seconds": 10 }
    });
    let cred_tick_2 = json!({
        "checked_at": 1005,
        "components": { "api": { "identity": { "status": "verified", "credential_age_seconds": 15 } } },
        "hosted_identity": { "status": "verified", "credential_age_seconds": 15 }
    });
    let cred_changed = json!({
        "checked_at": 1006,
        "components": { "api": { "identity": { "status": "authentication_failed", "credential_age_seconds": 16 } } },
        "hosted_identity": { "status": "authentication_failed", "credential_age_seconds": 16 }
    });
    assert_eq!(
        status_watch_transition_key(&cred_tick_1),
        status_watch_transition_key(&cred_tick_2),
        "clock-only credential_age_seconds advance must not emit a watch transition"
    );
    assert_ne!(
        status_watch_transition_key(&cred_tick_2),
        status_watch_transition_key(&cred_changed),
        "genuine credential status change must emit a watch transition"
    );

    // A genuine lane control transition MUST produce a distinct transition key immediately.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    agmi::store::set_lane_paused(&cfg, LaneId::Answer, false, &paused_token, deadline).unwrap();
    let compact_3 = capture_watch_snapshot(false);
    assert_ne!(
        status_watch_transition_key(&compact_q2),
        status_watch_transition_key(&compact_3),
        "resuming a paused lane must emit a fresh watch transition"
    );

    // Provenance check (independent finding-only, component-only, open-lane collision,
    // cross-lane collision, secondary closure reason, and due-work `next_at` normalization):
    // 1. Finding-only durable change MUST emit a fresh transition!
    let base_durable = json!({
        "checked_at": 1_700_000_100,
        "lane_controls": {
            "answer": {"authoritative_closure": {"state": "not_closed", "reasons": [], "observed_at": 1_700_000_100}},
            "mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}
        },
        "components": {
            "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_blocked"], "observed_at": 1_700_000_100}
        },
        "work": {
            "answer": {
                "next_at": 1_700_000_100,
                "findings": {"items": [{"target": "lane", "state": "blocked", "reason": "admission_blocked", "observed_at": 1_700_000_100}]}
            }
        }
    });
    // Even though BOTH `answer` (not_closed) AND `mine` (closed with global_paused) have
    // `authoritative_closure.observed_at == 1_700_000_100`, `answer` is NOT closed, so
    // changing ONLY `work.answer.findings` OR ONLY `components.answer` MUST survive!
    let mut finding_only_changed = base_durable.clone();
    finding_only_changed["work"]["answer"]["findings"]["items"][0]["observed_at"] =
        json!(1_700_000_105);
    assert_ne!(
        status_watch_transition_key(&base_durable),
        status_watch_transition_key(&finding_only_changed),
        "finding-only durable observed_at change must survive same-second open/other-lane closure clocks"
    );
    let mut component_only_changed = base_durable.clone();
    component_only_changed["components"]["answer"]["observed_at"] = json!(1_700_000_105);
    assert_ne!(
        status_watch_transition_key(&base_durable),
        status_watch_transition_key(&component_only_changed),
        "component-only durable observed_at change must survive same-second open/other-lane closure clocks"
    );
    // Secondary closure reason in `components.mine.reasons` when primary reason is durable
    // MUST NOT strip `components.mine.observed_at`!
    let sec_a = json!({
        "checked_at": 1_700_000_100,
        "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
        "components": {"mine": {"mode": "active", "state": "degraded", "reasons": ["model_overdue", "admission_paused"], "observed_at": 1_700_000_100}}
    });
    let mut sec_b = sec_a.clone();
    sec_b["components"]["mine"]["observed_at"] = json!(1_700_000_106);
    assert_ne!(
        status_watch_transition_key(&sec_a),
        status_watch_transition_key(&sec_b),
        "secondary closure reason must never strip durable primary component observed_at"
    );
    // Producer-shaped closed active lane WITH a secondary `api_dependency_unavailable`
    // finding (`target: "lane"`, sharing component's synthetic closure clock) MUST deduplicate
    // across ticks, whereas a separate `target: "discovery"` finding MUST keep its durable clock,
    // and a component with missing `mode` MUST fail closed (NOT strip)!
    let closed_sec_t1 = json!({
        "checked_at": 1_700_000_100,
        "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
        "components": {"mine": {"mode": "active", "state": "blocked", "reasons": ["admission_paused", "api_dependency_unavailable"], "observed_at": 1_700_000_100}},
        "work": {
            "mine": {
                "findings": {
                    "items": [
                        {"target": "lane", "state": "blocked", "reason": "admission_paused", "observed_at": 1_700_000_100},
                        {"target": "lane", "state": "blocked", "reason": "api_dependency_unavailable", "observed_at": 1_700_000_100},
                        {"target": "discovery", "state": "degraded", "reason": "read_failed", "observed_at": 1_700_000_050}
                    ]
                }
            }
        }
    });
    let closed_sec_t2 = json!({
        "checked_at": 1_700_000_105,
        "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}},
        "components": {"mine": {"mode": "active", "state": "blocked", "reasons": ["admission_paused", "api_dependency_unavailable"], "observed_at": 1_700_000_105}},
        "work": {
            "mine": {
                "findings": {
                    "items": [
                        {"target": "lane", "state": "blocked", "reason": "admission_paused", "observed_at": 1_700_000_105},
                        {"target": "lane", "state": "blocked", "reason": "api_dependency_unavailable", "observed_at": 1_700_000_105},
                        {"target": "discovery", "state": "degraded", "reason": "read_failed", "observed_at": 1_700_000_050}
                    ]
                }
            }
        }
    });
    assert_eq!(
        status_watch_transition_key(&closed_sec_t1),
        status_watch_transition_key(&closed_sec_t2),
        "closed active lane component + secondary target=lane finding must deduplicate across ticks"
    );
    let mut discovery_changed = closed_sec_t2.clone();
    discovery_changed["work"]["mine"]["findings"]["items"][2]["observed_at"] = json!(1_700_000_060);
    assert_ne!(
        status_watch_transition_key(&closed_sec_t1),
        status_watch_transition_key(&discovery_changed),
        "durable target=discovery finding must emit a fresh transition"
    );
    let missing_mode_t1 = json!({
        "checked_at": 1_700_000_100,
        "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
        "components": {"mine": {"state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_100}}
    });
    let missing_mode_t2 = json!({
        "checked_at": 1_700_000_105,
        "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}},
        "components": {"mine": {"state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_105}}
    });
    assert_ne!(
        status_watch_transition_key(&missing_mode_t1),
        status_watch_transition_key(&missing_mode_t2),
        "missing component mode must fail closed and not strip observed_at"
    );

    // Already-due `work.<lane>.next_at` (`<= checked_at`) AND its derived copies in
    // `work.<lane>.intervention.next_at`, `work.<lane>.continuation.not_before`, and root
    // `intervention.next_at` (when owned by that lane) advancing with `checked_at` MUST
    // deduplicate, while a real future deadline (`> checked_at`) change MUST emit!
    let due_t1 = json!({
        "checked_at": 1_700_000_100,
        "intervention": {"owner": "answer", "next_at": 1_700_000_100},
        "work": {
            "answer": {
                "phase": "observing",
                "next_at": 1_700_000_100,
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_100},
                "continuation": {"state": "ready", "not_before": 1_700_000_100}
            }
        }
    });
    let due_t2 = json!({
        "checked_at": 1_700_000_105,
        "intervention": {"owner": "answer", "next_at": 1_700_000_105},
        "work": {
            "answer": {
                "phase": "observing",
                "next_at": 1_700_000_105,
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_105},
                "continuation": {"state": "ready", "not_before": 1_700_000_105}
            }
        }
    });
    assert_eq!(
        status_watch_transition_key(&due_t1),
        status_watch_transition_key(&due_t2),
        "unchanged already-due work next_at and derived intervention/continuation copies must deduplicate"
    );
    let future_t1 = json!({
        "checked_at": 1_700_000_100,
        "intervention": {"owner": "answer", "next_at": 1_700_000_160},
        "work": {
            "answer": {
                "phase": "observing",
                "next_at": 1_700_000_160,
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_160},
                "continuation": {"state": "waiting", "not_before": 1_700_000_160}
            }
        }
    });
    let future_t2 = json!({
        "checked_at": 1_700_000_105,
        "intervention": {"owner": "answer", "next_at": 1_700_000_220},
        "work": {
            "answer": {
                "phase": "observing",
                "next_at": 1_700_000_220,
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_220},
                "continuation": {"state": "waiting", "not_before": 1_700_000_220}
            }
        }
    });
    assert_ne!(
        status_watch_transition_key(&future_t1),
        status_watch_transition_key(&future_t2),
        "real future work.answer.next_at deadline change must emit a fresh transition"
    );

    // `work.<lane>.retry.next_at`: already-due (`<= checked_at`) AND its derived copies in
    // `work.<lane>.intervention.next_at`, `work.<lane>.continuation.not_before`, and root
    // `intervention.next_at` deduplicate across ticks, while a future retry deadline emits.
    let retry_due_t1 = json!({
        "checked_at": 1_700_000_100,
        "intervention": {"owner": "answer", "next_at": 1_700_000_100},
        "work": {
            "answer": {
                "next_at": 1_700_000_200,
                "retry": {"next_at": 1_700_000_100, "attempts": 1},
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_100},
                "continuation": {"state": "ready", "not_before": 1_700_000_100}
            }
        }
    });
    let retry_due_t2 = json!({
        "checked_at": 1_700_000_105,
        "intervention": {"owner": "answer", "next_at": 1_700_000_105},
        "work": {
            "answer": {
                "next_at": 1_700_000_200,
                "retry": {"next_at": 1_700_000_105, "attempts": 1},
                "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_105},
                "continuation": {"state": "ready", "not_before": 1_700_000_105}
            }
        }
    });
    assert_eq!(
        status_watch_transition_key(&retry_due_t1),
        status_watch_transition_key(&retry_due_t2),
        "already-due work.answer.retry.next_at and its derived intervention/continuation copies must deduplicate"
    );
    // Unchanged `pending_work_overdue` synthetic `observed_at == checked_at` (with
    // `evidence_fresh: null` and matching `components.answer.reasons[0]`) in
    // `work.<lane>.intervention` must NOT churn across ticks `T` and `T+1` when root
    // `intervention.observed_at` remains pinned to the fixed runtime heartbeat `T`, AND a
    // genuine heartbeat advance in root `intervention.observed_at` MUST emit a new transition!
    let overdue_t1 = json!({
        "checked_at": 1_700_000_100,
        "components": {
            "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
        },
        "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_100},
        "work": {
            "answer": {
                "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_100}
            }
        }
    });
    let overdue_t2 = json!({
        "checked_at": 1_700_000_101,
        "components": {
            "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
        },
        "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_100},
        "work": {
            "answer": {
                "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_101}
            }
        }
    });
    assert_eq!(
        status_watch_transition_key(&overdue_t1),
        status_watch_transition_key(&overdue_t2),
        "unchanged pending_work_overdue lane clock advancing while root heartbeat stays fixed at T must not churn between T and T+1"
    );
    let overdue_new_heartbeat = json!({
        "checked_at": 1_700_000_105,
        "components": {
            "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
        },
        "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_105},
        "work": {
            "answer": {
                "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_105}
            }
        }
    });
    assert_ne!(
        status_watch_transition_key(&overdue_t2),
        status_watch_transition_key(&overdue_new_heartbeat),
        "genuine runtime heartbeat advance in root intervention.observed_at must not be stripped"
    );
    // Base lane finding (`model_attempt_budget_exhausted`) carrying a DURABLE heartbeat
    // clock `T` while `components.answer.reasons[0]` is `api_dependency_unavailable` (so
    // `qualify_operational` did NOT replace it!) MUST preserve `observed_at: T` at BOTH
    // tick `T` and tick `T+1` without a false transition!
    let base_budget_t1 = json!({
        "checked_at": 1_700_000_100,
        "components": {
            "answer": {"state": "degraded", "reasons": ["api_dependency_unavailable"]}
        },
        "intervention": {"owner": "answer", "reason": "model_attempt_budget_exhausted", "observed_at": 1_700_000_100},
        "work": {
            "answer": {
                "intervention": {"status": "operator_required", "reason": "model_attempt_budget_exhausted", "next_action": "inspect_model_attempts", "evidence_fresh": true, "observed_at": 1_700_000_100}
            }
        }
    });
    let base_budget_t2 = json!({
        "checked_at": 1_700_000_101,
        "components": {
            "answer": {"state": "degraded", "reasons": ["api_dependency_unavailable"]}
        },
        "intervention": {"owner": "answer", "reason": "model_attempt_budget_exhausted", "observed_at": 1_700_000_100},
        "work": {
            "answer": {
                "intervention": {"status": "operator_required", "reason": "model_attempt_budget_exhausted", "next_action": "inspect_model_attempts", "evidence_fresh": true, "observed_at": 1_700_000_100}
            }
        }
    });
    assert_eq!(
        status_watch_transition_key(&base_budget_t1),
        status_watch_transition_key(&base_budget_t2),
        "non-replaced base model_attempt_budget_exhausted durable heartbeat clock must not be stripped at T and restored at T+1"
    );
    assert_eq!(
        status_watch_transition_key(&base_budget_t1)["work"]["answer"]["intervention"]["observed_at"],
        1_700_000_100,
        "durable heartbeat clock on non-replaced lane intervention must remain present at T"
    );
    // Verbose watch (`--verbose`) retains `status.reads[]`: derived `due_in_seconds`
    // countdown ticking down for a fixed future `next_at` MUST NOT churn, while changing
    // the durable `next_at` deadline MUST emit a fresh transition!
    let verbose_backoff_t1 = json!({
        "checked_at": 1_700_000_100,
        "status": {
            "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_200, "due_in_seconds": 100}]
        }
    });
    let verbose_backoff_t2 = json!({
        "checked_at": 1_700_000_105,
        "status": {
            "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_200, "due_in_seconds": 95}]
        }
    });
    let verbose_backoff_moved = json!({
        "checked_at": 1_700_000_105,
        "status": {
            "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_260, "due_in_seconds": 155}]
        }
    });
    assert_eq!(
        status_watch_transition_key(&verbose_backoff_t1),
        status_watch_transition_key(&verbose_backoff_t2),
        "derived reads[].due_in_seconds countdown must not cause verbose watch churn"
    );
    assert_ne!(
        status_watch_transition_key(&verbose_backoff_t2),
        status_watch_transition_key(&verbose_backoff_moved),
        "durable reads[].next_at deadline change must still emit a fresh verbose transition"
    );
    let retry_future_t1 = json!({
        "checked_at": 1_700_000_100,
        "work": {"answer": {"retry": {"next_at": 1_700_000_160, "attempts": 1}}}
    });
    let retry_future_t2 = json!({
        "checked_at": 1_700_000_105,
        "work": {"answer": {"retry": {"next_at": 1_700_000_220, "attempts": 1}}}
    });
    assert_ne!(
        status_watch_transition_key(&retry_future_t1),
        status_watch_transition_key(&retry_future_t2),
        "future work.answer.retry.next_at change must emit a fresh transition"
    );

    // Compacted (`extended_details`) frame lacking `components`, `lane_controls`, and direct
    // `work.<lane>.next_at` MUST still deduplicate when paired with its pre-compaction full
    // context via `status_watch_transition_key_with_context`.
    let full_ctx_t1 = json!({
        "checked_at": 1_700_000_100,
        "lane_controls": {
            "answer": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}
        },
        "components": {
            "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_100}
        },
        "intervention": {"owner": "answer", "next_at": 1_700_000_100},
        "work": {
            "answer": {
                "next_at": 1_700_000_100,
                "intervention": {"next_at": 1_700_000_100},
                "continuation": {"not_before": 1_700_000_100},
                "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_100}]}
            }
        }
    });
    let compact_t1 = json!({
        "checked_at": 1_700_000_100,
        "intervention": {"owner": "answer", "next_at": 1_700_000_100},
        "work": {
            "answer": {
                "intervention": {"next_at": 1_700_000_100},
                "continuation": {"not_before": 1_700_000_100},
                "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_100}]}
            }
        }
    });
    let full_ctx_t2 = json!({
        "checked_at": 1_700_000_105,
        "lane_controls": {
            "answer": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}
        },
        "components": {
            "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_105}
        },
        "intervention": {"owner": "answer", "next_at": 1_700_000_105},
        "work": {
            "answer": {
                "next_at": 1_700_000_105,
                "intervention": {"next_at": 1_700_000_105},
                "continuation": {"not_before": 1_700_000_105},
                "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_105}]}
            }
        }
    });
    let compact_t2 = json!({
        "checked_at": 1_700_000_105,
        "intervention": {"owner": "answer", "next_at": 1_700_000_105},
        "work": {
            "answer": {
                "intervention": {"next_at": 1_700_000_105},
                "continuation": {"not_before": 1_700_000_105},
                "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_105}]}
            }
        }
    });
    assert_eq!(
        status_watch_transition_key_with_context(&compact_t1, &full_ctx_t1),
        status_watch_transition_key_with_context(&compact_t2, &full_ctx_t2),
        "compacted frame must preserve deduplication using pre-compaction provenance context"
    );

    // Verify live `--bucket` bulk ack does NOT take outer managed mutation lease before
    // preselection (while single-op `--operation` ack still does).
    assert!(!managed_control_mutation(&Command::Recover {
        command: RecoveryCommand::Ack {
            operation: None,
            bucket: Some("historical_unbound_unacknowledged".into()),
            lane: None,
            older_than: None,
            dry_run: false,
        },
    }));
    assert!(managed_control_mutation(&Command::Recover {
        command: RecoveryCommand::Ack {
            operation: Some(1),
            bucket: None,
            lane: None,
            older_than: None,
            dry_run: false,
        },
    }));

    // Verify CLI `ok` envelope predicate for both single-op and batch confirmed simulations.
    assert!(simulate_answer_cli_ok(
        &json!({"confirmed": false, "batch": true, "all_failed": true})
    ));
    assert!(simulate_answer_cli_ok(
        &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": true})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "batch": true, "all_failed": true, "aggregate_report_published": true})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": false})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": true, "aggregate_durability_confirmed": false})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "batch": true, "all_failed": false, "halted_after_unknown": true, "aggregate_report_published": true})
    ));
    assert!(simulate_answer_cli_ok(
        &json!({"confirmed": true, "execution_disposition": "completed"})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "execution_disposition": "execution_refused"})
    ));
    assert!(!simulate_answer_cli_ok(
        &json!({"confirmed": true, "execution_disposition": "completed", "report_durability_confirmed": false})
    ));
}

#[test]
fn status_watch_verbose_redacts_control_tokens_and_mutation_argv() {
    let secret = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
    let mut data = json!({
        "paused": false,
        "control_generation": 1,
        "lane_controls": {
            "answer": {
                "desired": {
                    "paused": true,
                    "control_revision": 2,
                    "control_token": secret,
                    "paused_reason": "operator_pause"
                }
            }
        },
        "work": {
            "answer": {
                "phase": "paused",
                "reason": "lane_paused",
                "intervention": {
                    "status": "operator_required",
                    "next_action": "resume",
                    "next_at": null
                }
            }
        },
        "health": {
            "operational": {"status": "paused", "issues": []},
            "warnings": [],
            "issues": []
        },
        "operations": []
    });
    cli_error::diagnostics(&mut data, Some(Path::new("/selected/config.toml")));
    // Verify raw diagnostics indeed generated a mutation argv containing the CAS token
    // so the test proves watch verbose actually sanitizes live diagnostics.
    assert!(
        data["work"]["answer"]["next_actions"]
            .to_string()
            .contains(secret)
            && data["work"]["answer"]["next_actions"]
                .to_string()
                .contains("--expected-control"),
        "test fixture must exercise real paused-lane CAS token diagnostics"
    );
    let ui = cli_error::ui::Ui::fixed(1_700_000_000);
    let frame = render_status_watch_frame(&data, 5, true, false, true, &ui);
    assert!(
        !frame.contains(secret),
        "status --watch --verbose must redact raw CAS control tokens:\n{frame}"
    );
    assert!(
        !frame.contains("--expected-control"),
        "status --watch --verbose must replace --expected-control mutation argv:\n{frame}"
    );
    assert!(
        frame.contains("<redacted; inspect via agmi lane show>"),
        "status --watch --verbose must emit standard redaction marker:\n{frame}"
    );
    assert!(
        frame.contains("--- verbose diagnostics (json) ---\n"),
        "status --watch --verbose must delimit its raw JSON tail:\n{frame}"
    );
}

#[test]
fn explicit_action_config_omits_default_path_and_preserves_explicit_config() {
    let implicit = Cli::try_parse_from(["agmi", "doctor"]).unwrap();
    assert!(
        explicit_action_config(&implicit).is_none(),
        "default auto-discovered config must not inject --config into Next hints"
    );

    let explicit = Cli::try_parse_from(["agmi", "--config", "account.toml", "doctor"]).unwrap();
    let resolved = explicit_action_config(&explicit).expect("explicit --config must be preserved");
    assert!(resolved.is_absolute(), "{resolved:?}");
    assert!(resolved.ends_with("account.toml"), "{resolved:?}");
}

#[test]
fn profile_help_hides_unsupported_target_flags_and_documents_switch_and_lane_tokens() {
    let mut root = cli_command();
    let status_help = root
        .find_subcommand_mut("status")
        .expect("status subcommand")
        .render_help()
        .to_string();
    assert!(status_help.contains("--config"), "{status_help}");
    assert!(status_help.contains("--root"), "{status_help}");
    assert!(status_help.contains("--profile"), "{status_help}");

    let profile_cmd = root
        .find_subcommand_mut("profile")
        .expect("profile subcommand");
    let profile_help = profile_cmd.render_help().to_string();
    assert!(
        !profile_help.contains("--config <CONFIG>")
            && !profile_help.contains("--root <DIR>")
            && !profile_help.contains("--profile <NAME>"),
        "profile --help must not advertise unsupported target flags:\n{profile_help}"
    );
    assert!(
        profile_help.contains("account-wide profile namespace"),
        "{profile_help}"
    );
    for child in ["list", "show", "create", "switch"] {
        let help = profile_cmd
            .find_subcommand_mut(child)
            .expect(child)
            .render_help()
            .to_string();
        assert!(
            !help.contains("--config <CONFIG>")
                && !help.contains("--root <DIR>")
                && !help.contains("--profile <NAME>"),
            "profile {child} --help must not advertise unsupported target flags:\n{help}"
        );
        if child == "switch" {
            assert!(help.contains("profile_switch_drain_failed"), "{help}");
            assert!(help.contains("pending_switch"), "{help}");
            assert!(help.contains("--drain-seconds"), "{help}");
        }
    }

    // Passing unsupported flags still parses cleanly so runtime returns service_config_unsupported.
    let parsed = Cli::try_parse_from(["agmi", "--profile", "default", "profile", "list"])
        .expect("unsupported profile target flag must parse to reach runtime guard");
    assert_eq!(parsed.profile.as_deref(), Some("default"));
    for args in [
        vec!["agmi", "profile", "--help"],
        vec!["agmi", "profile", "list", "--help"],
        vec!["agmi", "profile", "switch", "--help"],
        vec!["agmi", "help", "profile", "switch"],
    ] {
        let os_args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        let err = Cli::try_parse_from(&os_args).err().expect("help exit");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let rendered = render_custom_profile_help(&os_args).expect("custom profile help");
        assert!(
            !rendered.contains("--config <CONFIG>")
                && !rendered.contains("--root <DIR>")
                && !rendered.contains("--profile <NAME>"),
            "{rendered}"
        );
    }

    let lane_cmd = root.find_subcommand_mut("lane").expect("lane subcommand");
    let lane_help = lane_cmd.render_help().to_string();
    assert!(lane_help.contains("agmi --json lane show"), "{lane_help}");
    for child in ["pause", "resume"] {
        let help = lane_cmd
            .find_subcommand_mut(child)
            .expect(child)
            .render_help()
            .to_string();
        assert!(
            help.contains("agmi --json lane show"),
            "lane {child} --help must direct operators to --json lane show:\n{help}"
        );
    }
}

#[test]
fn discovery_catalog_has_complete_metadata_for_all_commands() {
    let payload = discovery();
    let commands = payload["commands"].as_array().expect("commands array");
    assert_eq!(commands.len(), 68);
    for entry in commands {
        let name = entry["name"].as_str().expect("command name");
        assert!(
            entry["purpose"].as_str().is_some_and(|s| !s.is_empty()),
            "{name} missing purpose"
        );
        assert!(
            !entry["local_writes"].is_null(),
            "{name} missing local_writes"
        );
        assert!(
            !entry["network_reads"].is_null(),
            "{name} missing network_reads"
        );
        assert!(
            !entry["network_writes"].is_null(),
            "{name} missing network_writes"
        );
        assert!(
            entry["authorization_required"].is_boolean(),
            "{name} missing authorization_required"
        );
    }
    assert!(
        payload["lane_control"]["token_source"]
            .as_str()
            .expect("token_source")
            .contains("agmi --json lane show"),
        "{}",
        payload["lane_control"]
    );
}
