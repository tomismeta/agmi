use agmi::config::Config;
use serde_json::Value;
use std::{fs, process::Command};

fn run_health(config: &Config, args: &[&str]) -> (tempfile::TempDir, std::process::Output) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(&path, toml::to_string(config).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("HOME", dir.path())
        .env("XDG_CACHE_HOME", dir.path().join("cache"))
        .arg("--config")
        .arg(path)
        .args(["--json", "health"])
        .args(args)
        .output()
        .unwrap();
    (dir, output)
}

#[test]
fn default_health_omits_retained_trees_but_verbose_preserves_them() {
    let (_dir, config, _db, _at) = initialized_health_fixture();
    let (_config_dir, compact) = run_health(&config, &["--min-free-mib", "0"]);
    let compact: Value = serde_json::from_slice(&compact.stdout).unwrap();
    let (_config_dir, verbose) = run_health(&config, &["--min-free-mib", "0", "--verbose"]);
    let verbose: Value = serde_json::from_slice(&verbose.stdout).unwrap();
    assert!(compact["data"].get("pending_work").is_none());
    assert!(verbose["data"]["pending_work"].is_array());
    assert_eq!(
        compact["data"]["pending_work_count"],
        verbose["data"]["pending_work"].as_array().unwrap().len()
    );
    for field in [
        "healthy",
        "admission_blocked",
        "operational",
        "observations",
        "intervention",
    ] {
        assert_eq!(compact["data"][field], verbose["data"][field], "{field}");
    }
    assert_eq!(
        compact["data"]["effective_capabilities"]["answer"]["mode"],
        verbose["data"]["effective_capabilities"]["answer"]["mode"]
    );
    assert!(
        compact["data"]["effective_capabilities"]["answer"]
            .get("model")
            .is_none()
    );
    assert!(serde_json::to_vec(&compact).unwrap().len() <= 16 * 1024);
}

#[test]
fn missing_installation_is_nonzero_structured_and_does_not_initialize_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("private-state-canary");
    config.network.chain = format!(
        "health-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("missing-credential-canary");
    config.capabilities.answer.model.guidance_file =
        Some(dir.path().join("missing-guidance-canary"));
    let (_config_dir, output) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "agmi.cli.v1");
    assert_eq!(value["type"], "health");
    assert_eq!(value["ok"], false);
    assert_eq!(value["data"]["healthy"], false);
    assert_eq!(value["data"]["intervention"]["unattended"], false);
    for kind in ["answer", "judge", "mine"] {
        assert_eq!(value["data"]["work"][kind]["progress"], "blocked");
        assert_eq!(
            value["data"]["work"][kind]["intervention"]["status"],
            "operator_required"
        );
    }
    assert_eq!(value["data"]["thresholds"]["warn_free_mib"], 0);
    assert_eq!(value["data"]["admission_blocked"], Value::Null);
    for field in [
        "oldest_unresolved_operation",
        "oldest_unresolved_since",
        "oldest_unresolved_age_seconds",
    ] {
        assert_eq!(value["data"].get(field), Some(&Value::Null));
    }
    for obsolete in ["blocking_operation", "blocked_since", "blocked_age_seconds"] {
        assert!(value["data"].get(obsolete).is_none());
    }
    assert!(
        value["data"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "not_initialized")
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&config.network.address));
    assert!(!config.state_dir.exists());
}

#[cfg(unix)]
#[test]
fn disk_guard_checks_existing_parent_and_never_creates_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("not-created/state");
    let (_config_dir, output) = run_health(&config, &["--min-free-mib", "18446744073709551615"]);
    assert!(!output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["data"]["thresholds"]["warn_free_mib"], u64::MAX);
    assert!(
        value["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning == "state_disk_headroom_low")
    );
    assert!(value["data"]["state_free_mib"].as_u64().is_some());
    assert!(
        value["data"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "state_disk_space_low")
    );
    assert_eq!(
        value["data"]["intervention"]["next_action"],
        "inspect_state_filesystem"
    );
    assert_eq!(value["data"]["intervention"]["unattended"], false);
    assert_eq!(
        value["data"]["issues"],
        value["data"]["operational"]["issues"]
    );
    for lane in ["answer", "judge", "mine"] {
        assert!(
            !value["data"]["components"][lane]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "state_disk_space_low")
        );
    }
    assert!(!dir.path().join("not-created").exists());
}

#[test]
fn health_before_onboarding_is_structured_read_only_and_preserves_config_selection() {
    for invalid in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let private = "private-invalid-config-value";
        if invalid {
            fs::write(&path, format!("invalid = \"{private}\n")).unwrap();
        }
        let before = fs::read_dir(dir.path()).unwrap().count();
        let output = Command::new(env!("CARGO_BIN_EXE_agmi"))
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("xdg"))
            .arg("--config")
            .arg(&path)
            .args(["--json", "health"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        let code = if invalid {
            "config_invalid"
        } else {
            "config_missing"
        };
        assert_eq!(envelope["type"], "health");
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["data"]["issues"], serde_json::json!([code]));
        assert_eq!(envelope["data"]["operational"]["status"], "unknown");
        assert_eq!(
            envelope["data"]["components"]["controller"]["state"],
            "unknown"
        );
        assert_eq!(envelope["data"]["components"]["answer"]["state"], "unknown");
        assert_eq!(
            envelope["data"]["components"]["api"]["lanes"]["answer"]["state"],
            "unknown"
        );
        assert!(envelope["data"]["risk"]["unresolved_effects"].is_null());
        assert_eq!(envelope["data"]["intervention"]["status"], "undetermined");
        assert_eq!(envelope["data"]["intervention"]["unattended"], Value::Null);
        assert_eq!(
            envelope["data"]["assessment_scope"]["state_filesystem"],
            "not_assessed"
        );
        for kind in ["answer", "judge", "mine"] {
            assert_eq!(
                envelope["data"]["work"][kind]["intervention"]["status"],
                "undetermined"
            );
            assert_eq!(
                envelope["data"]["work"][kind]["operational"]["state"],
                "unknown"
            );
            assert_eq!(
                envelope["data"]["work"][kind]["operational"]["reasons"],
                serde_json::json!([code])
            );
        }
        assert_eq!(envelope["data"]["mutations"], false);
        let action = &envelope["data"]["diagnostics"][0]["next_actions"][0];
        assert_eq!(action["kind"], "command");
        assert_eq!(action["authorization_required"], false);
        assert_eq!(action["argv"][1], "--config");
        assert_eq!(action["argv"][2], serde_json::json!(path));
        assert_eq!(before, fs::read_dir(dir.path()).unwrap().count());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(private));
        if invalid {
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                format!("invalid = \"{private}\n")
            );
        }
    }
}

#[test]
fn health_with_default_missing_config_never_creates_onboarding_directories() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("xdg"))
        .args(["--json", "health"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["data"]["issues"],
        serde_json::json!(["config_missing"])
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn uninitialized_status_and_health_share_progress_without_creating_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("missing-state");
    let status = agmi::runtime::status(&config.state_dir.join("config.toml"), &config).unwrap();
    let result = agmi::health::check(
        &config.state_dir.join("config.toml"),
        &config,
        agmi::health::Options {
            min_free_mib: 0,
            ..agmi::health::Options::default()
        },
    )
    .unwrap();
    assert_eq!(status["work"], result["work"]);
    assert_eq!(status["intervention"], result["intervention"]);
    assert_eq!(status["hosted_identity"], result["hosted_identity"]);
    assert_eq!(status["lane_controls"], result["lane_controls"]);
    assert_eq!(status["lane_participation"], result["lane_participation"]);
    for lane in agmi::capability::LaneId::NAMES {
        assert_ne!(
            result["lane_controls"][lane]["observed_admission"]["state"],
            "open"
        );
        assert!(result["lane_controls"][lane]["fence_ack"].is_null());
    }
    assert_eq!(result["hosted_identity"]["status"], "unobserved");
    assert_eq!(result["hosted_identity"]["rejection"], Value::Null);
    assert_eq!(result["hosted_identity"]["legacy_failure"], false);
    assert_eq!(result["hosted_identity_verified"], Value::Null);
    assert_eq!(result["healthy"], false);
    assert!(!config.state_dir.exists());
}

fn initialized_health_fixture() -> (tempfile::TempDir, Config, rusqlite::Connection, i64) {
    use agmi::config::Mode;
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "test-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("missing-credential");
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Active;
    let path = dir.path().join("config.toml");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let initialized = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .arg("--config")
        .arg(&path)
        .args(["--json", "pause"])
        .output()
        .unwrap();
    assert!(initialized.status.success(), "{initialized:?}");
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut policy = serde_json::to_value(&config).unwrap();
    policy["lane_revisions"] = json!({"answer":"fixture","judge":"fixture","mine":"fixture"});
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("INSERT OR REPLACE INTO runtime_authority VALUES(1,1)", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_policy VALUES(1,?1)",
        [policy.to_string()],
    )
    .unwrap();
    let (generation, revision): (i64, i64) = db.query_row(
        "SELECT c.generation,l.control_revision FROM control c,lane_control l WHERE l.lane='judge'",
        [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    let participation = json!({"judge":{
        "stamp":{"account_generation":generation,"lane_control_revision":revision,
            "authority_epoch":1,"lane_config_revision":"fixture"},
        "assessment":{"source":"runtime","observed_at":at,"valid_until":at+3600,
            "completeness":"complete","negative_proof":"single_page_request_start",
            "locally_judgeable":false,"observed_opportunities":0}
    }});
    db.execute(
        "INSERT OR REPLACE INTO runtime_state
        (singleton,effective_revision,reload_blocked,capabilities,observed_at,lane_participation)
        VALUES(1,'fixture',0,?1,?2,?3)",
        rusqlite::params![
            json!({"answer":"off","judge":"active","mine":"off"}).to_string(),
            at,
            participation.to_string()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence
        (singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
        VALUES(1,'verified',?1,?1,NULL,0)",
        [at],
    )
    .unwrap();
    (dir, config, db, at)
}

#[test]
fn expired_discovery_is_not_healthy_under_the_longer_controller_threshold() {
    use agmi::config::CountLimit;
    for lane in ["answer", "judge", "mine"] {
        let (_dir, mut config, db, at) = initialized_health_fixture();
        diagnostic_lane(&mut config, &db, lane, CountLimit::Unbounded, at);
        assert_eq!(diagnostic_health(&config)["healthy"], true);
        if lane == "judge" {
            db.execute(
                "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                '$.judge.assessment.observed_at',?1,'$.judge.assessment.valid_until',?2)",
                rusqlite::params![at - 121, at - 1],
            )
            .unwrap();
        } else {
            db.execute(
                "UPDATE lane_observations SET observed_at=?1 WHERE lane=?2",
                rusqlite::params![at - 121, lane],
            )
            .unwrap();
        }
        let path = config
            .state_dir
            .parent()
            .unwrap()
            .join("expiry-config.toml");
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let version: i64 = db
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .unwrap();
        for command in ["status", "health", "doctor"] {
            let mut process = Command::new(env!("CARGO_BIN_EXE_agmi"));
            process
                .arg("--config")
                .arg(&path)
                .args(["--json", command, "--verbose"]);
            if command == "health" {
                process.args(["--min-free-mib", "0"]);
            }
            let output = process.output().unwrap();
            let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
            let report = &envelope["data"];
            assert_ne!(
                report["components"][lane]["state"], "ok",
                "{lane}/{command}: {report}"
            );
            assert_ne!(
                report["operational"]["status"], "clear",
                "{lane}/{command}: {report}"
            );
            if lane == "answer" && command == "health" {
                assert_eq!(
                    report["current_epoch"]["evidence_fresh"], false,
                    "{command}: {report}"
                );
            }
            if command == "health" {
                assert!(!output.status.success());
            }
        }
        let after: i64 = db
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(after, version, "diagnostics mutated the journal");
    }
}

#[test]
fn future_judge_assessment_alone_makes_health_cli_fail() {
    let (_dir, config, db, at) = initialized_health_fixture();
    let (_config_dir, before) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(before.status.success(), "{before:?}");
    let before: Value = serde_json::from_slice(&before.stdout).unwrap();
    assert_eq!(before["data"]["components"]["judge"]["state"], "ok");
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(
        lane_participation,'$.judge.assessment.observed_at',?1,
        '$.judge.assessment.valid_until',?2)",
        rusqlite::params![at + 3600, at + 7200],
    )
    .unwrap();
    let (_config_dir, after) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(!after.status.success());
    let after: Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(after["ok"], false);
    assert_eq!(
        after["data"]["issues"],
        serde_json::json!(["clock_regressed"])
    );
    assert_eq!(after["data"]["healthy"], false);
    assert_eq!(after["data"]["attention_required"], true);
    assert_eq!(after["data"]["components"]["judge"]["state"], "unknown");
    assert_eq!(
        after["data"]["work"]["judge"]["intervention"]["reason"],
        "clock_regressed"
    );
}

#[test]
fn pending_execution_bound_reaches_health_cli_without_becoming_launch_authority() {
    use serde_json::json;
    let (_dir, config, db, at) = initialized_health_fixture();
    db.execute(
        "INSERT INTO operations
        (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
        SELECT 1,'judge','pending-model','generating','{}',generation,'fixture',?1,?1 FROM control",
        [at],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_evidence(operation_id,policy,evidence)
        VALUES(1,?1,?2)",
        rusqlite::params![
            json!({"pending_execution_deadline":at+3600}).to_string(),
            json!({"stage":"model_preflight","execution":"not_started",
                "state":"awaiting_admission","remaining_budget_millis":1})
            .to_string()
        ],
    )
    .unwrap();
    let (_config_dir, before) = run_health(&config, &["--min-free-mib", "0", "--verbose"]);
    assert!(before.status.success(), "{before:?}");
    let before: Value = serde_json::from_slice(&before.stdout).unwrap();
    for field in ["pending_work", "captured_work"] {
        assert_eq!(
            before["data"][field][0]["pending_execution_deadline"],
            at + 3600
        );
        assert!(before["data"][field][0]["model_deadline"].is_null());
    }
    assert_eq!(
        before["data"]["work"]["judge"]["intervention"]["reason"],
        "model_launch_awaiting_admission"
    );
    db.execute(
        "UPDATE operation_evidence SET policy=?1,evidence=json_set(
        evidence,'$.remaining_budget_millis',999999999)",
        [json!({"pending_execution_deadline":at-1}).to_string()],
    )
    .unwrap();
    let (_config_dir, expired) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(!expired.status.success());
    let expired: Value = serde_json::from_slice(&expired.stdout).unwrap();
    assert_eq!(
        expired["data"]["issues"],
        json!(["pending_model_execution_expired"])
    );
    assert_eq!(
        expired["data"]["work"]["judge"]["intervention"]["reason"],
        "pending_model_execution_expired"
    );
    assert_eq!(expired["data"]["risk"]["attention_required"], false);
    db.execute("UPDATE operation_evidence SET policy='{}'", [])
        .unwrap();
    let (_config_dir, missing) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(!missing.status.success());
    let missing: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(
        missing["data"]["warnings"],
        json!(["model_deadline_unavailable"])
    );
    assert_eq!(missing["data"]["healthy"], false);
    assert_eq!(missing["data"]["operational"]["status"], "unknown");
    assert_eq!(
        missing["data"]["issues"],
        json!(["model_deadline_unavailable"])
    );
    assert_eq!(
        missing["data"]["issues"],
        missing["data"]["operational"]["issues"]
    );
    assert_eq!(missing["data"]["components"]["judge"]["state"], "unknown");
    assert_eq!(
        missing["data"]["work"]["judge"]["intervention"]["status"],
        "undetermined"
    );
    assert_eq!(
        missing["data"]["work"]["judge"]["intervention"]["reason"],
        "model_deadline_unavailable"
    );
    let deadline: Option<i64> = db
        .query_row(
            "SELECT model_deadline FROM operation_evidence WHERE operation_id=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(deadline, None);
}

#[test]
fn partial_judge_inventory_fails_required_health_but_not_participation_opt_out() {
    let (_dir, config, db, _at) = initialized_health_fixture();
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(
        lane_participation,'$.judge.assessment.completeness','bounded_partial')",
        [],
    )
    .unwrap();
    let (_config_dir, required) = run_health(&config, &["--min-free-mib", "0"]);
    assert!(!required.status.success());
    let required: Value = serde_json::from_slice(&required.stdout).unwrap();
    assert_eq!(required["data"]["healthy"], false);
    assert_eq!(required["data"]["components"]["judge"]["state"], "unknown");
    assert_eq!(required["data"]["operational"]["status"], "unknown");
    assert!(
        required["data"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "work_evidence_unavailable")
    );
    assert_eq!(
        required["data"]["issues"],
        required["data"]["operational"]["issues"]
    );
    let (_config_dir, opted_out) = run_health(
        &config,
        &["--min-free-mib", "0", "--expect-participation", "false"],
    );
    assert!(opted_out.status.success(), "{opted_out:?}");
    let opted_out: Value = serde_json::from_slice(&opted_out.stdout).unwrap();
    assert_eq!(opted_out["data"]["healthy"], true);
    assert_eq!(opted_out["data"]["components"]["judge"]["state"], "unknown");
}

fn insert_unknown_judge_operations(db: &rusqlite::Connection, at: i64, count: i64) {
    for id in 1..=count {
        db.execute(
            "INSERT INTO operations
            (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
            SELECT ?1,'judge',?2,'unknown','{}',generation,'fixture',?3,?3 FROM control",
            rusqlite::params![id, format!("paused-judge-uncertainty-{id}"), at],
        )
        .unwrap();
    }
}

#[test]
fn clear_global_and_lane_pauses_pass_only_participation_opt_out() {
    for (global, pause, reason) in [
        (true, "UPDATE control SET paused=1", "admission_paused"),
        (
            false,
            "UPDATE lane_control SET paused=1 WHERE lane='judge'",
            "lane_paused",
        ),
    ] {
        let (_dir, config, db, _at) = initialized_health_fixture();
        db.execute(pause, []).unwrap();
        for expect in ["true", "false"] {
            let (_config_dir, output) = run_health(
                &config,
                &["--min-free-mib", "0", "--expect-participation", expect],
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let data = &report["data"];
            assert_eq!(output.status.success(), expect == "false", "{report}");
            assert_eq!(data["healthy"], expect == "false");
            assert_eq!(data["paused"], global);
            let admission = &data["participation"]["lanes"]["judge"];
            assert_eq!(admission["allowed"], false);
            assert_eq!(admission["reason"], reason);
            assert_eq!(
                data["components"]["judge"]["reasons"],
                serde_json::json!([reason])
            );
            if !global {
                assert!(
                    !data["issues"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|issue| issue == "admission_paused"),
                    "{report}"
                );
            }
            assert_eq!(admission.get("pre_intent_blocker"), Some(&Value::Null));
            assert_eq!(
                data["lane_controls"]["judge"]["authoritative_closure"]["state"],
                "closed"
            );
            if expect == "false" {
                assert_eq!(data["issues"], serde_json::json!([]));
            } else {
                assert!(
                    data["issues"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|issue| issue == reason),
                    "{report}"
                );
            }
        }
    }
}

#[test]
fn pause_opt_out_preserves_underlying_accounting_and_server_blocks() {
    use agmi::{capability::LaneId, config::ParticipationMode};
    for reason in [
        "account_uncertainty",
        "manual_authorization_required",
        "lane_unresolved_capacity",
        "shared_server_restriction",
    ] {
        let (_dir, mut config, db, at) = initialized_health_fixture();
        db.execute("UPDATE control SET paused=1", []).unwrap();
        match reason {
            "account_uncertainty" => insert_unknown_judge_operations(&db, at, 1),
            "lane_unresolved_capacity" => insert_unknown_judge_operations(&db, at, 4),
            "manual_authorization_required" => {
                config.capabilities.judge.participation.mode = ParticipationMode::Manual;
                let revision = config.lane_revision(LaneId::Judge).unwrap();
                db.execute(
                    "UPDATE runtime_policy SET policy=json_set(policy,
                    '$.capabilities.judge.participation.mode','manual',
                    '$.lane_revisions.judge',?1)",
                    [&revision],
                )
                .unwrap();
                db.execute(
                    "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                    '$.judge.stamp.lane_config_revision',?1)",
                    [&revision],
                )
                .unwrap();
                insert_unknown_judge_operations(&db, at, 1);
            }
            "shared_server_restriction" => {
                let origin = config
                    .network
                    .base_url
                    .split('/')
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("/");
                let authority = format!("{}\n{}", config.network.chain, config.network.address);
                db.execute("INSERT INTO request_restrictions
                    (authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
                    VALUES(?1,?2,'answer_judge_effects','','server',?3,?4,'paused-server-restriction','server',0,1)",
                    rusqlite::params![authority, origin, at + 3600, at]).unwrap();
            }
            _ => unreachable!(),
        }
        for expect in ["true", "false"] {
            let (_config_dir, output) = run_health(
                &config,
                &["--min-free-mib", "0", "--expect-participation", expect],
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let data = &report["data"];
            assert!(!output.status.success(), "{reason}: {report}");
            assert_eq!(data["healthy"], false);
            let admission = &data["participation"]["lanes"]["judge"];
            assert_eq!(admission["allowed"], false);
            assert_eq!(admission["reason"], "admission_paused");
            assert_eq!(
                admission["pre_intent_blocker"]["reason"], reason,
                "{report}"
            );
            if expect == "false" {
                assert_eq!(data["issues"], serde_json::json!([reason]), "{report}");
                assert_eq!(data["operational"]["status"], "blocked");
            }
        }
    }
}

#[test]
fn paused_current_bindings_keep_read_failures_without_folding_unrelated_reads() {
    use agmi::{capability::LaneId, config::ParticipationMode};
    use serde_json::json;
    for pause in [
        "UPDATE control SET paused=1",
        "UPDATE lane_control SET paused=1 WHERE lane='judge'",
    ] {
        for state in ["queued", "unknown"] {
            let (_dir, mut config, db, at) = initialized_health_fixture();
            config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
            config
                .capabilities
                .judge
                .participation
                .uncertainty_grace_seconds = 0;
            let revision = config.lane_revision(LaneId::Judge).unwrap();
            db.execute(
                "UPDATE runtime_policy SET policy=json_set(policy,
                '$.capabilities.judge.participation.mode','participation_first',
                '$.capabilities.judge.participation.uncertainty_grace_seconds',0,
                '$.lane_revisions.judge',?1)",
                [&revision],
            )
            .unwrap();
            db.execute(
                "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                '$.judge.stamp.lane_config_revision',?1)",
                [&revision],
            )
            .unwrap();
            db.execute(pause, []).unwrap();
            db.execute("INSERT INTO operations
                (id,kind,work_key,state,request,generation,revision,created_at,updated_at,job_id,binding_revision)
                SELECT 1,'judge','bound-read',?1,'{}',generation,'fixture',?2,?2,'fixture-job',1 FROM control",
                rusqlite::params![state,at]).unwrap();
            db.execute("INSERT INTO read_state
                (owner,purpose,resource,operation_id,binding_revision,failures,last_failure_at,failure_category,status)
                VALUES('judge','job','1:1',1,1,1,?1,'http',503)", [at]).unwrap();
            for (case, expected_healthy) in [
                ("failed", false),
                ("superseded", true),
                ("wrong_binding", true),
                ("discovery", true),
            ] {
                match case {
                    "superseded" => {
                        db.execute(
                            "UPDATE read_state SET last_success_at=?1,last_failure_at=?2,
                            failure_category=NULL,status=200",
                            rusqlite::params![at, at - 1],
                        )
                        .unwrap();
                    }
                    "wrong_binding" => {
                        db.execute(
                            "UPDATE read_state SET binding_revision=2,last_success_at=NULL,
                            last_failure_at=?1,failure_category='http',status=503",
                            [at],
                        )
                        .unwrap();
                    }
                    "discovery" => {
                        db.execute(
                            "UPDATE read_state SET purpose='discovery',resource='assignments',
                            operation_id=NULL,binding_revision=NULL",
                            [],
                        )
                        .unwrap();
                    }
                    _ => {}
                }
                let (_config_dir, output) = run_health(
                    &config,
                    &["--min-free-mib", "0", "--expect-participation", "false"],
                );
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                let data = &report["data"];
                assert_eq!(
                    data["participation"]["lanes"]["judge"].get("pre_intent_blocker"),
                    Some(&Value::Null),
                    "{case}: {report}"
                );
                assert_eq!(
                    output.status.success(),
                    expected_healthy,
                    "{state}/{case}: {report}"
                );
                assert_eq!(data["healthy"], expected_healthy);
                assert_eq!(
                    data["issues"],
                    if expected_healthy {
                        json!([])
                    } else {
                        json!(["api_dependency_unavailable"])
                    },
                    "{state}/{case}: {report}"
                );
                if !expected_healthy {
                    assert_eq!(data["operational"]["status"], "degraded");
                }
            }
        }
    }
}

fn persist_diagnostic_policy(config: &Config, db: &rusqlite::Connection) {
    use serde_json::json;
    let mut policy = serde_json::to_value(config).unwrap();
    policy["lane_revisions"] = json!({"answer":"fixture","judge":"fixture","mine":"fixture"});
    db.execute("UPDATE runtime_policy SET policy=?1", [policy.to_string()])
        .unwrap();
}

fn diagnostic_lane(
    config: &mut Config,
    db: &rusqlite::Connection,
    lane: &str,
    limit: agmi::config::CountLimit,
    at: i64,
) {
    use agmi::config::{Mode, ParticipationMode};
    use serde_json::json;
    config.capabilities.answer.mode = if lane == "answer" {
        Mode::Active
    } else {
        Mode::Off
    };
    config.capabilities.judge.mode = if lane == "judge" {
        Mode::Active
    } else {
        Mode::Off
    };
    config.capabilities.mine.mode = if lane == "mine" {
        Mode::Active
    } else {
        Mode::Off
    };
    config.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = limit;
    config.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = limit;
    config.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .mine
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = limit;
    config.capabilities.mine.schedule.each_epoch = true;
    persist_diagnostic_policy(config, db);
    if lane != "judge" {
        db.execute("INSERT OR REPLACE INTO lane_observations
            (lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
            SELECT ?1,1,generation,1,?2,?2,2,?2,0,'fixture','{}' FROM control",
            rusqlite::params![lane,at]).unwrap();
    }
    db.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,last_success_at,status)
        VALUES(?1,'discovery',?2,?3,200)",
        rusqlite::params![
            lane,
            if lane == "judge" {
                "assignments"
            } else {
                "challenge"
            },
            at
        ],
    )
    .unwrap();
    if lane == "judge" {
        db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
            '$.judge.assessment.locally_judgeable',json('true'),
            '$.judge.assessment.observed_opportunities',1,'$.judge.assessment.eligible_candidates',1)",
            []).unwrap();
    }
    // Keep serialized effective modes coherent with the canonical policy.
    db.execute(
        "UPDATE runtime_state SET capabilities=?1",
        [json!({"answer":config.capabilities.answer.mode,
            "judge":config.capabilities.judge.mode,"mine":config.capabilities.mine.mode})
        .to_string()],
    )
    .unwrap();
}

fn retained_remote(db: &rusqlite::Connection, lane: &str, state: &str, epoch: u64, at: i64) {
    use serde_json::json;
    let receipt = matches!(state, "included_pending" | "confirmed");
    db.execute("INSERT INTO operations
        (id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at,job_id,txid,binding_revision)
        SELECT 1,?1,?2,?3,?4,'{}',generation,'fixture',?5,?5,?6,?7,1 FROM control",
        rusqlite::params![lane,format!("{epoch}:retained"),state,
            json!({"solver":{"epoch":epoch}}).to_string(),at-10000,
            if receipt {None} else {Some("retained-job")},
            if receipt {Some("a".repeat(64))} else {None}]).unwrap();
    db.execute("INSERT INTO read_state
        (owner,purpose,resource,operation_id,binding_revision,failures,last_failure_at,failure_category,status,local_next_at)
        VALUES(?1,?2,'1:1',1,1,3,?3,'http',404,?4)",
        rusqlite::params![lane,if receipt {"receipt"} else {"job"},at,at+60]).unwrap();
}

#[test]
fn required_missing_binding_is_not_limited_to_the_read_page() {
    use agmi::config::CountLimit;
    use rusqlite::params;

    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Unbounded, at);
    retained_remote(&db, "answer", "queued", 2, at);
    db.execute("INSERT INTO operations
        (id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at,job_id,binding_revision)
        SELECT 2,kind,'2:other',state,request,payload,generation,revision,created_at,updated_at,'second-job',1
        FROM operations WHERE id=1", []).unwrap();
    let initial = diagnostic_health(&config);
    let selected = initial["work"]["answer"]["operation_id"].as_i64().unwrap();
    let missing = 3 - selected;
    db.execute("DELETE FROM read_state WHERE purpose='job'", [])
        .unwrap();
    db.execute("INSERT INTO read_state
        (owner,purpose,resource,operation_id,binding_revision,failures,last_failure_at,failure_category,status,local_next_at)
        VALUES('answer','job',?1,?2,1,1,?3,'http',404,?4)",
        params![format!("{missing}:1"), missing, at, at+60]).unwrap();
    db.execute(
        "WITH RECURSIVE filler(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM filler WHERE n<257)
        INSERT INTO read_state(owner,purpose,resource,status)
        SELECT 'judge','discovery','fixture-'||n,200 FROM filler",
        [],
    )
    .unwrap();

    let reads =
        agmi::health::local_status(&config.state_dir.join("config.toml"), &config, at).unwrap();
    assert_eq!(reads["reads_truncated"], true);
    assert!(
        reads["reads"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["operation_id"] != missing)
    );
    let report = diagnostic_health(&config);
    assert_eq!(report["work"]["answer"]["operation_id"], selected);
    assert_eq!(
        report["work"]["answer"]["required_missing_observation"]["operation_id"],
        missing
    );
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue == "api_dependency_unavailable")
    );
    assert!(!agmi::health::managed_health_wait(&report));

    db.execute(
        "UPDATE operations SET state='confirmed',job_id=NULL,txid=?1 WHERE id=?2",
        params!["a".repeat(64), missing],
    )
    .unwrap();
    db.execute(
        "UPDATE read_state SET purpose='receipt' WHERE operation_id=?1",
        [missing],
    )
    .unwrap();
    let background = diagnostic_health(&config);
    assert_eq!(
        background["work"]["answer"]["required_missing_observation"],
        Value::Null
    );

    db.execute("DELETE FROM operations WHERE id=?1", [selected])
        .unwrap();
    db.execute("DELETE FROM read_state WHERE resource LIKE 'fixture-%'", [])
        .unwrap();
    db.execute(
        "UPDATE operations SET work_key='1:older',request='{\"solver\":{\"epoch\":1}}'
        WHERE id=?1",
        [missing],
    )
    .unwrap();
    let origin = reqwest::Url::parse(&config.network.base_url)
        .unwrap()
        .origin()
        .ascii_serialization();
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    db.execute("INSERT INTO request_restrictions
        (authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
        VALUES(?1,?2,'answer_judge_effects','','server_retry_after',?3,?4,'fixture','server',0,1)",
        params![authority, origin, at+180, at]).unwrap();
    let mut report =
        agmi::health::local_status(&config.state_dir.join("config.toml"), &config, at).unwrap();
    assert_eq!(report["work"]["answer"]["operation_id"], missing);
    assert!(
        report["reads"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["operation_id"] == missing && row["status"] == 404)
    );
    report["process_observation"] =
        serde_json::json!({"state":"observed_match","owner":"managed","run_mode":"continuous"});
    agmi::health::enrich_status(&mut report, agmi::health::Options::default(), at);
    assert_eq!(
        report["issues"],
        serde_json::json!(["admission_blocked", "shared_server_restriction"])
    );
    assert!(
        agmi::health::managed_health_wait(&report),
        "{}",
        report["intervention"]
    );
}

fn diagnostic_health(config: &Config) -> Value {
    agmi::health::check(
        &config.state_dir.join("config.toml"),
        config,
        agmi::health::Options {
            min_free_mib: 0,
            ..agmi::health::Options::default()
        },
    )
    .unwrap()
}

#[test]
fn finite_and_unbounded_remote_history_is_risk_across_every_lane_and_surface() {
    use agmi::config::CountLimit;
    for lane in ["answer", "judge", "mine"] {
        for limit in [CountLimit::Bounded(4), CountLimit::Unbounded] {
            for state in ["unknown", "queued", "included_pending", "confirmed"] {
                let (_dir, mut config, db, at) = initialized_health_fixture();
                diagnostic_lane(&mut config, &db, lane, limit, at);
                retained_remote(&db, lane, state, 1, at);
                let version: i64 = db
                    .query_row("PRAGMA data_version", [], |row| row.get(0))
                    .unwrap();
                let health = diagnostic_health(&config);
                let status =
                    agmi::runtime::status(&config.state_dir.join("config.toml"), &config).unwrap();
                for report in [&health, &status] {
                    assert_eq!(
                        report["healthy"], true,
                        "{lane}/{limit:?}/{state}: {report}"
                    );
                    assert_eq!(report["operational"]["status"], "clear");
                    assert_eq!(report["components"][lane]["state"], "ok");
                    assert_eq!(report["work"][lane]["operational"]["state"], "ok");
                    assert_eq!(report["risk"]["background_remote_work"], 1);
                    assert_eq!(report["risk"]["attention_required"], true);
                    assert_eq!(report["attention_required"], true);
                    assert_eq!(
                        report["work"][lane]["background_recovery"]["bound_count"],
                        1
                    );
                    assert_eq!(report["pending_work"][0]["state"], state);
                    assert_eq!(
                        report["pending_work"][0]["nonblocking_for_fresh_work"],
                        true
                    );
                    assert_eq!(report["participation"]["lanes"][lane]["allowed"], true);
                    assert_ne!(report["work"][lane]["next_action"], "read_job");
                    assert_ne!(report["work"][lane]["next_action"], "read_receipt");
                    assert_eq!(
                        report["components"]["api"]["resources"][0]["health"]["state"],
                        "degraded"
                    );
                }
                assert_eq!(
                    status["assessment_scope"]["state_filesystem"],
                    "not_assessed"
                );
                if limit == CountLimit::Bounded(4) && state == "queued" {
                    let path = config
                        .state_dir
                        .parent()
                        .unwrap()
                        .join("diagnostic-config.toml");
                    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
                    for command in ["status", "health", "doctor"] {
                        let mut process = Command::new(env!("CARGO_BIN_EXE_agmi"));
                        process.arg("--config").arg(&path).args(["--json", command]);
                        if command == "health" {
                            process.args(["--min-free-mib", "0"]);
                        }
                        let output = process.output().unwrap();
                        assert!(
                            output.status.success() == (command != "doctor"),
                            "{command}: {}",
                            String::from_utf8_lossy(&output.stdout)
                        );
                        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
                        let report = &envelope["data"];
                        assert!(report["intervention"]["unattended"].is_null());
                        assert_eq!(report["operational"]["status"], "clear");
                        assert_eq!(report["risk"]["background_remote_work"], 1);
                        assert_eq!(
                            report["work"][lane]["background_recovery"]["bound_count"],
                            1
                        );
                        assert!(
                            report["work"][lane]["background_recovery"]["next_actions"].is_array()
                        );
                        assert_eq!(
                            report["components"]["api"]["background_resources"]["degraded"],
                            1
                        );
                    }
                }
                let after: i64 = db
                    .query_row("PRAGMA data_version", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(after, version, "diagnostics mutated the journal");
            }
        }
    }
}

#[test]
fn finite_capacity_and_strict_gates_survive_background_recovery() {
    use agmi::config::{CountLimit, ParticipationMode};
    for lane in ["answer", "judge", "mine"] {
        let (_dir, mut config, db, at) = initialized_health_fixture();
        diagnostic_lane(&mut config, &db, lane, CountLimit::Bounded(1), at);
        retained_remote(&db, lane, "unknown", 1, at);
        let full = diagnostic_health(&config);
        assert_eq!(full["healthy"], false, "{full}");
        assert_eq!(
            full["participation"]["lanes"][lane]["reason"],
            "lane_unresolved_capacity"
        );
        assert_eq!(full["work"][lane]["background_recovery"]["count"], 0);
        assert_eq!(full["components"][lane]["state"], "blocked");
        diagnostic_lane(&mut config, &db, lane, CountLimit::Bounded(4), at);
        assert_eq!(diagnostic_health(&config)["healthy"], true);
        match lane {
            "answer" => config.capabilities.answer.participation.mode = ParticipationMode::Strict,
            "judge" => config.capabilities.judge.participation.mode = ParticipationMode::Strict,
            _ => config.capabilities.mine.participation.mode = ParticipationMode::Strict,
        }
        persist_diagnostic_policy(&config, &db);
        let strict = diagnostic_health(&config);
        assert_eq!(strict["healthy"], false);
        assert_eq!(
            strict["participation"]["lanes"][lane]["reason"],
            "account_uncertainty"
        );
        assert_eq!(strict["pending_work"][0]["state"], "unknown");
    }
}

#[test]
fn same_work_without_a_viable_path_is_not_background_or_healthy() {
    use agmi::config::CountLimit;
    for lane in ["answer", "judge", "mine"] {
        let (_dir, mut config, db, at) = initialized_health_fixture();
        diagnostic_lane(&mut config, &db, lane, CountLimit::Bounded(4), at);
        retained_remote(&db, lane, "unknown", 2, at);
        // Isolate the work obligation from a transport failure.
        db.execute("DELETE FROM read_state WHERE purpose='job'", [])
            .unwrap();
        if lane == "judge" {
            db.execute(
                "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                '$.judge.assessment.locally_judgeable',json('false'),
                '$.judge.assessment.eligible_candidates',0,
                '$.judge.assessment.exclusions',json('{\"already_attempted\":1}'),
                '$.judge.assessment.excluded_work',json('[{\"work_key\":\"2:retained\",\"reason\":\"already_attempted\"}]'),
                '$.judge.assessment.excluded_work_truncated',json('false'))",
                [],
            )
            .unwrap();
        }
        let health = diagnostic_health(&config);
        assert_eq!(health["healthy"], false, "{lane}: {health}");
        assert_eq!(health["components"][lane]["state"], "blocked");
        assert_eq!(health["work"][lane]["background_recovery"]["count"], 0);
        assert_eq!(
            health["pending_work"][0]["nonblocking_for_fresh_work"],
            false
        );
        assert!(
            health["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue == "current_work_outcome_unresolved")
        );
        assert!(
            !health["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue == "pending_work_overdue")
        );
    }
}

#[test]
fn accepted_linked_answer_and_current_confirmed_receipt_are_followup_not_failure() {
    use agmi::config::{CountLimit, HistoricalAnswerCapacity};
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Bounded(1), at);
    config
        .capabilities
        .answer
        .participation
        .historical_unknown_answer_capacity = HistoricalAnswerCapacity::AcceptedLinked;
    persist_diagnostic_policy(&config, &db);
    retained_remote(&db, "answer", "unknown", 2, at);
    db.execute("UPDATE operations SET job_id=NULL WHERE id=1", [])
        .unwrap();
    db.execute("DELETE FROM read_state WHERE purpose='job'", [])
        .unwrap();
    db.execute(
        "INSERT INTO operation_evidence(operation_id,dispatch_sequence) VALUES(1,1)",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO operations
        (id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at,txid,binding_revision)
        SELECT 2,'answer','2:accepted','confirmed',request,payload,generation,revision,created_at,updated_at,?1,1
        FROM operations WHERE id=1", ["b".repeat(64)]).unwrap();
    db.execute(
        "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(2,1,1)",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE lane_observations SET answered=1 WHERE lane='answer'",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO read_state
        (owner,purpose,resource,operation_id,binding_revision,failures,last_failure_at,failure_category,status)
        VALUES('answer','receipt','2:1',2,1,2,?1,'transport',503)", [at]).unwrap();
    let report = diagnostic_health(&config);
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(
        report["participation"]["lanes"]["answer"]["capacity_exempt_count"],
        1
    );
    assert_eq!(report["risk"]["unresolved_effects"], 1);
    assert_eq!(report["risk"]["background_remote_work"], 2);
    assert_eq!(
        report["work"]["answer"]["background_recovery"]["unbound_count"],
        1
    );
    assert_eq!(
        report["work"]["answer"]["background_recovery"]["bound_count"],
        1
    );
    assert_eq!(report["components"]["answer"]["state"], "ok");
    assert_eq!(report["work"]["answer"]["progress"], "complete");
    assert_eq!(report["pending_work"][0]["state"], "unknown");
    assert_eq!(report["pending_work"][1]["state"], "confirmed");
}

#[test]
fn background_history_cannot_supply_missing_inventory_or_hide_current_failures() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    retained_remote(&db, "judge", "queued", 1, at);
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.observed_opportunities',0,
        '$.judge.assessment.eligible_candidates',0)", []).unwrap();
    let idle = diagnostic_health(&config);
    assert_eq!(idle["healthy"], true, "{idle}");
    assert_eq!(idle["work"]["judge"]["progress"], "idle");
    for mutation in [
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,'$.judge.assessment.completeness','bounded_partial')",
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,'$.judge.assessment.completeness','complete','$.judge.assessment.valid_until',0)",
        "UPDATE runtime_state SET lane_participation=NULL",
    ] {
        db.execute(mutation, []).unwrap();
        let missing = diagnostic_health(&config);
        assert_eq!(missing["healthy"], false, "{missing}");
        assert_eq!(
            missing["components"]["judge"]["state"], "unknown",
            "{missing}"
        );
        assert_ne!(missing["work"]["judge"]["progress"], "idle");
        assert_eq!(missing["risk"]["background_remote_work"], 1);
        assert!(
            !missing["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue == "pending_work_overdue")
        );
    }
    db.execute("UPDATE read_state SET last_failure_at=?1,failures=1,status=503,failure_category='transport'
        WHERE purpose='discovery'", [at]).unwrap();
    let failed = diagnostic_health(&config);
    assert_eq!(failed["healthy"], false);
    assert_eq!(failed["components"]["judge"]["state"], "degraded");
    assert!(
        failed["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue == "api_dependency_unavailable")
    );
    db.execute(
        "UPDATE hosted_identity_evidence SET rejection='authentication_failed'",
        [],
    )
    .unwrap();
    let rejected = diagnostic_health(&config);
    assert_eq!(rejected["healthy"], false);
    assert_ne!(rejected["components"]["controller"]["state"], "ok");
}

#[test]
fn current_local_deadlines_survive_background_history_and_intent_overlays() {
    use agmi::config::{CountLimit, Mode};
    for lane in ["answer", "judge", "mine"] {
        for intent in ["active", "paused", "off", "read_only", "stopped"] {
            let (_dir, mut config, db, at) = initialized_health_fixture();
            diagnostic_lane(&mut config, &db, lane, CountLimit::Unbounded, at);
            retained_remote(&db, lane, "unknown", 1, at);
            db.execute("INSERT INTO operations
                (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
                SELECT 2,?1,'current-dispatch','dispatching','{}',generation,'fixture',?2,?2 FROM control",
                rusqlite::params![lane,at-10000]).unwrap();
            db.execute(
                "INSERT INTO operation_evidence(operation_id,http_deadline) VALUES(2,?1)",
                [at - 10000],
            )
            .unwrap();
            match intent {
                "paused" => {
                    db.execute("UPDATE control SET paused=1", []).unwrap();
                }
                "stopped" => {
                    db.execute("UPDATE runtime_state SET controller_stopped=1", [])
                        .unwrap();
                }
                "off" | "read_only" => {
                    let mode = if intent == "off" {
                        Mode::Off
                    } else {
                        Mode::ReadOnly
                    };
                    match lane {
                        "answer" => config.capabilities.answer.mode = mode,
                        "judge" => config.capabilities.judge.mode = mode,
                        _ => config.capabilities.mine.mode = mode,
                    }
                    persist_diagnostic_policy(&config, &db);
                }
                _ => {}
            }
            let report = diagnostic_health(&config);
            assert_eq!(report["healthy"], false, "{lane}/{intent}: {report}");
            assert_eq!(report["components"][lane]["state"], "degraded");
            assert!(
                report["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|issue| issue == "dispatch_outcome_uncertain")
            );
            assert_eq!(
                report["work"][lane]["intervention"]["next_action"],
                "inspect_operations"
            );
            assert_eq!(report["pending_work"][0]["state"], "unknown");
            assert_eq!(report["pending_work"][1]["state"], "dispatching");
            if lane != "mine" {
                db.execute("UPDATE operations SET state='generating' WHERE id=2", [])
                    .unwrap();
                db.execute("UPDATE operation_evidence SET model_deadline=?1,http_deadline=NULL WHERE operation_id=2",
                    [at-10000]).unwrap();
                let model = diagnostic_health(&config);
                assert_eq!(model["healthy"], false);
                assert_eq!(model["components"][lane]["state"], "degraded");
                assert!(
                    model["issues"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|issue| issue == "model_work_overdue")
                );
            }
        }
    }
}

#[test]
fn eligible_same_epoch_answer_retry_does_not_make_its_old_job_a_dependency() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Bounded(4), at);
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;
    persist_diagnostic_policy(&config, &db);
    retained_remote(&db, "answer", "unknown", 2, at);
    let report = diagnostic_health(&config);
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(report["work"]["answer"]["retry"]["policy_eligible"], true);
    assert_eq!(
        report["pending_work"][0]["nonblocking_for_fresh_work"],
        true
    );
    assert_eq!(
        report["work"]["answer"]["intervention"]["next_action"],
        "revalidate_challenge"
    );
    assert_eq!(
        report["work"]["answer"]["intervention"]["requires_fresh_eligibility"],
        true
    );
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 1;
    persist_diagnostic_policy(&config, &db);
    let exhausted = diagnostic_health(&config);
    assert_eq!(exhausted["healthy"], false);
    assert_eq!(
        exhausted["work"]["answer"]["retry"]["policy_eligible"],
        false
    );
    assert_eq!(
        exhausted["pending_work"][0]["nonblocking_for_fresh_work"],
        false
    );
    assert_eq!(exhausted["pending_work"][0]["state"], "unknown");
}

#[test]
fn confirmed_current_mine_is_completed_participation_with_retained_finality_followup() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "mine", CountLimit::Bounded(4), at);
    retained_remote(&db, "mine", "confirmed", 2, at);
    let report = diagnostic_health(&config);
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(report["work"]["mine"]["phase"], "completed");
    assert_eq!(report["work"]["mine"]["progress"], "complete");
    assert_eq!(
        report["work"]["mine"]["background_recovery"]["bound_count"],
        1
    );
    assert_eq!(report["pending_work"][0]["state"], "confirmed");
    assert_eq!(report["risk"]["attention_required"], true);
    db.execute(
        "UPDATE lane_observations SET observed_at=1 WHERE lane='mine'",
        [],
    )
    .unwrap();
    let stale = diagnostic_health(&config);
    assert_eq!(stale["healthy"], false);
    assert_eq!(stale["components"]["mine"]["state"], "unknown");
    assert_ne!(stale["work"]["mine"]["progress"], "complete");
}

#[test]
fn confirmed_current_judgment_is_accepted_with_nonblocking_finality_followup() {
    use agmi::config::CountLimit;
    use serde_json::json;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    retained_remote(&db, "judge", "confirmed", 2, at);
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),
        '$.judge.assessment.eligible_candidates',0,
        '$.judge.assessment.exclusions',json('{\"already_attempted\":1}'),
        '$.judge.assessment.excluded_work',json('[{\"work_key\":\"2:retained\",\"reason\":\"already_attempted\"}]'),
        '$.judge.assessment.excluded_work_truncated',json('false'))",
        [],
    )
    .unwrap();
    let path = config
        .state_dir
        .parent()
        .unwrap()
        .join("diagnostic-config.toml");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let version: i64 = db
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap();
    for command in ["status", "health", "doctor"] {
        let mut process = Command::new(env!("CARGO_BIN_EXE_agmi"));
        process
            .arg("--config")
            .arg(&path)
            .args(["--json", command, "--verbose"]);
        if command == "health" {
            process.args(["--min-free-mib", "0"]);
        }
        let output = process.output().unwrap();
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &envelope["data"];
        assert_eq!(
            output.status.success(),
            command != "doctor",
            "{command}: {envelope}"
        );
        assert!(report["intervention"]["unattended"].is_null());
        assert_eq!(report["healthy"], true, "{command}: {report}");
        assert_eq!(report["operational"]["status"], "clear");
        assert_eq!(report["components"]["judge"]["state"], "ok");
        assert_eq!(report["work"]["judge"]["progress"], "idle");
        assert_eq!(
            report["work"]["judge"]["next_action"],
            "observe_assignments"
        );
        assert_eq!(
            report["work"]["judge"]["intervention"]["status"],
            "none_required"
        );
        assert_eq!(report["pending_work"][0]["state"], "confirmed");
        assert_eq!(
            report["pending_work"][0]["nonblocking_for_fresh_work"],
            true
        );
        assert_eq!(report["risk"]["background_remote_work"], 1);
        assert_eq!(report["risk"]["attention_required"], true);
        assert_eq!(
            report["work"]["judge"]["background_recovery"]["bound_count"],
            1
        );
        assert_eq!(
            report["components"]["api"]["resources"][0]["dependency"],
            "background_remote_work"
        );
        assert_eq!(
            report["components"]["api"]["resources"][0]["health"]["state"],
            "degraded"
        );
        assert_eq!(
            report["lane_participation"]["judge"]["finality"],
            "not_verified"
        );
        assert_eq!(report["issues"], json!([]));
    }
    let after: i64 = db
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        after, version,
        "diagnostics mutated confirmed participation"
    );

    // Acceptance of this receipt cannot establish fresh assignment inventory.
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.valid_until',0)",
        [],
    )
    .unwrap();
    for report in [
        diagnostic_health(&config),
        agmi::runtime::status(&config.state_dir.join("config.toml"), &config).unwrap(),
    ] {
        assert_eq!(report["healthy"], false, "{report}");
        assert_eq!(report["operational"]["status"], "unknown", "{report}");
        assert_eq!(report["components"]["judge"]["state"], "unknown");
        assert_ne!(report["work"]["judge"]["progress"], "idle");
        assert_eq!(report["pending_work"][0]["state"], "confirmed");
        assert_eq!(
            report["pending_work"][0]["nonblocking_for_fresh_work"],
            true
        );
        assert_eq!(report["risk"]["background_remote_work"], 1);
    }

    // Another current unknown is still unresolved even beside accepted work.
    db.execute(
        "INSERT INTO operations
        (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
        SELECT 2,'judge','other-current','unknown','{}',generation,'fixture',?1,?1 FROM control",
        [at],
    )
    .unwrap();
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.valid_until',?1,
        '$.judge.assessment.exclusions',json('{\"already_attempted\":2}'),
        '$.judge.assessment.excluded_work',json('[{\"work_key\":\"2:retained\",\"reason\":\"already_attempted\"},{\"work_key\":\"other-current\",\"reason\":\"already_attempted\"}]'))",
        [at + 3600],
    )
    .unwrap();
    let blocked = diagnostic_health(&config);
    assert_eq!(blocked["healthy"], false, "{blocked}");
    assert_eq!(blocked["components"]["judge"]["state"], "blocked");
    assert_eq!(
        blocked["pending_work"][0]["nonblocking_for_fresh_work"],
        true
    );
    assert_eq!(
        blocked["pending_work"][1]["nonblocking_for_fresh_work"],
        false
    );
    assert_eq!(blocked["risk"]["background_remote_work"], 1);
    assert!(
        blocked["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue == "current_work_outcome_unresolved")
    );
}

#[test]
fn model_failure_categories_require_model_attempt_failure_evidence() {
    use agmi::config::CountLimit;
    use serde_json::json;
    for lane in ["answer", "judge"] {
        for (state, execution, outcome, code, diagnostic, category) in [
            (
                "confirmed",
                "completed",
                "captured",
                "captured",
                "included",
                None,
            ),
            ("final", "completed", "captured", "captured", "final", None),
            (
                "queued",
                "completed",
                "captured",
                "captured",
                "native_auth_unavailable",
                None,
            ),
            ("rejected", "", "", "", "invalid_model_output", None),
            (
                "model_unknown",
                "unknown",
                "unknown",
                "artifact_request_digest_mismatch",
                "included",
                Some("artifact_request_digest_mismatch"),
            ),
            (
                "prelaunch_failed",
                "not_started",
                "not_started",
                "native_auth_unavailable",
                "included",
                Some("native_auth_unavailable"),
            ),
            (
                "prelaunch_failed",
                "not_started",
                "not_started",
                "executable_unavailable",
                "included",
                Some("executable_unavailable"),
            ),
            (
                "rejected",
                "completed",
                "invalid",
                "native_artifact_invalid",
                "included",
                Some("native_artifact_invalid"),
            ),
        ] {
            let (_dir, mut config, db, at) = initialized_health_fixture();
            diagnostic_lane(&mut config, &db, lane, CountLimit::Bounded(4), at);
            let completion = (!outcome.is_empty()).then(|| json!({
                "phase":if execution == "not_started" {"preflight"} else {"artifact_validation"},
                "execution":execution,"outcome":outcome,"reason_code":code,
                "collected_at":at,"preflight_started_at":at,
                "inference_spawned_at":if execution == "not_started" {None} else {Some(at)},
                "reported":{},
                "cancellation":{"requested_at":null,"local_process_stop":"not_requested",
                    "remote_run_stop":"not_requested"}
            }));
            let attempt = completion.map(|completion| json!({
                "producer":{"requested":{"model":"fixture-model"}},
                "launch":if execution == "not_started" {Value::Null} else {json!({"admitted_at":at})},
                "completion":completion
            }));
            db.execute(
                "INSERT INTO operations
                (id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at,txid,job_id,binding_revision)
                SELECT 1,?1,'2:attempt',?2,?3,?4,generation,'fixture',?5,?5,?6,?7,1 FROM control",
                rusqlite::params![
                    lane, state, json!({"solver":{"epoch":2}}).to_string(),
                    (outcome == "captured").then_some("{}"), at,
                    matches!(state, "confirmed" | "final").then(|| "a".repeat(64)),
                    (state == "queued").then_some("fixture-job")
                ],
            )
            .unwrap();
            db.execute(
                "INSERT INTO operation_evidence(operation_id,evidence,model_attempt)
                VALUES(1,?1,?2)",
                rusqlite::params![
                    json!({"reason":diagnostic}).to_string(),
                    attempt.as_ref().map(Value::to_string)
                ],
            )
            .unwrap();
            for report in [
                diagnostic_health(&config),
                agmi::runtime::status(&config.state_dir.join("config.toml"), &config).unwrap(),
            ] {
                let model = &report["work"][lane]["model"];
                assert_eq!(model["operation_id"], 1, "{lane}/{state}: {report}");
                assert_eq!(
                    model["failure_category"],
                    json!(category),
                    "{lane}/{state}: {report}"
                );
                assert_eq!(model["current_route"], true);
                assert_eq!(
                    model["budget_used"],
                    if execution == "not_started" { 0 } else { 1 }
                );
                assert_eq!(
                    model["unresolved_attempts"],
                    if execution == "unknown" || execution.is_empty() {
                        1
                    } else {
                        0
                    }
                );
                if code == "native_auth_unavailable" {
                    assert_eq!(
                        report["work"][lane]["intervention"]["reason"],
                        "model_authentication_failed"
                    );
                } else if code == "executable_unavailable" {
                    assert_eq!(
                        report["work"][lane]["intervention"]["reason"],
                        "model_configuration_failed"
                    );
                }
            }
            let retained: Option<String> = db
                .query_row(
                    "SELECT model_attempt FROM operation_evidence WHERE operation_id=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(retained, attempt.as_ref().map(Value::to_string));
        }
    }
}

#[test]
fn current_discovery_and_identity_faults_remain_separate_from_background_sibling_reads() {
    use agmi::config::{CountLimit, Mode};
    let (_dir, mut config, db, at) = initialized_health_fixture();
    for lane in ["answer", "judge", "mine"] {
        diagnostic_lane(&mut config, &db, lane, CountLimit::Bounded(4), at - 2);
    }
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    persist_diagnostic_policy(&config, &db);
    retained_remote(&db, "judge", "queued", 1, at);
    assert_eq!(diagnostic_health(&config)["healthy"], true);
    for lane in ["answer", "judge", "mine"] {
        db.execute("UPDATE read_state SET last_failure_at=?1,failures=1,status=503,failure_category='transport'
            WHERE owner=?2 AND purpose='discovery'", rusqlite::params![at,lane]).unwrap();
        let report = diagnostic_health(&config);
        assert_eq!(report["healthy"], false);
        assert_eq!(report["components"][lane]["state"], "degraded", "{report}");
        assert_eq!(report["work"][lane]["operational"]["state"], "degraded");
        for sibling in ["answer", "judge", "mine"]
            .into_iter()
            .filter(|other| *other != lane)
        {
            assert_eq!(report["components"][sibling]["state"], "ok", "{report}");
        }
        db.execute(
            "UPDATE read_state SET last_failure_at=NULL,failures=0,status=200,failure_category=NULL
            WHERE owner=?1 AND purpose='discovery'",
            [lane],
        )
        .unwrap();
    }
    db.execute(
        "UPDATE hosted_identity_evidence SET rejection='authentication_failed'",
        [],
    )
    .unwrap();
    let identity = diagnostic_health(&config);
    assert_eq!(identity["healthy"], false);
    assert_eq!(identity["components"]["controller"]["state"], "blocked");
    assert_eq!(identity["work"]["judge"]["background_recovery"]["count"], 0);
    assert_eq!(identity["pending_work"][0]["state"], "queued");
}

#[test]
fn managed_health_does_not_hide_discovery_failure_during_an_admission_wait() {
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(
        &mut config,
        &db,
        "answer",
        agmi::config::CountLimit::Bounded(4),
        at - 2,
    );
    db.execute(
        "INSERT INTO operations
        (id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at,next_at)
        SELECT 1,'answer','2:fixture','retry','{\"solver\":{\"epoch\":2,\"kind\":\"answer\"}}',
               '{}',generation,'fixture',?1,?1,?2 FROM control",
        [at, at + 120],
    )
    .unwrap();
    let (_, waiting) = run_health(&config, &["--managed-exit", "--min-free-mib", "0"]);
    let waiting_report: Value = serde_json::from_slice(&waiting.stdout).unwrap();
    assert_eq!(waiting.status.code(), Some(1), "{waiting_report}");
    let data = &waiting_report["data"];
    assert!(data["intervention"]["unattended"].is_null());
    assert_eq!(data["work"]["answer"]["intervention"]["next_at"], at + 120);
    assert_eq!(
        data["components"]["answer"]["reasons"],
        serde_json::json!(["operation_backoff"])
    );

    db.execute(
        "UPDATE read_state SET last_failure_at=?1,failures=1,status=503,failure_category='transport'
        WHERE owner='answer' AND purpose='discovery'",
        [at],
    )
    .unwrap();
    let (_, failed) = run_health(&config, &["--managed-exit", "--min-free-mib", "0"]);
    let report: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(failed.status.code(), Some(1), "{report}");
    let reasons = report["data"]["components"]["answer"]["reasons"]
        .as_array()
        .unwrap();
    assert!(
        reasons.iter().any(|reason| reason == "operation_backoff"),
        "{report}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason == "api_dependency_unavailable"),
        "{report}"
    );
}

#[test]
fn complete_inventory_excluding_uncertain_models_is_not_empty_healthy_inventory() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    db.execute("INSERT INTO operations
        (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
        SELECT 1,'judge','current-assignment','model_unknown','{}',generation,'fixture',?1,?1 FROM control",
        [at-10000]).unwrap();
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.eligible_candidates',0,
        '$.judge.assessment.exclusions',json('{\"model_uncertain_retry_disabled\":1}'))", []).unwrap();
    let report = diagnostic_health(&config);
    assert_eq!(report["healthy"], false, "{report}");
    assert_ne!(report["components"]["judge"]["state"], "ok");
    assert_eq!(report["risk"]["unresolved_model_attempts"], 1);
    assert_eq!(
        report["work"]["judge"]["intervention"]["status"],
        "operator_required"
    );
    assert_ne!(report["work"]["judge"]["progress"], "idle");
}

#[test]
fn judging_exclusion_witnesses_keep_unrelated_history_background_and_current_reads_actionable() {
    use agmi::config::CountLimit;
    use serde_json::json;
    let assignment_b = "b".repeat(64);
    for reason in [
        "assignment_read_backoff",
        "assignment_resource_restricted",
        "already_attempted",
    ] {
        let (_dir, mut config, db, at) = initialized_health_fixture();
        diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
        retained_remote(&db, "judge", "queued", 1, at);
        let witnesses = json!([{"work_key":assignment_b,"reason":reason}]);
        db.execute(
            "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
            '$.judge.assessment.locally_judgeable',json('false'),
            '$.judge.assessment.eligible_candidates',0,
            '$.judge.assessment.exclusions',json(?1),
            '$.judge.assessment.excluded_work',json(?2),
            '$.judge.assessment.excluded_work_truncated',json('false'))",
            rusqlite::params![json!({(reason):1}).to_string(), witnesses.to_string()],
        )
        .unwrap();
        if reason == "already_attempted" {
            db.execute(
                "INSERT INTO operations
                (id,kind,work_key,state,request,generation,revision,created_at,updated_at)
                SELECT 2,'judge',?1,'completed','{}',generation,'fixture',?2,?2 FROM control",
                rusqlite::params![assignment_b, at],
            )
            .unwrap();
        } else {
            db.execute("INSERT INTO read_state
                (owner,purpose,resource,failures,last_failure_at,failure_category,status,local_next_at)
                VALUES('judge','assignment',?1,1,?2,'http',404,?3)",
                rusqlite::params![assignment_b,at,at+300]).unwrap();
        }
        let report = diagnostic_health(&config);
        assert_eq!(
            report["pending_work"][0]["nonblocking_for_fresh_work"], true,
            "{report}"
        );
        assert_eq!(report["work"]["judge"]["background_recovery"]["count"], 1);
        assert_eq!(report["pending_work"][0]["state"], "queued");
        assert_eq!(report["healthy"], reason == "already_attempted", "{report}");
        if reason == "already_attempted" {
            assert_eq!(report["work"]["judge"]["progress"], "idle");
            assert_eq!(report["components"]["judge"]["state"], "ok");
        } else {
            assert_eq!(report["components"]["judge"]["state"], "degraded");
            assert_ne!(report["work"]["judge"]["progress"], "idle");
            assert_eq!(report["work"]["judge"]["read_key"]["purpose"], "assignment");
            assert_eq!(
                report["work"]["judge"]["read_key"]["resource"],
                assignment_b
            );
            assert!(
                report["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|issue| issue == "api_dependency_unavailable")
            );
            let (_config_dir, output) = run_health(&config, &["--min-free-mib", "0"]);
            assert!(!output.status.success());
            let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                cli["data"]["work"]["judge"]["background_recovery"]["count"],
                1
            );
            assert!(cli["data"]["work"]["judge"].get("read_key").is_none());
            let (_config_dir, verbose) = run_health(&config, &["--min-free-mib", "0", "--verbose"]);
            let verbose: Value = serde_json::from_slice(&verbose.stdout).unwrap();
            assert_eq!(
                verbose["data"]["work"]["judge"]["read_key"]["resource"],
                assignment_b
            );
            assert_ne!(cli["data"]["work"]["judge"]["progress"], "idle");
            assert!(
                cli["data"]["work"]["judge"]["next_actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|action| action["authorization_required"] != true)
            );
            // C offers a viable path despite B's still-failing hydration.
            db.execute(
                "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                '$.judge.assessment.locally_judgeable',json('true'),
                '$.judge.assessment.eligible_candidates',1,
                '$.judge.assessment.observed_opportunities',2)",
                [],
            )
            .unwrap();
            let available = diagnostic_health(&config);
            assert_eq!(available["healthy"], true, "{available}");
            assert_eq!(available["components"]["judge"]["state"], "ok");
            assert_eq!(
                available["work"]["judge"]["read_key"]["purpose"],
                "discovery"
            );
            assert_eq!(
                available["work"]["judge"]["background_recovery"]["count"],
                1
            );
            assert!(
                available["components"]["api"]["resources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["purpose"] == "assignment"
                        && row["resource"] == assignment_b
                        && row["health"]["state"] == "degraded")
            );
            // The current assignment disappears; A's failed job cannot take its
            // place as an operational dependency or force replay.
            db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
                '$.judge.assessment.observed_opportunities',0,'$.judge.assessment.exclusions',json('{}'),
                '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.eligible_candidates',0,
                '$.judge.assessment.excluded_work',json('[]'))", []).unwrap();
            let idle = diagnostic_health(&config);
            assert_eq!(idle["healthy"], true, "{idle}");
            assert_eq!(idle["work"]["judge"]["progress"], "idle");
            assert_eq!(idle["work"]["judge"]["background_recovery"]["count"], 1);
        }
    }
}

#[test]
fn judging_legacy_or_truncated_exclusions_do_not_invent_current_operation_identity() {
    use agmi::config::CountLimit;
    use serde_json::json;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    retained_remote(&db, "judge", "queued", 1, at);
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),
        '$.judge.assessment.eligible_candidates',0,
        '$.judge.assessment.exclusions',json('{\"already_attempted\":1}'))",
        [],
    )
    .unwrap();
    for witnesses in [
        Value::Null,
        json!([{"work_key":"b".repeat(64),"reason":"already_attempted"}]),
    ] {
        db.execute(
            "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
            '$.judge.assessment.excluded_work',json(?1),
            '$.judge.assessment.excluded_work_truncated',json('true'))",
            [witnesses.to_string()],
        )
        .unwrap();
        let unknown = diagnostic_health(&config);
        assert_eq!(
            unknown["pending_work"][0]["nonblocking_for_fresh_work"],
            Value::Null
        );
        assert_eq!(unknown["healthy"], false, "{unknown}");
        assert_eq!(
            unknown["components"]["judge"]["state"], "unknown",
            "{unknown}"
        );
        assert_ne!(unknown["work"]["judge"]["next_action"], "read_job");
        assert!(
            !unknown["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue == "api_dependency_unavailable")
        );
    }
    // A positive same-work witness is conclusive even if other witnesses were
    // truncated. Its original is still not replay authority.
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.excluded_work',json('[{\"work_key\":\"1:retained\",\"reason\":\"already_attempted\"}]'))", []).unwrap();
    db.execute("DELETE FROM read_state WHERE purpose='job'", [])
        .unwrap();
    let current = diagnostic_health(&config);
    assert_eq!(
        current["pending_work"][0]["nonblocking_for_fresh_work"],
        false
    );
    assert_eq!(current["components"]["judge"]["state"], "blocked");
    assert!(
        current["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue == "current_work_outcome_unresolved")
    );
    assert_eq!(current["pending_work"][0]["state"], "queued");
}

#[test]
fn judge_model_failure_is_historical_only_with_current_complete_assignment_evidence() {
    use agmi::config::CountLimit;
    use serde_json::json;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    config.capabilities.judge.preparation.max_attempts_per_work = CountLimit::Bounded(1);
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
         SELECT 1,'judge','timed-out-assignment','superseded_model_unknown','{}',generation,'fixture',?1,?1 FROM control",
        [at - 600],
    ).unwrap();
    let model_attempt = json!({"producer":{"requested":{"model":"fixture-model"}},
        "launch":{"admitted_at":at-600},"completion":{
            "phase":"artifact_validation","execution":"unknown","outcome":"unknown",
            "reason_code":"model_deadline_exceeded","collected_at":at-300,
            "preflight_started_at":at-600,"inference_spawned_at":at-600,"reported":{},
            "cancellation":{"requested_at":null,"local_process_stop":"not_requested",
                "remote_run_stop":"not_requested"}}})
    .to_string();
    db.execute(
        "INSERT INTO operation_evidence(operation_id,model_attempt) VALUES(1,?1)",
        [&model_attempt],
    )
    .unwrap();
    let base: String = db
        .query_row("SELECT lane_participation FROM runtime_state", [], |row| {
            row.get(0)
        })
        .unwrap();
    let base: Value = serde_json::from_str(&base).unwrap();
    let empty = json!({"source":"validated_assignment_inventory","observed_at":at,"valid_until":at+300,
        "completeness":"complete","negative_proof":"single_page_request_start","observed_opportunities":0,"eligible_candidates":0,
        "locally_judgeable":false,"exclusions":{},"excluded_work":[],"excluded_work_truncated":false});
    for case in [
        "empty",
        "current",
        "partial",
        "legacy_no_discriminator",
        "expired",
        "wrong_stamp",
        "missing_words",
        "truncated",
    ] {
        let mut state = base.clone();
        let mut observed = empty.clone();
        match case {
            "current" => {
                observed["observed_opportunities"] = json!(1);
                observed["exclusions"] = json!({"model_budget_exhausted":1});
                observed["excluded_work"] =
                    json!([{"work_key":"timed-out-assignment","reason":"model_budget_exhausted"}]);
            }
            "partial" => observed["completeness"] = json!("bounded_partial"),
            "legacy_no_discriminator" => {
                observed.as_object_mut().unwrap().remove("negative_proof");
            }
            "expired" => observed["valid_until"] = json!(at),
            "wrong_stamp" => state["judge"]["stamp"]["authority_epoch"] = json!(2),
            "missing_words" => {
                observed["observed_opportunities"] = json!(2);
                observed["eligible_candidates"] = json!(2);
                observed["assessment_reason"] = json!("required_words_absent");
            }
            "truncated" => {
                observed["observed_opportunities"] = json!(1);
                observed["exclusions"] = json!({"already_attempted":1});
                observed["excluded_work_truncated"] = json!(true);
            }
            _ => {}
        }
        state["judge"]["assessment"] = observed;
        db.execute(
            "UPDATE runtime_state SET lane_participation=?1",
            [state.to_string()],
        )
        .unwrap();
        let report = diagnostic_health(&config);
        let work = &report["work"]["judge"];
        assert_eq!(report["healthy"], case == "empty", "{case}: {report}");
        assert_eq!(
            work["reason"] == "no_eligible_in_observed_inventory",
            case == "empty",
            "{case}: {work}"
        );
        assert_eq!(
            work["progress"] == "idle",
            case == "empty",
            "{case}: {work}"
        );
        assert_eq!(
            work["model"]["scope"],
            match case {
                "empty" => "historical_assignment",
                "current" => "current_work",
                _ => "unassessed_assignment",
            },
            "{case}: {work}"
        );
        assert_eq!(work["model"]["failure_category"], "model_deadline_exceeded");
        assert_eq!(work["model"]["budget_used"], 1);
        assert_eq!(report["risk"]["unresolved_model_attempts"], 1);
        if case == "current" {
            assert_eq!(
                work["intervention"]["reason"],
                "model_attempt_budget_exhausted"
            );
            assert_ne!(report["components"]["judge"]["state"], "ok");
        }
    }
    db.execute("UPDATE operations SET state='model_unknown' WHERE id=1", [])
        .unwrap();
    db.execute("UPDATE control SET paused=1", []).unwrap();
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.valid_until',?1)",
        [at],
    )
    .unwrap();
    let paused = diagnostic_health(&config);
    let judge = &paused["work"]["judge"];
    assert_eq!(judge["operation_id"], 1, "{judge}");
    assert_eq!(judge["model"]["scope"], "unassessed_assignment", "{judge}");
    assert_eq!(judge["model"]["budget_used"], 1);
    assert_eq!(judge["intervention"]["reason"], "admission_paused");

    let retained: String = db
        .query_row(
            "SELECT model_attempt FROM operation_evidence WHERE operation_id=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, model_attempt);

    // Legacy complete-negative Judge assessment WITHOUT `"negative_proof"` MUST fail health and
    // refuse to claim Judge idle even when unpaused with ZERO model_unknown operations!
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("DELETE FROM operation_evidence WHERE operation_id=1", [])
        .unwrap();
    db.execute("DELETE FROM operations WHERE id=1", []).unwrap();
    let mut legacy_state = base;
    let mut legacy_obs = empty;
    legacy_obs.as_object_mut().unwrap().remove("negative_proof");
    legacy_state["judge"]["assessment"] = legacy_obs;
    db.execute(
        "UPDATE runtime_state SET lane_participation=?1",
        [legacy_state.to_string()],
    )
    .unwrap();
    let legacy_report = diagnostic_health(&config);
    assert_eq!(
        legacy_report["healthy"], false,
        "legacy Judge assessment lacking negative_proof must fail health even with no model_unknown: {legacy_report}"
    );
    assert_ne!(
        legacy_report["work"]["judge"]["progress"], "idle",
        "legacy Judge assessment lacking negative_proof must not claim Judge idle: {legacy_report}"
    );
}

#[test]
fn answer_attempt_scope_prefers_the_current_fingerprint_over_a_newer_same_epoch_row() {
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(
        &mut config,
        &db,
        "answer",
        agmi::config::CountLimit::Bounded(4),
        at,
    );
    for (id, key) in [(1, "2:fixture"), (2, "2:other")] {
        db.execute("INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
            SELECT ?1,'answer',?2,'rejected','{\"solver\":{\"epoch\":2}}',generation,'fixture',?3,?3 FROM control",
            rusqlite::params![id, key, at]).unwrap();
    }
    let result = diagnostic_health(&config);
    assert_eq!(result["work"]["answer"]["model"]["operation_id"], 1);
    assert_eq!(result["work"]["answer"]["model"]["scope"], "current_work");
    db.execute(
        "UPDATE lane_observations SET fingerprint='a-new-challenge' WHERE lane='answer'",
        [],
    )
    .unwrap();
    let result = diagnostic_health(&config);
    assert_eq!(result["work"]["answer"]["model"]["operation_id"], 2);
    assert_eq!(
        result["work"]["answer"]["model"]["scope"],
        "historical_epoch"
    );
}

#[test]
fn rejected_judge_attempts_at_cap_leave_distinct_work_open() {
    use agmi::config::CountLimit;
    use serde_json::json;

    let (_dir, mut config, db, at) = initialized_health_fixture();
    config.capabilities.judge.preparation.max_attempts_per_work = CountLimit::Bounded(1);
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    let mut excluded = Vec::new();
    for (id, symbol) in [(1, "a"), (2, "b"), (3, "c")] {
        let key = symbol.repeat(64);
        db.execute("INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
            SELECT ?1,'judge',?2,'rejected','{}',generation,'fixture',?3,?3 FROM control",
            rusqlite::params![id, key, at - 1]).unwrap();
        let completion = json!({"producer":{"requested":{"model":"fixture-model"}},
            "launch":{"admitted_at":at-1},"completion":{"phase":"artifact_validation",
                "execution":"completed","outcome":"invalid","reason_code":"artifact_grade_invalid",
                "collected_at":at-1,"preflight_started_at":at-1,"inference_spawned_at":at-1,"reported":{},
                "cancellation":{"requested_at":null,"local_process_stop":"not_requested","remote_run_stop":"not_requested"}}});
        db.execute(
            "INSERT INTO operation_evidence(operation_id,model_attempt) VALUES(?1,?2)",
            rusqlite::params![id, completion.to_string()],
        )
        .unwrap();
        excluded.push(json!({"work_key":key,"reason":"model_budget_exhausted"}));
    }
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
         '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.eligible_candidates',0,
         '$.judge.assessment.observed_opportunities',3,
         '$.judge.assessment.exclusions',json('{\"model_budget_exhausted\":3}'),
         '$.judge.assessment.excluded_work',json(?1),
         '$.judge.assessment.excluded_work_truncated',json('false'))",
         [json!(excluded).to_string()]).unwrap();

    let mut report = diagnostic_health(&config);
    assert_eq!(report["healthy"], true, "{}", report["issues"]);
    agmi::health::compact_diagnostics(&mut report);
    let judge = &report["work"]["judge"];
    assert_eq!(judge["intervention"]["status"], "none_required");
    assert_eq!(
        judge["intervention"]["reason"],
        "model_attempts_exhausted_for_observed_work"
    );
    assert_eq!(judge["admission"]["state"], "not_fenced");
    assert_eq!(judge["assessment"]["observed_opportunities"], 3);
    assert_eq!(judge["assessment"]["eligible_candidates"], 0);
    assert_eq!(
        judge["assessment"]["exclusions"]["model_budget_exhausted"],
        3
    );
    assert!(!judge.to_string().contains(&"a".repeat(64)));

    // A distinct assignment's public hydration cooldown is a specific next
    // observation, not an authenticated-account restriction or another cap.
    let public_key = "d".repeat(64);
    excluded.push(json!({"work_key":public_key,"reason":"assignment_read_backoff"}));
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
         '$.judge.assessment.observed_opportunities',4,
         '$.judge.assessment.exclusions.assignment_read_backoff',1,
         '$.judge.assessment.excluded_work',json(?1))",
        [json!(excluded).to_string()],
    )
    .unwrap();
    db.execute("INSERT INTO read_state(owner,purpose,resource,local_next_at,failures,last_failure_at,status)
        VALUES('judge','assignment',?1,?2,1,?3,503)", rusqlite::params![public_key, at+60, at]).unwrap();
    let mixed = diagnostic_health(&config);
    let judge = &mixed["work"]["judge"];
    assert_eq!(judge["assessment"]["capped_work_proven"], true);
    assert_eq!(judge["intervention"]["next_action"], "observe_assignments");
    assert_eq!(judge["intervention"]["next_at"], at + 60);
    assert!(!agmi::health::managed_health_wait(&mixed));
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('true'),'$.judge.assessment.eligible_candidates',1,
        '$.judge.assessment.observed_opportunities',5)", []).unwrap();
    let ready = diagnostic_health(&config);
    assert_eq!(
        ready["components"]["judge"]["reasons"][0],
        "fresh_work_available"
    );
    assert_ne!(ready["work"]["judge"]["intervention"]["next_at"], at + 60);
    assert!(
        ready["work"]["judge"]["findings"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |row| row["dependency"] == "public_assignment_read" && row["not_before"] == at + 60
            )
    );

    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.eligible_candidates',0,
        '$.judge.assessment.observed_opportunities',34,
        '$.judge.assessment.exclusions.model_budget_exhausted',33,
        '$.judge.assessment.excluded_work_truncated',json('true'))", []).unwrap();
    db.execute("DELETE FROM read_state WHERE purpose='assignment'", [])
        .unwrap();
    let truncated = diagnostic_health(&config);
    assert_ne!(
        truncated["work"]["judge"]["intervention"]["status"],
        "operator_required"
    );
    assert_eq!(
        truncated["work"]["judge"]["assessment"]["capped_work_proven"],
        false
    );

    // The durable receipt still proves settlement after the bounded event
    // history has rotated. Missing receipt evidence must not assign a remedy.
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
         '$.judge.assessment.observed_opportunities',1,
         '$.judge.assessment.exclusions',json('{\"model_budget_exhausted\":1}'),
         '$.judge.assessment.excluded_work',json(?1),
         '$.judge.assessment.excluded_work_truncated',json('false'))",
        [json!([excluded[0]]).to_string()],
    )
    .unwrap();
    let txid = "e".repeat(64);
    db.execute(
        "UPDATE operations SET state='final',txid=?1,binding_revision=1 WHERE id=1",
        [&txid],
    )
    .unwrap();
    db.execute(
        "UPDATE operation_evidence SET dispatch_sequence=1,safety_observed_at=?1,
        evidence='{\"stage\":\"receipt\",\"reason\":\"checkpoint_reported\"}' WHERE operation_id=1",
        [at],
    )
    .unwrap();
    db.execute("INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,last_success_at,status)
        VALUES('judge','receipt','1:1',1,1,?1,1,?2,200)", rusqlite::params![txid, at]).unwrap();
    let settled = diagnostic_health(&config);
    assert_eq!(
        settled["work"]["judge"]["assessment"]["exclusions"]["already_settled"],
        1
    );
    assert_eq!(
        settled["work"]["judge"]["intervention"]["reason"],
        "observed_judgments_already_settled"
    );

    db.execute(
        "UPDATE read_state SET remote_resource='other' WHERE operation_id=1",
        [],
    )
    .unwrap();
    let unavailable = diagnostic_health(&config);
    assert_eq!(
        unavailable["work"]["judge"]["intervention"]["status"],
        "undetermined"
    );
    assert_eq!(
        unavailable["work"]["judge"]["intervention"]["reason"],
        "judge_cap_coverage_unproven"
    );
}

#[test]
fn missing_binding_projection_distinguishes_service_decay_server_and_receipt_gates() {
    use agmi::config::CountLimit;
    use serde_json::json;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    retained_remote(&db, "judge", "queued", 1, at);
    db.execute(
        "UPDATE operations SET request=json_set(request,'$.solver.kind','judge')",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE read_state SET started_at=?1,finished_at=?1 WHERE purpose='job'",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule(kind,next_at) VALUES('reconciliation:missing:judge',?1)",
        [at + 300],
    )
    .unwrap();
    db.execute("INSERT INTO operation_timing(operation_id,retry_not_before) VALUES(1,?1) ON CONFLICT(operation_id)
        DO UPDATE SET retry_not_before=excluded.retry_not_before", [at+100_000]).unwrap();
    let provenance = json!({"reconciliation":{"binding_revision":1,"bound_since":at-90_000,
        "first_observed_at":at-90_000,"consecutive_404":2,"last_result_at":at-5,"last_status":404,
        "observer_authority_epoch":1,"active_request_sequence":null}});
    db.execute(
        "INSERT INTO operation_evidence(operation_id,policy) VALUES(1,?1)",
        [provenance.to_string()],
    )
    .unwrap();
    db.execute("UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.locally_judgeable',json('false'),'$.judge.assessment.eligible_candidates',0,
        '$.judge.assessment.exclusions',json('{\"already_attempted\":1}'),
        '$.judge.assessment.excluded_work',json('[{\"work_key\":\"1:retained\",\"reason\":\"already_attempted\"}]'),
        '$.judge.assessment.excluded_work_truncated',json('false'))", []).unwrap();
    let current = diagnostic_health(&config);
    let read = &current["work"]["judge"]["intervention"]["next_observation"];
    assert_eq!(read["scope"], "current");
    assert_eq!(read["floor_kind"], "reconciliation_service");
    assert_eq!(read["not_before"], at + 300);
    assert_eq!(current["work"]["judge"]["next_at"], read["not_before"]);
    assert_eq!(read["http_status"], 404);
    assert_eq!(read["historical_cadence_qualified"], false);
    db.execute("UPDATE read_state SET in_flight=1 WHERE purpose='job'", [])
        .unwrap();
    let in_flight = diagnostic_health(&config);
    let work = &in_flight["work"]["judge"];
    assert_eq!(work["bound_observation"]["status"], "in_flight", "{work}");
    assert!(work["next_at"].is_null(), "{work}");
    db.execute("UPDATE read_state SET in_flight=0 WHERE purpose='job'", [])
        .unwrap();

    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.assessment.observed_opportunities',0,'$.judge.assessment.exclusions',json('{}'),
        '$.judge.assessment.excluded_work',json('[]'))",
        [],
    )
    .unwrap();
    let background = diagnostic_health(&config);
    let read = &background["work"]["judge"]["background_recovery"]["next_observation"];
    assert_eq!(background["healthy"], true, "{background}");
    assert_eq!(read["scope"], "background");
    assert_eq!(read["floor_kind"], "historical_missing_binding");
    assert_eq!(read["historical_cadence_qualified"], true);
    assert_eq!(read["cadence_seconds"], 21_600);
    assert_eq!(read["consecutive_404"], 2);
    assert!((at + 21_595..=at + 21_895).contains(&read["not_before"].as_i64().unwrap()));
    let path = _dir.path().join("config.toml");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .arg("--config")
        .arg(path)
        .args(["--json", "operations", "list", "--limit", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let operations: Value = serde_json::from_slice(&output.stdout).unwrap();
    let reconciliation = &operations["data"]["operations"][0]["reconciliation"];
    assert_eq!(
        reconciliation["next_eligible_at"], read["not_before"],
        "{operations}"
    );
    assert_eq!(reconciliation["cadence_seconds"], read["cadence_seconds"]);

    let origin = reqwest::Url::parse(&config.network.base_url)
        .unwrap()
        .origin()
        .ascii_serialization();
    let authority = format!("{}\n{}", config.network.chain, config.network.address);
    db.execute("INSERT INTO request_restrictions
        (authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
        VALUES(?1,?2,'account_authenticated','*','server_retry_after',?3,?4,'fixture','job',1,0)",
        rusqlite::params![authority,origin,at+40_000,at]).unwrap();
    let server = diagnostic_health(&config);
    let read = &server["work"]["judge"]["background_recovery"]["next_observation"];
    assert_eq!(read["historical_cadence_qualified"], true);
    assert_eq!(read["floor_kind"], "server_restriction");
    assert_eq!(read["not_before"], at + 40_000);
    db.execute("UPDATE runtime_authority SET authority_epoch=2", [])
        .unwrap();
    db.execute(
        "UPDATE runtime_state SET lane_participation=json_set(lane_participation,
        '$.judge.stamp.authority_epoch',2)",
        [],
    )
    .unwrap();
    let changed = diagnostic_health(&config);
    let read = &changed["work"]["judge"]["background_recovery"]["next_observation"];
    assert_eq!(read["historical_cadence_qualified"], false);
    assert_eq!(read["floor_kind"], "server_restriction");

    db.execute(
        "UPDATE operations SET state='included_pending',txid=?1,binding_revision=2",
        ["a".repeat(64)],
    )
    .unwrap();
    db.execute("INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,last_failure_at,status,failures)
        VALUES('judge','receipt','1:2',1,2,?1,404,2)", [at]).unwrap();
    let mut receipt = diagnostic_health(&config);
    let read = &receipt["work"]["judge"]["background_recovery"]["next_observation"];
    assert_eq!(read["purpose"], "receipt");
    assert_eq!(read["binding_revision"], 2);
    assert_eq!(read["http_status"], 404);
    assert_eq!(read["historical_cadence_qualified"], false);
    assert_eq!(read["consecutive_404"], Value::Null);
    assert!(!read.to_string().contains("retained-job"));
    agmi::health::compact_diagnostics(&mut receipt);
    assert_eq!(
        receipt["work"]["judge"]["background_recovery"]["next_observation"]["purpose"],
        "receipt"
    );
}

#[test]
fn account_uncertainty_forecasts_the_blocking_lanes_read_not_its_write_retry() {
    use agmi::config::{CountLimit, Mode, ParticipationMode};
    use serde_json::json;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "judge", CountLimit::Bounded(4), at);
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode = ParticipationMode::Strict;
    persist_diagnostic_policy(&config, &db);
    retained_remote(&db, "judge", "unknown", 1, at);
    db.execute(
        "INSERT OR REPLACE INTO schedule(kind,next_at) VALUES('reconciliation:missing:judge',?1)",
        [at + 300],
    )
    .unwrap();
    db.execute("INSERT INTO operation_timing(operation_id,retry_not_before) VALUES(1,?1) ON CONFLICT(operation_id)
        DO UPDATE SET retry_not_before=excluded.retry_not_before", [at+3600]).unwrap();
    let mut report = diagnostic_health(&config);
    let answer = &report["work"]["answer"];
    assert_eq!(answer["admission"]["reason"], "account_uncertainty");
    assert_eq!(answer["intervention"]["blocker_ids"], json!([1]));
    let read = &answer["intervention"]["next_observation"];
    assert_eq!(read["owner"], "judge");
    assert_eq!(read["purpose"], "job");
    assert_eq!(read["scope"], "background");
    assert_eq!(read["not_before"], at + 300);
    assert_eq!(read["floor_kind"], "reconciliation_service");
    assert_eq!(
        answer["intervention"]["resolution"],
        "polling_not_guaranteed"
    );
    agmi::health::compact_diagnostics(&mut report);
    assert_eq!(
        report["work"]["answer"]["intervention"]["next_observation"]["operation_id"],
        1
    );

    db.execute("UPDATE operations SET job_id=NULL,binding_revision=2", [])
        .unwrap();
    let unbound = diagnostic_health(&config);
    let read = &unbound["work"]["answer"]["intervention"]["next_observation"];
    assert_eq!(read["status"], "no_safe_binding");
    assert!(read["purpose"].is_null());
    assert!(read["not_before"].is_null());
}

#[test]
fn unreadable_journal_evidence_does_not_claim_empty_history_or_assessed_filesystem() {
    let (_dir, config, db, _at) = initialized_health_fixture();
    drop(db);
    let path = config.state_dir.join("state.sqlite3");
    let corrupt = b"unreadable journal fixture";
    fs::write(&path, corrupt).unwrap();
    let report = diagnostic_health(&config);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["operational"]["status"], "unknown");
    assert_eq!(
        report["assessment_scope"]["state_filesystem"],
        "not_assessed"
    );
    assert_eq!(report["risk"]["unresolved_effects"], Value::Null);
    assert_eq!(report["request_restrictions"], Value::Null);
    for field in [
        "background_remote_work",
        "retained_uncertainty_nonblocking_lanes",
    ] {
        assert_eq!(report["risk"].get(field), Some(&Value::Null));
    }
    for lane in ["answer", "judge", "mine"] {
        assert_eq!(report["work"][lane]["operational"]["state"], "unknown");
        assert_eq!(
            report["work"][lane]["operational"]["reasons"],
            serde_json::json!(["local_evidence_unavailable"])
        );
        for field in [
            "count",
            "bound_count",
            "unbound_count",
            "required_for_participation",
        ] {
            assert_eq!(
                report["work"][lane]["background_recovery"].get(field),
                Some(&Value::Null)
            );
        }
    }
    assert_eq!(fs::read(&path).unwrap(), corrupt);
}

#[test]
fn compact_doctor_keeps_root_repair_and_never_rewrites_argv() {
    use serde_json::json;

    let repair = json!({"kind":"command","argv":["agmi","doctor","--repair"],
        "authorization_required":true});
    let long_config = format!("/{}/config.toml", "private-profile/".repeat(11));
    let mut report = json!({
        "repair_requested":false,
        "next_actions":[repair.clone()],
        "work":{"judge":{"next_actions":[{"kind":"command",
            "argv":["agmi","--config",long_config,"config","show"],
            "authorization_required":false}]}}
    });
    agmi::health::compact_diagnostics(&mut report);
    assert_eq!(report["next_actions"], json!([repair]));
    let action = &report["work"]["judge"]["next_actions"][0];
    assert_eq!(action["kind"], "instruction");
    assert!(action.get("argv").is_none());
    assert_eq!(report["presentation"]["truncated"], true);
}

#[test]
fn compact_diagnostics_bounds_adversarial_lists_without_reclassifying_health() {
    use serde_json::json;
    let text = "sensitive-diagnostic-fixture".repeat(100);
    let action = json!({"kind":"command","authorization_required":false,
        "message":text,"argv":vec![text.clone();32]});
    let mut report = json!({
        "healthy":false,"attention_required":true,"issues":vec![text.clone();128],
        "warnings":vec![text.clone();128],"affected_capabilities":vec![text.clone();128],
        "operational":{"status":"degraded","issues":vec![text.clone();128]},
        "intervention":{"status":"operator_required","reason":text},
        "risk":{"unresolved_effects":37,"unresolved_model_attempts":0,
            "historical_eligible_answers":12},
        "diagnostics":vec![json!({"code":text,"message":text,
            "next_actions":vec![action;32]});32],
        "effective_runtime":{"policy":{"private":"must-not-appear"}}
    });
    agmi::health::compact_diagnostics(&mut report);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["operational"]["status"], "degraded");
    assert_eq!(report["risk"]["unresolved_effects"], 37);
    assert_eq!(report["operator_action_required"], true);
    assert_eq!(report["presentation"]["truncated"], true);
    assert!(report["issues"].is_array());
    let bytes = serde_json::to_vec(&json!({
        "schema":"agmi.cli.v1","ok":false,"type":"health","data":report
    }))
    .unwrap();
    assert!(bytes.len() <= 16 * 1024, "{}", bytes.len());
    assert!(
        !String::from_utf8(bytes)
            .unwrap()
            .contains("must-not-appear")
    );
}

#[test]
fn compact_diagnostics_preserves_canonical_work_fields_and_strips_private_extras() {
    use serde_json::json;

    let mut report = json!({
        "healthy": true,
        "work": {
            "judge": {
                "automatic_step": {
                    "state": "waiting",
                    "target": "reconciliation",
                    "reason": "poll_outcome_unknown",
                    "not_before": 1_700_000_000,
                    "operation_id": 42,
                    "condition": "poll_outcome_unknown",
                    "private_extra": "must-strip"
                },
                "findings": {
                    "items": [{
                        "target": "reconciliation",
                        "state": "unknown",
                        "reason": "bound_reconciliation_pending",
                        "dependency": "judge_claim",
                        "operation_id": 42,
                        "binding_revision": 7,
                        "http_status": 404,
                        "not_before": 1_700_000_000,
                        "private_extra": "must-strip"
                    }]
                }
            }
        }
    });
    agmi::health::compact_diagnostics(&mut report);
    let step = &report["work"]["judge"]["automatic_step"];
    assert_eq!(step["condition"], "poll_outcome_unknown");
    assert!(step.get("private_extra").is_none());
    let finding = &report["work"]["judge"]["findings"]["items"][0];
    assert_eq!(finding["binding_revision"], 7);
    assert!(finding.get("private_extra").is_none());
}

#[test]
fn compact_diagnostics_keeps_prerequisite_with_authorized_command_and_updates_list_truncation() {
    use serde_json::json;

    let filler = "x".repeat(400);
    let prereq = json!({
        "kind": "instruction",
        "authorization_required": false,
        "disposition": "inspect",
        "message": "Inspect evidence and stop the controller before running recover-model."
    });
    let recover = json!({
        "kind": "command",
        "authorization_required": true,
        "disposition": "recover",
        "argv": ["agmi", "recover-model", "--operation", "42"]
    });
    let mut report = json!({
        "healthy": false,
        "attention_required": true,
        "effective_capabilities": { "answer": { "padding": filler.repeat(30) } },
        "work": {
            "answer": {
                "next_actions": [prereq.clone(), recover.clone()],
                "findings": {
                    "items": [
                        {"target": "lane", "state": "unknown", "reason": "a"},
                        {"target": "lane", "state": "unknown", "reason": "b"},
                        {"target": "lane", "state": "unknown", "reason": "c"}
                    ],
                    "truncated": false
                }
            }
        }
    });
    agmi::health::compact_diagnostics(&mut report);
    let actions = report["work"]["answer"]["next_actions"].as_array().unwrap();
    // Prerequisite instruction MUST NOT be dropped while its authorization_required command remains.
    let has_recover = actions.iter().any(|a| a["authorization_required"] == true);
    let has_prereq = actions.iter().any(|a| a == &prereq);
    assert!(has_recover && has_prereq, "actions={actions:?}");

    // Under extreme budget pressure where bound() truncates findings.items to <=2,
    // findings.truncated MUST be updated to true.
    let mut dense = json!({
        "healthy": false,
        "linger": {
            "checked": true,
            "enabled": true,
            "note": "systemd user linger enabled"
        },
        "service_autostart": {
            "checked": true,
            "enabled": false,
            "unit_file_state": "linked",
            "timer_unit_file_state": "linked",
            "dangling_wants_links": ["agmi.service"],
            "note": "agmi.service is active but UnitFileState is 'linked' (run `agmi service enable`)"
        },
        "issues": vec![filler.clone(); 64],
        "warnings": vec![filler.clone(); 64],
        "diagnostics": vec![json!({"code": filler, "message": filler, "next_actions": [prereq, recover]}); 32],
        "work": {
            "answer": {
                "findings": {
                    "items": [
                        {"target": "lane", "state": "unknown", "reason": filler},
                        {"target": "lane", "state": "unknown", "reason": filler},
                        {"target": "lane", "state": "unknown", "reason": filler}
                    ],
                    "truncated": false
                }
            }
        }
    });
    agmi::health::compact_diagnostics(&mut dense);
    assert_eq!(dense["linger"]["checked"], true);
    assert_eq!(dense["linger"]["enabled"], true);
    assert_eq!(dense["service_autostart"]["checked"], true);
    assert_eq!(dense["service_autostart"]["enabled"], false);
    assert_eq!(dense["service_autostart"]["unit_file_state"], "linked");
    assert_eq!(
        dense["service_autostart"]["timer_unit_file_state"],
        "linked"
    );
    assert_eq!(
        dense["service_autostart"]["dangling_wants_links"],
        json!(["agmi.service"])
    );
    if let Some(findings) = dense["work"]["answer"].get("findings")
        && findings["items"]
            .as_array()
            .is_some_and(|rows| rows.len() < 3)
    {
        assert_eq!(findings["truncated"], true);
    }

    // Medium #4: 4-action cutoff never retains `lane resume` without its following scope warning,
    // and Pass 5 sets release_truncated=true if nonempty blocker_ids are omitted.
    let lane_resume = json!({
        "kind": "command",
        "authorization_required": true,
        "argv": ["agmi", "lane", "resume", "answer", "--expected-control", "tok"]
    });
    let scope_warning = json!({
        "kind": "instruction",
        "authorization_required": false,
        "message": "Removes only this lane override; reread token on conflict. Global pause, config, and admission stay independent; no retry authority is created."
    });
    let recover_warning = json!({
        "kind": "instruction",
        "authorization_required": false,
        "message": "Inspect model evidence and stop controller before model-only abandonment; no refund, regeneration may incur extra model charge, sent requests stay."
    });
    // Medium #3: Operative clauses of real operator warnings fit inside the 160-byte compaction limit.
    assert!(scope_warning["message"].as_str().unwrap().len() <= 160);
    assert!(recover_warning["message"].as_str().unwrap().len() <= 160);
    let mut paired = json!({
        "healthy": false,
        "work": {
            "answer": {
                "intervention": {
                    "status": "operator_required",
                    "reason": "manual",
                    "blocker_ids": [101, 102],
                    "release_truncated": false
                },
                "next_actions": [
                    {"kind": "command", "authorization_required": false, "argv": ["agmi", "status"]},
                    {"kind": "command", "authorization_required": false, "argv": ["agmi", "health"]},
                    {"kind": "command", "authorization_required": false, "argv": ["agmi", "lane", "show", "answer"]},
                    lane_resume.clone(),
                    scope_warning.clone()
                ]
            }
        }
    });
    agmi::health::compact_diagnostics(&mut paired);
    let kept = paired["work"]["answer"]["next_actions"].as_array().unwrap();
    let kept_resume = kept.iter().any(|a| a == &lane_resume);
    let kept_warn = kept.iter().any(|a| a == &scope_warning);
    assert!(
        !kept_resume || kept_warn,
        "lane resume cannot survive 4-action cutoff without its scope warning: {kept:?}"
    );
    assert_eq!(paired["presentation"]["truncated"], true);
}

#[test]
fn reads_projection_tags_exact_operation_and_binding_revision_dependency() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Bounded(4), at);
    retained_remote(&db, "answer", "queued", 1, at);
    db.execute(
        "UPDATE operations SET binding_revision=1,work_key='1:old',request='{\"solver\":{\"kind\":\"answer\",\"epoch\":1}}' WHERE id=1",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE read_state SET operation_id=1,binding_revision=1,status=404,failures=5,last_failure_at=?1 WHERE owner='answer' AND purpose='job'",
        [at - 10],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
         VALUES(2,'answer','99:cur','queued','{\"solver\":{\"kind\":\"answer\",\"epoch\":99}}','job-cur',2,0,'rev',?1,?1)",
        [at - 10],
    )
    .unwrap();
    db.execute(
        "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_failure_at,local_next_at)
         VALUES('answer','job','2:2',2,2,'job-cur',0,2,0,404,?1,?2)",
        rusqlite::params![at - 5, at + 30],
    )
    .unwrap();
    db.execute(
        "UPDATE lane_observations SET epoch=99,answered=0,observed_at=?1,first_observed_at=?1 WHERE lane='answer'",
        [at - 5],
    )
    .unwrap();
    let projected = agmi::health::reads_projection(&config).unwrap();
    let rows = projected["reads"].as_array().unwrap();
    let old_row = rows
        .iter()
        .find(|r| r["operation_id"] == 1 && r["binding_revision"] == 1)
        .unwrap();
    let cur_row = rows
        .iter()
        .find(|r| r["operation_id"] == 2 && r["binding_revision"] == 2)
        .unwrap();
    assert_eq!(old_row["dependency"], "background_remote_work");
    assert_eq!(cur_row["dependency"], "current_or_unclassified");
}

#[test]
fn closed_settlement_confirmed_operation_is_not_selected_for_automatic_receipt_recovery() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Bounded(4), at);
    db.execute(
        "UPDATE lane_observations SET epoch=99,answered=1,observed_at=?1,first_observed_at=?1 WHERE lane='answer'",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,txid,binding_revision,generation,revision,created_at,updated_at,next_at)
         SELECT 1,'answer','90:closed','confirmed','{\"solver\":{\"kind\":\"answer\",\"epoch\":90}}',?1,1,generation,'rev',?2,?2,0 FROM control",
        rusqlite::params!["a".repeat(64), at - 8 * 3600],
    )
    .unwrap();
    db.execute(
        "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_success_at,local_next_at)
         VALUES('answer','receipt','1:1',1,1,?1,0,0,0,200,?2,0)",
        rusqlite::params!["a".repeat(64), at - 8 * 3600],
    )
    .unwrap();

    let full = diagnostic_health(&config);
    let compact = agmi::health::check_compact(
        &config.state_dir.join("config.toml"),
        &config,
        agmi::health::Options {
            min_free_mib: 0,
            ..agmi::health::Options::default()
        },
    )
    .unwrap();
    for report in [&full, &compact] {
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w == "settlement_window_closed"),
            "{report}"
        );
        let bg = &report["work"]["answer"]["background_recovery"];
        assert_eq!(bg["count"], 1, "{bg}");
        assert_eq!(bg["bound_count"], 1, "{bg}");
        assert_eq!(bg["unbound_count"], 0, "{bg}");
        assert_eq!(bg["next_action"], "inspect_operations", "{bg}");
        assert_ne!(bg["next_action"], "await_reconciliation", "{bg}");
        assert_ne!(bg["next_action"], "await_authoritative_read", "{bg}");
        assert!(bg["next_at"].is_null(), "{bg}");
        assert!(
            bg.get("next_observation").is_none_or(Value::is_null),
            "{bg}"
        );
    }

    let cfg_path = _dir.path().join("closed-settlement.toml");
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("HOME", _dir.path())
        .env("XDG_CACHE_HOME", _dir.path().join("cache"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "operations", "list", "--limit", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let ops: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rec = &ops["data"]["operations"][0]["reconciliation"];
    assert_eq!(rec["automatic_eligible"], false, "{ops}");
    assert!(rec["next_eligible_at"].is_null(), "{ops}");
    assert_ne!(rec["safe_next_action"], "await_authoritative_read", "{ops}");
}

#[test]
fn compact_health_status_and_reads_match_full_without_materializing_full_pending_work() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Unbounded, at);
    db.execute(
        "UPDATE lane_observations SET epoch=99,answered=1,observed_at=?1,first_observed_at=?1 WHERE lane='answer'",
        [at - 5],
    )
    .unwrap();
    for id in 1..=80_i64 {
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
             SELECT ?1,'answer',?2,'queued','{\"solver\":{\"kind\":\"answer\",\"epoch\":1}}',?3,1,generation,'rev',?4,?4 FROM control",
            rusqlite::params![id, format!("1:old-{id}"), format!("job-{id}"), at - 3600],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,last_failure_at,local_next_at)
             VALUES('answer','job',?1,?2,1,?3,0,5,0,404,?4,?5)",
            rusqlite::params![format!("{id}:1"), id, format!("job-{id}"), at - 60, at + 300],
        )
        .unwrap();
    }

    let opts = agmi::health::Options {
        min_free_mib: 0,
        ..agmi::health::Options::default()
    };
    let cfg_path = config.state_dir.join("config.toml");
    let full = agmi::health::check(&cfg_path, &config, opts).unwrap();
    let compact = agmi::health::check_compact(&cfg_path, &config, opts).unwrap();
    assert_eq!(full["pending_work"].as_array().unwrap().len(), 80);
    assert!(compact["pending_work"].as_array().unwrap().len() <= 64);
    assert_eq!(compact["healthy"], full["healthy"]);
    assert_eq!(compact["warnings"], full["warnings"]);
    assert_eq!(compact["risk"]["background_remote_work"], 80);
    assert_eq!(
        compact["risk"]["background_remote_work"],
        full["risk"]["background_remote_work"]
    );
    assert_eq!(
        compact["work"]["answer"]["background_recovery"]["count"],
        80
    );
    assert_eq!(
        compact["work"]["answer"]["background_recovery"]["bound_count"],
        80
    );
    assert_eq!(
        compact["work"]["answer"]["background_recovery"]["unbound_count"],
        0
    );
    assert_eq!(
        compact["work"]["answer"]["background_recovery"]["next_action"],
        full["work"]["answer"]["background_recovery"]["next_action"]
    );

    let full_status = agmi::runtime::status(&cfg_path, &config).unwrap();
    let compact_status = agmi::runtime::status_compact(&cfg_path, &config).unwrap();
    assert_eq!(full_status["pending_work"].as_array().unwrap().len(), 80);
    assert!(compact_status["pending_work"].as_array().unwrap().len() <= 64);
    assert_eq!(compact_status["risk"]["background_remote_work"], 80);

    let full_reads = agmi::health::reads_projection(&config).unwrap();
    let compact_reads = agmi::health::reads_projection_compact(&config).unwrap();
    let full_rows = full_reads["reads"].as_array().unwrap();
    let compact_rows = compact_reads["reads"].as_array().unwrap();
    assert_eq!(compact_rows.len(), full_rows.len());
    let bg_count = compact_rows
        .iter()
        .filter(|row| row["dependency"] == "background_remote_work")
        .count();
    assert_eq!(bg_count, 80);

    let (_cli_dir, cli_compact) = run_health(&config, &["--min-free-mib", "0"]);
    let cli_compact: Value = serde_json::from_slice(&cli_compact.stdout).unwrap();
    let (_cli_dir, cli_verbose) = run_health(&config, &["--min-free-mib", "0", "--verbose"]);
    let cli_verbose: Value = serde_json::from_slice(&cli_verbose.stdout).unwrap();
    assert_eq!(cli_compact["data"]["pending_work_count"], 80);
    assert_eq!(
        cli_compact["data"]["pending_work_count"],
        cli_verbose["data"]["pending_work"]
            .as_array()
            .unwrap()
            .len()
    );
    assert_eq!(cli_compact["data"]["risk"]["background_remote_work"], 80);
}

#[test]
fn deep_15kib_compaction_preserves_lane_modes_component_states_answerloop_and_origin_delivery() {
    use serde_json::json;

    let pad = "q".repeat(155);
    let pad_reasons = vec![pad.clone(); 8];
    let mut report = json!({
        "healthy": true,
        "checked_at": 1_700_000_000,
        "sampled_at": 1_700_000_000,
        "controller_stopped": false,
        "process_identity": "observed_match",
        "operational": {"status": "clear", "issues": []},
        "effective_capabilities": {
            "answer": {"mode": "active"},
            "judge": {"mode": "read_only"},
            "mine": {"mode": "off"}
        },
        "components": {
            "controller": {"state": "ok", "reasons": ["controller_recent"]},
            "api": {"state": "ok", "identity": {"state": "ok"}},
            "database": {"state": "ok"},
            "answer": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "judge": {"state": "ok", "mode": "read_only", "reasons": pad_reasons},
            "mine": {"state": "disabled", "mode": "off", "reasons": pad_reasons}
        },
        "origin_delivery": {
            "enabled": true,
            "policy_revision": "a".repeat(64),
            "configured_origins": 2,
            "preferred_index": 0,
            "last_switch_at": 1_699_999_900,
            "preference_until": null,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 2,
            "last_failover_at": 1_699_999_500,
            "logical_requests_attempting_fallback": 10,
            "usable_fallback_completions": 8,
            "origins": [
                {"index": 0, "role": "primary", "last_success_at": 1_699_999_990, "last_endpoint_class": "read", "usable_completions": 30},
                {"index": 1, "role": "fallback", "last_success_at": 1_699_999_600, "last_endpoint_class": "read", "usable_completions": 8}
            ]
        },
        "participation": {
            "unresolved_count": 1,
            "risk_admissions": 1,
            "linked_answer_retry_enabled": true,
            "lanes": {
                "answer": {"retained_uncertainty_nonblocking": true, "linked_answer_retry_enabled": true}
            }
        },
        "lane_controls": {
            "answer": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
            "judge": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
            "mine": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}}
        },
        "migration": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
        "legacy_observation": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
        "desired_capabilities": {"answer": pad, "judge": pad, "mine": pad, "reason": pad, "issues": pad_reasons},
        "intervention": {"status": "none_required", "unattended": true, "controller": {"ready": true, "status": "none_required"}},
        "work": {
            "answer": {
                "progress": "idle",
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"},
                "answerloop": {
                    "operation_id": 2607,
                    "operation_state": "unknown",
                    "epoch": 210,
                    "status": "completed_winner",
                    "stop_reason": "plan_completed",
                    "executed_slots": 4,
                    "planned_slots": 5,
                    "terminal_slot_stage": "sharpen",
                    "terminal_slot_outcome": "invalid",
                    "winner_retained": true,
                    "linked_retry_operation_id": 2622,
                    "linked_retry_state": "confirmed",
                    "linked_retry_payload_reused": true
                }
            },
            "judge": {
                "progress": "working",
                "queue_oldest_pending_at": 1_699_999_500,
                "last_progress_at": 1_699_999_950,
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"}
            },
            "mine": {
                "progress": "disabled",
                "admission": {"state": "closed"},
                "intervention": {"status": "none_required"}
            }
        },
        "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0}
    });

    // Verify normal compaction preserves new answerloop/judge/participation fields before Pass-5.
    let mut light = report.clone();
    light["lane_controls"] = json!({});
    light["migration"] = json!({});
    light["legacy_observation"] = json!({});
    light["desired_capabilities"] = json!({});
    light["components"]["answer"]["reasons"] = json!([]);
    light["components"]["judge"]["reasons"] = json!([]);
    light["components"]["mine"]["reasons"] = json!([]);
    agmi::health::compact_diagnostics(&mut light);
    assert_eq!(light["sampled_at"], 1_700_000_000);
    assert_eq!(light["participation"]["linked_answer_retry_enabled"], true);
    assert_eq!(
        light["work"]["judge"]["queue_oldest_pending_at"],
        1_699_999_500
    );
    assert_eq!(light["work"]["judge"]["last_progress_at"], 1_699_999_950);
    assert_eq!(
        light["work"]["answer"]["answerloop"]["operation_state"],
        "unknown"
    );
    assert_eq!(
        light["work"]["answer"]["answerloop"]["terminal_slot_stage"],
        "sharpen"
    );
    assert_eq!(
        light["work"]["answer"]["answerloop"]["terminal_slot_outcome"],
        "invalid"
    );
    assert_eq!(
        light["work"]["answer"]["answerloop"]["winner_retained"],
        true
    );
    assert_eq!(
        light["work"]["answer"]["answerloop"]["linked_retry_operation_id"],
        2622
    );
    assert_eq!(
        light["work"]["answer"]["answerloop"]["linked_retry_state"],
        "confirmed"
    );

    // Verify Pass-5 deep compaction stays <= 15 KiB and NEVER strips minimal lane modes / states.
    agmi::health::compact_diagnostics(&mut report);
    assert!(
        serde_json::to_vec(&report).unwrap().len() <= 15 * 1024,
        "deeply compacted report must fit within 15 KiB"
    );
    assert!(
        report["presentation"]["omitted_sections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "extended_details"),
        "fixture must hit Pass-5 extended_details: {}",
        report["presentation"]
    );
    assert_eq!(report["effective_capabilities"]["answer"]["mode"], "active");
    assert_eq!(
        report["effective_capabilities"]["judge"]["mode"],
        "read_only"
    );
    assert_eq!(report["effective_capabilities"]["mine"]["mode"], "off");
    assert_eq!(report["components"]["controller"]["state"], "ok");
    assert_eq!(report["components"]["api"]["state"], "ok");
    assert_eq!(report["components"]["database"]["state"], "ok");
    assert_eq!(report["components"]["answer"]["state"], "ok");
    assert_eq!(report["components"]["answer"]["mode"], "active");
    assert_eq!(report["components"]["judge"]["state"], "ok");
    assert_eq!(report["components"]["judge"]["mode"], "read_only");
    assert_eq!(report["components"]["mine"]["state"], "disabled");
    assert_eq!(report["components"]["mine"]["mode"], "off");
    assert_eq!(report["origin_delivery"]["failover_count"], 2);
    assert_eq!(report["origin_delivery"]["usable_fallback_completions"], 8);
}

#[test]
fn compact_diagnostics_hard_floor_guarantees_15kib_fit_and_preserves_minimal_modes_and_retry_mode()
{
    use serde_json::json;

    let pad = "x".repeat(160);
    let pad_list = vec![pad.clone(); 8];
    let finding = json!({
        "target": "reconciliation",
        "state": "unknown",
        "reason": pad,
        "dependency": pad,
        "binding_revision": 42,
        "http_status": 503,
        "observed_at": 1_700_000_000,
        "not_before": 1_700_000_300,
        "valid_until": 1_700_000_600,
        "operation_id": 999,
        "count": 7
    });
    let obs = json!({
        "status": "scheduled",
        "owner": "answer",
        "purpose": "job",
        "operation_id": 999,
        "binding_revision": 3,
        "not_before": 1_700_000_300,
        "floor_kind": "reconciliation_service",
        "http_status": 503,
        "scope": "background",
        "historical_cadence_qualified": false,
        "cadence_seconds": 300,
        "binding_age_seconds": 7200,
        "consecutive_404": 1
    });
    let diag_action = json!({
        "kind": "instruction",
        "disposition": "inspect",
        "authorization_required": false,
        "message": pad
    });
    let lane_work = |progress: &str| {
        json!({
            "phase": progress,
            "progress": progress,
            "reason": pad,
            "next_action": pad,
            "intervention": {
                "status": "operator_required",
                "reason": pad,
                "next_action": pad,
                "next_at": 1_700_000_300,
                "release_scope": "lane",
                "required_release": "operator",
                "blocker_ids": [1, 2, 3, 4, 5, 6, 7, 8, 9],
                "next_observation": obs,
                "missing_observation": obs,
                "required_missing_observation": obs
            },
            "background_recovery": {
                "count": 4,
                "bound_count": 3,
                "unbound_count": 1,
                "required_for_participation": true,
                "next_observation": obs,
                "missing_observation": obs,
                "next_actions": [diag_action, diag_action]
            },
            "intent": {
                "configuration": pad,
                "requested_mode": "active",
                "effective_mode": "active",
                "paused": false,
                "reason": pad
            },
            "continuation": {
                "state": "waiting",
                "condition": pad,
                "reason": pad,
                "target": pad,
                "not_before": 1_700_000_300,
                "operation_id": 999
            },
            "automatic_step": {
                "action": pad,
                "state": "waiting",
                "condition": pad,
                "reason": pad,
                "target": pad,
                "evidence": pad,
                "not_before": 1_700_000_300,
                "operation_id": 999
            },
            "findings": {"items": [finding, finding, finding, finding]},
            "assessment": {
                "observed_at": 1_700_000_000,
                "valid_until": 1_700_000_600,
                "completeness": pad,
                "exclusion_reason": pad,
                "assessment_reason": pad
            },
            "admission": {
                "state": "blocked",
                "allowed": false,
                "reason": pad,
                "scope": pad,
                "not_before": 1_700_000_300
            },
            "next_actions": [diag_action, diag_action, diag_action, diag_action]
        })
    };

    let mut dense = json!({
        "checked_at": 1_700_000_000,
        "sampled_at": 1_700_000_000,
        "healthy": false,
        "attention_required": true,
        "issues": pad_list,
        "warnings": pad_list,
        "affected_capabilities": pad_list,
        "repair_requested": false,
        "repair_outcome": "not_requested",
        "process_identity": "observed_match",
        "controller_stopped": false,
        "operational": {"status": "degraded", "issues": pad_list},
        "effective_capabilities": {
            "answer": {"mode": "active"},
            "judge": {"mode": "read_only"},
            "mine": {"mode": "off"}
        },
        "components": {
            "controller": {"state": "degraded", "reasons": pad_list},
            "api": {"state": "ok", "identity": {"state": "ok"}},
            "database": {"state": "ok"},
            "answer": {"state": "blocked", "mode": "active", "reasons": pad_list},
            "judge": {"state": "ok", "mode": "read_only", "reasons": pad_list},
            "mine": {"state": "disabled", "mode": "off", "reasons": pad_list}
        },
        "participation": {
            "unresolved_count": 3,
            "risk_admissions": 2,
            "linked_answer_retry_enabled": false,
            "linked_answer_retry_mode": "manual_grant_required",
            "lanes": {
                "answer": {
                    "retained_uncertainty_nonblocking": true,
                    "linked_answer_retry_enabled": false,
                    "linked_answer_retry_mode": "manual_grant_required"
                }
            }
        },
        "linger": {"checked": true, "enabled": false, "note": pad},
        "service_autostart": {"checked": true, "enabled": false, "unit_file_state": "linked", "note": pad},
        "release_advisory": {"availability": "available", "freshness": "fresh", "reason": pad, "latest_version": "0.5.0"},
        "diagnostics": [
            {"code": pad, "severity": "degraded", "message": pad, "scope": pad, "next_actions": [diag_action, diag_action]},
            {"code": pad, "severity": "degraded", "message": pad, "scope": pad, "next_actions": [diag_action, diag_action]},
            {"code": pad, "severity": "degraded", "message": pad, "scope": pad, "next_actions": [diag_action, diag_action]},
            {"code": pad, "severity": "degraded", "message": pad, "scope": pad, "next_actions": [diag_action, diag_action]}
        ],
        "origin_delivery": {
            "enabled": true,
            "policy_revision": "f".repeat(64),
            "configured_origins": 2,
            "preferred_index": 1,
            "last_switch_at": 1_699_999_900,
            "last_switch_reason": "edge_unavailable",
            "failover_count": 4,
            "last_failover_at": 1_699_999_800,
            "logical_requests_attempting_fallback": 12,
            "usable_fallback_completions": 10,
            "origins": [
                {"index": 0, "role": "primary", "last_failure_reason": "edge_unavailable", "usable_completions": 10},
                {"index": 1, "role": "fallback", "last_success_at": 1_699_999_900, "usable_completions": 10}
            ]
        },
        "intervention": {
            "status": "operator_required",
            "reason": pad,
            "unattended": false,
            "next_action": "inspect_local_evidence",
            "next_observation": obs,
            "missing_observation": obs,
            "required_missing_observation": obs,
            "controller": {"ready": true, "status": "none_required", "reason": "controller_recent"}
        },
        "work": {
            "answer": lane_work("blocked"),
            "judge": lane_work("working"),
            "mine": lane_work("disabled")
        },
        "risk": {"unresolved_effects": 3, "unresolved_model_attempts": 1, "background_remote_work": 2},
        "next_actions": [diag_action, diag_action, diag_action, diag_action]
    });

    agmi::health::compact_diagnostics(&mut dense);
    let len = serde_json::to_vec(&dense).unwrap().len();
    assert!(
        len <= 15 * 1024,
        "hard-floor compacted diagnostics must fit strictly <= 15 KiB, got {len}"
    );
    assert_eq!(dense["healthy"], false);
    assert_eq!(dense["operational"]["status"], "degraded");
    assert_eq!(dense["effective_capabilities"]["answer"]["mode"], "active");
    assert_eq!(
        dense["effective_capabilities"]["judge"]["mode"],
        "read_only"
    );
    assert_eq!(dense["effective_capabilities"]["mine"]["mode"], "off");
    assert_eq!(dense["components"]["controller"]["state"], "degraded");
    assert_eq!(dense["components"]["api"]["state"], "ok");
    assert_eq!(dense["components"]["database"]["state"], "ok");
    assert_eq!(dense["components"]["answer"]["state"], "blocked");
    assert_eq!(dense["components"]["answer"]["mode"], "active");
    assert_eq!(dense["components"]["judge"]["state"], "ok");
    assert_eq!(dense["components"]["judge"]["mode"], "read_only");
    assert_eq!(dense["components"]["mine"]["state"], "disabled");
    assert_eq!(dense["components"]["mine"]["mode"], "off");
    assert_eq!(
        dense["participation"]["linked_answer_retry_mode"],
        "manual_grant_required"
    );
}

#[test]
fn w5a_producer_projects_runtime_revision_heartbeat_epoch_and_unmanaged_reason() {
    use agmi::config::CountLimit;
    let (_dir, mut config, db, at) = initialized_health_fixture();
    diagnostic_lane(&mut config, &db, "answer", CountLimit::Unbounded, at);
    let cfg_dir = tempfile::tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("config.toml");
    fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    // W5A-04 & W5A-06: real `agmi --json health --summary` carries `controller.runtime_revision`
    // and real `controller.process_reason` (`unmanaged_installation` on Linux for custom --config).
    let summary_out = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("HOME", cfg_dir.path())
        .env("XDG_CACHE_HOME", cfg_dir.path().join("cache"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "health", "--summary", "--min-free-mib", "0"])
        .output()
        .unwrap();
    let summary_json: Value = serde_json::from_slice(&summary_out.stdout).unwrap();
    let rev = summary_json["data"]["controller"]["runtime_revision"]
        .as_str()
        .expect("health --summary must project controller.runtime_revision");
    assert_eq!(rev, "fixture");
    #[cfg(target_os = "linux")]
    let expected_reason = "unmanaged_installation";
    #[cfg(not(target_os = "linux"))]
    let expected_reason = "unsupported_platform";
    assert_eq!(
        summary_json["data"]["controller"]["process_reason"].as_str(),
        Some(expected_reason),
        "real custom-config fixture process_reason: {summary_json}"
    );
    let summary_human = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("NO_COLOR", "1")
        .env("HOME", cfg_dir.path())
        .env("XDG_CACHE_HOME", cfg_dir.path().join("cache"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["health", "--summary", "--min-free-mib", "0"])
        .output()
        .unwrap();
    let summary_text = String::from_utf8(summary_human.stdout).unwrap();
    #[cfg(target_os = "linux")]
    assert!(
        summary_text.contains("unmanaged installation · process unverified"),
        "{summary_text}"
    );
    #[cfg(not(target_os = "linux"))]
    assert!(
        summary_text.contains("process unverified"),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("· effective config fixture"),
        "{summary_text}"
    );

    // W5A-05: real `agmi --json status` carries `heartbeat_age_seconds` and `current_epoch`,
    // and `agmi status --brief` renders both without leaking control tokens.
    let status_out = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("HOME", cfg_dir.path())
        .env("XDG_CACHE_HOME", cfg_dir.path().join("cache"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(
        status_json["data"]["heartbeat_age_seconds"].is_u64(),
        "status must carry heartbeat_age_seconds: {status_json}"
    );
    assert!(
        status_json["data"]["current_epoch"]["epoch"].is_u64(),
        "status must carry current_epoch.epoch: {status_json}"
    );
    let brief_out = Command::new(env!("CARGO_BIN_EXE_agmi"))
        .env("AGMI_UPDATE_CHECKS", "0")
        .env("NO_COLOR", "1")
        .env("HOME", cfg_dir.path())
        .env("XDG_CACHE_HOME", cfg_dir.path().join("cache"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["status", "--brief"])
        .output()
        .unwrap();
    assert!(brief_out.status.success());
    let brief_text = String::from_utf8(brief_out.stdout).unwrap();
    assert!(brief_text.contains("Status: ["), "{brief_text}");
    assert!(
        !brief_text.contains("heartbeat unknown"),
        "brief status should render observed heartbeat age: {brief_text}"
    );
    assert!(
        brief_text.contains("epoch "),
        "brief status should render observed epoch: {brief_text}"
    );
    assert!(
        brief_text.contains("effective config fixture"),
        "{brief_text}"
    );
}
