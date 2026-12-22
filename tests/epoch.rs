use agmi::config::Config;
use agmi::epoch::{self, EpochQuery};
use agmi::protocol::reports::{self, ReportInterest};
use serde_json::{Value, json};
use std::io::Read;
use std::time::{Duration, Instant};

fn own() -> String {
    format!("poa1{}", "1".repeat(32))
}
fn other() -> String {
    "poa14jsSMPRfjSRcNKYZFf4XFs1gPUHXynC3NnM9bR9q1gue".into()
}
fn compact(interest: &ReportInterest, rows: Vec<Value>) -> Value {
    reports::parse_compact(
        "settled",
        9,
        interest,
        &serde_json::to_vec(&json!({"epoch":9,"count":rows.len(),"rows":rows})).unwrap(),
    )
    .unwrap()
}
fn row(tx: &str, account: &str, outcome: &str, jury: Vec<Value>) -> Value {
    json!({"answer":tx,"from":account,"outcome":outcome,"jury":jury})
}
fn raw(interest: &ReportInterest, value: Value) -> reports::RawAttempt {
    reports::parse_raw(
        serde_json::to_vec(&value).unwrap().as_slice(),
        9,
        interest,
        Instant::now() + Duration::from_secs(5),
    )
}
#[test]
fn source_outcome_requires_both_account_and_known_binding() {
    let tx = "a".repeat(64);
    let unknown = "b".repeat(64);
    let mut interest = ReportInterest::new(own());
    interest.add_answer(&tx);
    let wrong = compact(&interest, vec![row(&tx, &other(), "passed", vec![])]);
    assert!(wrong["rows"].as_array().unwrap().is_empty());
    let unlinked = compact(&interest, vec![row(&unknown, &own(), "passed", vec![])]);
    assert_eq!(unlinked["unlinked_account_rows"], 1);
    assert_eq!(unlinked["retained"], 0);
    let matched = compact(
        &interest,
        vec![row(&tx.to_uppercase(), &own(), "passed", vec![])],
    );
    assert_eq!(matched["rows"][0]["tx"], tx);
    assert_eq!(matched["rows"][0]["outcome"], "passed");
}
#[test]
fn jury_alignment_is_not_a_judge_transaction_outcome() {
    let tx = "a".repeat(64);
    let mut interest = ReportInterest::new(own());
    interest.add_candidate(&tx);
    let evidence = compact(
        &interest,
        vec![row(
            &tx,
            &other(),
            "failed",
            vec![json!({"grader":own(),"aligned":false})],
        )],
    );
    assert_eq!(evidence["rows"][0]["jury_alignment"], false);
    assert!(evidence["rows"][0]["outcome"].is_null());
    assert_eq!(evidence["rows"][0]["own_answer"], false);
}
#[test]
fn absence_never_means_pending_or_expired_and_expiry_keeps_source_epoch() {
    let mut interest = ReportInterest::new(own());
    interest.add_answer(&"a".repeat(64));
    let empty = compact(&interest, vec![]);
    assert_eq!(empty["retained"], 0);
    let expiry=reports::parse_compact("expiry-schedule",9,&interest,br#"{"as_of_close":8,"pending_ttl_epochs":16,"total_pending":2,"schedule":[{"expires_at_close":10,"total":2}]}"#).unwrap();
    assert_eq!(expiry["report"]["as_of_close"], 8);
    assert_eq!(expiry["per_answer_expiry"], "not_established");
}
#[test]
fn malformed_and_contradictory_rows_cannot_become_positive_outcomes() {
    let tx = "a".repeat(64);
    let good = "b".repeat(64);
    let mut interest = ReportInterest::new(own());
    interest.add_answer(&tx);
    interest.add_answer(&good);
    let evidence = compact(
        &interest,
        vec![
            row(&tx, &own(), "passed", vec![]),
            row(&tx, &own(), "failed", vec![]),
            row(&good, &own(), "expired", vec![]),
            json!({"future_schema":true}),
        ],
    );
    assert_eq!(evidence["validation_complete"], false);
    assert_eq!(evidence["coverage"], "partial");
    assert_eq!(evidence["rows"].as_array().unwrap().len(), 1);
    assert_eq!(evidence["rows"][0]["outcome"], "expired");
    let future = compact(&interest, vec![row(&tx, &own(), "future_outcome", vec![])]);
    assert_eq!(future["validation_complete"], false);
    assert_eq!(future["retained"], 0);
}
#[test]
fn decimal_rewards_are_exact_canonical_checked_and_never_floats() {
    assert_eq!(reports::reward_units("0.000000"), Some(0));
    assert_eq!(
        reports::reward_units("12345678901234567890.123456"),
        Some(12345678901234567890123456)
    );
    let max = u128::MAX;
    let text = format!("{}.{:06}", max / 1_000_000, max % 1_000_000);
    assert_eq!(reports::reward_units(&text), Some(max));
    for invalid in [
        "0",
        "0.0",
        "00.000000",
        "+1.000000",
        "-0.000000",
        "1e6",
        "1.0000000",
        " 1.000000",
        "340282366920938463463374607431768211455.000000",
    ] {
        assert_eq!(reports::reward_units(invalid), None, "{invalid}");
    }
}
#[test]
fn zero_is_present_and_absence_is_not_listed_not_zero() {
    let interest = ReportInterest::new(own());
    let present = raw(
        &interest,
        json!({"epoch":9,"rewards":{own():"0.000000"},"basis":{"pending":{}}}),
    )
    .unwrap();
    assert_eq!(present["account_reward"]["status"], "node_reported");
    assert_eq!(present["account_reward"]["amount"], "0.000000");
    assert_eq!(
        present["account_reward"]["independent_ledger_verification"],
        false
    );
    let absent = raw(
        &interest,
        json!({"epoch":9,"rewards":{},"basis":{"pending":{}}}),
    )
    .unwrap();
    assert_eq!(absent["account_reward"]["status"], "not_listed");
    assert!(absent["account_reward"]["amount"].is_null());
    assert!(raw(&interest, json!({"epoch":9,"basis":{"pending":{}}})).is_err());
    assert!(
        raw(
            &interest,
            json!({"epoch":9,"rewards":{own():1.5},"basis":{"pending":{}}})
        )
        .is_err()
    );
}
#[test]
fn pending_requires_exact_raw_basis_and_matching_epoch() {
    let tx = "a".repeat(64);
    let foreign = "b".repeat(64);
    let mut interest = ReportInterest::new(own());
    interest.add_answer(&tx);
    let value = json!({"epoch":9,"rewards":{},"basis":{"pending":{tx.clone():{"since":4},foreign:{"since":1}}}});
    let parsed = raw(&interest, value.clone()).unwrap();
    assert_eq!(parsed["pending_matches"][&tx], 4);
    assert_eq!(parsed["pending_matches"].as_object().unwrap().len(), 1);
    let mut wrong = value.clone();
    wrong["epoch"] = json!(8);
    assert!(raw(&interest, wrong).is_err());
    let mut future = value;
    future["basis"]["pending"][&tx]["since"] = json!(10);
    assert!(raw(&interest, future).is_err());
    assert!(raw(&interest, json!({"epoch":9,"rewards":{},"basis":{}})).is_err());
}
#[test]
fn duplicate_rewards_and_trailing_bytes_are_rejected() {
    let account = own();
    let interest = ReportInterest::new(account.clone());
    let body = format!(
        r#"{{"epoch":9,"rewards":{{"{account}":"0.000000","{account}":"1.000000"}},"basis":{{"pending":{{}}}}}}"#
    );
    assert!(
        reports::parse_raw(
            body.as_bytes(),
            9,
            &interest,
            Instant::now() + Duration::from_secs(5)
        )
        .is_err()
    );
    assert!(
        reports::parse_raw(
            br#"{"epoch":9,"rewards":{},"basis":{"pending":{}}} {}"#.as_slice(),
            9,
            &interest,
            Instant::now() + Duration::from_secs(5)
        )
        .is_err()
    );
}
#[test]
fn irrelevant_raw_maps_are_streamed_and_skipped_without_dom() {
    let prefix = std::io::Cursor::new(br#"{"epoch":9,"unrelated":{"huge":""#.to_vec());
    let middle = std::io::repeat(b'x').take(2 * 1024 * 1024);
    let suffix = std::io::Cursor::new(br#""},"rewards":{},"basis":{"pending":{}}}"#.to_vec());
    let reader = prefix.chain(middle).chain(suffix);
    let parsed = reports::parse_raw(
        reader,
        9,
        &ReportInterest::new(own()),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(parsed["account_reward"]["status"], "not_listed");
    assert!(parsed.get("unrelated").is_none());
}
#[test]
fn local_unknown_view_is_keyless_nonmutating_and_validates_page_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("never-created");
    config.network.chain = format!(
        "epoch-local-{}",
        dir.path().file_name().unwrap().to_string_lossy()
    );
    config.network.address = own();
    config.network.credential_file = dir.path().join("missing-secret");
    config.capabilities.answer.model.guidance_file = Some(dir.path().join("missing-guidance"));
    let value = epoch::view(
        &config,
        EpochQuery {
            work_epoch: Some(9),
            ..EpochQuery::default()
        },
    )
    .unwrap();
    assert_eq!(value["cache"], "not_selected");
    assert!(value["rows"].as_array().unwrap().is_empty());
    assert!(!config.state_dir.exists());
    assert!(
        epoch::view(
            &config,
            EpochQuery {
                work_epoch: Some(9),
                before: Some(0),
                ..EpochQuery::default()
            }
        )
        .is_err()
    );
    for limit in [0, 101] {
        assert!(
            epoch::view(
                &config,
                EpochQuery {
                    work_epoch: Some(9),
                    limit,
                    ..EpochQuery::default()
                }
            )
            .is_err()
        );
    }
}
#[test]
fn unsupported_authorities_never_construct_report_transport() {
    let mut config = Config::default();
    config.network.address = own();
    config.network.base_url = "https://foreign.invalid".into();
    assert!(reports::ReportSource::new(&config).is_err());
    config.network.base_url = reports::ORIGIN.into();
    config.network.chain = "other-chain".into();
    assert!(reports::ReportSource::new(&config).is_err());
}

#[test]
fn interest_and_compact_body_bounds_are_explicit_not_complete_absence() {
    let mut interest = ReportInterest::new(own());
    for n in 0..=reports::MAX_MATCHES {
        interest.add_answer(&format!("{n:064x}"));
    }
    assert_eq!(interest.answers.len(), reports::MAX_MATCHES);
    assert!(interest.truncated);
    let empty = compact(&interest, vec![]);
    assert_eq!(empty["coverage"], "partial");
    let bytes = vec![b' '; 8 * 1024 * 1024 + 1];
    let failure = reports::parse_compact("settled", 9, &interest, &bytes).unwrap_err();
    assert_eq!(failure.reason, reports::FailureReason::BodyLimit);
}

#[test]
fn expired_raw_parse_deadline_cannot_manufacture_empty_account_reward() {
    let result = reports::parse_raw(
        br#"{"epoch":9,"rewards":{},"basis":{"pending":{}}}"#.as_slice(),
        9,
        &ReportInterest::new(own()),
        Instant::now() - Duration::from_secs(1),
    );
    assert!(result.is_err());
}

#[test]
fn bare_epoch_view_without_local_work_returns_unobserved_not_epoch_zero() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "epoch-bare-{}",
        dir.path().file_name().unwrap().to_string_lossy()
    );
    config.network.address = own();
    let report = epoch::view(&config, EpochQuery::default()).unwrap();
    assert!(report["work_epoch"].is_null());
    assert!(report["close_epoch"].is_null());
    assert_eq!(report["rows"].as_array().unwrap().len(), 0);
    assert_eq!(report["cache"], "not_selected");
}

#[test]
fn epoch_view_projects_reused_answerloop_lineage_headroom_timings_and_quality_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.state_dir = dir.path().join("state");
    config.network.chain = format!(
        "epoch-waveb-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = own();
    config.network.credential_file = dir.path().join("cred");
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();
    let initialized = std::process::Command::new(env!("CARGO_BIN_EXE_agmi"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["--json", "pause"])
        .output()
        .unwrap();
    assert!(initialized.status.success(), "{initialized:?}");
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let req_json = json!({
        "solver": {
            "kind": "answer",
            "epoch": 210,
            "words": ["alpha", "beta", "gamma"],
            "history": []
        }
    })
    .to_string();
    let payload_json = json!({"answer": "Alpha. Beta. Gamma."}).to_string();
    db.execute(
        "INSERT INTO operations(id,kind,work_key,state,request,payload,job_id,txid,generation,revision,created_at,updated_at)
         VALUES (100,'answer','210:fp','unknown',?1,?2,NULL,NULL,0,'rev',1000,1010),
                (101,'answer','210:fp','confirmed',?1,?2,'job-101',?3,0,'rev',1020,1045)",
        rusqlite::params![req_json, payload_json, "c".repeat(64)],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (101,100,1)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO answerloop_run(
            operation_id,database_id,work_key,epoch,producer_revision,plan_json,plan_digest,
            rubric_digest,run_deadline_at,status,incumbent_slot_id,winner_slot_id,stop_reason,
            created_at,updated_at
         ) VALUES (100,'db','210:fp',210,'rev',?1,'pd','rd',1100,'completed_winner',NULL,NULL,'plan_completed',1000,1010)",
        [json!({"max_calls_per_run": 5, "pitch_count": 1, "max_sharpen_rounds": 2}).to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO answerloop_slot(
            id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,
            launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at
         ) VALUES
            (1,100,0,'pitch',0,'{}','inv-1',1001,1005,'completed','captured','candidate_valid','captured',1001,1005),
            (2,100,1,'sharpen',1,'{}','inv-2',1005,1008,'completed','invalid','candidate_invalid','answer_too_short',1005,1008),
            (3,100,2,'select',1,'{}','inv-3',1008,1009,'completed','captured','keep_incumbent','incumbent_kept_tie',1008,1009),
            (4,100,3,'sharpen',2,'{}','inv-4',1009,1009,'completed','captured','candidate_valid','captured',1009,1009),
            (5,100,4,'select',2,'{}','inv-5',1009,1010,'unknown','unknown','no_decision','artifact_json_invalid',1009,1010)",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE answerloop_run SET incumbent_slot_id=1, winner_slot_id=1 WHERE operation_id=100",
        [],
    )
    .unwrap();

    let report = epoch::view(
        &config,
        EpochQuery {
            work_epoch: Some(210),
            ..EpochQuery::default()
        },
    )
    .unwrap();
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let reused = rows.iter().find(|r| r["operation_id"] == 101).unwrap();
    assert_eq!(reused["mode"], "answerloop_reused");
    assert_eq!(reused["payload_reused"], true);
    assert_eq!(reused["reused_from_operation_id"], 100);
    assert_eq!(reused["retry_of"], 100);
    let orig = rows.iter().find(|r| r["operation_id"] == 100).unwrap();
    assert_eq!(orig["mode"], "answerloop");
    assert_eq!(orig["linked_retries"][0]["operation_id"], 101);
    assert_eq!(orig["answerloop"]["loop_headroom_at_finish_seconds"], 90);
    assert_eq!(
        orig["answerloop"]["quality_telemetry"]["select_tie_count"],
        1
    );
    assert_eq!(
        orig["answerloop"]["quality_telemetry"]["invalid_slot_count"],
        1
    );
    assert_eq!(
        report["summary"]["quality_telemetry"]["select_tie_count"],
        1
    );
    assert_eq!(
        report["summary"]["quality_telemetry"]["invalid_slot_count"],
        1
    );
    assert_eq!(
        report["summary"]["quality_telemetry"]["unknown_artifact_count"],
        1
    );
    assert_eq!(
        orig["answerloop"]["slots"][4]["reason_code"],
        "artifact_json_invalid"
    );
    assert!(orig["answerloop"]["validation_rejections"]["artifact_json_invalid"].is_null());
    assert!(
        orig["answerloop"]["observability"]["highlights"]
            .as_array()
            .unwrap()
            .contains(&json!("unknown_artifact"))
    );

    let human = std::process::Command::new(env!("CARGO_BIN_EXE_agmi"))
        .arg("--config")
        .arg(&cfg_path)
        .args(["epoch", "--work-epoch", "210"])
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(
        text.contains("mode=answerloop (reused from #100)")
            && text.contains("retry_of=#100")
            && text.contains("linked retries: #101 (confirmed, reused)")
            && text.contains("loop headroom at finish=+1m 30s")
            && text.contains("Quality telemetry (local): ties=1, invalid_slots=1")
            && text.contains("unknown_artifacts=1")
            && text.contains("artifact_json_invalid"),
        "{text}"
    );
}
