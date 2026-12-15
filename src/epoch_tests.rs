use super::*;
fn fixture() -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    let identity = crate::store::digest(dir.path().as_os_str().as_encoded_bytes());
    config.network.address = format!("poa12{}", &identity[..43].replace('0', "1"));
    assert!(crate::config::valid_address(&config.network.address));
    fs::create_dir(&config.state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (dir, config)
}
fn compact_replies() -> Vec<(u16, String, Vec<u8>)> {
    vec![
        (
            200,
            String::new(),
            br#"{"epoch":9,"count":0,"rows":[]}"#.to_vec(),
        ),
        (
            200,
            String::new(),
            br#"{"close_epoch":9,"close_ts":100,"settled_count":0}"#.to_vec(),
        ),
        (
            200,
            String::new(),
            br#"{"as_of_close":8,"pending_ttl_epochs":16,"total_pending":0,"schedule":[]}"#
                .to_vec(),
        ),
    ]
}
fn query() -> EpochQuery {
    EpochQuery {
        work_epoch: Some(4),
        close_epoch: Some(9),
        private: true,
        limit: 1,
        ..EpochQuery::default()
    }
}
#[tokio::test]
async fn refresh_failure_retains_last_good_stamps_and_obeys_source_floor() {
    let (_dir, config) = fixture();
    let (source, task) = reports::fixture_server(compact_replies()).await;
    let first = refresh_with_source(&config, query(), false, source)
        .await
        .unwrap();
    assert_eq!(first["refresh_ok"], true);
    task.await.unwrap();
    let mut cache = read_cache(&config, 9).unwrap().unwrap();
    cache
        .components
        .get_mut("settled")
        .unwrap()
        .last_good
        .as_mut()
        .unwrap()["checked_at"] = json!(10);
    crate::admin::persist(&path(&config, 9), &serde_json::to_vec(&cache).unwrap()).unwrap();
    let mut replies = compact_replies();
    replies[0] = (503, "Retry-After: 120\r\n".into(), Vec::new());
    let (source, task) = reports::fixture_server(replies).await;
    let failed = refresh_with_source(&config, query(), false, source)
        .await
        .unwrap();
    task.await.unwrap();
    assert_eq!(failed["refresh_ok"], false);
    assert_eq!(failed["sources"]["settled"]["checked_at"], 10);
    assert_eq!(
        failed["sources"]["settled"]["last_attempt"]["outcome"],
        "failed"
    );
    assert_eq!(failed["work_epoch"], 4);
    assert_eq!(failed["private"], true);
    let mut replies = compact_replies();
    replies.remove(0);
    let (source, task) = reports::fixture_server(replies).await;
    let blocked = refresh_with_source(&config, query(), false, source)
        .await
        .unwrap();
    assert_eq!(blocked["refresh_ok"], false);
    assert_eq!(blocked["errors"][0]["reason"], "retry_after");
    assert_eq!(task.await.unwrap().len(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(directory(&config)).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(path(&config, 9)).unwrap().mode() & 0o777,
            0o600
        );
    }
}
#[tokio::test]
async fn cache_write_failure_still_returns_new_verified_account_reward() {
    use sha2::{Digest, Sha256};
    let (_dir, config) = fixture();
    fs::create_dir(directory(&config)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory(&config), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::create_dir(path(&config, 9)).unwrap(); // An unreplaceable cache target.
    let raw=serde_json::to_vec(&json!({"epoch":9,"rewards":{config.network.address.clone():"12.000001"},"basis":{"pending":{}}})).unwrap();
    let digest = format!("{:x}", Sha256::digest(&raw));
    let index=serde_json::to_vec(&json!({"chain_id":"poa-mainnet-1","v":1,"count":1,"epochs":[{"n":9,"sha256":digest,"bytes":raw.len(),"key":"epochs/poa-mainnet-1/9.json"}]})).unwrap();
    let mut replies = compact_replies();
    replies.push((200, String::new(), index));
    replies.push((200, String::new(), raw));
    let (source, task) = reports::fixture_server(replies).await;
    let result = refresh_with_source(&config, query(), true, source)
        .await
        .unwrap();
    task.await.unwrap();
    assert_eq!(result["refresh_ok"], false);
    assert_eq!(result["account_close_reward"]["status"], "node_reported");
    assert_eq!(result["account_close_reward"]["amount"], "12.000001");
    assert!(
        result["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["reason"] == "cache_write_failed")
    );
}
#[test]
fn foreign_and_corrupt_cache_are_unavailable_without_mutation() {
    let (_dir, config) = fixture();
    fs::create_dir(directory(&config)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory(&config), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut cache = Cache::new(&config, 9);
    cache.account = "foreign".into();
    crate::admin::persist(&path(&config, 9), &serde_json::to_vec(&cache).unwrap()).unwrap();
    let value = view(&config, query()).unwrap();
    assert_eq!(value["cache"], "unavailable");
    let before = fs::read(path(&config, 9)).unwrap();
    assert_eq!(before, serde_json::to_vec(&cache).unwrap());
    crate::admin::persist(&path(&config, 9), b"not json").unwrap();
    assert_eq!(view(&config, query()).unwrap()["cache"], "unavailable");
    assert_eq!(fs::read(path(&config, 9)).unwrap(), b"not json");
}

#[tokio::test]
async fn public_report_retry_after_uses_max_header_saturation_and_never_shortens_floor() {
    let (_dir, config) = fixture();
    let mut replies = compact_replies();
    replies[0] = (
        429,
        "Retry-After: 10\r\nRetry-After: 18446744073709551616x\r\nRetry-After: 120\r\n".into(),
        Vec::new(),
    );
    replies[1] = (
        503,
        "Retry-After: 18446744073709551616\r\n".into(),
        Vec::new(),
    );
    let (source, task) = reports::fixture_server(replies).await;
    let out = refresh_with_source(&config, query(), false, source)
        .await
        .unwrap();
    task.await.unwrap();
    let cache = read_cache(&config, 9).unwrap().unwrap();
    let settled_floor = cache.components["settled"]
        .last_attempt
        .as_ref()
        .unwrap()
        .retry_not_before
        .unwrap();
    assert!(settled_floor >= reports::now() + 100);
    let close_floor = cache.components["close-report"]
        .last_attempt
        .as_ref()
        .unwrap()
        .retry_not_before
        .unwrap();
    assert_eq!(close_floor, i64::MAX);
    assert_eq!(out["refresh_ok"], false);

    let mut comp = Component {
        last_attempt: Some(Attempt {
            at: reports::now(),
            outcome: "failed".into(),
            reason: Some("http_status".into()),
            retry_not_before: Some(reports::now() + 500),
        }),
        last_good: None,
    };
    let mut errs = Vec::new();
    apply(
        &mut comp,
        "settled",
        Err(reports::Failure {
            reason: reports::FailureReason::HttpStatus,
            retry_not_before: Some(reports::now() + 10),
        }),
        &mut errs,
    );
    assert!(
        comp.last_attempt
            .as_ref()
            .unwrap()
            .retry_not_before
            .unwrap()
            >= reports::now() + 490
    );
}

mod summary_tests {
    use super::super::*;
    #[test]
    fn grading_counts_are_sourced_page_facts_and_jury_does_not_settle_judge() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        drop(store);
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let mut interest = ReportInterest::new(config.network.address.clone());
        for (id, letter) in [(1, "a"), (2, "b"), (3, "c"), (4, "d")] {
            let tx = letter.repeat(64);
            interest.add_answer(&tx);
            db.execute("INSERT INTO operations(id,kind,work_key,state,request,txid,generation,revision,created_at,updated_at)
                VALUES (?1,'answer',?2,'final',?3,?4,0,'test',0,0)",
                rusqlite::params![id,format!("unrelated-{id}"),json!({"solver":{"epoch":4,"kind":"answer"}}).to_string(),tx]).unwrap();
        }
        interest.add_candidate(&"a".repeat(64));
        db.execute("INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
            VALUES (5,'judge','candidate','final',?1,0,'test',0,0)",
            [json!({"solver":{"epoch":4,"kind":"judge","assignment":"a".repeat(64)}}).to_string()]).unwrap();
        drop(db);
        let rows = vec![
            json!({"answer":"a".repeat(64),"from":config.network.address,"outcome":"passed","jury":[{"grader":config.network.address,"aligned":true}]}),
            json!({"answer":"b".repeat(64),"from":config.network.address,"outcome":"failed","jury":[]}),
            json!({"answer":"c".repeat(64),"from":config.network.address,"outcome":"expired","jury":[]}),
        ];
        let mut settled = reports::parse_compact(
            "settled",
            9,
            &interest,
            &serde_json::to_vec(&json!({"epoch":9,"count":3,"rows":rows})).unwrap(),
        )
        .unwrap();
        settled["checked_at"] = json!(10);
        settled["content_hash"] = json!("0".repeat(64));
        let raw = json!({"close_epoch":9,"checked_at":10,"body_hash":"0".repeat(64),"index_hash":"1".repeat(64),"bytes":100,
            "coverage":"known_bindings_only","pending_matches":{"d".repeat(64):3},
            "account_reward":{"status":"not_listed","amount":null,"integrity":"index_hash_verified","independent_ledger_verification":false}});
        let mut cache = Cache::new(&config, 9);
        cache.components.insert(
            "settled".into(),
            Component {
                last_attempt: None,
                last_good: Some(settled),
            },
        );
        cache.components.insert(
            "raw".into(),
            Component {
                last_attempt: None,
                last_good: Some(raw),
            },
        );
        let query = EpochQuery {
            work_epoch: Some(4),
            close_epoch: Some(9),
            ..EpochQuery::default()
        };
        let value = render(&config, query, Some(cache), "available").unwrap();
        assert_eq!(value["summary"]["passed"], 1);
        assert_eq!(value["summary"]["failed"], 1);
        assert_eq!(value["summary"]["expired"], 1);
        assert_eq!(value["summary"]["graded"], 2);
        assert_eq!(value["summary"]["sourced_outcomes"], 3);
        assert_eq!(value["summary"]["pending_as_of_close"], 1);
        assert_eq!(value["summary"]["unknown_answer_outcomes"], 0);
        assert_eq!(value["summary"]["scope"], "selected_local_operation_page");
        assert_eq!(value["rows"][0]["kind"], "judge");
        assert_eq!(value["rows"][0]["settlement"]["status"], "unknown");
        assert_eq!(value["rows"][0]["jury"]["aligned"], true);
        assert_eq!(
            value["rows"][1]["settlement"]["status"],
            "pending_as_of_close"
        );
        assert_eq!(value["rows"][1]["local_effect"], "final");
    }

    #[test]
    fn epoch_summary_aggregates_answerloop_quality_telemetry() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        drop(store);
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let req = json!({
            "solver": {
                "epoch": 4,
                "kind": "answer",
                "words": ["amber", "harbor", "compass"],
                "history": []
            }
        });
        let ans = "The amber harbor compass guides every crossing. Safe passage follows.";
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at)
             VALUES (10,'answer','4:fp','confirmed',?1,?2,0,'test',1000,1100)",
            rusqlite::params![req.to_string(), json!({"answer": ans}).to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES (10,'db1','4:fp',4,'rev','pdig','rdig','{\"max_calls_per_run\":5}',2000,'completed_winner','plan_completed',1000,1100)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,10,0,'pitch',0,'{}','inv-et-0',1000,1020,'completed','captured','candidate_valid','captured',1000,1020),
                    (2,10,1,'sharpen',1,'{}','inv-et-1',1025,1050,'completed','invalid','candidate_invalid','answer_too_long',1025,1050),
                    (3,10,2,'select',1,'{}','inv-et-2',1055,1090,'completed','captured','keep_incumbent','incumbent_kept_tie',1055,1090)",
            [],
        )
        .unwrap();
        drop(db);
        let query = EpochQuery {
            work_epoch: Some(4),
            ..EpochQuery::default()
        };
        let value = render(&config, query, None, "not_selected").unwrap();
        assert_eq!(value["summary"]["quality_telemetry"]["select_tie_count"], 1);
        assert_eq!(
            value["summary"]["quality_telemetry"]["invalid_slot_count"],
            1
        );
        assert!(
            value["summary"]["quality_telemetry"]["lint_tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "crammed_all_words_single_sentence")
        );
    }

    #[test]
    fn wave2_epoch_supersession_discarded_usage_and_unified_controlling_deadline() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        drop(store);
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let at = crate::store::now();
        let ans_req = json!({"solver":{"epoch":7,"kind":"answer","words":["amber","harbor","compass"],"history":[]}}).to_string();
        let mine_req = json!({"solver":{"epoch":7,"kind":"mine"}}).to_string();
        let usage_attempt = json!({
            "completion": {
                "reported": {
                    "usage": {
                        "input_tokens": 500,
                        "output_tokens": 120,
                        "reasoning_tokens": 30
                    }
                }
            }
        })
        .to_string();
        // Op 101: discarded answer (epoch_changed) WITH reported usage.
        // Op 102: discarded answer (already_answered) WITHOUT usage (proves missing != 0 -> partial coverage).
        // Op 103: discarded reused retry of Op 101 (must NOT double-count discarded attempts or usage).
        // Op 104: discarded model-free mine op (must NOT count in model discarded_usage).
        // Op 105: prepared answer blocked by preflight discovery backoff (larger than op.next_at).
        // Op 106: queued answer blocked by bound job read_state backoff (larger than op.next_at).
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,next_at,created_at,updated_at)
             VALUES (101,'answer','7:fp1','discarded',?1,NULL,0,'test',0,?3,?3),
                    (102,'answer','7:fp2','discarded',?1,NULL,0,'test',0,?3,?3),
                    (103,'answer','7:fp1','discarded',?1,NULL,0,'test',0,?3,?3),
                    (104,'mine','7:m1','discarded',?2,NULL,0,'test',0,?3,?3),
                    (105,'answer','7:fp5','prepared',?1,NULL,0,'test',?4,?3,?3),
                    (106,'answer','7:fp6','queued',?1,'job-106',0,'test',?4,?3,?3)",
            rusqlite::params![ans_req, mine_req, at - 60, at + 20],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy,model_attempt)
             VALUES (101,?1,?2),(102,?3,NULL),(103,?1,?2),(104,?1,NULL)",
            rusqlite::params![
                json!({"supersession_reason": "epoch_changed"}).to_string(),
                usage_attempt,
                json!({"supersession_reason": "already_answered"}).to_string(),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (103,101,1)",
            [],
        )
        .unwrap();
        // Preflight discovery read_state backoff at at + 90 (controls Op 105 over op.next_at = at + 20).
        // Bound job read_state backoff at at + 180 (controls Op 106 over op.next_at = at + 20).
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('answer','discovery','challenge',NULL,0,0,2,0,?1,0,0),
                    ('answer','job','job-106',106,0,0,3,0,?2,0,0)",
            rusqlite::params![at + 90, at + 180],
        )
        .unwrap();
        drop(db);

        let value = render(
            &config,
            EpochQuery {
                work_epoch: Some(7),
                ..EpochQuery::default()
            },
            None,
            "not_selected",
        )
        .unwrap();
        let rows = value["rows"].as_array().unwrap();
        let find = |id: i64| rows.iter().find(|r| r["operation_id"] == id).unwrap();

        assert_eq!(find(101)["supersession_reason"], "epoch_changed");
        assert_eq!(find(102)["supersession_reason"], "already_answered");
        assert_eq!(
            find(105)["active_restriction_reason"],
            "preflight_discovery_backoff"
        );
        assert_eq!(find(105)["active_restriction_not_before"], at + 90);
        assert_eq!(find(106)["active_restriction_reason"], "read_local_backoff");
        assert_eq!(find(106)["active_restriction_not_before"], at + 180);

        let du = &value["summary"]["discarded_usage"];
        assert_eq!(
            du["discarded_attempts"], 2,
            "must exclude payload_reused and mine: {du}"
        );
        assert_eq!(du["attempts_with_usage"], 1);
        assert_eq!(du["attempts_without_usage"], 1);
        assert_eq!(du["reported_calls"], 1);
        assert_eq!(du["input_tokens"], 500);
        assert_eq!(du["output_tokens"], 120);
        assert_eq!(du["reasoning_tokens"], 30);
        assert_eq!(du["coverage"], "partial");
        assert_eq!(du["by_supersession_reason"]["epoch_changed"], 1);
        assert_eq!(du["by_supersession_reason"]["already_answered"], 1);
    }
}
