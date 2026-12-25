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
    use crate::fs_util::Sha256;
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
                    ('answer','job','106:0',106,0,0,3,0,?2,0,0)",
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

    #[test]
    fn wave2_r1_w2_04_05_08_discarded_usage_attribution_executed_calls_and_non_executions() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        drop(store);
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let at = crate::store::now();
        let ans_req = json!({"solver":{"epoch":8,"kind":"answer","words":["amber","harbor","compass"],"history":[]}}).to_string();
        let completed_usage_attempt = json!({
            "completion": {
                "execution": "completed",
                "reported": {
                    "usage": {
                        "input_tokens": 300,
                        "output_tokens": 90
                    }
                }
            }
        })
        .to_string();
        let not_started_attempt = json!({
            "completion": {
                "execution": "not_started"
            }
        })
        .to_string();
        // Op 201: dispatched stale_seed answer (has job_id + usage) -> MUST NOT count as unsent waste.
        // Op 202: unsent local invalid answer (state='rejected', job_id=NULL, completed + usage) -> MUST count (1/1).
        // Op 203: unsent retry_model AnswerLoop with 2 executed slots and NO usage -> MUST count (0/2 -> total 1/3, partial).
        // Op 204: pending retired answer with execution='not_started' & supersession='epoch_changed' -> excluded from discarded_usage, keeps row reason.
        // Op 205: zero-slot discarded AnswerLoop (slots_executed=0) -> excluded from discarded_usage.
        // Op 206: directly rejected submission with NO job_id/txid and trimmed events, durable dispatch_sequence=42 -> MUST NOT count as unsent waste.
        // Op 207: retry-returned op with durable dispatch_sequence=43 retired as discarded (epoch_changed) -> MUST retain row supersession_reason.
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,next_at,created_at,updated_at)
             VALUES (201,'answer','8:fp1','stale',?1,'job-stale-seed',0,'test',0,?2,?2),
                    (202,'answer','8:fp2','rejected',?1,NULL,0,'test',0,?2,?2),
                    (203,'answer','8:fp3','retry_model',?1,NULL,0,'test',0,?2,?2),
                    (204,'answer','8:fp4','discarded',?1,NULL,0,'test',0,?2,?2),
                    (205,'answer','8:fp5','discarded',?1,NULL,0,'test',0,?2,?2),
                    (206,'answer','8:fp6','rejected',?1,NULL,0,'test',0,?2,?2),
                    (207,'answer','8:fp7','discarded',?1,NULL,0,'test',0,?2,?2)",
            rusqlite::params![ans_req, at - 60],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy,model_attempt,dispatch_sequence)
             VALUES (201,'{}',?1,40),
                    (202,'{}',?1,NULL),
                    (204,?2,?3,NULL),
                    (205,?2,NULL,NULL),
                    (206,'{}',?1,42),
                    (207,?2,?1,43)",
            rusqlite::params![
                completed_usage_attempt,
                json!({"supersession_reason": "epoch_changed"}).to_string(),
                not_started_attempt,
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES (203,'db1','8:fp3',8,'rev','pdig','rdig','{\"max_calls_per_run\":3}',?1,'completed_no_winner','no_valid_candidate',?2,?2),
                    (205,'db1','8:fp5',8,'rev','pdig','rdig','{\"max_calls_per_run\":3}',?1,'retired','retired',?2,?2)",
            rusqlite::params![at + 1000, at - 60],
        )
        .unwrap();
        db.execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (21,203,0,'pitch',0,'{}','inv-203-0',?1,?2,'completed','invalid','candidate_invalid','answer_too_long',?1,?2),
                    (22,203,1,'pitch',0,'{}','inv-203-1',?1,?2,'completed','invalid','candidate_invalid','answer_too_short',?1,?2)",
            rusqlite::params![at - 50, at - 40],
        )
        .unwrap();
        drop(db);

        let value = render(
            &config,
            EpochQuery {
                work_epoch: Some(8),
                ..EpochQuery::default()
            },
            None,
            "not_selected",
        )
        .unwrap();
        let rows = value["rows"].as_array().unwrap();
        let op204 = rows.iter().find(|r| r["operation_id"] == 204).unwrap();
        assert_eq!(op204["supersession_reason"], "epoch_changed");
        assert!(op204.get("_dispatched").is_none());
        assert!(op204.get("_model_execution").is_none());
        let op207 = rows.iter().find(|r| r["operation_id"] == 207).unwrap();
        assert_eq!(
            op207["supersession_reason"], "epoch_changed",
            "prior dispatch_sequence on retry->discarded op must preserve row supersession_reason: {op207}"
        );

        let du = &value["summary"]["discarded_usage"];
        assert_eq!(
            du["discarded_attempts"], 2,
            "only Op 202 (local rejected) + Op 203 (retry_model 2-slot loop) count: {du}"
        );
        assert_eq!(du["attempts_with_usage"], 1);
        assert_eq!(du["attempts_without_usage"], 1);
        assert_eq!(du["reported_calls"], 1);
        assert_eq!(
            du["executed_calls"], 3,
            "must include 1 reported native + 2 unreported AnswerLoop slots: {du}"
        );
        assert_eq!(du["input_tokens"], 300);
        assert_eq!(du["output_tokens"], 90);
        assert_eq!(du["coverage"], "partial");
    }

    #[test]
    fn wave2_r1_w2_06_bound_active_restriction_honors_decay_service_floor_and_retirement() {
        let (_dir, mut config) = super::fixture();
        config.capabilities.mine.mode = crate::config::Mode::Active;
        config.capabilities.mine.participation.mode =
            crate::config::ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .mine
            .participation
            .max_unresolved_operations = crate::config::CountLimit::Unbounded;
        let store = Store::open(&config).unwrap();
        let at = crate::store::now();
        let rev = config
            .lane_revision(crate::capability::LaneId::Mine)
            .unwrap();
        store.runtime_state(&config, false).unwrap();
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE control SET paused=0, generation=1 WHERE singleton=1",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE lane_control SET paused=0, control_revision=1 WHERE lane='mine'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO runtime_policy(singleton,policy) VALUES (1,?1)",
            [json!({"lane_revisions": {"mine": rev}}).to_string()],
        )
        .unwrap();
        db.execute(
            "UPDATE runtime_state SET lane_participation=?1 WHERE singleton=1",
            rusqlite::params![
                json!({
                    "challenge_provenance": {
                        "mine": {
                            "stamp": {
                                "account_generation": 1,
                                "lane_control_revision": 1,
                                "authority_epoch": 1,
                                "lane_config_revision": rev
                            },
                            "request_sequence": 1
                        }
                    }
                })
                .to_string(),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('mine',1,1,1,?1,?1,20,?1,0,'fp20','{}')",
            [at - 5],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 10],
        )
        .unwrap();
        // Op 301: 2-day-old historical missing mine job (epoch 10 < observed 20), consecutive_404=2,
        // short local backoff (+30s) -> 6h decay cadence must control!
        // Op 302: ordinary bound job (epoch 20) with reconciliation service schedule at +400s (> +30s local).
        let req10 = json!({"solver":{"epoch":10,"kind":"mine"}}).to_string();
        let req20 = json!({"solver":{"epoch":20,"kind":"mine"}}).to_string();
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,generation,revision,binding_revision,next_at,created_at,updated_at)
             VALUES (301,'mine','10:m-miss','unknown',?1,'job-301',1,?3,1,0,?4,?4),
                    (302,'mine','20:m-ord','queued',?2,'job-302',1,?3,1,0,?5,?5)",
            rusqlite::params![req10, req20, rev, at - 2 * 86_400, at - 60],
        )
        .unwrap();
        let prov_2d = json!({
            "reconciliation": {
                "binding_revision": 1,
                "bound_since": at - 2 * 86_400,
                "first_observed_at": at - 2 * 86_400,
                "consecutive_404": 2,
                "last_result_at": at - 30,
                "last_status": 404,
                "observer_authority_epoch": 1,
                "active_request_sequence": null
            }
        });
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES (301,?1)",
            [prov_2d.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('mine','job','301:1',301,1,0,4,0,?1,?1,404,?2,0,0),
                    ('mine','job','302:1',302,1,0,1,0,?1,?1,503,?2,0,0)",
            rusqlite::params![at - 30, at + 30],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule(kind,next_at) VALUES ('reconciliation:mine',?1),('reconciliation:fair:mine',?1)",
            [at + 400],
        )
        .unwrap();
        drop(db);
        drop(store);

        // 1. 2-day missing job reports historical_missing_binding (~6h cadence), not 30s local backoff.
        let ep10 = render(
            &config,
            EpochQuery {
                work_epoch: Some(10),
                ..EpochQuery::default()
            },
            None,
            "not_selected",
        )
        .unwrap();
        let row301 = &ep10["rows"][0];
        assert_eq!(
            row301["active_restriction_reason"], "historical_missing_binding",
            "{row301}"
        );
        assert!(
            row301["active_restriction_not_before"].as_i64().unwrap() >= at + 6 * 3600 - 60,
            "{row301}"
        );
        let insp301 = crate::runtime::recovery_inspect(&config, 301).unwrap();
        assert_eq!(
            insp301["active_restriction_reason"],
            "historical_missing_binding"
        );

        // 2. Ordinary bound job reports reconciliation_service (+400s > +30s local backoff).
        let ep20 = render(
            &config,
            EpochQuery {
                work_epoch: Some(20),
                ..EpochQuery::default()
            },
            None,
            "not_selected",
        )
        .unwrap();
        let row302 = &ep20["rows"][0];
        assert_eq!(
            row302["active_restriction_reason"], "reconciliation_service",
            "{row302}"
        );
        assert_eq!(row302["active_restriction_not_before"], at + 400);

        // 3. Age Op 301 past 14d retirement (physical retired=0 stays 0) -> no misleading retry deadline!
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let prov_15d = json!({
            "reconciliation": {
                "binding_revision": 1,
                "bound_since": at - 15 * 86_400,
                "first_observed_at": at - 15 * 86_400,
                "consecutive_404": 2,
                "last_result_at": at - 30,
                "last_status": 404,
                "observer_authority_epoch": 1,
                "active_request_sequence": null
            }
        });
        db.execute(
            "UPDATE operation_evidence SET policy=?1 WHERE operation_id=301",
            [prov_15d.to_string()],
        )
        .unwrap();
        drop(db);
        let ep10_retired = render(
            &config,
            EpochQuery {
                work_epoch: Some(10),
                ..EpochQuery::default()
            },
            None,
            "not_selected",
        )
        .unwrap();
        let row301_retired = &ep10_retired["rows"][0];
        assert!(
            row301_retired.get("active_restriction_reason").is_none(),
            "logically retired binding must not project a retry deadline: {row301_retired}"
        );
        let insp301_retired = crate::runtime::recovery_inspect(&config, 301).unwrap();
        assert!(
            insp301_retired.get("active_restriction_reason").is_none(),
            "inspect on logically retired binding must not project a retry deadline: {insp301_retired}"
        );
    }

    #[tokio::test]
    async fn wave4_epoch_recent_and_evidence_directed_close_refresh() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        let at = reports::now();
        let tx40 = "a".repeat(64);
        let tx41 = "b".repeat(64);
        let tx42 = "c".repeat(64);

        {
            let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            for (id, ep, tx) in [(901_i64, 40_u64, &tx40), (902, 41, &tx41), (903, 42, &tx42)] {
                db.execute(
                    "INSERT INTO operations(id,kind,work_key,state,txid,request,payload,generation,revision,created_at,updated_at)
                     VALUES (?1,'answer',?2,'confirmed',?3,?4,'{\"answer\":\"Answer text.\"}',0,'rev',?5,?5)",
                    rusqlite::params![
                        id,
                        format!("{ep}:wk"),
                        tx,
                        json!({"solver": {"kind": "answer", "epoch": ep}}).to_string(),
                        at - 100 + id,
                    ],
                )
                .unwrap();
            }
        }
        drop(store);

        // 1. view_recent returns distinct work epochs descending, capped at requested count.
        let recent = view_recent(&config, 2, 100, false).unwrap();
        assert_eq!(recent["recent"], true);
        assert_eq!(recent["requested_epochs"], 2);
        assert_eq!(recent["returned_epochs"], 2);
        let epochs = recent["epochs"].as_array().unwrap();
        assert_eq!(epochs[0]["work_epoch"], 42);
        assert_eq!(epochs[1]["work_epoch"], 41);
        assert_eq!(epochs[0]["summary"]["answer_rows"], 1);
        assert_eq!(epochs[0]["summary"]["dispatched_answer_rows"], 1);

        // 2. Evidence-directed close refresh (close_epoch: None) for work_epoch=42:
        //    - probes 43, 44, 45, 46 (4 bounded probes to guarantee unambiguous matching)
        //    - probe 44 has exact canonical tx42 match (43/45/46 have none)
        //    - follow-up fetches ONLY close-report(44) + expiry-schedule(44) (reuses prefetched settled(44) -> 6 HTTP calls!)
        let settled_empty = |ep: u64| {
            serde_json::to_vec(&json!({
                "epoch": ep,
                "count": 0,
                "rows": []
            }))
            .unwrap()
        };
        let settled_44 = serde_json::to_vec(&json!({
            "epoch": 44,
            "count": 1,
            "rows": [{"answer": tx42.to_uppercase(), "from": config.network.address, "outcome": "passed", "jury": []}]
        }))
        .unwrap();
        let close_44 = serde_json::to_vec(&json!({
            "close_epoch": 44, "close_ts": at, "settled_count": 1
        }))
        .unwrap();
        let expiry_44 = serde_json::to_vec(&json!({
            "as_of_close": 44, "pending_ttl_epochs": 16, "total_pending": 0, "schedule": []
        }))
        .unwrap();
        let (source, task) = reports::fixture_server(vec![
            (200, String::new(), settled_empty(43)),
            (200, String::new(), settled_44),
            (200, String::new(), settled_empty(45)),
            (200, String::new(), settled_empty(46)),
            (200, String::new(), close_44),
            (200, String::new(), expiry_44),
        ])
        .await;
        let matched = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            source,
        )
        .await
        .unwrap();
        let seen = task.await.unwrap();
        assert_eq!(
            seen.len(),
            6,
            "must probe 43..=46 then reuse prefetched settled(44) and fetch only close-report + expiry-schedule: {seen:?}"
        );
        assert_eq!(matched["refresh_ok"], true);
        assert_eq!(matched["close_epoch"], 44);
        assert_eq!(matched["close_discovery"]["status"], "matched");
        assert_eq!(
            matched["close_discovery"]["matched_close_epochs"],
            json!([44])
        );
        assert_eq!(
            matched["close_discovery"]["probed_close_epochs"],
            json!([43, 44, 45, 46])
        );
        assert_eq!(matched["summary"]["passed"], 1);
        assert_eq!(matched["rows"][0]["settlement"]["status"], "passed");

        // 3. Unmatched discovery across all 4 bounded probes (work_epoch=41 -> probes 42..=45, none match tx41).
        let unmatched_replies = (42..=45)
            .map(|ep| (200, String::new(), settled_empty(ep)))
            .collect();
        let (source_unm, task_unm) = reports::fixture_server(unmatched_replies).await;
        let unmatched = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(41),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            source_unm,
        )
        .await
        .unwrap();
        let seen_unm = task_unm.await.unwrap();
        assert_eq!(seen_unm.len(), 4);
        assert_eq!(unmatched["refresh_ok"], true);
        assert!(unmatched["close_epoch"].is_null());
        assert_eq!(unmatched["close_discovery"]["status"], "unmatched");
        assert_eq!(
            unmatched["close_discovery"]["probed_close_epochs"],
            json!([42, 43, 44, 45])
        );
        assert_eq!(
            unmatched["close_discovery"]["matched_close_epochs"],
            json!([])
        );

        // 4. Ambiguous discovery: add a second tx in work_epoch=40 so probe 41 matches tx40 and
        //    probe 42 matches tx40b -> must report ambiguous and NOT bind close_epoch!
        let tx40b = "d".repeat(64);
        {
            let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            db.execute(
                "INSERT INTO operations(id,kind,work_key,state,txid,request,payload,generation,revision,created_at,updated_at)
                 VALUES (904,'answer','40:wk2','confirmed',?1,'{\"solver\":{\"kind\":\"answer\",\"epoch\":40}}','{\"answer\":\"Second.\"}',0,'rev',?2,?2)",
                rusqlite::params![&tx40b, at],
            )
            .unwrap();
        }
        let amb_replies = vec![
            (
                200,
                String::new(),
                serde_json::to_vec(&json!({
                    "epoch": 41, "count": 1, "rows": [{"answer": tx40, "from": config.network.address, "outcome": "passed", "jury": []}]
                }))
                .unwrap(),
            ),
            (
                200,
                String::new(),
                serde_json::to_vec(&json!({
                    "epoch": 42, "count": 1, "rows": [{"answer": tx40b, "from": config.network.address, "outcome": "passed", "jury": []}]
                }))
                .unwrap(),
            ),
            (200, String::new(), settled_empty(43)),
            (200, String::new(), settled_empty(44)),
        ];
        let (source_amb, task_amb) = reports::fixture_server(amb_replies).await;
        let ambiguous = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(40),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            source_amb,
        )
        .await
        .unwrap();
        let seen_amb = task_amb.await.unwrap();
        assert_eq!(seen_amb.len(), 4);
        assert_eq!(ambiguous["refresh_ok"], false);
        assert!(ambiguous["close_epoch"].is_null());
        assert_eq!(ambiguous["close_discovery"]["status"], "ambiguous");
        assert_eq!(
            ambiguous["close_discovery"]["matched_close_epochs"],
            json!([41, 42])
        );
    }

    #[tokio::test]
    async fn wave4_r1_w4_01_02_03_discovery_retry_floor_incomplete_and_interest_priority() {
        let (_dir, config) = super::fixture();
        let store = Store::open(&config).unwrap();
        let at = reports::now();
        let tx42 = "c".repeat(64);
        {
            let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            db.execute(
                "INSERT INTO operations(id,kind,work_key,state,txid,request,payload,generation,revision,created_at,updated_at)
                 VALUES (1,'answer','42:wk','confirmed',?1,'{\"solver\":{\"kind\":\"answer\",\"epoch\":42}}','{\"answer\":\"Target.\"}',0,'rev',?2,?2)",
                rusqlite::params![&tx42, at - 5000],
            )
            .unwrap();
        }
        drop(store);

        let empty =
            |ep: u64| serde_json::to_vec(&json!({"epoch": ep, "count": 0, "rows": []})).unwrap();

        // W4-01: 429 Retry-After on cand 43 persists settled retry floor in cache(43),
        // and an immediate explicit refresh of 43 does NOT request settled(43) again!
        let (src1, task1) = reports::fixture_server(vec![
            (429, "Retry-After: 120\r\n".into(), Vec::new()),
            (200, String::new(), empty(44)),
            (200, String::new(), empty(45)),
            (200, String::new(), empty(46)),
        ])
        .await;
        let out1 = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            src1,
        )
        .await
        .unwrap();
        assert_eq!(task1.await.unwrap().len(), 4);
        assert_eq!(out1["refresh_ok"], false);
        assert_eq!(out1["close_discovery"]["status"], "unavailable");
        let cache43 = read_cache(&config, 43)
            .unwrap()
            .expect("cache(43) must persist retry floor from discovery probe");
        let floor43 = cache43.components["settled"]
            .last_attempt
            .as_ref()
            .and_then(|a| a.retry_not_before)
            .expect("settled retry floor persisted");
        assert!(floor43 >= reports::now() + 100);

        // Immediate explicit refresh for close_epoch=43 must skip settled (only 2 HTTP calls: close-report + expiry-schedule).
        let close43 =
            serde_json::to_vec(&json!({"close_epoch": 43, "close_ts": at, "settled_count": 0}))
                .unwrap();
        let exp43 = serde_json::to_vec(&json!({"as_of_close": 43, "pending_ttl_epochs": 16, "total_pending": 0, "schedule": []})).unwrap();
        let (src1b, task1b) = reports::fixture_server(vec![
            (200, String::new(), close43),
            (200, String::new(), exp43),
        ])
        .await;
        let out1b = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: Some(43),
                ..EpochQuery::default()
            },
            false,
            src1b,
        )
        .await
        .unwrap();
        let seen1b = task1b.await.unwrap();
        assert_eq!(
            seen1b.len(),
            2,
            "must honor persisted settled retry floor: {seen1b:?}"
        );
        assert_eq!(out1b["refresh_ok"], false);
        assert_eq!(out1b["errors"][0]["reason"], "retry_after");

        // Clear cache(43) for W4-02 checks.
        let _ = fs::remove_file(path(&config, 43));

        // W4-02a: HTTP 500 on cand 43 alongside positive match at 44 must NOT claim unambiguous match!
        let settled_44 = serde_json::to_vec(&json!({
            "epoch": 44,
            "count": 1,
            "rows": [{"answer": tx42, "from": config.network.address, "outcome": "passed", "jury": []}]
        }))
        .unwrap();
        let (src2a, task2a) = reports::fixture_server(vec![
            (500, String::new(), Vec::new()),
            (200, String::new(), settled_44.clone()),
            (200, String::new(), empty(45)),
            (200, String::new(), empty(46)),
        ])
        .await;
        let out2a = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            src2a,
        )
        .await
        .unwrap();
        assert_eq!(task2a.await.unwrap().len(), 4);
        assert_eq!(out2a["refresh_ok"], false);
        assert!(out2a["close_epoch"].is_null());
        assert_eq!(out2a["close_discovery"]["status"], "unavailable");
        assert_eq!(
            out2a["close_discovery"]["matched_close_epochs"],
            json!([44])
        );

        // W4-02b: Duplicate canonical tx rows at 43 (validation_complete=false) + empty 44..=46
        // must NOT produce a successful unmatched result!
        let dup_tx = "e".repeat(64);
        let dup_43 = serde_json::to_vec(&json!({
            "epoch": 43,
            "count": 2,
            "rows": [
                {"answer": dup_tx, "from": config.network.address, "outcome": "passed", "jury": []},
                {"answer": dup_tx, "from": config.network.address, "outcome": "passed", "jury": []}
            ]
        }))
        .unwrap();
        let (src2b, task2b) = reports::fixture_server(vec![
            (200, String::new(), dup_43),
            (200, String::new(), empty(44)),
            (200, String::new(), empty(45)),
            (200, String::new(), empty(46)),
        ])
        .await;
        let out2b = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            src2b,
        )
        .await
        .unwrap();
        assert_eq!(task2b.await.unwrap().len(), 4);
        assert_eq!(out2b["refresh_ok"], false);
        assert_eq!(out2b["close_discovery"]["status"], "unavailable");

        // W4-03: 4,096 newer transaction-bearing operations MUST NOT evict selected work_epoch=42's tx42!
        {
            let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            db.execute_batch("BEGIN").unwrap();
            let mut ins = db
                .prepare(
                    "INSERT INTO operations(id,kind,work_key,state,txid,request,payload,generation,revision,created_at,updated_at)
                     VALUES (?1,'answer',?2,'confirmed',?3,'{\"solver\":{\"kind\":\"answer\",\"epoch\":900}}','{\"answer\":\"Newer.\"}',0,'rev',?4,?4)",
                )
                .unwrap();
            for idx in 2_i64..=4098_i64 {
                let tx = format!("{idx:064x}");
                ins.execute(rusqlite::params![idx, format!("900:k{idx}"), tx, at - 10])
                    .unwrap();
            }
            drop(ins);
            db.execute_batch("COMMIT").unwrap();
        }
        let close44 =
            serde_json::to_vec(&json!({"close_epoch": 44, "close_ts": at, "settled_count": 1}))
                .unwrap();
        let exp44 = serde_json::to_vec(&json!({"as_of_close": 44, "pending_ttl_epochs": 16, "total_pending": 0, "schedule": []})).unwrap();
        let (src3, task3) = reports::fixture_server(vec![
            (200, String::new(), empty(43)),
            (200, String::new(), settled_44),
            (200, String::new(), empty(45)),
            (200, String::new(), empty(46)),
            (200, String::new(), close44),
            (200, String::new(), exp44),
        ])
        .await;
        let out3 = refresh_with_source(
            &config,
            EpochQuery {
                work_epoch: Some(42),
                close_epoch: None,
                ..EpochQuery::default()
            },
            false,
            src3,
        )
        .await
        .unwrap();
        assert_eq!(task3.await.unwrap().len(), 6);
        assert_eq!(out3["refresh_ok"], true);
        assert_eq!(out3["close_epoch"], 44);
        assert_eq!(out3["close_discovery"]["status"], "matched");
        assert_eq!(out3["summary"]["passed"], 1);
    }

    #[cfg(unix)]
    #[test]
    fn open_private_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("cache.json");
        crate::os::files::mkfifo(&fifo, 0o600).unwrap();
        let err = open_private(&fifo, false).unwrap_err();
        assert!(
            err.to_string().contains("unsafe_report_cache"),
            "expected unsafe_report_cache refusal without blocking on FIFO, got: {err}"
        );
    }

    #[tokio::test]
    async fn non_identity_report_encoding_persists_n_minus_1_compatible_cache() {
        let (_dir, config) = super::fixture();
        let mut replies = super::compact_replies();
        replies[0] = (503, "Retry-After: 120\r\n".into(), Vec::new());
        replies[1].1 = "Content-Encoding: gzip\r\n".into();
        let (source, task) = reports::fixture_server(replies).await;
        let out = refresh_with_source(&config, super::query(), false, source)
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(out["refresh_ok"], false);
        let cache = read_cache(&config, 9)
            .unwrap()
            .expect("cache must remain readable after gzip rejection");
        assert!(
            cache.components["settled"]
                .last_attempt
                .as_ref()
                .and_then(|a| a.retry_not_before)
                .is_some(),
            "unrelated settled Retry-After floor must be retained"
        );
        assert_eq!(
            cache.components["close-report"]
                .last_attempt
                .as_ref()
                .and_then(|a| a.reason.as_deref()),
            Some("body_read"),
            "persisted cache reason must stay within v0.7.1 closed FailureReason enum"
        );
    }
}
