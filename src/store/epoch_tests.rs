use super::*;
fn fixture() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    let store = Store::open(&config).unwrap();
    (dir, store)
}
fn seed(
    store: &Store,
    id: i64,
    work_key: &str,
    epoch: Value,
    kind: &str,
    tx: Option<&str>,
    answer: Option<&str>,
) {
    let request = json!({"solver":{"epoch":epoch,"kind":kind,"history":["captured prior"],"author_history":null}});
    store.db.execute("INSERT INTO operations(id,kind,work_key,state,request,payload,txid,generation,revision,created_at,updated_at)
            VALUES (?1,?2,?3,'unknown',?4,?5,?6,0,'test',999,999)",
            params![id,kind,work_key,request.to_string(),answer.map(|a|json!({"answer":a}).to_string()),tx]).unwrap();
}
#[test]
fn actual_captured_epoch_not_work_key_or_creation_time_controls_selection() {
    let (_dir, store) = fixture();
    seed(
        &store,
        1,
        "9:looks-like-epoch",
        json!(4),
        "answer",
        None,
        None,
    );
    seed(
        &store,
        2,
        "4:looks-like-epoch",
        json!(9),
        "answer",
        None,
        None,
    );
    let page = store.epoch_page(4, true, &[], None, 50, false).unwrap();
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page["rows"][0]["operation_id"], 1);
    assert_eq!(page["rows"][0]["work_epoch"], 4);
    assert_eq!(page["rows"][0]["settlement"]["status"], "unknown");
    assert_eq!(page["rows"][0]["checkpoint_coverage"], "not_recorded");
}
#[test]
fn close_selector_can_include_matched_older_work_but_both_selectors_filter_it() {
    let (_dir, store) = fixture();
    let tx = "a".repeat(64);
    seed(&store, 1, "historical", json!(4), "answer", Some(&tx), None);
    seed(&store, 2, "selected", json!(9), "answer", None, None);
    let close = store
        .epoch_page(9, false, std::slice::from_ref(&tx), None, 50, false)
        .unwrap();
    assert_eq!(close["rows"].as_array().unwrap().len(), 2);
    let both = store.epoch_page(9, true, &[tx], None, 50, false).unwrap();
    assert_eq!(both["rows"].as_array().unwrap().len(), 1);
    assert_eq!(both["rows"][0]["operation_id"], 2);
}
#[test]
fn cursor_is_descending_base_id_and_private_context_is_explicit() {
    let (_dir, store) = fixture();
    for id in 1..=3 {
        seed(
            &store,
            id,
            "private-work-key",
            json!(4),
            "answer",
            None,
            Some("private answer"),
        );
    }
    let public = store.epoch_page(4, true, &[], None, 2, false).unwrap();
    assert_eq!(public["next_before"], 2);
    assert_eq!(public["rows"][0]["operation_id"], 3);
    let encoded = public.to_string();
    assert!(!encoded.contains("private answer"));
    assert!(!encoded.contains("captured prior"));
    assert!(!encoded.contains("private-work-key"));
    let private = store.epoch_page(4, true, &[], Some(2), 2, true).unwrap();
    assert_eq!(private["rows"][0]["operation_id"], 1);
    assert_eq!(
        private["rows"][0]["private"]["mechanism_history"]["answer"],
        "private answer"
    );
    assert_eq!(
        private["rows"][0]["private"]["mechanism_history"]["history"][0],
        "captured prior"
    );
    assert_eq!(
        private["rows"][0]["private"]["coverage"],
        "captured_context_not_exhaustive"
    );
    assert_eq!(private["next_before"], Value::Null);
}
#[test]
fn private_page_cap_keeps_rows_and_marks_material_unavailable() {
    let (_dir, store) = fixture();
    seed(
        &store,
        1,
        "key",
        json!(4),
        "answer",
        None,
        Some(&"x".repeat(800 * 1024)),
    );
    let page = store.epoch_page(4, true, &[], None, 50, true).unwrap();
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page["truncated"], true);
    assert_eq!(page["next_before"], Value::Null);
    assert_eq!(page["rows"][0]["private"]["reason"], "page_byte_limit");
    assert!(serde_json::to_vec(&page).unwrap().len() < 1024 * 1024);
}
#[test]
fn mining_zero_requires_classified_completion_not_legacy_absence() {
    let (_dir, store) = fixture();
    seed(&store, 1, "mine", json!(4), "mine", None, None);
    seed(&store, 2, "mine-legacy", json!(4), "mine", None, None);
    let evidence = json!({"stage":"bound_job","route":"mine","status":200,"reason":"completed","mining":{"ok":true,"attested":0}});
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,evidence) VALUES (1,?1)",
            [evidence.to_string()],
        )
        .unwrap();
    let page = store.epoch_page(4, true, &[], None, 50, false).unwrap();
    assert_eq!(page["rows"][0]["mining"]["status"], "not_recorded");
    assert!(page["rows"][0]["mining"]["attested"].is_null());
    assert_eq!(page["rows"][1]["mining"]["status"], "recorded");
    assert_eq!(page["rows"][1]["mining"]["attested"], 0);
    let mut bad = evidence;
    bad["stage"] = json!("receipt");
    store
        .db
        .execute(
            "UPDATE operation_evidence SET evidence=?1 WHERE operation_id=1",
            [bad.to_string()],
        )
        .unwrap();
    assert_eq!(
        store.epoch_page(4, true, &[], None, 50, false).unwrap()["rows"][1]["mining"]["status"],
        "not_recorded"
    );
}

#[test]
fn latest_work_epoch_selects_highest_numeric_epoch_not_last_inserted_row() {
    let (_dir, store) = fixture();
    assert_eq!(store.latest_work_epoch().unwrap(), None);
    // Insert epoch 15 first, then an older epoch 11 row later.
    seed(&store, 1, "answer:15", json!(15), "answer", None, None);
    seed(&store, 2, "answer:11", json!(11), "answer", None, None);
    assert_eq!(store.latest_work_epoch().unwrap(), Some(15));
}

#[test]
fn epoch_page_projects_sanitized_answerloop_summary_and_validation_rejections() {
    let (_dir, store) = fixture();
    seed(
        &store,
        7,
        "12:hash",
        json!(12),
        "answer",
        None,
        Some("PRIVATE_ANSWER_CANARY"),
    );
    store.db.execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES (7,'db1','12:hash',12,'rev','pdig','rdig','{\"max_calls_per_run\":11}',2000,'completed_winner','plan_completed',1000,1900)",
            [],
        ).unwrap();
    store.db.execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,7,0,'pitch',0,'{}','inv0',1010,1110,'completed','invalid','candidate_invalid','answer_duplicate_history',1010,1110),
                    (2,7,1,'pitch',0,'{}','inv1',1115,1215,'completed','captured','candidate_valid','captured',1115,1215),
                    (3,7,2,'sharpen',1,'{}','inv2',1220,1320,'completed','captured','candidate_valid','captured',1220,1320),
                    (4,7,3,'select',1,'{}','inv3',1325,1370,'completed','captured','promote_challenger','stronger_mechanism',1325,1370),
                    (5,7,4,'sharpen',2,'{}','inv4',NULL,1375,'not_started','invalid','candidate_invalid','SECRET_REASON_CANARY',1371,1375),
                    (6,7,5,'select',2,'{}','inv5',1376,1380,'completed','invalid','keep_incumbent','artifact_select_invalid',1376,1380)",
            [],
        ).unwrap();

    let page = store.epoch_page(12, true, &[], None, 50, false).unwrap();
    let row = &page["rows"][0];
    let al = &row["answerloop"];
    assert_eq!(al["slots_executed"], 5);
    assert_eq!(al["slots_recorded"], 6);
    assert_eq!(al["max_calls_per_run"], 11);
    assert_eq!(al["stages"]["pitch"], 2);
    assert_eq!(al["stages"]["sharpen"], 1);
    assert_eq!(al["stages"]["select"], 2);
    assert_eq!(al["stop_reason"], "plan_completed");
    assert_eq!(al["duration_seconds"], 370);
    assert_eq!(al["validation_rejections"]["answer_duplicate_history"], 1);
    assert_eq!(al["validation_rejections"]["artifact_select_invalid"], 1);
    assert_eq!(al["validation_rejections"]["unknown_reason"], 1);
    assert_eq!(al["deadline_headroom_seconds"], 620);
    assert_eq!(al["slots"].as_array().unwrap().len(), 6);
    assert_eq!(al["slots"][0]["duration_seconds"], 100);
    assert_eq!(al["slots"][4]["duration_seconds"], Value::Null);
    assert!(!page.to_string().contains("PRIVATE_ANSWER_CANARY"));
    assert!(!page.to_string().contains("SECRET_REASON_CANARY"));
}

#[test]
fn epoch_page_answerloop_projects_null_honest_stage_routes_headroom_and_local_select_grade() {
    let (_dir, store) = fixture();
    seed(
        &store,
        9,
        "20:hash",
        json!(20),
        "answer",
        None,
        Some("PRIVATE_DRAFT_CANARY"),
    );
    let req_pitch = json!({
        "harness": "omp",
        "provider": "openrouter",
        "model": "qwen/qwen3-max",
        "reasoning_effort": "high",
        "native_route": "/home/secret/private-path",
        "hermes_api_url": "https://secret.internal.example"
    })
    .to_string();
    let obs_pitch_omp = json!({
        "provider": "openrouter",
        "model": null,
        "winner_provider": "alibaba",
        "winner_model": "qwen/qwen3-max-2026",
        "run_id": "PRIVATE_RUN_ID_CANARY"
    })
    .to_string();
    let req_select = json!({
        "harness": "hermes",
        "provider": "zai",
        "model": "glm-5",
        "reasoning_effort": "medium"
    })
    .to_string();
    let obs_select = json!({
        "provider": "zai",
        "model": "glm-5",
        "reasoning_effort": "medium"
    })
    .to_string();
    let verdict = crate::answerloop::encode_select_evidence(
        "inv-s3",
        crate::answerloop::SelectVerdict {
            choice: crate::answerloop::SelectChoice::B,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
            reason_code: crate::answerloop::SelectReasonCode::StrongerMechanism,
        },
        "PRIVATE_SELECT_RATIONALE_CANARY",
    );
    store.db.execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES (9,'db1','20:hash',20,'rev','pdig','rdig','{\"max_calls_per_run\":5}',1500,'completed_winner','plan_completed',1000,1455)",
            [],
        ).unwrap();
    store.db.execute(
            "INSERT INTO answerloop_material(id,operation_id,role,content_digest,content_text,byte_len,created_at,expires_at)
             VALUES (100,9,'select_rationale','dig',?1,?2,1450,9999999999)",
            params![verdict, verdict.len() as i64],
        ).unwrap();
    store.db.execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (10,9,0,'pitch',0,?1,?2,'inv-p1',1010,1100,'completed','captured','candidate_valid','captured',1010,1100),
                    (11,9,1,'sharpen',1,?1,?2,'inv-sh1',1110,1300,'completed','captured','candidate_valid','captured',1110,1300)",
            params![req_pitch, obs_pitch_omp],
        ).unwrap();
    store.db.execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,incumbent_slot_id,challenger_slot_id,presentation_order,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,output_material_id,created_at,updated_at)
             VALUES (12,9,2,'select',1,10,11,'incumbent_first',?1,?2,'inv-s3',1310,1455,'completed','captured','promote_challenger','stronger_mechanism',100,1310,1455)",
            params![req_select, obs_select],
        ).unwrap();
    store
            .db
            .execute(
                "UPDATE answerloop_run SET incumbent_slot_id=11, winner_slot_id=11 WHERE operation_id=9",
                [],
            )
            .unwrap();

    let page = store.epoch_page(20, true, &[], None, 50, false).unwrap();
    let al = &page["rows"][0]["answerloop"];
    assert_eq!(al["stage_routes"]["pitch"]["requested"]["harness"], "omp");
    assert_eq!(
        al["stage_routes"]["pitch"]["requested"]["model"],
        "qwen/qwen3-max"
    );
    // OMP null-honesty: observed.model stays null while winner_model is projected.
    assert_eq!(
        al["stage_routes"]["pitch"]["observed"]["model"],
        Value::Null
    );
    assert_eq!(
        al["stage_routes"]["pitch"]["observed"]["winner_model"],
        "qwen/qwen3-max-2026"
    );
    assert_eq!(al["stage_routes"]["select"]["observed"]["model"], "glm-5");
    assert_eq!(al["deadline_headroom_seconds"], 45);
    assert_eq!(al["winner_local_select_grade"], 3);

    let encoded = page.to_string();
    assert!(!encoded.contains("PRIVATE_DRAFT_CANARY"));
    assert!(!encoded.contains("PRIVATE_SELECT_RATIONALE_CANARY"));
    assert!(!encoded.contains("PRIVATE_RUN_ID_CANARY"));
    assert!(!encoded.contains("/home/secret/private-path"));
    assert!(!encoded.contains("secret.internal.example"));

    // End-to-end R1-01 regression: harness envelope carrying a local filesystem path
    // in `winner_model` must be dropped by public `epoch_page(private=false)` while
    // valid `vendor/model:tag` identifiers remain visible.
    let path_reported = crate::solver::contract::NativeReportedEvidence {
        provider: Some(crate::solver::contract::Reported {
            value: "openrouter".into(),
            source: crate::solver::contract::EvidenceSource::NativeEnvelope,
        }),
        winner_model: Some(crate::solver::contract::Reported {
            value: "/home/fixture/model.gguf".into(),
            source: crate::solver::contract::EvidenceSource::NativeEnvelope,
        }),
        ..Default::default()
    };
    let path_obs = crate::solver::contract::observed_route_value(&path_reported, None)
        .expect("observed route value")
        .to_string();
    let tag_reported = crate::solver::contract::NativeReportedEvidence {
        provider: Some(crate::solver::contract::Reported {
            value: "openrouter".into(),
            source: crate::solver::contract::EvidenceSource::NativeEnvelope,
        }),
        winner_model: Some(crate::solver::contract::Reported {
            value: "qwen/qwen3-max:nitro".into(),
            source: crate::solver::contract::EvidenceSource::NativeEnvelope,
        }),
        ..Default::default()
    };
    let tag_obs = crate::solver::contract::observed_route_value(&tag_reported, None)
        .expect("observed route value")
        .to_string();
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET observed_route_json=?1 WHERE id=10",
            [path_obs],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET observed_route_json=?1 WHERE id=11",
            [tag_obs],
        )
        .unwrap();
    let page2 = store.epoch_page(20, true, &[], None, 50, false).unwrap();
    assert!(!page2.to_string().contains("/home/fixture"));
    assert_eq!(
        page2["rows"][0]["answerloop"]["stage_routes"]["pitch"]["observed"]["winner_model"],
        Value::Null
    );
    assert_eq!(
        page2["rows"][0]["answerloop"]["stage_routes"]["sharpen"]["observed"]["winner_model"],
        "qwen/qwen3-max:nitro"
    );
}

#[test]
fn uncertainty_triage_groups_current_historical_bound_unbound_and_acknowledged() {
    let (_dir, mut store) = fixture();
    let cfg = Config::default();
    store.db.execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,5000,5000,161,5000,0,'fp','{}')",
            [],
        ).unwrap();
    // Current bound (queued with job_id)
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,created_at,updated_at,generation,revision)
             VALUES (1,'answer','161:a','queued','job-1','{\"solver\":{\"epoch\":161}}',4990,4995,1,'r')",
            [],
        ).unwrap();
    // Current unbound unknown
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (2,'mine','161:m','unknown','{\"solver\":{\"epoch\":161}}',4980,4980,1,'r')",
            [],
        ).unwrap();
    // Historical bound unknown (Answer epoch 155 < latest 161)
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,txid,request,created_at,updated_at,generation,revision)
             VALUES (3,'answer','155:a','unknown','0x1111111111111111111111111111111111111111111111111111111111111111','{\"solver\":{\"epoch\":155}}',1000,1000,1,'r')",
            [],
        ).unwrap();
    // Unassessed Judge unknown without inventory proof must stay current_unbound (never guess E+2)
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (8,'judge','155:j','unknown','{\"solver\":{\"epoch\":155}}',1000,1000,1,'r')",
            [],
        ).unwrap();
    // Historical unbound unacknowledged
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (4,'mine','155:m','unknown','{\"solver\":{\"epoch\":155}}',1000,1000,1,'r')",
            [],
        ).unwrap();
    // Historical unbound acknowledged
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (5,'mine','154:m','unknown','{\"solver\":{\"epoch\":154}}',900,900,1,'r')",
            [],
        ).unwrap();
    store.acknowledge_uncertain_operation(5).unwrap();
    // Open-window confirmed awaiting checkpoint
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,txid,request,created_at,updated_at,generation,revision)
             VALUES (6,'answer','160:c','confirmed','0x2222222222222222222222222222222222222222222222222222222222222222','{\"solver\":{\"epoch\":160}}',4900,4950,1,'r')",
            [],
        ).unwrap();
    // Superseded model unknown
    store.db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (7,'answer','159:s','superseded_model_unknown','{\"solver\":{\"epoch\":159}}',4800,4800,1,'r')",
            [],
        ).unwrap();

    let triage = store.uncertainty_triage(&cfg).unwrap();
    assert_eq!(triage["total_unresolved"], 8);
    assert_eq!(triage["replay_authorized"], false);
    assert_eq!(triage["buckets"]["current_bound"]["count"], 1);
    assert_eq!(triage["buckets"]["current_bound"]["reconcilable"], true);
    assert_eq!(triage["buckets"]["current_unbound"]["count"], 2);
    assert_eq!(triage["buckets"]["current_unbound"]["reconcilable"], false);
    assert_eq!(triage["buckets"]["awaiting_checkpoint"]["count"], 1);
    assert_eq!(triage["buckets"]["superseded_model_unknown"]["count"], 1);
    assert_eq!(triage["buckets"]["historical_bound"]["count"], 1);
    assert_eq!(
        triage["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    assert_eq!(
        triage["buckets"]["historical_unbound_acknowledged"]["count"],
        1
    );
}

#[test]
fn status_triage_and_routing_busy_share_applied_policy_for_unbound_answer() {
    let (_dir, store) = fixture();
    let mut strict_cfg = Config::default();
    strict_cfg.network.chain = "base-sepolia".to_owned();
    strict_cfg.network.address = format!("poa1{}", "1".repeat(32));
    strict_cfg.network.base_url = "https://api.example.invalid".to_owned();
    strict_cfg.capabilities.answer.mode = Mode::Active;
    strict_cfg.capabilities.answer.participation.mode = ParticipationMode::Strict;
    strict_cfg
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = false;

    let mut permissive_cfg = strict_cfg.clone();
    permissive_cfg.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    permissive_cfg
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    permissive_cfg
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(5);

    // Ensure control identity matches strict_cfg / permissive_cfg and admission is unpaused.
    let identity = json!({
        "chain": strict_cfg.network.chain,
        "address": strict_cfg.network.address,
        "base_url": strict_cfg.network.base_url,
    });
    store
        .db
        .execute(
            "UPDATE control SET identity=?1, paused=0 WHERE singleton=1",
            [identity.to_string()],
        )
        .unwrap();
    store
            .db
            .execute(
                "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('answer',1,1,1,5000,5000,161,5000,0,'fp','{}')",
                [],
            )
            .unwrap();
    // Older unbound Answer unknown (epoch 155 < latest 161).
    store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
                 VALUES (10,'answer','155:a','unknown','{\"solver\":{\"epoch\":155}}',1000,1000,1,'r')",
                [],
            )
            .unwrap();

    let status_hist = |cfg: &Config| -> bool {
        let st = store.status(cfg).unwrap();
        st["pending_work"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["operation_id"] == 10)
            .unwrap()["historical_unbound_unknown"]
            .as_bool()
            .unwrap()
    };

    // 1. No applied runtime_policy captured yet + strict on-disk config:
    //    status, uncertainty_triage, AND routing_busy MUST all fail closed (not historical).
    assert!(!status_hist(&strict_cfg));
    let triage_none = store.uncertainty_triage(&strict_cfg).unwrap();
    assert_eq!(triage_none["buckets"]["current_unbound"]["count"], 1);
    assert_eq!(
        triage_none["buckets"]["historical_unbound_unacknowledged"]["count"],
        0
    );
    assert!(store.routing_busy(&strict_cfg).unwrap());

    // 2. Permissive runtime_policy captured + strict unapplied on-disk config:
    //    all three must use the captured applied policy and keep the Answer retry-eligible!
    store.runtime_state(&permissive_cfg, false).unwrap();
    assert!(!status_hist(&strict_cfg));
    let triage_perm = store.uncertainty_triage(&strict_cfg).unwrap();
    assert_eq!(triage_perm["buckets"]["current_unbound"]["count"], 1);
    assert_eq!(
        triage_perm["buckets"]["historical_unbound_unacknowledged"]["count"],
        0
    );
    assert!(store.routing_busy(&strict_cfg).unwrap());

    // 3. Strict runtime_policy actually applied:
    //    all three agree that the older unbound Answer is historical and non-blocking.
    store.runtime_state(&strict_cfg, false).unwrap();
    assert!(status_hist(&strict_cfg));
    let triage_strict = store.uncertainty_triage(&strict_cfg).unwrap();
    assert_eq!(triage_strict["buckets"]["current_unbound"]["count"], 0);
    assert_eq!(
        triage_strict["buckets"]["historical_unbound_unacknowledged"]["count"],
        1
    );
    assert!(!store.routing_busy(&strict_cfg).unwrap());
}

#[test]
fn epoch_page_aggregates_answerloop_and_judge_usage_without_fabricating_missing_calls() {
    let (_dir, store) = fixture();
    seed(
        &store,
        100,
        "10:ans",
        json!(10),
        "answer",
        None,
        Some("valid"),
    );
    seed(&store, 101, "10:jdg", json!(10), "judge", None, None);

    store
            .db
            .execute(
                "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
                 VALUES (100,'db1','10:ans',10,'rev','pdig','rdig','{\"max_calls_per_run\":3}',2000,'completed_winner','plan_completed',1000,1100)",
                [],
            )
            .unwrap();
    // Slot 0 reports usage; slot 1 executed without reporting usage -> reported_calls = 1/2.
    store
            .db
            .execute(
                "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,created_at,updated_at)
                 VALUES (1,100,0,'pitch',0,'{}',?1,'inv-1',1000,1030,'completed','captured',1000,1030),
                        (2,100,1,'sharpen',1,'{}',?2,'inv-2',1035,1070,'completed','captured',1035,1070)",
                params![
                    json!({"provider":"opencode-go","model":"deepseek-v4.1-flash","usage":{"scope":"call","input_tokens":1200,"output_tokens":300,"cache_read_tokens":400}}).to_string(),
                    json!({"provider":"opencode-go","model":"deepseek-v4.1-flash"}).to_string(),
                ],
            )
            .unwrap();
    // Judge row reports usage via operation_evidence.model_attempt.
    store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,model_attempt) VALUES (101,?1)",
                [json!({"completion":{"reported":{"usage":{"scope":"call","input_tokens":800,"output_tokens":120}}}}).to_string()],
            )
            .unwrap();

    let page = store.epoch_page(10, true, &[], None, 10, false).unwrap();
    let rows = page["rows"].as_array().unwrap();
    let ans = rows.iter().find(|r| r["operation_id"] == 100).unwrap();
    assert_eq!(ans["answerloop"]["usage"]["reported_calls"], 1);
    assert_eq!(ans["answerloop"]["usage"]["executed_calls"], 2);
    assert_eq!(ans["answerloop"]["usage"]["input_tokens"], 1200);
    assert_eq!(ans["answerloop"]["usage"]["output_tokens"], 300);
    assert_eq!(ans["answerloop"]["usage"]["cache_read_tokens"], 400);
    assert!(
        ans["answerloop"]["usage"]
            .get("cache_write_tokens")
            .is_none()
    );

    let jdg = rows.iter().find(|r| r["operation_id"] == 101).unwrap();
    assert_eq!(jdg["usage"]["reported_calls"], 1);
    assert_eq!(jdg["usage"]["executed_calls"], 1);
    assert_eq!(jdg["usage"]["input_tokens"], 800);
    assert_eq!(jdg["usage"]["output_tokens"], 120);
}

#[test]
fn b9_u1_u4_c3_c5_epoch_page_projects_reused_answerloop_lineage_timings_restrictions_and_quality() {
    let (_dir, store) = fixture();
    let ts_now = now();
    let restriction_at = ts_now + 600;
    let identity = json!({
        "chain": "poa-mainnet-1",
        "address": format!("poa1{}", "1".repeat(32)),
        "base_url": "https://api.example.invalid",
    });
    store
        .db
        .execute(
            "UPDATE control SET identity=?1, paused=0 WHERE singleton=1",
            [identity.to_string()],
        )
        .unwrap();
    let req = json!({
        "solver": {
            "epoch": 199,
            "kind": "answer",
            "words": ["amber", "harbor", "compass"],
            "history": []
        }
    });
    // Crammed answer triggers `crammed_all_words_single_sentence` lint tag.
    let crammed_answer =
        "The amber harbor compass guides every night crossing. Safe passage follows.";
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,generation,revision,created_at,updated_at)
             VALUES (2607,'answer','199:fp','unknown',?1,?2,0,'rev',1000,1900)",
            params![req.to_string(), json!({"answer": crammed_answer}).to_string()],
        )
        .unwrap();
    let plan_json = json!({
        "database_id": "db1",
        "operation_id": 2607,
        "work_key": "199:fp",
        "pitch_count": 2,
        "max_sharpen_rounds": 1,
        "max_calls_per_run": 5,
        "slot_timeout_seconds": 120,
        "run_deadline_at": 2000
    })
    .to_string();
    let plan_digest = crate::fs_util::sha256_hex(plan_json.as_bytes());
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,incumbent_slot_id,winner_slot_id,created_at,updated_at)
             VALUES (2607,'db1','199:fp',199,'rev',?1,'rdig',?2,2000,'completed_winner','plan_completed',NULL,NULL,1000,1100)",
            params![plan_digest, plan_json],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES (1,2607,0,'pitch',0,'{}','inv-2607-0',1005,1050,'completed','captured','candidate_valid','captured',1005,1050),
                    (2,2607,1,'sharpen',1,'{}','inv-2607-1',1055,1080,'completed','invalid','candidate_invalid','answer_too_long',1055,1080),
                    (3,2607,2,'select',1,'{}','inv-2607-2',1085,1100,'completed','captured','keep_incumbent','incumbent_kept_tie',1085,1100)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_run SET incumbent_slot_id=1, winner_slot_id=1 WHERE operation_id=2607",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_timing(operation_id,retry_not_before,model_captured_at,dispatch_started_at,queued_since)
             VALUES (2607,0,1100,1812,NULL)",
            [],
        )
        .unwrap();
    // Linked retry #2622 reuses #2607's AnswerLoop payload and confirms via receipt_included event.
    let txid = "a".repeat(64);
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,txid,generation,revision,created_at,updated_at)
             VALUES (2622,'answer','199:fp','confirmed',?1,?2,?3,0,'rev',2400,2500)",
            params![
                req.to_string(),
                json!({"answer": crammed_answer}).to_string(),
                txid
            ],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (2622,2607,1)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_timing(operation_id,retry_not_before,model_captured_at,dispatch_started_at,queued_since)
             VALUES (2622,0,1100,2415,2418)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO events(at,code,kind,operation_id) VALUES (2447,'receipt_included','answer',2622)",
            [],
        )
        .unwrap();
    let authority = format!(
        "{}\n{}",
        identity["chain"].as_str().unwrap(),
        identity["address"].as_str().unwrap()
    );
    store
        .db
        .execute(
            "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
             VALUES (?1,'https://api.example.invalid','account_authenticated','','server_retry_after',?2,?3,'req-1','test',1,1)",
            params![authority, restriction_at, ts_now],
        )
        .unwrap();

    let page = store.epoch_page(199, true, &[], None, 50, false).unwrap();
    let rows = page["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);

    let retry_row = rows.iter().find(|r| r["operation_id"] == 2622).unwrap();
    assert_eq!(retry_row["mode"], "answerloop_reused");
    assert_eq!(retry_row["payload_reused"], true);
    assert_eq!(retry_row["reused_from_operation_id"], 2607);
    assert_eq!(retry_row["retry_of"], 2607);
    assert_eq!(retry_row["capture_to_dispatch_seconds"], 1315);
    assert_eq!(retry_row["dispatch_to_queue_seconds"], 3);
    assert_eq!(retry_row["dispatch_to_confirm_seconds"], 32);

    let orig_row = rows.iter().find(|r| r["operation_id"] == 2607).unwrap();
    assert_eq!(
        orig_row["local_effect"], "unknown",
        "original unknown state must remain immutable"
    );
    assert_eq!(orig_row["mode"], "answerloop");
    assert_eq!(orig_row["linked_retries"][0]["operation_id"], 2622);
    assert_eq!(orig_row["linked_retries"][0]["state"], "confirmed");
    assert_eq!(orig_row["linked_retries"][0]["payload_reused"], true);
    assert_eq!(orig_row["answerloop"]["deadline_headroom_seconds"], 900);
    assert_eq!(
        orig_row["answerloop"]["loop_headroom_at_finish_seconds"],
        900
    );
    assert_eq!(
        orig_row["answerloop"]["quality_telemetry"]["select_tie_count"],
        1
    );
    assert_eq!(
        orig_row["answerloop"]["quality_telemetry"]["invalid_slot_count"],
        1
    );
    assert!(
        orig_row["answerloop"]["quality_telemetry"]["lint_tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "crammed_all_words_single_sentence")
    );
    assert_eq!(orig_row["capture_to_dispatch_seconds"], 712);
    assert!(orig_row["dispatch_to_confirm_seconds"].is_null());
    // Unbound `unknown` has no next request scheduled on itself, while bound `confirmed` #2622
    // awaits checkpoint receipt polling and carries the active read restriction.
    assert!(orig_row.get("active_restriction_reason").is_none());
    assert_eq!(retry_row["active_restriction_reason"], "server_restriction");
    assert_eq!(retry_row["active_restriction_not_before"], restriction_at);

    let insp_orig = store.inspect(2607).unwrap();
    assert_eq!(insp_orig["state"], "unknown");
    assert_eq!(insp_orig["linked_retries"][0]["operation_id"], 2622);
    assert_eq!(insp_orig["capture_to_dispatch_seconds"], 712);
    assert!(insp_orig.get("active_restriction_reason").is_none());

    let insp_retry = store.inspect(2622).unwrap();
    assert_eq!(insp_retry["retry_of"], 2607);
    assert_eq!(insp_retry["payload_reused"], true);
    assert_eq!(insp_retry["dispatch_to_confirm_seconds"], 32);
    assert_eq!(
        insp_retry["active_restriction_reason"],
        "server_restriction"
    );
    assert_eq!(insp_retry["active_restriction_not_before"], restriction_at);
}

#[test]
fn b1_b3_u1_u11_triage_separates_retired_past_epoch_bound_jobs_and_surfaces_retry_policy_and_lineage()
 {
    let (_dir, store) = fixture();
    let at = now();
    let mut cfg = Config::default();
    cfg.network.chain = "poa-mainnet-1".to_owned();
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    cfg.capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.participation.mode = ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .judge
        .participation
        .uncertainty_grace_seconds = 0;
    cfg.capabilities
        .judge
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.mine.mode = Mode::Off;

    let identity = json!({
        "chain": cfg.network.chain,
        "address": cfg.network.address,
        "base_url": cfg.network.base_url,
    });
    store
        .db
        .execute(
            "UPDATE control SET identity=?1, paused=0, generation=1 WHERE singleton=1",
            [identity.to_string()],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,?1,?1,199,?1,0,'fp','{}')",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 30],
        )
        .unwrap();
    store.runtime_state(&cfg, false).unwrap();

    // Past-epoch bound Judge job without inventory absence proof -> enters `current_bound`,
    // yet 14d+ 404 decay has retired its automatic background polling.
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,binding_revision,created_at,updated_at,generation,revision)
             VALUES (266,'judge','asgn-266','queued','job-266','{\"solver\":{\"kind\":\"judge\",\"epoch\":150}}',1,?1,?1,1,'r')",
            [at - 15 * 86_400],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('judge','job','266:1',266,1,'job-266',0,50,0,?1,?1,NULL,404,?2,0,0)",
            params![at - 10 * 86_400, at - 100],
        )
        .unwrap();
    let mut p = store.binding_provenance_at(266, 1, at).unwrap();
    p.bound_since = Some(at - 15 * 86_400);
    p.first_observed_at = at - 15 * 86_400;
    p.consecutive_404 = 2;
    p.observer_authority_epoch = Some(1);
    p.last_status = Some(404);
    p.last_result_at = Some(at - 60);
    store.save_reconciliation_provenance(266, &p).unwrap();

    // Current unbound Answer unknown (#2607) with linked confirmed retry (#2622).
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,created_at,updated_at,generation,revision)
             VALUES (2607,'answer','199:fp','unknown','{\"solver\":{\"kind\":\"answer\",\"epoch\":199}}',?1,?1,1,'r')",
            [at - 600],
        )
        .unwrap();
    let tx = "b".repeat(64);
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,txid,request,created_at,updated_at,generation,revision)
             VALUES (2622,'answer','199:fp','confirmed',?1,'{\"solver\":{\"kind\":\"answer\",\"epoch\":199}}',?2,?2,1,'r')",
            params![tx, at - 120],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES (2622,2607,1)",
            [],
        )
        .unwrap();

    let triage = store.uncertainty_triage(&cfg).unwrap();
    let cur_bound = &triage["buckets"]["current_bound"];
    assert_eq!(cur_bound["count"], 1);
    assert_eq!(cur_bound["missing_job_retired_count"], 1);
    assert_eq!(cur_bound["active_bound_count"], 0);
    assert_eq!(cur_bound["automatic_eligible"], false);
    assert!(
        !cur_bound["recovery_path"]
            .as_str()
            .unwrap()
            .contains("controller polls automatically"),
        "retired bound bucket must never claim automatic polling: {}",
        cur_bound["recovery_path"]
    );
    assert_eq!(cur_bound["sample_items"][0]["polling_retired"], true);
    assert_eq!(cur_bound["sample_items"][0]["polling_status"], "retired");
    assert_eq!(cur_bound["sample_items"][0]["automatic_eligible"], false);

    assert_eq!(triage["active_background_bound_count"], 1);
    assert_eq!(triage["retired_bound_count"], 1);
    assert_eq!(triage["linked_answer_retry_enabled"], true);
    assert_eq!(triage["linked_answer_retry_mode"], "automatic");

    let unbound_path = triage["buckets"]["current_unbound"]["recovery_path"]
        .as_str()
        .unwrap();
    assert!(unbound_path.contains("policy-authorized"));
    assert!(unbound_path.contains("duplicate-submission"));
    assert_eq!(
        triage["buckets"]["current_unbound"]["sample_items"][0]["linked_retry_ids"],
        json!([2622])
    );
    assert_eq!(
        triage["buckets"]["current_unbound"]["sample_items"][0]["linked_retry_state"],
        "confirmed"
    );
    assert_eq!(
        triage["buckets"]["awaiting_checkpoint"]["sample_items"][0]["retry_of"],
        2607
    );
}

#[test]
fn r1_6_final_op_without_confirmation_evidence_omits_dispatch_to_confirm_seconds() {
    let (_dir, store) = fixture();
    let req = json!({
        "solver": {
            "epoch": 205,
            "kind": "answer",
            "words": ["amber", "harbor", "compass"],
            "history": []
        }
    })
    .to_string();
    let tx1 = "a".repeat(64);
    let tx2 = "b".repeat(64);
    let tx3 = "c".repeat(64);
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,request,payload,txid,generation,revision,created_at,updated_at)
             VALUES (3001,'answer','205:fp1','final',?1,'{\"answer\":\"ok\"}',?2,0,'rev',900,5000),
                    (3002,'answer','205:fp2','final',?1,'{\"answer\":\"ok\"}',?3,0,'rev',900,5000),
                    (3003,'answer','205:fp3','confirmed',?1,'{\"answer\":\"ok\"}',?4,0,'rev',900,1030)",
            params![req, tx1, tx2, tx3],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_timing(operation_id,retry_not_before,model_captured_at,dispatch_started_at,queued_since)
             VALUES (3001,0,950,1000,1005),
                    (3002,0,950,1000,1005),
                    (3003,0,950,1000,1005)",
            [],
        )
        .unwrap();
    // Only finality event remains for #3001 and #3002 (receipt_included aged out).
    store
        .db
        .execute(
            "INSERT INTO events(at,code,kind,operation_id)
             VALUES (5000,'checkpoint_coverage_reported','answer',3001),
                    (5000,'checkpoint_coverage_reported','answer',3002)",
            [],
        )
        .unwrap();
    // #3002 preserves a confirmed resolution timestamp; #3001 only recorded final state.
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,resolution)
             VALUES (3001,?1),(3002,?2)",
            params![
                json!({"source":"bound_protocol_result","state":"final","at":5000}).to_string(),
                json!({"source":"bound_protocol_result","state":"confirmed","at":1045}).to_string(),
            ],
        )
        .unwrap();

    let page = store.epoch_page(205, true, &[], None, 50, false).unwrap();
    let rows = page["rows"].as_array().unwrap();

    // #3001 (`final`, no receipt_included, no confirmed resolution) must return None rather than
    // fabricating confirmation latency (4000s) from finality time.
    let row_3001 = rows.iter().find(|r| r["operation_id"] == 3001).unwrap();
    assert!(row_3001.get("dispatch_to_confirm_seconds").is_none());
    let insp_3001 = store.inspect(3001).unwrap();
    assert!(insp_3001["dispatch_to_confirm_seconds"].is_null());

    // #3002 (`final`, aged-out event, preserved confirmed resolution timestamp) uses 1045 - 1000 = 45.
    let row_3002 = rows.iter().find(|r| r["operation_id"] == 3002).unwrap();
    assert_eq!(row_3002["dispatch_to_confirm_seconds"], 45);
    let insp_3002 = store.inspect(3002).unwrap();
    assert_eq!(insp_3002["dispatch_to_confirm_seconds"], 45);

    // #3003 (`confirmed`, no events or resolution) still uses confirmed updated_at (1030 - 1000 = 30).
    let row_3003 = rows.iter().find(|r| r["operation_id"] == 3003).unwrap();
    assert_eq!(row_3003["dispatch_to_confirm_seconds"], 30);
    let insp_3003 = store.inspect(3003).unwrap();
    assert_eq!(insp_3003["dispatch_to_confirm_seconds"], 30);
}

#[test]
fn r1_8_linked_answer_retry_mode_distinguishes_disabled_budget_and_manual_grant() {
    let (_dir, store) = fixture();
    let at = now();
    let mut cfg = Config::default();
    cfg.network.chain = "poa-mainnet-1".to_owned();
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.base_url = "https://api.example.invalid".to_owned();
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    cfg.capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    cfg.capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;

    let identity = json!({
        "chain": cfg.network.chain,
        "address": cfg.network.address,
        "base_url": cfg.network.base_url,
    });
    store
        .db
        .execute(
            "UPDATE control SET identity=?1, paused=0, generation=1 WHERE singleton=1",
            [identity.to_string()],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 30],
        )
        .unwrap();

    // Case 1: max_answer_attempts_per_epoch = 1 makes linked retries impossible -> "disabled".
    cfg.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 1;
    store.runtime_state(&cfg, false).unwrap();

    let status_cap1 = store.status(&cfg).unwrap();
    assert_eq!(
        status_cap1["participation"]["linked_answer_retry_enabled"],
        false
    );
    assert_eq!(
        status_cap1["participation"]["linked_answer_retry_mode"],
        "disabled"
    );
    assert_eq!(
        status_cap1["participation"]["lanes"]["answer"]["linked_answer_retry_enabled"],
        false
    );
    assert_eq!(
        status_cap1["participation"]["lanes"]["answer"]["linked_answer_retry_mode"],
        "disabled"
    );

    let triage_cap1 = store.uncertainty_triage(&cfg).unwrap();
    assert_eq!(triage_cap1["linked_answer_retry_enabled"], false);
    assert_eq!(triage_cap1["linked_answer_retry_mode"], "disabled");
    let path_cap1 = triage_cap1["buckets"]["current_unbound"]["recovery_path"]
        .as_str()
        .unwrap();
    assert!(path_cap1.contains("disabled under the current Answer policy"));
    assert!(!path_cap1.contains("policy-authorized"));

    // Case 2: ParticipationMode::Manual with budget >= 2 -> "manual_grant_required".
    cfg.capabilities.answer.participation.mode = ParticipationMode::Manual;
    cfg.capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    store.runtime_state(&cfg, false).unwrap();

    let status_manual = store.status(&cfg).unwrap();
    assert_eq!(
        status_manual["participation"]["linked_answer_retry_enabled"],
        true
    );
    assert_eq!(
        status_manual["participation"]["linked_answer_retry_mode"],
        "manual_grant_required"
    );
    assert_eq!(
        status_manual["participation"]["lanes"]["answer"]["linked_answer_retry_enabled"],
        true
    );
    assert_eq!(
        status_manual["participation"]["lanes"]["answer"]["linked_answer_retry_mode"],
        "manual_grant_required"
    );

    let triage_manual = store.uncertainty_triage(&cfg).unwrap();
    assert_eq!(triage_manual["linked_answer_retry_enabled"], true);
    assert_eq!(
        triage_manual["linked_answer_retry_mode"],
        "manual_grant_required"
    );
    let path_manual = triage_manual["buckets"]["current_unbound"]["recovery_path"]
        .as_str()
        .unwrap();
    assert!(path_manual.contains("explicit manual authorization grant"));
    assert!(!path_manual.contains("policy-authorized"));
    let note_manual = triage_manual["note"].as_str().unwrap();
    assert!(note_manual.contains("explicit manual authorization grant"));
    assert!(!note_manual.contains("policy-authorized"));
}
