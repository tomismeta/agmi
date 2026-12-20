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

#[test]
fn wave3_timeout_attribution_rationale_length_usage_coverage_and_observability() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.capabilities.answer.mode = crate::config::Mode::Active;
    let store = Store::open(&cfg).unwrap();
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
    store.runtime_state(&cfg, false).unwrap();
    let at = crate::store::now();

    // 1. Dispatched AnswerLoop run (op 501) with partial usage, slow pitch slot (95s),
    //    Select rationale_too_long (2501/2500), and Sharpen wall_headroom timeout.
    let tx1 = "1".repeat(64);
    seed(
        &store,
        501,
        "answer:50:1",
        json!(50),
        "answer",
        Some(&tx1),
        Some("Answer text for epoch 50."),
    );
    store
        .db
        .execute(
            "UPDATE operations SET state='confirmed', updated_at=?1 WHERE id=501",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES(501,'db1','answer:50:1',50,'rev','pdig','rdig','{\"max_calls_per_run\":3}',?1,'completed_winner','plan_completed',?2,?3)",
            params![at + 60, at - 120, at - 5],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES
             (5011,501,0,'pitch',0,'{\"harness\":\"omp\",\"model\":\"deepseek\"}',
              '{\"provider\":\"opencode\",\"model\":\"deepseek\",\"usage\":{\"input_tokens\":500,\"output_tokens\":7200}}',
              'inv-0',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
             (5012,501,1,'select',1,'{\"harness\":\"omp\",\"model\":\"deepseek\"}',
              '{\"select_rationale_chars\":2501,\"select_rationale_limit\":2500}',
              'inv-1',?2,?3,'completed','invalid','candidate_invalid','rationale_too_long',?2,?3),
             (5013,501,2,'sharpen',1,'{\"harness\":\"omp\",\"model\":\"deepseek\"}',
              '{\"timeout_attribution\":{\"controlling_limit\":\"wall_headroom\",\"adapter\":\"omp\",\"stage\":\"sharpen\"}}',
              'inv-2',?3,?4,'unknown','unknown',NULL,'timeout',?3,?4)",
            params![at - 120, at - 25, at - 15, at - 5],
        )
        .unwrap();

    // 2. Unsent single-shot Answer op (502) timed out (execution=unknown) via slot_timeout on hermes/answer with no usage.
    seed(&store, 502, "answer:50:2", json!(50), "answer", None, None);
    store
        .db
        .execute(
            "UPDATE operations SET state='discarded', updated_at=?1 WHERE id=502",
            [at - 1],
        )
        .unwrap();
    let ma_json = json!({
        "completion": {"execution": "unknown", "outcome": "unknown", "reported": {}}
    })
    .to_string();
    let pol_json = json!({
        "supersession_reason": "epoch_changed",
        "timeout_attribution": {
            "controlling_limit": "slot_timeout",
            "adapter": "hermes",
            "stage": "answer"
        }
    })
    .to_string();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,model_attempt,policy) VALUES(502,?1,?2)",
            params![ma_json, pol_json],
        )
        .unwrap();

    // 3. Complete-coverage AnswerLoop op (503) in epoch 51 with output_tokens >= 6000 -> high_output_tokens fires!
    let tx3 = "3".repeat(64);
    seed(
        &store,
        503,
        "answer:51:1",
        json!(51),
        "answer",
        Some(&tx3),
        Some("Answer text for epoch 51."),
    );
    store
        .db
        .execute(
            "UPDATE operations SET state='confirmed', updated_at=?1 WHERE id=503",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES(503,'db1','answer:51:1',51,'rev','pdig','rdig','{\"max_calls_per_run\":2}',?1,'completed_winner','plan_completed',?2,?3)",
            params![at + 60, at - 30, at - 5],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES
             (5031,503,0,'pitch',0,'{\"harness\":\"omp\",\"model\":\"deepseek\"}',
              '{\"usage\":{\"input_tokens\":400,\"output_tokens\":3500}}',
              'inv-a',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
             (5032,503,1,'sharpen',1,'{\"harness\":\"omp\",\"model\":\"deepseek\"}',
              '{\"usage\":{\"input_tokens\":400,\"output_tokens\":3500}}',
              'inv-b',?2,?3,'completed','captured','candidate_valid','captured',?2,?3)",
            params![at - 30, at - 15, at - 5],
        )
        .unwrap();

    // Inspect epoch 50 through full epoch::view pipeline.
    let ep50 = crate::epoch::view(
        &cfg,
        crate::epoch::EpochQuery {
            work_epoch: Some(50),
            ..crate::epoch::EpochQuery::default()
        },
    )
    .unwrap();
    let s50 = &ep50["summary"];
    assert_eq!(s50["answer_rows"], 2);
    assert_eq!(s50["dispatched_answer_rows"], 1);
    assert_eq!(s50["unsent_answer_rows"], 1);
    assert_eq!(s50["unknown_answer_outcomes"], 2);
    assert_eq!(s50["dispatched_unknown_answer_outcomes"], 1);
    let us50 = &s50["usage_summary"];
    assert_eq!(us50["executed_calls"], 4); // 3 slots on 501 + 1 completed call on 502
    assert_eq!(us50["reported_calls"], 1);
    assert_eq!(us50["missing_usage_calls"], 3);
    assert_eq!(us50["coverage"], "partial");
    assert_eq!(us50["output_tokens"], 7200);

    let rows50 = ep50["rows"].as_array().unwrap();
    let row501 = rows50.iter().find(|r| r["operation_id"] == 501).unwrap();
    let row502 = rows50.iter().find(|r| r["operation_id"] == 502).unwrap();

    // Row 501 (AnswerLoop): rationale length on slot 1, timeout attribution on slot 2,
    // partial usage coverage -> missing_usage_telemetry + slow_slot, high_output_tokens SUPPRESSED!
    let al501 = &row501["answerloop"];
    assert_eq!(al501["usage_coverage"], "partial");
    assert_eq!(al501["slots"][1]["rationale_chars"], 2501);
    assert_eq!(al501["slots"][1]["rationale_limit"], 2500);
    assert_eq!(
        al501["slots"][2]["timeout_attribution"],
        json!({"controlling_limit": "wall_headroom", "adapter": "omp", "stage": "sharpen"})
    );
    let hl501: Vec<&str> = al501["observability"]["highlights"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(hl501.contains(&"missing_usage_telemetry"), "{hl501:?}");
    assert!(hl501.contains(&"slow_slot"), "{hl501:?}");
    assert!(
        !hl501.contains(&"high_output_tokens"),
        "high_output_tokens must be suppressed under partial usage coverage: {hl501:?}"
    );

    // Row 502 (single-shot): timeout attribution + usage_coverage=unavailable.
    assert_eq!(
        row502["timeout_attribution"],
        json!({"controlling_limit": "slot_timeout", "adapter": "hermes", "stage": "answer"})
    );
    assert_eq!(row502["usage_coverage"], "unavailable");

    // Epoch 51 (complete coverage): high_output_tokens DOES fire!
    let ep51 = crate::epoch::view(
        &cfg,
        crate::epoch::EpochQuery {
            work_epoch: Some(51),
            ..crate::epoch::EpochQuery::default()
        },
    )
    .unwrap();
    let row503 = &ep51["rows"][0];
    let hl503: Vec<&str> = row503["answerloop"]["observability"]["highlights"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(row503["answerloop"]["usage_coverage"], "complete");
    assert!(hl503.contains(&"high_output_tokens"), "{hl503:?}");
    assert!(!hl503.contains(&"missing_usage_telemetry"), "{hl503:?}");

    // Health summary projects answerloop.observability read-only (never degrades health).
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES('answer',1,1,1,?1,?1,51,?1,1,'fp51','{}')",
            [at],
        )
        .unwrap();
    let status = store.status(&cfg).unwrap();
    let al_strip = &status["work"]["answer"]["answerloop"];
    assert_eq!(al_strip["operation_id"], 503);
    assert_eq!(al_strip["observability"]["usage_coverage"], "complete");
    assert!(
        al_strip["observability"]["highlights"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "high_output_tokens"),
        "{al_strip}"
    );
    let summary = crate::health::summary_report(&status);
    assert!(
        summary["answerloop"]["observability"]["highlights"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "high_output_tokens"),
        "{summary}"
    );
}

#[test]
fn wave3_origin_delivery_windows_heartbeat_projection_and_v050_origin_delivery_intact() {
    use crate::net::origins::{
        OriginDeliverySnapshot, OriginEndpointClass, OriginFailure, OriginPlan, OriginRouter,
        RetryAdmissionFence, WindowFailureReason, WindowOutcome,
    };
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    let store = Store::open(&cfg).unwrap();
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
        .runtime_state_for_instance(&cfg, false, false, Some("inst-wave3"), None)
        .unwrap();

    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        reqwest::Url::parse("https://primary.example").unwrap(),
        vec![reqwest::Url::parse("https://mirror-one.example").unwrap()],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let router = OriginRouter::new(plan, fence);
    let at = crate::store::now();
    let t0 = std::time::Instant::now();
    let mut attempt = router.begin_at(t0, true);
    assert_eq!(attempt.take_next_origin(), Some(0));
    router.record_origin_failure_at(
        at,
        0,
        OriginFailure::EdgeUnavailable,
        OriginEndpointClass::Read,
    );
    router.record_window_outcome_at(
        at,
        0,
        WindowOutcome::Failure(WindowFailureReason::EdgeUnavailable),
        Some(500),
    );
    assert_eq!(attempt.take_next_origin(), Some(1));
    router.record_window_outcome_at(at, 1, WindowOutcome::Success, Some(180));
    router.record_success_at(
        t0,
        at,
        &mut attempt,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );

    let delivery = router.delivery_snapshot();
    let windows = router.delivery_windows_snapshot_at(t0, at);
    store
        .heartbeat_with_diagnostics(Some(&delivery), Some(&windows), None, None)
        .unwrap();

    // Verify policy["origin_delivery"] remains 100% prior-release round-trip clean (zero extra keys!).
    let raw_policy: String = store
        .db
        .query_row(
            "SELECT policy FROM runtime_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let policy_val: Value = serde_json::from_str(&raw_policy).unwrap();
    let legacy_delivery = &policy_val["origin_delivery"];
    let parsed_legacy: OriginDeliverySnapshot =
        serde_json::from_value(legacy_delivery.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&parsed_legacy).unwrap(),
        *legacy_delivery,
        "legacy origin_delivery must stay byte-for-byte N-1 compatible"
    );

    // Verify status, reads, and health --summary project sibling origin_delivery_windows.
    let status = store.status(&cfg).unwrap();
    assert_eq!(
        status["origin_delivery_windows"]["preference_explanation"],
        "sticky_fallback_active"
    );
    assert_eq!(
        status["origin_delivery_windows"]["window_15m"]["origins"][1]["successes"],
        1
    );
    let reads = crate::health::reads_projection(&cfg).unwrap();
    assert_eq!(
        reads["origin_delivery_windows"]["preference_explanation"],
        "sticky_fallback_active"
    );
    let summary = crate::health::summary_report(&status);
    assert_eq!(
        summary["origin_delivery_windows"]["preference_explanation"],
        "sticky_fallback_active"
    );

    // Stopped controller drops origin_delivery_windows (same live-instance gate as origin_delivery).
    store
        .db
        .execute(
            "UPDATE runtime_state SET controller_stopped=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    let stopped_status = store.status(&cfg).unwrap();
    assert!(stopped_status.get("origin_delivery_windows").is_none());
}

#[test]
fn wave3_r1_fixes_live_coverage_interrupted_latency_output_gate_compact_and_stale_windows() {
    use crate::net::origins::{OriginPlan, OriginRouter, RetryAdmissionFence, WindowOutcome};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.capabilities.answer.mode = crate::config::Mode::Active;
    let store = Store::open(&cfg).unwrap();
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
        .runtime_state_for_instance(&cfg, false, false, Some("inst-r1"), None)
        .unwrap();
    let at = crate::store::now();

    // W3-03: Active AnswerLoop run with 1 completed slot (with usage) + 1 in-flight reserved slot
    // must report complete coverage and zero missing_usage_telemetry in BOTH epoch and health.
    seed(&store, 601, "answer:60:1", json!(60), "answer", None, None);
    store
        .db
        .execute(
            "UPDATE operations SET state='loop_active', updated_at=?1 WHERE id=601",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES(601,'db1','answer:60:1',60,'rev','pdig','rdig','{\"max_calls_per_run\":3}',?1,'active',NULL,?2,?3)",
            params![at + 120, at - 20, at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES
             (6011,601,0,'pitch',0,'{}','{\"usage\":{\"input_tokens\":100,\"output_tokens\":200}}','inv-0',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
             (6012,601,1,'sharpen',1,'{}',NULL,'inv-1',?2,NULL,'reserved','pending',NULL,NULL,?2,?2)",
            params![at - 20, at - 5],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES('answer',1,1,1,?1,?1,60,?1,0,'fp60','{}')",
            [at],
        )
        .unwrap();
    let ep60 = crate::epoch::view(
        &cfg,
        crate::epoch::EpochQuery {
            work_epoch: Some(60),
            ..crate::epoch::EpochQuery::default()
        },
    )
    .unwrap();
    let al60 = &ep60["rows"][0]["answerloop"];
    assert_eq!(al60["slots_executed"], 2);
    assert_eq!(al60["usage_coverage"], "complete");
    assert_eq!(al60["observability"]["usage_coverage"], "complete");
    assert!(
        al60["observability"]["highlights"]
            .as_array()
            .unwrap()
            .is_empty(),
        "in-flight reserved slot must not trigger missing_usage_telemetry: {al60}"
    );
    assert_eq!(ep60["summary"]["usage_summary"]["coverage"], "complete");
    assert_eq!(ep60["summary"]["usage_summary"]["executed_calls"], 1);
    let st60 = store.status(&cfg).unwrap();
    assert_eq!(
        st60["work"]["answer"]["answerloop"]["observability"]["usage_coverage"],
        "complete"
    );

    // W3-10: compact projection preserves work.answer.answerloop.observability!
    let mut compact_st = st60.clone();
    crate::health::compact_diagnostics(&mut compact_st);
    assert_eq!(
        compact_st["work"]["answer"]["answerloop"]["observability"]["usage_coverage"], "complete",
        "compact_diagnostics must preserve nested observability object: {compact_st}"
    );

    // W3-04: recovery-interrupted slot with 10-minute crash downtime must NOT emit slow_slot.
    seed(&store, 602, "answer:61:1", json!(61), "answer", None, None);
    store
        .db
        .execute(
            "UPDATE operations SET state='model_unknown', updated_at=?1 WHERE id=602",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES(602,'db1','answer:61:1',61,'rev','pdig','rdig','{\"max_calls_per_run\":2}',?1,'aborted_unknown','interrupted_recovery',?2,?3)",
            params![at - 500, at - 600, at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES(6021,602,0,'pitch',0,'{}',NULL,'inv-crash',?1,?2,'unknown','unknown',NULL,'interrupted',?1,?2)",
            params![at - 600, at],
        )
        .unwrap();
    let ep61 = crate::epoch::view(
        &cfg,
        crate::epoch::EpochQuery {
            work_epoch: Some(61),
            ..crate::epoch::EpochQuery::default()
        },
    )
    .unwrap();
    let al61 = &ep61["rows"][0]["answerloop"];
    assert!(al61["slots"][0]["duration_seconds"].is_null(), "{al61}");
    assert!(
        al61["duration_seconds"].is_null(),
        "interrupted-only run must not report crash downtime as run duration_seconds: {al61}"
    );
    let hl61: Vec<&str> = al61["observability"]["highlights"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !hl61.contains(&"slow_slot"),
        "crash downtime must not fire slow_slot: {hl61:?}"
    );

    // W3-05: partial output-token telemetry (slot 1 reports input_tokens only) suppresses high_output_tokens.
    seed(&store, 603, "answer:62:1", json!(62), "answer", None, None);
    store
        .db
        .execute(
            "UPDATE operations SET state='confirmed', updated_at=?1 WHERE id=603",
            [at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_run(operation_id,database_id,work_key,epoch,producer_revision,plan_digest,rubric_digest,plan_json,run_deadline_at,status,stop_reason,created_at,updated_at)
             VALUES(603,'db1','answer:62:1',62,'rev','pdig','rdig','{\"max_calls_per_run\":2}',?1,'completed_winner','plan_completed',?2,?3)",
            params![at + 60, at - 20, at],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO answerloop_slot(id,operation_id,slot_index,stage,round,requested_route_json,observed_route_json,invocation_id,launch_at,completed_at,execution,outcome,decision,reason_code,created_at,updated_at)
             VALUES
             (6031,603,0,'pitch',0,'{}','{\"usage\":{\"input_tokens\":100,\"output_tokens\":7500}}','inv-p',?1,?2,'completed','captured','candidate_valid','captured',?1,?2),
             (6032,603,1,'sharpen',1,'{}','{\"usage\":{\"input_tokens\":200}}','inv-s',?2,?3,'completed','captured','candidate_valid','captured',?2,?3)",
            params![at - 20, at - 10, at],
        )
        .unwrap();
    let ep62 = crate::epoch::view(
        &cfg,
        crate::epoch::EpochQuery {
            work_epoch: Some(62),
            ..crate::epoch::EpochQuery::default()
        },
    )
    .unwrap();
    let al62 = &ep62["rows"][0]["answerloop"];
    assert_eq!(al62["usage_coverage"], "complete");
    let hl62: Vec<&str> = al62["observability"]["highlights"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !hl62.contains(&"high_output_tokens"),
        "partial output_tokens telemetry must suppress high_output_tokens: {hl62:?}"
    );

    // W3-09: stale rolling windows (>300s old after unclean exit with controller_stopped=0)
    // and process_identity=mismatch both drop origin_delivery_windows.
    let fence = Arc::new(RetryAdmissionFence::new());
    let plan = OriginPlan::validated(
        reqwest::Url::parse("https://primary.example").unwrap(),
        vec![],
        None,
        5,
        15,
        0,
        false,
    )
    .unwrap();
    let router = OriginRouter::new(plan, fence);
    let t0 = std::time::Instant::now();
    router.record_window_outcome_at(at, 0, WindowOutcome::Success, Some(100));
    let fresh_win = router.delivery_windows_snapshot_at(t0, at);
    store
        .heartbeat_with_diagnostics(None, Some(&fresh_win), None, None)
        .unwrap();
    let mut live_st = store.status(&cfg).unwrap();
    assert!(live_st.get("origin_delivery_windows").is_some());
    live_st["process_identity"] = json!("mismatch");
    crate::health::enrich_status(&mut live_st, crate::health::Options::default(), at);
    assert!(
        live_st.get("origin_delivery_windows").is_none(),
        "enrich_status must strip origin_delivery_windows on process mismatch"
    );
    store
        .db
        .execute(
            "UPDATE runtime_state SET observed_at=?1, controller_stopped=0 WHERE singleton=1",
            [at - 600],
        )
        .unwrap();
    assert!(
        store
            .status(&cfg)
            .unwrap()
            .get("origin_delivery_windows")
            .is_none()
    );
    assert!(
        crate::health::reads_projection(&cfg)
            .unwrap()
            .get("origin_delivery_windows")
            .is_none()
    );

    // W3-11: dense report over compact budget drops origin_delivery_windows atomically rather than slicing origins.
    let mut dense = store.status(&cfg).unwrap();
    let big_warnings: Vec<Value> = (0..120)
        .map(|i| {
            json!(format!(
                "synthetic_warning_padding_entry_{i:04}_{}",
                "x".repeat(120)
            ))
        })
        .collect();
    dense["warnings"] = Value::Array(big_warnings);
    dense["origin_delivery_windows"] = json!({
        "policy_revision": "a".repeat(64),
        "configured_origins": 4,
        "sampled_at": at,
        "preference_explanation": "sticky_fallback_active",
        "window_15m": {
            "window_seconds": 900,
            "origins": [
                {"index": 0, "role": "primary", "requests": 0, "successes": 0, "failures": 0},
                {"index": 1, "role": "fallback", "requests": 0, "successes": 0, "failures": 0},
                {"index": 2, "role": "fallback", "requests": 5, "successes": 5, "failures": 0},
                {"index": 3, "role": "fallback", "requests": 0, "successes": 0, "failures": 0}
            ]
        },
        "window_1h": {
            "window_seconds": 3600,
            "origins": [
                {"index": 0, "role": "primary", "requests": 0, "successes": 0, "failures": 0},
                {"index": 1, "role": "fallback", "requests": 0, "successes": 0, "failures": 0},
                {"index": 2, "role": "fallback", "requests": 5, "successes": 5, "failures": 0},
                {"index": 3, "role": "fallback", "requests": 0, "successes": 0, "failures": 0}
            ]
        }
    });
    let mut compact_dense = dense.clone();
    crate::health::compact_diagnostics(&mut compact_dense);
    if let Some(w) = compact_dense.get("origin_delivery_windows") {
        assert_eq!(w["window_15m"]["origins"].as_array().unwrap().len(), 4);
    } else {
        assert!(
            compact_dense["presentation"]["omitted_sections"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "origin_delivery_windows"),
            "{compact_dense}"
        );
    }
}

#[test]
fn wave4_operations_list_outstanding_matches_non_terminal_and_preserves_cursor_pagination() {
    use crate::store::{OperationState, OperationsFilter};

    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    let store = Store::open(&cfg).unwrap();
    let at = crate::store::now();

    // Exhaustively prove NON_TERMINAL_SQL_IN_LIST stays 100% aligned with !is_terminal() across all 24 states.
    let expected_sql: Vec<String> = OperationState::ALL
        .iter()
        .filter(|s| !s.is_terminal())
        .map(|s| format!("'{}'", s.as_str()))
        .collect();
    assert_eq!(
        OperationState::NON_TERMINAL_SQL_IN_LIST,
        expected_sql.join(",")
    );

    // Seed 8 non-terminal ops interleaved beneath 12 newer terminal ops so naive post-LIMIT
    // filtering would return 0 rows on page 1.
    let non_terminal = [
        (601_i64, "queued"),
        (602, "prepared"),
        (603, "dispatching"),
        (604, "unknown"),
        (605, "loop_active"),
        (606, "model_unknown"),
        (607, "included_pending"),
        (608, "confirmed"),
    ];
    for (id, st) in non_terminal {
        assert!(!OperationState::parse(st).unwrap().is_terminal());
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
                 VALUES (?1,'answer',?2,?3,'{\"solver\":{\"kind\":\"answer\",\"epoch\":60}}',0,'rev',?4,?4)",
                params![id, format!("60:nt-{id}"), st, at - 1000 + id],
            )
            .unwrap();
    }
    let terminal_states = [
        "final",
        "discarded",
        "expired",
        "rejected",
        "refused",
        "completed",
    ];
    for idx in 0..12_i64 {
        let id = 700 + idx;
        let st = terminal_states[(idx as usize) % terminal_states.len()];
        assert!(OperationState::parse(st).unwrap().is_terminal());
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,created_at,updated_at)
                 VALUES (?1,'answer',?2,?3,'{\"solver\":{\"kind\":\"answer\",\"epoch\":61}}',0,'rev',?4,?4)",
                params![id, format!("61:term-{id}"), st, at - 100 + idx],
            )
            .unwrap();
    }

    // Reject conflicting --outstanding + --state filter at store boundary too.
    assert!(
        store
            .operations_list_query(
                &cfg,
                OperationsFilter {
                    outstanding: true,
                    state: Some("queued"),
                    ..OperationsFilter::default()
                },
            )
            .is_err()
    );

    // Page 1 (limit=3): returns top 3 non-terminal ops (608, 607, 606), skipping all 12 newer terminal rows!
    let page1 = store
        .operations_list_query(
            &cfg,
            OperationsFilter {
                outstanding: true,
                limit: 3,
                ..OperationsFilter::default()
            },
        )
        .unwrap();
    assert_eq!(page1["next_before"], 606);
    let ids1: Vec<i64> = page1["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["operation_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids1, vec![608, 607, 606]);

    // Walk remaining pages with cursor pagination and verify exact full set of non-terminal ops.
    let mut collected = ids1;
    let mut cursor = page1["next_before"].as_i64();
    while let Some(before_id) = cursor {
        let page = store
            .operations_list_query(
                &cfg,
                OperationsFilter {
                    outstanding: true,
                    before: Some(before_id),
                    limit: 3,
                    ..OperationsFilter::default()
                },
            )
            .unwrap();
        for op in page["operations"].as_array().unwrap() {
            collected.push(op["operation_id"].as_i64().unwrap());
        }
        cursor = page["next_before"].as_i64();
    }
    assert_eq!(collected, vec![608, 607, 606, 605, 604, 603, 602, 601]);
}

#[test]
fn wave4_retired_404_binding_scoped_ack_hide_retired_and_automatic_resurface() {
    use crate::store::{BulkAckBucket, TriageFilter};

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    cfg.capabilities.answer.mode = crate::config::Mode::Active;
    cfg.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.mine.mode = crate::config::Mode::Active;
    cfg.capabilities.mine.participation.mode = crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    let mut store = Store::open(&cfg).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&cfg, false).unwrap();
    let mine_rev = cfg.lane_revision(crate::capability::LaneId::Mine).unwrap();
    let ans_rev = cfg
        .lane_revision(crate::capability::LaneId::Answer)
        .unwrap();
    let at = crate::store::now();

    store
        .db
        .execute(
            "UPDATE control SET paused=0, generation=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE lane_control SET paused=0, control_revision=1 WHERE lane IN ('answer','mine')",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE runtime_state SET lane_participation=?1 WHERE singleton=1",
            [json!({
                "challenge_provenance": {
                    "answer": {
                        "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": ans_rev},
                        "request_sequence": 1
                    },
                    "mine": {
                        "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": mine_rev},
                        "request_sequence": 1
                    }
                }
            })
            .to_string()],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
             VALUES ('answer',1,1,1,?1,?1,200,?1,0,'fp200','{}'),
                    ('mine',1,1,1,?1,?1,200,?1,0,'fp200','{}')",
            [at - 5],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
            [at - 10],
        )
        .unwrap();

    // Op 801: retired 404 bound unknown (binding_revision=1, 15d old, consecutive_404=2).
    let retired_pol = json!({
        "reconciliation": {
            "binding_revision": 1,
            "bound_since": at - 15 * 86_400,
            "first_observed_at": at - 15 * 86_400,
            "consecutive_404": 2,
            "last_result_at": at - 60,
            "last_status": 404,
            "observer_authority_epoch": 1,
            "active_request_sequence": null
        }
    })
    .to_string();
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (801,'mine','150:ret404','unknown','job-ret-801','{\"solver\":{\"kind\":\"mine\",\"epoch\":150}}',1,?2,1,?1,?1)",
            params![at - 15 * 86_400, &mine_rev],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,policy,observed_at) VALUES (801,?1,?2)",
            params![retired_pol, at - 60],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('mine','job','801:1',801,1,0,4,0,?1,?1,404,?2,0,0)",
            params![at - 60, at + 60],
        )
        .unwrap();

    // Op 802: active non-retired bound unknown (consecutive_404=1) — MUST NOT be selected by retired_404!
    let active_pol = json!({
        "reconciliation": {
            "binding_revision": 1,
            "bound_since": at - 15 * 86_400,
            "first_observed_at": at - 15 * 86_400,
            "consecutive_404": 1,
            "last_result_at": at - 60,
            "last_status": 404,
            "observer_authority_epoch": 1,
            "active_request_sequence": null
        }
    })
    .to_string();
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
             VALUES (802,'mine','151:act404','unknown','job-act-802','{\"solver\":{\"kind\":\"mine\",\"epoch\":151}}',1,?2,1,?1,?1)",
            params![at - 15 * 86_400, &mine_rev],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_evidence(operation_id,policy,observed_at) VALUES (802,?1,?2)",
            params![active_pol, at - 60],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
             VALUES ('mine','job','802:1',802,1,0,1,0,?1,?1,404,?2,0,0)",
            params![at - 60, at + 60],
        )
        .unwrap();

    // Dry-run preview selects ONLY Op 801.
    let preview = store
        .preview_acknowledge_batch(&cfg, BulkAckBucket::Retired404, None, None)
        .unwrap();
    assert_eq!(preview["bucket"], "retired_404");
    assert_eq!(preview["binding_scoped"], true);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["matched_count"], 1);
    assert_eq!(preview["operation_ids"], json!([801]));

    // Live apply via preselected plan acknowledges Op 801 under sibling $.retired_binding_acknowledged ONLY.
    let plan =
        Store::preselect_ack_plan_for_config(&cfg, BulkAckBucket::Retired404, None, None).unwrap();
    let applied = store
        .acknowledge_historical_batch_with_plan(&cfg, None, None, plan)
        .unwrap();
    assert_eq!(applied["bucket"], "retired_404");
    assert_eq!(applied["binding_scoped"], true);
    assert_eq!(applied["applied"], 1);
    assert_eq!(applied["operation_ids"], json!([801]));
    assert_eq!(applied["ledger_mutated"], false);
    assert_eq!(applied["replay_authorized"], false);

    // Verify Op 801 ledger & legacy $.operator_acknowledged_at untouched; sibling key written cleanly.
    let (st801, job801, pol801_raw): (String, Option<String>, String) = store
        .db
        .query_row(
            "SELECT o.state, o.job_id, e.policy FROM operations o JOIN operation_evidence e ON e.operation_id=o.id WHERE o.id=801",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(st801, "unknown");
    assert_eq!(job801.as_deref(), Some("job-ret-801"));
    let pol801: Value = serde_json::from_str(&pol801_raw).unwrap();
    assert!(pol801.get("operator_acknowledged_at").is_none());
    assert_eq!(
        pol801["retired_binding_acknowledged"]["binding_revision"],
        1
    );
    assert!(
        pol801["retired_binding_acknowledged"]["acknowledged_at"]
            .as_i64()
            .is_some()
    );

    // Second preview is idempotent (0 remaining retired_404 unacknowledged).
    let preview2 = store
        .preview_acknowledge_batch(&cfg, BulkAckBucket::Retired404, None, None)
        .unwrap();
    assert_eq!(preview2["matched_count"], 0);

    // Triage without --hide-retired shows Op 801 with retired_acknowledged=true.
    let triage_default = store
        .uncertainty_triage_filtered(&cfg, TriageFilter::default())
        .unwrap();
    let hb = &triage_default["buckets"]["historical_bound"];
    assert_eq!(hb["count"], 2);
    assert_eq!(hb["missing_job_retired_count"], 1);
    assert_eq!(hb["retired_acknowledged_count"], 1);
    let item801 = hb["sample_items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["operation_id"] == 801)
        .unwrap();
    assert_eq!(item801["polling_retired"], true);
    assert_eq!(item801["retired_acknowledged"], true);

    // Triage WITH --hide-retired suppresses retired samples while preserving ALL counts!
    let triage_hidden = store
        .uncertainty_triage_filtered(
            &cfg,
            TriageFilter {
                hide_retired: true,
                ..TriageFilter::default()
            },
        )
        .unwrap();
    assert_eq!(triage_hidden["filters"]["hide_retired"], true);
    assert_eq!(triage_hidden["buckets"]["historical_bound"]["count"], 2);
    assert_eq!(
        triage_hidden["buckets"]["historical_bound"]["missing_job_retired_count"],
        1
    );
    assert_eq!(
        triage_hidden["buckets"]["historical_bound"]["sample_operation_ids"],
        json!([802])
    );

    // Automatic resurface 1: advancing binding_revision from 1 -> 2 invalidates old ack!
    let mut pol_rev2 = pol801.clone();
    pol_rev2["reconciliation"]["binding_revision"] = json!(2);
    store
        .db
        .execute("UPDATE operations SET binding_revision=2 WHERE id=801", [])
        .unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET binding_revision=2, resource='801:2' WHERE operation_id=801",
            [],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operation_evidence SET policy=?1 WHERE operation_id=801",
            [pol_rev2.to_string()],
        )
        .unwrap();
    let triage_resurfaced = store
        .uncertainty_triage_filtered(&cfg, TriageFilter::default())
        .unwrap();
    assert_eq!(
        triage_resurfaced["buckets"]["historical_bound"]["missing_job_retired_count"], 1,
        "op 801 must still be retired under binding_revision=2"
    );
    assert_eq!(
        triage_resurfaced["buckets"]["historical_bound"]["retired_acknowledged_count"], 0,
        "advancing binding_revision must automatically invalidate prior retired_binding_acknowledged"
    );
    let preview_resurfaced = store
        .preview_acknowledge_batch(&cfg, BulkAckBucket::Retired404, None, None)
        .unwrap();
    assert_eq!(preview_resurfaced["matched_count"], 1);
    assert_eq!(preview_resurfaced["operation_ids"], json!([801]));

    // Automatic resurface 2: if retirement clears (consecutive_404=0 on same binding_revision=1),
    // retired_acknowledged MUST be false and item MUST NOT be hidden by --hide-retired.
    store
        .db
        .execute("UPDATE operations SET binding_revision=1 WHERE id=801", [])
        .unwrap();
    store
        .db
        .execute(
            "UPDATE read_state SET binding_revision=1, resource='801:1' WHERE operation_id=801",
            [],
        )
        .unwrap();
    let mut pol_cleared = pol801;
    pol_cleared["reconciliation"]["consecutive_404"] = json!(0);
    store
        .db
        .execute(
            "UPDATE operation_evidence SET policy=?1 WHERE operation_id=801",
            [pol_cleared.to_string()],
        )
        .unwrap();
    let triage_cleared = store
        .uncertainty_triage_filtered(
            &cfg,
            TriageFilter {
                hide_retired: true,
                ..TriageFilter::default()
            },
        )
        .unwrap();
    assert_eq!(
        triage_cleared["buckets"]["historical_bound"]["missing_job_retired_count"],
        0
    );
    assert_eq!(
        triage_cleared["buckets"]["historical_bound"]["retired_acknowledged_count"],
        0
    );
    assert!(
        triage_cleared["buckets"]["historical_bound"]["sample_operation_ids"]
            .as_array()
            .unwrap()
            .contains(&json!(801)),
        "clearing retirement must resurface Op 801 even under --hide-retired"
    );
}

#[test]
fn wave4_r1_w4_06_07_retired_ack_o1_writer_lock_and_unacknowledged_filters() {
    use crate::config::{CountLimit, Mode, ParticipationMode};
    use crate::store::{BulkAckBucket, OperationsFilter, TriageFilter};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn run_apply_with_backlog(unrelated_answers: i64) -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        cfg.capabilities.answer.mode = Mode::Active;
        cfg.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
        cfg.capabilities
            .answer
            .participation
            .max_unresolved_operations = CountLimit::Unbounded;
        cfg.capabilities.mine.mode = Mode::Active;
        cfg.capabilities.mine.participation.mode = ParticipationMode::ParticipationFirst;
        cfg.capabilities
            .mine
            .participation
            .max_unresolved_operations = CountLimit::Bounded(4);
        let mut store = Store::open(&cfg).unwrap();
        store.set_authority_epoch(1).unwrap();
        store.runtime_state(&cfg, false).unwrap();
        let mine_rev = cfg.lane_revision(crate::capability::LaneId::Mine).unwrap();
        let ans_rev = cfg
            .lane_revision(crate::capability::LaneId::Answer)
            .unwrap();
        let at = crate::store::now();
        store
            .db
            .execute(
                "UPDATE control SET paused=0, generation=1 WHERE singleton=1",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE lane_control SET paused=0, control_revision=1 WHERE lane IN ('answer','mine')",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE runtime_state SET lane_participation=?1 WHERE singleton=1",
                [json!({
                    "challenge_provenance": {
                        "answer": {
                            "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": ans_rev},
                            "request_sequence": 1
                        },
                        "mine": {
                            "stamp": {"account_generation": 1, "lane_control_revision": 1, "authority_epoch": 1, "lane_config_revision": mine_rev},
                            "request_sequence": 1
                        }
                    }
                })
                .to_string()],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('answer',1,1,1,?1,?1,200,?1,0,'fp200','{}'),
                        ('mine',1,1,1,?1,?1,200,?1,0,'fp200','{}')",
                [at - 5],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,started_at,finished_at,last_http_success_at,last_success_at,status,local_next_at,server_not_before,retained_conservative_floor)
                 VALUES ('account','identity','account:identity',0,0,0,?1,?1,?1,?1,200,0,0,0)",
                [at - 10],
            )
            .unwrap();
        let retired_pol = json!({
            "reconciliation": {
                "binding_revision": 1,
                "bound_since": at - 15 * 86_400,
                "first_observed_at": at - 15 * 86_400,
                "consecutive_404": 2,
                "last_result_at": at - 60,
                "last_status": 404,
                "observer_authority_epoch": 1,
                "active_request_sequence": null
            }
        })
        .to_string();
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,job_id,request,generation,revision,binding_revision,created_at,updated_at)
                 VALUES (801,'mine','150:ret','unknown','job-ret-801','{\"solver\":{\"kind\":\"mine\",\"epoch\":150}}',1,?2,1,?1,?1)",
                params![at - 15 * 86_400, &mine_rev],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO operation_evidence(operation_id,policy,observed_at) VALUES (801,?1,?2)",
                params![retired_pol, at - 60],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
                 VALUES ('mine','job','801:1',801,1,0,4,0,?1,?1,404,?2,0,0)",
                params![at - 60, at + 60],
            )
            .unwrap();
        // Seed unrelated Answer backlog (not Mine!).
        store.db.execute_batch("BEGIN").unwrap();
        for i in 1..=unrelated_answers {
            let id = 10_000 + i;
            store
                .db
                .execute(
                    "INSERT INTO operations(id,kind,work_key,state,request,generation,revision,binding_revision,created_at,updated_at)
                     VALUES (?1,'answer',?2,'unknown','{\"solver\":{\"kind\":\"answer\",\"epoch\":120}}',1,'rev',1,?3,?3)",
                    params![id, format!("120:ans-{id}"), at - 3600],
                )
                .unwrap();
        }
        store.db.execute_batch("COMMIT").unwrap();

        let plan = Store::preselect_ack_plan_for_config(
            &cfg,
            BulkAckBucket::Retired404,
            Some(crate::capability::LaneId::Mine),
            None,
        )
        .unwrap();

        let steps = Arc::new(AtomicU64::new(0));
        let hook_steps = Arc::clone(&steps);
        crate::os::sqlite::install_progress_handler(
            &store.db,
            10,
            Box::new(move || {
                hook_steps.fetch_add(10, Ordering::Relaxed);
                false
            }),
        );
        let applied = store
            .acknowledge_historical_batch_with_plan(
                &cfg,
                Some(crate::capability::LaneId::Mine),
                None,
                plan,
            )
            .unwrap();
        crate::os::sqlite::clear_progress_handler(&store.db);
        assert_eq!(applied["applied"], 1);
        assert_eq!(applied["operation_ids"], json!([801]));

        // W4-07: while Op 801 stays dynamically retired & revision-matched, BOTH
        // `recover triage --unacknowledged` and `operations list --outstanding --unacknowledged`
        // must exclude Op 801; once retirement clears, Op 801 must resurface in BOTH!
        if unrelated_answers == 20 {
            let tr_unack = store
                .uncertainty_triage_filtered(
                    &cfg,
                    TriageFilter {
                        lane: Some(crate::capability::LaneId::Mine),
                        unacknowledged: true,
                        ..TriageFilter::default()
                    },
                )
                .unwrap();
            assert_eq!(
                tr_unack["total_unresolved"], 0,
                "triage --unacknowledged must exclude acked retired op: {tr_unack}"
            );
            let ops_unack = store
                .operations_list_query(
                    &cfg,
                    OperationsFilter {
                        kind: Some(crate::capability::LaneId::Mine),
                        outstanding: true,
                        unacknowledged: true,
                        limit: 50,
                        ..OperationsFilter::default()
                    },
                )
                .unwrap();
            assert!(
                ops_unack["operations"].as_array().unwrap().is_empty(),
                "operations list --outstanding --unacknowledged must exclude acked retired op: {ops_unack}"
            );

            // Clear retirement (consecutive_404 = 0) -> Op 801 MUST resurface in BOTH!
            let pol_raw: String = store
                .db
                .query_row(
                    "SELECT policy FROM operation_evidence WHERE operation_id=801",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut pol: Value = serde_json::from_str(&pol_raw).unwrap();
            pol["reconciliation"]["consecutive_404"] = json!(0);
            store
                .db
                .execute(
                    "UPDATE operation_evidence SET policy=?1 WHERE operation_id=801",
                    [pol.to_string()],
                )
                .unwrap();
            let tr_resurf = store
                .uncertainty_triage_filtered(
                    &cfg,
                    TriageFilter {
                        lane: Some(crate::capability::LaneId::Mine),
                        unacknowledged: true,
                        ..TriageFilter::default()
                    },
                )
                .unwrap();
            assert_eq!(
                tr_resurf["total_unresolved"], 1,
                "clearing retirement must resurface Op 801 in triage --unacknowledged"
            );
            let ops_resurf = store
                .operations_list_query(
                    &cfg,
                    OperationsFilter {
                        kind: Some(crate::capability::LaneId::Mine),
                        outstanding: true,
                        unacknowledged: true,
                        limit: 50,
                        ..OperationsFilter::default()
                    },
                )
                .unwrap();
            let resurf_ids: Vec<i64> = ops_resurf["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["operation_id"].as_i64().unwrap())
                .collect();
            assert_eq!(
                resurf_ids,
                vec![801],
                "clearing retirement must resurface Op 801 in operations list --outstanding --unacknowledged"
            );
        }

        steps.load(Ordering::Relaxed)
    }

    // W4-06: Writer-locked SQLite VM steps must remain O(1) across 20 vs 500 unrelated Answer rows!
    let steps_small = run_apply_with_backlog(20);
    let steps_large = run_apply_with_backlog(500);
    assert!(
        steps_large <= steps_small.saturating_add(200),
        "writer-locked retired_404 apply scaled with unrelated Answer backlog: small={steps_small}, large={steps_large}"
    );
}

#[test]
fn wave1_request_activity_single_origin_projection_and_effective_policy_sanitization() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = crate::config::Config {
        state_dir: dir.path().join("state"),
        ..Default::default()
    };
    let store = Store::open(&cfg).unwrap();
    let started_at = now().saturating_sub(10);
    let sampled_at = now();
    store.set_authority_epoch(7).unwrap();
    let counter = crate::net::traffic::TrafficCounter::new(started_at);
    let generation = counter.generation();
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Logical,
        4,
    );
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Joined,
        2,
    );
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Dispatches,
        2,
    );
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Attempts,
        2,
    );
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Usable,
        4,
    );
    counter.record(
        generation,
        crate::protocol::ActivityKind::ChallengeDiscovery as usize,
        crate::net::traffic::Counter::Changed,
        2,
    );
    let snapshot = counter
        .snapshot(
            sampled_at,
            crate::protocol::CONTROLLER_ACTIVITY_SCOPE,
            &crate::protocol::ACTIVITY_KIND_NAMES,
            crate::net::traffic::PressureView::healthy(0),
        )
        .unwrap();

    // Single-origin runtime writes request_activity with NO origin_delivery / fallbacks.
    store
        .runtime_state_for_instance_with_diagnostics(
            &cfg,
            false,
            false,
            Some("inst-wave1"),
            None,
            None,
            Some(&snapshot),
            None,
        )
        .unwrap();

    // Also inject a dummy read_schedule sibling directly into raw runtime_policy to prove M5 strips BOTH siblings.
    let raw_policy: String = store
        .db
        .query_row(
            "SELECT policy FROM runtime_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut pol: Value = serde_json::from_str(&raw_policy).unwrap();
    pol["read_schedule"] = json!({"schema": 1, "entries": []});
    store
        .db
        .execute(
            "UPDATE runtime_policy SET policy=?1 WHERE singleton=1",
            [pol.to_string()],
        )
        .unwrap();

    // Verbose status & reads carry top-level request_activity with per-kind rows, while effective_runtime.policy strips both siblings.
    let status = store.status(&cfg).unwrap();
    assert!(
        status["effective_runtime"]["policy"]
            .get("request_activity")
            .is_none(),
        "effective_runtime.policy must strip request_activity"
    );
    assert!(
        status["effective_runtime"]["policy"]
            .get("read_schedule")
            .is_none(),
        "effective_runtime.policy must strip read_schedule"
    );
    assert!(
        status["effective_runtime"]["policy"]
            .get("process")
            .is_some(),
        "legacy runtime_policy members must remain intact"
    );
    assert_eq!(
        status["request_activity"]["window_15m"]["rows"][0]["kind"],
        "challenge_discovery"
    );
    assert_eq!(
        status["request_activity"]["window_15m"]["rows"][0]["logical"],
        4
    );
    assert_eq!(
        status["request_activity"]["window_15m"]["rows"][0]["joined"],
        2
    );

    let reads = crate::health::reads_projection(&cfg).unwrap();
    assert_eq!(
        reads["request_activity"]["window_15m"]["rows"][0]["kind"],
        "challenge_discovery"
    );

    // Health summary & compact health emit aggregate totals only (no per-kind rows).
    let summary = crate::health::summary_report(&status);
    assert_eq!(summary["request_activity"]["window_15m"]["logical"], 4);
    assert!(
        summary["request_activity"]["window_15m"]
            .get("rows")
            .is_none(),
        "health summary must omit per-kind rows"
    );
    let mut compact = status.clone();
    crate::health::compact_diagnostics(&mut compact);
    assert_eq!(compact["request_activity"]["window_15m"]["logical"], 4);
    assert!(
        compact["request_activity"]["window_15m"]
            .get("rows")
            .is_none(),
        "compact health must omit per-kind rows"
    );

    // Enriching a synthetic status payload with raw effective_runtime.policy siblings must strip them and never fall back.
    let mut polluted = status.clone();
    polluted.as_object_mut().unwrap().remove("request_activity");
    polluted["effective_runtime"]["policy"]["request_activity"] =
        serde_json::to_value(&snapshot).unwrap();
    polluted["effective_runtime"]["policy"]["read_schedule"] = json!({"schema": 1});
    let mut enriched = polluted.clone();
    crate::health::enrich_status(&mut enriched, crate::health::Options::default(), sampled_at);
    assert!(
        enriched["effective_runtime"]["policy"]
            .get("request_activity")
            .is_none()
    );
    assert!(
        enriched["effective_runtime"]["policy"]
            .get("read_schedule")
            .is_none()
    );
    assert!(
        enriched.get("request_activity").is_none(),
        "enrich_status must not resurrect request_activity from raw effective_runtime.policy"
    );

    // Stopped controller suppresses top-level request_activity across status and reads.
    store
        .db
        .execute(
            "UPDATE runtime_state SET controller_stopped=1 WHERE singleton=1",
            [],
        )
        .unwrap();
    let stopped_status = store.status(&cfg).unwrap();
    assert!(stopped_status.get("request_activity").is_none());
    assert!(
        stopped_status["effective_runtime"]["policy"]
            .get("request_activity")
            .is_none()
    );
    let stopped_reads = crate::health::reads_projection(&cfg).unwrap();
    assert!(stopped_reads.get("request_activity").is_none());
}

#[test]
fn wave2_partial_class_ephemeral_traversal_129_blocked_head_and_reopen() {
    let (_dir, store) = fixture();
    let cfg = Config::default();

    // Seed 129 blocked receipt rows at IDs 101..=229 above an eligible Job row at ID 100.
    // This forces >2 pages of `LIMIT 64` scanning to reach the opposite-class eligible row (H3).
    store
        .db
        .execute(
            "INSERT INTO operations(id,kind,work_key,state,job_id,request,created_at,updated_at,generation,revision,next_at)
             VALUES (100,'answer','200:job','queued','job-100','{\"solver\":{\"epoch\":200}}',1000,1000,1,'r',0)",
            [],
        )
        .unwrap();
    for id in 101i64..=229 {
        let txid = format!("0x{:064x}", id);
        store
            .db
            .execute(
                "INSERT INTO operations(id,kind,work_key,state,txid,request,created_at,updated_at,generation,revision,next_at)
                 VALUES (?1,'answer',?2,'included_pending',?3,'{\"solver\":{\"epoch\":200}}',1000,1000,1,'r',0)",
                rusqlite::params![id, format!("200:rcpt:{id}"), txid],
            )
            .unwrap();
    }

    // Aggregate blocked mask (bit 7) must skip selection with ZERO persisted cursor writes (H1).
    let mut pass = crate::store::ReconciliationPass::default();
    let mut eph = crate::runtime::read_planner::EphemeralPartialTraversal::default();
    let agg_mask = 1u8 << 7;
    let empty = store
        .reconciliation_plan_filtered(&cfg, LaneId::Answer, &mut pass, agg_mask, Some(&mut eph))
        .unwrap();
    assert!(empty.is_empty());
    let head_cursor_before: Option<String> = store
        .db
        .query_row(
            "SELECT cursor FROM schedule WHERE kind='reconciliation:head:answer'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert!(head_cursor_before.is_none());

    // Partial-class block on Receipt (bit 5): Job (bit 4) stays open.
    // Bounded LIMIT 64 pages advance ONLY ephemeral continuation cursors across calls until ID 100 is found.
    let receipt_blocked = 1u8 << crate::runtime::read_adapter::CLASS_RECEIPT;
    let mut found_job = None;
    for _ in 0..4 {
        let batch = store
            .reconciliation_plan_filtered(
                &cfg,
                LaneId::Answer,
                &mut pass,
                receipt_blocked,
                Some(&mut eph),
            )
            .unwrap();
        if let Some((op, _)) = batch.into_iter().find(|(op, _)| op.id == 100) {
            found_job = Some(op);
            break;
        }
    }
    let found_job = found_job.expect(
        "ephemeral partial-class traversal must reach Job ID 100 past 129 blocked receipts",
    );
    assert_eq!(found_job.job_id.as_deref(), Some("job-100"));

    // Persisted head_cursor / recent_cursor must remain untouched during partial-class pressure.
    let head_cursor_during: Option<String> = store
        .db
        .query_row(
            "SELECT cursor FROM schedule WHERE kind='reconciliation:head:answer'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert!(
        head_cursor_during.is_none(),
        "partial-class traversal must NOT persist head_cursor past blocked receipts"
    );

    // Reopening Receipt (`blocked_mask = 0`) resets ephemeral state and immediately selects newest receipt ID 229.
    let reopened = store
        .reconciliation_plan_filtered(&cfg, LaneId::Answer, &mut pass, 0, Some(&mut eph))
        .unwrap();
    assert_eq!(reopened.first().map(|(op, _)| op.id), Some(229));
    assert_eq!(eph.recent_continuation_cursor, 0);
}

#[test]
fn wave6_read_schedule_validation_size_bounds_and_out_of_band_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config {
        state_dir: dir.path().join("state"),
        ..crate::config::Config::default()
    };
    cfg.capabilities.answer.mode = crate::config::Mode::Active;
    cfg.capabilities.judge.mode = crate::config::Mode::Active;
    cfg.capabilities.mine.mode = crate::config::Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.mine.schedule.poll_seconds = 300;
    let store = Store::open(&cfg).unwrap();
    store.set_authority_epoch(7).unwrap();
    store.db.execute("UPDATE control SET paused=0", []).unwrap();
    store
        .db
        .execute("UPDATE lane_control SET paused=0", [])
        .unwrap();
    let control = store.control().unwrap();
    let ans_lc = store.lane_control(LaneId::Answer).unwrap();
    let jdg_lc = store.lane_control(LaneId::Judge).unwrap();
    let min_lc = store.lane_control(LaneId::Mine).unwrap();
    let ans_rev = cfg.lane_revision(LaneId::Answer).unwrap();
    let jdg_rev = cfg.lane_revision(LaneId::Judge).unwrap();
    let min_rev = cfg.lane_revision(LaneId::Mine).unwrap();

    // Worst-case legal 3-lane ReadScheduleSnapshot must stay strictly <= 4 KiB (spec ~1,291 B).
    let max_snap = crate::store::ReadScheduleSnapshot {
        schema: crate::store::READ_SCHEDULE_SCHEMA,
        sampled_at: i64::MAX,
        lanes: vec![
            crate::store::ReadScheduleLane {
                lane: "answer".into(),
                control_revision: i64::MAX,
                config_revision: ans_rev.clone(),
                source_seq: Some(u64::MAX),
                source_at: i64::MAX - 200,
                evidence_until: i64::MAX - 100,
                ordinary_at: i64::MAX - 150,
                wake_at: Some(i64::MAX - 10),
                reason: "settled".into(),
                paired: true,
                historical_count: u16::MAX,
                earliest_historical_recheck_at: Some(i64::MAX),
            },
            crate::store::ReadScheduleLane {
                lane: "judge".into(),
                control_revision: i64::MAX,
                config_revision: jdg_rev.clone(),
                source_seq: None,
                source_at: i64::MAX - 200,
                evidence_until: i64::MAX - 100,
                ordinary_at: i64::MAX - 150,
                wake_at: Some(i64::MAX - 10),
                reason: "empty".into(),
                paired: false,
                historical_count: u16::MAX,
                earliest_historical_recheck_at: Some(i64::MAX),
            },
            crate::store::ReadScheduleLane {
                lane: "mine".into(),
                control_revision: i64::MAX,
                config_revision: min_rev.clone(),
                source_seq: Some(u64::MAX),
                source_at: i64::MAX - 200,
                evidence_until: i64::MAX - 100,
                ordinary_at: i64::MAX - 150,
                wake_at: Some(i64::MAX - 10),
                reason: "settled".into(),
                paired: true,
                historical_count: u16::MAX,
                earliest_historical_recheck_at: Some(i64::MAX),
            },
        ],
    };
    assert!(max_snap.validate());
    let encoded_len = serde_json::to_vec(&max_snap).unwrap().len();
    assert!(
        encoded_len <= crate::store::MAX_READ_SCHEDULE_BYTES,
        "worst-case read_schedule {encoded_len} B must be <= 4096 B"
    );

    // M7 validation checks: Answer/Mine settled require non-null source_seq; Judge empty requires None;
    // ordinary requires null source_seq / wake_at and zero source_at / evidence_until.
    let mut bad_missing_seq = max_snap.clone();
    bad_missing_seq.lanes[0].source_seq = None;
    assert!(!bad_missing_seq.validate());
    let mut bad_judge_seq = max_snap.clone();
    bad_judge_seq.lanes[1].source_seq = Some(1);
    assert!(!bad_judge_seq.validate());

    // Seed initial runtime_state + origin_delivery marker, then verify out-of-band
    // `update_read_schedule_only` updates `read_schedule` WITHOUT overwriting `origin_delivery`.
    let delivery_marker = crate::net::origins::OriginDeliverySnapshot {
        enabled: true,
        policy_revision: "rev-preserve".into(),
        configured_origins: 1,
        preferred_index: 0,
        last_switch_at: None,
        preference_until: None,
        last_switch_reason: None,
        failover_count: 0,
        last_failover_at: None,
        logical_requests_attempting_fallback: 0,
        usable_fallback_completions: 0,
        origins: vec![crate::net::origins::OriginEndpointStatus {
            index: 0,
            role: crate::net::origins::OriginRole::Primary,
            last_success_at: Some(now()),
            last_failure_at: None,
            last_failure_reason: None,
            last_endpoint_class: None,
            usable_completions: 1,
        }],
    };
    store
        .runtime_state_for_instance_with_diagnostics(
            &cfg,
            false,
            false,
            Some("inst-w6"),
            Some(&delivery_marker),
            None,
            None,
            None,
        )
        .unwrap();

    // Seed live observations matching Answer (answered=true), Mine (completed op), Judge (atomic empty).
    let t0 = now();
    let ans_stamp = crate::store::LaneObservationStamp {
        authority_epoch: 7,
        generation: control.generation,
        request_sequence: 42,
        started_at: t0 - 10,
        completed_at: t0 - 10,
    };
    store
        .seed_lane_observation_for_test(
            LaneId::Answer,
            ans_stamp,
            crate::store::LaneObservation {
                epoch: 223,
                answered: true,
                fingerprint: "fp-223",
                challenge: &json!({"epoch": 223, "answered": true}),
            },
        )
        .unwrap();
    let mine_stamp = crate::store::LaneObservationStamp {
        request_sequence: 43,
        ..ans_stamp
    };
    store
        .seed_lane_observation_for_test(
            LaneId::Mine,
            mine_stamp,
            crate::store::LaneObservation {
                epoch: 223,
                answered: true,
                fingerprint: "fp-223",
                challenge: &json!({"epoch": 223, "answered": true}),
            },
        )
        .unwrap();
    let mine_tx = format!("{:064x}", 77);
    store
        .db
        .execute(
            "INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
             VALUES (77, 'mine', '223:fp-223', ?3, 'confirmed', '{}', ?1, ?1, ?2, 1)",
            params![t0 - 15, control.generation, mine_tx],
        )
        .unwrap();
    let jdg_adm = crate::store::AdmissionStampSnapshot {
        account_generation: control.generation,
        lane_control_revision: jdg_lc.control_revision,
        authority_epoch: 7,
        lane_config_revision: jdg_rev.clone(),
    };
    store
        .record_lane_participation(
            LaneId::Judge,
            &jdg_adm,
            &json!({
                "observed_at": t0 - 10,
                "valid_until": t0 + 110,
                "completeness": "complete",
                "observed_opportunities": 0,
                "eligible_candidates": 0
            }),
        )
        .unwrap();

    let live_snap = crate::store::ReadScheduleSnapshot {
        schema: crate::store::READ_SCHEDULE_SCHEMA,
        sampled_at: t0,
        lanes: vec![
            crate::store::ReadScheduleLane {
                lane: "answer".into(),
                control_revision: ans_lc.control_revision,
                config_revision: ans_rev.clone(),
                source_seq: Some(42),
                source_at: t0 - 10,
                evidence_until: t0 + 110,
                ordinary_at: t0 + 60,
                wake_at: Some(t0 + 180),
                reason: "settled".into(),
                paired: true,
                historical_count: 1,
                earliest_historical_recheck_at: Some(t0 + 200),
            },
            crate::store::ReadScheduleLane {
                lane: "judge".into(),
                control_revision: jdg_lc.control_revision,
                config_revision: jdg_rev.clone(),
                source_seq: None,
                source_at: t0 - 10,
                evidence_until: t0 + 110,
                ordinary_at: t0 + 40,
                wake_at: Some(t0 + 85),
                reason: "empty".into(),
                paired: false,
                historical_count: 0,
                earliest_historical_recheck_at: None,
            },
            crate::store::ReadScheduleLane {
                lane: "mine".into(),
                control_revision: min_lc.control_revision,
                config_revision: min_rev.clone(),
                source_seq: Some(43),
                source_at: t0 - 10,
                evidence_until: t0 + 110,
                ordinary_at: t0 + 60,
                wake_at: Some(t0 + 180),
                reason: "settled".into(),
                paired: true,
                historical_count: 0,
                earliest_historical_recheck_at: None,
            },
        ],
    };
    assert!(live_snap.validate());
    let mut bad_paired_ev = live_snap.clone();
    bad_paired_ev.lanes[2].evidence_until = t0 + 109;
    assert!(!bad_paired_ev.validate());

    // Wrong authority/instance/generation must be rejected cleanly.
    assert!(
        !store
            .update_read_schedule_only("wrong-inst", 7, control.generation, Some(&live_snap))
            .unwrap()
    );
    assert!(
        !store
            .update_read_schedule_only("inst-w6", 8, control.generation, Some(&live_snap))
            .unwrap()
    );
    assert!(
        store
            .update_read_schedule_only("inst-w6", 7, control.generation, Some(&live_snap))
            .unwrap()
    );

    // Raw `origin_delivery` must remain completely untouched by out-of-band `read_schedule` write!
    let raw_pol: String = store
        .db
        .query_row(
            "SELECT policy FROM runtime_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let pol_val: Value = serde_json::from_str(&raw_pol).unwrap();
    assert_eq!(
        pol_val["origin_delivery"]["policy_revision"],
        "rev-preserve"
    );
    assert!(pol_val.get("read_schedule").is_some());

    // Relative guidance files in metadata-only `effective_config` must NOT cause
    // `status` / `reads_projection` to fail when `policy["lane_revisions"]` matches.
    let mut pol_rel = pol_val.clone();
    pol_rel["capabilities"]["answer"]["model"]["core_guidance_file"] =
        json!("nonexistent-relative-answer-core.md");
    pol_rel["capabilities"]["judge"]["model"]["core_guidance_file"] =
        json!("nonexistent-relative-judge-core.md");
    store
        .db
        .execute(
            "UPDATE runtime_policy SET policy=?1 WHERE singleton=1",
            [serde_json::to_string(&pol_rel).unwrap()],
        )
        .unwrap();

    // Public `status` and `reads` project qualified scheduled_idle AND strip `read_schedule` from `effective_runtime.policy`.
    let status = store.status(&cfg).unwrap();
    assert!(
        status["effective_runtime"]["policy"]
            .get("read_schedule")
            .is_none(),
        "M5: effective_runtime.policy must strip read_schedule"
    );
    assert_eq!(
        status["work"]["answer"]["observation_schedule"]["state"],
        "scheduled_idle"
    );
    assert_eq!(
        status["work"]["answer"]["observation_schedule"]["reason"],
        "settled"
    );
    assert_eq!(
        status["work"]["answer"]["observation_schedule"]["no_dispatch_authority"],
        true
    );
    assert_eq!(
        status["work"]["judge"]["observation_schedule"]["state"],
        "scheduled_idle"
    );
    assert_eq!(
        status["work"]["judge"]["observation_schedule"]["reason"],
        "empty"
    );
    assert_eq!(
        status["work"]["mine"]["observation_schedule"]["state"],
        "scheduled_idle"
    );

    let reads = store.reads_projection().unwrap();
    let rs_arr = reads["read_schedule"]
        .as_array()
        .expect("reads read_schedule array");
    assert_eq!(rs_arr.len(), 3);
    assert_eq!(rs_arr[0]["lane"], "answer");
    assert_eq!(rs_arr[0]["historical_count"], 1);
    assert_eq!(rs_arr[0]["paired"], true);

    // Breaking Answer's proof (`answered=false`) must drop BOTH paired Answer and paired Mine while keeping solo Judge!
    store
        .db
        .execute(
            "UPDATE lane_observations SET answered=0 WHERE lane='answer'",
            [],
        )
        .unwrap();
    let status_after_unanswered = store.status(&cfg).unwrap();
    assert!(
        status_after_unanswered["work"]["answer"]
            .get("observation_schedule")
            .is_none()
    );
    assert!(
        status_after_unanswered["work"]["mine"]
            .get("observation_schedule")
            .is_none(),
        "paired Mine must drop when paired Answer fails qualification"
    );
    assert_eq!(
        status_after_unanswered["work"]["judge"]["observation_schedule"]["state"],
        "scheduled_idle"
    );

    // R1-07: Historical-only `read_schedule` entry (`wake_at: None`, `reason: "ordinary"`,
    // `historical_count: 1`, `earliest_historical_recheck_at: Some(...)`) MUST qualify in
    // `reads_projection().read_schedule` while NOT emitting `observation_schedule` on `status`
    // or promoting `health` to `scheduled_idle`.
    let hist_only = crate::store::ReadScheduleSnapshot {
        schema: crate::store::READ_SCHEDULE_SCHEMA,
        sampled_at: t0,
        lanes: vec![crate::store::ReadScheduleLane {
            lane: "judge".into(),
            control_revision: jdg_lc.control_revision,
            config_revision: jdg_rev.clone(),
            source_seq: None,
            source_at: 0,
            evidence_until: 0,
            ordinary_at: t0 + 90,
            wake_at: None,
            reason: "ordinary".into(),
            paired: false,
            historical_count: 1,
            earliest_historical_recheck_at: Some(t0 + 300),
        }],
    };
    assert!(hist_only.validate());
    assert!(
        store
            .update_read_schedule_only("inst-w6", 7, control.generation, Some(&hist_only))
            .unwrap()
    );
    let reads_hist = store.reads_projection().unwrap();
    let hist_arr = reads_hist["read_schedule"]
        .as_array()
        .expect("R1-07: historical-only read_schedule entry must qualify in reads");
    assert_eq!(hist_arr.len(), 1);
    assert_eq!(hist_arr[0]["lane"], "judge");
    assert_eq!(hist_arr[0]["state"], "ordinary");
    assert_eq!(hist_arr[0]["historical_count"], 1);
    assert_eq!(hist_arr[0]["earliest_historical_recheck_at"], t0 + 300);

    let st_hist = store.status(&cfg).unwrap();
    assert!(
        st_hist["work"]["judge"]
            .get("observation_schedule")
            .is_none(),
        "R1-07: historical-only read_schedule entry must NOT promote work.observation_schedule"
    );
    let mut h_hist = st_hist.clone();
    crate::health::enrich_status(&mut h_hist, crate::health::Options::default(), t0);
    assert_ne!(
        h_hist["work"]["judge"]["refresh"]["state"], "scheduled_idle",
        "R1-07: historical-only read_schedule entry must NOT promote health to scheduled_idle"
    );
}
