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
