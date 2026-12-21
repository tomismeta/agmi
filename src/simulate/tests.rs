use super::reconstruct::{read_cli_guidance_file, reconstruct_inputs};
use super::report::{
    ComparisonVerdict, SlotTelemetry, TelemetryStage, classify_comparison, extract_failed_slot,
};
use super::runner::{
    CLEANUP_TEST_LOCK, SIMULATE_CLEANUP_TIMEOUT, simulate_answer_batch_with_cleanup_timeout,
    simulate_answer_batch_with_runner, simulate_answer_with_cleanup_timeout,
    simulate_answer_with_runner,
};
use super::*;
use crate::answerloop::{
    BUNDLED_SELECT_GUIDANCE, PresentationOrder, SelectChoice, SelectReasonCode, SlotDecision,
    SlotExecution, SlotOutcome, Stage, StopReason, deterministic_presentation_order,
};
use crate::capability::LaneId;
use crate::config::{
    AnswerLoopConfig, Config, Harness, MAX_ANSWERLOOP_GUIDANCE_BYTES, MAX_GUIDANCE_BYTES, Mode,
};
use crate::fs_util::sha256_hex;
use crate::solver::SolverResult;
use crate::solver::contract::{
    AnswerArtifact, NativeArtifact, NativeAttemptCompletion, NativeCompletion, NativeExecution,
    NativeOutcome, NativePhase, NativeReasonCode, NativeRequest, SelectArtifact,
};
use crate::store::answerloop::{
    AnswerLoopRunDraft, AnswerLoopSlotOutcome, AnswerLoopSlotReservation,
};
use crate::store::{
    AccountAdmissionGuard, AccountLock, AdmissionStampSnapshot, LaneAdmissionContext,
    LaneAdmissionGuard, Store, now,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

fn sim_fixture() -> (tempfile::TempDir, Config, i64, i64) {
    let dir = tempfile::tempdir().unwrap();
    let cred_path = dir.path().join("cred.txt");
    std::fs::write(&cred_path, "dummy-secret").unwrap();
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.network.address = "0x1111111111111111111111111111111111111111".into();
    config.network.credential_file = cred_path;
    config.network.chain = format!(
        "sim-{}",
        &sha256_hex(dir.path().as_os_str().as_encoded_bytes())[..16]
    );
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.model.core_guidance = "Answer with rigor.".into();
    config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        run_timeout_seconds: Some(600),
        ..AnswerLoopConfig::default()
    });
    let (_lock, mut store) = AccountLock::acquire(&config).unwrap();
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    store.set_paused(false, &account).unwrap();
    store.set_authority_epoch(1).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

    let stamp = AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
    };
    let loop_req = json!({
        "epoch": 51,
        "solver": {
            "id": "loop-51",
            "kind": "answer",
            "epoch": 51,
            "min_chars": 10,
            "max_chars": 500,
            "words": ["state", "journal"],
            "history": ["Prior epoch state and journal entry."],
            "core_guidance": "stripped",
            "guidance": "stripped"
        }
    });
    let policy = json!({"lane_revision": stamp.lane_config_revision});
    let (op_loop, bind_loop) = store
        .begin_answerloop_preparation(
            &config,
            &account,
            &gate,
            &stamp,
            AnswerLoopRunDraft {
                work_key: "51:loop",
                epoch: 51,
                request: &loop_req,
                frozen_request_json: &serde_json::to_string(&loop_req).unwrap(),
                core_guidance: "Historical loop core guidance.",
                user_guidance: "Historical loop user guidance.",
                sharpen_guidance: "Historical loop sharpen guidance.",
                select_guidance: "Historical loop select guidance.",
                rubric: "Historical loop rubric.",
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
        .unwrap();
    let s0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind_loop,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-sim-0",
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                LaneAdmissionContext {
                    config: &config,
                    account: &account,
                    lane_guard: &gate,
                    stamp: &stamp,
                },
                &bind_loop,
                s0,
                now() + 60,
            )
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind_loop,
            AnswerLoopSlotOutcome {
                slot_id: s0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Historical AnswerLoop state and journal winner."),
                select_rationale: None,
            },
        )
        .unwrap();
    store
        .commit_answerloop_winner(
            &config,
            &bind_loop,
            s0,
            StopReason::PlanCompleted,
            &json!({}),
        )
        .unwrap();
    let generation = store.control().unwrap().generation;
    drop(gate);
    drop(account);
    drop(store);
    drop(_lock);

    let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE operations SET state='final' WHERE id=?1",
        [op_loop.id],
    )
    .unwrap();
    let native_req = json!({
        "epoch": 50,
        "solver": {
            "id": "native-50",
            "kind": "answer",
            "epoch": 50,
            "min_chars": 10,
            "max_chars": 500,
            "words": ["state", "journal"],
            "history": ["Prior epoch state and journal entry."],
            "core_guidance": "Historical native core guidance.",
            "guidance": "Historical native user guidance."
        }
    });
    let native_payload = json!({"answer": "Historical native state and journal answer."});
    db.execute(
        "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
         VALUES('answer','50:native','final',?1,?2,?3,?4,0,1,1)",
        params![
            serde_json::to_string(&native_req).unwrap(),
            serde_json::to_string(&native_payload).unwrap(),
            generation,
            stamp.lane_config_revision,
        ],
    )
    .unwrap();
    let native_id = db.last_insert_rowid();
    drop(db);
    (dir, config, native_id, op_loop.id)
}

fn fake_ok_answer(text: &str) -> NativeCompletion {
    NativeCompletion {
        result: Ok(NativeArtifact::Answer(AnswerArtifact::from_test(
            SolverResult {
                answer: Some(text.into()),
                score: None,
                reasoning: None,
                provider: "test".into(),
                model: "openai/test".into(),
                run_id: "sim-run".into(),
            },
        ))),
        evidence: NativeAttemptCompletion {
            phase: NativePhase::ArtifactValidation,
            execution: NativeExecution::Completed,
            outcome: NativeOutcome::Captured,
            reason_code: NativeReasonCode::Captured,
            grade_failure: None,
            select_failure: None,
            process_failure: None,
            collected_at: Some(now()),
            preflight_started_at: Some(now()),
            inference_spawned_at: Some(now()),
            reported: Default::default(),
            cancellation: Default::default(),
        },
        diagnostics: Default::default(),
    }
}

fn fake_ok_select(choice: SelectChoice) -> NativeCompletion {
    let (reason_code, grade_a, grade_b) = match choice {
        SelectChoice::A => (SelectReasonCode::StrongerMechanism, 3, 2),
        SelectChoice::B => (SelectReasonCode::StrongerMechanism, 2, 3),
        SelectChoice::Tie => (SelectReasonCode::TieEquivalent, 2, 2),
    };
    NativeCompletion {
        result: Ok(NativeArtifact::Select(SelectArtifact {
            choice,
            reason_code,
            grade_a,
            grade_b,
            preserves_rules_a: true,
            preserves_rules_b: true,
            rationale: "Selected draft explains concrete mechanism clearly.".into(),
            provider: "test".into(),
            model: "openai/test".into(),
            run_id: "sim-run".into(),
        })),
        evidence: NativeAttemptCompletion {
            phase: NativePhase::ArtifactValidation,
            execution: NativeExecution::Completed,
            outcome: NativeOutcome::Captured,
            reason_code: NativeReasonCode::Captured,
            grade_failure: None,
            select_failure: None,
            process_failure: None,
            collected_at: Some(now()),
            preflight_started_at: Some(now()),
            inference_spawned_at: Some(now()),
            reported: Default::default(),
            cancellation: Default::default(),
        },
        diagnostics: Default::default(),
    }
}

#[tokio::test]
async fn dry_run_and_confirmed_simulations_preserve_journal_and_enforce_start_from_rules() {
    let (dir, config, native_id, loop_id) = sim_fixture();
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
    let db_path = config.state_dir.join("state.sqlite3");
    let db_hash_before = sha256_hex(&std::fs::read(&db_path).unwrap());

    // 1. Dry-run on pre-AnswerLoop native op: ZERO model calls, explicit provenance labels.
    let mut called = 0u32;
    let dry = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| {
            called += 1;
            async { unreachable!("dry-run must never invoke solver") }
        },
    )
    .await
    .unwrap();
    assert_eq!(called, 0);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["submits_to_minepoa"], false);
    assert_eq!(dry["source_provenance"]["origin_kind"], "historical_native");
    assert_eq!(
        dry["source_provenance"]["core_guidance"],
        "historical_captured"
    );
    assert_eq!(
        dry["source_provenance"]["rubric"],
        "simulation_supplied_bundled"
    );

    // 2. --start-from submitted rejects --pitch-count / --pitch-model fail-closed.
    assert!(
        simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .is_err()
    );

    // 3. Confirmed --start-from fresh on historical AnswerLoop op: runs 2 pitches + select + sharpen + select + blind comparison!
    let mut pitch_calls = 0u32;
    let mut sharpen_calls = 0u32;
    let mut select_calls = 0u32;
    let res = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |req, _, _| {
            let resp = match req {
                NativeRequest::Answer(_) => {
                    pitch_calls += 1;
                    fake_ok_answer(&format!(
                        "Simulated pitch {pitch_calls} state and journal explanation."
                    ))
                }
                NativeRequest::Sharpen(_) => {
                    sharpen_calls += 1;
                    fake_ok_answer("Simulated sharpened state and journal explanation.")
                }
                NativeRequest::Select(sel_task) => {
                    assert_eq!(
                        sel_task.request().history,
                        vec!["Prior epoch state and journal entry."]
                    );
                    assert_eq!(
                        sel_task.request().guidance,
                        "Historical loop user guidance."
                    );
                    select_calls += 1;
                    fake_ok_select(SelectChoice::A)
                }
                NativeRequest::Grade(_) => unreachable!(),
            };
            async move { Ok(resp) }
        },
    )
    .await
    .unwrap();
    assert_eq!(pitch_calls, 2);
    assert_eq!(sharpen_calls, 1);
    assert_eq!(select_calls, 3); // pitch compare + sharpen compare + blind comparison vs historical submitted
    assert_eq!(res["stop_reason"], "plan_completed");
    assert_eq!(res["simulated_local_comparison"]["official_grade"], false);
    assert_eq!(res["simulated_local_comparison"]["execution"], "completed");
    assert!(res["simulated_local_comparison"]["observed_route"].is_object());
    let report_path = PathBuf::from(res["report_path"].as_str().unwrap());
    let report_json: Value = serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(
        report_json["simulated_local_comparison"]["execution"],
        "completed"
    );
    let counted_slots = report_json["slots"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|slot| matches!(slot["execution"].as_str(), Some("completed" | "unknown")))
        .count();
    let counted_cmp = usize::from(matches!(
        report_json["simulated_local_comparison"]["execution"].as_str(),
        Some("completed" | "unknown")
    ));
    assert_eq!(
        report_json["calls_used"].as_u64(),
        Some((counted_slots + counted_cmp) as u64)
    );
    for slot in report_json["slots"].as_array().unwrap() {
        let obs = &slot["observed_route"];
        assert!(obs.is_object(), "slot missing observed_route: {slot}");
        assert!(obs["model"].is_null(), "never echo requested model: {obs}");
        assert_eq!(obs["run_id"].as_str(), Some("sim-run"));
    }
    assert!(report_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&report_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 4. Confirmed --start-from submitted runs ZERO Pitch calls, only Sharpen + Select!
    let mut sub_pitch = 0u32;
    let mut sub_sharpen = 0u32;
    let mut sub_select = 0u32;
    let res_sub = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |req, _, _| {
            let resp = match req {
                NativeRequest::Answer(_) => {
                    sub_pitch += 1;
                    unreachable!("submitted mode must never run pitch")
                }
                NativeRequest::Sharpen(_) => {
                    sub_sharpen += 1;
                    fake_ok_answer("Sharpened submitted state and journal improvement.")
                }
                NativeRequest::Select(_) => {
                    sub_select += 1;
                    fake_ok_select(SelectChoice::B)
                }
                NativeRequest::Grade(_) => unreachable!(),
            };
            async move { Ok(resp) }
        },
    )
    .await
    .unwrap();
    assert_eq!(sub_pitch, 0);
    assert_eq!(sub_sharpen, 1);
    assert_eq!(sub_select, 1);
    let sub_report_path = PathBuf::from(res_sub["report_path"].as_str().unwrap());
    let sub_report: Value =
        serde_json::from_slice(&std::fs::read(&sub_report_path).unwrap()).unwrap();
    assert_eq!(sub_report["slots"][0]["stage"], "submitted_seed");
    assert_eq!(
        sub_report["slots"][0].get("observed_route"),
        Some(&Value::Null)
    );
    assert!(res_sub["simulated_local_comparison"].is_null());

    // 5. Production state.sqlite3 was NEVER modified!
    assert_eq!(
        sha256_hex(&std::fs::read(&db_path).unwrap()),
        db_hash_before
    );

    // 6. Redacted historical AnswerLoop material fails closed before spending!
    {
        let (_lock, mut store) = AccountLock::acquire(&config).unwrap();
        store
            .prune_answerloop_material(100, now() + 40 * 86_400)
            .unwrap();
    }
    assert!(
        simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: None,
                confirm: true,
            },
            |_, _, _| async { unreachable!("redacted material must fail before spending") },
        )
        .await
        .is_err()
    );

    // 7. Anti-clobber & anti-exfiltration: --output cannot target state.sqlite3,
    //    config.toml, or credential_file; --rubric-file cannot read credential_file.
    for forbidden_out in [&db_path, &config_path, &config.network.credential_file] {
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: native_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(0),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
                    output: Some(forbidden_out.clone()),
                    confirm: false,
                },
                |_, _, _| async { unreachable!() },
            )
            .await
            .is_err(),
            "must refuse --output targeting {}",
            forbidden_out.display()
        );
    }
    assert!(
        simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: Some(config.network.credential_file.clone()),
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .is_err(),
        "must refuse --rubric-file targeting credential_file"
    );

    // 8. Disabled-config guidance files load & layer bundled Sharpen/Select instructions,
    //    and cross-harness overrides reset executable & clear omp cleanly.
    let custom_rubric = dir.path().join("custom-rubric.md");
    let custom_select = dir.path().join("custom-select.md");
    std::fs::write(&custom_rubric, "Custom disabled-config rubric.").unwrap();
    std::fs::write(&custom_select, "Prefer concrete causal mechanisms.").unwrap();
    let mut disabled_cfg = config.clone();
    disabled_cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: false,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        rubric_file: Some(custom_rubric),
        select_guidance_file: Some(custom_select),
        ..AnswerLoopConfig::default()
    });
    let reconstructed = reconstruct_inputs(
        &config_path,
        &disabled_cfg,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: Some("omp:openrouter/model-a@high".into()),
            sharpen_model: None,
            select_model: Some("hermes:gpt-5@medium".into()),
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
    )
    .unwrap();
    assert_eq!(reconstructed.rubric, "Custom disabled-config rubric.");
    assert!(
        reconstructed
            .select_guidance
            .contains(BUNDLED_SELECT_GUIDANCE)
    );
    assert!(
        reconstructed
            .select_guidance
            .contains("Prefer concrete causal mechanisms.")
    );
    assert_eq!(reconstructed.pitch_model.harness, Harness::Omp);
    assert_eq!(reconstructed.pitch_model.executable, PathBuf::from("omp"));
    assert_eq!(reconstructed.select_model.harness, Harness::Hermes);
    assert_eq!(
        reconstructed.select_model.executable,
        PathBuf::from("hermes")
    );
    assert!(reconstructed.select_model.omp.is_none());

    // 9. Pre-existing non-private (0755) state_dir/simulations directory fails closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sim_dir = config.state_dir.join("simulations");
        std::fs::set_permissions(&sim_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: native_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(0),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
                    output: None,
                    confirm: false,
                },
                |_, _, _| async { unreachable!() },
            )
            .await
            .is_err(),
            "0755 simulations directory must fail closed"
        );
        std::fs::set_permissions(&sim_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[tokio::test]
async fn simulator_no_overwrite_unique_ids_reuse_chain_ties_budget_and_stdout_privacy() {
    let (dir, config, _native_id, loop_id) = sim_fixture();
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
    let db_path = config.state_dir.join("state.sqlite3");

    // H3: Existing regular --output file MUST be rejected before any model calls (never overwritten).
    let private_dir = dir.path().join("private-out");
    std::fs::create_dir_all(&private_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let existing_guidance = private_dir.join("active-guidance.md");
    std::fs::write(&existing_guidance, "DO NOT OVERWRITE").unwrap();
    let options = |path| SimulateAnswerOptions {
        operation_id: loop_id,
        pitch_count: Some(2),
        max_sharpen_rounds: Some(0),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: Some(path),
        confirm: true,
    };
    let reject = |_, _, _| -> std::future::Ready<_> {
        panic!("invalid --output must fail before launching solver")
    };
    let existing = options(existing_guidance.clone());
    let err = simulate_answer_with_runner(&config_path, &config, &existing, reject)
        .await
        .unwrap_err();
    assert!(err.is::<ReportDestinationError>());
    assert_eq!(
        std::fs::read_to_string(&existing_guidance).unwrap(),
        "DO NOT OVERWRITE"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = simulate_answer_with_runner(
            &config_path,
            &config,
            &options(public.join("private-name.json")),
            reject,
        )
        .await
        .unwrap_err();
        assert!(err.is::<ReportDestinationError>());
        assert!(!err.to_string().contains("private-name"));
    }

    // 11. H3 + M1 + M3: Two runs in the same second get unique report paths; Tie reports "tie";
    //     rationale stays inside the private 0600 report file and NEVER appears on stdout JSON!
    let run_tie = |op_id: i64| {
        let cfg_path = config_path.clone();
        let cfg = config.clone();
        async move {
            simulate_answer_with_runner(
                &cfg_path,
                &cfg,
                &SimulateAnswerOptions {
                    operation_id: op_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(0),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
                    output: None,
                    confirm: true,
                },
                |req, _, _| {
                    let resp = match req {
                        NativeRequest::Answer(_) => {
                            fake_ok_answer("Simulated tie state and journal candidate.")
                        }
                        NativeRequest::Select(_) => fake_ok_select(SelectChoice::Tie),
                        _ => unreachable!(),
                    };
                    async move { Ok(resp) }
                },
            )
            .await
            .unwrap()
        }
    };
    let r1 = run_tie(loop_id).await;
    let r2 = run_tie(loop_id).await;
    assert_ne!(r1["run_id"], r2["run_id"]);
    assert_ne!(r1["report_path"], r2["report_path"]);
    assert_eq!(r1["simulated_local_comparison"]["preferred"], "tie");
    assert!(
        r1["simulated_local_comparison"].get("rationale").is_none(),
        "stdout summary must omit private rationale prose"
    );
    let report_file: Value = serde_json::from_str(
        &std::fs::read_to_string(r1["report_path"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert!(
        report_file["simulated_local_comparison"]["rationale"].is_string(),
        "private 0600 report must retain rationale"
    );

    // 12. M1: Payload-reuse retry follows origin's AnswerLoop materials and distinguishes
    //     `generated` (`prepared_only`) from `final` (`confirmed_submitted`).
    let db = Connection::open(&db_path).unwrap();
    let reuse_payload = json!({"answer": "Historical AnswerLoop state and journal winner."});
    let loop_req_json: String = db
        .query_row(
            "SELECT request FROM operations WHERE id=?1",
            [loop_id],
            |r| r.get(0),
        )
        .unwrap();
    db.execute(
        "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
         VALUES('answer','51:loop','generated',?1,?2,1,'rev',0,2,2)",
        params![loop_req_json, serde_json::to_string(&reuse_payload).unwrap()],
    )
    .unwrap();
    let reuse_id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
        params![reuse_id, loop_id],
    )
    .unwrap();
    drop(db);
    let reuse_preview = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: reuse_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(reuse_preview["historical_was_answerloop"], true);
    assert_eq!(reuse_preview["historical_payload_status"], "prepared_only");
    assert_eq!(
        reuse_preview["source_provenance"]["origin_operation_id"],
        loop_id
    );
    // Medium #2: --start-from submitted MUST reject unsent `prepared_only` drafts.
    assert!(
        simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: reuse_id,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .is_err()
    );

    // Medium #3: Default simulation intersects preparation.max_attempts_per_work AND derives
    // the exact same run_timeout_seconds as live Config::effective_answer_loop().
    let mut work_capped_cfg = config.clone();
    work_capped_cfg.capabilities.answer.timeouts.model_seconds = 60;
    work_capped_cfg
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 3.into();
    let al = work_capped_cfg
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap();
    al.run_timeout_seconds = None;
    al.max_calls_per_run = None;
    let work_capped_preview = simulate_answer_with_runner(
        &config_path,
        &work_capped_cfg,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(work_capped_preview["effective_limits"]["loop_max_calls"], 3);
    assert_eq!(work_capped_preview["budget_clamped"]["clamped"], true);
    assert_eq!(work_capped_preview["budget_clamped"]["derived_calls"], 5);
    assert_eq!(
        work_capped_preview["budget_clamped"]["effective_loop_max_calls"],
        3
    );
    assert!(
        work_capped_preview["budget_clamped"]["warning"]
            .as_str()
            .is_some_and(|w| w.contains("max_attempts_per_work"))
    );
    assert_eq!(
        work_capped_preview["effective_limits"]["run_timeout_seconds"],
        180
    );

    // Medium #1: Explicit max_calls_per_run = 9 with work_cap = 10 and slot = 60s
    // matches live Config::effective_answer_loop() (9 calls / 540s, NOT clamped to 5/300s).
    let mut explicit_cap_cfg = config.clone();
    explicit_cap_cfg.capabilities.answer.timeouts.model_seconds = 60;
    explicit_cap_cfg
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 10.into();
    let al_exp = explicit_cap_cfg
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap();
    al_exp.run_timeout_seconds = None;
    al_exp.max_calls_per_run = Some(9);
    let live_eff = explicit_cap_cfg.effective_answer_loop().unwrap();
    let exp_preview = simulate_answer_with_runner(
        &config_path,
        &explicit_cap_cfg,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(
        exp_preview["effective_limits"]["loop_max_calls"],
        live_eff.max_calls_per_run
    );
    assert_eq!(
        exp_preview["effective_limits"]["run_timeout_seconds"],
        live_eff.run_timeout_seconds
    );
    assert_eq!(exp_preview["effective_limits"]["loop_max_calls"], 9);
    assert_eq!(exp_preview["effective_limits"]["run_timeout_seconds"], 540);

    // 13. M2: Configured max_calls_per_run is honored when CLI counts are not overridden,
    //     and explicit CLI override is disclosed in preview.
    let mut capped_cfg = config.clone();
    capped_cfg
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .max_calls_per_run = Some(3);
    let capped_preview = simulate_answer_with_runner(
        &config_path,
        &capped_cfg,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(capped_preview["loop_max_calls"], 3);
    assert!(capped_preview["budget_override"].is_null());

    let override_preview = simulate_answer_with_runner(
        &config_path,
        &capped_cfg,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(override_preview["loop_max_calls"], 5);
    assert!(override_preview["budget_clamped"].is_null());
    assert_eq!(
        override_preview["budget_override"]["configured_max_calls_per_run"],
        3
    );

    // --model shorthand overrides all 3 stages, lets stage-specific overrides win,
    // and remains legal with --start-from submitted (applying to sharpen + select only).
    let shorthand_preview = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: Some("hermes:xai-oauth/grok-4.7@high".into()),
            pitch_model: None,
            sharpen_model: None,
            select_model: Some("hermes:gpt-6.1-terra@medium".into()),
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert_eq!(
        shorthand_preview["stage_routes"]["pitch"]["provider"],
        "xai-oauth"
    );
    assert_eq!(
        shorthand_preview["stage_routes"]["pitch"]["model"],
        "grok-4.7"
    );
    assert_eq!(
        shorthand_preview["stage_routes"]["sharpen"]["provider"],
        "xai-oauth"
    );
    assert_eq!(
        shorthand_preview["stage_routes"]["sharpen"]["model"],
        "grok-4.7"
    );
    assert!(shorthand_preview["stage_routes"]["select"]["provider"].is_null());
    assert_eq!(
        shorthand_preview["stage_routes"]["select"]["model"],
        "gpt-6.1-terra"
    );
    assert_eq!(
        shorthand_preview["stage_routes"]["select"]["reasoning"],
        "medium"
    );

    let submitted_shorthand = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            model: Some("hermes:xai-oauth/grok-4.7@high".into()),
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!() },
    )
    .await
    .unwrap();
    assert!(submitted_shorthand["stage_routes"]["pitch"].is_null());
    assert_eq!(
        submitted_shorthand["stage_routes"]["sharpen"]["provider"],
        "xai-oauth"
    );
    assert_eq!(
        submitted_shorthand["stage_routes"]["sharpen"]["model"],
        "grok-4.7"
    );
    assert_eq!(
        submitted_shorthand["stage_routes"]["select"]["provider"],
        "xai-oauth"
    );
    assert_eq!(
        submitted_shorthand["stage_routes"]["select"]["model"],
        "grok-4.7"
    );
}

#[tokio::test]
async fn simulate_comparison_emits_neither_eligible_when_both_violate_rules() {
    let (dir, config, native_id, _) = sim_fixture();
    let config_path = dir.path().join("config.toml");
    let report_dir = dir.path().join("sim-out");
    std::fs::create_dir(&report_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let report_path = report_dir.join("neither-eligible.json");
    let summary = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: Some(report_path.clone()),
            confirm: true,
        },
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(_) => Ok(fake_ok_answer(
                    "Simulated state and journal answer that violates a subtle rule.",
                )),
                NativeRequest::Select(_) => Ok(NativeCompletion {
                    result: Ok(NativeArtifact::Select(SelectArtifact {
                        choice: SelectChoice::Tie,
                        reason_code: SelectReasonCode::TieEquivalent,
                        grade_a: 1,
                        grade_b: 1,
                        preserves_rules_a: false,
                        preserves_rules_b: false,
                        rationale: "Both candidates violate hard rules.".into(),
                        provider: "test".into(),
                        model: "openai/test".into(),
                        run_id: "sim-sel".into(),
                    })),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::ArtifactValidation,
                        execution: NativeExecution::Completed,
                        outcome: NativeOutcome::Captured,
                        reason_code: NativeReasonCode::Captured,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: Some(now()),
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                    diagnostics: Default::default(),
                }),
                _ => unreachable!("unexpected stage"),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(
        summary["simulated_local_comparison"]["preferred"],
        "neither_eligible"
    );
    assert_eq!(
        summary["simulated_local_comparison"]["decision"],
        "no_decision"
    );
    assert!(
        summary["simulated_local_comparison"]["requested_route"].is_object(),
        "simulated_local_comparison must include requested_route"
    );
    assert!(report_path.exists());

    let (db_id, _) = Store::read_only(&config)
        .unwrap()
        .unwrap()
        .database_identity()
        .unwrap();
    let mut saw_incumbent_first = false;
    let mut saw_challenger_first = false;
    let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let base_op: (String, String, i64, String) = conn
        .query_row(
            "SELECT request, payload, generation, revision FROM operations WHERE id = ?1",
            params![native_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    let mut candidate_ops: Vec<(i64, u64, PresentationOrder)> = vec![(
        native_id,
        50,
        deterministic_presentation_order(&db_id, native_id, 1),
    )];
    let mut next_epoch = 53u64;
    while !(candidate_ops
        .iter()
        .any(|(_, _, o)| *o == PresentationOrder::IncumbentFirst)
        && candidate_ops
            .iter()
            .any(|(_, _, o)| *o == PresentationOrder::ChallengerFirst))
    {
        let mut req_val: Value = serde_json::from_str(&base_op.0).unwrap();
        req_val["epoch"] = json!(next_epoch);
        req_val["solver"]["epoch"] = json!(next_epoch);
        let work_key = format!("{next_epoch}:native-order");
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer',?1,'final',?2,?3,?4,?5,0,1,1)",
            params![
                work_key,
                serde_json::to_string(&req_val).unwrap(),
                base_op.1,
                base_op.2,
                base_op.3,
            ],
        )
        .unwrap();
        let op_id = conn.last_insert_rowid();
        let order = deterministic_presentation_order(&db_id, op_id, 1);
        candidate_ops.push((op_id, next_epoch, order));
        next_epoch += 1;
    }
    drop(conn);

    for target_order in [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ] {
        let (op_id, epoch, order) = candidate_ops
            .iter()
            .copied()
            .find(|(_, _, o)| *o == target_order)
            .unwrap();
        let (preserves_rules_a, preserves_rules_b) = match order {
            PresentationOrder::IncumbentFirst => (false, true),
            PresentationOrder::ChallengerFirst => (true, false),
        };
        let single_report = report_dir.join(format!("one-sided-{}.json", order.as_str()));
        let one_sided = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: op_id,
                pitch_count: Some(1),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: Some(single_report),
                confirm: true,
            },
            move |req, _, _| async move {
                match req {
                    NativeRequest::Answer(_) => Ok(fake_ok_answer(
                        "Simulated state and journal answer preserving all hard rules.",
                    )),
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Ok(NativeArtifact::Select(SelectArtifact {
                            choice: SelectChoice::Tie,
                            reason_code: SelectReasonCode::TieEquivalent,
                            grade_a: 2,
                            grade_b: 2,
                            preserves_rules_a,
                            preserves_rules_b,
                            rationale: "Incumbent broke rules while challenger preserved rules."
                                .into(),
                            provider: "test".into(),
                            model: "openai/test".into(),
                            run_id: "sim-sel-one-sided".into(),
                        })),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Captured,
                            reason_code: NativeReasonCode::Captured,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    }),
                    _ => unreachable!("unexpected stage"),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            one_sided["simulated_local_comparison"]["presentation_order"],
            order.as_str()
        );
        assert_eq!(
            one_sided["simulated_local_comparison"]["preferred"],
            "no_decision"
        );
        assert_eq!(
            one_sided["simulated_local_comparison"]["decision"],
            "no_decision"
        );
        assert_eq!(
            one_sided["simulated_local_comparison"]["reason_code"],
            "incumbent_disqualified_rules_not_preserved"
        );

        let batch_report = report_dir.join(format!("one-sided-batch-{}.json", order.as_str()));
        let batch_one_sided = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &SimulateAnswerBatchOptions {
                start_epoch: epoch,
                end_epoch: epoch,
                pitch_count: Some(1),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: Some(batch_report),
                confirm: true,
            },
            move |req, _, _| async move {
                match req {
                    NativeRequest::Answer(_) => Ok(fake_ok_answer(
                        "Simulated state and journal answer preserving all hard rules.",
                    )),
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Ok(NativeArtifact::Select(SelectArtifact {
                            choice: SelectChoice::Tie,
                            reason_code: SelectReasonCode::TieEquivalent,
                            grade_a: 2,
                            grade_b: 2,
                            preserves_rules_a,
                            preserves_rules_b,
                            rationale: "Incumbent broke rules while challenger preserved rules."
                                .into(),
                            provider: "test".into(),
                            model: "openai/test".into(),
                            run_id: "sim-sel-one-sided-batch".into(),
                        })),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Captured,
                            reason_code: NativeReasonCode::Captured,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    }),
                    _ => unreachable!("unexpected stage"),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(batch_one_sided["ties"], 0);
        assert_eq!(batch_one_sided["undecided"], 1);
        assert_eq!(batch_one_sided["runs"][0]["verdict"], "undecided");
        assert_eq!(batch_one_sided["runs"][0]["preferred"], "no_decision");
        match order {
            PresentationOrder::IncumbentFirst => saw_incumbent_first = true,
            PresentationOrder::ChallengerFirst => saw_challenger_first = true,
        }
    }
    assert!(saw_incumbent_first && saw_challenger_first);
}

#[tokio::test]
async fn simulate_answer_supports_user_guidance_file_override_and_comparison_route() {
    let (dir, config, _al_id, native_id) = sim_fixture();
    let config_path = dir.path().join("config.toml");
    let override_path = dir.path().join("custom-user-guidance.md");
    std::fs::write(&override_path, "Custom CLI user guidance override.").unwrap();
    let reconstructed = reconstruct_inputs(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: Some(override_path),
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
    )
    .unwrap();
    assert_eq!(
        reconstructed.user_guidance,
        "Custom CLI user guidance override."
    );
    assert_eq!(reconstructed.provenance["user_guidance"], "cli_override");

    // User guidance supports up to 64 KiB (not capped at 16 KiB stage limit) and rejects 64 KiB + 1.
    let path_20k = dir.path().join("user-guidance-20k.md");
    std::fs::write(&path_20k, "a".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES + 1)).unwrap();
    let path_64k = dir.path().join("user-guidance-64k.md");
    std::fs::write(&path_64k, "b".repeat(MAX_GUIDANCE_BYTES)).unwrap();
    let path_64k_plus = dir.path().join("user-guidance-64k-plus.md");
    std::fs::write(&path_64k_plus, "c".repeat(MAX_GUIDANCE_BYTES + 1)).unwrap();
    assert!(
        read_cli_guidance_file(&config_path, &config, &path_20k, false, MAX_GUIDANCE_BYTES).is_ok()
    );
    assert!(
        read_cli_guidance_file(&config_path, &config, &path_64k, false, MAX_GUIDANCE_BYTES).is_ok()
    );
    assert!(
        read_cli_guidance_file(
            &config_path,
            &config,
            &path_64k_plus,
            false,
            MAX_GUIDANCE_BYTES
        )
        .is_err()
    );
}

#[test]
fn parse_epoch_range_validates_bounds() {
    assert_eq!(parse_epoch_range("150").unwrap(), (150, 150));
    assert_eq!(parse_epoch_range("150-169").unwrap(), (150, 169));
    assert!(parse_epoch_range("").is_err());
    assert!(parse_epoch_range("160-150").is_err());
    assert!(
        parse_epoch_range("100-120").is_err(),
        "21 epochs exceeds cap of 20"
    );
    assert!(parse_epoch_range("-5-10").is_err());
    assert!(parse_epoch_range("abc-def").is_err());
}

#[tokio::test]
async fn simulate_answer_batch_dry_run_and_confirmed_aggregates_verdicts_and_duration() {
    let (dir, config, _al_id, native_id) = sim_fixture();
    // Seed explicit epochs 52 and 54 (leaving epoch 53 missing -> skipped_epochs: [53]).
    {
        let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let req_52 = json!({
            "epoch": 52,
            "solver": {
                "id": "native-52",
                "kind": "answer",
                "epoch": 52,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["state", "journal"],
                "history": [],
                "core_guidance": "Answer cleanly.",
                "guidance": "Keep it tight."
            }
        });
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','52:native','final',?1,?2,?3,0,1,0,1700000050,1700000050)",
            params![
                serde_json::to_string(&req_52).unwrap(),
                json!({"answer": "Older state journal baseline answer."}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
        let req_54 = json!({
            "epoch": 54,
            "solver": {
                "id": "native-54",
                "kind": "answer",
                "epoch": 54,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["clarity", "ledger"],
                "history": [],
                "core_guidance": "Answer cleanly.",
                "guidance": "Keep it tight."
            }
        });
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','54:native','final',?1,?2,?3,0,1,0,1700000100,1700000100)",
            params![
                serde_json::to_string(&req_54).unwrap(),
                json!({"answer": "Historical clarity ledger baseline answer."}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
    }
    let _ = native_id;
    let config_path = dir.path().join("config.toml");
    let report_dir = dir.path().join("sim-batch-out");
    std::fs::create_dir(&report_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let batch_report_path = report_dir.join("batch-report.json");
    let base_opts = SimulateAnswerBatchOptions {
        start_epoch: 52,
        end_epoch: 54,
        pitch_count: Some(1),
        max_sharpen_rounds: Some(0),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: Some(batch_report_path.clone()),
        confirm: false,
    };

    // 1. Dry-run preview invokes zero model calls and reports skipped epoch 53.
    let mut dry_calls = 0usize;
    let preview = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &base_opts,
        |_req, _model, _timeout| {
            dry_calls += 1;
            async { panic!("dry-run must never execute model calls") }
        },
    )
    .await
    .unwrap();
    assert_eq!(dry_calls, 0);
    assert_eq!(preview["batch"], true);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["epochs_requested"], 3);
    assert_eq!(preview["epochs_matched"], 2);
    assert_eq!(preview["skipped_epochs"], json!([53]));
    assert!(!batch_report_path.exists());

    // 2. Confirmed run executes epochs 52 & 54 sequentially, writes 0600 batch report,
    //    tallies win + tie, and records duration_seconds.
    let confirmed_opts = SimulateAnswerBatchOptions {
        confirm: true,
        ..base_opts
    };
    let summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &confirmed_opts,
        |req, _model, _timeout| async move {
            match req {
                NativeRequest::Answer(task) => {
                    let ep = task.request().epoch;
                    let answer = if ep == 54 {
                        // Identical to historical baseline -> tie without extra select!
                        "Historical clarity ledger baseline answer.".to_owned()
                    } else {
                        format!(
                            "Simulated crisp winner including {} for epoch {}.",
                            task.request().words.join(" and "),
                            ep
                        )
                    };
                    Ok(fake_ok_answer(&answer))
                }
                NativeRequest::Select(task) => {
                    // Prefer whichever candidate starts with "Simulated" with consistent grades.
                    let (choice, grade_a, grade_b) =
                        if task.request().candidate_a.starts_with("Simulated") {
                            (SelectChoice::A, 9, 7)
                        } else {
                            (SelectChoice::B, 7, 9)
                        };
                    Ok(NativeCompletion {
                        result: Ok(NativeArtifact::Select(SelectArtifact {
                            choice,
                            reason_code: SelectReasonCode::StrongerMechanism,
                            grade_a,
                            grade_b,
                            preserves_rules_a: true,
                            preserves_rules_b: true,
                            rationale: "simulated stronger".into(),
                            provider: "test".into(),
                            model: "openai/test".into(),
                            run_id: "sim-sel".into(),
                        })),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Captured,
                            reason_code: NativeReasonCode::Captured,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
                _ => unreachable!("unexpected stage in 1-pitch 0-sharpen batch"),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(summary["batch"], true);
    assert_eq!(summary["confirmed"], true);
    assert_eq!(summary["epochs_simulated"], 2);
    assert_eq!(summary["skipped_epochs"], json!([53]));
    assert_eq!(summary["wins"], 1);
    assert_eq!(summary["ties"], 1);
    assert_eq!(summary["identical_unassessed"], 1);
    assert_eq!(summary["assessed_ties"], 0);
    assert_eq!(summary["assessed_comparisons"], 1);
    assert_eq!(summary["losses"], 0);
    assert_eq!(summary["errors"], 0);
    assert!(summary["total_duration_seconds"].as_u64().is_some());
    assert_eq!(summary["runs"].as_array().unwrap().len(), 2);
    assert_eq!(summary["runs"][0]["eligibility_assessed"], true);
    assert_eq!(summary["runs"][1]["eligibility_assessed"], false);
    assert_eq!(
        summary["runs"][1]["comparison_basis"],
        "identical_to_historical_baseline"
    );
    assert_eq!(summary["partial"], false);
    assert_eq!(summary["all_failed"], false);
    assert!(summary["child_report_dir"].is_string());
    assert!(summary["runs"][0]["generation_requested_route"].is_object());
    assert!(summary["runs"][0]["comparison_requested_route"].is_object());
    assert!(batch_report_path.exists());

    // 2b. R1-05 regression: when Select marks both candidates ineligible (`neither_eligible`),
    //     batch must count undecided=1, ties=0, identical_unassessed=0, and assessed_comparisons=1.
    let ne_report = report_dir.join("batch-neither-eligible.json");
    let ne_opts = SimulateAnswerBatchOptions {
        start_epoch: 52,
        end_epoch: 52,
        output: Some(ne_report.clone()),
        ..confirmed_opts.clone()
    };
    let ne_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &ne_opts,
        |req, _model, _timeout| async move {
            match req {
                NativeRequest::Answer(task) => Ok(fake_ok_answer(&format!(
                    "Simulated neither-eligible draft with {} for epoch {}.",
                    task.request().words.join(" and "),
                    task.request().epoch
                ))),
                NativeRequest::Select(_) => Ok(NativeCompletion {
                    result: Ok(NativeArtifact::Select(SelectArtifact {
                        choice: SelectChoice::Tie,
                        reason_code: SelectReasonCode::TieEquivalent,
                        grade_a: 0,
                        grade_b: 0,
                        preserves_rules_a: false,
                        preserves_rules_b: false,
                        rationale: "neither candidate satisfies rules".into(),
                        provider: "test".into(),
                        model: "openai/test".into(),
                        run_id: "sim-ne".into(),
                    })),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::ArtifactValidation,
                        execution: NativeExecution::Completed,
                        outcome: NativeOutcome::Captured,
                        reason_code: NativeReasonCode::Captured,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: Some(now()),
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                    diagnostics: Default::default(),
                }),
                _ => unreachable!(),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(ne_summary["wins"], 0);
    assert_eq!(ne_summary["losses"], 0);
    assert_eq!(ne_summary["ties"], 0);
    assert_eq!(ne_summary["undecided"], 1);
    assert_eq!(ne_summary["identical_unassessed"], 0);
    assert_eq!(ne_summary["assessed_comparisons"], 1);
    assert_eq!(ne_summary["runs"][0]["preferred"], "neither_eligible");
    assert_eq!(ne_summary["runs"][0]["eligibility_assessed"], true);

    // 3. Confirmed batch where every epoch fails with an outer Err after attempting a call sets
    //    all_failed=true, keeps total_calls=null (never mixing used + attempted), and tracks
    //    total_calls_used_known, total_calls_attempted, and epochs_with_unknown_calls_used.
    let fail_report = report_dir.join("batch-all-failed.json");
    let fail_opts = SimulateAnswerBatchOptions {
        output: Some(fail_report.clone()),
        ..confirmed_opts.clone()
    };
    let fail_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &fail_opts,
        |_req, _model, _timeout| async { anyhow::bail!("simulated provider transport error") },
    )
    .await
    .unwrap();
    assert_eq!(fail_summary["all_failed"], true);
    assert_eq!(fail_summary["partial"], false);
    assert_eq!(fail_summary["epochs_simulated"], 0);
    assert_eq!(fail_summary["errors"], 1);
    assert_eq!(fail_summary["halted_after_unknown"], true);
    assert_eq!(fail_summary["skipped_after_unknown"], 1);
    assert!(fail_summary["total_calls"].is_null());
    assert_eq!(fail_summary["total_calls_used_known"], 0);
    assert_eq!(fail_summary["total_calls_attempted"], 1);
    assert_eq!(fail_summary["epochs_with_unknown_calls_used"], 1);
    assert_eq!(
        fail_summary["runs"][0]["failure_stage"],
        "execution_or_report_failed"
    );
    assert!(fail_summary["runs"][0]["calls_used"].is_null());
    assert_eq!(fail_summary["runs"][0]["calls_attempted"], 1);
    assert_eq!(fail_summary["runs"][1]["verdict"], "skipped");
    assert_eq!(
        fail_summary["runs"][1]["failure_stage"],
        "halted_after_unknown_slot"
    );
    assert_eq!(fail_summary["runs"][1]["calls_attempted"], 0);
    assert!(fail_report.exists());

    // 3b. Confirmed batch where EVERY matched epoch returns a REAL native preflight refusal
    //     (`Ok(NativeCompletion { execution: NotStarted, ... })`) MUST classify as error /
    //     `all_failed=true` (NEVER `undecided`!), with exact known calls_used=0 and attempted=2.
    let not_started_report = report_dir.join("batch-native-not-started.json");
    let not_started_opts = SimulateAnswerBatchOptions {
        output: Some(not_started_report.clone()),
        ..confirmed_opts.clone()
    };
    let ns_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &not_started_opts,
        |_req, _model, _timeout| async {
            Ok(NativeCompletion {
                result: Err(NativeReasonCode::NativeAuthUnavailable),
                evidence: NativeAttemptCompletion {
                    phase: NativePhase::Preflight,
                    execution: NativeExecution::NotStarted,
                    outcome: NativeOutcome::NotStarted,
                    reason_code: NativeReasonCode::NativeAuthUnavailable,
                    grade_failure: None,
                    select_failure: None,
                    process_failure: None,
                    collected_at: Some(now()),
                    preflight_started_at: Some(now()),
                    inference_spawned_at: None,
                    reported: Default::default(),
                    cancellation: Default::default(),
                },
                diagnostics: Default::default(),
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(ns_summary["all_failed"], true);
    assert_eq!(ns_summary["partial"], false);
    assert_eq!(ns_summary["epochs_simulated"], 0);
    assert_eq!(ns_summary["undecided"], 0);
    assert_eq!(ns_summary["errors"], 2);
    assert_eq!(ns_summary["total_calls"], 0);
    assert_eq!(ns_summary["total_calls_used_known"], 0);
    assert_eq!(ns_summary["total_calls_attempted"], 2);
    assert_eq!(ns_summary["epochs_with_unknown_calls_used"], 0);
    assert_eq!(ns_summary["runs"][0]["verdict"], "error");
    assert_eq!(
        ns_summary["runs"][0]["failure_stage"],
        "native_prelaunch_refused"
    );
    assert_eq!(ns_summary["runs"][0]["calls_used"], 0);
    assert_eq!(ns_summary["runs"][0]["calls_attempted"], 1);
    assert!(not_started_report.exists());

    // 3c. Unix retained child-directory FD proof + non-UTF-8 --output rejection without panic.
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        // Non-UTF-8 `--output` path MUST return Err cleanly before spending any calls (no panic).
        let mut non_utf8_bytes = report_dir.as_os_str().as_encoded_bytes().to_vec();
        non_utf8_bytes.extend_from_slice(b"/bad-\xff.json");
        let bad_output = PathBuf::from(OsString::from_vec(non_utf8_bytes));
        let bad_opts = SimulateAnswerBatchOptions {
            output: Some(bad_output),
            confirm: false,
            ..confirmed_opts.clone()
        };
        assert!(
            simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &bad_opts,
                |_req, _model, _timeout| async {
                    panic!("non-UTF-8 output must fail before running any model calls")
                },
            )
            .await
            .is_err(),
            "non-UTF-8 --output must fail cleanly instead of panicking"
        );

        // Rename `<state_dir>/simulations` mid-batch during epoch 1: child reports for ALL
        // epochs MUST still publish into the exact pre-validated original directory inode!
        let sim_dir = config.state_dir.join("simulations");
        let moved_dir = dir.path().join("simulations-moved-mid-batch");
        let moved_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let moved_flag = moved_once.clone();
        let sim_dir_cb = sim_dir.clone();
        let moved_dir_cb = moved_dir.clone();
        let fd_pin_report = report_dir.join("batch-fd-pinned.json");
        let fd_pin_opts = SimulateAnswerBatchOptions {
            output: Some(fd_pin_report.clone()),
            ..confirmed_opts.clone()
        };
        let fd_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &fd_pin_opts,
            move |req, _model, _timeout| {
                if !moved_flag.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    std::fs::rename(&sim_dir_cb, &moved_dir_cb).unwrap();
                }
                async move {
                    match req {
                        NativeRequest::Answer(_) => {
                            Ok(fake_ok_answer("Historical clarity ledger baseline answer."))
                        }
                        NativeRequest::Select(_) => Ok(NativeCompletion {
                            result: Ok(NativeArtifact::Select(SelectArtifact {
                                choice: SelectChoice::Tie,
                                reason_code: SelectReasonCode::TieEquivalent,
                                grade_a: 8,
                                grade_b: 8,
                                preserves_rules_a: true,
                                preserves_rules_b: true,
                                rationale: "tie".into(),
                                provider: "test".into(),
                                model: "openai/test".into(),
                                run_id: "sim-sel-fd".into(),
                            })),
                            evidence: NativeAttemptCompletion {
                                phase: NativePhase::ArtifactValidation,
                                execution: NativeExecution::Completed,
                                outcome: NativeOutcome::Captured,
                                reason_code: NativeReasonCode::Captured,
                                grade_failure: None,
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                            diagnostics: Default::default(),
                        }),
                        _ => unreachable!(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(fd_summary["epochs_simulated"], 2);
        assert!(
            !sim_dir.exists(),
            "child runs must use retained pinned FD and never recreate moved simulations path"
        );
        assert_eq!(
            fd_summary["child_report_dir_verified"], false,
            "moved child report directory must not be advertised as verified"
        );
        assert!(fd_summary["child_report_dir"].is_null());
        for run in fd_summary["runs"].as_array().unwrap() {
            let run_id = run["run_id"].as_str().unwrap();
            assert!(
                moved_dir.join(format!("{run_id}.json")).exists(),
                "child report {run_id}.json must land in the original pinned directory inode"
            );
            assert!(
                run["report_path"].is_null(),
                "moved directory child report must qualify stale report_path as null"
            );
            assert_eq!(run["report_path_verified"], false);
            assert_eq!(
                run["report_locator_status"],
                "directory_moved_during_execution"
            );
        }
        // Restore directory so subsequent sub-checks see clean layout.
        std::fs::rename(&moved_dir, &sim_dir).unwrap();

        // Rename `<state_dir>/simulations` DURING EPOCH 2 (after epoch 1 was already
        // published with a verified path!): BOTH epoch 1 AND epoch 2 MUST be re-qualified
        // to `report_path: null` / `report_path_verified: false` in BOTH returned AND
        // persisted aggregate JSON, and persisted aggregate JSON MUST NOT pre-claim an
        // unverified absolute `report_path` or `report_path_verified: true`!
        let moved_dir_ep2 = dir.path().join("simulations-moved-during-ep2");
        let ep2_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ep2_calls_cb = ep2_calls.clone();
        let sim_dir_cb2 = sim_dir.clone();
        let moved_dir_cb2 = moved_dir_ep2.clone();
        let ep2_move_report = report_dir.join("batch-ep2-move.json");
        let ep2_move_opts = SimulateAnswerBatchOptions {
            output: Some(ep2_move_report.clone()),
            ..confirmed_opts.clone()
        };
        let ep2_move_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &ep2_move_opts,
            move |req, _model, _timeout| {
                let n = ep2_calls_cb.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                // Epoch 1 does Answer (n=0) + Select (n=1); Epoch 2 starts at n=2!
                if n == 2 {
                    std::fs::rename(&sim_dir_cb2, &moved_dir_cb2).unwrap();
                }
                async move {
                    match req {
                        NativeRequest::Answer(_) => {
                            Ok(fake_ok_answer("Historical clarity ledger baseline answer."))
                        }
                        NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                        _ => unreachable!(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(ep2_move_summary["aggregate_report_published"], true);
        assert_eq!(ep2_move_summary["report_path_verified"], true);
        assert_eq!(ep2_move_summary["child_report_dir_verified"], false);
        for (idx, run) in ep2_move_summary["runs"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            assert!(
                run["report_path"].is_null(),
                "epoch {idx} child report_path must be invalidated when simulations dir moves during epoch 2"
            );
            assert_eq!(run["report_path_verified"], false);
            assert_eq!(
                run["report_locator_status"],
                "directory_moved_during_execution"
            );
        }
        let persisted_agg: Value =
            serde_json::from_slice(&std::fs::read(&ep2_move_report).unwrap()).unwrap();
        assert!(
            persisted_agg.get("report_path").is_none()
                && persisted_agg.get("report_path_verified").is_none(),
            "persisted aggregate JSON must store relative published_filename without pre-claiming verified self-locator"
        );
        assert_eq!(persisted_agg["published_filename"], "batch-ep2-move.json");
        assert!(persisted_agg["runs"][0]["report_path"].is_null());
        std::fs::rename(&moved_dir_ep2, &sim_dir).unwrap();

        // Aggregate publication failure AFTER successful children (create a colliding file at
        // `--output` during epoch 1 so `atomic_write_new_in_dir` fails with AlreadyExists):
        // MUST return the complete batch accounting envelope with `aggregate_report_published=false`,
        // `failure_stage="aggregate_report_publication_failed"`, and preserved child totals!
        let agg_fail_path = report_dir.join("batch-agg-publish-conflict.json");
        let agg_fail_cb = agg_fail_path.clone();
        let conflict_written = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let conflict_cb = conflict_written.clone();
        let agg_fail_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            output: Some(agg_fail_path.clone()),
            ..confirmed_opts.clone()
        };
        let agg_fail_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &agg_fail_opts,
            move |req, _model, _timeout| {
                if !conflict_cb.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    std::fs::write(&agg_fail_cb, b"pre-existing collision").unwrap();
                }
                async move {
                    match req {
                        NativeRequest::Answer(_) => {
                            Ok(fake_ok_answer("Fresh state journal aggregate fail test."))
                        }
                        NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                        _ => unreachable!(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(agg_fail_summary["aggregate_report_published"], false);
        assert_eq!(agg_fail_summary["aggregate_durability_confirmed"], false);
        assert!(
            agg_fail_summary["published_filename"].is_null(),
            "uncreated aggregate report must NOT claim a published_filename"
        );
        assert!(agg_fail_summary["report_path"].is_null());
        assert_eq!(agg_fail_summary["report_path_verified"], false);
        assert_eq!(
            agg_fail_summary["report_locator_status"],
            "aggregate_publication_failed"
        );
        assert_eq!(
            agg_fail_summary["failure_stage"],
            "aggregate_report_publication_failed"
        );
        assert_eq!(agg_fail_summary["epochs_simulated"], 1);
        assert_eq!(agg_fail_summary["total_calls"], 2);
        assert_eq!(agg_fail_summary["total_calls_used_known"], 2);
        assert_eq!(agg_fail_summary["runs"][0]["report_path_verified"], true);
        let _ = std::fs::remove_file(&agg_fail_path);

        // Read-only (0500) output parent directory MUST fail preflight BEFORE spending any calls.
        let ro_dir = dir.path().join("sim-ro-0500");
        std::fs::create_dir(&ro_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        let ro_opts = SimulateAnswerBatchOptions {
            output: Some(ro_dir.join("should-fail.json")),
            confirm: true,
            ..confirmed_opts.clone()
        };
        let ro_res = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &ro_opts,
            |_req, _model, _timeout| async {
                panic!("read-only 0500 output dir must refuse BEFORE running model calls")
            },
        )
        .await;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700));
        }
        assert!(ro_res.unwrap_err().is::<ReportDestinationError>());
    }

    // 3d. Submitted-seed batch (`start_from=submitted`, 1 sharpen round) where EVERY live
    //     Sharpen slot returns native `NotStarted` MUST classify as `error` / `all_failed=true`
    //     (NEVER `undecided` / exit 0!).
    let sub_ns_report = report_dir.join("batch-submitted-not-started.json");
    let sub_ns_opts = SimulateAnswerBatchOptions {
        start_from: StartFrom::Submitted,
        max_total_calls: None,
        pitch_count: None,
        max_sharpen_rounds: Some(1),
        output: Some(sub_ns_report.clone()),
        ..confirmed_opts.clone()
    };
    let sub_ns_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &sub_ns_opts,
        |_req, _model, _timeout| async {
            Ok(NativeCompletion {
                result: Err(NativeReasonCode::NativeAuthUnavailable),
                evidence: NativeAttemptCompletion {
                    phase: NativePhase::Preflight,
                    execution: NativeExecution::NotStarted,
                    outcome: NativeOutcome::NotStarted,
                    reason_code: NativeReasonCode::NativeAuthUnavailable,
                    grade_failure: None,
                    select_failure: None,
                    process_failure: None,
                    collected_at: Some(now()),
                    preflight_started_at: Some(now()),
                    inference_spawned_at: None,
                    reported: Default::default(),
                    cancellation: Default::default(),
                },
                diagnostics: Default::default(),
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(sub_ns_summary["all_failed"], true);
    assert_eq!(sub_ns_summary["epochs_simulated"], 0);
    assert_eq!(sub_ns_summary["undecided"], 0);
    assert_eq!(sub_ns_summary["errors"], 2);
    assert_eq!(sub_ns_summary["total_calls"], 0);
    assert_eq!(sub_ns_summary["total_calls_used_known"], 0);
    assert_eq!(sub_ns_summary["total_calls_attempted"], 2);
    assert_eq!(sub_ns_summary["runs"][0]["verdict"], "error");
    assert_eq!(
        sub_ns_summary["runs"][0]["failure_stage"],
        "native_prelaunch_refused"
    );
    assert!(sub_ns_report.exists());

    // 3e. Comparison `Select` returning `Completed/Invalid` MUST classify as
    //     `execution_refused` / `comparison_artifact_invalid` (NOT `Completed`/`undecided`).
    let inv_cmp_report = report_dir.join("batch-invalid-comparison.json");
    let inv_cmp_opts = SimulateAnswerBatchOptions {
        start_epoch: 52,
        end_epoch: 52,
        output: Some(inv_cmp_report.clone()),
        ..confirmed_opts.clone()
    };
    let inv_cmp_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &inv_cmp_opts,
        |req, _model, _timeout| async move {
            match req {
                NativeRequest::Answer(_) => {
                    Ok(fake_ok_answer("Fresh simulated state journal draft."))
                }
                NativeRequest::Select(_) => Ok(NativeCompletion {
                    result: Err(NativeReasonCode::NativeArtifactInvalid),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::ArtifactValidation,
                        execution: NativeExecution::Completed,
                        outcome: NativeOutcome::Invalid,
                        reason_code: NativeReasonCode::NativeArtifactInvalid,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: Some(now()),
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                    diagnostics: Default::default(),
                }),
                _ => unreachable!(),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(inv_cmp_summary["all_failed"], true);
    assert_eq!(inv_cmp_summary["undecided"], 0);
    assert_eq!(inv_cmp_summary["errors"], 1);
    assert_eq!(
        inv_cmp_summary["runs"][0]["failure_stage"],
        "comparison_artifact_invalid"
    );
    assert_eq!(inv_cmp_summary["total_calls"], 2);
    assert_eq!(inv_cmp_summary["total_calls_used_known"], 2);

    // 3f. Submitted-seed zero-attempt budget refusal (live AnswerLoop disabled,
    //     max_attempts_per_work=1, NO CLI `--max-sharpen-rounds` override -> 0 runner calls),
    //     submitted-seed first-Sharpen-`Unknown` refusal, AND legitimate submitted-seed
    //     Sharpen+Select `KeepIncumbent` (`Completed`).
    {
        let mut capped_cfg = config.clone();
        capped_cfg.capabilities.answer.preparation.answer_loop = None;
        capped_cfg
            .capabilities
            .answer
            .preparation
            .max_attempts_per_work = crate::config::CountLimit::Bounded(1);
        let zero_attempt_report = report_dir.join("batch-submitted-zero-attempt.json");
        let zero_attempt_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: None,
            output: Some(zero_attempt_report.clone()),
            ..confirmed_opts.clone()
        };
        let zero_summary = simulate_answer_batch_with_runner(
            &config_path,
            &capped_cfg,
            &zero_attempt_opts,
            |_req, _model, _timeout| async {
                panic!("zero-headroom budget cap must not invoke runner")
            },
        )
        .await
        .unwrap();
        assert_eq!(zero_summary["all_failed"], true);
        assert_eq!(zero_summary["epochs_simulated"], 0);
        assert_eq!(zero_summary["undecided"], 0);
        assert_eq!(zero_summary["errors"], 1);
        assert_eq!(zero_summary["total_calls_attempted"], 0);
        assert_eq!(
            zero_summary["runs"][0]["failure_stage"],
            "insufficient_budget_for_sharpen"
        );

        // First live Sharpen returns `Unknown` -> seed remains incumbent, MUST classify as
        // `ExecutionRefused` / `native_execution_unknown` (never `Completed`/`undecided`).
        let unk_report = report_dir.join("batch-submitted-unknown.json");
        let unk_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            output: Some(unk_report.clone()),
            ..confirmed_opts.clone()
        };
        let unk_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &unk_opts,
            |_req, _model, _timeout| async {
                Ok(NativeCompletion {
                    result: Err(NativeReasonCode::HermesTimeout),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::Inference,
                        execution: NativeExecution::Unknown,
                        outcome: NativeOutcome::Unknown,
                        reason_code: NativeReasonCode::HermesTimeout,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: Some(now()),
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                    diagnostics: Default::default(),
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(unk_summary["all_failed"], true);
        assert_eq!(unk_summary["epochs_simulated"], 0);
        assert_eq!(unk_summary["undecided"], 0);
        assert_eq!(unk_summary["errors"], 1);
        assert_eq!(unk_summary["total_calls"], 1);
        assert_eq!(
            unk_summary["runs"][0]["failure_stage"],
            "native_execution_unknown"
        );

        // Legitimate submitted-seed Sharpen + Select `KeepIncumbent` (`Completed`!)
        let kept_report = report_dir.join("batch-submitted-kept-incumbent.json");
        let kept_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            output: Some(kept_report.clone()),
            ..confirmed_opts.clone()
        };
        let kept_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &kept_opts,
            |req, _model, _timeout| async move {
                match req {
                    NativeRequest::Sharpen(_) => {
                        Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                    }
                    NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(kept_summary["all_failed"], false);
        assert_eq!(kept_summary["epochs_simulated"], 1);
        assert_eq!(kept_summary["errors"], 0);
        assert_eq!(kept_summary["total_calls"], 2);

        // Submitted-seed valid Sharpen followed by invalid in-loop Select (`Completed/Invalid`)
        // MUST classify as `ExecutionRefused` / `select_artifact_invalid` (NEVER `Completed` /
        // `undecided`!), preserving the 2 used calls.
        let invalid_sel_report = report_dir.join("batch-submitted-invalid-select.json");
        let invalid_sel_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            output: Some(invalid_sel_report.clone()),
            ..confirmed_opts.clone()
        };
        let invalid_sel_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &invalid_sel_opts,
            |req, _model, _timeout| async move {
                match req {
                    NativeRequest::Sharpen(_) => {
                        Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                    }
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Err(NativeReasonCode::NativeArtifactInvalid),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Invalid,
                            reason_code: NativeReasonCode::NativeArtifactInvalid,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    }),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(invalid_sel_summary["all_failed"], true);
        assert_eq!(invalid_sel_summary["epochs_simulated"], 0);
        assert_eq!(invalid_sel_summary["undecided"], 0);
        assert_eq!(invalid_sel_summary["errors"], 1);
        assert_eq!(invalid_sel_summary["total_calls"], 2);
        assert_eq!(
            invalid_sel_summary["runs"][0]["failure_stage"],
            "select_artifact_invalid"
        );

        // Multi-round submitted-seed: Round 1 captures valid `KeepIncumbent` (`Tie`), Round 2's
        // Select returns `Completed/Invalid`. Earlier captured Select MUST NOT mask Round 2's
        // invalid Select — MUST still classify as `select_artifact_invalid`, `epochs_simulated == 0`,
        // `errors == 1`, `total_calls == 4`!
        let multi_sel_report = report_dir.join("batch-submitted-round2-invalid-select.json");
        let multi_sel_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(2),
            output: Some(multi_sel_report.clone()),
            ..confirmed_opts.clone()
        };
        let select_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let select_calls_ref = select_calls.clone();
        let multi_sel_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &multi_sel_opts,
            move |req, _model, _timeout| {
                let select_calls = select_calls_ref.clone();
                async move {
                    match req {
                        NativeRequest::Sharpen(_) => {
                            Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                        }
                        NativeRequest::Select(_) => {
                            let n = select_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                Ok(fake_ok_select(SelectChoice::Tie))
                            } else {
                                Ok(NativeCompletion {
                                    result: Err(NativeReasonCode::NativeArtifactInvalid),
                                    evidence: NativeAttemptCompletion {
                                        phase: NativePhase::ArtifactValidation,
                                        execution: NativeExecution::Completed,
                                        outcome: NativeOutcome::Invalid,
                                        reason_code: NativeReasonCode::NativeArtifactInvalid,
                                        grade_failure: None,
                                        select_failure: None,
                                        process_failure: None,
                                        collected_at: Some(now()),
                                        preflight_started_at: Some(now()),
                                        inference_spawned_at: Some(now()),
                                        reported: Default::default(),
                                        cancellation: Default::default(),
                                    },
                                    diagnostics: Default::default(),
                                })
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(multi_sel_summary["all_failed"], true);
        assert_eq!(multi_sel_summary["epochs_simulated"], 0);
        assert_eq!(multi_sel_summary["undecided"], 0);
        assert_eq!(multi_sel_summary["errors"], 1);
        assert_eq!(multi_sel_summary["total_calls"], 4);
        assert_eq!(
            multi_sel_summary["runs"][0]["failure_stage"],
            "select_artifact_invalid"
        );

        // Multi-round submitted-seed early halt: Round 1 of 2 returns invalid Select ->
        // MUST halt immediately after recording & charging Round 1's terminal slot (2 calls,
        // NEVER spending doomed Round 2 Sharpen/Select calls!).
        let early_halt_report = report_dir.join("batch-submitted-round1-early-halt.json");
        let early_halt_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(2),
            output: Some(early_halt_report.clone()),
            ..confirmed_opts.clone()
        };
        let early_halt_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let early_halt_calls_ref = early_halt_calls.clone();
        let early_halt_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &early_halt_opts,
            move |req, _model, _timeout| {
                let count = early_halt_calls_ref.clone();
                async move {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    match req {
                        NativeRequest::Sharpen(_) => {
                            Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                        }
                        NativeRequest::Select(_) => Ok(NativeCompletion {
                            result: Err(NativeReasonCode::NativeArtifactInvalid),
                            evidence: NativeAttemptCompletion {
                                phase: NativePhase::ArtifactValidation,
                                execution: NativeExecution::Completed,
                                outcome: NativeOutcome::Invalid,
                                reason_code: NativeReasonCode::NativeArtifactInvalid,
                                grade_failure: None,
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                            diagnostics: Default::default(),
                        }),
                        _ => unreachable!(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(early_halt_summary["all_failed"], true);
        assert_eq!(early_halt_summary["epochs_simulated"], 0);
        assert_eq!(early_halt_summary["errors"], 1);
        assert_eq!(
            early_halt_summary["total_calls"], 2,
            "invalid Round 1 Select in 2-round submitted simulation must halt immediately without spending Round 2 calls"
        );
        assert_eq!(
            early_halt_calls.load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(
            early_halt_summary["runs"][0]["failure_stage"],
            "select_artifact_invalid"
        );
    }

    // 4. Canonical epoch selector ranks a bound rejected op ahead of a newer prepared-only row
    //    AND ignores a newer Unicode whitespace-only answer (matching Rust str::trim()).
    {
        let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let req_55 = json!({
            "epoch": 55,
            "solver": {
                "id": "native-55",
                "kind": "answer",
                "epoch": 55,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["state", "journal"],
                "history": [],
                "core_guidance": "Answer cleanly.",
                "guidance": ""
            }
        });
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,job_id,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','55:bound-rej','rejected',?1,?2,'job-55',?3,0,1,0,1700000100,1700000100)",
            params![
                serde_json::to_string(&req_55).unwrap(),
                json!({"answer": "Bound rejected state journal answer."}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
        let bound_rej_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','55:newer-prep','prepared',?1,?2,?3,0,1,0,1700000200,1700000200)",
            params![
                serde_json::to_string(&req_55).unwrap(),
                json!({"answer": "Newer prepared-only state journal answer."}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
        // Newer final row with Unicode NBSP/tab/newline whitespace-only answer MUST NOT mask bound_rej_id!
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','55:newer-nbsp','final',?1,?2,?3,0,1,0,1700000300,1700000300)",
            params![
                serde_json::to_string(&req_55).unwrap(),
                json!({"answer": "\u{00A0}\t\n  "}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
        let ro = Store::read_only(&config).unwrap().unwrap();
        assert_eq!(
            ro.canonical_answer_operation_for_epoch_with_overrides(
                55,
                crate::store::SimulationSelectionOverrides::default()
            )
            .unwrap(),
            Some(bound_rej_id),
            "bound rejected valid answer must outrank newer prepared-only and Unicode-whitespace-only rows"
        );
    }
}

#[tokio::test]
async fn batch_skips_overridden_or_unused_defaults_and_does_not_reopen_overrides() {
    let (tmp, mut config, _native_op_id, al_op_id) = sim_fixture();
    let config_path = tmp.path().join("config.toml");
    let missing_rubric = tmp.path().join("nonexistent-rubric.txt");
    let missing_sharpen = tmp.path().join("nonexistent-sharpen.txt");
    assert!(!missing_rubric.exists() && !missing_sharpen.exists());

    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: false,
        rubric: String::new().into(),
        rubric_file: Some(missing_rubric),
        sharpen_guidance: String::new().into(),
        sharpen_guidance_file: Some(missing_sharpen),
        ..AnswerLoopConfig::default()
    });

    let al_epoch = {
        let ro = Store::read_only(&config).unwrap().unwrap();
        ro.operation(al_op_id)
            .unwrap()
            .unwrap()
            .strict_epoch
            .unwrap()
    };
    let al_only_batch = SimulateAnswerBatchOptions {
        start_epoch: al_epoch,
        end_epoch: al_epoch,
        pitch_count: None,
        max_sharpen_rounds: None,
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: None,
        confirm: false,
    };
    let al_batch_out = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &al_only_batch,
        |_, _, _| async { unreachable!("dry-run must never invoke runner") },
    )
    .await
    .expect(
        "batch on historical AnswerLoop epoch must skip unused nonexistent config fallback files",
    );
    assert_eq!(al_batch_out["runs"][0]["operation_id"], json!(al_op_id));

    let conn = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let t_now = now();
    let ans_rev = config.lane_revision(LaneId::Answer).unwrap();
    let control_gen: i64 = conn
        .query_row(
            "SELECT generation FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    for ep in [61u64, 62u64] {
        let req = json!({
            "solver": {
                "id": format!("a{ep}-mc"),
                "kind": "answer",
                "epoch": ep,
                "words": ["burn"],
                "min_chars": 10,
                "max_chars": 500,
                "history": [],
                "core_guidance": "Answer cleanly.",
                "guidance": ""
            }
        });
        let pay = json!({"answer": format!("burn historical answer epoch {ep}")}).to_string();
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,result,job_id,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer',?1,'final',?2,?3,'{}',?4,?5,?6,1,0,?7,?7)",
            rusqlite::params![
                format!("{ep}:mc"),
                req.to_string(),
                pay,
                format!("job-{ep}-mc"),
                &ans_rev,
                control_gen,
                t_now
            ],
        )
        .unwrap();
    }
    let cli_rubric = tmp.path().join("cli-rubric.txt");
    let cli_sharpen = tmp.path().join("cli-sharpen.txt");
    let ranked_rubric_text = "RANKED_RUBRIC_SENTINEL";
    let ranked_sharpen_text = "RANKED_SHARPEN_SENTINEL";
    std::fs::write(&cli_rubric, ranked_rubric_text).unwrap();
    std::fs::write(&cli_sharpen, ranked_sharpen_text).unwrap();

    let confirmed_opts = SimulateAnswerBatchOptions {
        start_epoch: 61,
        end_epoch: 62,
        pitch_count: None,
        max_sharpen_rounds: Some(1),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: Some(cli_rubric.clone()),
        sharpen_guidance_file: Some(cli_sharpen.clone()),
        select_guidance_file: None,
        start_from: StartFrom::Submitted,
        max_total_calls: None,
        output: None,
        confirm: true,
    };
    let seen_rubrics = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_rubrics_cb = std::sync::Arc::clone(&seen_rubrics);
    let cli_rubric_cb = cli_rubric.clone();
    let cli_sharpen_cb = cli_sharpen.clone();
    let out = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &confirmed_opts,
        move |req, _model, _timeout| {
            let seen = std::sync::Arc::clone(&seen_rubrics_cb);
            let r_path = cli_rubric_cb.clone();
            let s_path = cli_sharpen_cb.clone();
            async move {
                let _ = std::fs::remove_file(&r_path);
                let _ = std::fs::write(&s_path, "MUTATED_AFTER_RANKING");
                match req {
                    NativeRequest::Sharpen(task) => {
                        let sr = task.request();
                        seen.lock().unwrap().push(sr.rubric.clone());
                        assert!(sr.sharpen_guidance.contains(ranked_sharpen_text));
                        Ok(fake_ok_answer("burn sharpened answer"))
                    }
                    NativeRequest::Select(task) => {
                        seen.lock().unwrap().push(task.request().rubric.clone());
                        Ok(fake_ok_select(SelectChoice::B))
                    }
                    NativeRequest::Answer(_) | NativeRequest::Grade(_) => {
                        unreachable!("submitted mode runs sharpen/select only")
                    }
                }
            }
        },
    )
    .await
    .expect(
        "batch with CLI overrides must skip nonexistent config fallbacks and use preloaded bytes",
    );
    assert_eq!(out["errors"], json!(0));
    assert_eq!(out["epochs_simulated"], json!(2));
    let rubrics = seen_rubrics.lock().unwrap();
    assert!(rubrics.len() >= 2 && rubrics.iter().all(|r| r == ranked_rubric_text));
}

#[tokio::test]
async fn simulate_delivers_select_critique_and_naturalness_lint_to_sharpen() {
    let (tmp, config, _native_op_id, al_op_id) = sim_fixture();
    let config_path = tmp.path().join("config.toml");
    // Update fixture operation words to 3 distinct words so triplet lint exercises cleanly.
    {
        let conn = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let raw: String = conn
            .query_row(
                "SELECT request FROM operations WHERE id=?1",
                [al_op_id],
                |r| r.get(0),
            )
            .unwrap();
        let mut req: Value = serde_json::from_str(&raw).unwrap();
        req["solver"]["words"] = json!(["oasis", "prism", "yarrow"]);
        conn.execute(
            "UPDATE operations SET request=?2 WHERE id=?1",
            params![al_op_id, serde_json::to_string(&req).unwrap()],
        )
        .unwrap();
    }
    let opts = SimulateAnswerOptions {
        operation_id: al_op_id,
        pitch_count: Some(2),
        max_sharpen_rounds: Some(1),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: None,
        confirm: true,
    };
    let seen_critique = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_cb = std::sync::Arc::clone(&seen_critique);
    let pitch_n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pitch_cb = std::sync::Arc::clone(&pitch_n);
    let res = simulate_answer_with_runner(
        &config_path,
        &config,
        &opts,
        move |req, _model, _timeout| {
            let seen = std::sync::Arc::clone(&seen_cb);
            let pn = std::sync::Arc::clone(&pitch_cb);
            async move {
                match req {
                    NativeRequest::Answer(_) => {
                        let idx = pn.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx == 0 {
                            Ok(fake_ok_answer(
                                "An oasis log opens one. A prism check opens one. A yarrow entry opens one.",
                            ))
                        } else {
                            Ok(fake_ok_answer(
                                "Operators record oasis relays using prism checks and yarrow audits daily.",
                            ))
                        }
                    }
                    NativeRequest::Sharpen(task) => {
                        seen.lock()
                            .unwrap()
                            .push(task.request().critique_context.clone());
                        Ok(fake_ok_answer(
                            "Operators reconcile oasis relays and prism logs against each yarrow audit.",
                        ))
                    }
                    NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                    NativeRequest::Grade(_) => unreachable!(),
                }
            }
        },
    )
    .await
    .expect("simulate must complete with critique_context wired into Sharpen");
    assert_eq!(res["execution_disposition"], json!("completed"));
    assert!(res["winner_naturalness"].is_object());
    let crits = seen_critique.lock().unwrap();
    assert_eq!(crits.len(), 1);
    assert!(
        crits[0].contains("Latest pairwise select note"),
        "Sharpen must receive resolved Select critique: {}",
        crits[0]
    );
    // Pitch metadata parity with live runtime/answerloop.rs: all Pitch slots record round=0.
    let report_path = PathBuf::from(res["report_path"].as_str().unwrap());
    let report_json: Value = serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    let pitch_slots: Vec<&Value> = report_json["slots"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["stage"] == "pitch")
        .collect();
    assert_eq!(pitch_slots.len(), 2);
    assert!(
        pitch_slots.iter().all(|s| s["round"] == 0),
        "every simulated Pitch slot must match live reservation round=0: {pitch_slots:?}"
    );
}

#[tokio::test]
async fn simulate_max_total_calls_rejects_before_launch_and_includes_comparison() {
    let (dir, cfg, op_loop, _op_native) = sim_fixture();
    let cfg_path = dir.path().join("config.toml");
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let calls_ref = calls.clone();
    let err = simulate_answer_with_runner(
        &cfg_path,
        &cfg,
        &SimulateAnswerOptions {
            operation_id: op_loop,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: Some(5),
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(fake_ok_answer("unused")) }
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("--max-total-calls"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn simulate_max_total_calls_batch_rejects_whole_batch_before_any_launch() {
    let (dir, cfg, _op_native, _op_loop) = sim_fixture();
    let cfg_path = dir.path().join("config.toml");
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let calls_ref = calls.clone();
    let err = simulate_answer_batch_with_runner(
        &cfg_path,
        &cfg,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 51,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: Some(10),
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(fake_ok_answer("unused")) }
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("--max-total-calls"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn simulate_max_total_calls_batch_halts_second_epoch_after_unknown() {
    let (dir, cfg, _op_native, _op_loop) = sim_fixture();
    let cfg_path = dir.path().join("config.toml");
    let seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seq_ref = seq.clone();
    let out = simulate_answer_batch_with_runner(
        &cfg_path,
        &cfg,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 51,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: Some(12),
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            let n = seq_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 0 {
                    Ok(fake_ok_answer(
                        "State machine journals preserve every commitment cleanly across restarts.",
                    ))
                } else {
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(seq.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(out["halted_after_unknown"], json!(true));
    assert_eq!(out["skipped_after_unknown"], json!(1));
    assert_eq!(out["epochs_simulated"], json!(1));
    assert_eq!(out["runs"][1]["verdict"], json!("skipped"));
    assert_eq!(
        out["runs"][1]["failure_stage"],
        json!("halted_after_unknown_slot")
    );
}

#[tokio::test]
async fn simulate_max_total_calls_not_started_not_charged_and_unknown_stops_spend() {
    let (dir, cfg, op_loop, _op_native) = sim_fixture();
    let cfg_path = dir.path().join("config.toml");
    let seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seq_ref = seq.clone();
    let out = simulate_answer_with_runner(
        &cfg_path,
        &cfg,
        &SimulateAnswerOptions {
            operation_id: op_loop,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: Some(6),
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            let n = seq_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 0 {
                    Ok(fake_ok_answer(
                        "State machine journals preserve every commitment cleanly across restarts.",
                    ))
                } else {
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(out["approved_max_total_calls"], json!(6));
    assert_eq!(out["calls_used"], json!(2));
    assert_eq!(
        out["stop_reason"],
        json!("incumbent_kept_after_slot_unknown")
    );
    assert_eq!(seq.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn qualification_delay_exhausting_run_deadline_returns_not_started_without_one_second_fallback()
 {
    use super::runner::{SlotBudget, execute_native_slot_bounded, run_counted_slot};
    use crate::config::ModelConfig;
    use crate::solver::contract::{AnswerTask, ModelSelection};
    use crate::solver::{
        ExecutionDeadline, InferenceStart, PreflightCompletion, PreflightStart, SolverRequest,
        start_preflight,
    };
    use std::os::unix::fs::PermissionsExt;

    let expired_budget = SlotBudget {
        slot_timeout: Duration::from_secs(30),
        run_deadline_at: now() + 30,
        run_deadline_instant: tokio::time::Instant::now(),
    };
    assert!(expired_budget.launch_deadline().is_none());

    let mut allowance = Some(crate::decision::answer_loop::Allowance {
        approved: 2,
        spent: 0,
    });
    let mut calls_used = 0u32;
    let invoked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let invoked_ref = std::sync::Arc::clone(&invoked);
    let task = AnswerTask::new_answerloop_pitch(SolverRequest {
        id: "qual-expired-1".into(),
        kind: LaneId::Answer,
        epoch: 52,
        words: vec!["state".into()],
        min_chars: 10,
        max_chars: 200,
        assignment: None,
        candidate: None,
        history: Vec::new(),
        guidance: String::new(),
        core_guidance: "Write a clear answer.".into(),
        candidate_author: None,
        author_history: None,
    })
    .unwrap();
    let (comp, exec, outcome) = run_counted_slot(
        &mut allowance,
        &mut calls_used,
        &mut move |_, _, _| {
            invoked_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(fake_ok_answer("never called")) }
        },
        NativeRequest::Answer(task.clone()),
        ModelConfig::default(),
        expired_budget,
    )
    .await
    .unwrap();
    assert_eq!(exec, SlotExecution::NotStarted);
    assert_eq!(outcome, SlotOutcome::NotStarted);
    assert_eq!(
        comp.evidence.reason_code,
        NativeReasonCode::ModelDeadlineExceeded
    );
    assert_eq!(calls_used, 0);
    assert_eq!(allowance.unwrap().spent, 0);
    assert_eq!(invoked.load(std::sync::atomic::Ordering::SeqCst), 0);

    let tmp = tempfile::tempdir().unwrap();
    let launched_marker = tmp.path().join("inference-launched");
    let interpreter = tmp.path().join("fake-interp");
    std::fs::write(
        &interpreter,
        format!(
            "#!/bin/sh\nprintf launched > '{}'\nexit 0\n",
            launched_marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let command =
        serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"]).unwrap();
    let executable = tmp.path().join("slow-qual-hermes");
    std::fs::write(
        &executable,
        format!("#!/bin/sh\nsleep 0.25\nprintf '%s' '{command}'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();

    let model = ModelConfig {
        executable,
        ..ModelConfig::default()
    };
    let budget = SlotBudget {
        slot_timeout: Duration::from_secs(30),
        run_deadline_at: now() + 60,
        run_deadline_instant: tokio::time::Instant::now() + Duration::from_millis(120),
    };
    let comp = execute_native_slot_bounded(NativeRequest::Answer(task.clone()), model, budget)
        .await
        .unwrap();
    assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
    assert_eq!(comp.evidence.outcome, NativeOutcome::NotStarted);
    assert_eq!(
        comp.evidence.reason_code,
        NativeReasonCode::ModelDeadlineExceeded
    );
    assert!(!launched_marker.exists());

    let fast_executable = tmp.path().join("fast-qual-hermes");
    std::fs::write(
        &fast_executable,
        format!("#!/bin/sh\nprintf '%s' '{command}'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&fast_executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fast_model = ModelConfig {
        executable: fast_executable,
        ..ModelConfig::default()
    };
    let selection = ModelSelection::new(&fast_model).unwrap();
    let preflight = match start_preflight(
        NativeRequest::Answer(task.clone()),
        selection,
        Duration::from_secs(5),
    ) {
        PreflightStart::Started(flight) => flight.collect().await,
        PreflightStart::Finished(done) => panic!("unexpected preflight finish: {done:?}"),
    };
    let pending = match preflight {
        PreflightCompletion::Pending(pending) => pending,
        PreflightCompletion::Finished(done) => panic!("unexpected pending finish: {done:?}"),
    };
    let pre_spawn_deadline = ExecutionDeadline::from_run_deadlines(
        Duration::from_secs(30),
        now() + 60,
        tokio::time::Instant::now() + Duration::from_millis(80),
    )
    .unwrap();
    let _delay_guard = crate::solver::install_pre_spawn_delay_for_test(Duration::from_millis(160));
    let start = pending.start_with_launch_deadline(pre_spawn_deadline);
    drop(_delay_guard);
    match start {
        InferenceStart::Finished(done) => {
            assert_eq!(done.evidence.execution, NativeExecution::NotStarted);
            assert_eq!(done.evidence.outcome, NativeOutcome::NotStarted);
            assert_eq!(
                done.evidence.reason_code,
                NativeReasonCode::ModelDeadlineExceeded
            );
            assert!(done.evidence.inference_spawned_at.is_none());
        }
        InferenceStart::Started(_) => panic!("expired pre-spawn launch must not spawn"),
    }
    assert!(!launched_marker.exists());

    let wall_selection = ModelSelection::new(&fast_model).unwrap();
    let wall_preflight = match start_preflight(
        NativeRequest::Answer(task),
        wall_selection,
        Duration::from_secs(5),
    ) {
        PreflightStart::Started(flight) => flight.collect().await,
        PreflightStart::Finished(done) => panic!("unexpected preflight finish: {done:?}"),
    };
    let wall_pending = match wall_preflight {
        PreflightCompletion::Pending(pending) => pending,
        PreflightCompletion::Finished(done) => panic!("unexpected pending finish: {done:?}"),
    };
    let wall_expired = ExecutionDeadline {
        at: tokio::time::Instant::now() + Duration::from_secs(30),
        unix_seconds: now() - 1,
        controlling_limit: crate::solver::contract::ControllingTimeoutLimit::WallHeadroom,
    };
    match wall_pending.start_with_launch_deadline(wall_expired) {
        InferenceStart::Finished(done) => {
            assert_eq!(done.evidence.execution, NativeExecution::NotStarted);
            assert_eq!(done.evidence.outcome, NativeOutcome::NotStarted);
            assert_eq!(
                done.evidence.reason_code,
                NativeReasonCode::ModelDeadlineExceeded
            );
            assert!(done.evidence.inference_spawned_at.is_none());
        }
        InferenceStart::Started(_) => panic!("wall-expired launch must not spawn"),
    }
    assert!(!launched_marker.exists());
}

#[tokio::test]
async fn confirmed_simulate_single_and_batch_fail_when_cleanup_times_out() {
    struct ReleaseGuard(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    assert_eq!(SIMULATE_CLEANUP_TIMEOUT, Duration::from_secs(2));
    let (tmp, config, _native_op_id, al_op_id) = sim_fixture();
    let config_path = tmp.path().join("config.toml");

    let dry_opts = SimulateAnswerOptions {
        operation_id: al_op_id,
        pitch_count: Some(1),
        max_sharpen_rounds: Some(0),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: None,
        confirm: false,
    };
    let confirmed_opts = SimulateAnswerOptions {
        confirm: true,
        output: Some(tmp.path().join("cleanup-timeout-single.json")),
        ..dry_opts.clone()
    };
    let batch_opts = SimulateAnswerBatchOptions {
        start_epoch: 52,
        end_epoch: 52,
        pitch_count: Some(1),
        max_sharpen_rounds: Some(0),
        model: None,
        pitch_model: None,
        sharpen_model: None,
        select_model: None,
        user_guidance_file: None,
        rubric_file: None,
        sharpen_guidance_file: None,
        select_guidance_file: None,
        start_from: StartFrom::Fresh,
        max_total_calls: None,
        output: Some(tmp.path().join("cleanup-timeout-batch.json")),
        confirm: true,
    };

    let _cleanup_exclusive = CLEANUP_TEST_LOCK.write().await;
    let guard = ReleaseGuard(Some(crate::solver::pause_native_cleanup_for_test().await));

    let dry_ok = simulate_answer_with_cleanup_timeout(
        &config_path,
        &config,
        &dry_opts,
        Duration::from_millis(40),
        |_, _, _| async { unreachable!() },
    )
    .await;
    assert!(dry_ok.is_ok());

    let single_err = simulate_answer_with_cleanup_timeout(
        &config_path,
        &config,
        &confirmed_opts,
        Duration::from_millis(40),
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(_) => Ok(fake_ok_answer(
                    "Durable state machine journals preserve proof.",
                )),
                NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                _ => unreachable!(),
            }
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{single_err:#}").contains("cleanup timed out"));

    let batch_err = simulate_answer_batch_with_cleanup_timeout(
        &config_path,
        &config,
        &batch_opts,
        Duration::from_millis(40),
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(_) => Ok(fake_ok_answer(
                    "Durable state machine journals preserve proof.",
                )),
                NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                _ => unreachable!(),
            }
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{batch_err:#}").contains("cleanup timed out"));
    drop(guard);
    assert!(
        crate::solver::drain_native_cleanup_until(
            tokio::time::Instant::now() + Duration::from_secs(10)
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn late_cleanup_acknowledgement_after_deadline_returns_false_when_descheduled() {
    struct ReleaseGuard(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    let _cleanup_exclusive = CLEANUP_TEST_LOCK.write().await;
    let mut guard = ReleaseGuard(Some(crate::solver::pause_native_cleanup_for_test().await));

    let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
    let mut drain = Box::pin(crate::solver::drain_native_cleanup_until(deadline));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(matches!(
        drain.as_mut().poll(&mut cx),
        std::task::Poll::Pending
    ));

    tokio::time::sleep_until(deadline + Duration::from_millis(40)).await;
    if let Some(tx) = guard.0.take() {
        let _ = tx.send(());
    }
    crate::solver::flush_native_cleanup_worker_for_test().await;

    let drained = drain.await.unwrap();
    assert!(!drained);
}

#[tokio::test]
async fn oversized_comparison_select_preserves_paid_pitch_accounting_and_continues_batch() {
    let (dir, config, native_op_id, al_op_id) = sim_fixture();
    let config_path = dir.path().join("config.toml");
    let report_dir = dir.path().join("sim-out");
    std::fs::create_dir(&report_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let core_64k = format!("c{}", "\u{0001}".repeat(MAX_GUIDANCE_BYTES - 1));
    let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let raw_req: String = conn
        .query_row(
            "SELECT request FROM operations WHERE id = ?1",
            params![native_op_id],
            |r| r.get(0),
        )
        .unwrap();
    let mut req_val: Value = serde_json::from_str(&raw_req).unwrap();
    req_val["solver"]["core_guidance"] = json!(core_64k);
    let updated = conn
        .execute(
            "UPDATE operations SET request = ?1 WHERE id = ?2",
            params![serde_json::to_string(&req_val).unwrap(), native_op_id],
        )
        .unwrap();
    assert_eq!(updated, 1);
    let updated_al = conn
        .execute(
            "UPDATE operations SET payload = ?1 WHERE id = ?2",
            params![
                serde_json::to_string(&json!({
                    "answer": "Historical AnswerLoop state and journal winner."
                }))
                .unwrap(),
                al_op_id
            ],
        )
        .unwrap();
    assert_eq!(updated_al, 1);
    drop(conn);

    let user_path = dir.path().join("user-64k.txt");
    let rubric_path = dir.path().join("rubric-16k.txt");
    let select_path = dir.path().join("select-16k.txt");
    std::fs::write(&user_path, "\u{0001}".repeat(MAX_GUIDANCE_BYTES)).unwrap();
    std::fs::write(
        &rubric_path,
        format!("r{}", "\u{0001}".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES - 1)),
    )
    .unwrap();
    std::fs::write(
        &select_path,
        "\u{0001}".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
    )
    .unwrap();

    let select_launches_ep50 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let select_launches_ep51 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sel50 = std::sync::Arc::clone(&select_launches_ep50);
    let sel51 = std::sync::Arc::clone(&select_launches_ep51);
    let batch_report = report_dir.join("batch-oversized-comparison-select.json");
    let summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 51,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: Some(user_path.clone()),
            rubric_file: Some(rubric_path.clone()),
            sharpen_guidance_file: None,
            select_guidance_file: Some(select_path.clone()),
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: Some(batch_report.clone()),
            confirm: true,
        },
        move |req, _, _| {
            let sel50 = std::sync::Arc::clone(&sel50);
            let sel51 = std::sync::Arc::clone(&sel51);
            async move {
                match req {
                    NativeRequest::Answer(task) => {
                        let ep = task.request().epoch;
                        Ok(fake_ok_answer(&format!(
                            "Distinct epoch {ep} simulated state and journal answer."
                        )))
                    }
                    NativeRequest::Select(task) => {
                        if task.request().epoch == 50 {
                            sel50.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        } else if task.request().epoch == 51 {
                            sel51.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        Ok(fake_ok_select(SelectChoice::A))
                    }
                    _ => unreachable!("unexpected stage"),
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(
        select_launches_ep50.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        select_launches_ep51.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(summary["halted_after_unknown"], false);
    assert_eq!(summary["skipped_after_unknown"], 0);
    assert_eq!(summary["epochs_with_unknown_calls_used"], 0);
    assert_eq!(summary["partial"], true);
    assert_eq!(summary["all_failed"], false);
    assert_eq!(summary["errors"], 1);
    assert_eq!(summary["epochs_simulated"], 1);
    assert_eq!(summary["total_calls"], 3);
    assert_eq!(summary["total_calls_used_known"], 3);
    assert_eq!(summary["total_calls_attempted"], 3);
    assert_eq!(summary["runs"][0]["epoch"], 50);
    assert_eq!(summary["runs"][0]["verdict"], "error");
    assert_eq!(
        summary["runs"][0]["failure_stage"],
        "comparison_prelaunch_refused"
    );
    assert_eq!(summary["runs"][0]["calls_used"], 1);
    assert_eq!(summary["runs"][0]["calls_attempted"], 1);
    assert_eq!(summary["runs"][1]["epoch"], 51);
    assert_ne!(summary["runs"][1]["verdict"], "error");
    assert_ne!(summary["runs"][1]["verdict"], "skipped");
    assert_eq!(summary["runs"][1]["calls_used"], 2);
    assert_eq!(summary["runs"][1]["calls_attempted"], 2);
    assert!(batch_report.exists());

    let precheck_report = report_dir.join("batch-required-select-baseline.json");
    let pitch_launches_ep50 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let p50 = std::sync::Arc::clone(&pitch_launches_ep50);
    let precheck_summary = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 51,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: Some(user_path),
            rubric_file: Some(rubric_path),
            sharpen_guidance_file: None,
            select_guidance_file: Some(select_path),
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: Some(precheck_report),
            confirm: true,
        },
        move |req, _, _| {
            let p50 = std::sync::Arc::clone(&p50);
            async move {
                match req {
                    NativeRequest::Answer(task) => {
                        let ep = task.request().epoch;
                        if ep == 50 {
                            p50.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        Ok(fake_ok_answer(&format!(
                            "Distinct epoch {ep} slot {} simulated state and journal answer.",
                            task.request().id
                        )))
                    }
                    NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                    _ => unreachable!("unexpected stage"),
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(
        pitch_launches_ep50.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(precheck_summary["halted_after_unknown"], false);
    assert_eq!(precheck_summary["skipped_after_unknown"], 0);
    assert_eq!(precheck_summary["epochs_with_unknown_calls_used"], 0);
    assert_eq!(precheck_summary["runs"][0]["epoch"], 50);
    assert_eq!(precheck_summary["runs"][0]["verdict"], "error");
    assert_eq!(
        precheck_summary["runs"][0]["failure_stage"],
        "reconstruction_failed"
    );
    assert_eq!(precheck_summary["runs"][0]["calls_used"], 0);
    assert_eq!(precheck_summary["runs"][0]["calls_attempted"], 0);
    assert_eq!(precheck_summary["runs"][1]["epoch"], 51);
    assert_ne!(precheck_summary["runs"][1]["verdict"], "error");
    assert_ne!(precheck_summary["runs"][1]["verdict"], "skipped");
}
#[tokio::test]
async fn simulate_failed_slot_reports_exact_timeout_prelaunch_and_comparison_telemetry() {
    let (dir, mut config, native_id, loop_id) = sim_fixture();
    config
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .slot_timeout_seconds = Some(90);
    let config_path = dir.path().join("config.toml");

    // 1. Healthy completed run emits `failed_slot: null` in both stdout and persisted report.
    let clean = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(_) => Ok(fake_ok_answer(
                    "Clean simulated state and journal answer for telemetry check.",
                )),
                NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                _ => unreachable!("unexpected stage"),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(clean["execution_disposition"], "completed");
    assert!(clean["failed_slot"].is_null());
    assert_eq!(clean["assessed_tie"], false);
    assert_eq!(clean["identical_unassessed"], false);
    let clean_report: Value =
        serde_json::from_slice(&std::fs::read(clean["report_path"].as_str().unwrap()).unwrap())
            .unwrap();
    assert!(clean_report["failed_slot"].is_null());
    assert_eq!(clean_report["assessed_tie"], false);
    assert_eq!(clean_report["identical_unassessed"], false);

    // 2. Pitch 1 timeout (`Unknown`/`Unknown`/`hermes_timeout`) reports exact slot 1 telemetry.
    let seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_cb = std::sync::Arc::clone(&seq);
    let timed_out = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            let n = seq_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 0 {
                    Ok(fake_ok_answer(
                        "Pitch zero state and journal draft retained after slot one timeout.",
                    ))
                } else {
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(
        timed_out["stop_reason"],
        "incumbent_kept_after_slot_unknown"
    );
    assert_eq!(timed_out["failed_slot"]["slot_index"], 1);
    assert_eq!(timed_out["failed_slot"]["stage"], "pitch");
    assert_eq!(timed_out["failed_slot"]["execution"], "unknown");
    assert_eq!(timed_out["failed_slot"]["outcome"], "unknown");
    assert_eq!(timed_out["failed_slot"]["reason_code"], "hermes_timeout");
    assert_eq!(timed_out["failed_slot"]["timeout_seconds"], 90);
    assert_eq!(timed_out["failed_slot"]["effective_deadline_seconds"], 90);
    assert!(timed_out["failed_slot"]["elapsed_seconds"].is_u64());
    let timed_out_report: Value =
        serde_json::from_slice(&std::fs::read(timed_out["report_path"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(timed_out_report["failed_slot"], timed_out["failed_slot"]);

    // 3. Non-timeout prelaunch refusal reports exact `not_started` + `native_auth_unavailable`
    //    (never inventing timeout attribution).
    let prelaunch = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |_, _, _| async {
            Ok(NativeCompletion {
                result: Err(NativeReasonCode::NativeAuthUnavailable),
                evidence: NativeAttemptCompletion {
                    phase: NativePhase::Preflight,
                    execution: NativeExecution::NotStarted,
                    outcome: NativeOutcome::NotStarted,
                    reason_code: NativeReasonCode::NativeAuthUnavailable,
                    grade_failure: None,
                    select_failure: None,
                    process_failure: None,
                    collected_at: Some(now()),
                    preflight_started_at: Some(now()),
                    inference_spawned_at: None,
                    reported: Default::default(),
                    cancellation: Default::default(),
                },
                diagnostics: Default::default(),
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(prelaunch["execution_disposition"], "execution_refused");
    assert_eq!(prelaunch["failure_stage"], "native_prelaunch_refused");
    assert_eq!(prelaunch["failed_slot"]["slot_index"], 0);
    assert_eq!(prelaunch["failed_slot"]["stage"], "pitch");
    assert_eq!(prelaunch["failed_slot"]["execution"], "not_started");
    assert_eq!(prelaunch["failed_slot"]["outcome"], "not_started");
    assert_eq!(
        prelaunch["failed_slot"]["reason_code"],
        "native_auth_unavailable"
    );
    assert_eq!(prelaunch["failed_slot"]["timeout_seconds"], 90);
    assert_eq!(prelaunch["failed_slot"]["effective_deadline_seconds"], 90);
    assert!(prelaunch["failed_slot"]["elapsed_seconds"].is_u64());

    // 4. Failed comparison Select reports exact `comparison_select` slot telemetry.
    let cmp_failed = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: native_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(_) => Ok(fake_ok_answer(
                    "Simulated state and journal draft for comparison failure check.",
                )),
                NativeRequest::Select(_) => Ok(NativeCompletion {
                    result: Err(NativeReasonCode::NativeArtifactInvalid),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::ArtifactValidation,
                        execution: NativeExecution::Completed,
                        outcome: NativeOutcome::Invalid,
                        reason_code: NativeReasonCode::NativeArtifactInvalid,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: Some(now()),
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                    diagnostics: Default::default(),
                }),
                _ => unreachable!("unexpected stage"),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(cmp_failed["execution_disposition"], "execution_refused");
    assert_eq!(cmp_failed["failure_stage"], "comparison_artifact_invalid");
    assert_eq!(cmp_failed["failed_slot"]["slot_index"], 1);
    assert_eq!(cmp_failed["failed_slot"]["stage"], "comparison_select");
    assert_eq!(cmp_failed["failed_slot"]["execution"], "completed");
    assert_eq!(cmp_failed["failed_slot"]["outcome"], "invalid");
    assert_eq!(
        cmp_failed["failed_slot"]["reason_code"],
        "native_artifact_invalid"
    );
    assert_eq!(cmp_failed["failed_slot"]["timeout_seconds"], 90);
    assert_eq!(cmp_failed["failed_slot"]["effective_deadline_seconds"], 90);
    assert!(cmp_failed["failed_slot"]["elapsed_seconds"].is_u64());
}

#[tokio::test]
async fn simulate_batch_halted_after_unknown_marks_partial_and_distinguishes_ties_and_skips() {
    let (dir, mut config, _native_id, _loop_id) = sim_fixture();
    config
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .slot_timeout_seconds = Some(75);
    // Insert epoch 53 leaving epoch 52 unmatched (`skipped_epochs: [52]`, `unmatched_skipped_epochs: 1`).
    {
        let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let req_53 = json!({
            "epoch": 53,
            "solver": {
                "id": "native-53",
                "kind": "answer",
                "epoch": 53,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["state", "journal"],
                "history": [],
                "core_guidance": "Answer cleanly.",
                "guidance": ""
            }
        });
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','53:native','final',?1,?2,?3,0,1,0,1700000100,1700000100)",
            params![
                serde_json::to_string(&req_53).unwrap(),
                json!({"answer": "Historical epoch 53 state journal baseline."}).to_string(),
                config.lane_revision(LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
    }
    let config_path = dir.path().join("config.toml");

    // 1. Dry-run separates `skipped_epochs` and `unmatched_skipped_epochs`.
    let dry = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 53,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
        |_, _, _| async { unreachable!("dry-run must never launch solver") },
    )
    .await
    .unwrap();
    assert_eq!(dry["skipped_epochs"], json!([52]));
    assert_eq!(dry["unmatched_skipped_epochs"], 1);

    // 2. Confirmed batch cleanly distinguishes assessed ties vs identical-text shortcuts on each run.
    let clean_batch = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 53,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        |req, _, _| async move {
            match req {
                NativeRequest::Answer(task) => match task.request().epoch {
                    50 => Ok(fake_ok_answer(
                        "Distinct epoch 50 simulated state and journal candidate.",
                    )),
                    51 => Ok(fake_ok_answer(
                        "Historical AnswerLoop state and journal winner.",
                    )),
                    53 => Ok(fake_ok_answer(
                        "Simulated winning epoch 53 state and journal candidate.",
                    )),
                    other => unreachable!("unexpected epoch {other}"),
                },
                NativeRequest::Select(task) => {
                    if task.request().epoch == 50 {
                        Ok(fake_ok_select(SelectChoice::Tie))
                    } else {
                        let choice = if task.request().candidate_a.starts_with("Simulated winning")
                        {
                            SelectChoice::A
                        } else {
                            SelectChoice::B
                        };
                        Ok(fake_ok_select(choice))
                    }
                }
                _ => unreachable!("unexpected stage"),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(clean_batch["epochs_simulated"], 3);
    assert_eq!(clean_batch["wins"], 1);
    assert_eq!(clean_batch["losses"], 0);
    assert_eq!(clean_batch["ties"], 2);
    assert_eq!(clean_batch["assessed_ties"], 1);
    assert_eq!(clean_batch["identical_unassessed"], 1);
    assert_eq!(clean_batch["assessed_comparisons"], 2);
    assert_eq!(clean_batch["skipped_epochs"], json!([52]));
    assert_eq!(clean_batch["unmatched_skipped_epochs"], 1);
    assert_eq!(clean_batch["skipped_after_unknown"], 0);
    assert_eq!(clean_batch["halted_after_unknown"], false);
    assert_eq!(clean_batch["partial"], false);
    assert_eq!(clean_batch["all_failed"], false);
    assert_eq!(clean_batch["runs"][0]["verdict"], "tie");
    assert_eq!(clean_batch["runs"][0]["assessed_tie"], true);
    assert_eq!(clean_batch["runs"][0]["identical_unassessed"], false);
    assert!(clean_batch["runs"][0]["failed_slot"].is_null());
    assert_eq!(clean_batch["runs"][1]["verdict"], "tie");
    assert_eq!(clean_batch["runs"][1]["assessed_tie"], false);
    assert_eq!(clean_batch["runs"][1]["identical_unassessed"], true);
    assert!(clean_batch["runs"][1]["failed_slot"].is_null());
    assert_eq!(clean_batch["runs"][2]["verdict"], "win");
    assert_eq!(clean_batch["runs"][2]["assessed_tie"], false);
    assert_eq!(clean_batch["runs"][2]["identical_unassessed"], false);
    assert!(clean_batch["runs"][2]["failed_slot"].is_null());

    // 3. Batch halted after an unknown slot in epoch 50 marks `partial: true`, preserves
    //    `all_failed: false`, separates `unmatched_skipped_epochs` from `skipped_after_unknown`,
    //    and reports exact `failed_slot` on the triggering run.
    let seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_cb = std::sync::Arc::clone(&seq);
    let halted = simulate_answer_batch_with_runner(
        &config_path,
        &config,
        &SimulateAnswerBatchOptions {
            start_epoch: 50,
            end_epoch: 53,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            let n = seq_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 0 {
                    Ok(fake_ok_answer(
                        "Epoch 50 pitch zero state and journal draft retained on timeout.",
                    ))
                } else {
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(halted["epochs_simulated"], 1);
    assert_eq!(halted["errors"], 0);
    assert_eq!(halted["halted_after_unknown"], true);
    assert_eq!(halted["skipped_after_unknown"], 2);
    assert_eq!(halted["skipped_epochs"], json!([52]));
    assert_eq!(halted["unmatched_skipped_epochs"], 1);
    assert_eq!(halted["partial"], true);
    assert_eq!(halted["all_failed"], false);
    assert_eq!(halted["runs"][0]["failed_slot"]["slot_index"], 1);
    assert_eq!(halted["runs"][0]["failed_slot"]["stage"], "pitch");
    assert_eq!(halted["runs"][0]["failed_slot"]["execution"], "unknown");
    assert_eq!(halted["runs"][0]["failed_slot"]["outcome"], "unknown");
    assert_eq!(
        halted["runs"][0]["failed_slot"]["reason_code"],
        "hermes_timeout"
    );
    assert_eq!(halted["runs"][0]["failed_slot"]["timeout_seconds"], 75);
    assert_eq!(
        halted["runs"][0]["failed_slot"]["effective_deadline_seconds"],
        75
    );
    assert!(halted["runs"][0]["failed_slot"]["elapsed_seconds"].is_u64());
    assert_eq!(halted["runs"][0]["assessed_tie"], false);
    assert_eq!(halted["runs"][0]["identical_unassessed"], false);
    assert_eq!(halted["runs"][1]["verdict"], "skipped");
    assert_eq!(
        halted["runs"][1]["failure_stage"],
        "halted_after_unknown_slot"
    );
    assert!(halted["runs"][1]["failed_slot"].is_null());
    assert_eq!(halted["runs"][1]["assessed_tie"], false);
    assert_eq!(halted["runs"][1]["identical_unassessed"], false);
    assert_eq!(halted["runs"][2]["verdict"], "skipped");
    assert!(halted["runs"][2]["failed_slot"].is_null());
}

#[tokio::test]
async fn simulate_failed_slot_reports_clamped_effective_deadline_and_elapsed_seconds() {
    let (dir, mut config, _native_id, loop_id) = sim_fixture();
    let al = config
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap();
    al.slot_timeout_seconds = Some(90);
    al.run_timeout_seconds = Some(25);
    let config_path = dir.path().join("config.toml");

    let seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_cb = std::sync::Arc::clone(&seq);
    let timed_out = simulate_answer_with_runner(
        &config_path,
        &config,
        &SimulateAnswerOptions {
            operation_id: loop_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        },
        move |_, _, _| {
            let n = seq_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n == 0 {
                    Ok(fake_ok_answer(
                        "Pitch zero state and journal draft retained before clamped timeout.",
                    ))
                } else {
                    tokio::time::sleep(Duration::from_millis(1050)).await;
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                        diagnostics: Default::default(),
                    })
                }
            }
        },
    )
    .await
    .unwrap();

    let failed = &timed_out["failed_slot"];
    assert_eq!(failed["slot_index"], 1);
    assert_eq!(failed["stage"], "pitch");
    assert_eq!(failed["timeout_seconds"], 90);
    let elapsed = failed["elapsed_seconds"]
        .as_u64()
        .expect("elapsed_seconds must be emitted");
    assert!(elapsed >= 1, "expected elapsed >= 1s, got {elapsed}");
    let effective = failed["effective_deadline_seconds"]
        .as_u64()
        .expect("effective_deadline_seconds must be emitted");
    assert!(
        (20..=25).contains(&effective),
        "expected effective_deadline_seconds clamped to run_timeout (<=25), got {effective}"
    );
    let report: Value =
        serde_json::from_slice(&std::fs::read(timed_out["report_path"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(report["failed_slot"], *failed);

    // Direct unit check on `extract_failed_slot`: omits optional timing fields when unavailable,
    // emits both when present, and uses typed `SimulateFailureStage` + `TelemetryStage` matching.
    let sharpen_invalid = SlotTelemetry {
        slot_index: 1,
        stage: TelemetryStage::Sharpen,
        execution: SlotExecution::Completed,
        outcome: SlotOutcome::Invalid,
        decision: Some(SlotDecision::CandidateInvalid),
        reason_code: Some("sharpen_bad".into()),
        elapsed_seconds: None,
        effective_deadline_seconds: None,
    };
    let select_invalid = SlotTelemetry {
        slot_index: 2,
        stage: TelemetryStage::Select,
        execution: SlotExecution::Completed,
        outcome: SlotOutcome::Invalid,
        decision: Some(SlotDecision::KeepIncumbent),
        reason_code: Some("select_bad".into()),
        elapsed_seconds: Some(14),
        effective_deadline_seconds: Some(25),
    };
    let omitted = extract_failed_slot(
        std::slice::from_ref(&sharpen_invalid),
        None,
        StopReason::Invalidated,
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::SharpenArtifactInvalid,
        },
        90,
    );
    assert_eq!(omitted["stage"], "sharpen");
    assert!(omitted.get("elapsed_seconds").is_none());
    assert!(omitted.get("effective_deadline_seconds").is_none());

    let attributed = extract_failed_slot(
        &[sharpen_invalid, select_invalid],
        None,
        StopReason::Invalidated,
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::SelectArtifactInvalid,
        },
        90,
    );
    assert_eq!(attributed["slot_index"], 2);
    assert_eq!(attributed["stage"], "select");
    assert_eq!(attributed["timeout_seconds"], 90);
    assert_eq!(attributed["elapsed_seconds"], 14);
    assert_eq!(attributed["effective_deadline_seconds"], 25);
}

#[test]
fn classify_comparison_distinguishes_wins_losses_assessed_ties_and_identical_shortcuts() {
    let win_raw = json!({
        "preferred": "simulated_winner",
        "eligibility_assessed": true
    });
    let win = classify_comparison(&win_raw);
    assert_eq!(win.verdict, ComparisonVerdict::Win);
    assert!(!win.assessed_tie);
    assert!(!win.identical_unassessed);

    for baseline in [
        "historical_submitted",
        "historical_possibly_sent",
        "historical_prepared",
    ] {
        let loss_raw = json!({
            "preferred": baseline,
            "eligibility_assessed": true
        });
        let loss = classify_comparison(&loss_raw);
        assert_eq!(loss.verdict, ComparisonVerdict::Loss);
        assert!(!loss.assessed_tie);
        assert!(!loss.identical_unassessed);
    }

    let assessed_tie_raw = json!({
        "preferred": "tie",
        "eligibility_assessed": true
    });
    let assessed_tie = classify_comparison(&assessed_tie_raw);
    assert_eq!(assessed_tie.verdict, ComparisonVerdict::Tie);
    assert!(assessed_tie.assessed_tie);
    assert!(!assessed_tie.identical_unassessed);

    let identical_raw = json!({
        "preferred": "tie",
        "eligibility_assessed": false,
        "basis": "identical_to_historical_baseline"
    });
    let identical = classify_comparison(&identical_raw);
    assert_eq!(identical.verdict, ComparisonVerdict::Tie);
    assert!(!identical.assessed_tie);
    assert!(identical.identical_unassessed);

    let undecided = classify_comparison(&Value::Null);
    assert_eq!(undecided.verdict, ComparisonVerdict::Undecided);
    assert!(!undecided.assessed_tie);
    assert!(!undecided.identical_unassessed);
}

#[tokio::test]
async fn simulate_failed_slot_uses_launch_budget_after_preflight_delay() {
    use super::runner::{SlotBudget, run_counted_slot_timed};
    let run_deadline_at = crate::store::now() + 25;
    let budget = SlotBudget {
        slot_timeout: Duration::from_secs(90),
        run_deadline_at,
        run_deadline_instant: tokio::time::Instant::now() + Duration::from_secs(25),
    };
    let mut allowance = None;
    let mut calls_used = 0_u32;
    let spawned_after_preflight = run_deadline_at - 15;
    let mut runner = |_req: NativeRequest, _model: ModelConfig, _b: SlotBudget| async move {
        Ok(NativeCompletion {
            result: Err(NativeReasonCode::ModelDeadlineExceeded),
            evidence: NativeAttemptCompletion {
                phase: NativePhase::Inference,
                execution: NativeExecution::Unknown,
                outcome: NativeOutcome::Unknown,
                reason_code: NativeReasonCode::ModelDeadlineExceeded,
                grade_failure: None,
                select_failure: None,
                process_failure: None,
                collected_at: Some(run_deadline_at),
                preflight_started_at: Some(run_deadline_at - 25),
                inference_spawned_at: Some(spawned_after_preflight),
                reported: Default::default(),
                cancellation: Default::default(),
            },
            diagnostics: Default::default(),
        })
    };
    let task = crate::solver::contract::AnswerTask::new(crate::solver::SolverRequest {
        id: "sim-preflight-delay".to_owned(),
        kind: crate::capability::LaneId::Answer,
        epoch: 205,
        words: vec!["state".to_owned()],
        min_chars: 10,
        max_chars: 280,
        assignment: None,
        candidate: None,
        history: vec![],
        guidance: String::new(),
        core_guidance: "Answer concisely.".to_owned(),
        candidate_author: None,
        author_history: None,
    })
    .unwrap();
    let res = run_counted_slot_timed(
        &mut allowance,
        &mut calls_used,
        &mut runner,
        NativeRequest::Answer(task),
        ModelConfig::default(),
        budget,
    )
    .await
    .unwrap();
    assert_eq!(res.exec, SlotExecution::Unknown);
    assert_eq!(res.effective_deadline_seconds, Some(15));
}
