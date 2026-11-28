use super::*;
use crate::answerloop::{
    PresentationOrder, SlotDecision, SlotExecution, SlotOutcome, Stage, StopReason,
};
use crate::config::{AnswerLoopConfig, CountLimit};
use crate::solver::SolverRequest;
use crate::solver::contract::{
    AnswerTask, EvidenceSource, ModelSelection, NativeAttemptCompletion, NativeExecution,
    NativeOutcome, NativePhase, NativeReasonCode, NativeReportedEvidence, NativeRequest, Reported,
};
use crate::store::answerloop::{
    AnswerLoopRunDraft, AnswerLoopSlotOutcome, AnswerLoopSlotReservation, compute_winner_proof,
};
use std::time::{Duration, Instant};

fn answerloop_fixture(max_attempts: CountLimit) -> (tempfile::TempDir, Config, AccountLock, Store) {
    let (dir, mut config) = super::tests::bound_fixture();
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.model.core_guidance = "Answer the supplied task.".into();
    config.capabilities.answer.preparation.max_attempts_per_work = max_attempts;
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        run_timeout_seconds: Some(600),
        material_retention_days: 30,
        ..AnswerLoopConfig::default()
    });
    config.capabilities.answer.schedule.retry_seconds = 1;
    let (writer, mut store) = AccountLock::acquire(&config).unwrap();
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    store.set_paused(false, &account).unwrap();
    store.set_authority_epoch(1).unwrap();
    store.runtime_state(&config, false).unwrap();
    (dir, config, writer, store)
}

fn current_stamp(store: &Store, config: &Config) -> AdmissionStampSnapshot {
    AdmissionStampSnapshot {
        account_generation: store.control().unwrap().generation,
        lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
        authority_epoch: 1,
        lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
    }
}

fn answer_policy(config: &Config, stamp: &AdmissionStampSnapshot) -> Value {
    let preparation = config.preparation(LaneId::Answer).unwrap();
    json!({
        "lane_revision": stamp.lane_config_revision,
        "producer_revision": config.producer_revision(LaneId::Answer).unwrap(),
        "model_seconds": config.model_seconds(LaneId::Answer).unwrap(),
        "max_attempts_per_work": preparation.max_attempts_per_work,
        "retry_uncertain": preparation.retry_uncertain,
        "max_uncertain_replacements_per_work": preparation.max_uncertain_replacements_per_work,
    })
}

fn sample_request(epoch: u64) -> Value {
    json!({
        "epoch": epoch,
        "challenge": "Explain verifiable state transitions.",
        "solver": {
            "id": format!("req-{epoch}"),
            "kind": "answer",
            "epoch": epoch,
            "min_chars": 10,
            "max_chars": 500,
            "words": ["state", "journal"],
            "history": ["old duplicate answer with state and journal"],
            "guidance": "secret user guidance that must not persist in operations.request",
            "core_guidance": "secret core guidance that must not persist in operations.request"
        }
    })
}

fn begin_run(
    store: &mut Store,
    config: &Config,
    account: &AccountAdmissionGuard,
    gate: &LaneAdmissionGuard,
    key: &str,
    epoch: u64,
) -> Option<(Operation, OperationBinding)> {
    let stamp = current_stamp(store, config);
    let req = sample_request(epoch);
    let frozen_json = serde_json::to_string(&req).unwrap();
    let policy = answer_policy(config, &stamp);
    store
        .begin_answerloop_preparation(
            config,
            account,
            gate,
            &stamp,
            AnswerLoopRunDraft {
                work_key: key,
                epoch,
                request: &req,
                frozen_request_json: &frozen_json,
                core_guidance: "core guidance",
                user_guidance: "user guidance",
                sharpen_guidance: "sharpen guidance",
                select_guidance: "select guidance",
                rubric: "rubric text",
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
}

fn reserve_native(
    store: &mut Store,
    config: &Config,
    account: &AccountAdmissionGuard,
    gate: &LaneAdmissionGuard,
    key: &str,
) -> Option<(Operation, ModelProducerProvenance)> {
    let stamp = current_stamp(store, config);
    let model = config.model(LaneId::Answer).unwrap();
    let native = NativeRequest::Answer(
        AnswerTask::new(SolverRequest {
            id: format!(
                "native-{}",
                store.attempt_count(LaneId::Answer, key).unwrap()
            ),
            kind: LaneId::Answer,
            epoch: 1,
            words: vec!["state".into(), "journal".into()],
            min_chars: 10,
            max_chars: 500,
            assignment: None,
            candidate: None,
            history: vec![],
            guidance: model.guidance.to_string(),
            core_guidance: model.core_guidance.to_string(),
            candidate_author: None,
            author_history: None,
        })
        .unwrap(),
    );
    let policy = answer_policy(config, &stamp);
    let draft = ModelProducerDraft {
        task_kind: "answer".into(),
        request_id: native.request().id.clone(),
        request_digest: native.digest().unwrap(),
        lane_config_revision: stamp.lane_config_revision.clone(),
        requested: ModelSelection::new(model).unwrap(),
        preflight_admission: stamp.clone(),
    };
    store
        .begin_model_attempt(
            config,
            account,
            gate,
            &stamp,
            LaneId::Answer,
            key,
            &json!({"solver": native.request()}),
            None,
            &policy,
            draft,
        )
        .unwrap()
}

fn native_completion(
    execution: NativeExecution,
    outcome: NativeOutcome,
) -> NativeAttemptCompletion {
    NativeAttemptCompletion {
        phase: NativePhase::Inference,
        execution,
        outcome,
        reason_code: NativeReasonCode::NativeArtifactInvalid,
        grade_failure: None,
        collected_at: Some(now()),
        preflight_started_at: Some(now()),
        inference_spawned_at: Some(now()),
        reported: NativeReportedEvidence {
            model: Some(Reported {
                value: "openai/test".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            ..Default::default()
        },
        cancellation: Default::default(),
    }
}

#[test]
fn shared_work_key_budget_unions_native_and_answerloop_without_double_charging_or_id_collision() {
    let (_dir, config, _writer, mut store) = answerloop_fixture(3.into());
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();
    let key = "42:shared-budget";

    // 1. Spend 1 native attempt (invalid) on the shared work_key.
    let (mut native_op, native_prov) =
        reserve_native(&mut store, &config, &account, &gate, key).unwrap();
    let deadline = now() + 60;
    store
        .capture_model_pending(native_op.id, 1000, deadline)
        .unwrap();
    assert!(
        store
            .admit_model_launch(
                &config,
                &account,
                &gate,
                &native_prov.preflight_admission,
                &native_prov.operation,
                deadline,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
    );
    native_op.state = "rejected".into();
    store
        .finish_model_attempt(
            &native_prov.operation,
            &native_op,
            &native_completion(NativeExecution::Completed, NativeOutcome::Invalid),
            "model_result_invalid",
        )
        .unwrap();
    let assess = store
        .model_retry_assessment(LaneId::Answer, key, &config, now())
        .unwrap();
    assert_eq!((assess.total_attempts, assess.reserved_attempts), (1, 0));

    // 2. Start AnswerLoop run on the same work_key: inter-slot active run reserves 1 slot,
    //    and AnswerLoop parent row adds ZERO spurious legacy charges.
    let (op, binding) = begin_run(&mut store, &config, &account, &gate, key, 42).unwrap();
    assert_eq!(op.state, "loop_active");
    assert!(op.payload.is_none());
    // Guidance must have been redacted from operations.request!
    assert!(op.request["solver"].get("guidance").is_none());
    assert!(op.request["solver"].get("core_guidance").is_none());

    let assess = store
        .model_retry_assessment(LaneId::Answer, key, &config, now())
        .unwrap();
    assert_eq!((assess.total_attempts, assess.reserved_attempts), (1, 1));
    // Native reservation is blocked while loop_active holds the lane/work_key.
    assert!(reserve_native(&mut store, &config, &account, &gate, key).is_none());

    // 3. Reserve + launch + finish Slot 0 (Pitch 0): total becomes 2, inter-slot reserved = 1.
    let stamp = current_stamp(&store, &config);
    let slot0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{\"model\":\"openai/test\"}",
                invocation_id: "inv-0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp,
                &binding,
                slot0,
                now() + 60,
            )
            .unwrap()
    );
    // Double-launch of the same slot is rejected.
    assert!(
        !store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp,
                &binding,
                slot0,
                now() + 60,
            )
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: slot0,
                observed_route_json: Some("{\"model\":\"openai/test\"}"),
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("A clear state and journal answer draft zero."),
                select_rationale: None,
            },
        )
        .unwrap();

    // 4. Reserve + launch + finish Slot 1 (Pitch 1, duplicate of incumbent -> skipped!).
    let slot1 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 1,
                stage: Stage::Pitch,
                round: 1,
                parent_slot_id: None,
                incumbent_slot_id: Some(slot0),
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{\"model\":\"openai/test\"}",
                invocation_id: "inv-1",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp,
                &binding,
                slot1,
                now() + 60,
            )
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: slot1,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("A clear state and journal answer draft zero."),
                select_rationale: None,
            },
        )
        .unwrap();
    let slots = store.answerloop_slots(op.id).unwrap();
    assert_eq!(slots[1].decision, Some(SlotDecision::CandidateInvalid));

    // 5. Budget is now 3/3 (1 native + 2 slots): Slot 2 MUST be refused!
    assert!(
        store
            .reserve_answerloop_slot(
                &config,
                &account,
                &gate,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index: 2,
                    stage: Stage::Sharpen,
                    round: 0,
                    parent_slot_id: Some(slot0),
                    incumbent_slot_id: Some(slot0),
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{\"model\":\"openai/test\"}",
                    invocation_id: "inv-2",
                    input_material_id: None,
                },
            )
            .unwrap()
            .is_none()
    );

    // 6. Commit incumbent winner atomically without bumping binding_revision.
    let committed = store
        .commit_answerloop_winner(
            &binding,
            slot0,
            StopReason::BudgetHeadroomExhausted,
            &json!({"status":"winner_committed"}),
        )
        .unwrap();
    assert_eq!(committed.state, "generated");
    assert_eq!(committed.binding_revision, binding.binding_revision);
    assert_eq!(
        committed.payload,
        Some(json!({"answer": "A clear state and journal answer draft zero."}))
    );
    let run = store.answerloop_run(op.id).unwrap().unwrap();
    assert_eq!(run.status, "completed_winner");
    assert_eq!(run.winner_slot_id, Some(slot0));
    assert!(run.winner_proof_digest.is_some());
    assert!(store.operation_config_current(&config, &binding).unwrap());
}

#[test]
fn crash_cuts_at_every_boundary_never_leave_unselected_draft_sendable() {
    let (_dir, config, _writer, mut store) = answerloop_fixture(10.into());
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

    // Case A: Crash before any slot is claimed (0 slots -> prelaunch_failed, 0 charges).
    let (op_a, _) = begin_run(&mut store, &config, &account, &gate, "100:a", 100).unwrap();
    store.recover().unwrap();
    let after_a = store.operation(op_a.id).unwrap().unwrap();
    assert_eq!(after_a.state, "prelaunch_failed");
    assert!(after_a.payload.is_none());
    let assess_a = store
        .model_retry_assessment(LaneId::Answer, "100:a", &config, now())
        .unwrap();
    assert_eq!(
        (assess_a.total_attempts, assess_a.unresolved_attempts),
        (0, 0)
    );

    // Case B: Crash after slot claim BEFORE launch (not_started -> 0 attempt charge).
    let (op_b, bind_b) = begin_run(&mut store, &config, &account, &gate, "100:b", 100).unwrap();
    let stamp = current_stamp(&store, &config);
    let _slot_b = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind_b,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-b0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    store.recover().unwrap();
    let after_b = store.operation(op_b.id).unwrap().unwrap();
    assert_eq!(after_b.state, "prelaunch_failed");
    assert!(after_b.payload.is_none());
    let slots_b = store.answerloop_slots(op_b.id).unwrap();
    assert_eq!(slots_b[0].execution, SlotExecution::NotStarted);
    let assess_b = store
        .model_retry_assessment(LaneId::Answer, "100:b", &config, now())
        .unwrap();
    assert_eq!(
        (assess_b.total_attempts, assess_b.unresolved_attempts),
        (0, 0)
    );

    // Case C: Crash AFTER launch before finish (unknown -> 1 attempt + 1 uncertain charge).
    let (op_c, bind_c) = begin_run(&mut store, &config, &account, &gate, "100:c", 100).unwrap();
    let stamp = current_stamp(&store, &config);
    let slot_c = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind_c,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-c0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp,
                &bind_c,
                slot_c,
                now() + 60,
            )
            .unwrap()
    );
    store.recover().unwrap();
    let after_c = store.operation(op_c.id).unwrap().unwrap();
    assert_eq!(after_c.state, "model_unknown");
    assert!(after_c.payload.is_none());
    let assess_c = store
        .model_retry_assessment(LaneId::Answer, "100:c", &config, now())
        .unwrap();
    assert_eq!(
        (assess_c.total_attempts, assess_c.unresolved_attempts),
        (1, 1)
    );

    // Case D: Crash after valid Pitch 0 finish BEFORE commit_answerloop_winner.
    let (op_d, bind_d) = begin_run(&mut store, &config, &account, &gate, "100:d", 100).unwrap();
    let stamp = current_stamp(&store, &config);
    let slot_d = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind_d,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-d0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp,
                &bind_d,
                slot_d,
                now() + 60,
            )
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind_d,
            AnswerLoopSlotOutcome {
                slot_id: slot_d,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Valid state and journal draft that must not leak pre-commit."),
                select_rationale: None,
            },
        )
        .unwrap();
    // Before commit, payload is NULL and recovery must close as rejected with payload NULL!
    assert!(store.operation(op_d.id).unwrap().unwrap().payload.is_none());
    store.recover().unwrap();
    let after_d = store.operation(op_d.id).unwrap().unwrap();
    assert_eq!(after_d.state, "rejected");
    assert!(after_d.payload.is_none());
    assert!(after_d.next_at > 0);
    let run_d = store.answerloop_run(op_d.id).unwrap().unwrap();
    assert_eq!(run_d.status, "aborted_error");
    assert!(run_d.winner_slot_id.is_none());
    assert!(run_d.winner_proof_digest.is_none());
}

#[test]
fn off_restart_on_cannot_revive_direct_or_payload_reused_winners_and_late_slot_closes_cleanly() {
    let (_dir, config, _writer, mut store) = answerloop_fixture(10.into());
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

    // 1. Produce & commit a valid winner (op1).
    let (_op1, bind1) = begin_run(&mut store, &config, &account, &gate, "200:revive", 200).unwrap();
    let stamp = current_stamp(&store, &config);
    let s0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind1,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-r0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(&config, &account, &gate, &stamp, &bind1, s0, now() + 60)
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind1,
            AnswerLoopSlotOutcome {
                slot_id: s0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Winner state and journal draft for retirement fence test."),
                select_rationale: None,
            },
        )
        .unwrap();
    let committed = store
        .commit_answerloop_winner(&bind1, s0, StopReason::PlanCompleted, &json!({}))
        .unwrap();
    assert!(
        store
            .can_reuse_answer_payload(&config, committed.id)
            .unwrap()
    );

    // Simulate op1 already sent (unknown) + a linked payload_reused=1 retry op2 still unsent ('retry').
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown',job_id='job-sent-1' WHERE id=?1",
            [committed.id],
        )
        .unwrap();
    let raw_payload: String = store
        .db
        .query_row(
            "SELECT payload FROM operations WHERE id=?1",
            [committed.id],
            |r| r.get(0),
        )
        .unwrap();
    let op2_id = {
        let control = store.control().unwrap();
        let rev = config.lane_revision(LaneId::Answer).unwrap();
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let id = Store::begin_linked_in(
            &tx,
            LaneId::Answer,
            "200:revive",
            ("prepared", &committed.request),
            control,
            &rev,
            Some((&committed, true)),
        )
        .unwrap();
        tx.execute(
            "UPDATE operations SET payload=?2 WHERE id=?1",
            params![id, raw_payload],
        )
        .unwrap();
        tx.commit().unwrap();
        id
    };
    let op2 = store.operation(op2_id).unwrap().unwrap();
    let bind2 = store.operation_binding(&op2).unwrap();
    // Before retirement, op2 passes proof & origin check and occupies the preparation slot.
    assert!(store.operation_config_current(&config, &bind2).unwrap());
    assert!(begin_run(&mut store, &config, &account, &gate, "201:inflight", 201).is_none());

    // 2. Operator disables AnswerLoop -> retire_answerloop_runs!
    let retired = store
        .retire_answerloop_runs(&config, "answerloop_disabled")
        .unwrap();
    assert_eq!(retired, 1);

    // Already-sent op1 stays 'unknown' with job_id intact for reconciliation.
    let op1_after = store.operation(committed.id).unwrap().unwrap();
    assert_eq!(op1_after.state, "unknown");
    assert_eq!(op1_after.job_id.as_deref(), Some("job-sent-1"));

    // Unsent payload_reused=1 retry op2 was immediately discarded with payload=NULL!
    let op2_after = store.operation(op2_id).unwrap().unwrap();
    assert_eq!(op2_after.state, "discarded");
    assert!(op2_after.payload.is_none());

    // Even with IDENTICAL config toggled back ON ("Off -> Restart -> On"),
    // op1 cannot be reused and op2 cannot be revived!
    assert!(
        !store
            .can_reuse_answer_payload(&config, committed.id)
            .unwrap()
    );
    assert!(!store.operation_config_current(&config, &bind2).unwrap());

    // 3. Now start an active op3 with an in-flight reserved slot, retire mid-flight,
    //    and verify late slot completion closes op3 cleanly without stranding 'reserved'!
    let (op3, bind3) =
        begin_run(&mut store, &config, &account, &gate, "201:inflight", 201).unwrap();
    let stamp3 = current_stamp(&store, &config);
    let s3 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp3,
            &bind3,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-inflight",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(
                &config,
                &account,
                &gate,
                &stamp3,
                &bind3,
                s3,
                now() + 60,
            )
            .unwrap()
    );
    let retired_inflight = store
        .retire_answerloop_runs(&config, "answerloop_disabled")
        .unwrap();
    assert_eq!(retired_inflight, 1);
    assert_eq!(
        store.operation(op3.id).unwrap().unwrap().state,
        "loop_active"
    );

    // Late completion of in-flight slot s3 closes op3 cleanly (discarded, payload NULL, run retired)!
    store
        .finish_answerloop_slot(
            &config,
            &bind3,
            AnswerLoopSlotOutcome {
                slot_id: s3,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Late state and journal draft arriving after retirement."),
                select_rationale: None,
            },
        )
        .unwrap();
    let op3_after = store.operation(op3.id).unwrap().unwrap();
    assert_eq!(op3_after.state, "discarded");
    assert!(op3_after.payload.is_none());
    let run3 = store.answerloop_run(op3.id).unwrap().unwrap();
    assert_eq!(run3.status, "retired");
    assert!(run3.retired_at.is_some());
}

#[test]
fn select_promotion_material_pruning_and_composite_fk_integrity() {
    let (_dir, config, _writer, mut store) = answerloop_fixture(10.into());
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

    let (op, bind) = begin_run(&mut store, &config, &account, &gate, "300:select", 300).unwrap();
    let stamp = current_stamp(&store, &config);

    // Pitch 0 invalid -> Pitch 1 becomes first valid incumbent!
    let p0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-p0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(&config, &account, &gate, &stamp, &bind, p0, now() + 60)
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind,
            AnswerLoopSlotOutcome {
                slot_id: p0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Invalid,
                decision: Some(SlotDecision::CandidateInvalid),
                reason_code: "missing_words",
                draft_answer: Some("too short"),
                select_rationale: None,
            },
        )
        .unwrap();
    assert_eq!(
        store
            .answerloop_run(op.id)
            .unwrap()
            .unwrap()
            .incumbent_slot_id,
        None
    );

    let p1 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind,
            AnswerLoopSlotReservation {
                slot_index: 1,
                stage: Stage::Pitch,
                round: 1,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-p1",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(&config, &account, &gate, &stamp, &bind, p1, now() + 60)
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind,
            AnswerLoopSlotOutcome {
                slot_id: p1,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Initial valid state and journal answer draft."),
                select_rationale: None,
            },
        )
        .unwrap();
    assert_eq!(
        store
            .answerloop_run(op.id)
            .unwrap()
            .unwrap()
            .incumbent_slot_id,
        Some(p1)
    );

    // Sharpen 0 produces improved challenger; Select promotes challenger!
    let sh0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind,
            AnswerLoopSlotReservation {
                slot_index: 2,
                stage: Stage::Sharpen,
                round: 0,
                parent_slot_id: Some(p1),
                incumbent_slot_id: Some(p1),
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-sh0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(&config, &account, &gate, &stamp, &bind, sh0, now() + 60)
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind,
            AnswerLoopSlotOutcome {
                slot_id: sh0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Sharpened superior state and journal answer draft."),
                select_rationale: None,
            },
        )
        .unwrap();

    let sel0 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &bind,
            AnswerLoopSlotReservation {
                slot_index: 3,
                stage: Stage::Select,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: Some(p1),
                challenger_slot_id: Some(sh0),
                presentation_order: Some(PresentationOrder::ChallengerFirst),
                requested_route_json: "{}",
                invocation_id: "inv-sel0",
                input_material_id: None,
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        store
            .admit_answerloop_slot_launch(&config, &account, &gate, &stamp, &bind, sel0, now() + 60)
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind,
            AnswerLoopSlotOutcome {
                slot_id: sel0,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::PromoteChallenger),
                reason_code: "better_reasoning",
                draft_answer: None,
                select_rationale: Some("Challenger gave concrete mechanisms."),
            },
        )
        .unwrap();
    assert_eq!(
        store
            .answerloop_run(op.id)
            .unwrap()
            .unwrap()
            .incumbent_slot_id,
        Some(sh0)
    );

    // Trying to commit losing slot p1 MUST fail!
    assert!(
        store
            .commit_answerloop_winner(&bind, p1, StopReason::PlanCompleted, &json!({}))
            .is_err()
    );

    // Committing winning slot sh0 succeeds and matches canonical winner proof!
    let committed = store
        .commit_answerloop_winner(&bind, sh0, StopReason::PlanCompleted, &json!({}))
        .unwrap();
    let run = store.answerloop_run(op.id).unwrap().unwrap();
    let raw_payload: String = store
        .db
        .query_row(
            "SELECT payload FROM operations WHERE id=?1",
            [committed.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        run.winner_proof_digest.as_deref(),
        Some(
            compute_winner_proof(
                &run.database_id,
                op.id,
                &run.work_key,
                sh0,
                &raw_payload,
                &run.plan_digest,
            )
            .as_str()
        )
    );

    // Material retention pruning redacts expired content_text while preserving digests & slot rows!
    let future = now() + 40 * 86_400;
    let redacted = store.prune_answerloop_material(100, future).unwrap();
    assert!(redacted > 0);
    let remaining_text: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM answerloop_material WHERE operation_id=?1 AND content_text IS NOT NULL",
            [op.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_text, 0);
    let remaining_digests: i64 = store
        .db
        .query_row(
            "SELECT COUNT(*) FROM answerloop_material WHERE operation_id=?1 AND content_digest IS NOT NULL AND redacted_reason='retention_expired'",
            [op.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(remaining_digests >= 4);
    // Slot accounting & winner proof remain intact after material pruning!
    assert_eq!(store.answerloop_slots(op.id).unwrap().len(), 4);
    assert!(store.operation_config_current(&config, &bind).unwrap());

    // Composite same-operation FK rejects cross-operation slot pointer tampering!
    assert!(
        store
            .db
            .execute(
                "UPDATE answerloop_run SET winner_slot_id=999999 WHERE operation_id=?1",
                [op.id],
            )
            .is_err()
    );
}
