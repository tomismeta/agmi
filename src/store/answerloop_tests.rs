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
    let request = json!({"solver": native.request()});
    store
        .begin_model_attempt(
            LaneAdmissionContext {
                config,
                account,
                lane_guard: gate,
                stamp: &stamp,
            },
            ModelAttemptRequest {
                lane: LaneId::Answer,
                key,
                request: &request,
                retry: None,
                policy: &policy,
                draft,
            },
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
        select_failure: None,
        process_failure: None,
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
                LaneAdmissionContext {
                    config: &config,
                    account: &account,
                    lane_guard: &gate,
                    stamp: &native_prov.preflight_admission,
                },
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
                LaneAdmissionContext {
                    config: &config,
                    account: &account,
                    lane_guard: &gate,
                    stamp: &stamp,
                },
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
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{\"model\":\"openai/test\"}",
                invocation_id: "inv-1",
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
                    round: 1,
                    parent_slot_id: Some(slot0),
                    incumbent_slot_id: Some(slot0),
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{\"model\":\"openai/test\"}",
                    invocation_id: "inv-2",
                },
            )
            .unwrap()
            .is_none()
    );

    // 6. Commit incumbent winner atomically without bumping binding_revision.
    let committed = store
        .commit_answerloop_winner(
            &config,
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
                &bind1,
                s0,
                now() + 60,
            )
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
        .commit_answerloop_winner(&config, &bind1, s0, StopReason::PlanCompleted, &json!({}))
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
    assert_eq!(retired, 2);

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
                    stamp: &stamp3,
                },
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
                &bind,
                p0,
                now() + 60,
            )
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

    // Pitch 1 with forged round=1 must fail reservation; canonical round=0 succeeds.
    assert!(
        store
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
                    invocation_id: "inv-p1-bad-round",
                },
            )
            .is_err()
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
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-p1",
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
                &bind,
                p1,
                now() + 60,
            )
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

    // Sharpen round 1 rejects forged round=0 or invalid parent p0 before accepting canonical parent p1.
    for (bad_round, bad_parent, inv) in [(0, p1, "inv-sh-bad-round"), (1, p0, "inv-sh-bad-parent")]
    {
        assert!(
            store
                .reserve_answerloop_slot(
                    &config,
                    &account,
                    &gate,
                    &stamp,
                    &bind,
                    AnswerLoopSlotReservation {
                        slot_index: 2,
                        stage: Stage::Sharpen,
                        round: bad_round,
                        parent_slot_id: Some(bad_parent),
                        incumbent_slot_id: Some(bad_parent),
                        challenger_slot_id: None,
                        presentation_order: None,
                        requested_route_json: "{}",
                        invocation_id: inv,
                    },
                )
                .is_err()
        );
    }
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
                round: 1,
                parent_slot_id: Some(p1),
                incumbent_slot_id: Some(p1),
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-sh0",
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
                &bind,
                sh0,
                now() + 60,
            )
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

    let run_meta = store.answerloop_run(op.id).unwrap().unwrap();
    let sel0_order =
        crate::answerloop::deterministic_presentation_order(&run_meta.database_id, op.id, 3);
    let challenger_win_verdict =
        |reason_code: crate::answerloop::SelectReasonCode, loser_ok: bool| match sel0_order {
            PresentationOrder::ChallengerFirst => crate::answerloop::SelectVerdict {
                choice: crate::answerloop::SelectChoice::A,
                reason_code,
                grade_a: 3,
                grade_b: 2,
                preserves_rules_a: true,
                preserves_rules_b: loser_ok,
            },
            PresentationOrder::IncumbentFirst => crate::answerloop::SelectVerdict {
                choice: crate::answerloop::SelectChoice::B,
                reason_code,
                grade_a: 2,
                grade_b: 3,
                preserves_rules_a: loser_ok,
                preserves_rules_b: true,
            },
        };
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
                round: 1,
                parent_slot_id: None,
                incumbent_slot_id: Some(p1),
                challenger_slot_id: Some(sh0),
                presentation_order: Some(sel0_order),
                requested_route_json: "{}",
                invocation_id: "inv-sel0",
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
                &bind,
                sel0,
                now() + 60,
            )
            .unwrap()
    );
    // Missing, plain-text, wrong invocation_id, or contradictory select_rationale on a
    // completed/captured Select slot must fail closed!
    for (bad_reason, bad_rationale) in [
        ("stronger_mechanism", None),
        (
            "stronger_mechanism",
            Some("plain prose without canonical JSON verdict".to_owned()),
        ),
        (
            "stronger_mechanism",
            Some(crate::answerloop::encode_select_evidence(
                "inv-wrong-select",
                challenger_win_verdict(
                    crate::answerloop::SelectReasonCode::StrongerMechanism,
                    true,
                ),
                "Verdict bound to a different invocation_id.",
            )),
        ),
        (
            "better_constraint_fit",
            Some(crate::answerloop::encode_select_evidence(
                "inv-sel0",
                challenger_win_verdict(
                    crate::answerloop::SelectReasonCode::StrongerMechanism,
                    true,
                ),
                "Reason code disagrees with stored verdict.",
            )),
        ),
    ] {
        assert!(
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
                        reason_code: bad_reason,
                        draft_answer: None,
                        select_rationale: bad_rationale.as_deref(),
                    },
                )
                .is_err(),
            "expected failure for {bad_reason}/{bad_rationale:?}"
        );
    }
    let valid_select_evidence = crate::answerloop::encode_select_evidence(
        "inv-sel0",
        challenger_win_verdict(crate::answerloop::SelectReasonCode::StrongerMechanism, true),
        "Challenger gave concrete mechanisms.",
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
                reason_code: "stronger_mechanism",
                draft_answer: None,
                select_rationale: Some(&valid_select_evidence),
            },
        )
        .unwrap();
    // Corrupting or redacting select_rationale on an ACTIVE run must fail closed in answerloop_slots.
    let saved_mat_id: i64 = store
        .db
        .query_row(
            "SELECT output_material_id FROM answerloop_slot WHERE id=?1",
            [sel0],
            |r| r.get(0),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text='corrupt-not-json' WHERE id=?1",
            [saved_mat_id],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=NULL WHERE id=?1",
            [saved_mat_id],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    // Restore canonical evidence, then verify well-formed active replay mismatches fail closed:
    // (a) stored decision disagrees with canonical select_rationale verdict,
    // (b) modifying only the losing candidate's rule flag breaks content_digest,
    // (c) well-formed verdict + matching digest whose recomputed reason disagrees with stored reason_code,
    // (d) tampering Sharpen's parent_slot_id or round fails active replay before winner commit.
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=?2 WHERE id=?1",
            params![saved_mat_id, valid_select_evidence],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET decision='keep_incumbent' WHERE id=?1",
            [sel0],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    assert!(
        store
            .commit_answerloop_winner(&config, &bind, sh0, StopReason::PlanCompleted, &json!({}))
            .is_err()
    );
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET decision='promote_challenger' WHERE id=?1",
            [sel0],
        )
        .unwrap();
    let flipped_loser_evidence = crate::answerloop::encode_select_evidence(
        "inv-sel0",
        challenger_win_verdict(
            crate::answerloop::SelectReasonCode::StrongerMechanism,
            false,
        ),
        "Tampered loser rule flag without updating digest.",
    );
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=?2 WHERE id=?1",
            params![saved_mat_id, flipped_loser_evidence],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    let wrong_reason_evidence = crate::answerloop::encode_select_evidence(
        "inv-sel0",
        challenger_win_verdict(
            crate::answerloop::SelectReasonCode::BetterConstraintFit,
            true,
        ),
        "Recomputed reason disagrees with stored reason_code.",
    );
    let wrong_reason_digest =
        crate::store::answerloop::sha256_hex(wrong_reason_evidence.as_bytes());
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=?2, content_digest=?3 WHERE id=?1",
            params![saved_mat_id, wrong_reason_evidence, wrong_reason_digest],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    // Restore canonical evidence + digest, then verify tampered Sharpen lineage fails active replay.
    let valid_digest = crate::store::answerloop::sha256_hex(valid_select_evidence.as_bytes());
    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=?2, content_digest=?3 WHERE id=?1",
            params![saved_mat_id, valid_select_evidence, valid_digest],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET parent_slot_id=?2 WHERE id=?1",
            params![sh0, p0],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    assert!(
        store
            .commit_answerloop_winner(&config, &bind, sh0, StopReason::PlanCompleted, &json!({}))
            .is_err()
    );
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET parent_slot_id=?2, round=0 WHERE id=?1",
            params![sh0, p1],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    store
        .db
        .execute("UPDATE answerloop_slot SET round=1 WHERE id=?1", [sh0])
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
            .commit_answerloop_winner(&config, &bind, p1, StopReason::PlanCompleted, &json!({}))
            .is_err()
    );

    // Committing winning slot sh0 succeeds and matches canonical winner proof!
    let committed = store
        .commit_answerloop_winner(&config, &bind, sh0, StopReason::PlanCompleted, &json!({}))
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

#[test]
fn gate_c1_adversarial_invariants_admission_only_edit_loop_guard_retry_retirement_depth_and_slot_matrix()
 {
    let (_dir, mut config, _writer, mut store) = answerloop_fixture(10.into());
    config.capabilities.answer.preparation.retry_uncertain = true;
    config
        .capabilities
        .answer
        .preparation
        .max_uncertain_replacements_per_work = 4;
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

    // 1. finish_bound_transition (complete_preparation) rejects loop_active operations.
    let (mut active_op, active_bind) =
        begin_run(&mut store, &config, &account, &gate, "400:guard", 400).unwrap();
    active_op.state = "discarded".into();
    assert!(
        store
            .complete_preparation(&active_bind, &active_op, "answer_discarded")
            .is_err()
    );

    // 2. Status + health with active loop_active run shows preparing & zero draft/guidance leak.
    let mut status = store.status(&config).unwrap();
    crate::health::enrich_status(&mut status, crate::health::Options::default(), now());
    let status_text = serde_json::to_string(&status).unwrap();
    assert!(!status_text.contains("rubric text"));
    assert!(!status_text.contains("sharpen guidance"));
    assert_eq!(status["work"]["answer"]["phase"], "preparing");
    assert_eq!(status["work"]["answer"]["reason"], "model_running");
    assert_eq!(status["work"]["answer"]["model"]["state"], "loop_active");
    assert!(status["work"]["answer"]["wait"]["generation_started_at"].is_number());
    assert!(status["pending_work"][0]["model_deadline"].is_number());

    // 3. finish_answerloop_slot strict launch_at & stage/outcome matrix.
    let stamp = current_stamp(&store, &config);
    let s_unlaunched = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp,
            &active_bind,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-u0",
            },
        )
        .unwrap()
        .unwrap();
    // Unlaunched slot cannot finalize as Completed or Reserved!
    assert!(
        store
            .finish_answerloop_slot(
                &config,
                &active_bind,
                AnswerLoopSlotOutcome {
                    slot_id: s_unlaunched,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "ok",
                    draft_answer: Some("Valid state and journal text."),
                    select_rationale: None,
                },
            )
            .is_err()
    );
    assert!(
        store
            .finish_answerloop_slot(
                &config,
                &active_bind,
                AnswerLoopSlotOutcome {
                    slot_id: s_unlaunched,
                    observed_route_json: None,
                    execution: SlotExecution::Reserved,
                    outcome: SlotOutcome::Pending,
                    decision: None,
                    reason_code: "bad",
                    draft_answer: None,
                    select_rationale: None,
                },
            )
            .is_err()
    );
    // Finalize unlaunched slot legitimately as NotStarted (0 charge); policy halts further pitches in this run.
    store
        .finish_answerloop_slot(
            &config,
            &active_bind,
            AnswerLoopSlotOutcome {
                slot_id: s_unlaunched,
                observed_route_json: None,
                execution: SlotExecution::NotStarted,
                outcome: SlotOutcome::NotStarted,
                decision: None,
                reason_code: "prelaunch_err",
                draft_answer: None,
                select_rationale: None,
            },
        )
        .unwrap();
    assert!(
        store
            .reserve_answerloop_slot(
                &config,
                &account,
                &gate,
                &stamp,
                &active_bind,
                AnswerLoopSlotReservation {
                    slot_index: 1,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: "inv-after-not-started",
                },
            )
            .is_err()
    );
    store
        .close_answerloop_without_winner(&config, &active_bind, StopReason::AbortedPrelaunch, false)
        .unwrap();

    // 4. Launched slot cannot finalize as NotStarted; once finalized Unknown, no more slots can reserve!
    let (_active_op2, active_bind2) =
        begin_run(&mut store, &config, &account, &gate, "400:unknown", 400).unwrap();
    let stamp2 = current_stamp(&store, &config);
    let s_launched = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp2,
            &active_bind2,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-u1",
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
                    stamp: &stamp2,
                },
                &active_bind2,
                s_launched,
                now() + 60,
            )
            .unwrap()
    );
    assert!(
        store
            .finish_answerloop_slot(
                &config,
                &active_bind2,
                AnswerLoopSlotOutcome {
                    slot_id: s_launched,
                    observed_route_json: None,
                    execution: SlotExecution::NotStarted,
                    outcome: SlotOutcome::NotStarted,
                    decision: None,
                    reason_code: "illegal_refund",
                    draft_answer: None,
                    select_rationale: None,
                },
            )
            .is_err()
    );
    store
        .finish_answerloop_slot(
            &config,
            &active_bind2,
            AnswerLoopSlotOutcome {
                slot_id: s_launched,
                observed_route_json: None,
                execution: SlotExecution::Unknown,
                outcome: SlotOutcome::Unknown,
                decision: None,
                reason_code: "timeout",
                draft_answer: None,
                select_rationale: None,
            },
        )
        .unwrap();
    // Even with retry_uncertain = true, reserving another slot on a run with an unknown slot MUST return None!
    assert!(
        store
            .reserve_answerloop_slot(
                &config,
                &account,
                &gate,
                &stamp2,
                &active_bind2,
                AnswerLoopSlotReservation {
                    slot_index: 1,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: "inv-u2",
                },
            )
            .unwrap()
            .is_none()
    );
    // Close without winner -> model_unknown + next_at cooldown stamped.
    let closed = store
        .close_answerloop_without_winner(&config, &active_bind2, StopReason::AbortedUnknown, false)
        .unwrap();
    assert_eq!(closed.state, "model_unknown");
    assert!(closed.next_at > 0);

    // 5. payload_reused = 1 retry survives admission-only edit (poll_seconds changed),
    //    AND dispatching -> retry after retirement is discarded on subsequent retire_answerloop_runs!
    let (_op_w, bind_w) =
        begin_run(&mut store, &config, &account, &gate, "401:admit", 401).unwrap();
    let stamp_w = current_stamp(&store, &config);
    let sw = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &gate,
            &stamp_w,
            &bind_w,
            AnswerLoopSlotReservation {
                slot_index: 0,
                stage: Stage::Pitch,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: None,
                challenger_slot_id: None,
                presentation_order: None,
                requested_route_json: "{}",
                invocation_id: "inv-w0",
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
                    stamp: &stamp_w,
                },
                &bind_w,
                sw,
                now() + 60,
            )
            .unwrap()
    );
    store
        .finish_answerloop_slot(
            &config,
            &bind_w,
            AnswerLoopSlotOutcome {
                slot_id: sw,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(SlotDecision::CandidateValid),
                reason_code: "ok",
                draft_answer: Some("Admission-only retry state and journal winner."),
                select_rationale: None,
            },
        )
        .unwrap();
    let winner = store
        .commit_answerloop_winner(&config, &bind_w, sw, StopReason::PlanCompleted, &json!({}))
        .unwrap();
    store
        .db
        .execute(
            "UPDATE operations SET state='unknown',job_id='job-admit-1' WHERE id=?1",
            [winner.id],
        )
        .unwrap();
    let raw_payload: String = store
        .db
        .query_row(
            "SELECT payload FROM operations WHERE id=?1",
            [winner.id],
            |r| r.get(0),
        )
        .unwrap();
    let retry_id = {
        let control = store.control().unwrap();
        let rev = config.lane_revision(LaneId::Answer).unwrap();
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let id = Store::begin_linked_in(
            &tx,
            LaneId::Answer,
            "401:admit",
            ("prepared", &winner.request),
            control,
            &rev,
            Some((&winner, true)),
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
    let retry_op = store.operation(retry_id).unwrap().unwrap();
    let retry_bind = store.operation_binding(&retry_op).unwrap();

    // Admission-only edit: poll_seconds changes lane_revision, NOT producer_revision!
    let prev_lane_rev = config.lane_revision(LaneId::Answer).unwrap();
    config.capabilities.answer.schedule.poll_seconds += 15;
    assert_ne!(config.lane_revision(LaneId::Answer).unwrap(), prev_lane_rev);
    assert!(
        store
            .operation_config_current(&config, &retry_bind)
            .unwrap()
    );

    // Simulate winner_2 in dispatching during initial retire_answerloop_runs, then falling back to retry!
    store
        .db
        .execute(
            "UPDATE operations SET state='dispatching',job_id=NULL,txid=NULL WHERE id=?1",
            [retry_id],
        )
        .unwrap();
    store
        .retire_answerloop_runs(&config, "answerloop_disabled")
        .unwrap();
    // Now dispatch fails retryably -> state='retry', job_id=NULL, payload still set.
    store
        .db
        .execute(
            "UPDATE operations SET state='retry' WHERE id=?1",
            [retry_id],
        )
        .unwrap();
    // Second retire_answerloop_runs MUST discard retry_id even though zero retired_at IS NULL rows remain!
    store
        .retire_answerloop_runs(&config, "answerloop_disabled")
        .unwrap();
    let retry_after = store.operation(retry_id).unwrap().unwrap();
    assert_eq!(retry_after.state, "discarded");
    assert!(retry_after.payload.is_none());

    // 6. Depth > 64 payload_reused chain fails closed in verify_answerloop_origin_in!
    {
        let control = store.control().unwrap();
        let rev = config.lane_revision(LaneId::Answer).unwrap();
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut prev_id = winner.id;
        for step in 0..66 {
            tx.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
                 VALUES('answer','401:admit','discarded','{}',?1,?2,?3,0,1,1)",
                params![raw_payload, control.generation, rev],
            )
            .unwrap();
            let next_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
                params![next_id, prev_id],
            )
            .unwrap();
            prev_id = next_id;
            if step == 65 {
                assert!(!Store::verify_answerloop_origin_in(&tx, &config, prev_id, None).unwrap());
            }
        }
        tx.commit().unwrap();
    }
}

#[test]
fn one_sided_rule_violation_vetoes_reproduction_at_capture_and_commit_in_both_orders() {
    use crate::answerloop::{
        SelectChoice, SelectReasonCode, SelectVerdict, encode_select_evidence,
    };

    for (idx, order) in [
        PresentationOrder::IncumbentFirst,
        PresentationOrder::ChallengerFirst,
    ]
    .into_iter()
    .enumerate()
    {
        let (_dir, mut config, _writer, mut store) = loop {
            let f = answerloop_fixture(CountLimit::Bounded(12));
            let db_id = f.3.database_identity().unwrap().0;
            if crate::answerloop::deterministic_presentation_order(&db_id, 1, 2) == order {
                break f;
            }
        };
        if let Some(loop_cfg) = config.capabilities.answer.preparation.answer_loop.as_mut() {
            loop_cfg.pitch_count = 3;
            loop_cfg.max_sharpen_rounds = 0;
        }
        let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
        let lane = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();
        let stamp = current_stamp(&store, &config);
        let policy = answer_policy(&config, &stamp);
        let epoch = 500 + idx as u64;
        let work_key = format!("{epoch}:mixed-veto");
        let req = sample_request(epoch);
        let frozen = serde_json::to_string(&req).unwrap();
        let (op, binding) = store
            .begin_answerloop_preparation(
                &config,
                &account,
                &lane,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: &work_key,
                    epoch,
                    request: &req,
                    frozen_request_json: &frozen,
                    core_guidance: "core",
                    user_guidance: "user",
                    sharpen_guidance: "sharpen",
                    select_guidance: "select",
                    rubric: "rubric",
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();

        let bad_a =
            "State and journal draft A that fails a hard operator rule despite meeting length.";
        let good_b =
            "State and journal draft B that preserves every challenge and operator rule cleanly.";

        // Slot 0: Pitch A (violates a rule)
        let s0 = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &lane,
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
                    requested_route_json: "{}",
                    invocation_id: "inv-p0",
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
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
                    &binding,
                    s0,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: s0,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "captured",
                    draft_answer: Some(bad_a),
                    select_rationale: None,
                },
            )
            .unwrap();

        // Slot 1: Pitch B (preserves rules)
        let s1 = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &lane,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index: 1,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: "inv-p1",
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
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
                    &binding,
                    s1,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: s1,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "captured",
                    draft_answer: Some(good_b),
                    select_rationale: None,
                },
            )
            .unwrap();

        // Slot 2: Mixed Select verdict — A fails rules, B passes -> PromoteChallenger(B).
        let verdict = match order {
            PresentationOrder::IncumbentFirst => SelectVerdict {
                choice: SelectChoice::B,
                reason_code: SelectReasonCode::BetterConstraintFit,
                grade_a: 1,
                grade_b: 3,
                preserves_rules_a: false,
                preserves_rules_b: true,
            },
            PresentationOrder::ChallengerFirst => SelectVerdict {
                choice: SelectChoice::A,
                reason_code: SelectReasonCode::BetterConstraintFit,
                grade_a: 3,
                grade_b: 1,
                preserves_rules_a: true,
                preserves_rules_b: false,
            },
        };
        let (dec, rsn) = order.resolve_verdict(verdict, false);
        assert_eq!(dec, SlotDecision::PromoteChallenger);
        let rationale =
            encode_select_evidence("inv-sel1", verdict, "Incumbent violated hard rule.");
        let s2 = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &lane,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index: 2,
                    stage: Stage::Select,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: Some(s0),
                    challenger_slot_id: Some(s1),
                    presentation_order: Some(order),
                    requested_route_json: "{}",
                    invocation_id: "inv-sel1",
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
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
                    &binding,
                    s2,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: s2,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(dec),
                    reason_code: rsn,
                    draft_answer: None,
                    select_rationale: Some(&rationale),
                },
            )
            .unwrap();

        // Slot 3: Later Pitch reproduces bad_a byte-for-byte -> must be rejected at capture!
        let s3 = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &lane,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index: 3,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: "inv-p2-clone",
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
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
                    &binding,
                    s3,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: s3,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "captured",
                    draft_answer: Some(bad_a),
                    select_rationale: None,
                },
            )
            .unwrap();
        let (s3_dec, s3_reason): (Option<String>, Option<String>) = store
            .db
            .query_row(
                "SELECT decision,reason_code FROM answerloop_slot WHERE id=?1",
                [s3],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(s3_dec.as_deref(), Some("candidate_invalid"));
        assert_eq!(
            s3_reason.as_deref(),
            Some("draft_matches_disqualified_answer")
        );

        // Even attempting to commit s0 (bad_a) directly must fail closed!
        assert!(
            store
                .commit_answerloop_winner(
                    &config,
                    &binding,
                    s0,
                    StopReason::PlanCompleted,
                    &json!({})
                )
                .is_err()
        );
        let payload_before: Option<String> = store
            .db
            .query_row("SELECT payload FROM operations WHERE id=?1", [op.id], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(payload_before.is_none());

        // Committing compliant s1 (good_b) succeeds and writes exact good_b into operations.payload.
        let committed = store
            .commit_answerloop_winner(
                &config,
                &binding,
                s1,
                StopReason::PlanCompleted,
                &json!({"model": "fixture"}),
            )
            .unwrap();
        assert_eq!(committed.state, "generated");
        let payload_text: String = store
            .db
            .query_row("SELECT payload FROM operations WHERE id=?1", [op.id], |r| {
                r.get(0)
            })
            .unwrap();
        let payload_val: Value = serde_json::from_str(&payload_text).unwrap();
        assert_eq!(payload_val["answer"].as_str(), Some(good_b));
    }
}

#[test]
fn active_select_replay_rejects_swapped_participant_order_and_round() {
    use crate::answerloop::{
        SelectChoice, SelectReasonCode, SelectVerdict, deterministic_presentation_order,
        encode_select_evidence,
    };

    let (_dir, mut config, _writer, mut store) = answerloop_fixture(CountLimit::Bounded(12));
    if let Some(loop_cfg) = config.capabilities.answer.preparation.answer_loop.as_mut() {
        loop_cfg.pitch_count = 3;
        loop_cfg.max_sharpen_rounds = 0;
    }
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let lane = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();
    let stamp = current_stamp(&store, &config);
    let policy = answer_policy(&config, &stamp);
    let req = sample_request(601);
    let frozen = serde_json::to_string(&req).unwrap();
    let (op, binding) = store
        .begin_answerloop_preparation(
            &config,
            &account,
            &lane,
            &stamp,
            AnswerLoopRunDraft {
                work_key: "601:swap-check",
                epoch: 601,
                request: &req,
                frozen_request_json: &frozen,
                core_guidance: "core",
                user_guidance: "user",
                sharpen_guidance: "sharpen",
                select_guidance: "select",
                rubric: "rubric",
                policy: &policy,
                retry: None,
            },
        )
        .unwrap()
        .unwrap();
    let db_id = store.database_identity().unwrap().0;

    let run_pitch = |store: &mut Store, slot_index: u32, draft: &str| -> i64 {
        let sid = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &lane,
                &stamp,
                &binding,
                AnswerLoopSlotReservation {
                    slot_index,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: &format!("inv-p-{slot_index}"),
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
                        lane_guard: &lane,
                        stamp: &stamp,
                    },
                    &binding,
                    sid,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &binding,
                AnswerLoopSlotOutcome {
                    slot_id: sid,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "ok",
                    draft_answer: Some(draft),
                    select_rationale: None,
                },
            )
            .unwrap();
        sid
    };

    // Pitch 0 (A), Pitch 1 (B), Select 2 (A beats B -> KeepIncumbent A).
    let slot_a = run_pitch(
        &mut store,
        0,
        "State and journal draft A with clean mechanism.",
    );
    let slot_b = run_pitch(
        &mut store,
        1,
        "State and journal draft B with weaker detail.",
    );
    let ord2 = deterministic_presentation_order(&db_id, op.id, 2);
    let keep_verdict = |ord: PresentationOrder, chal_ok: bool| match ord {
        PresentationOrder::IncumbentFirst => SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: 3,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: chal_ok,
        },
        PresentationOrder::ChallengerFirst => SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: chal_ok,
            preserves_rules_b: true,
        },
    };
    let sel2 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &lane,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 2,
                stage: Stage::Select,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: Some(slot_a),
                challenger_slot_id: Some(slot_b),
                presentation_order: Some(ord2),
                requested_route_json: "{}",
                invocation_id: "inv-sel-2",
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
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                sel2,
                now() + 60,
            )
            .unwrap()
    );
    let v2 = keep_verdict(ord2, true);
    let (dec2, rsn2) = ord2.resolve_verdict(v2, false);
    let ev2 = encode_select_evidence("inv-sel-2", v2, "Draft A beats B.");
    store
        .finish_answerloop_slot(
            &config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: sel2,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(dec2),
                reason_code: rsn2,
                draft_answer: None,
                select_rationale: Some(&ev2),
            },
        )
        .unwrap();

    // Pitch 3 (C), Select 4 (A beats C and vetoes C -> KeepIncumbent A).
    let slot_c = run_pitch(
        &mut store,
        3,
        "State and journal draft C violating a hard rule.",
    );
    let ord4 = deterministic_presentation_order(&db_id, op.id, 4);
    let sel4 = store
        .reserve_answerloop_slot(
            &config,
            &account,
            &lane,
            &stamp,
            &binding,
            AnswerLoopSlotReservation {
                slot_index: 4,
                stage: Stage::Select,
                round: 0,
                parent_slot_id: None,
                incumbent_slot_id: Some(slot_a),
                challenger_slot_id: Some(slot_c),
                presentation_order: Some(ord4),
                requested_route_json: "{}",
                invocation_id: "inv-sel-4",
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
                    lane_guard: &lane,
                    stamp: &stamp,
                },
                &binding,
                sel4,
                now() + 60,
            )
            .unwrap()
    );
    let v4 = keep_verdict(ord4, false);
    let (dec4, rsn4) = ord4.resolve_verdict(v4, false);
    let ev4 = encode_select_evidence("inv-sel-4", v4, "Draft C violated rule; keep A.");
    store
        .finish_answerloop_slot(
            &config,
            &binding,
            AnswerLoopSlotOutcome {
                slot_id: sel4,
                observed_route_json: None,
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(dec4),
                reason_code: rsn4,
                draft_answer: None,
                select_rationale: Some(&ev4),
            },
        )
        .unwrap();

    // 1. Swapping Select 4's challenger_slot_id from C to valid prior pitch B must fail closed!
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET challenger_slot_id=?2 WHERE id=?1",
            params![sel4, slot_b],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    assert!(
        store
            .commit_answerloop_winner(
                &config,
                &binding,
                slot_a,
                StopReason::PlanCompleted,
                &json!({})
            )
            .is_err()
    );
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET challenger_slot_id=?2 WHERE id=?1",
            params![sel4, slot_c],
        )
        .unwrap();

    // 2. Flipping presentation_order or round on Select 4 must fail closed!
    let wrong_order = match ord4 {
        PresentationOrder::IncumbentFirst => PresentationOrder::ChallengerFirst,
        PresentationOrder::ChallengerFirst => PresentationOrder::IncumbentFirst,
    };
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET presentation_order=?2 WHERE id=?1",
            params![sel4, wrong_order.as_str()],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET presentation_order=?2, round=2 WHERE id=?1",
            params![sel4, ord4.as_str()],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    store
        .db
        .execute("UPDATE answerloop_slot SET round=0 WHERE id=?1", [sel4])
        .unwrap();

    // 3. Reusing an intact verdict from another Select (same order/winner/reason, valid
    //    content_digest, but bound to inv-sel-2 and missing C's rule veto) must fail closed!
    let orig_sel4_mat: i64 = store
        .db
        .query_row(
            "SELECT output_material_id FROM answerloop_slot WHERE id=?1",
            [sel4],
            |r| r.get(0),
        )
        .unwrap();
    let other_sel_same_order = encode_select_evidence(
        "inv-sel-2",
        keep_verdict(ord4, true),
        "Same order, wrong slot.",
    );
    let other_digest = crate::store::answerloop::sha256_hex(other_sel_same_order.as_bytes());
    store
        .db
        .execute(
            "INSERT INTO answerloop_material(
                operation_id,role,content_digest,content_text,byte_len,created_at,expires_at
             ) VALUES (?1,'select_rationale',?2,?3,?4,?5,?6)",
            params![
                op.id,
                other_digest,
                other_sel_same_order,
                other_sel_same_order.len() as i64,
                now(),
                now() + 86_400
            ],
        )
        .unwrap();
    let wrong_sel_mat = store.db.last_insert_rowid();
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET output_material_id=?2 WHERE id=?1",
            params![sel4, wrong_sel_mat],
        )
        .unwrap();
    assert!(store.answerloop_slots(op.id).is_err());
    assert!(
        store
            .commit_answerloop_winner(
                &config,
                &binding,
                slot_a,
                StopReason::PlanCompleted,
                &json!({})
            )
            .is_err()
    );
    store
        .db
        .execute(
            "UPDATE answerloop_slot SET output_material_id=?2 WHERE id=?1",
            params![sel4, orig_sel4_mat],
        )
        .unwrap();

    // 4. Tampering frozen plan_json (e.g. changing max_calls_per_run) without matching
    //    plan_digest must fail closed in answerloop_run, answerloop_slots, and winner commit!
    let orig_plan_json: String = store
        .db
        .query_row(
            "SELECT plan_json FROM answerloop_run WHERE operation_id=?1",
            [op.id],
            |r| r.get(0),
        )
        .unwrap();
    let mut tampered_plan: serde_json::Value = serde_json::from_str(&orig_plan_json).unwrap();
    tampered_plan["max_calls_per_run"] = json!(99);
    store
        .db
        .execute(
            "UPDATE answerloop_run SET plan_json=?2 WHERE operation_id=?1",
            params![op.id, serde_json::to_string(&tampered_plan).unwrap()],
        )
        .unwrap();
    assert!(store.answerloop_run(op.id).is_err());
    assert!(store.answerloop_slots(op.id).is_err());
    assert!(
        store
            .commit_answerloop_winner(
                &config,
                &binding,
                slot_a,
                StopReason::PlanCompleted,
                &json!({})
            )
            .is_err()
    );
    store
        .db
        .execute(
            "UPDATE answerloop_run SET plan_json=?2 WHERE operation_id=?1",
            params![op.id, orig_plan_json],
        )
        .unwrap();

    // Restoring exact policy-bound fields, verdict binding, and plan allows clean winner commit of A.
    // Also verify `answerloop_latest_select_critique` resolves the latest captured Select critique
    // onto `slot_a` and degrades cleanly to `None` if material text is redacted.
    let crit = store
        .answerloop_latest_select_critique(op.id, slot_a)
        .unwrap()
        .expect("latest Select critique must resolve for slot_a");
    assert_eq!(
        crit.incumbent_was_a,
        ord4 == PresentationOrder::IncumbentFirst
    );
    assert!(!crit.rationale.is_empty());

    store
        .commit_answerloop_winner(
            &config,
            &binding,
            slot_a,
            StopReason::PlanCompleted,
            &json!({}),
        )
        .unwrap();

    store
        .db
        .execute(
            "UPDATE answerloop_material SET content_text=NULL WHERE operation_id=?1 AND role='select_rationale'",
            [op.id],
        )
        .unwrap();
    assert!(
        store
            .answerloop_latest_select_critique(op.id, slot_a)
            .unwrap()
            .is_none(),
        "redacted select_rationale must return None without failing"
    );
}

#[test]
fn payload_reuse_lineage_allows_63_to_64_and_refuses_64_to_65_with_retry_lineage_limit() {
    let (_dir, mut config, _writer, mut store) = answerloop_fixture(CountLimit::Bounded(32));
    config.capabilities.answer.participation.mode = ParticipationMode::Manual;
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
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 100;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    config.capabilities.answer.preparation.answer_loop = None;
    let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
    let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();
    let stamp = current_stamp(&store, &config);
    let epoch = 777u64;
    let key = format!("{epoch}:lineage");
    let request = json!({
        "epoch": epoch,
        "challenge_fingerprint": "lineage",
        "solver": {
            "epoch": epoch,
            "words": ["state", "journal"],
            "min_chars": 10,
            "max_chars": 500,
            "history": [],
            "core_guidance": "Answer cleanly.",
            "guidance": ""
        }
    });
    let raw_request = serde_json::to_string(&request).unwrap();
    let raw_payload = json!({"answer": "Valid state journal lineage answer."}).to_string();
    let control = store.control().unwrap();
    let rev = config.lane_revision(LaneId::Answer).unwrap();

    let (root_id, depth_63_id) = {
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        tx.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer',?1,'discarded',?2,?3,?4,?5,0,1,1)",
            params![key, raw_request, raw_payload, control.generation, rev],
        )
        .unwrap();
        let root_id = tx.last_insert_rowid();
        let mut prev_id = root_id;
        for step in 1..=63u8 {
            let state = if step == 63 { "unknown" } else { "discarded" };
            tx.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
                 VALUES('answer',?1,?2,?3,?4,?5,?6,0,1,1)",
                params![key, state, raw_request, raw_payload, control.generation, rev],
            )
            .unwrap();
            let next_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
                params![next_id, prev_id],
            )
            .unwrap();
            prev_id = next_id;
        }
        tx.commit().unwrap();
        (root_id, prev_id)
    };

    let lineage_63 = Store::payload_reuse_lineage_in(&store.db, depth_63_id).unwrap();
    assert_eq!(lineage_63.root_id, root_id);
    assert_eq!(lineage_63.depth, 63);
    assert!(lineage_63.complete && !lineage_63.cycle);
    assert_eq!(
        Store::reuse_child_depth_in(&store.db, depth_63_id).unwrap(),
        Some(64)
    );
    assert!(
        store
            .can_reuse_answer_payload(&config, depth_63_id)
            .unwrap()
    );

    let grant_64 = store.authorize(&config, epoch, LaneId::Answer).unwrap()["grant_id"]
        .as_i64()
        .unwrap();
    let op_63 = store.operation(depth_63_id).unwrap().unwrap();
    assert!(store.answer_retry_allowed(&config, &op_63).unwrap());
    assert_eq!(store.answer_retry_blocker(&config, &op_63).unwrap(), None);

    let op_64 = store
        .begin_preparation(
            &config,
            &account,
            &gate,
            &stamp,
            PreparationInputs {
                lane: LaneId::Answer,
                key: &key,
                request: &request,
                retry: Some((&op_63, true)),
                policy: &json!({"lane_revision": rev}),
            },
        )
        .unwrap()
        .expect("63->64 reused child must succeed");

    let lineage_64 = Store::payload_reuse_lineage_in(&store.db, op_64.id).unwrap();
    assert_eq!(lineage_64.root_id, root_id);
    assert_eq!(lineage_64.depth, 64);
    assert!(lineage_64.complete && !lineage_64.cycle);
    assert_eq!(
        store.payload_origin_operation_id(op_64.id).unwrap(),
        root_id
    );
    assert!(
        Store::verify_answerloop_origin_in(&store.db, &config, op_64.id, op_64.payload.as_ref())
            .unwrap()
    );

    let horizon = Instant::now() + Duration::from_secs(3600);
    let candidate_64 = [EffectCandidate {
        operation: &op_64,
        stamp: &stamp,
        observation_admit_before: horizon,
        observation_admit_before_unix: now() + 3600,
        identity_permit_admit_before: horizon,
        due_at: 0,
        coordinator_exclusion: None,
    }];
    assert_eq!(
        store
            .select_ready_effect(
                &config,
                &account,
                std::slice::from_ref(&gate),
                &candidate_64
            )
            .unwrap(),
        Some(0)
    );
    assert!(
        store
            .admit_effect(
                &config,
                &account,
                std::slice::from_ref(&gate),
                &candidate_64,
                0,
            )
            .unwrap()
            .is_some()
    );
    let consumed_by_64: Option<i64> = store
        .db
        .query_row(
            "SELECT consumed_by FROM manual_grants WHERE id=?1",
            [grant_64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(consumed_by_64, Some(op_64.id));

    let mut op_64_unknown = store.operation(op_64.id).unwrap().unwrap();
    let binding_64 = store.operation_binding(&op_64_unknown).unwrap();
    op_64_unknown.state = "unknown".into();
    store
        .complete_effect(
            &account,
            &gate,
            &binding_64,
            &op_64_unknown,
            "dispatch_outcome_unknown",
        )
        .unwrap();
    let op_64_unknown = store.operation(op_64.id).unwrap().unwrap();

    let grant_65 = store.authorize(&config, epoch, LaneId::Answer).unwrap()["grant_id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        Store::reuse_child_depth_in(&store.db, op_64_unknown.id).unwrap(),
        None
    );
    assert!(
        !store
            .can_reuse_answer_payload(&config, op_64_unknown.id)
            .unwrap()
    );
    assert!(!store.answer_retry_allowed(&config, &op_64_unknown).unwrap());
    assert_eq!(
        store.answer_retry_blocker(&config, &op_64_unknown).unwrap(),
        Some(("retry_lineage_limit", None))
    );

    store.runtime_state(&config, false).unwrap();
    assert!(
        store
            .observe_lane(
                LaneId::Answer,
                LaneObservationStamp {
                    authority_epoch: stamp.authority_epoch,
                    generation: stamp.account_generation,
                    request_sequence: 1,
                    started_at: now(),
                    completed_at: now(),
                },
                LaneObservation {
                    epoch,
                    answered: false,
                    fingerprint: "lineage",
                    challenge: &json!({"epoch": epoch, "answered": false}),
                },
                &stamp,
            )
            .unwrap()
    );
    let status = store.status(&config).unwrap();
    assert_eq!(
        status["work"]["answer"]["retry"]["reason"],
        "retry_lineage_limit"
    );
    assert_eq!(status["work"]["answer"]["retry"]["policy_eligible"], false);

    let ops_before: i64 = store
        .db
        .query_row("SELECT COUNT(*) FROM operations", [], |r| r.get(0))
        .unwrap();
    let refused = store
        .begin_preparation(
            &config,
            &account,
            &gate,
            &stamp,
            PreparationInputs {
                lane: LaneId::Answer,
                key: &key,
                request: &request,
                retry: Some((&op_64_unknown, true)),
                policy: &json!({"lane_revision": rev}),
            },
        )
        .unwrap();
    assert!(refused.is_none());
    let ops_after: i64 = store
        .db
        .query_row("SELECT COUNT(*) FROM operations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ops_after, ops_before);
    let grant_65_consumer: Option<i64> = store
        .db
        .query_row(
            "SELECT consumed_by FROM manual_grants WHERE id=?1",
            [grant_65],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(grant_65_consumer, None);
}

#[test]
fn payload_reuse_lineage_fails_closed_on_cycle_missing_parent_and_truncated_chain() {
    let (_dir, config, _writer, store) = answerloop_fixture(CountLimit::Bounded(12));
    let control = store.control().unwrap();
    let rev = config.lane_revision(LaneId::Answer).unwrap();
    let req = json!({
        "epoch": 888,
        "solver": {
            "epoch": 888,
            "words": ["state", "journal"],
            "min_chars": 10,
            "max_chars": 500,
            "history": [],
            "core_guidance": "Answer cleanly.",
            "guidance": ""
        }
    });
    let raw_req = serde_json::to_string(&req).unwrap();
    let raw_payload = json!({"answer": "Cycle state journal answer."}).to_string();

    store.db.execute("PRAGMA foreign_keys = OFF", []).unwrap();
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','888:cyc-a','final',?1,?2,?3,?4,0,1,1)",
            params![raw_req, raw_payload, control.generation, rev],
        )
        .unwrap();
    let cyc_a = store.db.last_insert_rowid();
    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','888:cyc-b','final',?1,?2,?3,?4,0,1,1)",
            params![raw_req, raw_payload, control.generation, rev],
        )
        .unwrap();
    let cyc_b = store.db.last_insert_rowid();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
            params![cyc_a, cyc_b],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
            params![cyc_b, cyc_a],
        )
        .unwrap();

    let cyc_lineage = Store::payload_reuse_lineage_in(&store.db, cyc_a).unwrap();
    assert!(cyc_lineage.cycle);
    assert!(!cyc_lineage.complete);
    assert_eq!(Store::reuse_child_depth_in(&store.db, cyc_a).unwrap(), None);
    assert!(store.payload_origin_operation_id(cyc_a).is_err());
    assert!(Store::answerloop_origin_root_in(&store.db, cyc_a).is_err());
    assert!(!Store::verify_answerloop_origin_in(&store.db, &config, cyc_a, None).unwrap());

    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','888:orphan','final',?1,?2,?3,?4,0,1,1)",
            params![raw_req, raw_payload, control.generation, rev],
        )
        .unwrap();
    let orphan = store.db.last_insert_rowid();
    store
        .db
        .execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,999999,1)",
            [orphan],
        )
        .unwrap();

    let orphan_lineage = Store::payload_reuse_lineage_in(&store.db, orphan).unwrap();
    assert!(!orphan_lineage.complete);
    assert!(!orphan_lineage.cycle);
    assert_eq!(
        Store::reuse_child_depth_in(&store.db, orphan).unwrap(),
        None
    );
    assert!(store.payload_origin_operation_id(orphan).is_err());
    assert!(!Store::verify_answerloop_origin_in(&store.db, &config, orphan, None).unwrap());

    assert_eq!(
        store
            .canonical_answer_operation_for_epoch_with_overrides(
                888,
                SimulationSelectionOverrides::default(),
            )
            .unwrap(),
        None
    );
}

#[test]
fn historical_payload_status_unifies_processed_stale_seed_and_unsent_stale_draft() {
    let (_dir, config, _writer, store) = answerloop_fixture(CountLimit::Bounded(12));
    let control = store.control().unwrap();
    let rev = config.lane_revision(LaneId::Answer).unwrap();
    let req = json!({
        "epoch": 901,
        "solver": {
            "epoch": 901,
            "words": ["state", "journal"],
            "min_chars": 10,
            "max_chars": 500,
            "history": [],
            "core_guidance": "Answer cleanly.",
            "guidance": ""
        }
    });
    let raw_req = serde_json::to_string(&req).unwrap();

    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,job_id,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','901:bound-stale','stale',?1,?2,'job-stale-seed',?3,?4,0,1,1)",
            params![
                raw_req,
                json!({"answer": "Bound stale_seed state journal answer."}).to_string(),
                control.generation,
                rev
            ],
        )
        .unwrap();
    let bound_stale_id = store.db.last_insert_rowid();

    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','901:unsent-stale','stale',?1,?2,?3,?4,0,2,2)",
            params![
                raw_req,
                json!({"answer": "Unsent stale draft state journal answer."}).to_string(),
                control.generation,
                rev
            ],
        )
        .unwrap();
    let unsent_stale_id = store.db.last_insert_rowid();

    store
        .db
        .execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','901:unknown','unknown',?1,?2,?3,?4,0,3,3)",
            params![
                raw_req,
                json!({"answer": "Possibly sent state journal answer."}).to_string(),
                control.generation,
                rev
            ],
        )
        .unwrap();
    let unknown_id = store.db.last_insert_rowid();

    let bound_stale = store.operation(bound_stale_id).unwrap().unwrap();
    let unsent_stale = store.operation(unsent_stale_id).unwrap().unwrap();
    let unknown_op = store.operation(unknown_id).unwrap().unwrap();

    assert_eq!(
        classify_historical_answer_payload(&bound_stale, true),
        HistoricalPayloadStatus::ConfirmedSubmitted
    );
    assert_eq!(
        classify_historical_answer_payload(&bound_stale, false),
        HistoricalPayloadStatus::None
    );
    assert_eq!(
        classify_historical_answer_payload(&unsent_stale, true),
        HistoricalPayloadStatus::PreparedOnly
    );
    assert_eq!(
        classify_historical_answer_payload(&unknown_op, true),
        HistoricalPayloadStatus::PossiblySent
    );

    let require_submitted = SimulationSelectionOverrides {
        require_submitted: true,
        ..SimulationSelectionOverrides::default()
    };
    assert_eq!(
        store
            .canonical_answer_operation_for_epoch_with_overrides(901, require_submitted)
            .unwrap(),
        Some(bound_stale_id)
    );

    store
        .db
        .execute("DELETE FROM operations WHERE id=?1", [bound_stale_id])
        .unwrap();
    assert_eq!(
        store
            .canonical_answer_operation_for_epoch_with_overrides(901, require_submitted)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .canonical_answer_operation_for_epoch_with_overrides(
                901,
                SimulationSelectionOverrides::default(),
            )
            .unwrap(),
        Some(unknown_id)
    );
}
