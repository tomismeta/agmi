use super::*;

async fn identity(runtime: &mut HostAccess, listener: &tokio::net::TcpListener) {
    runtime.start_identity(LaneId::Answer).unwrap();
    let (stream, _) = accept(listener).await;
    reply(
        stream,
        200,
        None,
        json!({"address":runtime.ctx.config.network.address,"chain_id":runtime.ctx.config.network.chain}),
    )
    .await;
    collect_until(runtime, |runtime| runtime.permit_current().unwrap()).await;
}

#[tokio::test]
async fn effect_guard_is_retained_through_bookkeeping_while_recovery_progresses() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    let busy_lane =
        crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, LaneId::Mine).unwrap();
    runtime.arbitrate().unwrap();
    assert!(
        runtime.effect.is_none(),
        "a busy lane must defer without consuming its ready effect"
    );
    assert!(
        runtime.permit_current().unwrap(),
        "no effect intent means no identity consumption"
    );
    let deferred = runtime.ctx.store.operation(op.id).unwrap().unwrap();
    assert_eq!(deferred.state, "prepared");
    assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 0);
    assert!(runtime.lanes.ready(LaneId::Mine).is_some());
    drop(busy_lane);
    runtime.arbitrate().unwrap();
    let (effect_stream, _) = accept(&listener).await;
    assert!(runtime.effect.is_some());
    assert!(runtime.gate().unwrap().is_none());
    assert!(AccountAdmissionGuard::try_acquire(&runtime.ctx.config).is_err());
    assert!(
        crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, LaneId::Mine).is_err()
    );
    for unrelated in [LaneId::Answer, LaneId::Judge] {
        let gate =
            crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, unrelated).unwrap();
        drop(gate);
    }
    let recovery = seed_bound(
        &mut runtime,
        LaneId::Judge,
        "recovery",
        "recovery-during-effect",
    );
    runtime.plan().unwrap();
    let (stream, path) = accept(&listener).await;
    assert!(path.contains("recovery-during-effect"));
    reply(stream, 404, None, json!({"error":"not_found"})).await;
    collect_until(&mut runtime, |runtime| {
        runtime
            .ctx
            .store
            .read_backoff(&Store::operation_read_key(&recovery).unwrap())
            .unwrap()
            .failures
            == 1
    })
    .await;
    assert!(runtime.effect.is_some());
    assert!(AccountAdmissionGuard::try_acquire(&runtime.ctx.config).is_err());
    runtime.ctx.config.capabilities.mine.mode = Mode::Off;
    persist(&runtime);
    runtime.reload().unwrap();
    reply(effect_stream, 200, None, json!({"ok":true,"attested":1})).await;
    collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;
    assert_eq!(
        runtime.ctx.store.operation(op.id).unwrap().unwrap().state,
        "completed"
    );
    let _released = AccountAdmissionGuard::try_acquire(&runtime.ctx.config).unwrap();
    assert!(
        !runtime.permit_current().unwrap(),
        "effect consumes its one-use permit"
    );
}

#[tokio::test]
async fn queued_submission_minimum_preserves_binding_and_only_delays_its_job() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.schedule.retry_seconds = 1;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    runtime.arbitrate().unwrap();
    assert!(runtime.effect.is_some());
    let (stream, path) = accept(&listener).await;
    assert!(path.contains("/api/hosted/mine"));
    reply(stream, 202, Some(2), json!({"job_id":"submitted-mine"})).await;
    collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;

    let queued = runtime.ctx.store.operation(op.id).unwrap().unwrap();
    assert_eq!(queued.state, "queued");
    assert_eq!(queued.job_id.as_deref(), Some("submitted-mine"));
    let floor = runtime
        .ctx
        .store
        .request_not_before(&runtime.ctx.config, Endpoint::Job, Some("submitted-mine"))
        .unwrap();
    assert!(floor > now());
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Answer, None)
            .unwrap()
            <= now()
    );
    let unrelated = seed_bound(&mut runtime, LaneId::Judge, "other", "unrelated-job");
    runtime.plan().unwrap();
    let (stream, path) = accept(&listener).await;
    assert!(path.contains("/api/job/unrelated-job"));
    reply(stream, 202, None, json!({"state":"queued"})).await;
    collect_until(&mut runtime, |runtime| {
        runtime
            .ctx
            .store
            .operation(unrelated.id)
            .unwrap()
            .unwrap()
            .state
            == "queued"
    })
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "queued submission minimum was bypassed"
    );

    let due = queued.next_at.max(floor);
    tokio::time::sleep(Duration::from_secs(due.saturating_sub(now()).max(0) as u64)).await;
    runtime.plan().unwrap();
    let (stream, path) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .unwrap();
    assert!(path.contains("/api/job/submitted-mine"));
    reply(
        stream,
        200,
        None,
        json!({"state":"done","ok":true,"attested":1}),
    )
    .await;
    collect_until(&mut runtime, |runtime| {
        runtime.ctx.store.operation(op.id).unwrap().unwrap().state == "completed"
    })
    .await;
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(op.id)
            .unwrap()
            .unwrap()
            .job_id
            .as_deref(),
        Some("submitted-mine")
    );
}

#[tokio::test]
async fn overdue_inventory_is_assessed_before_refresh_and_skips_cooled_candidates() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.judge.model.executable = "/nonexistent/native-fixture".into();
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let c = "c".repeat(64);
    let mut cooled = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Judge,
            &c,
            "generating",
            &json!({"solver":request(LaneId::Judge)}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    cooled.state = "prelaunch_failed".into();
    cooled.next_at = runtime.deadline_now() + 3600;
    runtime
        .ctx
        .store
        .seed_transition_for_test(&cooled, "fixture_model_cooldown")
        .unwrap();
    assert_eq!(
        runtime
            .ctx
            .store
            .model_budget_used(LaneId::Judge, &c)
            .unwrap(),
        0
    );
    assert!(!runtime.ctx.store.attempted(LaneId::Judge, &c).unwrap());
    runtime.plan().unwrap();
    let (stream, _) = accept(&listener).await;
    reply(stream, 200, None, json!({"has_more":false,"assignments":[
        {"answer_txid":a,"answer":"candidate-a","pending_meta":{"expires_at_epoch":10}},
        {"answer_txid":c,"answer_epoch":8,"answer":"candidate-c","words":["burn"],"pending_meta":{"expires_at_epoch":11}},
        {"answer_txid":b,"answer_epoch":8,"answer":"candidate-b","words":["burn"],"pending_meta":{"expires_at_epoch":12}}
    ]})).await;
    collect_until(&mut runtime, |runtime| {
        runtime
            .ctx
            .store
            .lane_observation(LaneId::Answer)
            .unwrap()
            .is_none()
            && !runtime.any_handles()
    })
    .await;
    runtime.ctx.store.defer_until(LaneId::Judge, 0).unwrap();
    assert!(runtime.discovery_allowed(LaneId::Judge).unwrap());
    runtime.plan().unwrap();
    let (stream, path) = accept(&listener).await;
    assert!(path.contains(&a));
    reply(stream, 404, None, json!({"error":"not_found"})).await;
    collect_until(&mut runtime, |runtime| !runtime.any_handles()).await;
    runtime.plan().unwrap();
    let (stream, _) = accept(&listener).await;
    reply(
        stream,
        200,
        None,
        json!({"address":runtime.ctx.config.network.address,"chain_id":runtime.ctx.config.network.chain}),
    )
    .await;
    collect_until(&mut runtime, |runtime| runtime.permit_current().unwrap()).await;
    runtime.plan().unwrap();
    assert_eq!(
        runtime.ctx.store.attempt_count(LaneId::Judge, &a).unwrap(),
        0
    );
    assert_eq!(
        runtime.ctx.store.attempt_count(LaneId::Judge, &b).unwrap(),
        1
    );
    assert_eq!(
        runtime.ctx.store.attempt_count(LaneId::Judge, &c).unwrap(),
        1
    );
    assert_eq!(
        runtime.assignment_blocker(&c).unwrap(),
        Some("model_retry_cooldown")
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .read_backoff(&ReadKey::Assignment { assignment_id: a })
            .unwrap()
            .failures,
        1
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn owning_read_deadlines_bound_body_without_a_shared_client_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.timeouts.read_http_seconds = 1;
    config.capabilities.judge.timeouts.read_http_seconds = 3;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let a = seed_bound(&mut runtime, LaneId::Answer, "a", "deadline-a");
    let b = seed_bound(&mut runtime, LaneId::Judge, "b", "deadline-b");
    let mut answer = runtime
        .launch_read(
            LaneId::Answer,
            Store::operation_read_key(&a).unwrap(),
            Endpoint::Job,
            Some("deadline-a"),
            None,
        )
        .unwrap()
        .unwrap();
    let mut judge = runtime
        .launch_read(
            LaneId::Judge,
            Store::operation_read_key(&b).unwrap(),
            Endpoint::Job,
            Some("deadline-b"),
            None,
        )
        .unwrap()
        .unwrap();
    let (mut first, _) = accept(&listener).await;
    let (mut second, _) = accept(&listener).await;
    let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n";
    first.write_all(headers).await.unwrap();
    second.write_all(headers).await.unwrap();
    let began = Instant::now();
    let result = read_result(&mut runtime, &mut answer).await;
    let response = runtime.finish_read(&answer, result).unwrap().unwrap();
    assert!(response.read_failure.is_some());
    assert!(began.elapsed() < Duration::from_secs(2));
    assert!(
        judge.take().is_none(),
        "judge body owns its longer complete deadline"
    );
    let result = read_result(&mut runtime, &mut judge).await;
    assert!(
        runtime
            .finish_read(&judge, result)
            .unwrap()
            .unwrap()
            .read_failure
            .is_some()
    );
}

#[tokio::test]
async fn lane_observations_are_attributed_and_cannot_roll_answer_epoch_backward() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let mut mine = runtime
        .launch_read(
            LaneId::Mine,
            HostContext::discovery_key(LaneId::Mine),
            Endpoint::Challenge,
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let (mine_stream, _) = accept(&listener).await;
    let mut answer = runtime
        .launch_read(
            LaneId::Answer,
            HostContext::discovery_key(LaneId::Answer),
            Endpoint::Challenge,
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let (answer_stream, _) = accept(&listener).await;
    reply(
        answer_stream,
        200,
        None,
        json!({"epoch":10,"words":["burn"],"min_chars":4,"max_chars":100,"answered":false}),
    )
    .await;
    let result = read_result(&mut runtime, &mut answer).await;
    let response = runtime.finish_read(&answer, result).unwrap().unwrap();
    runtime
        .observe_challenge(LaneId::Answer, &answer, &response)
        .unwrap()
        .unwrap();
    reply(
        mine_stream,
        200,
        None,
        json!({"epoch":9,"words":["burn"],"min_chars":4,"max_chars":100,"answered":false}),
    )
    .await;
    let result = read_result(&mut runtime, &mut mine).await;
    let response = runtime.finish_read(&mine, result).unwrap().unwrap();
    runtime
        .observe_challenge(LaneId::Mine, &mine, &response)
        .unwrap()
        .unwrap();
    assert_eq!(
        runtime
            .ctx
            .store
            .lane_observation(LaneId::Answer)
            .unwrap()
            .unwrap()["epoch"],
        10
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .lane_observation(LaneId::Mine)
            .unwrap()
            .unwrap()["epoch"],
        9
    );
}

#[tokio::test]
async fn external_admission_contention_defers_once_without_an_attempt_or_wait() {
    const ISOLATED: &str = "AGMI_TEST_ISOLATED_ADMISSION_CONTENTION";
    const RECEIPT: &str = "AGMI_TEST_ADMISSION_CONTENTION_RECEIPT";
    if std::env::var_os(ISOLATED).is_none() {
        let receipt = tempfile::NamedTempFile::new().unwrap();
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::host::tests::coordination_tests::external_admission_contention_defers_once_without_an_attempt_or_wait",
                    "--nocapture",
                ])
                .env(ISOLATED, "1")
                .env(RECEIPT, receipt.path())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("isolated admission regression exceeded its deadline")
        .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(std::fs::read(receipt.path()).unwrap(), b"x");
        return;
    }
    let receipt = std::env::var_os(RECEIPT).expect("missing admission fixture entry receipt");
    std::fs::write(receipt, b"x").unwrap();
    let (_temp, mut runtime, _stop) = fixture();
    no_discovery(&runtime);
    let gate = AccountAdmissionGuard::acquire(&runtime.ctx.config).unwrap();
    assert!(runtime.gate().unwrap().is_none());
    tokio::time::timeout(Duration::from_millis(500), runtime.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runtime.ctx.store.work_revision().unwrap(), 0);
    drop(gate);
}

#[tokio::test]
async fn captured_native_routes_and_attempt_deadlines_remain_lane_owned() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    config.capabilities.answer.model.model = "exact-answer-model".into();
    config.capabilities.judge.model.model = "exact-judge-model".into();
    config.capabilities.answer.model.executable = "/nonexistent/answer-native".into();
    config.capabilities.judge.model.executable = "/nonexistent/judge-native".into();
    config.capabilities.answer.timeouts.model_seconds = 7;
    config.capabilities.judge.timeouts.model_seconds = 19;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    identity(&mut runtime, &listener).await;
    use crate::solver::contract::{AnswerTask, GradeTask};
    let mut answer = AnswerModelSlot::default();
    let mut judge = GradeModelSlot::default();
    let answer_observation = observation(&runtime, LaneId::Answer);
    let judge_observation = observation(&runtime, LaneId::Judge);
    let answer_request = AnswerTask::new(task_request(&runtime, LaneId::Answer)).unwrap();
    let mut wire = task_request(&runtime, LaneId::Judge);
    wire.assignment = Some("a".repeat(64));
    wire.min_chars = 0;
    wire.max_chars = 0;
    let judge_request = GradeTask::new(wire).unwrap();
    assert!(
        runtime
            .begin_answer_model(
                &mut answer,
                answer_request,
                "fixture".into(),
                "8:answer",
                None,
                &answer_observation
            )
            .unwrap()
    );
    assert!(
        runtime
            .begin_grade_model(
                &mut judge,
                judge_request,
                &"a".repeat(64),
                &judge_observation
            )
            .unwrap()
    );
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    for (kind, model, seconds) in [
        (LaneId::Answer, "exact-answer-model", 7),
        (LaneId::Judge, "exact-judge-model", 19),
    ] {
        let id: i64 = db
            .query_row(
                "SELECT id FROM operations WHERE kind=?1 ORDER BY id DESC LIMIT 1",
                [kind.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let op = runtime.ctx.store.operation(id).unwrap().unwrap();
        let policy: String = db
            .query_row(
                "SELECT policy FROM operation_evidence WHERE operation_id=?1",
                [op.id],
                |row| row.get(0),
            )
            .unwrap();
        let policy: Value = serde_json::from_str(&policy).unwrap();
        assert_eq!(policy["model"]["model"], model);
        assert_eq!(policy["model_seconds"], seconds);
        assert_eq!(policy["max_attempts_per_work"], 2);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    runtime
        .cancel_answer_model(&mut answer, deadline)
        .await
        .unwrap();
    runtime
        .cancel_grade_model(&mut judge, deadline)
        .await
        .unwrap();
}

#[tokio::test]
async fn once_does_not_admit_a_future_prepared_effect_while_a_bound_read_drains() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.mine.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    seed_bound(&mut runtime, LaneId::Judge, "held", "held-job");
    let input = Input {
        solver: request(LaneId::Mine),
        challenge_fingerprint: Some("fixture".into()),
    };
    let mut mine = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:future",
            "prepared",
            &serde_json::to_value(input).unwrap(),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    mine.next_at = now() + 1;
    mine.payload = Some(json!({}));
    runtime
        .ctx
        .store
        .seed_transition_for_test(&mine, "fixture_future_effect")
        .unwrap();
    let server = tokio::spawn(async move {
        let (stream, path) = accept(&listener).await;
        assert!(path.contains("held-job"));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        reply(
            stream,
            409,
            None,
            json!({"state":"done","error":"off_panel"}),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    });
    tokio::time::timeout(Duration::from_secs(5), runtime.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    assert_eq!(
        runtime.ctx.store.operation(mine.id).unwrap().unwrap().state,
        "prepared"
    );
    assert!(
        runtime
            .ctx
            .store
            .operation(mine.id)
            .unwrap()
            .unwrap()
            .next_at
            <= now()
    );
}

#[tokio::test]
async fn once_mining_has_one_discovery_one_freshness_and_one_effect_opportunity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.schedule.each_epoch = true;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let address = runtime.ctx.config.network.address.clone();
    let chain = runtime.ctx.config.network.chain.clone();
    let server = tokio::spawn(async move {
        for step in 0..4 {
            let (stream, _) = accept(&listener).await;
            let body = match step {
                0 | 2 => {
                    json!({"epoch":8,"words":["burn"],"answered":false,"min_chars":4,"max_chars":100})
                }
                1 => json!({"address":address,"chain_id":chain}),
                _ => json!({"ok":true,"attested":1}),
            };
            reply(stream, 200, None, body).await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    });
    tokio::time::timeout(Duration::from_secs(5), runtime.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let counts: (i64, i64) = db
        .query_row(
            "SELECT COUNT(*),SUM(state='completed') FROM operations WHERE kind='mine'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(counts, (1, 1));
}

#[test]
fn read_inspection_keeps_truncation_metadata_without_initializing_state() {
    let temp = tempfile::tempdir().unwrap();
    let config = Config {
        state_dir: temp.path().join("absent"),
        ..Config::default()
    };
    assert_eq!(
        reads(&config).unwrap(),
        json!({"reads":[],"reads_truncated":false})
    );
    assert!(!config.state_dir.exists());
}

#[tokio::test]
async fn lane_fence_is_consumed_without_reloading_or_invalidating_account_identity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    identity(&mut runtime, &listener).await;
    let account = runtime.ctx.store.control().unwrap();
    let answer = runtime.admission_stamp(LaneId::Answer).unwrap();
    let judge = runtime.admission_stamp(LaneId::Judge).unwrap();
    let status = crate::store::lane_control_status(&runtime.ctx.config, LaneId::Answer).unwrap();
    let ack = crate::store::set_lane_paused(
        &runtime.ctx.config,
        LaneId::Answer,
        true,
        status["desired"]["control_token"].as_str().unwrap(),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(ack["fence_ack"]["acknowledged"], true);
    assert!(!runtime.active(LaneId::Answer).unwrap());
    assert!(runtime.active(LaneId::Judge).unwrap());
    assert!(runtime.permit_current().unwrap());
    assert_eq!(runtime.ctx.store.control().unwrap(), account);
    assert_eq!(runtime.admission_stamp(LaneId::Judge).unwrap(), judge);
    assert_ne!(runtime.admission_stamp(LaneId::Answer).unwrap(), answer);
}

#[tokio::test]
async fn lane_stale_read_ingests_restrictions_before_discarding_projection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let mut flight = runtime.begin_challenge(LaneId::Answer).unwrap().unwrap();
    let (stream, _) = accept(&listener).await;
    let status = crate::store::lane_control_status(&runtime.ctx.config, LaneId::Answer).unwrap();
    crate::store::set_lane_paused(
        &runtime.ctx.config,
        LaneId::Answer,
        true,
        status["desired"]["control_token"].as_str().unwrap(),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    reply(stream, 429, Some(20), json!({"error":"rate_limited"})).await;
    let result = read_result(&mut runtime, &mut flight).await;
    assert!(runtime.finish_read(&flight, result).unwrap().is_none());
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
            .unwrap()
            > now()
    );
    assert!(!runtime.observation_current(&flight).unwrap());
}

#[test]
fn scoped_services_reject_persisted_lane_database_and_revision_mismatches() {
    let (_temp, mut runtime, _stop) = fixture();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "scoped",
            "prepared",
            &json!({"solver":request(LaneId::Answer)}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    let original = runtime.ctx.store.operation_binding(&op).unwrap();
    for changed in ["lane", "database", "revision"] {
        let mut binding = original.clone();
        match changed {
            "lane" => binding.lane_id = LaneId::Judge,
            "database" => binding.database_id.push_str("-other"),
            _ => binding.binding_revision += 1,
        }
        let observed = observation(&runtime, LaneId::Answer);
        let mut services = AnswerServices::new(&mut runtime);
        assert!(
            services
                .retire_unsent_with_detail(&binding, "fixture_mismatch", None)
                .is_err()
        );
        assert!(
            services
                .emit_ready(
                    crate::protocol::AnswerIntent::new(&json!({"answer":"burning"})).unwrap(),
                    binding,
                    observed,
                )
                .is_err()
        );
    }
    let mut stale_config = observation(&runtime, LaneId::Answer);
    stale_config.stamp.lane_config_revision.push_str("-changed");
    assert!(
        AnswerServices::new(&mut runtime)
            .emit_ready(
                crate::protocol::AnswerIntent::new(&json!({"answer":"burning"})).unwrap(),
                original,
                stale_config,
            )
            .is_err()
    );
    assert_eq!(
        runtime.ctx.store.operation(op.id).unwrap().unwrap().state,
        "prepared"
    );
}

#[tokio::test]
async fn local_grade_abstention_is_active_only_and_spends_no_model_or_effect_authority() {
    let mut config = Config::default();
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let assignment = Assignment {
        id: "b".repeat(64),
        epoch: 8,
        answer: "Candidate with unavailable required words.".into(),
        words: Vec::new(),
        author: None,

        author_prior: Default::default(),
    };
    let read_only = observation(&runtime, LaneId::Judge);
    assert!(
        !runtime
            .record_grade_abstention(&assignment, &read_only)
            .unwrap()
    );
    runtime.ctx.config.capabilities.judge.mode = Mode::Active;
    persist(&runtime);
    runtime.reload().unwrap();
    runtime
        .ctx
        .store
        .runtime_state(&runtime.ctx.config, false)
        .unwrap();
    let status = crate::store::lane_control_status(&runtime.ctx.config, LaneId::Judge).unwrap();
    crate::store::set_lane_paused(
        &runtime.ctx.config,
        LaneId::Judge,
        true,
        status["desired"]["control_token"].as_str().unwrap(),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    let paused = observation(&runtime, LaneId::Judge);
    assert!(
        !runtime
            .record_grade_abstention(&assignment, &paused)
            .unwrap()
    );
    let status = crate::store::lane_control_status(&runtime.ctx.config, LaneId::Judge).unwrap();
    crate::store::set_lane_paused(
        &runtime.ctx.config,
        LaneId::Judge,
        false,
        status["desired"]["control_token"].as_str().unwrap(),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    assert!(
        !runtime
            .record_grade_abstention(&assignment, &paused)
            .unwrap(),
        "resuming cannot renew old input authority"
    );
    let fresh = observation(&runtime, LaneId::Judge);
    assert!(
        runtime
            .record_grade_abstention(&assignment, &fresh)
            .unwrap()
    );
    assert!(
        !runtime
            .record_grade_abstention(&assignment, &fresh)
            .unwrap(),
        "one assignment has one local abstention"
    );
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let states: (i64, String) = db
        .query_row("SELECT COUNT(*),MIN(state) FROM operations", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(states, (1, "abstained".into()));
    for sql in [
        "SELECT COUNT(*) FROM operation_evidence WHERE model_attempt IS NOT NULL",
        "SELECT COUNT(*) FROM risk_admissions",
        "SELECT COUNT(*) FROM manual_grants",
    ] {
        assert_eq!(
            db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap(),
            0
        );
    }
    assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 0);
}

fn prepared_answer(runtime: &mut HostAccess, next_at: i64) -> Operation {
    let mut op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "8:canonical",
            "prepared",
            &json!({"solver":request(LaneId::Answer),"challenge_fingerprint":"fixture"}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    op.payload = Some(json!({"answer":"canonical burning"}));
    op.next_at = next_at;
    runtime
        .ctx
        .store
        .seed_transition_for_test(&op, "fixture_answer_prepared")
        .unwrap();
    runtime.ctx.store.operation(op.id).unwrap().unwrap()
}

fn uncertain_captured_answer(runtime: &mut HostAccess) -> Operation {
    let mut original = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "8:fixture",
            "prepared",
            &json!({"solver":request(LaneId::Answer),"challenge_fingerprint":"fixture"}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    original.payload = Some(json!({"answer":"canonical burning"}));
    let mut captured = result();
    captured.answer = Some("canonical burning".into());
    original.result = Some(serde_json::to_value(captured).unwrap());
    original.state = "dispatching".into();
    runtime
        .ctx
        .store
        .seed_transition_for_test(&original, "fixture_answer_dispatch")
        .unwrap();
    original.state = "unknown".into();
    runtime
        .ctx
        .store
        .seed_transition_for_test(&original, "fixture_answer_unknown")
        .unwrap();
    runtime.ctx.store.operation(original.id).unwrap().unwrap()
}

#[tokio::test]
async fn captured_retry_binding_rejects_changed_key_and_retains_canonical_input_and_artifacts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let canonical = uncertain_captured_answer(&mut runtime);
    let observed = observation(&runtime, LaneId::Answer);
    let mut services = AnswerServices::new(&mut runtime);
    let mut detached = services.uncertain_answer(8).unwrap().unwrap();
    detached.request["solver"]["id"] = json!("detached-request");
    detached.request["solver"]["words"] = json!(["water"]);
    detached.request["solver"]["min_chars"] = json!(5);
    detached.request["solver"]["max_chars"] = json!(80);
    detached.request["challenge_fingerprint"] = json!("changed");
    detached.key = "8:changed".into();
    detached.payload = Some(json!({"answer":"detached payload"}));
    detached.result = Some(json!({"answer":"detached result"}));
    assert_eq!(detached.request["solver"]["epoch"], 8);
    let binding = services.binding(&detached).unwrap();
    let error = services
        .begin_retry(&binding, &detached.key, &observed)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("captured retry key does not match canonical origin")
    );
    assert!(services.preparation().unwrap().is_none());
    assert!(
        services
            .begin_retry(&binding, &canonical.key, &observed)
            .unwrap()
    );
    let retry = services.preparation().unwrap().unwrap();
    assert_ne!(retry.id, canonical.id);
    assert_eq!(retry.request, canonical.request);
    assert_eq!(retry.key, canonical.key);
    assert_eq!(retry.payload, canonical.payload);
    assert_eq!(retry.result, canonical.result);
    let inspection = runtime.ctx.store.inspect(retry.id).unwrap();
    assert_eq!(inspection["retry_of"], canonical.id);
    assert_eq!(inspection["payload_reused"], true);
}

#[tokio::test]
async fn changed_challenge_retry_creates_a_fresh_typed_model_attempt_without_reusing_payload() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.model.executable = "/nonexistent/answer-native".into();
    config.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .retry_uncertain_answers = true;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .uncertain_answer_retry_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let original = uncertain_captured_answer(&mut runtime);
    let observed = observation(&runtime, LaneId::Answer);
    let challenge = Challenge {
        epoch: 8,
        words: vec!["water".into()],
        answered: false,
        min_chars: 5,
        max_chars: 80,
        fingerprint: "changed".into(),
    };
    let mut slot = AnswerModelSlot::default();
    let mut services = AnswerServices::new(&mut runtime);
    let task = services.task(&challenge).unwrap();
    assert!(
        services
            .begin_model(
                &mut slot,
                task,
                challenge.fingerprint.clone(),
                "8:changed",
                Some(&original),
                &observed,
            )
            .unwrap()
    );
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let (id, reused, attempt): (i64, bool, String) = db
        .query_row(
            "SELECT l.operation_id,l.payload_reused,e.model_attempt
             FROM operation_links l JOIN operation_evidence e ON e.operation_id=l.operation_id
             WHERE l.retry_of=?1",
            [original.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert!(!reused);
    let retry = runtime.ctx.store.operation(id).unwrap().unwrap();
    assert_eq!(retry.key, "8:changed");
    assert_eq!(retry.request["solver"]["epoch"], 8);
    assert_eq!(retry.request["solver"]["words"], json!(challenge.words));
    assert_eq!(retry.request["solver"]["min_chars"], challenge.min_chars);
    assert_eq!(retry.request["solver"]["max_chars"], challenge.max_chars);
    assert_eq!(
        retry.request["challenge_fingerprint"],
        challenge.fingerprint
    );
    assert_ne!(
        retry.request["solver"]["id"],
        original.request["solver"]["id"]
    );
    assert!(retry.payload.is_none());
    assert!(retry.result.is_none());
    let attempt: Value = serde_json::from_str(&attempt).unwrap();
    assert_eq!(attempt["producer"]["task_kind"], "answer");
    assert_eq!(attempt["producer"]["operation"]["operation_id"], id);
    assert_eq!(
        attempt["producer"]["request_id"],
        retry.request["solver"]["id"]
    );
    runtime
        .cancel_answer_model(
            &mut slot,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
}

fn offer_mutated_answer(runtime: &mut HostAccess, canonical: &Operation, next_at: i64) {
    let observed = observation(runtime, LaneId::Answer);
    let mut services = AnswerServices::new(runtime);
    let mut detached = services.preparation().unwrap().unwrap();
    assert_eq!(detached.id, canonical.id);
    let binding = services.binding(&detached).unwrap();
    detached.request["solver"]["epoch"] = json!(9);
    detached.payload = Some(json!({"answer":"forged burning"}));
    detached.key = "9:forged".into();
    detached.next_at = next_at;
    let intent = crate::protocol::AnswerIntent::new(detached.payload.as_ref().unwrap()).unwrap();
    let ready = services.emit_ready(intent, binding, observed).unwrap();
    assert_eq!(ready.op.request, canonical.request);
    assert_eq!(ready.op.payload, canonical.payload);
    assert_eq!(ready.op.key, canonical.key);
    assert_eq!(ready.op.next_at, canonical.next_at);
    runtime.lanes.answer.ready = Some(ready);
}

async fn accept_json(listener: &tokio::net::TcpListener) -> (tokio::net::TcpStream, Value) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        let header_end = loop {
            if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                break end + 4;
            }
            let n = stream.read(&mut buffer).await.unwrap();
            assert!(n > 0 && bytes.len() < 8192);
            bytes.extend_from_slice(&buffer[..n]);
        };
        let length: usize = std::str::from_utf8(&bytes[..header_end])
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .unwrap()
            .1
            .trim()
            .parse()
            .unwrap();
        assert!(length < 8192);
        while bytes.len() < header_end + length {
            let n = stream.read(&mut buffer).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
        }
        let payload = serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
        (stream, payload)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn detached_answer_mutations_cannot_change_transmitted_payload_or_manual_grant_epoch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode = crate::config::ParticipationMode::Manual;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    seed_bound(&mut runtime, LaneId::Judge, "unresolved", "unresolved-job");
    runtime
        .ctx
        .store
        .authorize(&runtime.ctx.config, 9, LaneId::Answer)
        .unwrap();
    runtime
        .ctx
        .store
        .authorize(&runtime.ctx.config, 8, LaneId::Answer)
        .unwrap();
    let canonical = prepared_answer(&mut runtime, 0);
    offer_mutated_answer(&mut runtime, &canonical, i64::MAX);
    runtime.arbitrate().unwrap();
    let (stream, sent) = accept_json(&listener).await;
    assert_eq!(
        sent["answer"],
        canonical.payload.as_ref().unwrap()["answer"]
    );
    reply(stream, 202, None, json!({"job_id":"canonical-answer"})).await;
    collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;
    let persisted = runtime.ctx.store.operation(canonical.id).unwrap().unwrap();
    assert_eq!(persisted.request, canonical.request);
    assert_eq!(persisted.payload, canonical.payload);
    assert_eq!(persisted.key, canonical.key);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let admitted_epoch: i64 = db
        .query_row(
            "SELECT g.epoch FROM risk_admissions r JOIN manual_grants g ON g.id=r.manual_grant_id
         WHERE r.operation_id=?1",
            [canonical.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(admitted_epoch, 8);
    let forged_grant: Option<i64> = db
        .query_row(
            "SELECT consumed_by FROM manual_grants WHERE epoch=9 AND kind='answer'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(forged_grant, None);
}

#[tokio::test]
async fn detached_answer_epoch_cannot_bypass_an_accepted_original_epoch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let accepted = seed_bound(&mut runtime, LaneId::Answer, "8:accepted", "accepted-job");
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE operations SET state='confirmed',txid=?2 WHERE id=?1",
        rusqlite::params![accepted.id, "a".repeat(64)],
    )
    .unwrap();
    let canonical = prepared_answer(&mut runtime, 0);
    offer_mutated_answer(&mut runtime, &canonical, 0);
    runtime.arbitrate().unwrap();
    assert!(runtime.effect.is_none());
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(canonical.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn detached_next_at_cannot_accelerate_answer_or_displace_an_eligible_mine_gate() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let canonical = prepared_answer(&mut runtime, now() + 3600);
    offer_mutated_answer(&mut runtime, &canonical, 0);
    let mine = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, mine.clone());
    runtime.arbitrate().unwrap();
    let (stream, path) = tokio::time::timeout(Duration::from_secs(2), accept(&listener))
        .await
        .unwrap();
    assert!(path.contains("/api/hosted/mine"));
    assert!(
        crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, LaneId::Mine).is_err()
    );
    assert!(
        crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, LaneId::Answer).is_ok()
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(canonical.id)
            .unwrap()
            .unwrap()
            .next_at,
        canonical.next_at
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(canonical.id)
            .unwrap()
            .unwrap()
            .state,
        "prepared"
    );
    reply(stream, 200, None, json!({"ok":true,"attested":1})).await;
    collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;
    assert_eq!(
        runtime.ctx.store.operation(mine.id).unwrap().unwrap().state,
        "completed"
    );
}

#[test]
fn once_model_admission_intersects_entry_counts_uncertainty_and_retry_deadlines() {
    use crate::config::CountLimit;
    let (_temp, mut runtime, _stop) = fixture();
    runtime
        .config
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 2.into();
    runtime.once = Some(OncePlan::capture(&mut runtime).unwrap());
    runtime
        .config
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = CountLimit::Unbounded;
    assert_eq!(
        runtime.model_attempt_limit(LaneId::Answer).unwrap(),
        2.into()
    );

    let mut unknown = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "8:once-policy",
            "generating",
            &json!({}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    unknown.state = "model_unknown".into();
    runtime
        .ctx
        .store
        .seed_transition_for_test(&unknown, "model_unknown")
        .unwrap();
    runtime
        .config
        .capabilities
        .answer
        .preparation
        .retry_uncertain = true;
    assert!(
        runtime
            .ctx
            .store
            .model_retry_assessment(LaneId::Answer, &unknown.key, &runtime.ctx.config, now(),)
            .unwrap()
            .retry_eligible
    );
    assert_eq!(
        runtime
            .model_retry_blocker(LaneId::Answer, &unknown.key)
            .unwrap(),
        Some("model_uncertain_retry_disabled")
    );

    runtime
        .once
        .as_mut()
        .unwrap()
        .entry_config
        .capabilities
        .answer
        .preparation
        .retry_uncertain = true;
    let entry = runtime.once.as_ref().unwrap().entry_at;
    unknown.next_at = entry + 60;
    runtime
        .ctx
        .store
        .seed_transition_for_test(&unknown, "model_retry_deferred")
        .unwrap();
    assert_eq!(
        runtime
            .model_retry_blocker(LaneId::Answer, &unknown.key)
            .unwrap(),
        Some("model_retry_cooldown")
    );
    runtime
        .config
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 1.into();
    assert_eq!(
        runtime
            .model_retry_blocker(LaneId::Answer, &unknown.key)
            .unwrap(),
        Some("model_budget_exhausted")
    );
}

fn offer_ready_answer(runtime: &mut HostAccess, op: &Operation) {
    let observed = observation(runtime, LaneId::Answer);
    let binding = runtime.ctx.store.operation_binding(op).unwrap();
    let intent = crate::protocol::AnswerIntent::new(op.payload.as_ref().unwrap()).unwrap();
    let ready = AnswerServices::new(runtime)
        .emit_ready(intent, binding, observed)
        .unwrap();
    runtime.lanes.answer.ready = Some(ready);
}

#[tokio::test]
async fn ambiguous_503_answer_dispatch_fences_unknown_without_same_operation_replay() {
    let invalid_json_body = "<html>503 bad!</html>";
    let invalid_json_response = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{invalid_json_body}",
        invalid_json_body.len()
    );
    let truncated_response = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{\"error\":\"truncated";

    for (raw_response, expected_class, expected_body_failure) in [
        (
            invalid_json_response.as_bytes(),
            "http_5xx",
            Some("invalid_json"),
        ),
        (truncated_response.as_bytes(), "transport_interrupted", None),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity(&mut runtime, &listener).await;

        let op = prepared_answer(&mut runtime, 0);
        offer_ready_answer(&mut runtime, &op);
        runtime.arbitrate().unwrap();
        assert!(runtime.effect.is_some());

        let (mut stream, sent) = accept_json(&listener).await;
        assert_eq!(sent["answer"], "canonical burning");
        stream.write_all(raw_response).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;

        let stored = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(stored.state, "unknown");
        assert!(stored.job_id.is_none() && stored.txid.is_none());
        assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 1);

        let events = runtime.ctx.store.events(30).unwrap();
        let encoded = events.to_string();
        assert!(!encoded.contains("<html>") && !encoded.contains("truncated"));
        let rows = events.as_array().unwrap();
        assert!(
            !rows
                .iter()
                .any(|row| row["event"] == "bound_job_poll_outcome_unknown")
        );
        let unknown = rows
            .iter()
            .find(|row| row["event"] == "dispatch_outcome_unknown" && row["operation_id"] == op.id)
            .expect("dispatch_outcome_unknown event");
        assert_eq!(unknown["stage"], "dispatch");
        assert_eq!(unknown["failure_class"], expected_class);
        assert_eq!(
            unknown.get("body_failure").and_then(Value::as_str),
            expected_body_failure
        );
        assert_eq!(unknown["http_status"], 503);
        assert_eq!(unknown["retry_decision"], "fenced_unknown");
        assert_eq!(unknown["retry_reason"], "duplicate_risk_fenced");

        identity(&mut runtime, &listener).await;
        assert!(runtime.lanes.answer.ready.is_none());
        runtime.plan().unwrap();
        runtime.arbitrate().unwrap();
        assert!(runtime.effect.is_none());
        assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "ambiguous initial dispatch must not auto-replay"
        );
    }
}

#[tokio::test]
async fn bound_job_poll_ambiguity_emits_bound_poll_unknown_and_preserves_job_binding() {
    for (body_timeout, expected_class, expected_status) in [
        (false, "http_5xx", 503u16),
        (true, "transport_timeout", 200u16),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.timeouts.read_http_seconds = 1;
        config.capabilities.answer.schedule.retry_seconds = 1;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity(&mut runtime, &listener).await;

        let op = prepared_answer(&mut runtime, 0);
        offer_ready_answer(&mut runtime, &op);
        runtime.arbitrate().unwrap();
        let (stream, _) = accept_json(&listener).await;
        reply(stream, 202, None, json!({"job_id":"bound-answer-job"})).await;
        collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;

        let queued = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(queued.state, "queued");
        assert_eq!(queued.job_id.as_deref(), Some("bound-answer-job"));

        {
            let db = rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3"))
                .unwrap();
            db.execute("UPDATE operations SET next_at=0 WHERE id=?1", [op.id])
                .unwrap();
        }

        runtime.plan().unwrap();
        let (mut poll_stream, path) =
            tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                .await
                .unwrap();
        assert!(path.contains("/api/job/bound-answer-job"), "{path}");
        let _held_socket = if body_timeout {
            poll_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            Some(poll_stream)
        } else {
            let body = "upstream-bad-gateway-body";
            poll_stream
                .write_all(
                    format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            poll_stream.shutdown().await.unwrap();
            None
        };

        collect_until(&mut runtime, |runtime| {
            runtime.ctx.store.operation(op.id).unwrap().unwrap().state == "unknown"
        })
        .await;

        let after = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(after.state, "unknown");
        assert_eq!(
            after.job_id.as_deref(),
            Some("bound-answer-job"),
            "bound-job poll ambiguity must preserve the existing job_id binding"
        );

        let events = runtime.ctx.store.events(30).unwrap();
        let encoded = events.to_string();
        assert!(!encoded.contains("bound-answer-job"));
        assert!(!encoded.contains("upstream-bad-gateway-body"));
        let rows = events.as_array().unwrap();
        assert!(
            !rows
                .iter()
                .any(|row| row["event"] == "dispatch_outcome_unknown"),
            "bound-job poll ambiguity must not emit dispatch_outcome_unknown: {events}"
        );
        let bound_unknown = rows
            .iter()
            .find(|row| {
                row["event"] == "bound_job_poll_outcome_unknown" && row["operation_id"] == op.id
            })
            .expect("bound_job_poll_outcome_unknown event");
        assert_eq!(bound_unknown["stage"], "bound_poll");
        assert_eq!(bound_unknown["failure_class"], expected_class);
        assert_eq!(bound_unknown["http_status"], expected_status);
        assert_eq!(bound_unknown["retry_decision"], "fenced_unknown");
        assert_eq!(bound_unknown["retry_reason"], "bound_job_poll_uncertain");

        let queued_ev = rows
            .iter()
            .find(|row| row["event"] == "submission_queued" && row["operation_id"] == op.id)
            .expect("submission_queued event");
        assert_eq!(queued_ev["stage"], "dispatch");
        assert!(queued_ev.get("failure_class").is_none());
    }
}

#[tokio::test]
async fn linked_answer_retry_guards_acceptance_and_budget_while_original_stays_unknown() {
    let body = "<html>503</html>";
    let bad_503 = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    for (retry_succeeds, max_attempts) in [(true, 3u32), (false, 2u32)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        config.capabilities.answer.participation.mode =
            crate::config::ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers = true;
        config
            .capabilities
            .answer
            .participation
            .uncertainty_grace_seconds = 0;
        config
            .capabilities
            .answer
            .participation
            .uncertain_answer_retry_seconds = 0;
        config
            .capabilities
            .answer
            .participation
            .max_answer_attempts_per_epoch = max_attempts;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity(&mut runtime, &listener).await;

        let original = prepared_answer(&mut runtime, 0);
        offer_ready_answer(&mut runtime, &original);
        runtime.arbitrate().unwrap();
        let (mut first_stream, _) = accept_json(&listener).await;
        first_stream.write_all(bad_503.as_bytes()).await.unwrap();
        first_stream.shutdown().await.unwrap();
        drop(first_stream);
        collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;
        assert_eq!(
            runtime
                .ctx
                .store
                .operation(original.id)
                .unwrap()
                .unwrap()
                .state,
            "unknown"
        );

        identity(&mut runtime, &listener).await;
        let observed = observation(&runtime, LaneId::Answer);
        let retry = {
            let mut services = AnswerServices::new(&mut runtime);
            let uncertain = services.uncertain_answer(8).unwrap().unwrap();
            assert_eq!(uncertain.id, original.id);
            assert!(services.answer_retry_allowed(&uncertain).unwrap());
            let binding = services.binding(&uncertain).unwrap();
            assert!(
                services
                    .begin_retry(&binding, &uncertain.key, &observed)
                    .unwrap()
            );
            services.preparation().unwrap().unwrap()
        };
        assert_ne!(retry.id, original.id);
        offer_ready_answer(&mut runtime, &retry);
        runtime.arbitrate().unwrap();
        assert!(runtime.effect.is_some());
        let (mut retry_stream, sent) = accept_json(&listener).await;
        assert_eq!(sent["answer"], "canonical burning");

        if retry_succeeds {
            reply(retry_stream, 202, None, json!({"job_id":"late-retry-job"})).await;
            collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;
            {
                let db =
                    rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3"))
                        .unwrap();
                db.execute("UPDATE operations SET next_at=0 WHERE id=?1", [retry.id])
                    .unwrap();
            }
            runtime.plan().unwrap();
            let (poll_stream, path) =
                tokio::time::timeout(Duration::from_secs(5), accept(&listener))
                    .await
                    .unwrap();
            assert!(path.contains("/api/job/late-retry-job"), "{path}");
            let txid = "b".repeat(64);
            reply(
                poll_stream,
                200,
                None,
                json!({"state":"done","ok":true,"challenge_txid":txid}),
            )
            .await;
            collect_until(&mut runtime, |runtime| {
                runtime
                    .ctx
                    .store
                    .operation(retry.id)
                    .unwrap()
                    .unwrap()
                    .state
                    == "included_pending"
            })
            .await;

            let original_after = runtime.ctx.store.operation(original.id).unwrap().unwrap();
            assert_eq!(original_after.state, "unknown");
            assert!(original_after.job_id.is_none() && original_after.txid.is_none());
            let retry_after = runtime.ctx.store.operation(retry.id).unwrap().unwrap();
            assert_eq!(retry_after.state, "included_pending");
            assert_eq!(retry_after.txid.as_deref(), Some(txid.as_str()));
            assert_eq!(
                runtime
                    .ctx
                    .store
                    .answer_retry_blocker(&runtime.ctx.config, &original_after)
                    .unwrap()
                    .map(|(code, _)| code),
                Some("answer_already_accepted")
            );

            identity(&mut runtime, &listener).await;
            let observed = observation(&runtime, LaneId::Answer);
            let mut services = AnswerServices::new(&mut runtime);
            assert!(!services.answer_retry_allowed(&original_after).unwrap());
            let orig_binding = services.binding(&original_after).unwrap();
            assert!(
                !services
                    .begin_retry(&orig_binding, &original_after.key, &observed)
                    .unwrap()
            );
            assert!(services.preparation().unwrap().is_none());
        } else {
            retry_stream.write_all(bad_503.as_bytes()).await.unwrap();
            retry_stream.shutdown().await.unwrap();
            drop(retry_stream);
            collect_until(&mut runtime, |runtime| runtime.effect.is_none()).await;

            let original_after = runtime.ctx.store.operation(original.id).unwrap().unwrap();
            let retry_after = runtime.ctx.store.operation(retry.id).unwrap().unwrap();
            assert_eq!(original_after.state, "unknown");
            assert_eq!(retry_after.state, "unknown");
            assert_eq!(
                runtime
                    .ctx
                    .store
                    .answer_retry_blocker(&runtime.ctx.config, &retry_after)
                    .unwrap()
                    .map(|(code, _)| code),
                Some("answer_attempt_budget_exhausted")
            );

            identity(&mut runtime, &listener).await;
            let observed = observation(&runtime, LaneId::Answer);
            let mut services = AnswerServices::new(&mut runtime);
            assert!(!services.answer_retry_allowed(&retry_after).unwrap());
            let retry_binding = services.binding(&retry_after).unwrap();
            assert!(
                !services
                    .begin_retry(&retry_binding, &retry_after.key, &observed)
                    .unwrap()
            );
            assert!(services.preparation().unwrap().is_none());
        }

        assert_eq!(runtime.ctx.store.database_identity().unwrap().1, 2);
        let events = runtime.ctx.store.events(50).unwrap();
        let rows = events.as_array().unwrap();
        let risk = rows
            .iter()
            .find(|row| {
                row["event"] == "participation_risk_admitted" && row["operation_id"] == retry.id
            })
            .expect("linked retry risk admission event");
        assert_eq!(risk["retry_of"], original.id);
        assert_eq!(risk["payload_reused"], true);
        assert_eq!(risk["stage"], "retry_policy");
        assert_eq!(risk["retry_decision"], "eligible_linked_retry");
        assert_eq!(risk["retry_reason"], "uncertain_answer_retry_policy");

        let orig_unknown = rows
            .iter()
            .find(|row| {
                row["event"] == "dispatch_outcome_unknown" && row["operation_id"] == original.id
            })
            .expect("original dispatch_outcome_unknown event");
        assert!(orig_unknown.get("retry_of").is_none());
        assert_eq!(orig_unknown["stage"], "dispatch");
        assert_eq!(orig_unknown["failure_class"], "http_5xx");
        assert_eq!(orig_unknown["body_failure"], "invalid_json");
        assert_eq!(orig_unknown["http_status"], 503);
    }
}

#[test]
fn healthy_and_sticky_mirror_origin_delivery_refreshes_on_heartbeat_without_per_request_writes() {
    use crate::net::origins::{OriginEndpointClass, OriginFailure, OriginPlan};
    use reqwest::Url;

    let mut config = Config::default();
    config.network.base_url = "http://127.0.0.1:18080".into();
    config.capabilities.answer.timeouts.read_http_seconds = 1;
    let (_temp, mut runtime, _stop) = fixture_with(config);

    let plan = OriginPlan::validated(
        Url::parse("http://127.0.0.1:18080").unwrap(),
        vec![Url::parse("http://127.0.0.1:18081").unwrap()],
        None,
        5,
        15,
        60,
        true,
    )
    .unwrap();
    let protocol =
        Protocol::reload_with_plan(&runtime.ctx.config, &runtime.ctx.protocol, plan, false)
            .unwrap();
    runtime.ctx.origin_policy_revision = protocol.origin_plan().effective_revision().to_owned();
    runtime.ctx.protocol = Arc::new(protocol);

    runtime.refresh_runtime_state(false).unwrap();
    let initial = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(initial["origin_delivery"]["enabled"], true);
    assert!(
        initial["origin_delivery"]["origins"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "initial origin_delivery should have no endpoint activity yet: {}",
        initial["origin_delivery"]
    );

    let t0 = Instant::now();
    for (offset, wall) in [(0u64, 1000i64), (5, 1005)] {
        let mut attempt = runtime
            .ctx
            .protocol
            .origin_router()
            .begin_at(t0 + Duration::from_secs(offset), true);
        assert_eq!(attempt.take_next_origin(), Some(0));
        runtime.ctx.protocol.origin_router().record_success_at(
            t0 + Duration::from_secs(offset),
            wall,
            &mut attempt,
            0,
            false,
            None,
        );
    }
    runtime.refresh_runtime_state(false).unwrap();
    let before_heartbeat = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert!(
        before_heartbeat["origin_delivery"]["origins"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "healthy primary traffic must not rewrite runtime_policy before heartbeat is due"
    );

    if let Some((_, last_written)) = &mut runtime.ctx.last_runtime_state {
        *last_written = last_written
            .checked_sub(Duration::from_secs(5))
            .expect("backdate heartbeat");
    }
    runtime.refresh_runtime_state(false).unwrap();
    let after_primary_hb = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(
        after_primary_hb["origin_delivery"]["origins"][0]["usable_completions"],
        2
    );
    assert_eq!(
        after_primary_hb["origin_delivery"]["origins"][0]["last_success_at"],
        1005
    );

    let mut failover = runtime
        .ctx
        .protocol
        .origin_router()
        .begin_at(t0 + Duration::from_secs(10), true);
    assert_eq!(failover.take_next_origin(), Some(0));
    runtime
        .ctx
        .protocol
        .origin_router()
        .record_origin_failure_at(
            1010,
            0,
            OriginFailure::EdgeUnavailable,
            OriginEndpointClass::Read,
        );
    assert_eq!(failover.take_next_origin(), Some(1));
    runtime.ctx.protocol.origin_router().record_success_at(
        t0 + Duration::from_secs(10),
        1010,
        &mut failover,
        1,
        true,
        Some(OriginFailure::EdgeUnavailable),
    );
    runtime.refresh_runtime_state(false).unwrap();
    let after_failover = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(after_failover["origin_delivery"]["preferred_index"], 1);
    assert_eq!(
        after_failover["origin_delivery"]["origins"][1]["usable_completions"],
        1
    );

    let mut sticky = runtime
        .ctx
        .protocol
        .origin_router()
        .begin_at(t0 + Duration::from_secs(20), true);
    assert_eq!(sticky.take_next_origin(), Some(1));
    runtime.ctx.protocol.origin_router().record_success_at(
        t0 + Duration::from_secs(20),
        1020,
        &mut sticky,
        1,
        false,
        None,
    );
    runtime.refresh_runtime_state(false).unwrap();
    let before_sticky_hb = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(
        before_sticky_hb["origin_delivery"]["origins"][1]["usable_completions"], 1,
        "sticky-mirror traffic must not trigger immediate per-request SQLite rewrites"
    );

    if let Some((_, last_written)) = &mut runtime.ctx.last_runtime_state {
        *last_written = last_written
            .checked_sub(Duration::from_secs(5))
            .expect("backdate heartbeat");
    }
    runtime.refresh_runtime_state(false).unwrap();
    let after_sticky_hb = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(
        after_sticky_hb["origin_delivery"]["origins"][1]["usable_completions"],
        2
    );
    assert_eq!(
        after_sticky_hb["origin_delivery"]["origins"][1]["last_success_at"],
        1020
    );
}

#[tokio::test]
async fn wave2_foreground_first_wait_transitions_and_typed_supersession_end_to_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    identity(&mut runtime, &listener).await;

    let _hist = seed_bound(&mut runtime, LaneId::Answer, "7:old-fp", "hist-job-wave2");
    let control = runtime.ctx.store.control().unwrap();
    let input = Input {
        solver: request(LaneId::Answer),
        challenge_fingerprint: Some("fixture".into()),
    };
    let prepared = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "8:fixture",
            "prepared",
            &serde_json::to_value(&input).unwrap(),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE operations SET payload=?1 WHERE id=?2",
            rusqlite::params![
                json!({"answer": "amber harbor compass guides"}).to_string(),
                prepared.id
            ],
        )
        .unwrap();
    }

    runtime.plan().unwrap();
    let disc_seq = runtime
        .lanes
        .answer
        .read_sequence()
        .expect("foreground preflight discovery read");
    let job_seq = runtime.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
        .first_sequence()
        .expect("background reconciliation read");
    assert!(
        disc_seq < job_seq,
        "foreground preflight discovery (seq={disc_seq}) must launch ahead of historical reconciliation (seq={job_seq})"
    );
    let mut seen_paths = Vec::new();
    for _ in 0..2 {
        let (stream, path) = accept(&listener).await;
        seen_paths.push(path);
        reply(stream, 503, None, json!({"error": "service_unavailable"})).await;
    }
    assert!(
        seen_paths.iter().any(|p| p.contains("challenge"))
            && seen_paths.iter().any(|p| p.contains("hist-job-wave2")),
        "expected both foreground discovery and background reconciliation reads: {seen_paths:?}"
    );
    collect_until(&mut runtime, |rt| {
        rt.ctx
            .store
            .read_backoff(&ReadKey::Discovery {
                lane: LaneId::Answer,
                source: crate::store::DiscoverySource::Challenge,
            })
            .unwrap()
            .failures
            >= 1
            && rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
                .reads
                .is_empty()
    })
    .await;

    let work_rev_before = runtime.ctx.store.work_revision().unwrap();
    runtime.plan().unwrap();
    runtime.plan().unwrap();
    let backoff_event_count: i64 = {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.query_row(
            "SELECT COUNT(*) FROM events WHERE operation_id=?1 AND code='prepared_awaiting_preflight_backoff'",
            [prepared.id],
            |r| r.get(0),
        )
        .unwrap()
    };
    let work_rev_after = runtime.ctx.store.work_revision().unwrap();
    assert_eq!(
        backoff_event_count, 1,
        "wait transition must deduplicate across ticks"
    );
    assert_eq!(
        work_rev_before, work_rev_after,
        "wait transition must never bump work_revision"
    );

    {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE read_state SET local_next_at=0, server_not_before=0, retained_conservative_floor=0 WHERE owner='answer' AND purpose='discovery'",
            [],
        )
        .unwrap();
    }
    runtime.ctx.fresh_pace = [None; crate::capability::LaneId::COUNT];
    runtime.plan().unwrap();
    let (stream, path) = accept(&listener).await;
    assert!(
        path.contains("challenge"),
        "expected challenge preflight: {path}"
    );
    reply(
        stream,
        200,
        None,
        json!({
            "epoch": 9,
            "words": ["amber", "harbor", "compass"],
            "min_chars": 10,
            "max_chars": 200,
            "answered": false,
            "history": [],
            "author_history": []
        }),
    )
    .await;
    collect_until(&mut runtime, |rt| {
        rt.ctx.store.operation(prepared.id).unwrap().unwrap().state == "discarded"
    })
    .await;
    let events = runtime.ctx.store.events(50).unwrap();
    let retired = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["operation_id"] == prepared.id && e["event"] == "request_no_longer_current")
        .expect("retired event for prepared answer");
    assert_eq!(retired["supersession_reason"], "epoch_changed");
}

#[tokio::test]
async fn wave2_r1_w2_01_03_07_09_cross_lane_retirement_pending_supersession_restriction_and_paced_judge()
 {
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.participation.mode =
            crate::config::ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .answer
            .participation
            .max_unresolved_operations = crate::config::CountLimit::Unbounded;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Active;
        config.capabilities.mine.participation.mode =
            crate::config::ParticipationMode::ParticipationFirst;
        config
            .capabilities
            .mine
            .participation
            .max_unresolved_operations = crate::config::CountLimit::Unbounded;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        identity(&mut runtime, &listener).await;
        let at = now();
        let ans_rev = runtime.ctx.config.lane_revision(LaneId::Answer).unwrap();
        let mine_rev = runtime.ctx.config.lane_revision(LaneId::Mine).unwrap();
        let auth_epoch = runtime.ctx.authority_epoch;
        let acct_gen = runtime.ctx.store.control().unwrap().generation;
        let ans_ctrl = runtime
            .ctx
            .store
            .lane_control(LaneId::Answer)
            .unwrap()
            .control_revision;
        let mine_ctrl = runtime
            .ctx
            .store
            .lane_control(LaneId::Mine)
            .unwrap()
            .control_revision;
        let ans_hist = seed_bound(&mut runtime, LaneId::Answer, "5:ans-miss", "job-ans-miss");
        let mine_ret = seed_bound(&mut runtime, LaneId::Mine, "5:mine-ret", "job-mine-ret");
        {
            let db = rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3"))
                .unwrap();
            db.execute(
                "INSERT OR REPLACE INTO schedule(kind,next_at) VALUES ('answer',?1)",
                [at + 600],
            )
            .unwrap();
            db.execute(
                "INSERT OR REPLACE INTO runtime_policy(singleton,policy) VALUES (1,?1)",
                [json!({"lane_revisions": {"answer": ans_rev, "mine": mine_rev}}).to_string()],
            )
            .unwrap();
            db.execute(
                "UPDATE runtime_state SET lane_participation=?1 WHERE singleton=1",
                [json!({
                    "challenge_provenance": {
                        "answer": {
                            "stamp": {
                                "account_generation": acct_gen,
                                "lane_control_revision": ans_ctrl,
                                "authority_epoch": auth_epoch,
                                "lane_config_revision": ans_rev
                            },
                            "request_sequence": 1
                        },
                        "mine": {
                            "stamp": {
                                "account_generation": acct_gen,
                                "lane_control_revision": mine_ctrl,
                                "authority_epoch": auth_epoch,
                                "lane_config_revision": mine_rev
                            },
                            "request_sequence": 1
                        }
                    }
                })
                .to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('answer',?1,?2,1,?3,?3,20,?3,1,'fp20','{}'),
                        ('mine',?1,?2,1,?3,?3,20,?3,0,'fp20','{}')",
                rusqlite::params![auth_epoch, acct_gen, at - 5],
            )
            .unwrap();
            let prov_ans = json!({
                "reconciliation": {
                    "binding_revision": 1,
                    "bound_since": at - 2 * 86_400,
                    "first_observed_at": at - 2 * 86_400,
                    "consecutive_404": 2,
                    "last_result_at": at - 30,
                    "last_status": 404,
                    "observer_authority_epoch": auth_epoch,
                    "active_request_sequence": null
                }
            });
            let prov_mine = json!({
                "reconciliation": {
                    "binding_revision": 1,
                    "bound_since": at - 15 * 86_400,
                    "first_observed_at": at - 15 * 86_400,
                    "consecutive_404": 2,
                    "last_result_at": at - 30,
                    "last_status": 404,
                    "observer_authority_epoch": auth_epoch,
                    "active_request_sequence": null
                }
            });
            db.execute(
                "INSERT OR REPLACE INTO operation_evidence(operation_id,policy) VALUES (?1,?2),(?3,?4)",
                rusqlite::params![ans_hist.id, prov_ans.to_string(), mine_ret.id, prov_mine.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT OR REPLACE INTO read_state(owner,purpose,resource,operation_id,binding_revision,retired,failures,in_flight,started_at,finished_at,status,local_next_at,server_not_before,retained_conservative_floor)
                 VALUES ('answer','job',?1,?2,1,0,4,0,?5,?5,404,0,0,0),
                        ('mine','job',?3,?4,1,0,200,0,?5,?5,404,0,0,0)",
                rusqlite::params![
                    format!("{}:1", ans_hist.id),
                    ans_hist.id,
                    format!("{}:1", mine_ret.id),
                    mine_ret.id,
                    at - 30
                ],
            )
            .unwrap();
        }
        runtime.plan().unwrap();
        let (_disc_stream, disc_path) = accept(&listener).await;
        assert!(
            disc_path.contains("challenge"),
            "Mine foreground discovery must have launched: {disc_path}"
        );
        assert!(
            runtime.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Mine)]
                .reads
                .is_empty(),
            "Mine 14d retired missing job MUST NOT be polled after Mine foreground discovery write"
        );
        assert!(
            runtime.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
                .reads
                .is_empty(),
            "Answer 2-day delayed missing job must remain paced"
        );
    }

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity(&mut runtime, &listener).await;
        let control = runtime.ctx.store.control().unwrap();
        let op = runtime
            .ctx
            .store
            .seed_operation_for_test(
                LaneId::Answer,
                "8:w207",
                "prepared",
                &json!({"solver": request(LaneId::Answer)}),
                control,
                &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
            )
            .unwrap();
        let binding = runtime.ctx.store.operation_binding(&op).unwrap();
        let observed = observation(&runtime, LaneId::Answer);
        runtime.lanes.answer.ready = Some(
            runtime
                .ctx
                .answer_ready(
                    crate::protocol::AnswerIntent::new(&json!({"answer": "amber harbor compass"}))
                        .unwrap(),
                    binding,
                    observed,
                )
                .unwrap(),
        );
        {
            let db = rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3"))
                .unwrap();
            let authority = format!(
                "{}\n{}",
                runtime.ctx.config.network.chain, runtime.ctx.config.network.address
            );
            let origin = reqwest::Url::parse(&runtime.ctx.config.network.base_url)
                .unwrap()
                .origin()
                .ascii_serialization();
            let ts = now();
            db.execute(
                "INSERT INTO request_restrictions(authority,origin,scope,target,basis,not_before,observed_at,request_id,source,read_class,effect_class)
                 VALUES(?1,?2,'answer_judge_effects','*','server_retry_after',?3,?4,'r-w207','answer',0,1)",
                rusqlite::params![authority, origin, ts + 120, ts],
            )
            .unwrap();
        }
        runtime.arbitrate().unwrap();
        assert!(runtime.effect.is_none(), "restriction must block dispatch");
        let events = runtime.ctx.store.events(20).unwrap();
        assert!(
            events
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["operation_id"] == op.id
                    && e["event"] == "prepared_awaiting_effect_restriction"),
            "active effect restriction must not be shadowed by admission: {events}"
        );
    }

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Off;
        config.capabilities.judge.mode = Mode::Active;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        identity(&mut runtime, &listener).await;
        let control = runtime.ctx.store.control().unwrap();
        let op = runtime
            .ctx
            .store
            .seed_operation_for_test(
                LaneId::Judge,
                "w209-assign",
                "prepared",
                &json!({"solver": request(LaneId::Judge)}),
                control,
                &runtime.ctx.config.lane_revision(LaneId::Judge).unwrap(),
            )
            .unwrap();
        runtime.ctx.pace_fresh(
            LaneId::Judge,
            op.id,
            crate::runtime::host::FreshTarget::Prepared,
        );
        {
            let db = rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3"))
                .unwrap();
            db.execute(
                "INSERT OR REPLACE INTO read_state(owner,purpose,resource,retired,failures,in_flight,local_next_at,server_not_before,retained_conservative_floor)
                 VALUES ('judge','discovery','assignments',0,2,0,?1,0,0)",
                [now() + 120],
            )
            .unwrap();
        }
        runtime.plan().unwrap();
        let events = runtime.ctx.store.events(20).unwrap();
        assert!(
            events
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["operation_id"] == op.id
                    && e["event"] == "prepared_awaiting_preflight_backoff"),
            "paced Judge preflight under discovery backoff must record preflight_backoff: {events}"
        );
    }

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bin_dir = tempfile::tempdir().unwrap();
        let script = bin_dir.path().join("fake-omp");
        std::fs::write(
            &script,
            "#!/bin/sh\n[ \"$1\" = \"auth-gateway\" ] && [ \"$2\" = \"stdio\" ] || exit 2\necho '{\"ready\":true}'\nIFS= read -r _req || exit 1\necho '{\"id\":\"preflight\",\"status\":200,\"body\":{\"models\":[{\"provider\":\"fixture\",\"id\":\"model\",\"kind\":\"chat\",\"reasoning\":true,\"thinking\":{\"efforts\":[\"high\"]},\"maxTokens\":4096}]}}'\nexec sleep 60\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(bin_dir.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.model.harness = crate::config::Harness::Omp;
        config.capabilities.answer.model.executable = script.clone();
        config.capabilities.answer.model.model = "fixture/model".into();
        config.capabilities.answer.model.omp = Some(crate::config::OmpConfig {
            provider_discovery_cwd: Some("/".into()),
            ..Default::default()
        });
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity(&mut runtime, &listener).await;
        let observed = observation(&runtime, LaneId::Answer);
        let task = crate::solver::contract::AnswerTask::new(task_request(&runtime, LaneId::Answer))
            .unwrap();
        assert!(
            runtime
                .ctx
                .begin_answer_model(
                    runtime.lanes.answer.model_mut(),
                    task,
                    "fp8".into(),
                    "8:fp8",
                    None,
                    &observed,
                )
                .unwrap()
        );
        collect_until(&mut runtime, |rt| {
            rt.lanes.answer.model().pending_work().is_some()
        })
        .await;
        let op_id = runtime
            .lanes
            .answer
            .model()
            .pending_work()
            .expect("pending work after preflight")
            .key
            .operation
            .operation_id;
        runtime.plan().unwrap();
        let (stream, path) = accept(&listener).await;
        assert!(
            path.contains("challenge"),
            "expected challenge preflight: {path}"
        );
        reply(
            stream,
            200,
            None,
            json!({
                "epoch": 9,
                "words": ["amber", "harbor", "compass"],
                "min_chars": 10,
                "max_chars": 200,
                "answered": false,
                "history": [],
                "author_history": []
            }),
        )
        .await;
        collect_until(&mut runtime, |rt| {
            rt.ctx.store.operation(op_id).unwrap().unwrap().state == "discarded"
        })
        .await;
        let events = runtime.ctx.store.events(20).unwrap();
        let retired = events
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["operation_id"] == op_id && e["event"] == "request_no_longer_current")
            .expect("pending retired event");
        assert_eq!(retired["supersession_reason"], "epoch_changed");
    }
}

#[tokio::test]
async fn queued_submission_survives_sqlite_contention_during_restriction_and_outcome_settlement() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.schedule.retry_seconds = 1;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let fence = Arc::clone(runtime.ctx.protocol.origin_router().fence());

    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine-busy-settle",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    runtime.arbitrate().unwrap();
    assert!(runtime.effect.is_some());

    let (stream, path) = accept(&listener).await;
    assert!(path.contains("/api/hosted/mine"));
    reply(
        stream,
        202,
        Some(15),
        json!({"job_id":"submitted-mine-busy"}),
    )
    .await;

    // Wait until the HTTP response is received and ready on the oneshot channel before
    // holding a real second SQLite writer lock so restriction settlement hits SQLITE_BUSY.
    let db_path = runtime.ctx.config.state_dir.join("state.sqlite3");
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    runtime
        .ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));

    // Poll collect_effect until the response is captured into pending settlement while locked.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !runtime.has_pending_settlement() {
            runtime.collect_effect().unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect should enter pending settlement under SQLite contention");
    assert!(runtime.effect.is_some());
    assert_eq!(
        runtime.ctx.store.operation(op.id).unwrap().unwrap().state,
        "dispatching",
        "transient SQLite contention must never overwrite a received 202 into unknown"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "bookkeeping retry must never resubmit over the network"
    );

    // Release SQLite writer lock and retry settlement.
    blocker.execute_batch("ROLLBACK;").unwrap();
    runtime
        .ctx
        .store
        .db_for_test_busy_timeout(Duration::from_secs(5));
    runtime.collect_effect().unwrap();
    assert!(runtime.effect.is_none());
    assert!(!runtime.has_pending_settlement());

    let queued = runtime.ctx.store.operation(op.id).unwrap().unwrap();
    assert_eq!(queued.state, "queued");
    assert_eq!(queued.job_id.as_deref(), Some("submitted-mine-busy"));
    let floor = runtime
        .ctx
        .store
        .request_not_before(
            &runtime.ctx.config,
            Endpoint::Job,
            Some("submitted-mine-busy"),
        )
        .unwrap();
    assert!(floor > now(), "resource-local retry floor must survive");
    assert!(
        fence.secondary_attempt_allowed(fence.capture_token()),
        "recoverable restriction contention must not permanently poison fresh fence tokens"
    );

    // Verify restart recovery reads the exact committed job binding from durable SQLite.
    let reopened = Store::read_only(&runtime.ctx.config).unwrap().unwrap();
    let recovered = reopened.operation(op.id).unwrap().unwrap();
    assert_eq!(recovered.state, "queued");
    assert_eq!(recovered.job_id.as_deref(), Some("submitted-mine-busy"));
}

#[tokio::test]
async fn shutdown_retries_pending_effect_settlement_without_overwriting_into_unknown() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    config.runtime.shutdown_seconds = 3;
    let (_temp, mut runtime, stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;

    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine-shutdown-busy",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    runtime.arbitrate().unwrap();

    let (stream, _) = accept(&listener).await;
    reply(
        stream,
        202,
        Some(12),
        json!({"job_id":"submitted-mine-shutdown"}),
    )
    .await;

    let db_path = runtime.ctx.config.state_dir.join("state.sqlite3");
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    runtime
        .ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));

    tokio::time::timeout(Duration::from_secs(2), async {
        while !runtime.has_pending_settlement() {
            runtime.collect_effect().unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect should enter pending settlement");

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(75));
        blocker.execute_batch("ROLLBACK;").unwrap();
    });
    stop.send(true).unwrap();
    runtime
        .shutdown()
        .await
        .expect("shutdown must commit retained effect once SQLite lock clears");
    releaser.join().unwrap();

    let reopened = Store::read_only(&runtime.ctx.config).unwrap().unwrap();
    let queued = reopened.operation(op.id).unwrap().unwrap();
    assert_eq!(queued.state, "queued");
    assert_eq!(queued.job_id.as_deref(), Some("submitted-mine-shutdown"));
    assert!(
        reopened
            .request_not_before(
                &runtime.ctx.config,
                Endpoint::Job,
                Some("submitted-mine-shutdown"),
            )
            .unwrap()
            > now()
    );
}

#[tokio::test]
async fn oneshot_error_delivery_acknowledges_fence_before_task_exit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;
    let fence = Arc::clone(runtime.ctx.protocol.origin_router().fence());

    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine-fence-barrier",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    runtime.arbitrate().unwrap();
    let (mut stream, _) = accept(&listener).await;

    // Send real HTTP 429 Retry-After headers with an incomplete body over the wire so the
    // real transport records RestrictionEvidence into `header_restrictions` and arms the fence.
    use tokio::io::AsyncWriteExt;
    let before = now();
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let slot = runtime.effect.as_ref().unwrap().header_restrictions.clone();
    tokio::time::timeout(Duration::from_secs(5), slot.wait_recorded())
        .await
        .expect("real 429 header restriction recorded");
    drop(stream);

    // Replace the in-flight task with a deterministic producer that delivers Err on the oneshot
    // and then waits behind a barrier so `effect.task.is_finished()` stays false during collect.
    let mut effect = runtime.effect.take().unwrap();
    effect.task.abort();
    let barrier = Arc::new(tokio::sync::Notify::new());
    let wait_barrier = Arc::clone(&barrier);
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = tx.send(Err(anyhow::Error::new(
            crate::protocol::ReadFailure::Request,
        )));
        wait_barrier.notified().await;
    });
    effect.task = task;
    effect.completion = rx;
    runtime.effect = Some(effect);

    tokio::time::timeout(Duration::from_secs(2), async {
        while runtime.effect.is_some() {
            runtime.collect_effect().unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("collect_effect must settle once oneshot delivers");

    // Task was still paused behind the barrier (is_finished() == false), yet oneshot delivery
    // proved the producer finished recording restrictions, so the fence must be acknowledged.
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Mine, None)
            .unwrap()
            >= before + 25
    );
    assert!(
        fence.secondary_attempt_allowed(fence.capture_token()),
        "oneshot delivery must acknowledge fence without racing task.is_finished()"
    );
    barrier.notify_one();
}

#[tokio::test]
async fn shutdown_pending_settlement_respects_production_busy_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Active;
    config.runtime.shutdown_seconds = 1;
    let (_temp, mut runtime, stop) = fixture_with(config);
    no_discovery(&runtime);
    identity(&mut runtime, &listener).await;

    let control = runtime.ctx.store.control().unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine-shutdown-budget",
            "prepared",
            &json!({"solver":request(LaneId::Mine)}),
            control,
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op.clone());
    runtime.arbitrate().unwrap();

    let (stream, _) = accept(&listener).await;
    reply(
        stream,
        202,
        Some(12),
        json!({"job_id":"submitted-mine-budget"}),
    )
    .await;

    let db_path = runtime.ctx.config.state_dir.join("state.sqlite3");
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    runtime
        .ctx
        .store
        .db_for_test_busy_timeout(Duration::from_millis(25));

    tokio::time::timeout(Duration::from_secs(2), async {
        while !runtime.has_pending_settlement() {
            runtime.collect_effect().unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect should enter pending settlement");

    // Restore production 5-second SQLite busy timeout and hold lock past 1s shutdown budget.
    runtime.ctx.store.set_busy_timeout(Duration::from_secs(5));
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2200));
        blocker.execute_batch("ROLLBACK;").unwrap();
    });
    stop.send(true).unwrap();
    let started = Instant::now();
    let err = runtime
        .shutdown()
        .await
        .expect_err("held lock past 1s budget must defer cleanly at deadline");
    let elapsed = started.elapsed();
    releaser.join().unwrap();

    assert!(
        err.to_string().contains("deferred until shutdown deadline"),
        "{err}"
    );
    assert!(
        elapsed < Duration::from_millis(1800),
        "shutdown must honor 1s budget instead of blocking for 5s busy_timeout (elapsed={elapsed:?})"
    );
    let reopened = Store::read_only(&runtime.ctx.config).unwrap().unwrap();
    assert_eq!(
        reopened.operation(op.id).unwrap().unwrap().state,
        "dispatching",
        "deferred shutdown must preserve fail-closed dispatching state"
    );
}
