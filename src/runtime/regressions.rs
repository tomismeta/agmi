use super::*;

#[tokio::test]
async fn missing_and_slow_jobs_never_own_healthy_same_lane_or_other_lane_slots() {
    for slow in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.schedule.retry_seconds = 20;
        config.capabilities.judge.schedule.backoff_max_seconds = 60;
        config.capabilities.answer.schedule.retry_seconds = 2;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        let bad = seed_bound(&mut runtime, LaneId::Judge, "bad", "missing-a");
        let good = seed_bound(&mut runtime, LaneId::Judge, "good", "healthy-b");
        let answer = seed_bound(&mut runtime, LaneId::Answer, "answer", "healthy-c");
        let release = Arc::new(Notify::new());
        let released = Arc::clone(&release);
        let server = tokio::spawn(async move {
            let mut replies = Vec::new();
            for _ in 0..3 {
                let (stream, line) = accept(&listener).await;
                let released = Arc::clone(&released);
                replies.push(tokio::spawn(async move {
                    if line.contains("missing-a") {
                        if slow {
                            released.notified().await;
                        }
                        reply(stream, 404, None, json!({"error":"not_found"})).await;
                    } else if line.contains("healthy-b") {
                        reply(
                            stream,
                            200,
                            None,
                            json!({"state":"done","ok":true,"id":"b".repeat(64)}),
                        )
                        .await;
                    } else {
                        assert!(line.contains("healthy-c"));
                        reply(
                            stream,
                            200,
                            None,
                            json!({"state":"done","ok":true,"challenge_txid":"c".repeat(64)}),
                        )
                        .await;
                    }
                }));
            }
            for task in replies {
                task.await.unwrap();
            }
        });
        runtime.plan().unwrap();
        collect_until(&mut runtime, |runtime| {
            runtime.ctx.store.operation(good.id).unwrap().unwrap().state == "included_pending"
                && runtime
                    .ctx
                    .store
                    .operation(answer.id)
                    .unwrap()
                    .unwrap()
                    .state
                    == "included_pending"
        })
        .await;
        let bad_key = Store::operation_read_key(&bad).unwrap();
        if slow {
            assert_eq!(
                runtime.ctx.store.read_backoff(&bad_key).unwrap().failures,
                0
            );
            assert_eq!(
                runtime
                    .ctx
                    .store
                    .operation(bad.id)
                    .unwrap()
                    .unwrap()
                    .job_id
                    .as_deref(),
                Some("missing-a")
            );
            release.notify_one();
        }
        server.await.unwrap();
        collect_until(&mut runtime, |runtime| {
            runtime.ctx.store.read_backoff(&bad_key).unwrap().failures == 1
        })
        .await;
        let retained = runtime.ctx.store.operation(bad.id).unwrap().unwrap();
        assert_eq!(retained.state, "unknown");
        assert_eq!(retained.job_id.as_deref(), Some("missing-a"));
        assert_eq!(
            runtime
                .ctx
                .store
                .read_backoff(&Store::operation_read_key(&good).unwrap())
                .unwrap()
                .failures,
            0
        );
        assert_eq!(
            runtime
                .ctx
                .store
                .read_backoff(&Store::operation_read_key(&answer).unwrap())
                .unwrap()
                .failures,
            0
        );
        runtime.evaluate_read(&bad_key, false).unwrap();
        assert_eq!(
            runtime.ctx.store.read_backoff(&bad_key).unwrap().failures,
            2
        );
        assert_eq!(
            runtime
                .ctx
                .store
                .read_backoff(&HostContext::discovery_key(LaneId::Answer))
                .unwrap()
                .failures,
            0
        );
    }
}

#[tokio::test]
async fn stale_job_minima_ingest_before_binding_cas_and_split_queued_headers_stay_local() {
    for shared in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let mut original = seed_bound(&mut runtime, LaneId::Judge, "bound", "old-job");
        let old_key = Store::operation_read_key(&original).unwrap();
        let mut flight = runtime
            .launch_read(
                LaneId::Judge,
                old_key.clone(),
                Endpoint::Job,
                Some("old-job"),
                None,
            )
            .unwrap()
            .unwrap();
        let (mut stream, _) = accept(&listener).await;
        let body = if shared {
            json!({"error":"rate_limited"})
        } else {
            json!({"state":"queued"})
        }
        .to_string();
        stream.write_all(format!("HTTP/1.1 {} Fixture\r\nRetry-After: 30\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            if shared { 429 } else { 202 }, body.len()).as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(flight.take().is_none(), "headers are not a completion");
        assert_eq!(
            runtime
                .ctx
                .store
                .request_not_before(&runtime.ctx.config, Endpoint::Answer, None)
                .unwrap()
                > now(),
            shared,
            "unambiguous 429 must be durable pre-body while 202 queued header stays unmerged"
        );
        original.txid = Some("d".repeat(64));
        original.state = "included_pending".into();
        runtime
            .ctx
            .store
            .seed_transition_for_test(&original, "fixture_advanced_binding")
            .unwrap();
        let advanced = runtime.ctx.store.operation(original.id).unwrap().unwrap();
        let current_key = Store::operation_read_key(&advanced).unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        let result = read_result(&mut runtime, &mut flight).await;
        assert!(
            runtime.finish_read(&flight, result).unwrap().is_none(),
            "a stale binding may retain restrictions but not reach state bookkeeping"
        );
        let current = runtime.ctx.store.operation(original.id).unwrap().unwrap();
        assert_eq!(current.state, "included_pending");
        assert_eq!(current.binding_revision, advanced.binding_revision);
        assert_eq!(
            runtime
                .ctx
                .store
                .read_backoff(&current_key)
                .unwrap()
                .failures,
            0
        );
        let effect_floor = runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Answer, None)
            .unwrap();
        assert_eq!(effect_floor > now(), shared);
        assert!(
            runtime
                .ctx
                .store
                .request_not_before(&runtime.ctx.config, Endpoint::Job, Some("old-job"))
                .unwrap()
                > now()
        );
        if !shared {
            assert!(
                runtime
                    .ctx
                    .store
                    .request_not_before(&runtime.ctx.config, Endpoint::Job, Some("new-job"))
                    .unwrap()
                    <= now()
            );
        }
    }
}

#[tokio::test]
async fn body_failure_retains_header_limit_and_bare_429_uses_shared_fixed_cooldown() {
    for interrupted in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let op = seed_bound(&mut runtime, LaneId::Judge, "bounded", "bound-job");
        let key = Store::operation_read_key(&op).unwrap();
        let mut flight = runtime
            .launch_read(LaneId::Judge, key, Endpoint::Job, Some("bound-job"), None)
            .unwrap()
            .unwrap();
        let (mut stream, _) = accept(&listener).await;
        if interrupted {
            stream.write_all(b"HTTP/1.1 202 Fixture\r\nRetry-After: 40\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{").await.unwrap();
            drop(stream);
        } else {
            reply(stream, 429, None, json!({"error":"rate_limited"})).await;
        }
        let result = read_result(&mut runtime, &mut flight).await;
        runtime.finish_read(&flight, result).unwrap();
        let floor = runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Answer, None)
            .unwrap();
        assert!(floor >= now() + if interrupted { 39 } else { 29 });
    }
}

#[tokio::test]
async fn public_hydration_header_commits_before_body_and_survives_cancel_or_interruption() {
    for (status, cancel) in [(429, true), (503, false)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.judge.mode = Mode::ReadOnly;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let config = runtime.ctx.config.clone();
        let id = "a".repeat(64);
        let other = "b".repeat(64);
        let before = now();
        let mut flight = runtime.begin_hydration(&id, true).unwrap().unwrap();
        let (mut stream, path) = accept(&listener).await;
        assert!(path.contains(&id));
        stream
            .write_all(
                format!(
                    "HTTP/1.1 {status} Limited\r\nRetry-After: 600\r\nContent-Length: 90\r\n\r\n{{"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), flight.wait_header_restrictions())
            .await
            .unwrap();
        assert!(flight.take().is_none());
        let floor = |store: &Store, endpoint, resource: Option<&str>| {
            store
                .request_not_before(&config, endpoint, resource)
                .unwrap()
        };
        let committed = Store::read_only(&config).unwrap().unwrap();
        let deadline = floor(&committed, Endpoint::ExplorerTx, Some(&id));
        assert!(deadline >= before + 600);
        drop(committed);
        if cancel {
            flight
                .abort(tokio::time::Instant::now() + Duration::from_secs(2))
                .await;
            runtime.cancel_read_flight(&flight).unwrap();
        } else {
            drop(stream);
            let result = read_result(&mut runtime, &mut flight).await;
            let response = runtime.finish_read(&flight, result).unwrap().unwrap();
            assert!(response.read_failure.is_some());
        }
        assert!(!runtime.can_stage_hydration(&id, true, 0).unwrap());
        assert!(runtime.begin_hydration(&id, false).unwrap().is_none());
        assert!(runtime.can_stage_hydration(&other, true, 0).unwrap());
        drop(runtime);
        let reopened = Store::read_only(&config).unwrap().unwrap();
        assert_eq!(floor(&reopened, Endpoint::ExplorerTx, Some(&id)), deadline);
        assert_eq!(floor(&reopened, Endpoint::ExplorerTx, Some(&other)), 0);
        assert_eq!(floor(&reopened, Endpoint::Receipt, Some(&id)), 0);
        for endpoint in [Endpoint::Assignments, Endpoint::Grade, Endpoint::Challenge] {
            assert_eq!(floor(&reopened, endpoint, None), 0);
        }
    }
}

#[tokio::test]
async fn public_hydration_uses_canonical_resource_even_when_mirror_extends_header_minimum() {
    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", primary.local_addr().unwrap());
    let alternate = format!("http://{}", mirror.local_addr().unwrap());
    config.network.trusted_origins = vec![config.network.base_url.clone(), alternate.clone()];
    config.capabilities.judge.mode = Mode::ReadOnly;
    let plan = crate::net::origins::OriginPlan::validated(
        config.network.base_url.parse().unwrap(),
        vec![alternate.parse().unwrap()],
        None,
        5,
        15,
        300,
        true,
    )
    .unwrap();
    let (_temp, mut runtime, _stop) = fixture_with(config);
    runtime.ctx.protocol = Arc::new(
        Protocol::with_credential_and_plan(&runtime.ctx.config, b"pk_test_fixture", plan).unwrap(),
    );
    let id = "a".repeat(64);
    let other = "b".repeat(64);
    let mut flight = runtime.begin_hydration(&id, false).unwrap().unwrap();
    let (mut first, _) = accept(&primary).await;
    first
        .write_all(b"HTTP/1.1 502 Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (second, path) = tokio::time::timeout(Duration::from_secs(5), accept(&mirror))
        .await
        .unwrap();
    assert!(path.contains(&id));
    reply(
        second,
        503,
        Some(60),
        json!({"id":other,"retry_after_seconds":900}),
    )
    .await;
    let hosted = read_result(&mut runtime, &mut flight).await.unwrap();
    let deadline = hosted.observed_at + 900;
    runtime.finish_read(&flight, Ok(hosted)).unwrap();
    let config = &runtime.ctx.config;
    let store = Store::read_only(config).unwrap().unwrap();
    assert_eq!(
        store
            .request_not_before(config, Endpoint::ExplorerTx, Some(&id))
            .unwrap(),
        deadline
    );
    assert_eq!(
        store
            .request_not_before(config, Endpoint::ExplorerTx, Some(&other))
            .unwrap(),
        0
    );
    let snap = runtime.request_activity_snapshot().unwrap();
    assert_eq!(snap.window_15m.totals().attempts, 2);
    assert_eq!(snap.window_15m.totals().restricted, 1);
}

#[tokio::test]
async fn restriction_breakdown_preserves_legacy_activity_and_compact_projection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.judge.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    for (digit, header, body, minimum) in [
        ("a", "", "{}", None),
        ("b", "Retry-After: bogus\r\n", "{}", None),
        (
            "c",
            "Retry-After: bogus\r\n",
            r#"{"retry_after_seconds":120}"#,
            Some(120),
        ),
        (
            "d",
            "Retry-After: 300\r\n",
            r#"{"retry_after_seconds":5}"#,
            Some(300),
        ),
        ("e", "", r#"{"retry_after_seconds":90}"#, Some(90)),
    ] {
        let id = digit.repeat(64);
        let mut flight = runtime.begin_hydration(&id, false).unwrap().unwrap();
        let (mut stream, _) = accept(&listener).await;
        stream.write_all(format!(
            "HTTP/1.1 429 Limited\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
        let hosted = read_result(&mut runtime, &mut flight).await.unwrap();
        let expected = minimum.map_or(0, |seconds| hosted.observed_at + seconds);
        runtime.finish_read(&flight, Ok(hosted)).unwrap();
        assert_eq!(
            runtime
                .ctx
                .store
                .request_not_before(&runtime.ctx.config, Endpoint::ExplorerTx, Some(&id))
                .unwrap(),
            expected
        );
    }
    runtime.refresh_runtime_state(true).unwrap();
    let config = &runtime.ctx.config;
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let raw: String = db
        .query_row("SELECT policy FROM runtime_policy", [], |row| row.get(0))
        .unwrap();
    let policy: Value = serde_json::from_str(&raw).unwrap();
    let legacy: crate::net::traffic::RequestActivitySnapshot =
        serde_json::from_value(policy["request_activity"].clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&legacy).unwrap(),
        policy["request_activity"]
    );
    assert_eq!(legacy.window_15m.totals().restricted, 5);
    let status = runtime.ctx.store.status(config).unwrap();
    assert!(
        status["effective_runtime"]["policy"]
            .get("restriction_counts")
            .is_none()
    );
    let split = &status["request_activity"]["restrictions"];
    let expected = json!({"server_minimum":3,"malformed_retry_after":1,"bare_429":1});
    assert_eq!(split["window_15m"], expected);
    assert_eq!(split["window_1h"], expected);
    let summary = crate::health::summary_report(&status);
    assert_eq!(&summary["request_activity"]["restrictions"], split);
    assert_eq!(summary["request_activity"]["window_15m"]["restricted"], 5);
    let mut compact = status.clone();
    crate::health::compact_diagnostics(&mut compact);
    assert_eq!(&compact["request_activity"]["restrictions"], split);
    for path in [
        "$.restriction_counts.sampled_at",
        "$.restriction_counts.window_1h.bare_429",
    ] {
        db.execute(
            "UPDATE runtime_policy SET policy=json_set(?1, ?2, 0)",
            rusqlite::params![raw, path],
        )
        .unwrap();
        let sanitized = runtime.ctx.store.status(config).unwrap();
        assert!(sanitized["request_activity"].get("restrictions").is_none());
        assert_eq!(
            sanitized["request_activity"]["window_1h"]["rows"][0]["restricted"],
            5
        );
    }
}

#[tokio::test]
async fn once_launches_only_entry_due_recoveries_and_never_waits_for_future_work() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let a = seed_bound(&mut runtime, LaneId::Judge, "one", "first");
    let b = seed_bound(&mut runtime, LaneId::Judge, "two", "second");
    let future = seed_bound(&mut runtime, LaneId::Answer, "future", "future");
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE operations SET next_at=?1 WHERE id=?2",
        rusqlite::params![now() + 3600, future.id],
    )
    .unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, line) = accept(&listener).await;
            assert!(!line.contains("future"));
            reply(stream, 202, None, json!({"state":"queued"})).await;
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
    assert_eq!(
        runtime.ctx.store.operation(a.id).unwrap().unwrap().state,
        "queued"
    );
    assert_eq!(
        runtime.ctx.store.operation(b.id).unwrap().unwrap().state,
        "queued"
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(future.id)
            .unwrap()
            .unwrap()
            .state,
        "unknown"
    );
}

#[tokio::test]
async fn once_keeps_entry_recoveries_when_newer_bound_work_arrives() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let first = seed_bound(&mut runtime, LaneId::Judge, "entry-first", "entry-first");
    let second = seed_bound(&mut runtime, LaneId::Judge, "entry-second", "entry-second");
    runtime.once = Some(OncePlan::capture(&mut runtime).unwrap());
    let later = seed_bound(&mut runtime, LaneId::Judge, "later", "later");
    runtime.plan().unwrap();
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    for op in [first, second, later.clone()] {
        let started: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM read_state WHERE operation_id=?1 AND in_flight=1)",
                [op.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(started, op.id != later.id);
    }
    assert_eq!(
        runtime
            .once
            .as_ref()
            .unwrap()
            .lane(LaneId::Judge)
            .reads
            .len(),
        2
    );
}

#[test]
fn lane_error_backoff_and_model_settings_are_independent() {
    let (_temp, mut runtime, _stop) = fixture();
    runtime
        .ctx
        .config
        .capabilities
        .answer
        .schedule
        .retry_seconds = 2;
    runtime
        .config
        .capabilities
        .answer
        .schedule
        .backoff_max_seconds = 3;
    runtime.ctx.config.capabilities.judge.schedule.retry_seconds = 20;
    runtime
        .config
        .capabilities
        .judge
        .schedule
        .backoff_max_seconds = 80;
    runtime
        .ctx
        .config
        .capabilities
        .answer
        .timeouts
        .model_seconds = 17;
    runtime.ctx.config.capabilities.judge.timeouts.model_seconds = 91;
    let answer = HostContext::discovery_key(LaneId::Answer);
    let judge = HostContext::discovery_key(LaneId::Judge);
    runtime.evaluate_read(&answer, false).unwrap();
    runtime.evaluate_read(&answer, false).unwrap();
    runtime.evaluate_read(&judge, false).unwrap();
    let a = runtime.ctx.store.read_backoff(&answer).unwrap();
    let j = runtime.ctx.store.read_backoff(&judge).unwrap();
    assert_eq!(a.failures, 2);
    assert_eq!(j.failures, 1);
    assert!(a.next_at < j.next_at);
    runtime.evaluate_read(&judge, true).unwrap();
    assert_eq!(runtime.ctx.store.read_backoff(&answer).unwrap().failures, 2);
    assert_eq!(runtime.ctx.config.model_seconds(LaneId::Answer), Some(17));
    assert_eq!(runtime.ctx.config.model_seconds(LaneId::Judge), Some(91));
    assert_eq!(runtime.ctx.config.model_seconds(LaneId::Mine), None);
}

#[tokio::test]
async fn discovery_retry_reload_and_restart_use_one_clock_without_losing_server_minima() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::ReadOnly;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 20;
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.answer.schedule.retry_seconds = 30;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(30);
    config
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(30);
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let key = HostContext::discovery_key(LaneId::Answer);
    let cadence = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    let mut flight = runtime
        .launch_read(LaneId::Answer, key.clone(), Endpoint::Challenge, None, None)
        .unwrap()
        .unwrap();
    let (stream, _) = accept(&listener).await;
    reply(stream, 503, Some(12), json!({"error":"unavailable"})).await;
    let result = read_result(&mut runtime, &mut flight).await;
    let response = runtime.finish_read(&flight, result).unwrap().unwrap();
    assert!(
        runtime
            .observe_challenge(LaneId::Answer, &flight, &response)
            .unwrap()
            .is_none()
    );
    assert_eq!(runtime.ctx.store.next_at(LaneId::Answer).unwrap(), cadence);
    let original = runtime.ctx.store.read_backoff(&key).unwrap();
    let floor = runtime
        .ctx
        .store
        .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
        .unwrap();
    assert!(original.next_at > floor && floor > now());
    runtime
        .ctx
        .store
        .defer_until(LaneId::Answer, original.next_at)
        .unwrap();
    let mut changed = runtime.ctx.config.clone();
    changed.capabilities.answer.schedule.discovery_retry_seconds = Some(1);
    changed
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(1);
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&changed).unwrap()).unwrap();
    runtime.reload().unwrap();
    let shortened = runtime.ctx.store.read_backoff(&key).unwrap();
    assert!(shortened.next_at < floor);
    assert_eq!(
        runtime
            .ctx
            .store
            .discovery_next_at(&runtime.ctx.config, LaneId::Answer, &shortened)
            .unwrap(),
        floor
    );
    assert!(!runtime.discovery_allowed(LaneId::Answer).unwrap());
    assert!(
        !OncePlan::capture(&mut runtime)
            .unwrap()
            .lane(LaneId::Answer)
            .discovery
    );
    assert_eq!(
        runtime.ctx.store.status(&runtime.ctx.config).unwrap()["work"]["answer"]["next_at"],
        floor
    );

    let config = runtime.ctx.config.clone();
    let path = runtime.ctx.config_path.clone();
    let protocol = Arc::clone(&runtime.protocol);
    drop(runtime);
    let store = Store::open(&config).unwrap();
    let (_stop, stop) = watch::channel(false);
    let mut runtime = HostAccess::new(path, config, protocol, store, stop, true).unwrap();
    runtime
        .ctx
        .store
        .reschedule_all_reads(&runtime.ctx.config)
        .unwrap();
    assert_eq!(runtime.ctx.store.read_backoff(&key).unwrap(), shortened);
    assert_eq!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
            .unwrap(),
        floor
    );
    assert!(!runtime.discovery_allowed(LaneId::Answer).unwrap());
    assert_eq!(
        runtime.ctx.store.status(&runtime.ctx.config).unwrap()["work"]["answer"]["next_at"],
        floor
    );

    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE read_state SET last_failure_at=?1 WHERE owner='answer' AND purpose='discovery'",
        [now() - 12],
    )
    .unwrap();
    db.execute("UPDATE request_restrictions SET not_before=?1", [now() - 1])
        .unwrap();
    runtime
        .ctx
        .store
        .reschedule_all_reads(&runtime.ctx.config)
        .unwrap();
    assert!(runtime.ctx.store.next_at(LaneId::Answer).unwrap() > now());
    assert!(runtime.discovery_allowed(LaneId::Answer).unwrap());
    assert!(
        OncePlan::capture(&mut runtime)
            .unwrap()
            .lane(LaneId::Answer)
            .discovery
    );
    assert!(
        runtime.ctx.store.status(&runtime.ctx.config).unwrap()["work"]["answer"]["next_at"]
            .as_i64()
            .unwrap()
            <= now()
    );

    runtime.evaluate_read(&key, true).unwrap();
    assert!(!runtime.discovery_allowed(LaneId::Answer).unwrap());
}

#[tokio::test]
async fn prepared_revalidation_projects_retry_and_api_floors_without_ordinary_cadence() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(60);
    config
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(60);
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let key = HostContext::discovery_key(LaneId::Answer);
    let mut flight = runtime
        .launch_read(LaneId::Answer, key.clone(), Endpoint::Challenge, None, None)
        .unwrap()
        .unwrap();
    let (stream, _) = accept(&listener).await;
    reply(stream, 503, Some(30), json!({"error":"unavailable"})).await;
    let result = read_result(&mut runtime, &mut flight).await;
    let response = runtime.finish_read(&flight, result).unwrap().unwrap();
    runtime
        .observe_challenge(LaneId::Answer, &flight, &response)
        .unwrap();
    let floor = runtime
        .ctx
        .store
        .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
        .unwrap();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "8:prepared-timing",
            "prepared",
            &json!({"solver":request(LaneId::Answer)}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        )
        .unwrap();
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let assert_states = |runtime: &HostAccess, expected: i64| {
        for state in ["prepared", "generated", "retry"] {
            db.execute(
                "UPDATE operations SET state=?1 WHERE id=?2",
                rusqlite::params![state, op.id],
            )
            .unwrap();
            let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
            assert_eq!(
                status["work"]["answer"]["next_at"], expected,
                "{state}: {status}"
            );
        }
    };
    let retry = runtime.ctx.store.read_backoff(&key).unwrap().next_at;
    assert!(retry > floor && floor > now());
    runtime
        .ctx
        .store
        .defer_until(LaneId::Answer, retry + 300)
        .unwrap();
    assert_states(&runtime, retry);

    let mut changed = runtime.ctx.config.clone();
    changed.capabilities.answer.schedule.discovery_retry_seconds = Some(1);
    changed
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(1);
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&changed).unwrap()).unwrap();
    runtime.reload().unwrap();
    assert_states(&runtime, floor);
    db.execute(
        "UPDATE operations SET next_at=?1 WHERE id=?2",
        rusqlite::params![floor - 10, op.id],
    )
    .unwrap();
    assert_states(&runtime, floor);
    db.execute("UPDATE operations SET next_at=0 WHERE id=?1", [op.id])
        .unwrap();

    let config = runtime.ctx.config.clone();
    let path = runtime.ctx.config_path.clone();
    let protocol = Arc::clone(&runtime.protocol);
    drop(runtime);
    let store = Store::open(&config).unwrap();
    let (_stop, stop) = watch::channel(false);
    let mut runtime = HostAccess::new(path, config, protocol, store, stop, true).unwrap();
    runtime
        .ctx
        .store
        .reschedule_all_reads(&runtime.ctx.config)
        .unwrap();
    assert_states(&runtime, floor);

    db.execute("UPDATE request_restrictions SET not_before=?1", [now() - 1])
        .unwrap();
    runtime.evaluate_read(&key, true).unwrap();
    assert!(runtime.ctx.store.next_at(LaneId::Answer).unwrap() > now());
    for state in ["prepared", "generated", "retry"] {
        db.execute(
            "UPDATE operations SET state=?1 WHERE id=?2",
            rusqlite::params![state, op.id],
        )
        .unwrap();
        let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
        let work = &status["work"]["answer"];
        assert_eq!(work["admission"]["allowed"], true, "{status}");
        assert_eq!(work["reason"], "fresh_evidence_required");
        assert!(work["next_at"].as_i64().unwrap() <= now());
    }
    assert!(runtime.ctx.store.read_started(&key).unwrap());
    assert!(
        runtime.ctx.store.status(&runtime.ctx.config).unwrap()["work"]["answer"]["next_at"]
            .is_null()
    );
    runtime.ctx.store.cancel_read(&key).unwrap();
}

#[tokio::test]
async fn shutdown_cancels_discovery_before_draining_sent_effect() {
    for completed in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.runtime.shutdown_seconds = 2;
        config.capabilities.answer.mode = Mode::ReadOnly;
        config.capabilities.answer.timeouts.read_http_seconds = 15;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Active;
        config.capabilities.mine.timeouts.http_seconds = 8;
        let (_temp, mut runtime, stop) = fixture_with(config);
        no_discovery(&runtime);
        identity_fixture(&mut runtime, &listener).await;
        let op = runtime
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
        offer_mine(&mut runtime, op.clone());
        runtime.arbitrate().unwrap();
        let (effect_stream, _) = accept(&listener).await;
        runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
        runtime.plan().unwrap();
        let (_read_stream, path) = accept(&listener).await;
        assert!(path.contains("/challenge"));
        stop.send(true).unwrap();
        let config = runtime.ctx.config.clone();
        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let observe = async {
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let in_flight: bool = db.query_row(
                        "SELECT in_flight FROM read_state WHERE owner='answer' AND purpose='discovery'",
                        [], |row| row.get(0),
                    ).unwrap();
                    if !in_flight {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }).await.expect("discovery cancellation must not await the effect");
            let state: String = db
                .query_row("SELECT state FROM operations WHERE id=?1", [op.id], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(state, "dispatching");
            assert!(AccountAdmissionGuard::try_acquire(&config).is_err());
            assert!(crate::store::LaneAdmissionGuard::try_acquire(&config, LaneId::Mine).is_err());
            if completed {
                reply(effect_stream, 200, None, json!({"ok":true,"attested":1})).await;
            } else {
                tokio::time::sleep(Duration::from_secs(3)).await;
                drop(effect_stream);
            }
        };
        let shutdown = async {
            tokio::time::timeout(Duration::from_secs(3), runtime.shutdown())
                .await
                .expect("shutdown exceeded its bounded drain")
                .unwrap();
        };
        tokio::join!(shutdown, observe);
        assert!(!runtime.any_handles());
        assert_eq!(
            runtime.ctx.store.operation(op.id).unwrap().unwrap().state,
            if completed { "completed" } else { "unknown" }
        );
        assert!(AccountAdmissionGuard::try_acquire(&config).is_ok());
        assert!(crate::store::LaneAdmissionGuard::try_acquire(&config, LaneId::Mine).is_ok());
    }
}

#[tokio::test]
async fn failed_submissions_keep_typed_categories_without_resolving_uncertainty() {
    use crate::protocol::ReadFailure;
    for failure in [
        Some(ReadFailure::Timeout),
        Some(ReadFailure::Connect),
        Some(ReadFailure::Request),
        None,
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
        config.capabilities.answer.mode = Mode::ReadOnly;
        config.capabilities.judge.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Active;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        no_discovery(&runtime);
        identity_fixture(&mut runtime, &listener).await;
        let op = runtime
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
        offer_mine(&mut runtime, op.clone());
        runtime.arbitrate().unwrap();
        let (_stream, _) = accept(&listener).await;
        let error = match failure {
            Some(failure) => anyhow::Error::new(failure),
            None => anyhow::anyhow!("effect task ended"),
        }
        .context("private request https://private.invalid/?token=never-retain");
        let effect = runtime.effect.take().unwrap();
        runtime.finish_effect(effect, Err(error)).unwrap();
        let current = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(current.state, "unknown");
        assert!(current.job_id.is_none() && current.txid.is_none());
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        let encoded: String = db
            .query_row(
                "SELECT evidence FROM operation_evidence WHERE operation_id=?1",
                [op.id],
                |row| row.get(0),
            )
            .unwrap();
        let evidence: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(evidence["reason"], "transport_unknown");
        assert!(evidence["status"].is_null());
        assert_eq!(
            evidence["error_category"],
            failure.map_or(Value::Null, |failure| json!(failure.as_str()))
        );
        assert!(!encoded.contains("private.invalid") && !encoded.contains("never-retain"));
        let intents: i64 = db
            .query_row(
                "SELECT count(*) FROM events WHERE operation_id=?1 AND code='dispatch_intent'",
                [op.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(intents, 1);
        assert!(AccountAdmissionGuard::try_acquire(&runtime.ctx.config).is_ok());
        assert!(
            crate::store::LaneAdmissionGuard::try_acquire(&runtime.ctx.config, LaneId::Mine)
                .is_ok()
        );
    }
}

#[tokio::test]
async fn lane_only_reload_preserves_identity_permit_but_shared_policy_and_credentials_fence_it() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    let (_temp, mut runtime, _stop) = fixture_with(config);
    runtime.start_identity(LaneId::Answer).unwrap();
    let (stream, _) = accept(&listener).await;
    reply(
        stream,
        200,
        None,
        json!({"address":runtime.ctx.config.network.address,"chain_id":runtime.ctx.config.network.chain}),
    )
    .await;
    collect_until(&mut runtime, |runtime| runtime.permit_current().unwrap()).await;
    let epoch = runtime.authority_epoch;
    let mut changed = runtime.ctx.config.clone();
    changed.capabilities.judge.schedule.retry_seconds += 1;
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&changed).unwrap()).unwrap();
    runtime.reload().unwrap();
    assert_eq!(runtime.authority_epoch, epoch);
    assert!(runtime.permit_current().unwrap());
    changed.identity.retry_seconds += 1;
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&changed).unwrap()).unwrap();
    runtime.reload().unwrap();
    assert_ne!(runtime.authority_epoch, epoch);
    assert!(!runtime.permit_current().unwrap());
    let policy_epoch = runtime.authority_epoch;
    std::fs::write(
        &runtime.ctx.config.network.credential_file,
        "pk_test_changed",
    )
    .unwrap();
    runtime.reload().unwrap();
    assert_ne!(runtime.authority_epoch, policy_epoch);
}

#[tokio::test]
async fn idle_identity_refresh_remains_supervised_only_and_does_not_clear_rejection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    no_discovery(&runtime);
    runtime.refresh_idle_identity().unwrap();
    assert!(runtime.identity.is_none());
    runtime.identity_nonblocking = true;
    runtime.refresh_idle_identity().unwrap();
    assert!(runtime.identity.is_some());
    let (stream, _) = accept(&listener).await;
    reply(stream, 401, None, json!({"error":"unauthorized"})).await;
    collect_until(&mut runtime, |runtime| runtime.identity.is_none()).await;
    assert!(!runtime.ctx.store.identity_refresh_needed().unwrap());
    runtime.refresh_idle_identity().unwrap();
    assert!(runtime.identity.is_none());
    assert!(!runtime.permit_current().unwrap());
}

#[test]
fn exclusion_discards_only_unsent_artifacts_not_possibly_sent_judgments() {
    let (_temp, mut runtime, _stop) = fixture();
    let sent = seed_bound(&mut runtime, LaneId::Judge, &"a".repeat(64), "sent-job");
    runtime.ctx.config.capabilities.judge.excluded_assignments = vec![sent.key.clone()];
    assert!(
        runtime
            .current_preparation(LaneId::Judge)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(sent.id)
            .unwrap()
            .unwrap()
            .job_id
            .as_deref(),
        Some("sent-job")
    );
    let key = "b".repeat(64);
    let prepared = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Judge,
            &key,
            "prepared",
            &json!({}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Judge).unwrap(),
        )
        .unwrap();
    runtime
        .config
        .capabilities
        .judge
        .excluded_assignments
        .push(key);
    assert!(
        runtime
            .current_preparation(LaneId::Judge)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(prepared.id)
            .unwrap()
            .unwrap()
            .state,
        "discarded"
    );
}

#[test]
fn queued_cadence_never_creates_an_effect_retry_and_expiry_retires_its_binding() {
    for state in ["queued", "running", "processing"] {
        let (_temp, mut runtime, _stop) = fixture();
        let mut op = seed_bound(&mut runtime, LaneId::Judge, "original", "j1");
        let other = seed_bound(&mut runtime, LaneId::Judge, "other", "j2");
        let key = Store::operation_read_key(&op).unwrap();
        let other_key = Store::operation_read_key(&other).unwrap();
        runtime.evaluate_read(&key, false).unwrap();
        runtime.evaluate_read(&other_key, false).unwrap();
        let mut pending = response(json!({"state":state}));
        pending.status = 202;
        pending.retry_after_seconds = Some(600);
        runtime.recovery_response(&mut op, &key, &pending).unwrap();
        let mut current = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(current.state, "queued");
        assert_eq!(current.job_id.as_deref(), Some("j1"));
        assert_eq!(Store::operation_read_key(&current).as_ref(), Some(&key));
        assert_eq!(runtime.ctx.store.read_backoff(&key).unwrap().failures, 0);
        assert_eq!(
            runtime.ctx.store.read_backoff(&other_key).unwrap().failures,
            1
        );
        let schedule = runtime.ctx.config.schedule(LaneId::Judge);
        let local_delay = schedule
            .queued_job_polling
            .map_or(schedule.retry_seconds, |policy| policy.initial_seconds)
            .saturating_add(schedule.jitter_seconds);
        assert!(
            current.next_at <= now().saturating_add(local_delay as i64).saturating_add(1),
            "local cadence must not rebase a server minimum already ingested by the read collector"
        );
        assert!(
            !runtime
                .ctx
                .store
                .admission_allowed(&runtime.ctx.config, &current)
                .unwrap()
        );
        let mut expiry = response(json!({"state":"expired","error":"job_expired"}));
        expiry.status = 408;
        runtime
            .recovery_response(&mut current, &key, &expiry)
            .unwrap();
        let expired = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(expired.state, "retry");
        assert!(expired.job_id.is_none());
        assert!(expired.binding_revision > current.binding_revision);
        assert!(!runtime.ctx.store.read_current(&key).unwrap());
        runtime.recovery_response(&mut op, &key, &pending).unwrap();
        let retained = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(retained.state, "retry");
        assert!(retained.job_id.is_none());
        assert_eq!(retained.binding_revision, expired.binding_revision);
    }
}

#[test]
fn malformed_pending_and_unproven_expiry_keep_the_bound_job_uncertain() {
    for (status, body) in [
        (200, json!({"state":"queued"})),
        (404, json!({"state":"queued"})),
        (202, json!({})),
        (202, json!({"state":null})),
        (202, json!({"state":"unrecognized"})),
        (202, json!({"state":"queued","job_id":null})),
        (202, json!({"state":"queued","job_id":"invalid/job"})),
        (202, json!({"state":"queued","code":"unexpected"})),
        (202, json!({"state":"queued","error":false})),
        (202, json!({"state":"queued","error":"duplicate_in_flight"})),
        (202, json!({"state":"queued","ok":false})),
        (202, json!({"state":"queued","id":"a".repeat(64)})),
        (408, json!({"state":"expired"})),
        (404, json!({"state":"expired","error":"job_expired"})),
        (408, json!({"state":"queued","error":"job_expired"})),
    ] {
        let (_temp, mut runtime, _stop) = fixture();
        let mut op = seed_bound(&mut runtime, LaneId::Judge, "original", "j1");
        op.state = "queued".into();
        runtime
            .ctx
            .store
            .seed_transition_for_test(&op, "fixture_pending")
            .unwrap();
        let key = Store::operation_read_key(&op).unwrap();
        let mut uncertain = response(body);
        uncertain.status = status;
        runtime
            .recovery_response(&mut op, &key, &uncertain)
            .unwrap();
        let retained = runtime.ctx.store.operation(op.id).unwrap().unwrap();
        assert_eq!(retained.state, "unknown");
        assert_eq!(retained.job_id.as_deref(), Some("j1"));
        assert!(retained.txid.is_none());
        assert_eq!(Store::operation_read_key(&retained).as_ref(), Some(&key));
        assert_eq!(runtime.ctx.store.read_backoff(&key).unwrap().failures, 1);
        assert!(
            !runtime
                .ctx
                .store
                .admission_allowed(&runtime.ctx.config, &retained)
                .unwrap()
        );
    }
}

#[test]
fn invalid_reload_keeps_effective_snapshot_and_cap_lowering_keeps_unknowns() {
    let (_temp, mut runtime, _stop) = fixture();
    let original = runtime.ctx.config.revision().unwrap();
    std::fs::write(
        &runtime.ctx.config_path,
        "[capabilities.answer]\nmode = 'invalid'\n",
    )
    .unwrap();
    runtime.reload().unwrap();
    assert!(runtime.reload_blocked);
    assert_eq!(runtime.ctx.config.revision().unwrap(), original);
    let unknown = seed_bound(&mut runtime, LaneId::Judge, "retained", "retained-job");
    runtime
        .config
        .capabilities
        .judge
        .participation
        .max_unresolved_operations = 1.into();
    persist(&runtime);
    runtime.reload().unwrap();
    assert!(!runtime.reload_blocked);
    assert_eq!(
        runtime
            .ctx
            .store
            .operation(unknown.id)
            .unwrap()
            .unwrap()
            .state,
        "unknown"
    );
}

#[tokio::test]
async fn wave1_runtime_traffic_accounting_shared_challenge_changed_and_restriction() {
    let (_temp, mut runtime, _stop) = fixture();
    runtime.ctx.config.capabilities.answer.mode = crate::config::Mode::ReadOnly;
    runtime.ctx.config.capabilities.mine.mode = crate::config::Mode::ReadOnly;
    runtime.ctx.config.capabilities.judge.mode = crate::config::Mode::Off;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    runtime.ctx.config.network.base_url = format!("http://{addr}");
    persist(&runtime);
    runtime.reload().unwrap();
    assert!(!runtime.ctx.reload_blocked);

    let server = tokio::spawn(async move {
        for idx in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
            let (status, headers, body) = match idx {
                0 | 1 => (
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    r#"{"epoch":100,"words":["alpha","beta"],"min_chars":4,"max_chars":200,"answered":false}"#,
                ),
                _ => (
                    "429 Too Many Requests",
                    "Content-Type: application/json\r\nRetry-After: 5\r\n",
                    r#"{"error":"rate_limited","retry_after":5}"#,
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tokio::io::AsyncWriteExt::write_all(&mut stream, resp.as_bytes())
                .await
                .unwrap();
        }
    });

    async fn settle_physical(runtime: &mut HostAccess) {
        for _ in 0..100 {
            runtime.collect().await.unwrap();
            if runtime.ctx.physical_challenges.is_empty() {
                return;
            }
            tokio::select! {
                _ = runtime.ctx.wake.notified() => {}
                _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
            }
        }
        panic!("physical challenge flight did not settle");
    }

    runtime.stage_ordinary_challenge(LaneId::Answer);
    runtime.stage_ordinary_challenge(LaneId::Mine);
    runtime.flush_staged_ordinary_challenge().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    settle_physical(&mut runtime).await;

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    runtime.stage_ordinary_challenge(LaneId::Answer);
    runtime.stage_ordinary_challenge(LaneId::Mine);
    runtime.flush_staged_ordinary_challenge().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    settle_physical(&mut runtime).await;

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.stage_ordinary_challenge(LaneId::Answer);
    runtime.flush_staged_ordinary_challenge().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    settle_physical(&mut runtime).await;

    server.await.unwrap();

    let snap = runtime.ctx.request_activity_snapshot().unwrap();
    let row = snap
        .window_15m
        .rows
        .iter()
        .find(|r| r.kind == "challenge_discovery")
        .expect("challenge_discovery row present");
    assert_eq!(row.logical, 5, "2 + 2 + 1 logical lane reads");
    assert_eq!(row.joined, 2, "1 + 1 + 0 joined secondary lanes");
    assert_eq!(row.dispatches, 3, "3 physical flights dispatched");
    assert_eq!(row.attempts, 3, "3 physical HTTP attempts");
    assert_eq!(row.usable, 4, "2 + 2 + 0 usable lane observations");
    assert_eq!(row.changed, 2, "only baseline flight 1 changed state");
    assert_eq!(row.restricted, 1, "429 counts restricted once per flight");

    runtime.refresh_runtime_state(true).unwrap();
    let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(
        status["request_activity"]["window_15m"]["rows"][0]["kind"],
        "challenge_discovery"
    );
    assert_eq!(
        status["request_activity"]["window_15m"]["rows"][0]["joined"],
        2
    );
    assert!(
        status["effective_runtime"]["policy"]
            .get("request_activity")
            .is_none()
    );
}

#[tokio::test]
async fn authenticated_retry_after_commits_before_stalled_body_and_survives_abort() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::ReadOnly;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let config = runtime.ctx.config.clone();
    let before = now();
    let mut flight = runtime.begin_challenge(LaneId::Answer).unwrap().unwrap();
    let (mut stream, path) = accept(&listener).await;
    assert!(path.contains("challenge"));
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 600\r\nContent-Length: 120\r\n\r\n{",
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), flight.wait_header_restrictions())
        .await
        .unwrap();
    assert!(
        flight.take().is_none(),
        "body must still be stalled when header floor becomes durable"
    );
    let committed = Store::read_only(&config).unwrap().unwrap();
    let deadline = committed
        .request_not_before(&config, Endpoint::Challenge, None)
        .unwrap();
    assert!(
        deadline >= before + 600,
        "authenticated Retry-After floor must commit before body finishes: deadline={deadline} before={before}"
    );
    drop(committed);

    // Simulate abrupt kill/drop while the response body is still stalled.
    flight
        .abort(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    drop(stream);
    drop(runtime);
    let reopened = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        reopened
            .request_not_before(&config, Endpoint::Challenge, None)
            .unwrap(),
        deadline
    );
}

#[tokio::test]
async fn effect_retry_after_commits_before_stalled_body_and_survives_abort() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.mine.schedule.each_epoch = false;
    config.capabilities.mine.timeouts.http_seconds = 10;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let config = runtime.ctx.config.clone();
    let account = runtime.ctx.gate().unwrap().unwrap();
    runtime.ctx.store.set_paused(false, &account).unwrap();
    drop(account);
    runtime.ctx.permit = Some(crate::runtime::host::IdentityPermit::for_test(
        runtime.ctx.authority_epoch,
        runtime.ctx.store.control().unwrap(),
    ));
    let before = now();
    let op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "8:mine",
            "prepared",
            &json!({"solver": request(LaneId::Mine)}),
            runtime.ctx.store.control().unwrap(),
            &runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        )
        .unwrap();
    offer_mine(&mut runtime, op);
    runtime.arbitrate().unwrap();
    let (mut stream, path) = accept(&listener).await;
    assert!(path.contains("mine"), "unexpected path: {path}");
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 600\r\nContent-Length: 120\r\n\r\n{",
        )
        .await
        .unwrap();
    // Wait until SQLite durably observes the header floor while the response body stays stalled.
    let deadline = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ro = Store::read_only(&config).unwrap().unwrap();
            let nb = ro
                .request_not_before(&config, Endpoint::Mine, None)
                .unwrap();
            if nb >= before + 600 {
                return nb;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("effect Retry-After must commit to SQLite before stalled body finishes");
    assert!(
        runtime
            .effect
            .as_ref()
            .is_some_and(|e| !e.task.is_finished()),
        "effect task must still be stalled on incomplete body when cooldown commits"
    );
    // Simulate abrupt termination before response settlement.
    if let Some(effect) = runtime.effect.take() {
        effect.task.abort();
    }
    drop(stream);
    drop(runtime);
    let reopened = Store::read_only(&config).unwrap().unwrap();
    assert_eq!(
        reopened
            .request_not_before(&config, Endpoint::Mine, None)
            .unwrap(),
        deadline
    );
}

#[tokio::test]
async fn single_shot_answer_vetoes_launch_when_mine_observes_newer_epoch() {
    use crate::store::{LaneObservation, LaneObservationStamp};

    let mut config = Config::default();
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let account = runtime.ctx.gate().unwrap().unwrap();
    runtime.ctx.store.set_paused(false, &account).unwrap();
    drop(account);
    runtime.ctx.permit = Some(crate::runtime::host::IdentityPermit::for_test(
        runtime.ctx.authority_epoch,
        runtime.ctx.store.control().unwrap(),
    ));

    let old_challenge = Challenge {
        epoch: 100,
        words: vec!["clock".into(), "bridge".into()],
        answered: false,
        min_chars: 20,
        max_chars: 400,
        fingerprint: "fp-100".into(),
    };
    let old_stamp = runtime.ctx.admission_stamp(LaneId::Answer).unwrap();
    let ts = now();
    runtime
        .ctx
        .store
        .seed_lane_observation_for_test(
            LaneId::Answer,
            LaneObservationStamp {
                authority_epoch: old_stamp.authority_epoch,
                generation: old_stamp.account_generation,
                request_sequence: 1,
                started_at: ts,
                completed_at: ts,
            },
            LaneObservation {
                epoch: old_challenge.epoch,
                answered: false,
                fingerprint: &old_challenge.fingerprint,
                challenge: &json!({}),
            },
        )
        .unwrap();
    let old_obs =
        runtime
            .ctx
            .build_observation(LaneId::Answer, old_stamp.clone(), Instant::now(), ts);

    // Sibling Mine lane observes epoch 101 under the same authority & generation.
    let mine_stamp = runtime.ctx.admission_stamp(LaneId::Mine).unwrap();
    runtime
        .ctx
        .store
        .seed_lane_observation_for_test(
            LaneId::Mine,
            LaneObservationStamp {
                authority_epoch: mine_stamp.authority_epoch,
                generation: mine_stamp.account_generation,
                request_sequence: 2,
                started_at: ts,
                completed_at: ts,
            },
            LaneObservation {
                epoch: 101,
                answered: false,
                fingerprint: "fp-101",
                challenge: &json!({}),
            },
        )
        .unwrap();

    // Prepare a single-shot Answer operation for epoch 100; final launch check must veto it
    // cleanly before spawning any native model process.
    let mut slot = crate::runtime::AnswerModelSlot::default();
    let task = runtime.ctx.answer_task(&old_challenge).unwrap();
    let begun = runtime
        .ctx
        .begin_answer_model(
            &mut slot,
            task,
            old_challenge.fingerprint.clone(),
            "100:fp-100",
            None,
            &old_obs,
        )
        .unwrap();
    assert!(begun);
    assert!(
        !slot.occupied(),
        "single-shot Answer must veto preflight/launch after sibling Mine observed newer epoch 101"
    );
    let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    let ops = status["operations"].as_array().unwrap();
    assert!(
        ops.iter()
            .any(|op| op["kind"] == "answer" && op["state"] == "discarded" && op["count"] == 1),
        "vetoed single-shot Answer must retire cleanly as discarded without model spend: {ops:?}"
    );
}

#[tokio::test]
async fn seeded_stateful_crash_and_dispatch_permit_corpus() {
    use crate::store::{LaneObservation, LaneObservationStamp, PreparationInputs};

    // Fast deterministic seeded stateful crash corpus verifying dispatch witness monotonicity,
    // move-only CommittedDispatch send gating, and crash-reopen unknown conservation across 32 seeds.
    for seed in 0_u64..32 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA076_1D64_78BD_642F;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut config = Config::default();
        config.capabilities.mine.mode = Mode::Active;
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let cfg = runtime.ctx.config.clone();
        let account = runtime.ctx.gate().unwrap().unwrap();
        runtime.ctx.store.set_paused(false, &account).unwrap();
        drop(account);
        let mut expected_seq = runtime.ctx.store.database_identity().unwrap().1;
        let mut committed_ids = Vec::new();

        for step in 0_u64..4 {
            let epoch = 500 + seed * 10 + step;
            let key = format!("mine:{epoch}");
            let fp = format!("fp-{epoch}");
            let stamp = runtime.ctx.admission_stamp(LaneId::Mine).unwrap();
            let ts = now();
            runtime
                .ctx
                .store
                .seed_lane_observation_for_test(
                    LaneId::Mine,
                    LaneObservationStamp {
                        authority_epoch: stamp.authority_epoch,
                        generation: stamp.account_generation,
                        request_sequence: step + 1,
                        started_at: ts,
                        completed_at: ts,
                    },
                    LaneObservation {
                        epoch,
                        answered: false,
                        fingerprint: &fp,
                        challenge: &json!({}),
                    },
                )
                .unwrap();
            let account = runtime.ctx.gate().unwrap().unwrap();
            let lane_gate =
                crate::store::LaneAdmissionGuard::try_acquire(&cfg, LaneId::Mine).unwrap();
            let req = json!({"epoch": epoch, "challenge_fingerprint": fp});
            let pol = json!({"lane_revision": stamp.lane_config_revision});
            let op = runtime
                .ctx
                .store
                .begin_preparation(
                    &cfg,
                    &account,
                    &lane_gate,
                    &stamp,
                    PreparationInputs {
                        lane: LaneId::Mine,
                        key: &key,
                        request: &req,
                        retry: None,
                        policy: &pol,
                    },
                )
                .unwrap()
                .expect("prepared mine operation");
            let future = Instant::now() + Duration::from_secs(30);
            let expired_permit = (next_u64() & 1) == 0;
            let candidate = crate::store::EffectCandidate {
                operation: &op,
                stamp: &stamp,
                observation_admit_before: future,
                observation_admit_before_unix: ts + 30,
                identity_permit_admit_before: if expired_permit {
                    Instant::now() - Duration::from_millis(1)
                } else {
                    future
                },
                due_at: ts,
                coordinator_exclusion: None,
            };
            let gates = [lane_gate];
            let admitted = runtime
                .ctx
                .store
                .admit_effect_dispatch(&cfg, &account, &gates, &[candidate], 0)
                .unwrap();
            if expired_permit {
                assert!(
                    admitted.is_none(),
                    "expired identity permit must refuse admission"
                );
                assert_eq!(
                    runtime.ctx.store.database_identity().unwrap().1,
                    expected_seq
                );
                let binding = runtime.ctx.store.operation_binding(&op).unwrap();
                runtime
                    .ctx
                    .store
                    .retire_unsent(&binding, "expired_identity_permit")
                    .unwrap();
                continue;
            }
            let permit = admitted.expect("valid dispatch must issue CommittedDispatch");
            expected_seq += 1;
            assert_eq!(permit.sequence(), expected_seq);
            assert!(permit.authorize_send(Instant::now()));
            committed_ids.push(op.id);

            // Simulate abrupt crash immediately after dispatch_intent + witness commit:
            // reopening Store must recover every dispatching op conservatively to `unknown`,
            // never erasing or re-enabling replay.
            drop(gates);
            drop(account);
            drop(runtime);
            let mut reopened = Store::open(&cfg).unwrap();
            reopened.recover().unwrap();
            assert_eq!(reopened.database_identity().unwrap().1, expected_seq);
            for op_id in &committed_ids {
                let row = reopened
                    .operation(*op_id)
                    .unwrap()
                    .expect("committed operation must survive crash");
                assert_eq!(
                    row.state, "unknown",
                    "seed {seed} step {step}: interrupted dispatching op must recover to unknown"
                );
            }
            break;
        }
    }
}

#[tokio::test]
async fn transient_header_ingest_failure_recovers_and_unblocks_run_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let before = now();
    // Inject a transient restriction-ingest failure BEFORE 429 headers arrive so eager
    // persist_header fails deterministically before the controller drains evidence.
    db.execute_batch(
        "CREATE TRIGGER transient_reject_restriction BEFORE INSERT ON request_restrictions
         BEGIN SELECT RAISE(ABORT, 'transient lock'); END;",
    )
    .unwrap();
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    let slot = runtime.ctx.physical_challenges[0]
        .header_restrictions
        .clone();
    let (mut stream, _) = accept(&listener).await;
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), slot.wait_recorded())
        .await
        .expect("header restriction recorded");
    // Wait for the transport task to terminate from the injected persist_header failure.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !runtime.ctx.physical_challenges[0].task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("eager persist_header failure must abort transport task");
    assert!(
        !slot.ingest_failed(),
        "transient eager persist_header failure must not permanently poison ingest_failed"
    );
    // Transient contention clears before the controller's authoritative drain runs.
    db.execute_batch("DROP TRIGGER transient_reject_restriction;")
        .unwrap();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), runtime.run_loop(true))
        .await
        .expect("run_loop(true) must complete without stranding physical challenge flight")
        .unwrap();
    assert!(
        runtime.ctx.physical_challenges.is_empty(),
        "reaped physical challenge flight must not strand any_handles()"
    );
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
            .unwrap()
            >= before + 40,
        "authoritative drain must persist the 429 cooldown after transient early failure clears"
    );
}
