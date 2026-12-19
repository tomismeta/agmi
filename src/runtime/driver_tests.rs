use super::*;
use crate::runtime::host::tests::{accept, fixture_with, identity_fixture, reply};

fn challenge_response(epoch: u64, answered: bool) -> Response {
    Response {
        status: 200,
        body: json!({"epoch":epoch,"words":["burn"],"min_chars":4,"max_chars":100,
                "answered":answered}),
        retry_after_seconds: None,
        read_failure: None,
    }
}

#[tokio::test]
async fn challenge_drafts_revalidate_while_blocked_without_discarding_reusable_work() {
    for lane in [LaneId::Answer, LaneId::Mine] {
        for scenario in [
            "capacity_unchanged",
            "capacity_changed",
            "accepted",
            "operation_floor",
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = Config::default();
            config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
            config.capabilities.answer.timeouts.read_http_seconds = 7;
            config
                .capabilities
                .answer
                .schedule
                .observation_max_age_seconds = 40;
            config.capabilities.answer.mode = Mode::Off;
            config.capabilities.judge.mode = Mode::Off;
            config.capabilities.mine.mode = Mode::Off;
            match lane {
                LaneId::Answer => {
                    config.capabilities.answer.mode = Mode::Active;
                    config
                        .capabilities
                        .answer
                        .participation
                        .max_unresolved_operations = 1.into();
                }
                LaneId::Mine => {
                    config.capabilities.mine.mode = Mode::Active;
                    config
                        .capabilities
                        .mine
                        .participation
                        .max_unresolved_operations = 1.into();
                    config.capabilities.mine.schedule.each_epoch = true;
                }
                LaneId::Judge => unreachable!(),
            }
            let (_temp, mut runtime, _stop) = fixture_with(config);
            identity_fixture(&mut runtime, &listener).await;
            runtime.ctx.store.defer(lane, 3600).unwrap();
            let original = parse_challenge(&challenge_response(8, false)).unwrap();
            let input =
                serde_json::to_value(runtime.challenge_input(lane, &original).unwrap()).unwrap();
            let revision = runtime.ctx.config.lane_revision(lane).unwrap();
            let mut prior = runtime
                .ctx
                .store
                .seed_operation_for_test(
                    lane,
                    if scenario == "accepted" {
                        "8:prior"
                    } else {
                        "7:prior"
                    },
                    "prepared",
                    &input,
                    runtime.ctx.store.control().unwrap(),
                    &revision,
                )
                .unwrap();
            prior.state = "dispatching".into();
            runtime
                .ctx
                .store
                .seed_transition_for_test(&prior, "fixture_prior_dispatch")
                .unwrap();
            prior.state = if scenario == "accepted" {
                "confirmed"
            } else {
                "unknown"
            }
            .into();
            prior.next_at = now() + 3600;
            if scenario == "accepted" {
                prior.txid = Some("a".repeat(64));
            }
            runtime
                .ctx
                .store
                .seed_transition_for_test(&prior, "fixture_prior_effect")
                .unwrap();
            let mut draft = runtime
                .ctx
                .store
                .seed_operation_for_test(
                    lane,
                    "8:draft",
                    "prepared",
                    &input,
                    runtime.ctx.store.control().unwrap(),
                    &revision,
                )
                .unwrap();
            draft.payload = (lane == LaneId::Answer).then(|| json!({"answer":"burning answer"}));
            if scenario == "operation_floor" {
                draft.next_at = now() + 3600;
            }
            runtime
                .ctx
                .store
                .seed_transition_for_test(&draft, "fixture_unsent_draft")
                .unwrap();
            assert!(
                !runtime.admission_allowed(&draft).unwrap(),
                "{lane:?}: {scenario}"
            );
            runtime.plan().unwrap();
            if scenario == "operation_floor" {
                assert!(
                    !runtime.lanes.busy(),
                    "operation floors still prevent early refresh"
                );
            } else {
                assert!(
                    runtime.lanes.busy(),
                    "blocked admission cannot prevent revalidation"
                );
                let (stream, request) = accept(&listener).await;
                assert!(request.contains("/challenge"), "{request}");
                let changed = scenario != "capacity_unchanged";
                let response = challenge_response(
                    if changed && lane == LaneId::Mine {
                        9
                    } else {
                        8
                    },
                    changed && lane == LaneId::Answer,
                );
                reply(stream, 200, None, response.body).await;
                tokio::time::timeout(Duration::from_secs(5), async {
                    while runtime.lanes.busy() {
                        runtime.collect().await.unwrap();
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            if scenario != "operation_floor" {
                let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
                let assessment = &status["lane_participation"][lane.as_str()]["assessment"];
                assert_eq!(
                    assessment["valid_until"].as_i64().unwrap(),
                    assessment["observed_at"].as_i64().unwrap()
                        + runtime
                            .ctx
                            .config
                            .schedule(lane)
                            .observation_max_age_seconds as i64,
                );
            }
            let retained = runtime.ctx.store.operation(draft.id).unwrap().unwrap();
            let retired = matches!(scenario, "capacity_changed" | "accepted");
            assert_eq!(
                retained.state,
                if retired { "discarded" } else { "prepared" }
            );
            assert_eq!(
                runtime
                    .ctx
                    .store
                    .operation(prior.id)
                    .unwrap()
                    .unwrap()
                    .state,
                prior.state
            );
            if !retired {
                assert_eq!(
                    runtime.current_preparation(lane).unwrap().unwrap().id,
                    draft.id
                );
            } else {
                assert!(runtime.current_preparation(lane).unwrap().is_none());
            }
            assert!(
                runtime.effect.is_none(),
                "revalidation is not dispatch authority"
            );
            runtime.shutdown().await.unwrap();
        }
    }
}

#[tokio::test]
async fn once_inventory_continuation_survives_runtime_and_journal_reopen() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::ReadOnly;
    config.capabilities.mine.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    // Cross the former protocol offset ceiling using real page progress,
    // then require the reopened runtime to fetch the persisted tail.
    runtime.ctx.store.set_judge_inventory_offset(9_700).unwrap();
    let config = runtime.ctx.config.clone();
    let path = runtime.ctx.config_path.clone();
    let server = tokio::spawn(async move {
        for offset in [9_700, 9_800, 9_900, 10_000, 10_100] {
            let (stream, request) = accept(&listener).await;
            assert!(request.contains(&format!("offset={offset}")), "{request}");
            let rows = if offset == 10_100 {
                vec![json!({"answer_txid":"f".repeat(64),"answer_epoch":8,
                        "answer":"tail candidate","words":["tail"]})]
            } else {
                (1..=100)
                    .map(|id| {
                        json!({
                            "answer_txid":format!("{id:064x}"),"answer_epoch":8,
                            "answer":"burning candidate","words":["burn"]
                        })
                    })
                    .collect::<Vec<_>>()
            };
            reply(
                stream,
                200,
                None,
                json!({
                    "assignments":rows,"has_more":offset != 10_100,
                }),
            )
            .await;
        }
    });
    tokio::time::timeout(Duration::from_secs(10), runtime.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runtime.ctx.store.judge_inventory_offset().unwrap(), 10_100);
    drop(runtime);
    let (_writer, store) = AccountLock::acquire(&config).unwrap();
    assert_eq!(store.judge_inventory_offset().unwrap(), 10_100);
    store.defer_until(LaneId::Judge, now() - 1).unwrap();
    let (_sender, stop) = watch::channel(false);
    let mut restarted = HostAccess::new(
        path,
        config.clone(),
        Arc::new(Protocol::new(&config).unwrap()),
        store,
        stop,
        true,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), restarted.run_loop(true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restarted.store.judge_inventory_offset().unwrap(), 0);
    let status = restarted.store.status(&config).unwrap();
    assert_eq!(
        status["work"]["judge"]["assessment"]["observed_opportunities"],
        1
    );
    assert_eq!(
        status["work"]["judge"]["assessment"]["completeness"],
        "bounded_partial"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn observation_age_uses_original_completion_and_not_transport_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.timeouts.read_http_seconds = 7;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 40;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let mut flight = runtime.begin_challenge(LaneId::Answer).unwrap().unwrap();
    let (stream, _) = accept(&listener).await;
    reply(stream, 200, None, challenge_response(8, false).body).await;
    tokio::time::timeout(Duration::from_secs(5), &mut flight.task)
        .await
        .unwrap()
        .unwrap();
    let result = flight.take().unwrap();
    runtime
        .finish_scoped_read(LaneId::Answer, &flight, result)
        .unwrap();
    let observation = runtime.read_observation(LaneId::Answer, &flight).unwrap();
    assert_eq!(
        observation.admit_before,
        flight.completed().unwrap() + Duration::from_secs(40)
    );
    assert_eq!(observation.admit_before_unix, flight.completed_at + 40);
    runtime.discovered(LaneId::Answer).unwrap();
    // With observation_max_age_seconds=40, ordinary cadence is [20, 30] (+1s rounding -> <= 31s)
    // while keeping >= 9s nominal freshness headroom below 40s.
    let scheduled = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert!(scheduled >= now() + 20 && scheduled <= now() + 31);
    let mut expired = observation;
    expired.admit_before = Instant::now() - Duration::from_secs(1);
    assert!(
        !runtime
            .scoped_observation_current(LaneId::Answer, &expired)
            .unwrap()
    );
}

#[tokio::test]
async fn ordinary_spread_differs_across_accounts_and_overrun_reanchors_without_rebasing_targeted() {
    // Verify distinct accounts actually spread across [60, 90] at defaults (120/120/30)
    // instead of collapsing to 60s.
    let (_spread_temp, mut spread_runtime, _spread_stop) = fixture_with(Config::default());
    spread_runtime.ctx.config.network.chain = "minepoa-mainnet".into();
    spread_runtime
        .ctx
        .config
        .capabilities
        .answer
        .schedule
        .jitter_seconds = 30;
    let mut observed_delays = std::collections::BTreeSet::new();
    for i in 0u8..16 {
        spread_runtime.ctx.config.network.address = format!("poa1{:032x}", i);
        let d = spread_runtime.ordinary_discovery_delay(LaneId::Answer, "answer:poll");
        assert!((60..=90).contains(&d), "delay {d} outside [60, 90]");
        observed_delays.insert(d);
    }
    assert!(
        observed_delays.len() > 1,
        "accounts must spread deterministically across [60, 90], saw {observed_delays:?}"
    );

    // Verify slow ordinary application re-anchors past an overdue launch base deadline,
    // while healthy on-time application keeps the launch-anchored deadline and offline
    // projection/wake/OncePlan agree on the exact durable deadline.
    let mut config = Config::default();
    config.capabilities.answer.schedule.jitter_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let t0 = now();
    let launch_base = runtime
        .persist_ordinary_discovery_base(LaneId::Answer, t0, "answer:poll")
        .unwrap();
    assert_eq!(launch_base, t0 + 61);

    // On-time application keeps launch-anchored base.
    runtime
        .record_ordinary_discovery_applied(LaneId::Answer, t0 + 5)
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        launch_base
    );

    // Simulate a launch 70s in the past whose completion applies at now() (overrun).
    let applied_at = now();
    let past_base = runtime
        .persist_ordinary_discovery_base(LaneId::Answer, applied_at - 70, "answer:poll")
        .unwrap();
    assert_eq!(past_base, applied_at - 9);
    runtime
        .record_ordinary_discovery_applied(LaneId::Answer, applied_at)
        .unwrap();
    let reanchored = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert_eq!(reanchored, applied_at + 61);

    // Offline projection and discovery_next_at agree on the durable deadline after reset_read.
    let key = HostContext::discovery_key(LaneId::Answer);
    runtime.ctx.store.reset_read(&key).unwrap();
    let backoff = runtime.ctx.store.read_backoff(&key).unwrap();
    let durable = runtime
        .ctx
        .store
        .discovery_next_at(&runtime.ctx.config, LaneId::Answer, &backoff)
        .unwrap();
    assert_eq!(durable, reanchored);
    assert_eq!(
        runtime.ctx.store.status(&runtime.ctx.config).unwrap()["work"]["answer"]["next_at"],
        durable
    );

    // W1-04: Reloading an unrelated lane (Judge) preserves Answer's in-flight overrun anchor.
    let before_reload = now();
    let overdue_base = runtime
        .persist_ordinary_discovery_base(LaneId::Answer, before_reload - 70, "answer:poll")
        .unwrap();
    assert_eq!(overdue_base, before_reload - 9);
    let mut updated = runtime.ctx.config.clone();
    updated.capabilities.judge.schedule.poll_seconds = 121;
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&updated).unwrap()).unwrap();
    runtime.reload().unwrap();
    runtime
        .record_ordinary_discovery_applied(LaneId::Answer, before_reload)
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        before_reload + 61
    );
}
