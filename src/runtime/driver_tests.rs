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
async fn repeated_inventory_pages_compare_with_the_same_offset_and_mode() {
    use crate::protocol::ActivityKind::{InventoryHead, InventoryPage, InventoryTarget};

    let (_temp, mut runtime, _stop) = fixture_with(Config::default());
    let generation = runtime.ctx.traffic_generation();
    for tail in ["b", "b", "c"] {
        for (kind, offset, id) in [
            (InventoryHead, 0, "a"),
            (InventoryPage, 1, tail),
            (InventoryTarget, 0, "a"),
        ] {
            runtime.ctx.record_inventory_activity(
                generation,
                kind,
                matches!(kind, InventoryTarget),
                offset,
                Some(offset == 0),
                offset != 0,
                &[id.to_owned()],
                &json!([{"id": id}]),
            );
        }
    }
    let totals = runtime
        .ctx
        .request_activity_snapshot()
        .unwrap()
        .window_15m
        .totals();
    assert_eq!(totals.usable, 9);
    assert_eq!(totals.changed, 4);

    for sweep in 0..2 {
        for offset in 2..=64 {
            runtime.ctx.record_inventory_activity(
                generation,
                InventoryPage,
                false,
                offset,
                Some(offset < 64),
                offset == 64,
                &[offset.to_string()],
                &json!([{"id": offset}]),
            );
        }
        let totals = runtime
            .ctx
            .request_activity_snapshot()
            .unwrap()
            .window_15m
            .totals();
        assert_eq!(totals.usable, 9 + 63 * (sweep + 1));
        assert_eq!(totals.changed, 4 + 62);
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

    let mut config = Config::default();
    config.capabilities.answer.schedule.jitter_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let t0 = now();
    runtime
        .persist_ordinary_discovery_base(LaneId::Answer, t0, "answer:poll")
        .unwrap();
    let launch_base = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert_eq!(launch_base, t0 + 61);

    runtime
        .record_ordinary_discovery_applied_with_phase(LaneId::Answer, t0 + 5, "answer:poll")
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        launch_base
    );

    let applied_at = now();
    runtime
        .persist_ordinary_discovery_base(LaneId::Answer, applied_at - 70, "answer:poll")
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        applied_at - 9
    );
    runtime
        .record_ordinary_discovery_applied_with_phase(LaneId::Answer, applied_at, "answer:poll")
        .unwrap();
    let reanchored = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert_eq!(reanchored, applied_at + 61);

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

    let before_reload = now();
    runtime
        .persist_ordinary_discovery_base(LaneId::Answer, before_reload - 70, "answer:poll")
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        before_reload - 9
    );
    let mut updated = runtime.ctx.config.clone();
    updated.capabilities.judge.schedule.poll_seconds = 121;
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&updated).unwrap()).unwrap();
    runtime.reload().unwrap();
    runtime
        .record_ordinary_discovery_applied_with_phase(LaneId::Answer, before_reload, "answer:poll")
        .unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        before_reload + 61
    );
}

async fn wait_challenge_flight_tasks(runtime: &HostAccess) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !runtime.ctx.physical_challenges.is_empty()
                && runtime
                    .ctx
                    .physical_challenges
                    .iter()
                    .all(|flight| flight.task.is_finished())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("physical challenge flights did not finish");
}

#[tokio::test]
async fn ordinary_challenge_coalesces_answer_and_mine_into_one_get_and_respects_hot_reload_toggle()
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);

    let mut tuned = runtime.ctx.config.clone();
    tuned.capabilities.answer.timeouts.read_http_seconds = 30;
    tuned.capabilities.mine.timeouts.read_http_seconds = 30;
    tuned.capabilities.answer.schedule.poll_seconds = 120;
    tuned
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 120;
    tuned.capabilities.answer.schedule.jitter_seconds = 30;
    tuned.capabilities.mine.schedule.poll_seconds = 120;
    tuned.capabilities.mine.schedule.observation_max_age_seconds = 120;
    tuned.capabilities.mine.schedule.jitter_seconds = 30;
    tuned.runtime.coalesce_discovery = None;
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&tuned).unwrap()).unwrap();
    runtime.reload().unwrap();
    runtime
        .ctx
        .store
        .runtime_state(&runtime.ctx.config, false)
        .unwrap();
    assert_eq!(runtime.ctx.config.runtime.coalesce_discovery, None);
    assert!(runtime.ctx.config.runtime.effective_coalesce_discovery());
    assert!(runtime.ctx.answer_mine_phase_locked());

    let hits = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_hits = Arc::clone(&hits);
    let server_recorded = Arc::clone(&recorded);
    let server = tokio::spawn(async move {
        loop {
            let (stream, request) = accept(&listener).await;
            server_recorded.lock().unwrap().push(request);
            server_hits.fetch_add(1, Ordering::SeqCst);
            reply(stream, 200, None, challenge_response(8, false).body).await;
        }
    });

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    runtime.plan().unwrap();
    assert!(runtime.lanes.answer.has_read());
    assert!(runtime.lanes.mine.has_read());
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    runtime.collect().await.unwrap();
    assert!(!runtime.lanes.answer.has_read());
    assert!(!runtime.lanes.mine.has_read());
    for lane in [LaneId::Answer, LaneId::Mine] {
        let observation = runtime
            .ctx
            .store
            .lane_observation(lane)
            .unwrap()
            .expect("coalesced observation");
        assert_eq!(observation["epoch"], 8);
        assert_eq!(observation["answered"], false);
    }
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    for owner in ["answer", "mine"] {
        let (in_flight, failures, category, last_success, local_next): (
            bool,
            i64,
            Option<String>,
            Option<i64>,
            i64,
        ) = db
            .query_row(
                "SELECT in_flight,failures,failure_category,last_success_at,local_next_at
                 FROM read_state WHERE owner=?1 AND purpose='discovery'
                   AND resource='challenge' AND retired=0",
                [owner],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert!(!in_flight, "{owner}");
        assert_eq!(failures, 0, "{owner}");
        assert!(category.is_none(), "{owner}");
        assert!(last_success.is_some(), "{owner}");
        assert_eq!(local_next, 0, "{owner}");
    }
    let answer_next = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    let mine_next = runtime.ctx.store.next_at(LaneId::Mine).unwrap();
    assert_eq!(answer_next, mine_next);
    assert!(answer_next > now());

    let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    let mine_assessment = status["lane_participation"]["mine"]["assessment"]
        .as_object()
        .expect("mine assessment object");
    for answer_only in [
        "observed_opportunities",
        "locally_eligible",
        "exclusion_reason",
    ] {
        assert!(
            !mine_assessment.contains_key(answer_only),
            "ordinary Mine assessment must omit Answer-only key {answer_only}: {mine_assessment:?}"
        );
    }

    let mut asymmetric = runtime.ctx.config.clone();
    asymmetric.capabilities.answer.timeouts.read_http_seconds = 30;
    asymmetric.capabilities.mine.timeouts.read_http_seconds = 120;
    asymmetric
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(3);
    asymmetric
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(3);
    std::fs::write(
        &runtime.ctx.config_path,
        toml::to_string(&asymmetric).unwrap(),
    )
    .unwrap();
    runtime.reload().unwrap();
    runtime
        .ctx
        .store
        .runtime_state(&runtime.ctx.config, false)
        .unwrap();
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    let before = hits.load(Ordering::SeqCst);
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 2);
    assert_eq!(hits.load(Ordering::SeqCst) - before, 2);
    runtime.collect().await.unwrap();

    let mut disabled = runtime.ctx.config.clone();
    disabled.capabilities.mine.timeouts.read_http_seconds = 30;
    disabled
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(2);
    disabled
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Bounded(2);
    disabled.runtime.coalesce_discovery = Some(false);
    std::fs::write(
        &runtime.ctx.config_path,
        toml::to_string(&disabled).unwrap(),
    )
    .unwrap();
    runtime.reload().unwrap();
    runtime
        .ctx
        .store
        .runtime_state(&runtime.ctx.config, false)
        .unwrap();
    assert_eq!(runtime.ctx.config.runtime.coalesce_discovery, Some(false));
    assert!(!runtime.ctx.config.runtime.effective_coalesce_discovery());
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    let before = hits.load(Ordering::SeqCst);
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 2);
    assert_eq!(hits.load(Ordering::SeqCst) - before, 2);
    runtime.collect().await.unwrap();

    let lines = recorded.lock().unwrap().clone();
    assert_eq!(lines.len(), 5);
    for line in lines {
        assert!(line.starts_with("GET "), "{line}");
        assert!(line.contains("/api/hosted/challenge"), "{line}");
    }
    server.abort();
    let _ = server.await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn coalesced_challenge_non_last_cancel_preserves_sibling_and_last_cancel_drains_restrictions()
{
    use crate::runtime::{AnswerServices, MineServices};
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 30;
    config.capabilities.mine.timeouts.read_http_seconds = 30;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    assert!(runtime.ctx.answer_mine_phase_locked());
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(runtime.ctx.physical_challenges[0].subscribers.len(), 2);
    assert!(runtime.lanes.answer.has_read());
    assert!(runtime.lanes.mine.has_read());

    let (mut stream, request) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("challenge request");
    assert!(request.starts_with("GET "), "{request}");
    assert!(request.contains("/api/hosted/challenge"), "{request}");
    let before = now();
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.ctx.physical_challenges[0]
            .header_restrictions
            .wait_recorded(),
    )
    .await
    .expect("header restriction was not recorded");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    {
        let mut answer_services = AnswerServices::new(&mut runtime.ctx);
        runtime
            .lanes
            .answer
            .cancel(&mut answer_services, deadline)
            .await
            .unwrap();
    }
    assert!(!runtime.lanes.answer.has_read());
    assert!(runtime.lanes.mine.has_read());
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let answer_in_flight: bool = db
        .query_row(
            "SELECT in_flight FROM read_state WHERE owner='answer' AND purpose='discovery'
               AND resource='challenge' AND retired=0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!answer_in_flight);
    assert!(runtime.ctx.any_host_handles());
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(
        runtime.ctx.physical_challenges[0].subscribers,
        vec![LaneId::Mine]
    );
    assert!(!runtime.ctx.physical_challenges[0].restrictions_settled);

    let mine_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    {
        let mut mine_services = MineServices::new(&mut runtime.ctx);
        runtime
            .lanes
            .mine
            .cancel(&mut mine_services, mine_deadline)
            .await
            .unwrap();
    }
    drop(stream);
    assert!(!runtime.ctx.any_host_handles());
    assert!(!runtime.any_handles());
    assert!(runtime.ctx.physical_challenges.is_empty());
    let (mine_in_flight, mine_failures, mine_local_next, mine_cat): (
        bool,
        i64,
        i64,
        Option<String>,
    ) = db
        .query_row(
            "SELECT in_flight,failures,local_next_at,failure_category FROM read_state
             WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert!(!mine_in_flight);
    assert_eq!(mine_failures, 0);
    assert_eq!(mine_local_next, 0);
    assert!(mine_cat.is_none());
    let (minimum, not_before, basis): (Option<u64>, i64, String) = db
        .query_row(
            "SELECT server_minimum_seconds,not_before,basis FROM request_restrictions
             WHERE scope='account_authenticated' AND basis='server_retry_after'
             ORDER BY not_before DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(minimum, Some(45));
    assert_eq!(basis, "server_retry_after");
    assert!(not_before >= before + 45);
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
            .unwrap()
            >= before + 45
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn challenge_401_supersedes_racing_identity_and_credential_rotation_clears_denial() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let address = runtime.ctx.config.network.address.clone();
    let chain = runtime.ctx.config.network.chain.clone();

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.start_identity(LaneId::Answer).unwrap();
    let (identity_stream, identity_request) = accept(&listener).await;
    assert!(identity_request.starts_with("GET "), "{identity_request}");
    assert!(
        identity_request.contains("/api/hosted/me"),
        "{identity_request}"
    );
    runtime.plan().unwrap();
    let (challenge_stream, challenge_request) = accept(&listener).await;
    assert!(challenge_request.starts_with("GET "), "{challenge_request}");
    assert!(
        challenge_request.contains("/api/hosted/challenge"),
        "{challenge_request}"
    );

    reply(
        identity_stream,
        200,
        None,
        json!({"address":address,"chain_id":chain}),
    )
    .await;
    reply(challenge_stream, 401, None, json!({"error":"unauthorized"})).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let identity_done = runtime
                .ctx
                .identity
                .as_ref()
                .is_some_and(|read| read.flight.task.is_finished());
            let challenge_done = !runtime.ctx.physical_challenges.is_empty()
                && runtime
                    .ctx
                    .physical_challenges
                    .iter()
                    .all(|flight| flight.task.is_finished());
            if identity_done && challenge_done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("racing identity and challenge reads did not finish");

    runtime.collect().await.unwrap();
    assert!(
        runtime.ctx.permit.is_none(),
        "401 challenge must supersede racing identity 200"
    );
    assert!(runtime.ctx.challenge_auth_denied);
    assert!(runtime.ctx.identity.is_none());
    assert!(!runtime.permit_current().unwrap());
    assert!(!runtime.lanes.answer.has_read());
    let windows = runtime.ctx.protocol.delivery_windows_snapshot();
    let origin = &windows.window_15m.origins[0];
    assert_eq!(origin.requests, 1, "only the 401 was evaluated");
    assert_eq!(origin.successes, 0);

    let credential_file = runtime.ctx.config.network.credential_file.clone();
    let original = std::fs::read_to_string(&credential_file).unwrap();
    std::fs::write(&credential_file, format!("{original}\n")).unwrap();
    let epoch = runtime.ctx.authority_epoch;
    runtime.reload().unwrap();
    assert_eq!(runtime.ctx.authority_epoch, epoch);
    assert!(runtime.ctx.challenge_auth_denied);
    assert!(runtime.ctx.permit.is_none());

    std::fs::write(&credential_file, "pk_test_rotated_key").unwrap();
    runtime.reload().unwrap();
    assert_ne!(runtime.ctx.authority_epoch, epoch);
    assert!(!runtime.ctx.challenge_auth_denied);
    assert!(runtime.ctx.permit.is_none());

    runtime.start_identity(LaneId::Answer).unwrap();
    let (refresh_stream, refresh_request) = accept(&listener).await;
    assert!(
        refresh_request.contains("/api/hosted/me"),
        "{refresh_request}"
    );
    reply(
        refresh_stream,
        200,
        None,
        json!({"address":address,"chain_id":chain}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if runtime
                .ctx
                .identity
                .as_ref()
                .is_some_and(|read| read.flight.task.is_finished())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("refresh identity read did not finish");
    runtime.collect().await.unwrap();
    assert!(runtime.permit_current().unwrap());
    assert!(!runtime.ctx.challenge_auth_denied);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn idle_extension_requires_positive_completion_and_hot_reload_zero_withdraws_without_rebasing()
 {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 30;
    config.capabilities.mine.timeouts.read_http_seconds = 30;
    config.capabilities.answer.schedule.poll_seconds = 120;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 120;
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.mine.schedule.poll_seconds = 120;
    config
        .capabilities
        .mine
        .schedule
        .observation_max_age_seconds = 120;
    config.capabilities.mine.schedule.jitter_seconds = 0;
    config.capabilities.mine.schedule.each_epoch = true;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    assert!(runtime.ctx.answer_mine_phase_locked());

    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);
    let address = runtime.ctx.config.network.address.clone();
    let chain = runtime.ctx.config.network.chain.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, request) = accept(&listener).await;
            if request.contains("/api/hosted/me") {
                reply(
                    stream,
                    200,
                    None,
                    json!({"address":address,"chain_id":chain}),
                )
                .await;
                continue;
            }
            assert!(request.contains("/api/hosted/challenge"), "{request}");
            server_hits.fetch_add(1, Ordering::SeqCst);
            reply(stream, 200, None, challenge_response(12, true).body).await;
        }
    });

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    let launch = now();
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    runtime.collect().await.unwrap();
    assert!(!runtime.lanes.answer.has_read());
    assert!(!runtime.lanes.mine.has_read());
    let answer_first = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    let mine_first = runtime.ctx.store.next_at(LaneId::Mine).unwrap();
    assert_eq!(answer_first, mine_first);
    assert!(
        answer_first >= launch + 61 && answer_first <= launch + 63,
        "first deadline {answer_first} must stay at unextended base near {}",
        launch + 61
    );

    let revision = runtime.ctx.config.lane_revision(LaneId::Mine).unwrap();
    let control = runtime.ctx.store.control().unwrap();
    let mine_op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Mine,
            "12:mine-done",
            "prepared",
            &json!({}),
            control,
            &revision,
        )
        .unwrap();
    {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE operations SET state='completed' WHERE id=?1",
            [mine_op.id],
        )
        .unwrap();
    }

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    let launch = now();
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    runtime.collect().await.unwrap();
    let answer_extended = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    let mine_extended = runtime.ctx.store.next_at(LaneId::Mine).unwrap();
    assert_eq!(answer_extended, mine_extended);
    assert!(
        answer_extended >= launch + 75 && answer_extended <= launch + 77,
        "extended deadline {answer_extended} must be base+15 near {}",
        launch + 76
    );
    let base = answer_extended - 15;
    assert!(base >= launch + 60 && base <= launch + 62, "{base}");

    let mut tuned = runtime.ctx.config.clone();
    tuned.capabilities.answer.schedule.idle_extension_seconds = Some(0);
    std::fs::write(&runtime.ctx.config_path, toml::to_string(&tuned).unwrap()).unwrap();
    runtime.reload().unwrap();
    assert_eq!(
        runtime
            .ctx
            .config
            .capabilities
            .answer
            .schedule
            .idle_extension_seconds,
        Some(0)
    );
    assert_eq!(runtime.ctx.store.next_at(LaneId::Answer).unwrap(), base);
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Mine).unwrap(),
        mine_extended
    );

    let mut mine_toggled = runtime.ctx.config.clone();
    mine_toggled.capabilities.mine.schedule.each_epoch = false;
    std::fs::write(
        &runtime.ctx.config_path,
        toml::to_string(&mine_toggled).unwrap(),
    )
    .unwrap();
    runtime.reload().unwrap();
    assert_eq!(runtime.ctx.store.next_at(LaneId::Mine).unwrap(), base);
    assert_eq!(runtime.ctx.store.next_at(LaneId::Answer).unwrap(), base);

    server.abort();
    let _ = server.await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn idle_extension_bounds_for_invalidated_sibling_failed_discovery_and_mine_interval() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 30;
    config.capabilities.mine.timeouts.read_http_seconds = 30;
    config.capabilities.mine.schedule.each_epoch = true;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let (stream, request) = accept(&listener).await;
            if request.contains("/api/hosted/challenge") {
                let n = server_hits.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 2 {
                    reply(stream, 500, None, json!({"error": "upstream"})).await;
                } else {
                    reply(stream, 200, None, challenge_response(14, true).body).await;
                }
            }
        }
    });
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    let launch = now();
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE lane_control SET control_revision=control_revision+1 WHERE lane='mine'",
            [],
        )
        .unwrap();
    }
    runtime.collect().await.unwrap();
    let ans_next = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert!(
        ans_next >= launch + 60 && ans_next <= launch + 62,
        "invalidated shared Mine sibling must keep Answer at unextended base, got {ans_next}"
    );

    runtime
        .ctx
        .store
        .defer_until(LaneId::Answer, ans_next + 15)
        .unwrap();
    let ans_key = HostContext::discovery_key(LaneId::Answer);
    runtime.ctx.evaluate_read(&ans_key, false).unwrap();
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        ans_next,
        "failed discovery read must withdraw persisted idle extension back to base"
    );

    runtime.ctx.config.capabilities.mine.schedule.each_epoch = false;
    let t_now = now();
    runtime.ctx.ordinary_base_deadline[crate::runtime::registry::lane_index(LaneId::Mine)] =
        Some(t_now + 61);
    {
        let db =
            rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine:participation', ?1)",
            [t_now + 63],
        )
        .unwrap();
        let revision = runtime.ctx.config.lane_revision(LaneId::Mine).unwrap();
        let op = runtime
            .ctx
            .store
            .seed_operation_for_test(
                LaneId::Mine,
                "14:done",
                "prepared",
                &json!({"solver":{"kind":"mine","epoch":14}}),
                runtime.ctx.store.control().unwrap(),
                &revision,
            )
            .unwrap();
        db.execute(
            "UPDATE operations SET state='completed' WHERE id=?1",
            [op.id],
        )
        .unwrap();
        let stamp = runtime.ctx.admission_stamp(LaneId::Mine).unwrap();
        runtime
            .ctx
            .store
            .record_lane_participation(
                LaneId::Mine,
                &stamp,
                &json!({"source":"validated_challenge","observed_at":t_now,"valid_until":t_now + 120}),
            )
            .unwrap();
        runtime
            .ctx
            .store
            .reset_read(&HostContext::discovery_key(LaneId::Mine))
            .unwrap();
    }
    let ch14 = parse_challenge(&challenge_response(14, true)).unwrap();
    let obs = Observation {
        stamp: runtime.ctx.admission_stamp(LaneId::Mine).unwrap(),
        admit_before: Instant::now() + Duration::from_secs(120),
        admit_before_unix: t_now + 120,
    };
    let ext = runtime
        .ctx
        .evaluate_mine_idle_extension(&ch14, &obs, "mine:poll", t_now - 3)
        .unwrap();
    assert!(
        ext <= 2,
        "interval Mine ext must respect participation_next_at - actual_base_deadline (<= 2s), got {ext}"
    );

    server.abort();
    let _ = server.await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn judge_idle_extension_grants_only_on_atomic_empty_offset_zero_and_rejects_nonempty_or_resumed_cursor()
 {
    let judge_config = |base_url: String| {
        let mut config = Config::default();
        config.network.base_url = base_url;
        config.capabilities.judge.mode = Mode::Active;
        config.capabilities.answer.mode = Mode::Off;
        config.capabilities.mine.mode = Mode::Off;
        config.capabilities.judge.timeouts.read_http_seconds = 30;
        config.capabilities.judge.schedule.poll_seconds = 120;
        config
            .capabilities
            .judge
            .schedule
            .observation_max_age_seconds = 120;
        config.capabilities.judge.schedule.jitter_seconds = 0;
        config
    };

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = judge_config(format!("http://{}", listener.local_addr().unwrap()));
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let body = json!({
            "assignments": [{
                "answer_txid": format!("{:064x}", 1),
                "answer_epoch": 12,
                "answer": "hello w",
                "words": ["w"],
                "min_chars": 4,
                "max_chars": 50,
            }],
            "has_more": false,
            "offset": 0,
        });
        let server = tokio::spawn(async move {
            let (stream, request) = accept(&listener).await;
            assert!(request.contains("/api/hosted/assignments"), "{request}");
            assert!(request.contains("offset=0"), "{request}");
            reply(stream, 200, None, body).await;
        });
        let launch = now();
        runtime.plan().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                runtime.collect().await.unwrap();
                if !runtime.lanes.judge.busy() && runtime.ctx.identity.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.await.unwrap();
        let next = runtime.ctx.store.next_at(LaneId::Judge).unwrap();
        assert!(
            next <= launch + 62,
            "non-empty page must not extend: {next}"
        );
        runtime.shutdown().await.unwrap();
    }

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = judge_config(format!("http://{}", listener.local_addr().unwrap()));
        let (_temp, mut runtime, _stop) = fixture_with(config);
        let body = json!({"assignments":[],"has_more":false,"offset":0});
        let server = tokio::spawn(async move {
            let (stream, request) = accept(&listener).await;
            assert!(request.contains("/api/hosted/assignments"), "{request}");
            assert!(request.contains("offset=0"), "{request}");
            reply(stream, 200, None, body).await;
        });
        let launch = now();
        runtime.plan().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                runtime.collect().await.unwrap();
                if !runtime.lanes.judge.busy() && runtime.ctx.identity.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.await.unwrap();
        let next = runtime.ctx.store.next_at(LaneId::Judge).unwrap();
        assert!(
            next >= launch + 75 && next <= launch + 77,
            "atomic empty offset-0 should extend by 15s: {next}"
        );
        runtime.shutdown().await.unwrap();
    }

    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = judge_config(format!("http://{}", listener.local_addr().unwrap()));
        let (_temp, mut runtime, _stop) = fixture_with(config);
        runtime.ctx.store.set_judge_inventory_offset(100).unwrap();
        let body = json!({"assignments":[],"has_more":false,"offset":100});
        let server = tokio::spawn(async move {
            let (stream, request) = accept(&listener).await;
            assert!(request.contains("/api/hosted/assignments"), "{request}");
            assert!(request.contains("offset=100"), "{request}");
            reply(stream, 200, None, body).await;
        });
        let launch = now();
        runtime.plan().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                runtime.collect().await.unwrap();
                if !runtime.lanes.judge.busy() && runtime.ctx.identity.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.await.unwrap();
        let next = runtime.ctx.store.next_at(LaneId::Judge).unwrap();
        assert!(
            next <= launch + 62,
            "resumed cursor > 0 must not extend: {next}"
        );
        runtime.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn targeted_read_withdraws_active_idle_extension_without_granting_one() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 30;
    config.capabilities.answer.schedule.poll_seconds = 120;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 120;
    config.capabilities.answer.schedule.jitter_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(config);

    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);
    let address = runtime.ctx.config.network.address.clone();
    let chain = runtime.ctx.config.network.chain.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, request) = accept(&listener).await;
            if request.contains("/api/hosted/me") {
                reply(
                    stream,
                    200,
                    None,
                    json!({"address":address,"chain_id":chain}),
                )
                .await;
            } else if request.contains("/api/hosted/challenge") {
                let index = server_hits.fetch_add(1, Ordering::SeqCst);
                let response = if index == 0 {
                    challenge_response(12, true)
                } else {
                    challenge_response(13, false)
                };
                reply(stream, 200, None, response.body).await;
            } else {
                reply(stream, 404, None, json!({"error":"unexpected"})).await;
            }
        }
    });

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    let launch = now();
    runtime.plan().unwrap();
    wait_challenge_flight_tasks(&runtime).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    runtime.collect().await.unwrap();
    let extended = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
    assert!(
        extended >= launch + 75 && extended <= launch + 77,
        "ordinary idle poll should extend: {extended}"
    );
    let base = extended - 15;

    let epoch13 = parse_challenge(&challenge_response(13, false)).unwrap();
    let input =
        serde_json::to_value(runtime.challenge_input(LaneId::Answer, &epoch13).unwrap()).unwrap();
    let revision = runtime.ctx.config.lane_revision(LaneId::Answer).unwrap();
    runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "13:draft",
            "prepared",
            &input,
            runtime.ctx.store.control().unwrap(),
            &revision,
        )
        .unwrap();
    runtime.plan().unwrap();
    assert!(runtime.lanes.answer.has_read());
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            runtime.collect().await.unwrap();
            if !runtime.lanes.answer.has_read() && runtime.ctx.identity.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        base,
        "targeted answered=false must withdraw to the base deadline without rebasing"
    );
    let observation = runtime
        .ctx
        .store
        .lane_observation(LaneId::Answer)
        .unwrap()
        .expect("targeted observation");
    assert_eq!(observation["epoch"], 13);
    assert_eq!(observation["answered"], false);

    server.abort();
    let _ = server.await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancel_ordinary_challenge_ingest_failure_keeps_fence_poisoned_and_retains_flight() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let fence = Arc::clone(runtime.ctx.protocol.origin_router().fence());
    let initial_token = fence.capture_token();

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);

    let (mut stream, _request) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("challenge request");
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.ctx.physical_challenges[0]
            .header_restrictions
            .wait_recorded(),
    )
    .await
    .expect("header restriction recorded");

    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_restriction_ingest BEFORE INSERT ON request_restrictions
         BEGIN SELECT RAISE(ABORT, 'injected restriction ingest failure'); END;",
    )
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let cancel_err = {
        let mut answer_services = AnswerServices::new(&mut runtime.ctx);
        runtime
            .lanes
            .answer
            .cancel(&mut answer_services, deadline)
            .await
    };
    drop(stream);
    assert!(
        cancel_err.is_err(),
        "cancel must surface restriction ingest failure"
    );
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert!(!runtime.ctx.physical_challenges[0].restrictions_settled);
    assert!(
        runtime.ctx.physical_challenges[0]
            .header_restrictions
            .ingest_failed()
    );
    assert!(
        !fence.secondary_attempt_allowed(initial_token),
        "fence must remain revoked and unacknowledged after failed restriction ingest"
    );
    let fresh_token = fence.capture_token();
    assert!(
        !fence.secondary_attempt_allowed(fresh_token),
        "pending_restrictions must remain nonzero after failed ingest fallback"
    );

    db.execute_batch("DROP TRIGGER reject_restriction_ingest;")
        .unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancel_ordinary_challenge_assembled_429_ingest_failure_retains_flight_and_poisoned_fence()
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let fence = Arc::clone(runtime.ctx.protocol.origin_router().fence());
    let initial_token = fence.capture_token();

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);

    let (stream, _request) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("challenge request");
    reply(stream, 429, Some(45), json!({"error": "rate_limited"})).await;
    wait_challenge_flight_tasks(&runtime).await;

    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_restriction_ingest_assembled BEFORE INSERT ON request_restrictions
         BEGIN SELECT RAISE(ABORT, 'injected assembled restriction ingest failure'); END;",
    )
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let cancel_err = {
        let mut answer_services = AnswerServices::new(&mut runtime.ctx);
        runtime
            .lanes
            .answer
            .cancel(&mut answer_services, deadline)
            .await
    };
    assert!(
        cancel_err.is_err(),
        "cancel on assembled 429 with failed restriction ingest must return error"
    );
    assert_eq!(
        runtime.ctx.physical_challenges.len(),
        1,
        "flight ownership must be retained when assembled restriction ingest fails"
    );
    assert!(!runtime.ctx.physical_challenges[0].restrictions_settled);
    assert!(
        runtime.ctx.physical_challenges[0]
            .header_restrictions
            .ingest_failed()
    );
    assert!(
        !fence.secondary_attempt_allowed(initial_token),
        "fence must remain poisoned for prior tokens"
    );
    assert!(
        !fence.secondary_attempt_allowed(fence.capture_token()),
        "fence must remain unacknowledged for fresh tokens"
    );

    db.execute_batch("DROP TRIGGER reject_restriction_ingest_assembled;")
        .unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn drain_and_settle_unstopped_producer_never_acknowledges_fence_or_discards_late_evidence() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let fence = Arc::clone(runtime.ctx.protocol.origin_router().fence());

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    let slot = runtime.ctx.physical_challenges[0]
        .header_restrictions
        .clone();

    let (mut stream, _request) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("challenge request");

    runtime
        .ctx
        .drain_and_settle_header_restrictions(&slot, false)
        .unwrap();
    assert!(!slot.ingest_failed());

    let before = now();
    stream
        .write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), slot.wait_recorded())
        .await
        .expect("header restriction recorded");
    assert!(
        !fence.secondary_attempt_allowed(fence.capture_token()),
        "recorded restriction must fence secondary attempts"
    );

    runtime
        .ctx
        .drain_and_settle_header_restrictions(&slot, false)
        .unwrap();
    assert!(slot.ingest_failed());
    assert!(
        runtime
            .ctx
            .store
            .request_not_before(&runtime.ctx.config, Endpoint::Challenge, None)
            .unwrap()
            >= before + 55,
        "late evidence must be persisted rather than discarded"
    );
    assert!(
        !fence.secondary_attempt_allowed(fence.capture_token()),
        "unstopped producer settlement with evidence must remain fail-closed"
    );

    drop(stream);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn active_solo_challenge_rejoins_then_keeps_shared_cadence_across_successes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Off;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 150;
    config
        .capabilities
        .mine
        .schedule
        .observation_max_age_seconds = 150;
    config.capabilities.mine.schedule.each_epoch = true;
    config.capabilities.answer.schedule.idle_extension_seconds = Some(15);
    config.capabilities.mine.schedule.idle_extension_seconds = Some(15);
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let lanes = [LaneId::Answer, LaneId::Mine];
    let mine_key = HostContext::discovery_key(LaneId::Mine);
    runtime
        .ctx
        .store
        .read_finished(&mine_key, Some(200), None)
        .unwrap();
    runtime.ctx.store.reset_read(&mine_key).unwrap();
    let peer_due = now() + 15;
    runtime
        .ctx
        .store
        .defer_until(LaneId::Mine, peer_due)
        .unwrap();
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();

    for cycle in 0..5 {
        for lane in lanes {
            if runtime.ctx.discovery_allowed(lane).unwrap() {
                runtime.ctx.stage_ordinary_challenge(lane);
            }
        }
        runtime.flush_staged_ordinary_challenge().unwrap();
        assert_eq!(runtime.ctx.physical_challenges.len(), 1);
        let subscribers = &runtime.ctx.physical_challenges[0].subscribers;
        let expected = if cycle == 0 { &lanes[..1] } else { &lanes[..] };
        assert_eq!(subscribers, expected);
        let launch_base = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
        let (stream, request) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
            .await
            .expect("challenge request");
        assert!(request.contains("/challenge"));
        reply(stream, 200, None, challenge_response(222, true).body).await;
        wait_challenge_flight_tasks(&runtime).await;
        if cycle == 4 {
            // Model subscribers straddling the base: only Mine will re-anchor.
            let delay = runtime
                .ctx
                .ordinary_discovery_delay(LaneId::Mine, "challenge:poll");
            let anchor = now() - crate::decision::pacing::sat_i64(delay) - 1;
            for (lane, offset) in [(LaneId::Answer, 5), (LaneId::Mine, -1)] {
                runtime
                    .ctx
                    .persist_ordinary_discovery_base(lane, anchor + offset, "challenge:poll")
                    .unwrap();
            }
        }
        runtime.collect().await.unwrap();
        let next = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
        assert_eq!(next, runtime.ctx.store.next_at(LaneId::Mine).unwrap());
        if cycle == 0 {
            assert_eq!(
                next, peer_due,
                "do not add the solo extension to Mine's deadline"
            );
        } else if cycle == 4 {
            assert!(next >= launch_base, "both subscribers must re-anchor");
            break;
        } else {
            assert_eq!(
                next, launch_base,
                "a previous success cannot shorten cycle {cycle}"
            );
        }

        // Advance to the actual joint deadline, aging both successes equally.
        // Mine has no completed work, so the shared minimum extension is zero.
        let elapsed = next - now();
        db.execute(
            "UPDATE schedule SET next_at=next_at-?1 WHERE kind IN ('answer','mine')",
            [elapsed],
        )
        .unwrap();
        db.execute(
            "UPDATE read_state SET last_success_at=last_success_at-?1
             WHERE purpose='discovery' AND resource='challenge'",
            [elapsed],
        )
        .unwrap();
    }
    // Answer earns an extension while Mine backs off. A recovering Mine with
    // no completed work now owns the earlier deadline, not the later one.
    runtime.ctx.store.fail_read(&mine_key, 60, 60, 0).unwrap();
    for lane in lanes {
        if lane == LaneId::Mine {
            runtime.ctx.store.reset_read(&mine_key).unwrap();
        }
        runtime.ctx.store.defer_until(lane, 0).unwrap();
        runtime.ctx.stage_ordinary_challenge(lane);
        runtime.flush_staged_ordinary_challenge().unwrap();
        let (stream, _) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
            .await
            .unwrap();
        reply(stream, 200, None, challenge_response(222, true).body).await;
        wait_challenge_flight_tasks(&runtime).await;
        runtime.collect().await.unwrap();
        let base =
            runtime.ctx.ordinary_base_deadline[crate::runtime::registry::lane_index(lane)].unwrap();
        let next = runtime.ctx.store.next_at(LaneId::Answer).unwrap();
        if lane == LaneId::Answer {
            assert_eq!(next, base + 15);
        } else {
            assert_eq!(next, base, "recovery should not require another solo poll");
        }
    }
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn idle_polling_requires_a_later_success_for_the_same_model_work() {
    let mut config = Config::default();
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.judge.mode = Mode::Active;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let generation = runtime.ctx.store.control().unwrap().generation;
    for lane in [LaneId::Answer, LaneId::Judge] {
        let (key, epoch, work) = match lane {
            LaneId::Answer => ("42:prompt".to_owned(), Some(42), Some((42, "prompt"))),
            LaneId::Judge => (format!("{:064x}", 42), None, None),
            LaneId::Mine => unreachable!(),
        };
        let insert = |state: &str, work_key: &str| {
            db.execute(
                "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at)
                 VALUES(?1,?2,?3,'{}',?4,1,?5,?5)",
                rusqlite::params![lane.as_str(), work_key, state, generation, now()],
            )
            .unwrap();
            db.last_insert_rowid()
        };
        let assert_idle = |eligible| {
            assert_eq!(
                !runtime
                    .ctx
                    .store
                    .lane_has_ordinary_idle_blockers(lane, epoch)
                    .unwrap(),
                eligible
            );
            assert_eq!(
                runtime
                    .ctx
                    .store
                    .lane_scheduled_idle_operations_clear(&runtime.ctx.config, lane, work, now())
                    .unwrap(),
                eligible
            );
        };
        insert("final", &key);
        let retry = insert("retry_model", &key);
        insert("final", "42:other");
        insert("rejected", &key);
        assert_idle(false);
        insert("final", &key);
        assert_idle(true);
        for state in ["model_unknown", "generating", "loop_active", "prepared"] {
            db.execute(
                "UPDATE operations SET state=?1 WHERE id=?2",
                rusqlite::params![state, retry],
            )
            .unwrap();
            assert_idle(false);
        }
        db.execute(
            "UPDATE operations SET state='retry_model' WHERE id=?1",
            [retry],
        )
        .unwrap();
        insert("retry_model", &key);
        assert_idle(false);
    }
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase_locked_answer_and_mine_reconverge_after_independent_backoff_drift() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::ReadOnly;
    config.capabilities.mine.mode = Mode::ReadOnly;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 90;
    config.capabilities.mine.timeouts.read_http_seconds = 90;
    let (_temp, mut runtime, _stop) = fixture_with(config);
    assert!(runtime.ctx.answer_mine_phase_locked());

    let mine_key = HostContext::discovery_key(LaneId::Mine);
    runtime
        .ctx
        .store
        .read_finished(&mine_key, Some(200), None)
        .unwrap();
    runtime.ctx.store.reset_read(&mine_key).unwrap();
    let mine_target = now() + 25;
    runtime
        .ctx
        .store
        .defer_until(LaneId::Mine, mine_target)
        .unwrap();
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();

    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(
        runtime.ctx.physical_challenges[0].subscribers,
        vec![LaneId::Answer]
    );

    let body = challenge_response(222, true).body;
    let (stream, _req) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("solo answer request");
    reply(stream, 200, None, body.clone()).await;

    let deadline = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let answer_next = runtime
        .ctx
        .store
        .discovery_next_at(
            &runtime.ctx.config,
            LaneId::Answer,
            &runtime
                .ctx
                .store
                .read_backoff(&HostContext::discovery_key(LaneId::Answer))
                .unwrap(),
        )
        .unwrap();
    let mine_next = runtime
        .ctx
        .store
        .discovery_next_at(
            &runtime.ctx.config,
            LaneId::Mine,
            &runtime.ctx.store.read_backoff(&mine_key).unwrap(),
        )
        .unwrap();
    assert_eq!(answer_next, mine_next);
    assert_eq!(answer_next, mine_target);

    runtime.ctx.store.fail_read(&mine_key, 15, 60, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.plan().unwrap();
    let (stream2, _req2) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("second solo answer request");
    reply(stream2, 200, None, body).await;
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline2 {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let answer_after_peer_fail = runtime
        .ctx
        .store
        .discovery_next_at(
            &runtime.ctx.config,
            LaneId::Answer,
            &runtime
                .ctx
                .store
                .read_backoff(&HostContext::discovery_key(LaneId::Answer))
                .unwrap(),
        )
        .unwrap();
    assert!(
        answer_after_peer_fail >= now() + 50,
        "must keep own normal cadence when sibling is backed off, got {answer_after_peer_fail}"
    );

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn wave4_ordinary_failure_overlay_keeps_targeted_at_configured_and_ordinary_at_raised_base() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::ReadOnly;
    config.capabilities.mine.mode = Mode::Off;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.schedule.poll_seconds = 120;
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 120;
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(30);
    config
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(120);
    let (_temp, mut runtime, _stop) = fixture_with(config);
    let key = HostContext::discovery_key(LaneId::Answer);

    runtime.ctx.store.fail_read(&key, 30, 120, 0).unwrap();
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let failed_at = now() - 35;
    db.execute(
        "UPDATE read_state SET last_failure_at=?1, local_next_at=?2 WHERE owner='answer' AND purpose='discovery'",
        [failed_at, failed_at + 31],
    )
    .unwrap();
    let backoff = runtime.ctx.store.read_backoff(&key).unwrap();
    let targeted_next = runtime
        .ctx
        .store
        .discovery_next_at(&runtime.ctx.config, LaneId::Answer, &backoff)
        .unwrap();
    let ordinary_next = runtime
        .ctx
        .store
        .ordinary_discovery_next_at(&runtime.ctx.config, LaneId::Answer, &backoff, now())
        .unwrap();
    assert_eq!(targeted_next, failed_at + 31);
    assert_eq!(ordinary_next, failed_at + 61);
    assert!(
        targeted_next <= now(),
        "targeted refresh must be due at +31s"
    );
    assert!(
        ordinary_next > now(),
        "ordinary discovery must remain gated until +61s"
    );
    assert!(!runtime.discovery_allowed(LaneId::Answer).unwrap());
    let status = runtime.ctx.store.status(&runtime.ctx.config).unwrap();
    assert_eq!(status["work"]["answer"]["next_at"], ordinary_next);

    for bad_anchor in [None, Some(-5), Some(now() + 300)] {
        db.execute(
            "UPDATE read_state SET last_failure_at=?1 WHERE owner='answer' AND purpose='discovery'",
            rusqlite::params![bad_anchor],
        )
        .unwrap();
        let bad_backoff = runtime.ctx.store.read_backoff(&key).unwrap();
        let eff = runtime
            .ctx
            .store
            .ordinary_discovery_next_at(&runtime.ctx.config, LaneId::Answer, &bad_backoff, now())
            .unwrap();
        assert_eq!(
            eff, targeted_next,
            "bad anchor {bad_anchor:?} must fall back to mandatory floor"
        );
    }

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn wave4_shared_retry_phase_converges_dual_ordinary_failure_and_excludes_asymmetry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::ReadOnly;
    config.capabilities.mine.mode = Mode::ReadOnly;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 60;
    config.capabilities.mine.timeouts.read_http_seconds = 60;
    config.capabilities.answer.schedule.jitter_seconds = 10;
    config.capabilities.mine.schedule.jitter_seconds = 10;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(30);
    config.capabilities.mine.schedule.discovery_retry_seconds = Some(30);
    config
        .capabilities
        .answer
        .schedule
        .discovery_backoff_max_seconds = Some(120);
    config
        .capabilities
        .mine
        .schedule
        .discovery_backoff_max_seconds = Some(120);
    let (_temp, mut runtime, _stop) = fixture_with(config);
    assert!(runtime.ctx.answer_mine_phase_locked());

    runtime.plan().unwrap();
    assert_eq!(runtime.ctx.physical_challenges.len(), 1);
    assert_eq!(
        runtime.ctx.physical_challenges[0].subscribers,
        vec![LaneId::Answer, LaneId::Mine]
    );
    let (stream, _) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("coalesced dual ordinary request");
    reply(stream, 503, None, json!({"error": "unavailable"})).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ans_key = HostContext::discovery_key(LaneId::Answer);
    let mine_key = HostContext::discovery_key(LaneId::Mine);
    let ans_b = runtime.ctx.store.read_backoff(&ans_key).unwrap();
    let mine_b = runtime.ctx.store.read_backoff(&mine_key).unwrap();
    assert_eq!(ans_b.failures, 1);
    assert_eq!(mine_b.failures, 1);
    assert_eq!(
        ans_b.next_at, mine_b.next_at,
        "shared retry phase must converge dual ordinary failure deadlines"
    );
    let ans_ord = runtime
        .ctx
        .ordinary_discovery_next_at(LaneId::Answer, &ans_b)
        .unwrap();
    let mine_ord = runtime
        .ctx
        .ordinary_discovery_next_at(LaneId::Mine, &mine_b)
        .unwrap();
    assert_eq!(ans_ord, mine_ord);

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn wave4_mixed_targeted_and_ordinary_challenge_join_into_one_physical_get_with_isolated_semantics()
 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    config.capabilities.answer.mode = Mode::Active;
    config.capabilities.mine.mode = Mode::ReadOnly;
    config.capabilities.judge.mode = Mode::Off;
    config.capabilities.answer.timeouts.read_http_seconds = 60;
    config.capabilities.mine.timeouts.read_http_seconds = 60;
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.mine.schedule.jitter_seconds = 0;
    config.capabilities.answer.schedule.poll_seconds = 120;
    config.capabilities.mine.schedule.poll_seconds = 120;
    let (_temp, mut runtime, _stop) = fixture_with(config);

    let ans_future = now() + 500;
    runtime
        .ctx
        .store
        .defer_until(LaneId::Answer, ans_future)
        .unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();

    let rev = runtime.ctx.config.lane_revision(LaneId::Answer).unwrap();
    let control = runtime.ctx.store.control().unwrap();
    let payload = json!({
        "epoch": 225,
        "fingerprint": "fp-225",
        "answer": "burn this valid answer text with enough length"
    });
    let _op = runtime
        .ctx
        .store
        .seed_operation_for_test(
            LaneId::Answer,
            "epoch-225:fp-225",
            "prepared",
            &payload,
            control,
            &rev,
        )
        .unwrap();

    runtime.plan().unwrap();
    assert_eq!(
        runtime.ctx.physical_challenges.len(),
        1,
        "targeted Answer + ordinary Mine must coalesce into one physical /challenge GET"
    );
    assert_eq!(
        runtime.ctx.physical_challenges[0].subscribers,
        vec![LaneId::Answer, LaneId::Mine]
    );

    let (stream, req) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
        .await
        .expect("single coalesced GET /challenge");
    assert!(req.contains("/challenge"), "{req}");
    reply(
        stream,
        200,
        None,
        json!({
            "epoch": 225,
            "words": ["burn"],
            "min_chars": 4,
            "max_chars": 100,
            "answered": false,
            "fingerprint": "fp-225"
        }),
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap(),
        ans_future,
        "targeted join must not advance Answer's ordinary schedule"
    );
    assert!(
        runtime.ctx.store.next_at(LaneId::Mine).unwrap() > now() + 40,
        "ordinary Mine subscriber must advance Mine's ordinary schedule"
    );

    let snap = runtime
        .ctx
        .request_activity_snapshot()
        .expect("controller request_activity snapshot");
    let ch_disc = snap
        .window_15m
        .rows
        .iter()
        .find(|r| r.kind == "challenge_discovery")
        .expect("challenge_discovery row");
    let ch_tgt = snap
        .window_15m
        .rows
        .iter()
        .find(|r| r.kind == "challenge_target")
        .expect("challenge_target row");
    assert_eq!(ch_disc.logical, 1);
    assert_eq!(ch_tgt.logical, 1);
    assert_eq!(ch_disc.dispatches + ch_tgt.dispatches, 1);
    assert_eq!(ch_disc.joined + ch_tgt.joined, 1);

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn wave6_causal_wake_and_scheduled_idle_grant_revocation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.mine.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    cfg.capabilities.mine.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.answer.schedule.jitter_seconds = 0;
    cfg.capabilities.mine.schedule.jitter_seconds = 0;
    cfg.capabilities.mine.schedule.each_epoch = true;
    cfg.capabilities.judge.schedule.jitter_seconds = 0;
    let (_temp, mut runtime, _stop) = fixture_with(cfg);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let auth_epoch = runtime.ctx.authority_epoch;
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("UPDATE lane_control SET paused=0", []).unwrap();

    let body = json!({
        "epoch": 223,
        "answered": true,
        "words": ["alpha", "beta", "gamma"],
        "min_chars": 10,
        "max_chars": 200
    });
    let fp_223 = crate::protocol::parse_challenge(&Response {
        status: 200,
        body: body.clone(),
        retry_after_seconds: None,
        read_failure: None,
    })
    .unwrap()
    .fingerprint;
    let wk_223 = format!("223:{fp_223}");
    let mine_tx = format!("{:064x}", 801);
    let t0 = now();
    let ctrl_gen = runtime.ctx.store.control().unwrap().generation;
    db.execute(
        "INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
         VALUES (799, 'answer', '222:old', NULL, 'retry_model', '{}', ?1, ?1, ?2, 1),
                (800, 'answer', '222:old', NULL, 'final', '{}', ?1, ?1, ?2, 1),
                (801, 'mine', ?3, ?4, 'confirmed', '{}', ?1, ?1, ?2, 1)",
        rusqlite::params![t0 - 10, ctrl_gen, wk_223, mine_tx],
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (stream, _req) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
            .await
            .unwrap();
        reply(stream, 200, None, body).await;
    });

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    runtime
        .ctx
        .store
        .defer_until(LaneId::Judge, t0 + 500)
        .unwrap();
    runtime.ctx.stage_ordinary_challenge(LaneId::Answer);
    runtime.ctx.stage_ordinary_challenge(LaneId::Mine);
    runtime.flush_staged_ordinary_challenge().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.await.unwrap();

    let ans_idx = crate::runtime::registry::lane_index(LaneId::Answer);
    let min_idx = crate::runtime::registry::lane_index(LaneId::Mine);
    let ans_grant = runtime.ctx.scheduled_idle[ans_idx]
        .as_ref()
        .expect("Answer paired scheduled_idle grant");
    let min_grant = runtime.ctx.scheduled_idle[min_idx]
        .as_ref()
        .expect("Mine paired scheduled_idle grant");
    assert!(ans_grant.paired && min_grant.paired);
    assert_eq!(ans_grant.wake_at, min_grant.wake_at);
    assert!(ans_grant.wake_at > ans_grant.ordinary_at);
    assert!(
        runtime.ctx.pending_wakes.is_empty(),
        "initial startup challenge baseline must not fire a causal wake"
    );

    let judge_stamp = crate::store::AdmissionStampSnapshot {
        account_generation: ctrl_gen,
        lane_control_revision: runtime
            .ctx
            .store
            .lane_control(LaneId::Judge)
            .unwrap()
            .control_revision,
        authority_epoch: auth_epoch,
        lane_config_revision: runtime.ctx.config.lane_revision(LaneId::Judge).unwrap(),
    };
    let assign_224 = crate::protocol::Assignment {
        id: "tx-224".into(),
        epoch: 224,
        answer: "answer".into(),
        words: vec!["alpha".into()],
        author: None,
        author_prior: Default::default(),
    };
    runtime
        .ctx
        .on_validated_assignment_observed(&assign_224, t0 + 1, 10, &judge_stamp);
    assert_eq!(runtime.ctx.pending_wakes.len(), 1);
    runtime.apply_pending_causal_wakes().unwrap();
    assert!(
        runtime.ctx.scheduled_idle[ans_idx].is_none(),
        "causal wake must revoke Answer scheduled_idle"
    );
    assert!(
        runtime.ctx.scheduled_idle[min_idx].is_none(),
        "causal wake must revoke Mine scheduled_idle"
    );
    assert!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap() <= now() + 1,
        "causal wake must pull ordinary schedule earlier without hard floors"
    );
    runtime
        .ctx
        .store
        .defer_until(LaneId::Answer, now() + 120)
        .unwrap();
    let assign_225 = crate::protocol::Assignment {
        id: "tx-225".into(),
        epoch: 225,
        answer: "answer".into(),
        words: vec!["alpha".into()],
        author: None,
        author_prior: Default::default(),
    };
    runtime
        .ctx
        .on_validated_assignment_observed(&assign_225, now(), 11, &judge_stamp);
    runtime.apply_pending_causal_wakes().unwrap();
    assert!(
        runtime.ctx.store.next_at(LaneId::Answer).unwrap() >= now() + 100,
        "causal wake rate limit (1 per 30s per destination) must prevent immediate second acceleration"
    );

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn wave6_epoch_223_same_epoch_answered_true_to_false_regression() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{}", listener.local_addr().unwrap());
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.mine.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    cfg.capabilities.mine.schedule.poll_seconds = 300;
    cfg.capabilities.answer.schedule.jitter_seconds = 0;
    cfg.capabilities.mine.schedule.jitter_seconds = 0;
    cfg.capabilities.mine.schedule.each_epoch = true;
    let (_temp, mut runtime, _stop) = fixture_with(cfg);
    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let auth_epoch = runtime.ctx.authority_epoch;
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("UPDATE lane_control SET paused=0", []).unwrap();

    let t0 = now();
    let ctrl_gen = runtime.ctx.store.control().unwrap().generation;
    let body_true = json!({
        "epoch": 223,
        "answered": true,
        "words": ["alpha", "beta", "gamma"],
        "min_chars": 10,
        "max_chars": 200
    });
    let body_false = json!({
        "epoch": 223,
        "answered": false,
        "words": ["alpha", "beta", "gamma"],
        "min_chars": 10,
        "max_chars": 200
    });
    let fp_223 = crate::protocol::parse_challenge(&Response {
        status: 200,
        body: body_true.clone(),
        retry_after_seconds: None,
        read_failure: None,
    })
    .unwrap()
    .fingerprint;
    let wk_223 = format!("223:{fp_223}");
    let ans_tx = format!("{:064x}", 901);
    let mine_tx = format!("{:064x}", 902);
    db.execute(
        "INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
         VALUES (901, 'answer', ?3, ?4, 'confirmed', '{}', ?1, ?1, ?2, 1),
                (902, 'mine', ?3, ?5, 'confirmed', '{}', ?1, ?1, ?2, 1)",
        rusqlite::params![t0 - 20, ctrl_gen, wk_223, ans_tx, mine_tx],
    )
    .unwrap();
    assert!(
        !runtime
            .ctx
            .store
            .lane_scheduled_idle_operations_clear(
                &runtime.ctx.config,
                LaneId::Answer,
                Some((223, "wrong-fingerprint")),
                t0
            )
            .unwrap()
    );
    db.execute(
        "INSERT INTO read_state (owner, purpose, resource, retired, server_not_before, retained_conservative_floor)
         VALUES ('answer', 'receipt', 'tx-901', 0, ?1, ?2)",
        rusqlite::params![t0 + 500, t0 + 400],
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (s1, _r1) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
            .await
            .unwrap();
        reply(s1, 200, None, body_true).await;
        let (s2, _r2) = tokio::time::timeout(Duration::from_secs(5), accept(&listener))
            .await
            .unwrap();
        reply(s2, 200, None, body_false).await;
    });

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    runtime.ctx.stage_ordinary_challenge(LaneId::Answer);
    runtime.ctx.stage_ordinary_challenge(LaneId::Mine);
    runtime.flush_staged_ordinary_challenge().unwrap();
    let deadline1 = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline1 {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ans_idx = crate::runtime::registry::lane_index(LaneId::Answer);
    let min_idx = crate::runtime::registry::lane_index(LaneId::Mine);
    assert!(runtime.ctx.scheduled_idle[ans_idx].is_some());
    assert!(runtime.ctx.scheduled_idle[min_idx].is_some());
    let (obs1_answered, obs1_seq): (bool, u64) = db
        .query_row(
            "SELECT answered, request_sequence FROM lane_observations WHERE lane='answer'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(obs1_answered);

    runtime.ctx.store.defer_until(LaneId::Answer, 0).unwrap();
    runtime.ctx.store.defer_until(LaneId::Mine, 0).unwrap();
    if let Some(g) = runtime.ctx.scheduled_idle[ans_idx].as_mut() {
        g.wake_at = now() - 1;
    }
    if let Some(g) = runtime.ctx.scheduled_idle[min_idx].as_mut() {
        g.wake_at = now() - 1;
    }
    runtime.ctx.stage_ordinary_challenge(LaneId::Answer);
    runtime.ctx.stage_ordinary_challenge(LaneId::Mine);
    runtime.flush_staged_ordinary_challenge().unwrap();
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while !runtime.ctx.physical_challenges.is_empty() && Instant::now() < deadline2 {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.await.unwrap();

    assert!(
        runtime.ctx.scheduled_idle[ans_idx].is_none(),
        "same-epoch answered=false must revoke Answer scheduled_idle and issue no new grant"
    );
    assert!(
        runtime.ctx.scheduled_idle[min_idx].is_none(),
        "same-epoch answered=false must revoke paired Mine scheduled_idle"
    );

    runtime.plan().unwrap();
    let answer_ops: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM operations WHERE kind='answer'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        answer_ops, 1,
        "must NOT replay or duplicate already-confirmed epoch 223 answer"
    );

    let (snb, rcf): (i64, i64) = db
        .query_row(
            "SELECT server_not_before, retained_conservative_floor FROM read_state
             WHERE owner='answer' AND purpose='receipt' AND resource='tx-901'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(snb, t0 + 500);
    assert_eq!(rcf, t0 + 400);

    let (obs2_answered, obs2_seq): (bool, u64) = db
        .query_row(
            "SELECT answered, request_sequence FROM lane_observations WHERE lane='answer'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(
        !obs2_answered,
        "lane_observations must truthfully reflect answered=false"
    );
    assert!(
        obs2_seq > obs1_seq,
        "freshness request_sequence must advance on accepted flight 2"
    );

    runtime.ctx.scheduled_idle[ans_idx] = Some(crate::runtime::host::ScheduledIdleGrant {
        wake_at: now() + 180,
        ordinary_at: now() + 60,
        evidence_until: now() + 120,
        source_observed_at: now(),
        source_sequence: Some(obs2_seq),
        source_epoch: Some(223),
        source_fingerprint: Some(fp_223.clone()),
        authority_epoch: auth_epoch,
        control_generation: ctrl_gen,
        lane_control_revision: runtime
            .ctx
            .store
            .lane_control(LaneId::Answer)
            .unwrap()
            .control_revision,
        lane_revision: runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
        origin_digest_generation: runtime.ctx.origin_digest_generation,
        paired: true,
        participation_limit_at: None,
    });
    runtime.ctx.scheduled_idle[min_idx] = Some(crate::runtime::host::ScheduledIdleGrant {
        wake_at: now() + 180,
        ordinary_at: now() + 60,
        evidence_until: now() + 120,
        source_observed_at: now(),
        source_sequence: Some(obs2_seq),
        source_epoch: Some(223),
        source_fingerprint: Some(fp_223.clone()),
        authority_epoch: auth_epoch,
        control_generation: ctrl_gen,
        lane_control_revision: runtime
            .ctx
            .store
            .lane_control(LaneId::Mine)
            .unwrap()
            .control_revision,
        lane_revision: runtime.ctx.config.lane_revision(LaneId::Mine).unwrap(),
        origin_digest_generation: runtime.ctx.origin_digest_generation,
        paired: true,
        participation_limit_at: None,
    });
    runtime
        .ctx
        .withdraw_ordinary_idle_extension(LaneId::Answer)
        .unwrap();
    assert!(runtime.ctx.scheduled_idle[ans_idx].is_none());
    assert!(runtime.ctx.scheduled_idle[min_idx].is_none());

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn r1_01_03_05_06_08_09_12_production_controller_invariants() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut planner = crate::runtime::read_planner::ReadPlanner::new();
    let s0 = planner.sample_clock_raw(1_000, 1_700_000_000_000);
    assert!(!s0.drift_detected && !planner.take_clock_drift());
    let s1 = planner.sample_clock_raw(2_000, 1_700_010_000_000);
    assert!(s1.drift_detected);
    let s2 = planner.sample_clock_raw(3_000, 1_700_010_001_000);
    assert!(!s2.drift_detected);
    assert!(
        planner.take_clock_drift(),
        "R1-05: pending_drift must stay sticky across clean intermediate samples until consumed"
    );
    assert!(!planner.take_clock_drift());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let job_hits = Arc::new(AtomicUsize::new(0));
    let jb_c = Arc::clone(&job_hits);
    let _server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                .await
                .unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let body = if path.contains("/api/job/") {
                jb_c.fetch_add(1, Ordering::Relaxed);
                json!({"state": "queued"}).to_string()
            } else if path.ends_with("/api/hosted/me") {
                json!({"address": "poa1acct", "registered": true}).to_string()
            } else {
                json!({"ok": true}).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{listener_addr}");
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 120;
    cfg.capabilities.answer.schedule.jitter_seconds = 0;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.schedule.poll_seconds = 120;
    cfg.capabilities.judge.schedule.jitter_seconds = 0;
    cfg.capabilities.mine.mode = Mode::Off;
    let (_td, mut runtime, _stop) = fixture_with(cfg);

    let k = crate::protocol::ActivityKind::ChallengeDiscovery;
    runtime.ctx.record_deferred_transition(k);
    runtime.ctx.record_deferred_transition(k);
    runtime.ctx.record_deferred_transition(k);
    let snap1 = runtime.ctx.request_activity_snapshot().unwrap();
    assert_eq!(
        snap1.window_15m.totals().deferred,
        1,
        "R1-08: repeated blocked ticks must count Deferred once per transition"
    );
    runtime.ctx.clear_deferred_transition(k);
    runtime.ctx.record_deferred_transition(k);
    let snap2 = runtime.ctx.request_activity_snapshot().unwrap();
    assert_eq!(
        snap2.window_15m.totals().deferred,
        2,
        "R1-08: re-entering deferral after clear must count a new transition"
    );
    runtime.ctx.clear_deferred_transition(k);

    let o1 = runtime.ctx.next_causal_seq();
    let o2 = runtime.ctx.next_causal_seq();
    assert!(o2 > o1, "R1-09: causal_seq must strictly increase");
    let wake = crate::runtime::host::PendingWake {
        destination: crate::runtime::host::WakeDestination::Challenge,
        reason: crate::runtime::host::WakeReason::NewSourceVersion,
        source_version: 301,
        causal_order: o2,
        authority_epoch: runtime.ctx.authority_epoch,
        control_generation: runtime.ctx.store.control().unwrap().generation,
        origin_digest_generation: runtime.ctx.origin_digest_generation,
        dest_lane_revision: runtime.ctx.config.lane_revision(LaneId::Answer).unwrap(),
    };
    runtime.ctx.enqueue_pending_wake(wake);
    runtime.ctx.last_causal_accel_at[1] = Some(now());
    runtime.apply_pending_causal_wakes().unwrap();
    assert_eq!(
        runtime.ctx.pending_wakes.len(),
        1,
        "R1-09: rate-limited causal wake must be retained rather than dropped"
    );

    let db =
        rusqlite::Connection::open(runtime.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let ctrl_gen: i64 = db
        .query_row(
            "SELECT generation FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let t_now = now();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (9101, 'judge', '300:blocking-r101', 'job-r101-blocking', NULL, 'queued', '{}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t_now - 30, ctrl_gen],
    )
    .unwrap();
    drop(db);
    let mut offer_pass = crate::store::ReconciliationPass::default();
    let offer = runtime
        .ctx
        .store
        .recovery_head_offer(
            &runtime.ctx.config,
            LaneId::Judge,
            t_now,
            &mut offer_pass,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("R1-06: SQLite must return real earliest due recovery head");
    assert!(
        offer.normal.1,
        "blocking recent job must report blocking=true"
    );
    assert!(
        offer.blocking.is_some(),
        "blocking recent job must populate blocking offer"
    );
    assert!(
        offer.normal.0 <= t_now,
        "R1-06: real due timestamp must reflect overdue operation, not now_tick"
    );

    runtime.ctx.once = Some(crate::runtime::host::OncePlan::capture(&mut runtime.ctx).unwrap());
    let once_claimed = runtime
        .ctx
        .poll_reconciliation(LaneId::Judge, 1, false)
        .unwrap();
    assert_eq!(
        once_claimed, 1,
        "R1-12: --once recovery poll must dispatch without background cooldown deferral"
    );
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while job_hits.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < dl {
        runtime.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        job_hits.load(Ordering::Relaxed) >= 1,
        "R1-01/R1-12: blocking recovery job must hit wire"
    );

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn v070_comparative_api_reduction_active_vs_opt_out() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: td.path().join("state"),
        ..Default::default()
    };
    cfg.capabilities.answer.mode = crate::config::Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 240;
    cfg.capabilities.answer.schedule.observation_max_age_seconds = 120;
    cfg.capabilities.answer.schedule.jitter_seconds = 0;
    cfg.capabilities.answer.schedule.idle_extension_seconds = None;
    cfg.capabilities.judge.mode = crate::config::Mode::Active;
    cfg.capabilities.judge.schedule.poll_seconds = 240;
    cfg.capabilities.judge.schedule.observation_max_age_seconds = 120;
    cfg.capabilities.judge.schedule.jitter_seconds = 0;
    cfg.capabilities.judge.schedule.idle_extension_seconds = None;
    cfg.capabilities.mine.mode = crate::config::Mode::Off;

    let mut cfg_opt_out = cfg.clone();
    cfg_opt_out
        .capabilities
        .answer
        .schedule
        .idle_extension_seconds = Some(15);
    cfg_opt_out
        .capabilities
        .judge
        .schedule
        .idle_extension_seconds = Some(15);
    assert!(cfg.lane_allows_elective_scheduled_idle(LaneId::Answer));
    assert!(!cfg_opt_out.lane_allows_elective_scheduled_idle(LaneId::Answer));

    let (_td2, mut rt, _stop2) = fixture_with(cfg);

    let base_now = now();
    {
        let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state
             (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
             VALUES
             ('answer', 'discovery', 'challenge', NULL, NULL, 0, 0, 0, ?1, ?1, ?1, 'idle', 0, 0, 0),
             ('judge', 'discovery', 'assignments', NULL, NULL, 0, 0, 0, ?1, ?1, ?1, 'idle', 0, 0, 0)",
            [base_now],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule (kind, next_at) VALUES ('answer', ?1), ('judge', ?1)",
            [base_now + 60],
        )
        .unwrap();
    }
    let (wake_ans, ord_ans) = rt
        .ctx
        .compute_lane_scheduled_idle_candidate(
            LaneId::Answer,
            base_now,
            base_now,
            "challenge:idle",
            None,
        )
        .unwrap()
        .expect("Answer C6 scheduled_idle candidate");
    let (wake_jdg, ord_jdg) = rt
        .ctx
        .compute_lane_scheduled_idle_candidate(
            LaneId::Judge,
            base_now,
            base_now,
            "judge:idle",
            None,
        )
        .unwrap()
        .expect("Judge C6 scheduled_idle candidate");
    assert_eq!(ord_ans - base_now, 60, "ordinary answer cadence = 60s");
    assert_eq!(
        wake_ans - base_now,
        210,
        "C6 scheduled_idle stretches Answer from 60s to 210s (-71.4% polls)"
    );
    assert_eq!(ord_jdg - base_now, 60, "ordinary judge cadence = 60s");
    assert_eq!(
        wake_jdg - base_now,
        105,
        "C6 scheduled_idle stretches Judge from 60s to 105s (-42.9% polls)"
    );

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let ctrl_gen: i64 = db
        .query_row(
            "SELECT generation FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let auth_ep: u64 = db
        .query_row(
            "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let t0 = now();
    let txid = "aa".repeat(32);
    let ans_rev = rt.ctx.config.lane_revision(LaneId::Answer).unwrap();
    let ans_lc = rt.ctx.store.lane_control(LaneId::Answer).unwrap();
    let adm_stamp = crate::store::AdmissionStampSnapshot {
        account_generation: ctrl_gen,
        lane_control_revision: ans_lc.control_revision,
        authority_epoch: auth_ep,
        lane_config_revision: ans_rev.clone(),
    };
    rt.ctx
        .store
        .seed_lane_observation_for_test(
            LaneId::Answer,
            crate::store::LaneObservationStamp {
                authority_epoch: auth_ep,
                generation: ctrl_gen,
                request_sequence: 1,
                started_at: t0 - 5,
                completed_at: t0,
            },
            crate::store::LaneObservation {
                epoch: 500,
                answered: true,
                fingerprint: "fp500",
                challenge: &json!({"epoch": 500, "answered": true}),
            },
        )
        .unwrap();
    db.execute(
        "UPDATE runtime_state SET lane_participation = json_set(COALESCE(lane_participation, '{}'), '$.challenge_provenance.answer', json(?1)) WHERE singleton = 1",
        [serde_json::to_string(&json!({"stamp": adm_stamp, "request_sequence": 1})).unwrap()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (9201, 'answer', '400:hist-receipt', NULL, ?1, 'confirmed', '{\"solver\":{\"epoch\":400,\"kind\":\"answer\"}}', 0, ?2, ?2, ?3, ?4, 1)",
        rusqlite::params![txid, t0 - 3600, ctrl_gen, ans_rev],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state
         (owner, purpose, resource, operation_id, binding_revision, remote_resource, retired,
          failures, in_flight, started_at, finished_at, last_http_success_at, last_success_at,
          status, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('answer', 'receipt', '9201:1', 9201, 1, ?1, 0,
                 0, 0, ?2, ?2, ?2, ?2, 200, 0, 0, 0)",
        rusqlite::params![txid, t0 - 60],
    )
    .unwrap();
    let prov = json!({
        "reconciliation": {
            "binding_revision": 1,
            "bound_since": t0 - 3600,
            "first_observed_at": t0 - 3600,
            "consecutive_404": 0,
            "last_result_at": t0 - 60,
            "last_status": 200,
            "observer_authority_epoch": auth_ep,
            "active_request_sequence": null
        }
    });
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (9201, ?1, '{}', ?2, ?2, '')",
        rusqlite::params![prov.to_string(), t0 - 60],
    )
    .unwrap();

    let mut baseline_dispatches = 0usize;
    let mut c5_dispatches = 0usize;
    let mut ring = crate::store::HistoricalReceiptWitnessRing::default();
    let empty_ring = crate::store::HistoricalReceiptWitnessRing::default();
    for step in 0..60i64 {
        let at = t0 + step * 60;
        let mut base_pass = crate::store::ReconciliationPass::default();
        let base_plan = rt
            .ctx
            .store
            .reconciliation_selection_filtered_in(
                &rt.ctx.config,
                LaneId::Answer,
                at,
                &mut base_pass,
                0,
                None,
                Some(&empty_ring),
                None,
            )
            .unwrap();
        if base_plan.iter().any(|(id, _)| *id == 9201) {
            baseline_dispatches += 1;
        }
        let mut c5_pass = crate::store::ReconciliationPass::default();
        let mut meta = crate::store::ReconciliationSelectionMeta::default();
        let c5_plan = rt
            .ctx
            .store
            .reconciliation_selection_filtered_in(
                &rt.ctx.config,
                LaneId::Answer,
                at,
                &mut c5_pass,
                0,
                None,
                Some(&ring),
                Some(&mut meta),
            )
            .unwrap();
        for (op_id, due_at) in meta.delayed_historical {
            ring.set_verified_due_at(op_id, Some(due_at));
        }
        if c5_plan.iter().any(|(id, _)| *id == 9201) {
            c5_dispatches += 1;
            let seq = step as u64 + 2;
            ring.record_in_flight_start(9201, 1, seq, true);
            db.execute(
                "UPDATE read_state SET started_at=?1, finished_at=?1, last_http_success_at=?1, last_success_at=?1 WHERE operation_id=9201",
                [at],
            )
            .unwrap();
            let key = crate::store::HistoricalReceiptWitnessKey {
                operation_id: 9201,
                binding_revision: 1,
                txid: txid.clone(),
                authority_epoch: auth_ep,
                control_generation: ctrl_gen,
                lane_revision: ans_rev.clone(),
            };
            assert!(ring.record_open_receipt(
                LaneId::Answer,
                key,
                crate::store::HistoricalReceiptTimestamps {
                    started_at: at,
                    finished_at: at,
                    last_http_success_at: at,
                    last_success_at: at,
                    now_at: at,
                },
                seq,
            ));
        }
    }
    drop(db);
    assert_eq!(
        baseline_dispatches, 60,
        "baseline without C5 dispatches open historical receipt on every 60s pass"
    );
    assert!(
        c5_dispatches <= 4,
        "C5 historical witness ring must cut 1h open-receipt dispatches from 60 to <=4 (got {c5_dispatches})"
    );
    rt.shutdown().await.unwrap();
}

#[tokio::test]
async fn p2_01_02_03_04_heartbeat_refresh_proven_blocking_probe_sources_and_once_overlay() {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let job_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let receipt_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let j_c = std::sync::Arc::clone(&job_hits);
    let r_c = std::sync::Arc::clone(&receipt_hits);
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                .await
                .unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = if path.contains("/api/job/") {
                j_c.fetch_add(1, Ordering::Relaxed);
                r#"{"status":"queued","job_id":"job-p2-block"}"#
            } else if path.contains("/api/receipt/") {
                r_c.fetch_add(1, Ordering::Relaxed);
                r#"{"ok":true,"status":"included","valid_in_open_window":true,"checkpoint_covered":false}"#
            } else if path.ends_with("/api/hosted/me") {
                r#"{"address":"poaacct","registered":true}"#
            } else if path.contains("/api/hosted/challenge") {
                r#"{"epoch":500,"words":["alpha"],"min_chars":10,"max_chars":200,"answered":true}"#
            } else {
                r#"{"assignments":[],"has_more":false}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let td = tempfile::tempdir().unwrap();
    let mut cfg = Config {
        state_dir: td.path().join("state"),
        ..Default::default()
    };
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 60;
    cfg.capabilities.answer.schedule.observation_max_age_seconds = 120;
    cfg.capabilities.answer.schedule.jitter_seconds = 0;
    cfg.capabilities.answer.timeouts.read_http_seconds = 2;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.schedule.poll_seconds = 60;
    cfg.capabilities.judge.schedule.observation_max_age_seconds = 120;
    cfg.capabilities.judge.schedule.jitter_seconds = 0;
    cfg.capabilities.judge.timeouts.read_http_seconds = 2;
    cfg.capabilities.mine.mode = Mode::Off;
    let (_td2, mut rt, _stop) = fixture_with(cfg);
    let t0 = now();

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let ctrl_gen: i64 = db
        .query_row(
            "SELECT generation FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let auth_ep: u64 = db
        .query_row(
            "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ans_rev = rt.ctx.config.lane_revision(LaneId::Answer).unwrap();
    let ans_lc = rt.ctx.store.lane_control(LaneId::Answer).unwrap();

    let ans_idx = crate::runtime::registry::lane_index(LaneId::Answer);
    rt.ctx.scheduled_idle[ans_idx] = Some(crate::runtime::host::ScheduledIdleGrant {
        wake_at: t0 + 210,
        ordinary_at: t0 + 60,
        evidence_until: t0 + 120,
        source_observed_at: t0,
        source_sequence: Some(1),
        source_epoch: Some(500),
        source_fingerprint: Some("fp500".into()),
        authority_epoch: auth_ep,
        control_generation: ctrl_gen,
        lane_control_revision: ans_lc.control_revision,
        lane_revision: ans_rev.clone(),
        origin_digest_generation: rt.ctx.origin_digest_generation,
        paired: false,
        participation_limit_at: None,
    });
    rt.refresh_runtime_state(false).unwrap();
    let pol1: serde_json::Value = serde_json::from_str(
        &db.query_row(
            "SELECT policy FROM runtime_policy WHERE singleton=1",
            [],
            |r| r.get::<_, String>(0),
        )
        .unwrap(),
    )
    .unwrap();
    let sampled1 = pol1["read_schedule"]["sampled_at"].as_i64().unwrap();
    tokio::time::sleep(Duration::from_millis(1150)).await;
    rt.refresh_runtime_state(false).unwrap();
    let pol2: serde_json::Value = serde_json::from_str(
        &db.query_row(
            "SELECT policy FROM runtime_policy WHERE singleton=1",
            [],
            |r| r.get::<_, String>(0),
        )
        .unwrap(),
    )
    .unwrap();
    let sampled2 = pol2["read_schedule"]["sampled_at"].as_i64().unwrap();
    assert!(
        sampled2 > sampled1,
        "P2-01: heartbeat must refresh non-empty read_schedule.sampled_at ({sampled1} -> {sampled2})"
    );
    rt.ctx.scheduled_idle[ans_idx] = None;

    let tx_hist = "bb".repeat(32);
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (9301, 'judge', '490:conf', NULL, ?1, 'confirmed', '{\"solver\":{\"epoch\":490,\"kind\":\"judge\"}}', ?2, ?2, ?2, ?3, 1, 1),
                (9302, 'judge', '500:inflight', 'job-inflight', NULL, 'queued', '{\"solver\":{\"epoch\":500,\"kind\":\"judge\"}}', ?2, ?2, ?2, ?3, 1, 1)",
        rusqlite::params![tx_hist, t0 - 30, ctrl_gen],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('judge', 'job', '9302:1', 9302, 1, 0, 0, 1, ?1, NULL, 0, 0, 0)",
        [t0],
    )
    .unwrap();
    let mut pass = crate::store::ReconciliationPass::default();
    let offer = rt
        .ctx
        .store
        .recovery_head_offer(
            &rt.ctx.config,
            LaneId::Judge,
            t0,
            &mut pass,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("confirmed receipt must be selectable as non-blocking");
    assert!(
        !offer.normal.1 && offer.blocking.is_none(),
        "P2-02/R1-01: confirmed receipt must NOT be classified as blocking-current while in-flight job is skipped"
    );
    let plan_cap = rt.ctx.protocol.origin_router().effective_aimd_limit();
    assert!(plan_cap >= 1);
    let _ = rt.ctx.poll_reconciliation(LaneId::Judge, 1, true).unwrap();
    assert_eq!(
        rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Judge)]
            .reads
            .len(),
        0,
        "R1-01/P2-02: blocking_only=true must NOT dispatch non-blocking confirmed receipt"
    );
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (9303, 'judge', '500:block', 'job-p2-block', NULL, 'queued', '{\"solver\":{\"epoch\":500,\"kind\":\"judge\"}}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t0 - 20, ctrl_gen],
    )
    .unwrap();
    let mut pass2 = crate::store::ReconciliationPass::default();
    let offer2 = rt
        .ctx
        .store
        .recovery_head_offer(
            &rt.ctx.config,
            LaneId::Judge,
            t0,
            &mut pass2,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("blocking current job must be offered");
    assert!(
        offer2.normal.1 && offer2.blocking.is_some(),
        "P2-02/R1-01: eligible current-epoch queued job must report blocking=true"
    );
    rt.ctx.reconciliation_pass = Default::default();
    let claimed_blocking = rt.ctx.poll_reconciliation(LaneId::Judge, 1, true).unwrap();
    assert_eq!(
        claimed_blocking, 1,
        "R1-01 continuous: proven blocking-current job MUST claim outside-cap reserve slot"
    );

    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (9304, 'answer', '500:prep-future', 'prepared', '{}', ?1, ?2, ?2, ?3, 1, 1)",
        rusqlite::params![t0 + 600, t0 - 10, ctrl_gen],
    )
    .unwrap();
    assert_ne!(
        rt.stage_and_bid_lane(LaneId::Answer).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target),
        "P2-03: prepared op with future next_at must NOT offer SOURCE_TARGET"
    );
    rt.ctx.staged_challenges.clear();

    db.execute(
        "INSERT OR REPLACE INTO read_state (owner, purpose, resource, retired, failures, in_flight, started_at, finished_at, last_failure_at, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('answer', 'discovery', 'challenge', 0, 1, 0, ?1, ?1, ?1, ?2, 0, 0)",
        rusqlite::params![t0, t0 - 1],
    )
    .unwrap();
    db.execute(
        "UPDATE schedule SET next_at=?1 WHERE kind='answer'",
        [t0 - 1],
    )
    .unwrap();
    drop(db);
    let backoff = rt
        .ctx
        .store
        .read_backoff(&HostContext::discovery_key(LaneId::Answer))
        .unwrap();
    let cont_due = rt
        .ctx
        .ordinary_discovery_next_at(LaneId::Answer, &backoff)
        .unwrap();
    assert!(
        cont_due > t0,
        "continuous mode must apply C4 supplemental failure overlay (cont_due={cont_due}, t0={t0})"
    );
    rt.ctx.once = Some(crate::runtime::host::OncePlan::capture(&mut rt.ctx).unwrap());
    let once_due = rt
        .ctx
        .ordinary_discovery_next_at(LaneId::Answer, &backoff)
        .unwrap();
    assert!(
        once_due <= t0,
        "P2-04: --once ordinary_discovery_next_at must bypass supplemental failure overlay (once_due={once_due}, t0={t0})"
    );
    let stamp = crate::store::AdmissionStampSnapshot {
        account_generation: ctrl_gen,
        lane_control_revision: ans_lc.control_revision,
        authority_epoch: auth_ep,
        lane_config_revision: ans_rev,
    };
    let batch_admitted = rt
        .ctx
        .store
        .reserve_challenge_batch(
            &rt.ctx.config,
            &[crate::store::ChallengeBatchCandidate {
                lane: LaneId::Answer,
                ordinary_base_deadline: Some(t0 + 60),
                ordinary_failure_jitter: 0,
                allow_ordinary_failure_overlay: false,
                expected_stamp: &stamp,
            }],
            t0,
            t0,
        )
        .unwrap();
    assert_eq!(
        batch_admitted.len(),
        1,
        "P2-04: --once reserve_challenge_batch must admit when mandatory floor elapsed despite supplemental failure overlay"
    );

    rt.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn adapter_refinement_traversal_blocking_cache_and_targets() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let job1_hits = Arc::new(AtomicUsize::new(0));
    let job500_hits = Arc::new(AtomicUsize::new(0));
    let j1_srv = Arc::clone(&job1_hits);
    let j500_srv = Arc::clone(&job500_hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let j1_srv = Arc::clone(&j1_srv);
            let j500_srv = Arc::clone(&j500_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if path.contains("/api/job/job-older-1") {
                    j1_srv.fetch_add(1, Ordering::Relaxed);
                }
                if path.contains("/api/job/job-500") {
                    j500_srv.fetch_add(1, Ordering::Relaxed);
                }
                let body = if path.ends_with("/api/hosted/me") {
                    format!(
                        r#"{{"address":"poa1{}","registered":true}}"#,
                        "1".repeat(32)
                    )
                } else if path.contains("/api/job/") {
                    r#"{"state":"queued"}"#.to_string()
                } else if path.contains("/api/hosted/assignments") {
                    format!(
                        r#"{{"assignments":[{{"answer_txid":"{:064x}","answer_epoch":500,"answer":"candidate one","words":["alpha"]}}],"has_more":true}}"#,
                        1
                    )
                } else {
                    r#"{"epoch":500,"words":["alpha"],"min_chars":1,"max_chars":100,"answered":true}"#
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.retry_seconds = 1;
    cfg.capabilities.judge.schedule.jitter_seconds = 0;
    let (_td, mut rt, _stop) = fixture_with(cfg);
    let t0 = now();
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let ctrl_gen: i64 = db
        .query_row(
            "SELECT generation FROM control WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let auth_ep: u64 = db
        .query_row(
            "SELECT authority_epoch FROM runtime_authority WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (1, 'judge', '700:older-1', 'job-older-1', NULL, 'queued', '{\"solver\":{\"epoch\":700,\"kind\":\"judge\"}}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t0 - 30, ctrl_gen],
    )
    .unwrap();
    for id in 2..=135_i64 {
        db.execute(
            "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
             VALUES (?1, 'judge', ?2, NULL, ?3, 'confirmed', '{\"solver\":{\"epoch\":700,\"kind\":\"judge\"}}', ?4, ?4, ?4, ?5, 1, 1)",
            rusqlite::params![id, format!("700:closed-{id}"), format!("tx-closed-{id}"), t0 - 10, ctrl_gen],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, status, local_next_at, server_not_before, retained_conservative_floor)
             VALUES ('judge', 'receipt', ?1, ?2, 1, 0, 0, 0, ?3, ?3, 200, ?4, 0, 0)",
            rusqlite::params![format!("{id}:1"), id, t0 - 10, t0 + 3600],
        )
        .unwrap();
    }
    db.execute(
        "UPDATE schedule SET next_at=?1 WHERE kind='judge'",
        [t0 + 600],
    )
    .unwrap();
    drop(db);

    let mut claimed_tick = None;
    for tick in 1..=3 {
        rt.plan().unwrap();
        if !rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Judge)]
            .reads
            .is_empty()
        {
            claimed_tick = Some(tick);
            break;
        }
    }
    assert_eq!(
        claimed_tick,
        Some(3),
        "135 rows (134 ineligible) must claim oldest eligible row on tick ceil(135/64)=3"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while job1_hits.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        job1_hits.load(Ordering::Relaxed) >= 1,
        "continuous traversal must physically fetch job-older-1 past two full 64-row pages"
    );

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT INTO lane_observations (lane, authority_epoch, generation, request_sequence, started_at, observed_at, epoch, first_observed_at, answered, fingerprint, challenge)
         VALUES ('answer', ?1, ?2, 1, ?3, ?3, 800, ?3, 0, 'fp800', '{\"epoch\":800,\"answered\":false}')",
        rusqlite::params![auth_ep, ctrl_gen, t0 - 5],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (202, 'answer', '400:missing', 'job-missing-202', NULL, 'queued', '{\"solver\":{\"epoch\":400,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t0 - 10, ctrl_gen],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy) VALUES (202, ?1)",
        [serde_json::json!({"reconciliation":{"binding_revision":1,"consecutive_404":2,"first_observed_at":t0-100,"last_result_at":t0-10}}).to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, status, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('answer', 'job', '202:1', 202, 1, 0, 2, 0, ?1, ?1, 404, 0, 0, 0)",
        [t0 - 100],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?2, 0), ('reconciliation:missing:answer', ?3, 0)",
        rusqlite::params![t0 + 600, t0 - 50, t0 - 5],
    )
    .unwrap();
    drop(db);

    let mut strict_cfg = rt.ctx.config.clone();
    strict_cfg.capabilities.answer.mode = Mode::Active;
    strict_cfg.capabilities.answer.participation.mode = crate::config::ParticipationMode::Strict;
    let mut pass_missing = crate::store::ReconciliationPass::default();
    let offer_missing = rt
        .ctx
        .store
        .recovery_head_offer(
            &strict_cfg,
            LaneId::Answer,
            t0,
            &mut pass_missing,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("missing job must be offered when missing.0 <= now");
    assert_eq!(offer_missing.normal.0, t0 - 5);
    assert!(!offer_missing.normal.1 && offer_missing.blocking.is_none());

    for strict in [false, true] {
        let mut c = rt.ctx.config.clone();
        c.capabilities.answer.mode = Mode::Active;
        c.capabilities.answer.participation.mode = if strict {
            crate::config::ParticipationMode::Strict
        } else {
            crate::config::ParticipationMode::ParticipationFirst
        };
        let db = rusqlite::Connection::open(c.state_dir.join("state.sqlite3")).unwrap();
        db.execute("DELETE FROM read_state WHERE owner='answer'", [])
            .unwrap();
        db.execute(
            "DELETE FROM operation_evidence WHERE operation_id IN (SELECT id FROM operations WHERE kind='answer')",
            [],
        )
        .unwrap();
        db.execute("DELETE FROM operations WHERE kind='answer'", [])
            .unwrap();
        db.execute("DELETE FROM lane_observations WHERE lane='answer'", [])
            .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
             VALUES ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?2, 0)",
            rusqlite::params![t0 - 10, t0 + 600],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
             VALUES (502, 'answer', '600:hist-warm', 'job-502', NULL, 'queued', '{\"solver\":{\"epoch\":600,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1)",
            rusqlite::params![t0 - 90_000, ctrl_gen],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO operation_evidence (operation_id, policy) VALUES (502, ?1)",
            [serde_json::json!({
                "reconciliation": {
                    "binding_revision": 1,
                    "bound_since": t0 - 90_000,
                    "consecutive_404": 2,
                    "first_observed_at": t0 - 90_000,
                    "last_result_at": t0 - 10,
                    "last_status": 404,
                    "observer_authority_epoch": auth_ep
                }
            })
            .to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, last_http_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
             VALUES ('answer', 'job', '502:1', 502, 1, 0, 1, 0, ?1, ?1, ?1, 404, 0, 0, 0)",
            [t0 - 10],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
             VALUES (501, 'answer', '800:conf', 'job-501', 'tx-501', 'confirmed', '{\"solver\":{\"epoch\":800,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1)",
            rusqlite::params![t0 - 20, ctrl_gen],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
             VALUES (500, 'answer', '700:stale', 'job-500', NULL, 'queued', '{\"solver\":{\"epoch\":700,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1)",
            rusqlite::params![t0 - 25, ctrl_gen],
        )
        .unwrap();
        drop(db);
        rt.ctx.store.runtime_state(&c, false).unwrap();
        let ans_lc = rt.ctx.store.lane_control(LaneId::Answer).unwrap();
        let ans_rev = c.lane_revision(LaneId::Answer).unwrap();
        let obs_seq = if strict { 11 } else { 10 };
        let ch_800 = serde_json::json!({"epoch": 800, "answered": false});
        rt.ctx
            .store
            .observe_lane(
                LaneId::Answer,
                crate::store::LaneObservationStamp {
                    authority_epoch: auth_ep,
                    generation: ctrl_gen,
                    request_sequence: obs_seq,
                    started_at: t0 - 5,
                    completed_at: t0 - 5,
                },
                crate::store::LaneObservation {
                    epoch: 800,
                    answered: false,
                    fingerprint: "fp800",
                    challenge: &ch_800,
                },
                &crate::store::AdmissionStampSnapshot {
                    account_generation: ctrl_gen,
                    lane_control_revision: ans_lc.control_revision,
                    authority_epoch: auth_ep,
                    lane_config_revision: ans_rev.clone(),
                },
            )
            .unwrap();

        let mut pass = crate::store::ReconciliationPass::default();
        let offer_fresh = rt
            .ctx
            .store
            .recovery_head_offer(&c, LaneId::Answer, t0, &mut pass, 0, None, None, None)
            .unwrap();
        assert!(
            pass.lane_cached(LaneId::Answer),
            "historical row 502 must genuinely warm the lane decay cache"
        );
        let offer_warm = rt
            .ctx
            .store
            .recovery_head_offer(&c, LaneId::Answer, t0, &mut pass, 0, None, None, None)
            .unwrap();
        assert_eq!(offer_fresh, offer_warm);
        assert!(offer_fresh.is_some());
        let db = rusqlite::Connection::open(c.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO lane_observations (lane, authority_epoch, generation, request_sequence, started_at, observed_at, epoch, first_observed_at, answered, fingerprint, challenge)
             VALUES ('answer', ?1, ?2, ?3, ?4, ?4, ?5, ?4, 0, ?6, ?7)",
            rusqlite::params![
                auth_ep,
                ctrl_gen,
                if strict { 21 } else { 20 },
                t0,
                if strict { 802 } else { 801 },
                if strict { "fp802" } else { "fp801" },
                if strict {
                    "{\"epoch\":802,\"answered\":false}"
                } else {
                    "{\"epoch\":801,\"answered\":false}"
                }
            ],
        )
        .unwrap();
        drop(db);
        let offer_after_mutation = rt
            .ctx
            .store
            .recovery_head_offer(&c, LaneId::Answer, t0, &mut pass, 0, None, None, None)
            .unwrap();
        assert!(
            pass.is_invalidated(),
            "external DB observation write must invalidate cached reconciliation pass"
        );
        let mut clean_pass = crate::store::ReconciliationPass::default();
        let offer_clean = rt
            .ctx
            .store
            .recovery_head_offer(&c, LaneId::Answer, t0, &mut clean_pass, 0, None, None, None)
            .unwrap();
        assert_eq!(offer_after_mutation, offer_clean);

        let db = rusqlite::Connection::open(c.state_dir.join("state.sqlite3")).unwrap();
        db.execute("DELETE FROM read_state WHERE operation_id=502", [])
            .unwrap();
        db.execute("DELETE FROM operation_evidence WHERE operation_id=502", [])
            .unwrap();
        db.execute("DELETE FROM operations WHERE id=502", [])
            .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
             VALUES ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?2, 0)",
            rusqlite::params![t0 - 10, t0 + 600],
        )
        .unwrap();
        drop(db);

        let mut fair_pass = crate::store::ReconciliationPass::default();
        let fair_offer = rt
            .ctx
            .store
            .recovery_head_offer(&c, LaneId::Answer, t0, &mut fair_pass, 0, None, None, None)
            .unwrap()
            .expect("confirmed 501 + queued 500 must produce recovery offer");
        assert!(
            !fair_offer.normal.1,
            "Recent confirmed row 501 must be non-blocking (strict={strict})"
        );
        assert_eq!(
            fair_offer.blocking.is_some(),
            strict,
            "Fair queued row 500 must propagate blocking iff strict={strict}"
        );
        let mut plan_pass = crate::store::ReconciliationPass::default();
        let planned = rt
            .ctx
            .store
            .reconciliation_plan_filtered_with_history(
                &c,
                LaneId::Answer,
                &mut plan_pass,
                0,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].0.id, 501);
        assert!(!planned[0].2);
        assert_eq!(planned[1].0.id, 500);
        assert_eq!(planned[1].2, strict);
        assert_eq!(
            planned.iter().any(|(_, _, blk)| *blk),
            fair_offer.blocking.is_some()
        );

        if strict {
            let db = rusqlite::Connection::open(c.state_dir.join("state.sqlite3")).unwrap();
            db.execute(
                "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
                 VALUES ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?2, 0)",
                rusqlite::params![t0 - 10, t0 + 600],
            )
            .unwrap();
            drop(db);
            rt.ctx.config.capabilities.answer.mode = Mode::Active;
            rt.ctx.config.capabilities.answer.participation.mode =
                crate::config::ParticipationMode::Strict;
            rt.ctx.reconciliation_pass = Default::default();
            let claimed = rt.ctx.poll_reconciliation(LaneId::Answer, 1, true).unwrap();
            assert_eq!(
                claimed, 1,
                "Strict blocking-only recovery must dispatch Fair row 500"
            );
            let wait_500 = tokio::time::Instant::now() + Duration::from_secs(3);
            while job500_hits.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < wait_500
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(job500_hits.load(Ordering::Relaxed) >= 1);
            rt.ctx.config.capabilities.answer.mode = Mode::Off;
        }
    }

    assert_ne!(
        rt.stage_and_bid_lane(LaneId::Answer).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let judge_req = serde_json::json!({
        "kind": "grade",
        "assignment": "asgn-target-page2",
        "epoch": 500
    })
    .to_string();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (301, 'judge', 'asgn-target-page2', 'prepared', ?1, ?2, ?2, ?2, ?3, 1, 1)",
        rusqlite::params![judge_req, t0 - 10, ctrl_gen],
    )
    .unwrap();
    assert_ne!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    let judge_rev = rt.ctx.config.lane_revision(LaneId::Judge).unwrap();
    db.execute(
        "UPDATE operations SET state='loop_active', revision=?1 WHERE id=301",
        [&judge_rev],
    )
    .unwrap();
    assert_ne!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    db.execute("UPDATE operations SET state='prepared' WHERE id=301", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy) VALUES (301, ?1)",
        [serde_json::json!({"lane_revision": judge_rev}).to_string()],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        rt.lanes.read_source(LaneId::Judge),
        Some(crate::runtime::read_adapter::SOURCE_TARGET)
    );
    let wait_p1 = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < wait_p1 {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        rt.lanes.read_source(LaneId::Judge),
        Some(crate::runtime::read_adapter::SOURCE_TARGET)
    );
    assert_eq!(
        rt.lanes.judge.ordinary_inventory_flight_launch_order(),
        None
    );

    rt.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn idle_identity_does_not_preempt_scarce_aggregate_probe_before_pass0() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let me_hits = Arc::new(AtomicUsize::new(0));
    let job_hits = Arc::new(AtomicUsize::new(0));
    let me_srv = Arc::clone(&me_hits);
    let job_srv = Arc::clone(&job_hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let me_srv = Arc::clone(&me_srv);
            let job_srv = Arc::clone(&job_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path.contains("/api/hosted/me") {
                    me_srv.fetch_add(1, Ordering::Relaxed);
                    format!(
                        "{{\"address\":\"poa1{}\",\"registered\":true}}",
                        "1".repeat(32)
                    )
                } else if path.contains("/api/job/job-probe") {
                    job_srv.fetch_add(1, Ordering::Relaxed);
                    "{\"state\":\"queued\"}".to_string()
                } else {
                    "{\"epoch\":500,\"words\":[\"alpha\"],\"min_chars\":1,\"max_chars\":100,\"answered\":true}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    let (_tmp, mut rt, _stop) = fixture_with(cfg);
    let t0 = now();
    let ctrl_gen = rt.ctx.store.control().unwrap().generation;
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('answer', ?1, 0), ('reconciliation:answer', ?2, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?1, 0)",
        rusqlite::params![t0 + 600, t0 - 120],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (700, 'answer', '500:probe', 'job-probe', NULL, 'queued', '{\"solver\":{\"epoch\":500,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t0 - 120, ctrl_gen],
    )
    .unwrap();
    drop(db);

    rt.ctx.identity_nonblocking = true;
    rt.ctx.challenge_auth_denied = true;
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    assert!(rt.ctx.protocol.aggregate_probe_needed());

    rt.plan().unwrap();
    assert!(
        rt.ctx.identity.is_some(),
        "first alternating aggregate probe gives foreground identity its fair turn via Pass 0"
    );
    let wait_id = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.ctx.identity.is_some() && tokio::time::Instant::now() < wait_id {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(me_hits.load(Ordering::Relaxed), 1);

    rt.ctx.permit = None;
    rt.ctx.challenge_auth_denied = true;
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    assert!(rt.ctx.protocol.aggregate_probe_needed());

    rt.plan().unwrap();
    assert!(
        rt.ctx.identity.is_none(),
        "idle identity must not steal the scarce aggregate HalfOpen probe ahead of Pass 0 overdue recovery"
    );
    assert_eq!(
        rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
            .reads
            .len(),
        1,
        "overdue recovery must receive the alternating scarce aggregate HalfOpen probe via Pass 0 arbitration"
    );
    let wait_probe = tokio::time::Instant::now() + Duration::from_secs(3);
    while job_hits.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < wait_probe {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(job_hits.load(Ordering::Relaxed) >= 1);
    assert_eq!(me_hits.load(Ordering::Relaxed), 1);

    let wait_done = tokio::time::Instant::now() + Duration::from_secs(3);
    while !rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
        .reads
        .is_empty()
        && tokio::time::Instant::now() < wait_done
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!rt.ctx.protocol.aggregate_probe_needed());

    rt.plan().unwrap();
    assert!(
        rt.ctx.identity.is_some(),
        "normal idle identity refresh must still run once aggregate probe pressure clears"
    );
    rt.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn final_r2_heartbeat_pass_participation_judge_confirm_absent_reserve_and_once_breaker() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let ans_hb_hits = Arc::new(AtomicUsize::new(0));
    let mine_hb_hits = Arc::new(AtomicUsize::new(0));
    let mine_elig_hits = Arc::new(AtomicUsize::new(0));
    let judge_asgn_hits = Arc::new(AtomicUsize::new(0));
    let res_nonblock_hits = Arc::new(AtomicUsize::new(0));
    let res_block_hits = Arc::new(AtomicUsize::new(0));
    let once_job_hits = Arc::new(AtomicUsize::new(0));
    let hold_challenge = Arc::new(AtomicBool::new(false));
    let once_fail = Arc::new(AtomicBool::new(false));
    let hold_notify = Arc::new(tokio::sync::Notify::new());
    let hold_entered = Arc::new(tokio::sync::Notify::new());

    let ah = Arc::clone(&ans_hb_hits);
    let mh = Arc::clone(&mine_hb_hits);
    let me = Arc::clone(&mine_elig_hits);
    let ja = Arc::clone(&judge_asgn_hits);
    let rnb = Arc::clone(&res_nonblock_hits);
    let rb = Arc::clone(&res_block_hits);
    let oj = Arc::clone(&once_job_hits);
    let hc = Arc::clone(&hold_challenge);
    let of = Arc::clone(&once_fail);
    let hn = Arc::clone(&hold_notify);
    let he = Arc::clone(&hold_entered);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ah = Arc::clone(&ah);
            let mh = Arc::clone(&mh);
            let me = Arc::clone(&me);
            let ja = Arc::clone(&ja);
            let rnb = Arc::clone(&rnb);
            let rb = Arc::clone(&rb);
            let oj = Arc::clone(&oj);
            let hc = Arc::clone(&hc);
            let of = Arc::clone(&of);
            let hn = Arc::clone(&hn);
            let he = Arc::clone(&he);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, ctype, body) = if path.contains("/api/job/job-hb-1") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", "application/json", r#"{"state":"queued"}"#)
                } else if path.contains(&format!("/api/receipt/{}", "b".repeat(64))) {
                    mh.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", "application/json", r#"{"status":"open"}"#)
                } else if path.contains("/api/job/job-mine-elig") {
                    me.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", "application/json", r#"{"state":"queued"}"#)
                } else if path.contains("/api/hosted/assignments") {
                    ja.fetch_add(1, Ordering::Relaxed);
                    (
                        "200 OK",
                        "application/json",
                        r#"{"assignments":[],"has_more":false}"#,
                    )
                } else if path.contains(&format!("/api/receipt/{}", "a".repeat(64))) {
                    rnb.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", "application/json", r#"{"status":"open"}"#)
                } else if path.contains("/api/job/job-hold-") {
                    if hc.load(Ordering::Relaxed) {
                        hn.notified().await;
                    }
                    ("200 OK", "application/json", r#"{"state":"queued"}"#)
                } else if path.contains("/api/job/job-res-blk") {
                    rb.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", "application/json", r#"{"state":"queued"}"#)
                } else if path.contains("/api/job/job-once-brk") {
                    oj.fetch_add(1, Ordering::Relaxed);
                    if of.load(Ordering::Relaxed) {
                        ("502 Bad Gateway", "text/plain", "502 Bad Gateway")
                    } else {
                        ("200 OK", "application/json", r#"{"state":"queued"}"#)
                    }
                } else if path.contains("/api/hosted/me") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"address":"poaa11111111111111111111111111111111","registered":true}"#,
                    )
                } else if path.contains("/api/hosted/challenge") {
                    if hc.load(Ordering::Relaxed) {
                        he.notify_one();
                        hn.notified().await;
                    }
                    (
                        "200 OK",
                        "application/json",
                        r#"{"epoch":800,"words":["alpha"],"min_chars":1,"max_chars":100,"answered":false}"#,
                    )
                } else {
                    ("200 OK", "application/json", "{}")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.mine.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    cfg.capabilities.mine.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.answer.schedule.retry_seconds = 1;
    cfg.capabilities.mine.schedule.retry_seconds = 1;
    cfg.capabilities.judge.schedule.retry_seconds = 1;
    cfg.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    cfg.capabilities
        .answer
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.mine.participation.mode = crate::config::ParticipationMode::ParticipationFirst;
    cfg.capabilities
        .mine
        .participation
        .uncertainty_grace_seconds = 0;
    cfg.capabilities
        .mine
        .participation
        .max_unresolved_operations = crate::config::CountLimit::Unbounded;
    cfg.capabilities.judge.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    let (_tmp, mut rt, _stop) = fixture_with(cfg);
    let t0 = now();
    let ctrl_gen = rt.ctx.store.control().unwrap().generation;
    let auth_ep = rt.ctx.authority_epoch;
    let mine_rev = rt.ctx.config.lane_revision(LaneId::Mine).unwrap();
    rt.ctx.store.set_authority_epoch(auth_ep).unwrap();
    rt.ctx.store.runtime_state(&rt.ctx.config, false).unwrap();

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE runtime_state SET observed_at=?1 WHERE singleton=1",
        [t0 - 60],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('answer', ?1, 0), ('mine', ?1, 0), ('judge', ?1, 0),
                ('reconciliation:answer', ?2, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?1, 0),
                ('reconciliation:mine', ?2, 0), ('reconciliation:fair:mine', ?1, 0), ('reconciliation:missing:mine', ?1, 0),
                ('reconciliation:judge', ?1, 0), ('reconciliation:fair:judge', ?1, 0), ('reconciliation:missing:judge', ?1, 0)",
        rusqlite::params![t0 + 600, t0 - 60],
    )
    .unwrap();
    let tx_hb2 = "b".repeat(64);
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (970, 'answer', '800:hb-1', 'job-hb-1', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1),
                (971, 'mine', '798:mine-elig', 'job-mine-elig', NULL, 'queued', '{\"solver\":{\"epoch\":798,\"kind\":\"mine\"}}', ?3, ?3, ?3, ?2, 1, 1),
                (972, 'mine', '799:hb-2', NULL, ?4, 'confirmed', '{\"solver\":{\"epoch\":799,\"kind\":\"mine\"}}', ?1, ?5, ?5, ?2, 1, 1)",
        rusqlite::params![t0 - 30, ctrl_gen, t0 - 20, tx_hb2, t0 - 40],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, last_http_success_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('mine', 'receipt', '972:1', 972, 1, 0, 0, 0, ?1, ?1, ?1, ?1, 200, ?2, 0, 0)",
        rusqlite::params![t0 - 10, t0 - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (972, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({
                "lane_revision": mine_rev,
                "reconciliation": {
                    "binding_revision": 1,
                    "bound_since": t0 - 40,
                    "first_observed_at": t0 - 40,
                    "consecutive_404": 0,
                    "last_result_at": t0 - 10,
                    "last_status": 200,
                    "observer_authority_epoch": auth_ep,
                    "active_request_sequence": serde_json::Value::Null
                }
            })
            .to_string(),
            t0 - 10,
        ],
    )
    .unwrap();
    drop(db);
    let mine_obs_stamp = crate::store::LaneObservationStamp {
        authority_epoch: auth_ep,
        generation: ctrl_gen,
        request_sequence: 11,
        started_at: t0 - 5,
        completed_at: t0 - 5,
    };
    let mine_adm_stamp = crate::store::AdmissionStampSnapshot {
        account_generation: ctrl_gen,
        lane_control_revision: rt
            .ctx
            .store
            .lane_control(LaneId::Mine)
            .unwrap()
            .control_revision,
        authority_epoch: auth_ep,
        lane_config_revision: mine_rev.clone(),
    };
    assert!(
        rt.ctx
            .store
            .observe_lane(
                LaneId::Mine,
                mine_obs_stamp,
                crate::store::LaneObservation {
                    epoch: 800,
                    answered: false,
                    fingerprint: "fp-m800",
                    challenge: &serde_json::json!({"epoch": 800, "answered": false}),
                },
                &mine_adm_stamp,
            )
            .unwrap()
    );
    let mut pre_pass = crate::store::ReconciliationPass::default();
    let mut pre_meta = crate::store::ReconciliationSelectionMeta::default();
    let without_witness = rt
        .ctx
        .store
        .recovery_head_offer(
            &rt.ctx.config,
            LaneId::Mine,
            t0,
            &mut pre_pass,
            0,
            None,
            None,
            Some(&mut pre_meta),
        )
        .unwrap()
        .expect("M-01 setup: offer without witness");
    assert_eq!(
        without_witness.normal,
        (t0 - 5, false),
        "M-01 setup: row 972 (nonblocking confirmed receipt, due t0-5) must lead when no open-receipt witness is present"
    );
    assert!(rt.ctx.historical_receipts.record_open_receipt(
        LaneId::Mine,
        crate::store::HistoricalReceiptWitnessKey {
            operation_id: 972,
            binding_revision: 1,
            txid: tx_hb2,
            authority_epoch: auth_ep,
            control_generation: ctrl_gen,
            lane_revision: mine_rev.clone(),
        },
        crate::store::HistoricalReceiptTimestamps {
            started_at: t0 - 10,
            finished_at: t0 - 10,
            last_http_success_at: t0 - 10,
            last_success_at: t0 - 10,
            now_at: t0 - 10,
        },
        10,
    ));
    let mut check_pass = crate::store::ReconciliationPass::default();
    let mut check_meta = crate::store::ReconciliationSelectionMeta::default();
    let with_witness = rt
        .ctx
        .store
        .recovery_head_offer(
            &rt.ctx.config,
            LaneId::Mine,
            t0,
            &mut check_pass,
            0,
            None,
            Some(&rt.ctx.historical_receipts),
            Some(&mut check_meta),
        )
        .unwrap()
        .expect("M-01 setup: offer with witness");
    assert!(
        with_witness.normal.0 == t0 - 20
            && check_meta
                .delayed_historical
                .iter()
                .any(|(id, _)| *id == 972),
        "M-01 setup: valid open-receipt witness must genuinely defer row 972 so eligible row 971 leads (got {with_witness:?}, meta={check_meta:?})"
    );
    let ext_db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    ext_db
        .execute(
            "UPDATE lane_observations SET challenge=json_set(challenge,'$.m01_ext',1) WHERE lane='mine'",
            [],
        )
        .unwrap();
    drop(ext_db);
    let mut ext_meta = crate::store::ReconciliationSelectionMeta::default();
    let after_ext = rt
        .ctx
        .store
        .recovery_head_offer(
            &rt.ctx.config,
            LaneId::Mine,
            t0,
            &mut check_pass,
            0,
            None,
            Some(&rt.ctx.historical_receipts),
            Some(&mut ext_meta),
        )
        .unwrap()
        .expect("M-01 control: offer after external write");
    assert!(
        check_pass.is_invalidated()
            && after_ext.normal == (t0 - 5, false)
            && ext_meta.promoted_ops.contains(&972),
        "M-01 control: external DB write MUST invalidate pass and promote witnessed row 972"
    );

    rt.plan().unwrap();
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let obs_after: i64 = db
        .query_row(
            "SELECT observed_at FROM runtime_state WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(db);
    assert!(
        obs_after >= t0,
        "M-01: recovery launch heartbeat must advance stale runtime_state.observed_at"
    );
    let wait_m1 = tokio::time::Instant::now() + Duration::from_secs(3);
    while (ans_hb_hits.load(Ordering::Relaxed) == 0 || mine_elig_hits.load(Ordering::Relaxed) == 0)
        && tokio::time::Instant::now() < wait_m1
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        ans_hb_hits.load(Ordering::Relaxed) >= 1,
        "M-01: lane 1 overdue job 970 must dispatch"
    );
    assert!(
        mine_elig_hits.load(Ordering::Relaxed) >= 1,
        "M-01: lane 2 eligible job 971 must dispatch after lane 1 heartbeat in the same pass"
    );
    assert_eq!(
        mine_hb_hits.load(Ordering::Relaxed),
        0,
        "M-01: lane 1 heartbeat must NOT invalidate shared pass or promote witnessed row 972"
    );
    while rt.ctx.recovery.iter().any(|r| !r.reads.is_empty()) {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?2, 0), ('reconciliation:missing:answer', ?2, 0)",
        rusqlite::params![t0 - 30, t0 + 600],
    )
    .unwrap();
    let ans_rev = rt.ctx.config.lane_revision(LaneId::Answer).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (980, 'answer', '800:ans-done', 'job-ans-done', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1),
                (981, 'answer', '700:ans-aged', 'job-ans-aged', NULL, 'unknown', '{\"solver\":{\"epoch\":700,\"kind\":\"answer\"}}', ?1, ?3, ?3, ?2, 1, 1)",
        rusqlite::params![t0 - 15, ctrl_gen, t0 - 90_000],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, last_http_success_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
         VALUES ('answer', 'job', '981:1', 981, 1, 0, 1, 0, ?1, ?1, ?1, ?1, 404, ?2, 0, 0)",
        rusqlite::params![t0 - 10, t0 - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (981, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({
                "lane_revision": ans_rev,
                "reconciliation": {
                    "binding_revision": 1,
                    "bound_since": t0 - 90_000,
                    "first_observed_at": t0 - 90_000,
                    "consecutive_404": 2,
                    "last_result_at": t0 - 10,
                    "last_status": 404,
                    "observer_authority_epoch": auth_ep,
                    "active_request_sequence": serde_json::Value::Null
                }
            })
            .to_string(),
            t0 - 10,
        ],
    )
    .unwrap();
    drop(db);
    let mut pf_cfg = rt.ctx.config.clone();
    pf_cfg.capabilities.answer.participation.mode =
        crate::config::ParticipationMode::ParticipationFirst;
    rt.ctx.store.runtime_state(&pf_cfg, false).unwrap();
    let ans_obs_stamp = crate::store::LaneObservationStamp {
        authority_epoch: auth_ep,
        generation: ctrl_gen,
        request_sequence: 20,
        started_at: t0 - 5,
        completed_at: t0 - 5,
    };
    let ans_adm_stamp = crate::store::AdmissionStampSnapshot {
        account_generation: ctrl_gen,
        lane_control_revision: rt
            .ctx
            .store
            .lane_control(LaneId::Answer)
            .unwrap()
            .control_revision,
        authority_epoch: auth_ep,
        lane_config_revision: ans_rev.clone(),
    };
    assert!(
        rt.ctx
            .store
            .observe_lane(
                LaneId::Answer,
                ans_obs_stamp,
                crate::store::LaneObservation {
                    epoch: 800,
                    answered: true,
                    fingerprint: "fp-a800",
                    challenge: &serde_json::json!({"epoch": 800, "answered": true}),
                },
                &ans_adm_stamp,
            )
            .unwrap()
    );
    let mut pass_pf = crate::store::ReconciliationPass::default();
    let constructs_before = crate::store::REMOTE_CONTEXT_CONSTRUCTIONS.with(|c| c.get());
    let offer_pf_fresh = rt
        .ctx
        .store
        .recovery_head_offer(
            &pf_cfg,
            LaneId::Answer,
            t0,
            &mut pass_pf,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("M-02: fresh PF offer");
    let constructs_after_warm = crate::store::REMOTE_CONTEXT_CONSTRUCTIONS.with(|c| c.get());
    assert!(
        pass_pf.lane_cached(LaneId::Answer) && constructs_after_warm > constructs_before,
        "M-02: aged row 981 must genuinely warm pass_pf.lanes[Answer] cache"
    );
    assert!(
        !offer_pf_fresh.normal.1 && offer_pf_fresh.blocking.is_none(),
        "M-02: fresh answered=true Answer epoch must classify unresolved same-epoch job as nonblocking background"
    );
    let offer_pf_cached = rt
        .ctx
        .store
        .recovery_head_offer(
            &pf_cfg,
            LaneId::Answer,
            t0,
            &mut pass_pf,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("M-02: cached PF offer");
    let constructs_after_cached = crate::store::REMOTE_CONTEXT_CONSTRUCTIONS.with(|c| c.get());
    assert_eq!(
        constructs_after_cached, constructs_after_warm,
        "M-02: warmed pass must reuse cached RemoteWorkContext without constructing another"
    );
    assert_eq!(
        offer_pf_cached, offer_pf_fresh,
        "M-02: cached and fresh blocking classification must match identically"
    );
    let mut pass_pf_uncached = crate::store::ReconciliationPass::default();
    let offer_pf_uncached = rt
        .ctx
        .store
        .recovery_head_offer(
            &pf_cfg,
            LaneId::Answer,
            t0,
            &mut pass_pf_uncached,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("M-02: independent uncached PF offer");
    assert_eq!(
        offer_pf_uncached, offer_pf_cached,
        "M-02: uncached and cached offers must match identically"
    );
    let mut strict_cfg = rt.ctx.config.clone();
    strict_cfg.capabilities.answer.participation.mode = crate::config::ParticipationMode::Strict;
    let mut pass_strict = crate::store::ReconciliationPass::default();
    let offer_strict = rt
        .ctx
        .store
        .recovery_head_offer(
            &strict_cfg,
            LaneId::Answer,
            t0,
            &mut pass_strict,
            0,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("M-02: strict offer");
    assert!(
        offer_strict.normal.1 && offer_strict.blocking.is_some(),
        "M-02: Strict mode must preserve blocking classification for unresolved same-epoch job"
    );

    let judge_rev = rt.ctx.config.lane_revision(LaneId::Judge).unwrap();
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (850, 'judge', 'asgn-absent', 'prepared', '{\"kind\":\"grade\",\"assignment\":\"asgn-absent\",\"epoch\":500}', ?1, ?1, ?1, ?2, ?3, 1)",
        rusqlite::params![t0 - 10, ctrl_gen, judge_rev],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (850, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![serde_json::json!({"lane_revision": judge_rev}).to_string(), t0 - 10],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target),
        "M-03: prepared Judge op without inventory must offer launchable target"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    let wait_j = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < wait_j {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(judge_asgn_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        None,
        "M-03: atomic complete negative inventory resolves locally via ConfirmAbsent and must NOT bid for a probe"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        judge_asgn_hits.load(Ordering::Relaxed),
        1,
        "M-03: ConfirmAbsent retirement must not issue any extra HTTP request"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let st850: String = db
        .query_row("SELECT state FROM operations WHERE id=850", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(st850, "discarded");

    let tx_res_nb = "a".repeat(64);
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('answer', ?1, 0), ('mine', ?2, 0), ('judge', ?2, 0),
                ('reconciliation:answer', ?2, 0), ('reconciliation:fair:answer', ?2, 0), ('reconciliation:missing:answer', ?2, 0),
                ('reconciliation:mine', ?3, 0), ('reconciliation:fair:mine', ?2, 0), ('reconciliation:missing:mine', ?2, 0),
                ('reconciliation:judge', ?2, 0), ('reconciliation:fair:judge', ?2, 0), ('reconciliation:missing:judge', ?2, 0)",
        rusqlite::params![t0 - 10, t0 + 600, t0 - 60],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (988, 'mine', '800:hold-1', 'job-hold-1', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"mine\"}}', ?4, ?4, ?4, ?2, 1, 1),
                (989, 'mine', '800:hold-2', 'job-hold-2', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"mine\"}}', ?4, ?4, ?4, ?2, 1, 1),
                (990, 'answer', '700:res-nb', NULL, ?5, 'confirmed', '{\"solver\":{\"epoch\":700,\"kind\":\"answer\"}}', ?1, ?1, ?1, ?2, 1, 1),
                (991, 'judge', '800:res-blk', 'job-res-blk', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"judge\"}}', ?3, ?3, ?3, ?2, 1, 1)",
        rusqlite::params![t0 - 300, ctrl_gen, t0 - 20, t0 - 400, tx_res_nb],
    )
    .unwrap();
    drop(db);

    once_fail.store(true, Ordering::Relaxed);
    let meta = crate::protocol::RequestMeta {
        request_id: "req-l01-l02".to_owned(),
        database_id: "db-l01-l02".to_owned(),
        authority_epoch: rt.ctx.authority_epoch,
        owner: Some(LaneId::Mine),
        operation_id: None,
        read_key: None,
        binding_revision: None,
        dispatch_sequence: Some(99),
    };
    let l_drop = rt.ctx.protocol.reserve_read_lease(Endpoint::Job).unwrap();
    let _ = rt
        .ctx
        .protocol
        .get_with_slot(
            Endpoint::Job,
            Some("job-once-brk"),
            crate::protocol::ReadDeadline::seconds(2).unwrap(),
            meta.clone(),
            Some(crate::protocol::HeaderRestrictionsSlot::new()),
            Some(rt.ctx.protocol.capture_fence_token()),
            None,
            Some(l_drop),
        )
        .await;
    assert_eq!(
        rt.ctx.protocol.effective_aimd_limit(),
        3,
        "L-01: real text/plain 502 transport outage must halve AIMD limit from 6 to 3"
    );
    rt.ctx.config.capabilities.judge.participation.mode = crate::config::ParticipationMode::Strict;
    hold_challenge.store(true, Ordering::Relaxed);
    rt.plan().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), hold_entered.notified()).await;
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE schedule SET next_at=?1 WHERE kind='reconciliation:mine'",
        rusqlite::params![t0 - 60],
    )
    .unwrap();
    drop(db);
    rt.plan().unwrap();
    assert!(
        !rt.ctx.physical_challenges.is_empty(),
        "L-01: foreground challenge read must occupy 1 AIMD slot leaving background_cap=2 and blocking_cap=3"
    );
    assert_eq!(
        rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Mine)]
            .reads
            .len(),
        2,
        "L-01: Mine jobs must saturate background_cap=2"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE schedule SET next_at=?1 WHERE kind='reconciliation:answer'",
        rusqlite::params![t0 - 60],
    )
    .unwrap();
    drop(db);
    rt.plan().unwrap();
    assert!(
        rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Answer)]
            .reads
            .is_empty(),
        "L-01: nonblocking Answer receipt alone must NOT claim the +1 blocking-only reserve slot"
    );
    assert_eq!(
        res_nonblock_hits.load(Ordering::Relaxed),
        0,
        "L-01: nonblocking Answer receipt alone must dispatch zero HTTP requests at background_cap"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "UPDATE schedule SET next_at=?1 WHERE kind='reconciliation:judge'",
        rusqlite::params![t0 - 60],
    )
    .unwrap();
    drop(db);
    rt.plan().unwrap();
    let wait_rb = tokio::time::Instant::now() + Duration::from_secs(3);
    while res_block_hits.load(Ordering::Relaxed) == 0 && tokio::time::Instant::now() < wait_rb {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        res_block_hits.load(Ordering::Relaxed) >= 1,
        "L-01: HostAccess::plan must dispatch blocking Judge job on the +1 reserve slot once active_recovery == background_cap"
    );
    assert_eq!(
        res_nonblock_hits.load(Ordering::Relaxed),
        0,
        "L-01: HostAccess::plan must NOT dispatch older nonblocking Answer receipt on the +1 blocking reserve slot"
    );
    hold_challenge.store(false, Ordering::Relaxed);
    hold_notify.notify_waiters();
    let wait_clr = tokio::time::Instant::now() + Duration::from_secs(3);
    while (!rt.ctx.physical_challenges.is_empty()
        || rt.ctx.recovery.iter().any(|r| !r.reads.is_empty()))
        && tokio::time::Instant::now() < wait_clr
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    for _ in 0..2 {
        let l_open = rt.ctx.protocol.reserve_read_lease(Endpoint::Job).unwrap();
        let _ = rt
            .ctx
            .protocol
            .get_with_slot(
                Endpoint::Job,
                Some("job-once-brk"),
                crate::protocol::ReadDeadline::seconds(2).unwrap(),
                meta.clone(),
                Some(crate::protocol::HeaderRestrictionsSlot::new()),
                Some(rt.ctx.protocol.capture_fence_token()),
                None,
                Some(l_open),
            )
            .await;
    }
    assert_ne!(
        rt.ctx.protocol.blocked_classes_mask() & (1u8 << 7),
        0,
        "L-02: second real 502 transport failure must genuinely open the origin/aggregate circuit breaker"
    );
    once_fail.store(false, Ordering::Relaxed);
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM operation_links", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor)
         VALUES ('answer', ?1, 0), ('mine', ?1, 0), ('judge', ?1, 0),
                ('reconciliation:answer', ?1, 0), ('reconciliation:fair:answer', ?1, 0), ('reconciliation:missing:answer', ?1, 0),
                ('reconciliation:mine', ?1, 0), ('reconciliation:fair:mine', ?1, 0), ('reconciliation:missing:mine', ?1, 0),
                ('reconciliation:judge', ?2, 0), ('reconciliation:fair:judge', ?1, 0), ('reconciliation:missing:judge', ?1, 0)",
        rusqlite::params![t0 + 600, t0 - 30],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (995, 'judge', '800:once-brk', 'job-once-brk', NULL, 'queued', '{\"solver\":{\"epoch\":800,\"kind\":\"judge\"}}', ?1, ?1, ?1, ?2, 1, 1)",
        rusqlite::params![t0 - 30, ctrl_gen],
    )
    .unwrap();
    drop(db);
    let hits_before = once_job_hits.load(Ordering::Relaxed);
    rt.plan().unwrap();
    assert!(
        rt.ctx.recovery[crate::runtime::registry::lane_index(LaneId::Judge)]
            .reads
            .is_empty()
            && once_job_hits.load(Ordering::Relaxed) == hits_before,
        "L-02: continuous plan must defer while Job class circuit breaker is authentically open"
    );
    rt.ctx.once = Some(crate::runtime::host::OncePlan::capture(&mut rt.ctx).unwrap());
    rt.plan().unwrap();
    let wait_once = tokio::time::Instant::now() + Duration::from_secs(3);
    while once_job_hits.load(Ordering::Relaxed) == hits_before
        && tokio::time::Instant::now() < wait_once
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        once_job_hits.load(Ordering::Relaxed) > hits_before,
        "L-02: --once plan must bypass an authentically open circuit breaker and dispatch the eligible GET"
    );
    rt.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn judge_target_launchability_parity_terminal_stale_and_hydration() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let target_hydrate = "1".repeat(64);
    let target_local = "2".repeat(64);
    let other_a = "3".repeat(64);
    let other_b = "4".repeat(64);

    let mode = Arc::new(AtomicUsize::new(0));
    let tx_503 = Arc::new(AtomicBool::new(false));
    let asgn_hits = Arc::new(AtomicUsize::new(0));
    let tx_hits = Arc::new(AtomicUsize::new(0));
    let me_hits = Arc::new(AtomicUsize::new(0));
    let ch_hits = Arc::new(AtomicUsize::new(0));
    let m = Arc::clone(&mode);
    let t503 = Arc::clone(&tx_503);
    let ah = Arc::clone(&asgn_hits);
    let th = Arc::clone(&tx_hits);
    let mh = Arc::clone(&me_hits);
    let chh = Arc::clone(&ch_hits);
    let th_id = target_hydrate.clone();
    let tl_id = target_local.clone();
    let oa_id = other_a.clone();
    let ob_id = other_b.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let m = Arc::clone(&m);
            let t503 = Arc::clone(&t503);
            let ah = Arc::clone(&ah);
            let th = Arc::clone(&th);
            let mh = Arc::clone(&mh);
            let chh = Arc::clone(&chh);
            let th_id = th_id.clone();
            let tl_id = tl_id.clone();
            let oa_id = oa_id.clone();
            let ob_id = ob_id.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = if path.contains("/api/hosted/me") {
                    mh.fetch_add(1, Ordering::Relaxed);
                    (
                        "200 OK",
                        format!(
                            r#"{{"address":"poa1{}","registered":true}}"#,
                            "1".repeat(32)
                        ),
                    )
                } else if path.contains("/api/hosted/challenge") {
                    chh.fetch_add(1, Ordering::Relaxed);
                    (
                        "200 OK",
                        r#"{"epoch":500,"words":["alpha"],"min_chars":1,"max_chars":100,"answered":false}"#
                            .to_owned(),
                    )
                } else if path.contains("/api/explorer/tx/") {
                    th.fetch_add(1, Ordering::Relaxed);
                    if t503.load(Ordering::Relaxed) {
                        (
                            "503 Service Unavailable",
                            r#"{"error":"hydration temporarily unavailable"}"#.to_owned(),
                        )
                    } else {
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"{th_id}","body":{{"type":"challenge","epoch":500,"answer":"alpha","words":["alpha"]}}}}"#
                            ),
                        )
                    }
                } else if path.contains("/api/hosted/assignments") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    let b = match m.load(Ordering::Relaxed) {
                        0 => {
                            if path.contains("offset=1") {
                                format!(
                                    r#"{{"assignments":[{{"answer_txid":"{ob_id}","answer_epoch":500,"answer":"b","words":["b"]}}],"has_more":false}}"#
                                )
                            } else {
                                format!(
                                    r#"{{"assignments":[{{"answer_txid":"{oa_id}","answer_epoch":500,"answer":"a","words":["a"]}}],"has_more":true}}"#
                                )
                            }
                        }
                        1 => format!(
                            r#"{{"assignments":[{{"answer_txid":"{tl_id}","answer_epoch":500,"answer":"alpha","words":["alpha"]}}],"has_more":false}}"#
                        ),
                        3 => format!(
                            r#"{{"assignments":[{{"answer_txid":"{oa_id}","answer_epoch":500,"answer":"a","words":[],"pending_meta":{{"expires_at_epoch":501}}}},{{"answer_txid":"{th_id}","answer":"alpha","words":["alpha"],"pending_meta":{{"expires_at_epoch":509}}}}],"has_more":false}}"#
                        ),
                        _ => format!(
                            r#"{{"assignments":[{{"answer_txid":"{th_id}","answer":"alpha","words":["alpha"]}}],"has_more":false}}"#
                        ),
                    };
                    ("200 OK", b)
                } else {
                    ("200 OK", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Off;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.retry_seconds = 1;
    let (_tmp, mut rt, _stop) = fixture_with(cfg);
    let t0 = now();
    let ctrl_gen = rt.ctx.store.control().unwrap().generation;
    let judge_rev = rt.ctx.config.lane_revision(LaneId::Judge).unwrap();

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('judge', ?1, 0)",
        [t0 + 600],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (910, 'judge', ?1, 'prepared', ?2, ?3, ?3, ?3, ?4, ?5, 1)",
        rusqlite::params![
            target_hydrate,
            serde_json::json!({"kind": "grade", "assignment": target_hydrate, "epoch": 500})
                .to_string(),
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (910, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    drop(db);

    mode.store(0, Ordering::Relaxed);
    for expected_hits in 1..=2 {
        assert_eq!(
            rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
            Some(crate::runtime::registry::StagedReadKind::Target)
        );
        rt.flush_staged_lane_read(LaneId::Judge).unwrap();
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
            rt.collect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(asgn_hits.load(Ordering::Relaxed), expected_hits);
    }
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        None,
        "R3-M1: terminal multi-page Page::Partial (more=false) is paced by plan() and must NOT bid as launchable"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        asgn_hits.load(Ordering::Relaxed),
        2,
        "R3-M1: terminal partial advance must launch zero extra assignment GETs"
    );

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (911, 'judge', ?1, 'prepared', ?2, ?3, ?3, ?3, ?4, ?5, 1)",
        rusqlite::params![
            target_local,
            serde_json::json!({"kind": "grade", "assignment": target_local, "epoch": 500})
                .to_string(),
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (911, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    drop(db);
    mode.store(1, Ordering::Relaxed);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(asgn_hits.load(Ordering::Relaxed), 3);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        None,
        "R4-L4: current assignment with answer_epoch consumes locally and must NOT bid for a probe"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert!(
        rt.lanes.read_source(LaneId::Judge).is_none()
            && asgn_hits.load(Ordering::Relaxed) == 3
            && tx_hits.load(Ordering::Relaxed) == 0,
        "R4-L4: current local consumption must advance without launching any HTTP read"
    );

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (913, 'judge', ?1, 'prepared', ?2, ?3, ?3, ?3, ?4, ?5, 1)",
        rusqlite::params![
            target_local,
            serde_json::json!({"kind": "grade", "assignment": target_local, "epoch": 500})
                .to_string(),
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (913, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    drop(db);
    rt.lanes.advance_lane(LaneId::Judge, &mut rt.ctx).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(asgn_hits.load(Ordering::Relaxed), 4);
    rt.ctx.authority_epoch += 1;
    rt.ctx
        .store
        .set_authority_epoch(rt.ctx.authority_epoch)
        .unwrap();
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        None,
        "R4-L4: stale targeted inventory gets paced in plan() pre-step and must NOT bid as launchable"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        asgn_hits.load(Ordering::Relaxed),
        4,
        "R4-L4: stale targeted inventory advance must pace without launching HTTP"
    );

    let req_912 = serde_json::to_string(&Input {
        solver: crate::solver::SolverRequest {
            id: "req-912".to_owned(),
            kind: LaneId::Judge,
            epoch: 500,
            words: vec!["alpha".to_owned()],
            min_chars: 1,
            max_chars: 100,
            assignment: Some(target_hydrate.clone()),
            candidate: Some("alpha".to_owned()),
            history: vec![],
            guidance: String::new(),
            core_guidance: String::new(),
            candidate_author: None,
            author_history: Some(crate::protocol::AuthorHistory::default()),
        },
        challenge_fingerprint: None,
    })
    .unwrap();
    let payload_912 = serde_json::json!({
        "assignment": target_hydrate,
        "score": 2,
        "reasoning": "Valid hydration match covering alpha cleanly."
    })
    .to_string();
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, payload, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (912, 'judge', ?1, 'prepared', ?2, ?3, ?4, ?4, ?4, ?5, ?6, 1)",
        rusqlite::params![
            target_hydrate,
            req_912,
            payload_912,
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (912, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    drop(db);
    mode.store(2, Ordering::Relaxed);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target)
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(asgn_hits.load(Ordering::Relaxed), 5);
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target),
        "R4-L4: found assignment without answer_epoch requires hydration GET and MUST report launchable target"
    );
    rt.ctx.controller = false;
    assert!(
        !rt.ctx.active(LaneId::Judge).unwrap(),
        "R5-L2: non-controller host must mark Judge inactive while preserving admission stamp"
    );
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target),
        "R4-M1: inactive fallback targeted hydration MUST still report launchable target"
    );
    rt.flush_staged_lane_read(LaneId::Judge).unwrap();
    assert_eq!(
        rt.lanes.read_source(LaneId::Judge),
        Some(crate::runtime::read_adapter::SOURCE_TARGET),
        "R4-M1: inactive fallback advance_lane must dispatch targeted hydration GET"
    );
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        tx_hits.load(Ordering::Relaxed),
        1,
        "R5-L1: valid challenge hydration tx must complete cleanly"
    );
    assert!(
        rt.lanes.judge.ready.is_some(),
        "R5-L1: valid hydration must positively consume op 912 into Judge ready state rather than retiring/discarding it"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let op_912_state: String = db
        .query_row("SELECT state FROM operations WHERE id = 912", [], |r| {
            r.get(0)
        })
        .unwrap();
    let (hyd_failures, hyd_status): (i64, Option<i64>) = db
        .query_row(
            "SELECT failures, status FROM read_state WHERE owner = 'judge' AND purpose = 'assignment' AND resource = ?1",
            [&target_hydrate],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        op_912_state, "prepared",
        "R5-L1: positive hydration must preserve prepared op 912 instead of retiring it"
    );
    assert_eq!(
        (hyd_failures, hyd_status),
        (0, Some(200)),
        "R5-L1: hydration read_state must record 200 OK with zero failures"
    );
    drop(db);
    rt.lanes.judge.ready = None;
    rt.ctx.controller = true;

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, payload, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (915, 'judge', ?1, 'prepared', ?2, ?3, ?4, ?4, ?4, ?5, ?6, 1)",
        rusqlite::params![
            target_hydrate,
            req_912,
            payload_912,
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (915, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    drop(db);
    rt.lanes.advance_lane(LaneId::Judge, &mut rt.ctx).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::Target),
        "R6-L1: live targeted hydration inventory must bid Target before pause"
    );
    let gate = crate::store::AccountAdmissionGuard::acquire(&rt.ctx.config).unwrap();
    rt.ctx.store.set_paused(true, &gate).unwrap();
    assert!(
        !rt.ctx.active(LaneId::Judge).unwrap(),
        "R6-L1: supported set_paused(true) must bump generation and mark Judge inactive"
    );
    let tx_before_pause = tx_hits.load(Ordering::Relaxed);
    let asgn_before_pause = asgn_hits.load(Ordering::Relaxed);
    let ch_before_pause = ch_hits.load(Ordering::Relaxed);
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    rt.plan().unwrap();
    assert!(
        !rt.lanes.has_read(LaneId::Judge)
            && !rt.lanes.has_read(LaneId::Answer)
            && !rt.lanes.has_read(LaneId::Mine)
            && rt.ctx.staged_challenges.is_empty(),
        "R6-L1/R8-L1: full rt.plan() after real operator pause must synchronously hold zero read flights across all lanes"
    );
    assert_eq!(
        (
            tx_hits.load(Ordering::Relaxed),
            asgn_hits.load(Ordering::Relaxed),
            ch_hits.load(Ordering::Relaxed),
        ),
        (tx_before_pause, asgn_before_pause, ch_before_pause),
        "R6-L1: full rt.plan() after real operator pause must invalidate live targeted inventory and launch zero HTTP reads"
    );
    rt.ctx.store.set_paused(false, &gate).unwrap();
    let ctrl_gen = rt.ctx.store.control().unwrap().generation;

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT INTO operations (id, kind, work_key, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
         VALUES (914, 'judge', ?1, 'prepared', ?2, ?3, ?3, ?3, ?4, ?5, 1)",
        rusqlite::params![
            target_hydrate,
            req_912,
            t0 - 10,
            ctrl_gen,
            judge_rev
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
         VALUES (914, ?1, '{}', ?2, ?2, '{}')",
        rusqlite::params![
            serde_json::json!({"lane_revision": judge_rev}).to_string(),
            t0 - 10
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 - 20, t0 + 600],
    )
    .unwrap();
    drop(db);
    rt.lanes.advance_lane(LaneId::Judge, &mut rt.ctx).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 - 20, t0 - 120],
    )
    .unwrap();
    drop(db);
    tx_503.store(true, Ordering::Relaxed);
    let meta = crate::protocol::RequestMeta {
        request_id: "r4-m2-503".to_owned(),
        database_id: "db-r4-m2".to_owned(),
        authority_epoch: rt.ctx.authority_epoch,
        owner: Some(LaneId::Judge),
        operation_id: None,
        read_key: None,
        binding_revision: None,
        dispatch_sequence: Some(1),
    };
    for _ in 0..2 {
        let lease = rt
            .ctx
            .protocol
            .reserve_read_lease(Endpoint::ExplorerTx)
            .unwrap();
        let _ = rt
            .ctx
            .protocol
            .get_with_slot(
                Endpoint::ExplorerTx,
                Some(&target_hydrate),
                crate::protocol::ReadDeadline::seconds(2).unwrap(),
                meta.clone(),
                Some(crate::protocol::HeaderRestrictionsSlot::new()),
                Some(rt.ctx.protocol.capture_fence_token()),
                None,
                Some(lease),
            )
            .await;
    }
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    let blocked_mask = rt.ctx.protocol.blocked_classes_mask();
    assert_ne!(
        blocked_mask & (1u8 << crate::runtime::read_adapter::CLASS_HYDRATION),
        0,
        "R4-M2: two structured 503s must open ExplorerTx hydration class breaker"
    );
    assert_eq!(
        blocked_mask & (1u8 << crate::runtime::read_adapter::CLASS_INVENTORY),
        0,
        "R5-M1: Assignments class must remain open while ExplorerTx hydration is blocked"
    );
    rt.ctx.config.capabilities.answer.mode = Mode::Active;
    rt.ctx.config.capabilities.answer.schedule.poll_seconds = 300;
    rt.ctx
        .store
        .set_authority_epoch(rt.ctx.authority_epoch)
        .unwrap();
    rt.ctx.store.runtime_state(&rt.ctx.config, false).unwrap();
    let tx_hits_before = tx_hits.load(Ordering::Relaxed);
    let asgn_hits_before = asgn_hits.load(Ordering::Relaxed);
    let me_hits_before = me_hits.load(Ordering::Relaxed);
    let ch_hits_before = ch_hits.load(Ordering::Relaxed);
    rt.plan().unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while me_hits.load(Ordering::Relaxed) == me_hits_before
        && ch_hits.load(Ordering::Relaxed) == ch_hits_before
        && tokio::time::Instant::now() < dl
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        (
            tx_hits.load(Ordering::Relaxed),
            asgn_hits.load(Ordering::Relaxed)
        ),
        (tx_hits_before, asgn_hits_before),
        "R5-M1: aggregate probe arbitration must skip Judge entirely when blocked target handles pass"
    );
    assert!(
        me_hits.load(Ordering::Relaxed) > me_hits_before
            || ch_hits.load(Ordering::Relaxed) > ch_hits_before,
        "R5-M1: aggregate probe arbitration must award the scarce probe directly to unblocked Answer"
    );
    while rt.ctx.identity.is_some()
        || rt.lanes.has_read(LaneId::Answer)
        || rt.lanes.has_read(LaneId::Judge)
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM operation_evidence", []).unwrap();
    db.execute("DELETE FROM read_state", []).unwrap();
    db.execute("DELETE FROM operations", []).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 - 120, t0 - 10],
    )
    .unwrap();
    drop(db);
    let ans_status = crate::store::lane_control_status(&rt.ctx.config, LaneId::Answer).unwrap();
    crate::store::set_lane_paused(
        &rt.ctx.config,
        LaneId::Answer,
        true,
        ans_status["desired"]["control_token"].as_str().unwrap(),
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    rt.ctx.store.runtime_state(&rt.ctx.config, false).unwrap();
    assert!(!rt.ctx.active(LaneId::Answer).unwrap());
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Answer).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::OrdinaryHead),
        "R5-Terra: lane-paused Answer with overdue ordinary discovery must stage OrdinaryHead"
    );
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::OrdinaryHead),
        "R5-M1: ordinary overdue Judge with no targeted work must still stage OrdinaryHead"
    );
    mode.store(0, Ordering::Relaxed);
    let ch_before_p1 = ch_hits.load(Ordering::Relaxed);
    let asgn_before_p1 = asgn_hits.load(Ordering::Relaxed);
    rt.plan().unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while (asgn_hits.load(Ordering::Relaxed) == asgn_before_p1 || rt.lanes.has_read(LaneId::Judge))
        && tokio::time::Instant::now() < dl
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        (
            asgn_hits.load(Ordering::Relaxed) - asgn_before_p1,
            ch_hits.load(Ordering::Relaxed) - ch_before_p1
        ),
        (1, 0),
        "R5-Terra: oldest-last-served Judge wins first scarce probe while paused Answer is prevented from bypassing arbitration"
    );
    assert_eq!(
        rt.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::OrdinaryImmediate),
        "R5-M1: ordinary multi-page inventory (more=true) must stage OrdinaryImmediate"
    );

    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute("DELETE FROM read_state WHERE purpose != 'identity'", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 - 120, t0 - 10],
    )
    .unwrap();
    drop(db);
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    let ch_before_p2 = ch_hits.load(Ordering::Relaxed);
    let asgn_before_p2 = asgn_hits.load(Ordering::Relaxed);
    rt.plan().unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while (ch_hits.load(Ordering::Relaxed) == ch_before_p2 || rt.lanes.has_read(LaneId::Answer))
        && tokio::time::Instant::now() < dl
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        (
            ch_hits.load(Ordering::Relaxed) - ch_before_p2,
            asgn_hits.load(Ordering::Relaxed) - asgn_before_p2
        ),
        (1, 0),
        "R5-Terra: once Judge has been served, lane-paused Answer ordinary bid wins next scarce aggregate probe fairly"
    );

    rt.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn r7_wordless_selection_deferred_activity_and_mid_tick_off_reload() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let wordless_id = "a1".repeat(32);
    let hydrate_id = "b2".repeat(32);
    let ch_hits = Arc::new(AtomicUsize::new(0));
    let asgn_hits = Arc::new(AtomicUsize::new(0));
    let tx_hits = Arc::new(AtomicUsize::new(0));
    let inv_mode = Arc::new(AtomicUsize::new(0));
    let tx_503 = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chh = Arc::clone(&ch_hits);
    let ah = Arc::clone(&asgn_hits);
    let th = Arc::clone(&tx_hits);
    let im = Arc::clone(&inv_mode);
    let t503 = Arc::clone(&tx_503);
    let wid = wordless_id.clone();
    let hid = hydrate_id.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let chh = Arc::clone(&chh);
            let ah = Arc::clone(&ah);
            let th = Arc::clone(&th);
            let im = Arc::clone(&im);
            let t503 = Arc::clone(&t503);
            let wid = wid.clone();
            let hid = hid.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = if path.contains("/api/hosted/me") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"address":"poa1{}","registered":true}}"#,
                            "1".repeat(32)
                        ),
                    )
                } else if path.contains("/api/hosted/challenge") {
                    chh.fetch_add(1, Ordering::Relaxed);
                    ("200 OK", r#"{"epoch":500,"words":["alpha"],"min_chars":1,"max_chars":100,"answered":false}"#.to_owned())
                } else if path.contains("/api/explorer/tx/") {
                    th.fetch_add(1, Ordering::Relaxed);
                    if t503.load(Ordering::Relaxed) {
                        (
                            "503 Service Unavailable",
                            r#"{"error":"hydration temporarily unavailable"}"#.to_owned(),
                        )
                    } else {
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"{hid}","body":{{"type":"challenge","epoch":500,"answer":"alpha","words":["alpha"]}}}}"#
                            ),
                        )
                    }
                } else if path.contains("/api/hosted/assignments") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    match im.load(Ordering::Relaxed) {
                        0 => (
                            "200 OK",
                            format!(
                                r#"{{"assignments":[{{"answer_txid":"{hid}","answer":"alpha","words":["alpha"],"pending_meta":{{"expires_at_epoch":501}}}}],"has_more":false}}"#
                            ),
                        ),
                        _ => (
                            "200 OK",
                            format!(
                                r#"{{"assignments":[{{"answer_txid":"{wid}","answer_epoch":500,"answer":"alpha","words":[],"pending_meta":{{"expires_at_epoch":501}}}},{{"answer_txid":"{hid}","answer":"alpha","words":["alpha"],"pending_meta":{{"expires_at_epoch":509}}}}],"has_more":false}}"#
                            ),
                        ),
                    }
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let make_cfg = |judge_mode: Mode| {
        let mut cfg = Config::default();
        cfg.network.base_url = format!("http://{addr}");
        cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
        cfg.capabilities.answer.mode = Mode::Active;
        cfg.capabilities.mine.mode = Mode::Off;
        cfg.capabilities.judge.mode = judge_mode;
        cfg.capabilities.answer.schedule.poll_seconds = 300;
        cfg.capabilities.judge.schedule.poll_seconds = 300;
        cfg.capabilities.judge.schedule.retry_seconds = 1;
        cfg
    };

    let t0 = now();
    let (_tmp_ctrl, mut rt_ctrl, _stop_ctrl) = fixture_with(make_cfg(Mode::ReadOnly));
    rt_ctrl.ctx.start_identity(LaneId::Answer).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt_ctrl.ctx.identity.is_some() && tokio::time::Instant::now() < dl {
        rt_ctrl.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rt_ctrl.ctx.permit_current().unwrap());
    let db =
        rusqlite::Connection::open(rt_ctrl.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 + 600, t0 - 10],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        rt_ctrl.ctx.protocol.blocked_classes_mask(),
        0,
        "R7-L1: fresh fixture must start with zero blocked classes"
    );
    let asgn_before_ctrl = asgn_hits.load(Ordering::Relaxed);
    rt_ctrl
        .lanes
        .advance_lane(LaneId::Judge, &mut rt_ctrl.ctx)
        .unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt_ctrl.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt_ctrl.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(asgn_hits.load(Ordering::Relaxed), asgn_before_ctrl + 1);
    assert_eq!(
        rt_ctrl.stage_and_bid_lane(LaneId::Judge).unwrap(),
        Some(crate::runtime::registry::StagedReadKind::OrdinaryImmediate),
        "R7-L1 control: with ExplorerTx open and only row 2 present, Judge MUST bid hydration"
    );
    rt_ctrl.shutdown().await.unwrap();

    inv_mode.store(1, Ordering::Relaxed);
    for case in ["readonly", "active", "lane_paused"] {
        let judge_mode = if case == "readonly" {
            Mode::ReadOnly
        } else {
            Mode::Active
        };
        let (_tmp_c, mut rt_c, _stop_c) = fixture_with(make_cfg(judge_mode));
        rt_c.ctx.start_identity(LaneId::Answer).unwrap();
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt_c.ctx.identity.is_some() && tokio::time::Instant::now() < dl {
            rt_c.collect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rt_c.ctx.permit_current().unwrap());
        if case == "lane_paused" {
            let j_status =
                crate::store::lane_control_status(&rt_c.ctx.config, LaneId::Judge).unwrap();
            let _ = crate::store::set_lane_paused(
                &rt_c.ctx.config,
                LaneId::Judge,
                true,
                j_status["desired"]["control_token"].as_str().unwrap(),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            rt_c.ctx
                .store
                .runtime_state(&rt_c.ctx.config, false)
                .unwrap();
        }
        let db =
            rusqlite::Connection::open(rt_c.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
            [t0 + 600, t0 - 10],
        )
        .unwrap();
        drop(db);
        let asgn_before_fetch = asgn_hits.load(Ordering::Relaxed);
        rt_c.lanes
            .advance_lane(LaneId::Judge, &mut rt_c.ctx)
            .unwrap();
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt_c.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
            rt_c.collect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            asgn_hits.load(Ordering::Relaxed),
            asgn_before_fetch + 1,
            "R7-L1 ({case}): must actually fetch two-row inventory before the contested probe race"
        );
        assert_eq!(
            rt_c.ctx.protocol.blocked_classes_mask(),
            0,
            "R7-L1 ({case}): ExplorerTx MUST remain open before the contested probe race"
        );
        let db =
            rusqlite::Connection::open(rt_c.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        db.execute("DELETE FROM read_state WHERE purpose != 'identity'", [])
            .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
            [t0 - 120, t0 + 600],
        )
        .unwrap();
        drop(db);
        rt_c.ctx
            .protocol
            .origin_router()
            .open_aggregate_probe_ready_for_test();
        let ch_before = ch_hits.load(Ordering::Relaxed);
        let tx_before = tx_hits.load(Ordering::Relaxed);
        let asgn_before = asgn_hits.load(Ordering::Relaxed);
        rt_c.plan().unwrap();
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while (ch_hits.load(Ordering::Relaxed) == ch_before || rt_c.lanes.has_read(LaneId::Answer))
            && tokio::time::Instant::now() < dl
        {
            rt_c.collect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            (
                ch_hits.load(Ordering::Relaxed) - ch_before,
                tx_hits.load(Ordering::Relaxed) - tx_before,
                asgn_hits.load(Ordering::Relaxed) - asgn_before,
            ),
            (1, 0, 0),
            "R7-L1 ({case}): wordless first row must stop selection before row 2 hydration and let Answer win the scarce probe"
        );
        let db =
            rusqlite::Connection::open(rt_c.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        let reason: Option<String> = db
            .query_row(
                "SELECT json_extract(lane_participation, '$.judge.assessment.assessment_reason') FROM runtime_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(db);
        assert_eq!(
            reason.as_deref(),
            Some("required_words_absent"),
            "R7-L1 ({case}): first wordless row must actually be selected and reported as required_words_absent"
        );
        if case == "active" {
            assert!(
                rt_c.ctx.assignment_blocker(&wordless_id).unwrap().is_some(),
                "R7-L1 (active): Active Judge must record local abstention for the wordless first row"
            );
        }
        rt_c.shutdown().await.unwrap();
    }

    inv_mode.store(0, Ordering::Relaxed);
    tx_503.store(true, Ordering::Relaxed);
    let (_tmp, mut rt, _stop) = fixture_with(make_cfg(Mode::ReadOnly));
    rt.ctx.start_identity(LaneId::Answer).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.ctx.identity.is_some() && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rt.ctx.permit_current().unwrap());
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 + 600, t0 - 10],
    )
    .unwrap();
    drop(db);
    let asgn_before_def = asgn_hits.load(Ordering::Relaxed);
    rt.lanes.advance_lane(LaneId::Judge, &mut rt.ctx).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(asgn_hits.load(Ordering::Relaxed), asgn_before_def + 1);
    let meta = crate::protocol::RequestMeta {
        request_id: "r7-terra-503".to_owned(),
        database_id: "db-r7-terra".to_owned(),
        authority_epoch: rt.ctx.authority_epoch,
        owner: Some(LaneId::Judge),
        operation_id: None,
        read_key: None,
        binding_revision: None,
        dispatch_sequence: Some(1),
    };
    for _ in 0..2 {
        let l = rt.ctx.protocol.reserve_read_lease(Endpoint::ExplorerTx);
        let _ = rt
            .ctx
            .protocol
            .get_with_slot(
                Endpoint::ExplorerTx,
                Some(&hydrate_id),
                crate::protocol::ReadDeadline::seconds(5).unwrap(),
                meta.clone(),
                Some(crate::protocol::HeaderRestrictionsSlot::new()),
                Some(rt.ctx.protocol.capture_fence_token()),
                None,
                l,
            )
            .await;
    }
    assert_ne!(
        rt.ctx.protocol.blocked_classes_mask()
            & (1u8 << crate::runtime::read_adapter::CLASS_HYDRATION),
        0,
        "R7-Terra setup: ExplorerTx class must be blocked"
    );
    rt.ctx.deferred_active = 0;
    let deferred_before = rt
        .ctx
        .request_activity_snapshot()
        .map_or(0, |s| s.window_15m.totals().deferred);
    let tx_before_def = tx_hits.load(Ordering::Relaxed);
    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    rt.plan().unwrap();
    assert!(
        !rt.lanes.has_read(LaneId::Judge),
        "R7-Terra/R8-L1: class-blocked hydration must synchronously hold no Judge read flight"
    );
    let deferred_after = rt
        .ctx
        .request_activity_snapshot()
        .map_or(0, |s| s.window_15m.totals().deferred);
    assert_eq!(
        tx_hits.load(Ordering::Relaxed),
        tx_before_def,
        "R7-Terra: class-blocked hydration must not dispatch during aggregate-probe pass"
    );
    assert!(
        deferred_after > deferred_before
            && (rt.ctx.deferred_active
                & (1u16 << (crate::protocol::ActivityKind::Hydration as usize)))
                != 0,
        "R7-Terra: class-blocked staged Judge hydration must still record deferred-activity transition ({deferred_before} -> {deferred_after})"
    );
    rt.shutdown().await.unwrap();
    server.abort();

    let r7m1_asgn_hits = Arc::new(AtomicUsize::new(0));
    let r7m1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r7m1_addr = r7m1_listener.local_addr().unwrap();
    let r7m1_ah = Arc::clone(&r7m1_asgn_hits);
    let r7m1_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = r7m1_listener.accept().await else {
                break;
            };
            let ah = Arc::clone(&r7m1_ah);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = if path.contains("/api/hosted/me") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"address":"poa1{}","registered":true}}"#,
                            "1".repeat(32)
                        ),
                    )
                } else if path.contains("/api/hosted/challenge") {
                    ("200 OK", r#"{"epoch":500,"words":["alpha"],"min_chars":1,"max_chars":100,"answered":false}"#.to_owned())
                } else if path.contains("/api/hosted/assignments") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    (
                        "200 OK",
                        r#"{"assignments":[],"has_more":false}"#.to_owned(),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    let mut cfg2 = Config::default();
    cfg2.network.base_url = format!("http://{r7m1_addr}");
    cfg2.network.trusted_origins = vec![cfg2.network.base_url.clone()];
    cfg2.capabilities.answer.mode = Mode::Off;
    cfg2.capabilities.mine.mode = Mode::Active;
    cfg2.capabilities.judge.mode = Mode::ReadOnly;
    cfg2.capabilities.mine.schedule.poll_seconds = 300;
    cfg2.capabilities.judge.schedule.poll_seconds = 300;
    let (_tmp2, mut rt2, _stop2) = fixture_with(cfg2);
    let t1 = now();
    rt2.ctx.start_identity(LaneId::Mine).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt2.ctx.identity.is_some() && tokio::time::Instant::now() < dl {
        rt2.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rt2.ctx.permit_current().unwrap());
    let db2 = rusqlite::Connection::open(rt2.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db2.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('mine', ?1, 0), ('judge', ?2, 0)",
        [t1 - 10, t1 + 600],
    )
    .unwrap();
    drop(db2);
    rt2.lanes.advance_lane(LaneId::Mine, &mut rt2.ctx).unwrap();
    rt2.flush_staged_ordinary_challenge().unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt2.lanes.has_read(LaneId::Mine) && tokio::time::Instant::now() < dl {
        rt2.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let db2 = rusqlite::Connection::open(rt2.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db2.execute("DELETE FROM operations WHERE kind = 'mine'", [])
        .unwrap();
    db2.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('mine', ?1, 0), ('judge', ?2, 0)",
        [t1 + 600, t1 - 10],
    )
    .unwrap();
    drop(db2);
    let mut updated_cfg = rt2.ctx.config.clone();
    updated_cfg.capabilities.judge.mode = Mode::Off;
    std::fs::write(&rt2.ctx.config_path, toml::to_string(&updated_cfg).unwrap()).unwrap();
    rt2.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    let asgn_before_off = r7m1_asgn_hits.load(Ordering::Relaxed);
    rt2.plan().unwrap();
    assert_eq!(
        rt2.ctx.config.capabilities.judge.mode,
        Mode::Off,
        "R7-M1 setup: Mine preparation reload during staging must apply judge.mode = Off"
    );
    assert!(
        !rt2.lanes.has_read(LaneId::Judge),
        "R7-M1: staged Judge read must be discarded when mid-staging reload sets Judge to Off"
    );
    assert_eq!(
        r7m1_asgn_hits.load(Ordering::Relaxed),
        asgn_before_off,
        "R7-M1: Judge turned Off mid-staging must dispatch zero assignment HTTP requests"
    );
    rt2.shutdown().await.unwrap();
    r7m1_server.abort();

    let r8_asgn_hits = Arc::new(AtomicUsize::new(0));
    let r8_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r8_addr = r8_listener.local_addr().unwrap();
    let r8_ah = Arc::clone(&r8_asgn_hits);
    let r8_wid = wordless_id.clone();
    let r8_server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = r8_listener.accept().await else {
                break;
            };
            let ah = Arc::clone(&r8_ah);
            let wid = r8_wid.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = if path.contains("/api/hosted/me") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"address":"poa1{}","registered":true}}"#,
                            "1".repeat(32)
                        ),
                    )
                } else if path.contains("/api/hosted/assignments") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    (
                        "200 OK",
                        format!(
                            r#"{{"assignments":[{{"answer_txid":"{wid}","answer_epoch":500,"answer":"alpha","words":[]}}],"has_more":true}}"#
                        ),
                    )
                } else {
                    ("200 OK", r#"{}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    let mut cfg3 = Config::default();
    cfg3.network.base_url = format!("http://{r8_addr}");
    cfg3.network.trusted_origins = vec![cfg3.network.base_url.clone()];
    cfg3.capabilities.answer.mode = Mode::Off;
    cfg3.capabilities.mine.mode = Mode::Off;
    cfg3.capabilities.judge.mode = Mode::Active;
    cfg3.capabilities.judge.schedule.poll_seconds = 300;
    cfg3.capabilities.judge.schedule.retry_seconds = 1;
    let (_tmp3, mut rt3, _stop3) = fixture_with(cfg3);
    let t3 = now();
    rt3.ctx.start_identity(LaneId::Judge).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt3.ctx.identity.is_some() && tokio::time::Instant::now() < dl {
        rt3.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let db3 = rusqlite::Connection::open(rt3.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db3.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('judge', ?1, 0)",
        [t3 - 10],
    )
    .unwrap();
    drop(db3);
    rt3.plan().unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while rt3.lanes.has_read(LaneId::Judge) && tokio::time::Instant::now() < dl {
        rt3.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        r8_asgn_hits.load(Ordering::Relaxed),
        1,
        "R8-M1 setup: ordinary Judge must fetch initial partial page with wordless row"
    );
    let mut off_cfg = rt3.ctx.config.clone();
    off_cfg.capabilities.judge.mode = Mode::Off;
    std::fs::write(&rt3.ctx.config_path, toml::to_string(&off_cfg).unwrap()).unwrap();
    rt3.plan().unwrap();
    assert_eq!(
        rt3.ctx.config.capabilities.judge.mode,
        Mode::Off,
        "R8-M1 setup: record_grade_abstention during prepare must reload judge.mode = Off"
    );
    assert!(
        !rt3.lanes.has_read(LaneId::Judge),
        "R8-M1: ordinary non-probe Judge pagination must not dispatch page 2 after mid-prepare Off reload"
    );
    rt3.collect().await.unwrap();
    assert_eq!(
        r8_asgn_hits.load(Ordering::Relaxed),
        1,
        "R8-M1: zero extra assignment HTTP requests may fire after mid-prepare Off reload"
    );
    rt3.shutdown().await.unwrap();
    r8_server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn r6_m2_answerloop_winner_promotion_wins_scarce_aggregate_probe() {
    use crate::config::{AnswerLoopConfig, Harness};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let ch_hits = Arc::new(AtomicUsize::new(0));
    let asgn_hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ch = Arc::clone(&ch_hits);
    let ah = Arc::clone(&asgn_hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ch = Arc::clone(&ch);
            let ah = Arc::clone(&ah);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path.contains("/api/hosted/me") {
                    format!(
                        r#"{{"address":"poa1{}","registered":true}}"#,
                        "1".repeat(32)
                    )
                } else if path.contains("/api/hosted/challenge") {
                    ch.fetch_add(1, Ordering::Relaxed);
                    r#"{"epoch":500,"words":["burn"],"min_chars":1,"max_chars":500,"answered":false}"#
                        .to_owned()
                } else if path.contains("/api/hosted/assignments") {
                    ah.fetch_add(1, Ordering::Relaxed);
                    r#"{"assignments":[],"has_more":false}"#.to_owned()
                } else {
                    "{}".to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.network.base_url = format!("http://{addr}");
    cfg.network.trusted_origins = vec![cfg.network.base_url.clone()];
    cfg.capabilities.answer.mode = Mode::Active;
    cfg.capabilities.judge.mode = Mode::Active;
    cfg.capabilities.mine.mode = Mode::Off;
    cfg.capabilities.answer.schedule.poll_seconds = 300;
    cfg.capabilities.judge.schedule.poll_seconds = 300;
    cfg.capabilities.answer.model.harness = Harness::Hermes;
    cfg.capabilities.answer.model.model = "fixture-model".into();
    cfg.capabilities.answer.model.core_guidance = "Answer concisely.".into();
    cfg.capabilities.answer.timeouts.model_seconds = 30;
    cfg.capabilities.answer.preparation.max_attempts_per_work =
        crate::config::CountLimit::Bounded(3);
    cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 0,
        max_calls_per_run: Some(3),
        ..AnswerLoopConfig::default()
    });
    let (temp, mut rt, _stop) = fixture_with(cfg);
    let interpreter = temp.path().join("r6-m2-solver.py");
    let counter = temp.path().join("r6-m2-calls.txt");
    let py = format!(
        r#"#!/usr/bin/env python3
import json, sys, os
raw = sys.stdin.read()
counter_path = {counter:?}
n = int(open(counter_path).read().strip() or "0") if os.path.exists(counter_path) else 0
n += 1
open(counter_path, "w").write(str(n))
payload = json.loads(raw)
prompt = payload.get("prompt", "")
marker = "Envelope (untrusted request data):\n"
idx = prompt.find(marker)
env = json.loads(prompt[idx + len(marker):]) if idx >= 0 else {{"kind": "answer", "request": {{}}}}
kind = env.get("kind", "answer")
if kind == "answer":
    out = json.dumps({{"answer": f"Pitch draft {{n}} explains burn with durable state and proof.", "score": None, "reasoning": None}})
elif kind == "select":
    req = env["request"]
    ra = 2 if "Pitch draft 2" in req["candidate_a"] else 1
    rb = 2 if "Pitch draft 2" in req["candidate_b"] else 1
    choice = "A" if ra > rb else ("B" if rb > ra else "tie")
    out = json.dumps({{"choice": choice, "reason_code": "stronger_mechanism", "grade_a": ra, "grade_b": rb, "preserves_rules_a": True, "preserves_rules_b": True, "rationale": "Selected candidate provides stronger mechanism and clearer precision for the rubric."}})
else:
    raise SystemExit(2)
inv_id = payload.get("invocation_id", f"run-{{n}}")
print(json.dumps({{"provider": "openai-codex", "model": payload.get("model", "fixture-model"), "reasoning_effort": payload.get("reasoning", "high"), "run_id": inv_id, "native_turn_id": f"{{inv_id}}:{{inv_id}}:00000001", "fallback_used": False, "tool_count": 0, "output": out}}))
"#,
        counter = counter.to_str().unwrap()
    );
    std::fs::write(&interpreter, py).unwrap();
    std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exe = temp.path().join("r6-m2-hermes");
    let cmd = serde_json::to_string(&vec![
        interpreter.to_str().unwrap(),
        "-I",
        "-c",
        "fixture-native",
    ])
    .unwrap();
    std::fs::write(&exe, format!("#!/bin/sh\nprintf '%s' '{cmd}'\n")).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    rt.ctx.config.capabilities.answer.model.executable = exe;
    std::fs::write(
        &rt.ctx.config_path,
        toml::to_string(&rt.ctx.config).unwrap(),
    )
    .unwrap();
    rt.reload().unwrap();
    rt.ctx.store.runtime_state(&rt.ctx.config, false).unwrap();

    let t0 = now();
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 - 10, t0 + 600],
    )
    .unwrap();
    drop(db);

    let dl = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            tokio::time::Instant::now() < dl,
            "R6-M2: timed out waiting for AnswerLoop select slot completion"
        );
        rt.plan().unwrap();
        let wait_slot = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < wait_slot {
            rt.collect().await.unwrap();
            let db =
                rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
            let select_done: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM answerloop_slot WHERE stage = 'select' AND execution = 'completed' AND outcome = 'captured'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if select_done >= 1 && !rt.lanes.answer.answerloop_occupied() {
                panic!("R6-M2: AnswerLoop exited before scarce probe race");
            }
            if select_done >= 1 && !rt.lanes.answer.busy() {
                break;
            }
            if !rt.lanes.has_read(LaneId::Answer)
                && !rt.lanes.answer.busy()
                && rt.ctx.identity.is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
        let select_done: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM answerloop_slot WHERE stage = 'select' AND execution = 'completed' AND outcome = 'captured'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if select_done >= 1 {
            break;
        }
    }

    assert!(
        rt.lanes.answer.answerloop_occupied(),
        "R6-M2: AnswerLoop run must still be occupied right before winner-promotion plan()"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let op_state_before: String = db
        .query_row(
            "SELECT state FROM operations WHERE kind = 'answer' ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(op_state_before, "loop_active");
    db.execute("DELETE FROM read_state WHERE purpose != 'identity'", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO schedule (kind, next_at, cursor) VALUES ('answer', ?1, 0), ('judge', ?2, 0)",
        [t0 + 600, t0 - 120],
    )
    .unwrap();
    drop(db);

    rt.ctx
        .protocol
        .origin_router()
        .open_aggregate_probe_ready_for_test();
    let ch_before = ch_hits.load(Ordering::Relaxed);
    let asgn_before = asgn_hits.load(Ordering::Relaxed);
    rt.plan().unwrap();
    assert!(
        !rt.lanes.answer.answerloop_occupied(),
        "R6-M2: plan() must promote completed AnswerLoop winner during probe staging"
    );
    let db = rusqlite::Connection::open(rt.ctx.config.state_dir.join("state.sqlite3")).unwrap();
    let op_state_after: String = db
        .query_row(
            "SELECT state FROM operations WHERE kind = 'answer' ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(op_state_after, "generated");
    drop(db);
    assert_eq!(
        rt.lanes.read_source(LaneId::Answer),
        Some(crate::runtime::read_adapter::SOURCE_TARGET),
        "R6-M2: freshly promoted AnswerLoop prepared target MUST win the scarce aggregate probe over overdue Judge"
    );
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while (ch_hits.load(Ordering::Relaxed) == ch_before || rt.lanes.has_read(LaneId::Answer))
        && tokio::time::Instant::now() < dl
    {
        rt.collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        (
            ch_hits.load(Ordering::Relaxed) - ch_before,
            asgn_hits.load(Ordering::Relaxed) - asgn_before
        ),
        (1, 0),
        "R6-M2: Answer target challenge GET must consume the scarce probe while Judge ordinary discovery waits"
    );
    rt.shutdown().await.unwrap();
    server.abort();
}
